"""v3.0.1 事务安全回归：审批所见=实际执行、并发只执行一次、不误报成功。

覆盖任务 C 九项：
1) 分类 vendor 取目标设备实际值、忽略提案 action.vendor（建单+批准复核）；
2) action.target_id/kind 与阶段目标不一致拒绝建单（verification 跨目标
   为合法用法：校验存在+明示目标+按实际目标分类；file_transfer 的
   source 必须等于阶段目标、dest 校验存在）；
3) 并发批准同一单/同一阶段只能执行一次（锁+CAS）；
4) 执行/验证/保存异常落 failed，绝不卡 executing；
5) 取消在阶段内动作之间生效；
6) mode 非法值拒绝；
7) 占位递归扫描 url/expect/nested/rollback，建单与批准同一口径；
8) verification unknown 整单 partial、success=False、停步待人工确认；
9) execution.success=False / exit_code=None / 超时不得误报成功。
运行：python -m unittest tests.test_v301_transactions -v
"""
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v301-txn-"))

from app import db, targets, transactions  # noqa: E402
from app.host_transport import reset_mock_hosts  # noqa: E402


class TxnBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        reset_mock_hosts()
        cls.seed = targets.seed_demo_cluster(username="admin")
        cls.cluster_id = cls.seed["cluster_id"]
        cls.host_ids = cls.seed["host_ids"]
        cls.mikrotik_id = cls.seed["switch_device_id"]
        cls.huawei_id = cls._device("华为交换机（测试）", "huawei")

    @staticmethod
    def _device(name, vendor):
        return db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, mock_key, remark,"
            " created_at, connection_type)"
            " VALUES (?, ?, '', '10.9.9.9', 22, 'admin', '', '测试', 1, '',"
            " '', ?, 'ssh')", (name, vendor, db.now_iso()))

    def create(self, stages, title="测试事务"):
        return transactions.create_transaction(
            {"title": title, "stages": stages},
            username="admin", role="admin")

    def host_stage(self, host_id, command="mkdir -p /data/v301",
                   title="主机阶段", **kw):
        stage = {"title": title, "target_type": "host",
                 "target_id": host_id,
                 "actions": [{"kind": "host_command", "command": command}],
                 "verification": kw.pop("verification", None),
                 "rollback_actions": kw.pop("rollback", [])}
        stage.update(kw)
        return stage

    def assertCreate400(self, stages):
        with self.assertRaises(transactions.TransactionError) as cm:
            self.create(stages)
        self.assertEqual(cm.exception.status, 400, cm.exception.detail)
        return cm.exception


class TestVendorFromActualDevice(TxnBase):
    def test_spoofed_vendor_cannot_bypass_routeros_catastrophic(self):
        # MikroTik 设备 + 谎报 vendor=huawei + RouterOS 恢复出厂：
        # 按 huawei 分只是中风险变更，按实际 mikrotik 必须灾难硬拦。
        result = self.create([{
            "title": "恢复出厂", "target_type": "device",
            "target_id": self.mikrotik_id,
            "actions": [{"kind": "device_sequence", "vendor": "huawei",
                         "commands": ["/system reset-configuration"]}],
            "verification": None, "rollback_actions": []}])
        self.assertEqual(result["kind"], "blocked", result)
        self.assertIsNone(result["transaction_id"])

    def test_stored_vendor_overwritten_and_risk_by_actual(self):
        result = self.create([{
            "title": "改桥 MTU", "target_type": "device",
            "target_id": self.mikrotik_id,
            "actions": [{"kind": "device_sequence", "vendor": "huawei",
                         "commands": ["/interface bridge set bridge1 "
                                      "mtu=9000"]}],
            "verification": None, "rollback_actions": []}])
        self.assertEqual(result["kind"], "pending")
        action = result["transaction"]["stages"][0]["actions"][0]
        self.assertEqual(action["vendor"], "mikrotik")
        self.assertEqual(action["target_type"], "device")
        self.assertEqual(action["target_id"], self.mikrotik_id)
        # RouterOS 改桥 MTU 为高风险（按 huawei 谎报只有中风险）
        self.assertEqual(action["risk"], "high")
        self.assertEqual(result["transaction"]["risk_level"], "high")

    def test_verification_vendor_by_actual_device(self):
        # /interface/bridge/print 在 mikrotik 是只读、按 huawei 是变更：
        # 验证必须按实际 vendor 分类并覆盖存储值。
        result = self.create([{
            "title": "改桥 MTU", "target_type": "device",
            "target_id": self.mikrotik_id,
            "actions": [{"kind": "device_sequence",
                         "commands": ["/interface bridge set bridge1 "
                                      "mtu=9000"]}],
            "verification": {"kind": "device_sequence", "vendor": "huawei",
                             "commands": ["/interface/bridge/print"],
                             "expect_contains": "bridge1"},
            "rollback_actions": []}])
        self.assertEqual(result["kind"], "pending", result)
        verification = result["transaction"]["stages"][0]["verification"]
        self.assertEqual(verification["vendor"], "mikrotik")
        self.assertEqual(verification["classification"], "readonly")

    def test_approve_reclassifies_after_vendor_change(self):
        # 建单时设备是 huawei（reset-configuration 只是中风险变更），
        # 批准前设备 vendor 改成 mikrotik：批准复核必须硬拦、不下发。
        device_id = self._device("vendor 变更设备", "huawei")
        result = self.create([{
            "title": "恢复出厂", "target_type": "device",
            "target_id": device_id,
            "actions": [{"kind": "device_sequence",
                         "commands": ["/system reset-configuration"]}],
            "verification": None, "rollback_actions": []}])
        self.assertEqual(result["kind"], "pending")
        db.execute("UPDATE devices SET vendor='mikrotik' WHERE id=?",
                   (device_id,))
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(result["transaction_id"],
                                             username="admin",
                                             confirm_high_risk=True)
        self.assertEqual(cm.exception.status, 422)
        txn = transactions.get_transaction(result["transaction_id"])
        self.assertEqual(txn["status"], "pending")  # 未进 executing


class TestTargetAndKindMismatch(TxnBase):
    def test_action_target_id_mismatch_rejected(self):
        stage = self.host_stage(self.host_ids[0])
        stage["actions"][0]["target_id"] = self.host_ids[1]
        self.assertCreate400([stage])

    def test_action_target_type_mismatch_rejected(self):
        stage = self.host_stage(self.host_ids[0])
        stage["actions"][0]["target_type"] = "device"
        self.assertCreate400([stage])

    def test_kind_target_mismatches_rejected(self):
        cases = [
            # device 阶段跑 host_command
            {"title": "x", "target_type": "device",
             "target_id": self.huawei_id,
             "actions": [{"kind": "host_command",
                          "command": "mkdir -p /data/x"}],
             "verification": None, "rollback_actions": []},
            # host 阶段跑 device_sequence
            {"title": "x", "target_type": "host",
             "target_id": self.host_ids[0],
             "actions": [{"kind": "device_sequence",
                          "commands": ["vlan 10"]}],
             "verification": None, "rollback_actions": []},
            # cluster 阶段跑 host/device 动作
            {"title": "x", "target_type": "cluster",
             "target_id": self.cluster_id,
             "actions": [{"kind": "host_command",
                          "command": "mkdir -p /data/x"}],
             "verification": None, "rollback_actions": []},
            {"title": "x", "target_type": "cluster",
             "target_id": self.cluster_id,
             "actions": [{"kind": "device_sequence",
                          "commands": ["vlan 10"]}],
             "verification": None, "rollback_actions": []},
            # host 阶段跑 service_health（只能 cluster）
            {"title": "x", "target_type": "host",
             "target_id": self.host_ids[0],
             "actions": [{"kind": "service_health"}],
             "verification": None, "rollback_actions": []},
            # 回退动作跨目标
            self.host_stage(
                self.host_ids[0],
                rollback=[{"kind": "host_command",
                           "target_id": self.host_ids[1],
                           "command": "rmdir /data/v301 || true"}]),
        ]
        for stage in cases:
            with self.subTest(stage=stage["actions"][0]["kind"],
                              target=stage["target_type"]):
                self.assertCreate400([stage])

    def test_legal_kind_target_combinations(self):
        stages = [
            {"title": "健康检查", "target_type": "cluster",
             "target_id": self.cluster_id,
             "actions": [{"kind": "service_health"},
                         {"kind": "service_benchmark", "concurrency": 1},
                         {"kind": "wait", "seconds": 0},
                         {"kind": "http_check",
                          "url": "http://127.0.0.1:30000/v1/models"}],
             "verification": None, "rollback_actions": []},
            {"title": "主机等待", "target_type": "host",
             "target_id": self.host_ids[0],
             "actions": [{"kind": "wait", "seconds": 0}],
             "verification": None, "rollback_actions": []},
        ]
        result = self.create(stages)
        self.assertEqual(result["kind"], "pending", result)

    def test_file_transfer_source_must_equal_stage_target(self):
        stage = {"title": "同步", "target_type": "host",
                 "target_id": self.host_ids[0],
                 "actions": [{"kind": "file_transfer",
                              "source_host_id": self.host_ids[1],
                              "dest_host_id": self.host_ids[2],
                              "source_path": "/data/models/Qwen/",
                              "dest_path": "/data/models/Qwen/"}],
                 "verification": None, "rollback_actions": []}
        self.assertCreate400([stage])

    def test_file_transfer_dest_must_exist_and_is_named(self):
        base = {"title": "同步", "target_type": "host",
                "target_id": self.host_ids[0],
                "verification": None, "rollback_actions": []}
        bad = {**base, "actions": [{"kind": "file_transfer",
                                    "source_host_id": self.host_ids[0],
                                    "dest_host_id": 999999,
                                    "source_path": "/data/a/",
                                    "dest_path": "/data/a/"}]}
        self.assertCreate400([bad])
        good = {**base, "actions": [{"kind": "file_transfer",
                                     "source_host_id": self.host_ids[0],
                                     "dest_host_id": self.host_ids[1],
                                     "source_path": "/data/a/",
                                     "dest_path": "/data/a/"}]}
        result = self.create([good])
        action = result["transaction"]["stages"][0]["actions"][0]
        self.assertTrue(action["source_host_name"])
        self.assertTrue(action["dest_host_name"])
        self.assertNotEqual(action["source_host_name"],
                            action["dest_host_name"])

    def test_verification_cross_target_legal_but_checked_and_named(self):
        # 合法用法：阶段目标 head、验证到 member（部署同步阶段形态）
        stage = {"title": "同步", "target_type": "host",
                 "target_id": self.host_ids[0],
                 "actions": [{"kind": "file_transfer",
                              "source_host_id": self.host_ids[0],
                              "dest_host_id": self.host_ids[1],
                              "source_path": "/data/models/Qwen/",
                              "dest_path": "/data/models/Qwen/"}],
                 "verification": {"kind": "host_command",
                                  "target_type": "host",
                                  "target_id": self.host_ids[1],
                                  "command": "ls /data/models",
                                  "expect_contains": "Qwen3.5"},
                 "rollback_actions": []}
        result = self.create([stage])
        self.assertEqual(result["kind"], "pending", result)
        verification = result["transaction"]["stages"][0]["verification"]
        self.assertEqual(verification["target_id"], self.host_ids[1])
        self.assertTrue(verification["target_name"])
        # 验证目标不存在 -> 建单拒绝
        stage2 = self.host_stage(
            self.host_ids[0],
            verification={"kind": "host_command", "target_type": "host",
                          "target_id": 999999, "command": "ls /data",
                          "expect_contains": "models"})
        self.assertCreate400([stage2])
        # 验证 kind 与其实际目标不匹配 -> 建单拒绝
        stage3 = self.host_stage(
            self.host_ids[0],
            verification={"kind": "device_sequence",
                          "target_type": "host",
                          "target_id": self.host_ids[1],
                          "commands": ["display vlan"],
                          "expect_contains": "VLAN"})
        self.assertCreate400([stage3])

    def test_approve_rejects_legacy_mismatched_action(self):
        # 存量单（旧版本建的）action 藏跨目标：批准复核拦截、不执行
        result = self.create([self.host_stage(self.host_ids[0])])
        txn_id = result["transaction_id"]
        stages = transactions.get_transaction(txn_id)["stages"]
        stages[0]["actions"][0]["target_id"] = self.host_ids[1]
        db.execute("UPDATE approval_transactions SET stages_json=?"
                   " WHERE id=?", (db.dumps(stages), txn_id))
        with mock.patch.object(transactions, "_execute_action") as exe:
            with self.assertRaises(transactions.TransactionError) as cm:
                transactions.approve_transaction(txn_id, username="admin")
        self.assertEqual(cm.exception.status, 409)
        exe.assert_not_called()
        self.assertEqual(transactions.get_transaction(txn_id)["status"],
                         "pending")


class TestConcurrentApprove(TxnBase):
    def _blocking_execute(self, entered, release, calls):
        def fake(action, stage, fernet_key, progress_callback=None,
                 cancel_check=None):
            calls.append(action.get("command"))
            entered.set()
            release.wait(timeout=10)
            return {"success": True, "output": "ok", "error": ""}
        return fake

    def test_concurrent_approve_same_txn_executes_once(self):
        result = self.create([self.host_stage(self.host_ids[0])])
        txn_id = result["transaction_id"]
        entered, release, calls = threading.Event(), threading.Event(), []
        outcome = {}

        def approve():
            try:
                outcome["txn"] = transactions.approve_transaction(
                    txn_id, username="admin")
            except Exception as e:  # noqa: BLE001
                outcome["error"] = e

        with mock.patch.object(
                transactions, "_execute_action",
                side_effect=self._blocking_execute(entered, release, calls)):
            thread = threading.Thread(target=approve)
            thread.start()
            self.assertTrue(entered.wait(timeout=10))
            with self.assertRaises(transactions.TransactionError) as cm:
                transactions.approve_transaction(txn_id, username="admin")
            self.assertEqual(cm.exception.status, 409)
            release.set()
            thread.join(timeout=10)
        self.assertNotIn("error", outcome)
        self.assertEqual(len(calls), 1)
        self.assertEqual(outcome["txn"]["status"], "executed")

    def test_concurrent_stage_approve_same_stage_executes_once(self):
        stages = [self.host_stage(self.host_ids[0], "mkdir -p /data/s1",
                                  "阶段一"),
                  self.host_stage(self.host_ids[1], "mkdir -p /data/s2",
                                  "阶段二")]
        result = self.create(stages)
        txn_id = result["transaction_id"]
        entered, release, calls = threading.Event(), threading.Event(), []
        outcome = {}

        def approve_stage1():
            try:
                outcome["txn"] = transactions.approve_transaction(
                    txn_id, username="admin", mode="stage", stage_index=1)
            except Exception as e:  # noqa: BLE001
                outcome["error"] = e

        with mock.patch.object(
                transactions, "_execute_action",
                side_effect=self._blocking_execute(entered, release, calls)):
            thread = threading.Thread(target=approve_stage1)
            thread.start()
            self.assertTrue(entered.wait(timeout=10))
            with self.assertRaises(transactions.TransactionError) as cm:
                transactions.approve_transaction(
                    txn_id, username="admin", mode="stage", stage_index=1)
            self.assertEqual(cm.exception.status, 409)
            release.set()
            thread.join(timeout=10)
        self.assertNotIn("error", outcome)
        self.assertEqual(len(calls), 1)
        self.assertEqual(outcome["txn"]["status"], "partial")
        # 执行完回 partial 后再批同一阶段：已 executed，拒绝重跑
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(
                txn_id, username="admin", mode="stage", stage_index=1)
        self.assertEqual(cm.exception.status, 409)
        txn = transactions.approve_transaction(
            txn_id, username="admin", mode="stage", stage_index=2)
        self.assertEqual(txn["status"], "executed")


class TestExceptionNeverStuckExecuting(TxnBase):
    def test_execute_exception_lands_failed(self):
        stages = [self.host_stage(self.host_ids[0], title="会抛异常"),
                  self.host_stage(self.host_ids[1], title="不应执行")]
        result = self.create(stages)
        with mock.patch.object(transactions, "_execute_action",
                               side_effect=RuntimeError("通道炸了")):
            txn = transactions.approve_transaction(
                result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "failed")
        self.assertFalse(txn["summary"]["success"])
        self.assertIn("通道炸了", txn["summary"]["failure_detail"])
        self.assertEqual(txn["stages"][0]["status"], "failed")
        self.assertEqual(txn["stages"][0]["actions"][0]["status"], "failed")
        self.assertEqual(txn["stages"][1]["status"], "skipped")

    def test_verification_exception_lands_failed(self):
        stage = self.host_stage(
            self.host_ids[0],
            verification={"kind": "host_command", "command": "ls /data",
                          "expect_contains": "models"})
        result = self.create([stage])
        with mock.patch.object(transactions, "_run_verification",
                               side_effect=ValueError("验证炸了")):
            txn = transactions.approve_transaction(
                result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "failed")
        self.assertEqual(txn["stages"][0]["status"], "failed")
        self.assertEqual(
            txn["stages"][0]["verification_result"]["status"], "failed")
        self.assertIn("验证炸了", txn["summary"]["failure_detail"])

    def test_save_exception_lands_failed_not_executing(self):
        result = self.create([self.host_stage(self.host_ids[0])])
        real_save = transactions._save_stages
        calls = {"n": 0}

        def flaky(txn_id, stages, status=None, summary=None):
            calls["n"] += 1
            if calls["n"] == 3:  # 阶段 executed 后那次保存抛异常
                raise OSError("落库失败")
            return real_save(txn_id, stages, status=status, summary=summary)

        with mock.patch.object(transactions, "_save_stages",
                               side_effect=flaky):
            txn = transactions.approve_transaction(
                result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "failed")
        self.assertFalse(txn["summary"]["success"])
        self.assertIn("落库失败", txn["summary"]["failure_detail"])


class TestCancelAndMode(TxnBase):
    def test_cancel_between_actions_in_stage(self):
        stage = {"title": "两动作", "target_type": "host",
                 "target_id": self.host_ids[0],
                 "actions": [{"kind": "host_command",
                              "command": "mkdir -p /data/c1"},
                             {"kind": "host_command",
                              "command": "mkdir -p /data/c2"}],
                 "verification": None, "rollback_actions": []}
        result = self.create([stage,
                              self.host_stage(self.host_ids[1],
                                              title="后续阶段")])
        txn_id = result["transaction_id"]
        calls = []

        def fake(action, stage_, fernet_key, progress_callback=None,
                 cancel_check=None):
            calls.append(action["command"])
            transactions.cancel_transaction(txn_id, username="admin")
            return {"success": True, "output": "ok", "error": ""}

        with mock.patch.object(transactions, "_execute_action",
                               side_effect=fake):
            txn = transactions.approve_transaction(txn_id, username="admin")
        self.assertEqual(len(calls), 1)  # 第二个动作未执行
        self.assertEqual(txn["status"], "cancelled")
        self.assertEqual(txn["stages"][0]["status"], "cancelled")
        self.assertEqual(txn["stages"][0]["actions"][1]["status"],
                         "cancelled")
        self.assertEqual(txn["stages"][1]["status"], "skipped")
        self.assertFalse(txn["summary"]["success"])

    def test_invalid_mode_rejected_not_default_all(self):
        result = self.create([self.host_stage(self.host_ids[0])])
        for mode in ("everything", "", "ALL", None):
            with self.subTest(mode=mode):
                with self.assertRaises(
                        transactions.TransactionError) as cm:
                    transactions.approve_transaction(
                        result["transaction_id"], username="admin",
                        mode=mode)
                self.assertEqual(cm.exception.status, 400)
        self.assertEqual(
            transactions.get_transaction(result["transaction_id"])["status"],
            "pending")


class TestPlaceholderRecursiveScan(TxnBase):
    def test_url_expect_nested_rollback_placeholders(self):
        cases = [
            # http_check url 占位
            ([{"title": "检查", "target_type": "cluster",
               "target_id": self.cluster_id,
               "actions": [{"kind": "http_check",
                            "url": "http://【待填:服务地址】/v1/models"}],
               "verification": None, "rollback_actions": []}], "服务地址"),
            # verification expect 占位
            ([self.host_stage(
                self.host_ids[0],
                verification={"kind": "host_command",
                              "command": "ls /data/models",
                              "expect_contains": "【待填:模型名】"})],
             "模型名"),
            # action expect 占位（v3.0.4 起未知字段 params 拒绝建单，
            # 占位只认执行字段）
            ([{"title": "嵌套", "target_type": "host",
               "target_id": self.host_ids[0],
               "actions": [{"kind": "host_command",
                            "command": "mkdir -p /data/n",
                            "expected": "目录【待填:目录】"}],
               "verification": None, "rollback_actions": []}], "目录"),
            # rollback 占位
            ([self.host_stage(
                self.host_ids[0],
                rollback=[{"kind": "host_command",
                           "command": "rmdir /data/【待填:回退目录】"}])],
             "回退目录"),
        ]
        for stages, name in cases:
            with self.subTest(placeholder=name):
                result = self.create(stages)
                self.assertEqual(result["kind"], "pending")
                self.assertIn(name, result["placeholders"])
                with self.assertRaises(
                        transactions.TransactionError) as cm:
                    transactions.approve_transaction(
                        result["transaction_id"], username="admin")
                self.assertEqual(cm.exception.status, 409)
                self.assertIn(name, cm.exception.detail)


class TestVerificationUnknown(TxnBase):
    def test_unknown_partial_not_success_and_stops(self):
        stages = [
            self.host_stage(
                self.host_ids[0], "mkdir -p /data/u1", "无判据验证",
                verification={"kind": "host_command",
                              "command": "ls /data"}),
            self.host_stage(self.host_ids[1], "mkdir -p /data/u2",
                            "后续阶段"),
        ]
        result = self.create(stages)
        txn = transactions.approve_transaction(result["transaction_id"],
                                               username="admin")
        self.assertEqual(txn["status"], "partial")
        self.assertFalse(txn["summary"]["success"])
        self.assertIn("无法判定", txn["summary"]["headline"])
        self.assertEqual(txn["summary"]["verification_unknown_stages"], [1])
        # 动作已真实执行（可回退），后续阶段停步待人工确认（pending）
        self.assertEqual(txn["stages"][0]["status"], "executed")
        self.assertEqual(
            txn["stages"][0]["verification_result"]["status"], "unknown")
        self.assertEqual(txn["stages"][1]["status"], "pending")
        # v3.0.3 F10：unknown 后无显式确认继续批准被拒绝、不执行
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(
                result["transaction_id"], username="admin",
                mode="stage", stage_index=2)
        self.assertEqual(cm.exception.status, 409)
        self.assertIn("confirm_unknown", cm.exception.detail)
        # 人工核查显式确认后继续：已执行阶段不重跑，但 unknown
        # 未消除前整单仍不得汇总 success/executed
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin",
            mode="stage", stage_index=2, confirm_unknown=True)
        self.assertEqual(txn["stages"][1]["status"], "executed")
        # 人工显式确认后整单可收尾 executed，但汇总必须留痕：
        # 验证曾无法判定、经人工确认，验证本身未判定为通过
        self.assertEqual(txn["status"], "executed")
        self.assertEqual(
            txn["summary"]["verification_unknown_confirmed_stages"], [1])
        self.assertIn("无法判定", txn["summary"]["headline"])
        self.assertIn("人工核查显式确认", txn["summary"]["headline"])


class TestNoFalseSuccess(TxnBase):
    def test_device_execution_success_false_not_success(self):
        class FakeTransport:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def execute_sequence(self, items, progress_callback=None):
                return {"success": False, "error": "连接中断",
                        "lines": [{"command": "vlan 10",
                                   "status": "success",
                                   "is_navigation": False,
                                   "output": "ok"}]}

        row = db.query_one("SELECT * FROM devices WHERE id=?",
                           (self.huawei_id,))
        with mock.patch.object(transactions, "make_transport",
                               return_value=FakeTransport()):
            result = transactions._execute_device_sequence(
                row, ["vlan 10"], None)
        self.assertFalse(result["success"])
        self.assertIn("execution.success=False", result["error"])
        self.assertIn("勿直接重复执行", result["error"])

    def test_host_exit_code_none_not_success(self):
        stage = {"target_type": "host", "target_id": self.host_ids[0]}
        action = {"kind": "host_command", "command": "mkdir -p /data/x"}
        with mock.patch.object(
                transactions, "run_host_command",
                return_value={"exit_code": None, "timeout": False,
                              "output": "partial"}):
            result = transactions._execute_action(action, stage, None)
        self.assertFalse(result["success"])
        self.assertIn("exit_code=None", result["error"])
        self.assertIn("无法判定", result["error"])
        self.assertIn("勿直接重复执行", result["error"])

    def test_host_timeout_not_success_with_recovery_note(self):
        stage = {"target_type": "host", "target_id": self.host_ids[0]}
        action = {"kind": "host_command", "command": "sleep 999",
                  "timeout_sec": 5}
        with mock.patch.object(
                transactions, "run_host_command",
                return_value={"exit_code": None, "timeout": True,
                              "output": ""}):
            result = transactions._execute_action(action, stage, None)
        self.assertFalse(result["success"])
        self.assertTrue(result["timeout"])
        self.assertIn("无法判定", result["error"])
        self.assertIn("勿直接重复执行", result["error"])

    def test_file_transfer_exit_none_and_timeout_not_success(self):
        stage = {"target_type": "host", "target_id": self.host_ids[0]}
        action = {"kind": "file_transfer",
                  "source_host_id": self.host_ids[0],
                  "dest_host_id": self.host_ids[1],
                  "source_path": "/data/models/Qwen/",
                  "dest_path": "/data/models/Qwen/"}
        for fake_result, needle in (
                ({"exit_code": None, "timeout": False, "output": ""},
                 "exit_code=None"),
                ({"exit_code": None, "timeout": True, "output": ""},
                 "超时")):
            with self.subTest(needle=needle):
                with mock.patch.object(transactions, "run_host_command",
                                       return_value=fake_result):
                    result = transactions._execute_action(
                        action, stage, None)
                self.assertFalse(result["success"])
                self.assertIn(needle, result["error"])
                self.assertIn("无法判定", result["error"])
                self.assertIn("勿直接重复执行", result["error"])


if __name__ == "__main__":
    unittest.main()
