"""v3.0.3 事务/审批安全回归：F1–F13（本路范围）。

审批卡完整渲染、file_transfer 注入、严格类型、http_check 绑定、
benchmark 加压分类、目标快照 TOCTOU、单目标同类、占位全字段扫描、
阶段按序/unknown 确认、取消状态机、回退风险与唯一性、预置字段覆盖。
运行：python -m unittest tests.test_v303_transactions -v
"""
import os
import shlex
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v303-txn-"))

from app import approvals, db, targets, transactions  # noqa: E402
from app.host_transport import reset_mock_hosts  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        reset_mock_hosts()
        cls.seed = targets.seed_demo_cluster(username="admin")
        cls.cluster_id = cls.seed["cluster_id"]
        cls.host_ids = cls.seed["host_ids"]
        cls.device_id = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, mock_key, remark,"
            " created_at, connection_type)"
            " VALUES ('华为核心（v303）', 'huawei', '', '10.9.9.10', 22,"
            " 'admin', '', '测试', 1, 'mock_huawei_core', '', ?, 'ssh')",
            (db.now_iso(),))

    def create(self, stages, role="admin", **kw):
        return transactions.create_transaction(
            {"title": "v303 测试", "stages": stages, **kw},
            username="admin", role=role)

    def host_stage(self, host_id=None, command="mkdir -p /data/v303",
                   title="主机阶段", **kw):
        stage = {"title": title, "target_type": "host",
                 "target_id": host_id or self.host_ids[0],
                 "actions": [{"kind": "host_command", "command": command}],
                 "verification": kw.pop("verification", None),
                 "rollback_actions": kw.pop("rollback", [])}
        stage.update(kw)
        return stage

    def assertCreate400(self, stages, **kw):
        with self.assertRaises(transactions.TransactionError) as cm:
            self.create(stages, **kw)
        self.assertEqual(cm.exception.status, 400, cm.exception.detail)
        return cm.exception


class TestCardRendering(Base):
    """F1：审批卡完整渲染全部执行/验证/回退字段且转义。"""

    def test_ui_renders_all_fields_escaped(self):
        with open(os.path.join(ROOT, "app/static/index.html"),
                  encoding="utf-8") as fh:
            html = fh.read()
        for needle in ("a.commands", "a.source_path", "a.dest_path",
                       "a.source_host_name", "a.dest_host_name", "a.url",
                       "a.concurrency", "a.seconds", "expect_not_contains",
                       "expect_regex", "rollback_actions",
                       "target_snapshot", "verification_result",
                       "device_snapshot", "rollback_risk_level",
                       "verification_commands", "cancelTransaction",
                       "cancelApproval", "confirm_unknown"):
            self.assertIn(needle, html, needle)
        # 动态字段一律 esc() 转义（抽查关键渲染点）
        for needle in ("esc(a.url", "esc(a.source_path",
                       "esc(maskCommandForDisplay(c))"):
            self.assertIn(needle, html, needle)


class TestFileTransferInjection(Base):
    """F2：路径元字符抬高风险，执行全参数 shlex.quote。"""

    def _ft_stage(self, source_path, dest_path="/data/b/"):
        return {"title": "同步", "target_type": "host",
                "target_id": self.host_ids[0],
                "actions": [{"kind": "file_transfer",
                             "source_host_id": self.host_ids[0],
                             "dest_host_id": self.host_ids[1],
                             "source_path": source_path,
                             "dest_path": dest_path}],
                "verification": None, "rollback_actions": []}

    def test_meta_path_high_risk_not_medium(self):
        for path in ("/data/a; rm -rf /", "/data/$(id)/",
                     "/data/a && id", "/data/a|id", "/data/`id`",
                     "--delete", "/data/a\nid"):
            with self.subTest(path=path):
                result = self.create([self._ft_stage(path)])
                action = result["transaction"]["stages"][0]["actions"][0]
                self.assertEqual(action["risk"], "high")
                self.assertEqual(result["transaction"]["risk_level"],
                                 "high")

    def test_execute_quotes_all_path_params(self):
        stage = {"target_type": "host", "target_id": self.host_ids[0]}
        action = {"kind": "file_transfer",
                  "source_host_id": self.host_ids[0],
                  "dest_host_id": self.host_ids[1],
                  "source_path": "/data/a; rm -rf /",
                  "dest_path": "/data/b $(id)/"}
        captured = {}

        def fake_run(row, command, password, timeout=0,
                     progress_callback=None):
            captured["command"] = command
            return {"exit_code": 0, "timeout": False, "output": "ok"}

        with mock.patch.object(transactions, "run_host_command",
                               side_effect=fake_run):
            result = transactions._execute_action(action, stage, None)
        self.assertTrue(result["success"])
        command = captured["command"]
        self.assertIn(shlex.quote("/data/a; rm -rf /"), command)
        self.assertIn(shlex.quote("/data/b $(id)/"), command)
        self.assertIn(" -- ", command)


class TestStrictTypes(Base):
    """F3/F13：建单严格类型、预置字段覆盖、cluster 校验。"""

    def test_transaction_type_rejections(self):
        cases = []
        stage = self.host_stage()
        stage["actions"] = [{"kind": "device_sequence",
                             "commands": "vlan 10"}]
        stage["target_type"] = "device"
        stage["target_id"] = self.device_id
        cases.append([stage])  # commands 字符串拒绝
        stage = self.host_stage()
        stage["target_id"] = True
        cases.append([stage])  # bool target_id
        stage = self.host_stage()
        stage["target_id"] = str(self.host_ids[0])
        cases.append([stage])  # 字符串 target_id
        stage = self.host_stage()
        stage["actions"] = [{"kind": "wait", "seconds": "5"}]
        cases.append([stage])
        stage = self.host_stage()
        stage["actions"] = [{"kind": "wait", "seconds": -1}]
        cases.append([stage])
        stage = self.host_stage()
        stage["actions"] = [{"kind": "wait", "seconds": 9999}]
        cases.append([stage])
        stage = self.host_stage()
        stage["verification"] = [{"kind": "host_command",
                                  "command": "ls /data"}]
        cases.append([stage])  # verification 非对象
        stage = self.host_stage()
        stage["rollback_actions"] = {"kind": "host_command"}
        cases.append([stage])  # rollback 非数组
        cases.append("not-a-list")
        cases.append([{"title": "x", "target_type": "host",
                       "target_id": self.host_ids[0],
                       "actions": [{"kind": "service_benchmark",
                                    "concurrency": 1.5}]}])
        for stages in cases:
            with self.subTest(stages=str(stages)[:60]):
                self.assertCreate400(stages)
        # cluster_id 不存在 / bool
        self.assertCreate400([self.host_stage()], cluster_id=999999)
        self.assertCreate400([self.host_stage()], cluster_id=True)

    def test_preset_status_output_overwritten(self):
        stage = self.host_stage()
        stage["actions"][0].update(status="executed", output="假成功",
                                   error="x", risk="low",
                                   classification="readonly")
        result = self.create([stage])
        action = result["transaction"]["stages"][0]["actions"][0]
        self.assertEqual(action["status"], "pending")
        self.assertEqual(action["output"], "")
        self.assertEqual(action["classification"], "change")

    def test_approval_type_rejections(self):
        for kwargs in ({"device_id": True, "command": "vlan 10"},
                       {"device_id": str(self.device_id),
                        "command": "vlan 10"},
                       {"device_id": self.device_id,
                        "command_sequence": "vlan 10"},
                       {"device_id": self.device_id, "command": "vlan 10",
                        "verification_commands": "display vlan"},
                       {"device_id": self.device_id, "command": 123}):
            with self.subTest(kwargs=str(kwargs)[:60]):
                with self.assertRaises(approvals.ApprovalError) as cm:
                    approvals.submit_command(role="admin", **kwargs)
                self.assertEqual(cm.exception.status, 400)


class TestHttpAndBenchmark(Base):
    """F4/F5：http 绑定/元数据拒绝/重定向不跟随；benchmark 加压。"""

    def _http_stage(self, url):
        return {"title": "检查", "target_type": "cluster",
                "target_id": self.cluster_id,
                "actions": [{"kind": "http_check", "url": url}],
                "verification": None, "rollback_actions": []}

    def test_metadata_and_unbound_private_rejected(self):
        for url in ("http://169.254.169.254/latest/meta-data/",
                    "http://metadata.google.internal/computeMetadata/v1/",
                    "http://10.99.99.99:2375/version",
                    "http://127.0.0.1:2375/version"):
            with self.subTest(url=url):
                with self.assertRaises(
                        transactions.TransactionError) as cm:
                    self.create([self._http_stage(url)])
                self.assertIn(cm.exception.status, (400, 422))

    def test_bound_service_readonly_unbound_public_change(self):
        bound = self.create([self._http_stage(
            "http://127.0.0.1:30000/v1/models")])
        action = bound["transaction"]["stages"][0]["actions"][0]
        self.assertEqual(action["classification"], "readonly")
        self.assertEqual(action["risk"], "low")
        public = self.create([self._http_stage(
            "http://8.8.8.8:8080/health")])
        action = public["transaction"]["stages"][0]["actions"][0]
        self.assertEqual(action["classification"], "change")
        # 只读角色建含未绑定 http_check 的单被拒
        with self.assertRaises(transactions.TransactionError) as cm:
            self.create([self._http_stage("http://8.8.8.8:8080/health")],
                        role="readonly")
        self.assertEqual(cm.exception.status, 403)

    def test_redirect_not_followed(self):
        class FakeOpener:
            def open(self, request, timeout=0):
                raise urllib.error.HTTPError(
                    request.full_url, 302, "Found", {},
                    fp=None)
        stage = {"target_type": "cluster", "target_id": self.cluster_id}
        action = {"kind": "http_check",
                  "url": "http://127.0.0.1:30000/v1/models"}
        with mock.patch.object(transactions.urllib.request,
                               "build_opener",
                               return_value=FakeOpener()):
            result = transactions._execute_action(action, stage, None)
        self.assertFalse(result["success"])
        self.assertIn("重定向未跟随", result["error"])

    def test_benchmark_change_and_verification_raises_risk(self):
        stage = {"title": "测速", "target_type": "cluster",
                 "target_id": self.cluster_id,
                 "actions": [{"kind": "service_benchmark",
                              "concurrency": 4}],
                 "verification": None, "rollback_actions": []}
        result = self.create([stage])
        action = result["transaction"]["stages"][0]["actions"][0]
        self.assertEqual(action["classification"], "change")
        self.assertEqual(action["risk"], "medium")
        with self.assertRaises(transactions.TransactionError) as cm:
            self.create([stage], role="readonly")
        self.assertEqual(cm.exception.status, 403)
        # 作 verification：整单风险抬升、只读不可建
        stage2 = {"title": "健康+测速验证", "target_type": "cluster",
                  "target_id": self.cluster_id,
                  "actions": [{"kind": "service_health"}],
                  "verification": {"kind": "service_benchmark",
                                   "concurrency": 2},
                  "rollback_actions": []}
        result = self.create([stage2])
        self.assertEqual(result["transaction"]["risk_level"], "medium")
        with self.assertRaises(transactions.TransactionError):
            self.create([stage2], role="readonly")
        # service_health 绑定集群固定端点，保留只读低风险
        health = result["transaction"]["stages"][0]["actions"][0]
        self.assertEqual(health["classification"], "readonly")


class TestSnapshotTOCTOU(Base):
    """F6/F7：建单快照、批准/执行前比对停步。"""

    def test_transaction_snapshot_visible_and_mismatch_stops(self):
        result = self.create([self.host_stage()])
        txn = result["transaction"]
        snap = txn["stages"][0]["target_snapshot"]
        self.assertEqual(snap["ip"],
                         targets.get_host_row(self.host_ids[0])["ip"])
        self.assertIn("fingerprint", snap)
        self.assertNotIn("password", str(snap).replace("password_fp", ""))
        host_id = self.host_ids[0]
        old_ip = targets.get_host_row(host_id)["ip"]
        db.execute("UPDATE hosts SET ip='10.66.66.66' WHERE id=?",
                   (host_id,))
        try:
            with mock.patch.object(transactions,
                                   "_execute_action") as exe:
                with self.assertRaises(
                        transactions.TransactionError) as cm:
                    transactions.approve_transaction(
                        result["transaction_id"], username="admin")
            self.assertEqual(cm.exception.status, 409)
            self.assertIn("快照不一致", cm.exception.detail)
            exe.assert_not_called()
        finally:
            db.execute("UPDATE hosts SET ip=? WHERE id=?",
                       (old_ip, host_id))

    def test_approval_snapshot_mismatch_stops(self):
        sub = approvals.submit_command(
            self.device_id, "vlan 310", username="admin", role="admin")
        self.assertEqual(sub["kind"], "pending")
        self.assertEqual(sub["approval"]["device_snapshot"]["vendor"],
                         "huawei")
        db.execute("UPDATE devices SET ip='10.77.77.77' WHERE id=?",
                   (self.device_id,))
        try:
            with self.assertRaises(approvals.ApprovalError) as cm:
                approvals.approve(sub["approval_id"], username="admin")
            self.assertEqual(cm.exception.status, 409)
            self.assertIn("快照不一致", cm.exception.detail)
        finally:
            db.execute("UPDATE devices SET ip='10.9.9.10' WHERE id=?",
                       (self.device_id,))


class TestApprovalRevalidate(Base):
    """F7：复核过滤后的验证命令即执行内容；窗口临界区。"""

    def test_filtered_verification_is_executed(self):
        sub = approvals.submit_command(
            self.device_id, "", username="admin", role="admin",
            command_sequence=["system-view", "vlan 320", "quit"],
            verification_commands=["display vlan 320"])
        approval_id = sub["approval_id"]
        # 存量单被塞入非只读校验命令：批准复核必须剔除且不执行它
        row = db.query_one(
            "SELECT sequence_json FROM command_approvals WHERE id=?",
            (approval_id,))
        sequence = db.loads(row["sequence_json"], {})
        sequence["verification_commands"] = ["display vlan 320",
                                             "vlan 999"]
        db.execute("UPDATE command_approvals SET sequence_json=?"
                   " WHERE id=?", (db.dumps(sequence), approval_id))
        captured = {}

        def fake_execute(device, normalized, fernet_key,
                         progress_callback=None):
            captured["verification"] = \
                normalized.get("verification_commands")
            return {"success": True, "verification": [],
                    "rollback_sequence":
                        normalized.get("rollback_sequence") or [],
                    "rollback_notes": [],
                    "executed_lines": [1, 2, 3], "skipped_lines": [],
                    "lines": [{"index": 2, "command": "vlan 320",
                               "status": "executed",
                               "classification": "change",
                               "is_navigation": False, "output": "ok"}]}

        with mock.patch.object(approvals, "_execute_sequence_on_device",
                               side_effect=fake_execute), \
                mock.patch("app.inspection.backup_one",
                           return_value={"backup_id": 1}):
            outcome = approvals.approve(approval_id, username="admin")
        self.assertEqual(outcome["kind"], "executed")
        self.assertEqual(captured["verification"], ["display vlan 320"])

    def test_window_outside_approve_rejected_pending_kept(self):
        sub = approvals.submit_command(
            self.device_id, "vlan 330", username="admin", role="admin")
        start = (datetime.now() + timedelta(hours=2)).strftime("%H:%M")
        end = (datetime.now() + timedelta(hours=3)).strftime("%H:%M")
        approvals.set_change_window(sub["approval_id"], start, end,
                                    username="admin")
        with self.assertRaises(approvals.ApprovalError) as cm:
            approvals.approve(sub["approval_id"], username="admin")
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(
            approvals.get_approval(sub["approval_id"])["status"],
            "pending")
        approvals.cancel(sub["approval_id"], username="admin")


class TestPlaceholders(Base):
    """F8/F9：通用占位全字段扫描，批准拦截；正常形态不误伤。"""

    def test_transaction_placeholder_forms_block_approve(self):
        forms = ["【待填：目录】", "{{dir}}", "<DIR>", "TODO",
                 "${DIR}", "CHANGE_ME", "xxx", "【待填:】"]
        for form in forms:
            with self.subTest(form=form):
                stage = self.host_stage(
                    command=f"mkdir -p /data/{form}")
                result = self.create([stage])
                self.assertEqual(result["kind"], "pending")
                self.assertTrue(result["placeholders"], form)
                with self.assertRaises(
                        transactions.TransactionError) as cm:
                    transactions.approve_transaction(
                        result["transaction_id"], username="admin")
                self.assertEqual(cm.exception.status, 409)
                transactions.cancel_transaction(
                    result["transaction_id"], username="admin")

    def test_verification_and_rollback_placeholders_block(self):
        stage = self.host_stage(
            verification={"kind": "host_command", "command": "ls /data",
                          "expect_contains": "{{model}}"})
        result = self.create([stage])
        with self.assertRaises(transactions.TransactionError):
            transactions.approve_transaction(result["transaction_id"],
                                             username="admin")
        transactions.cancel_transaction(result["transaction_id"],
                                        username="admin")

    def test_approval_verification_placeholder_blocks(self):
        sub = approvals.submit_command(
            self.device_id, "", username="admin", role="admin",
            command_sequence=["system-view", "vlan 340", "quit"],
            verification_commands=["display vlan 【待填：VLAN号】"])
        self.assertEqual(sub["kind"], "pending")
        with self.assertRaises(approvals.ApprovalError) as cm:
            approvals.approve(sub["approval_id"], username="admin")
        self.assertEqual(cm.exception.status, 409)
        approvals.cancel(sub["approval_id"], username="admin")

    def test_readonly_placeholder_not_executed(self):
        sub = approvals.submit_command(
            self.device_id, "display vlan 【待填:VLAN号】",
            username="admin", role="admin")
        self.assertEqual(sub["kind"], "needs_input")
        self.assertIsNone(sub["approval_id"])

    def test_docker_format_and_find_braces_not_placeholder(self):
        stage = self.host_stage(
            verification={
                "kind": "host_command",
                "command": "docker ps --format '{{.Names}}'",
                "expect_not_contains": "inference"})
        result = self.create([stage])
        self.assertEqual(result["placeholders"], [])
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "executed")


class TestOrderAndUnknown(Base):
    """F10：阶段按序批准；unknown 继续须显式确认。"""

    def test_out_of_order_stage_rejected(self):
        stages = [self.host_stage(title="一"),
                  self.host_stage(self.host_ids[1], title="二")]
        result = self.create(stages)
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(
                result["transaction_id"], username="admin",
                mode="stage", stage_index=2)
        self.assertEqual(cm.exception.status, 409)
        self.assertIn("按序", cm.exception.detail)
        transactions.cancel_transaction(result["transaction_id"],
                                        username="admin")

    def test_unknown_requires_confirm(self):
        stages = [
            self.host_stage(
                title="无判据",
                verification={"kind": "host_command",
                              "command": "ls /data"}),
            self.host_stage(self.host_ids[1], title="后续"),
        ]
        result = self.create(stages)
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "partial")
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(
                result["transaction_id"], username="admin",
                mode="stage", stage_index=2)
        self.assertEqual(cm.exception.status, 409)
        self.assertIn("confirm_unknown", cm.exception.detail)
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin",
            mode="stage", stage_index=2, confirm_unknown=True)
        self.assertEqual(txn["status"], "executed")
        self.assertTrue(txn["summary"]["success"])


class TestCancel(Base):
    """F11：取消状态机（事务 + 单目标）。"""

    def test_transaction_pending_cancel_then_no_approve(self):
        result = self.create([self.host_stage()])
        cancelled = transactions.cancel_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(cancelled["status"], "cancelled")
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(
                result["transaction_id"], username="admin")
        self.assertEqual(cm.exception.status, 409)
        # 终态再取消明确报错
        with self.assertRaises(transactions.TransactionError):
            transactions.cancel_transaction(result["transaction_id"],
                                            username="admin")

    def test_transaction_partial_cancel_labels_executed(self):
        stages = [
            self.host_stage(
                title="已执行",
                rollback=[{"kind": "host_command",
                           "command": "rmdir /data/v303 || true"}]),
            self.host_stage(self.host_ids[1], title="待执行"),
        ]
        result = self.create(stages)
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin",
            mode="stage", stage_index=1)
        self.assertEqual(txn["status"], "partial")
        cancelled = transactions.cancel_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(cancelled["executed_stages"], [1])
        self.assertTrue(cancelled["can_rollback"])
        rollback = transactions.propose_rollback(
            result["transaction_id"], username="admin", role="admin")
        self.assertEqual(rollback["kind"], "pending")
        transactions.cancel_transaction(rollback["transaction_id"],
                                        username="admin")

    def test_transaction_executed_cancel_errors(self):
        result = self.create([self.host_stage()])
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "executed")
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.cancel_transaction(result["transaction_id"],
                                            username="admin")
        self.assertEqual(cm.exception.status, 409)

    def test_approval_cancel_state_machine(self):
        sub = approvals.submit_command(
            self.device_id, "vlan 350", username="admin", role="admin")
        cancelled = approvals.cancel(sub["approval_id"],
                                     username="admin")
        self.assertEqual(cancelled["status"], "cancelled")
        with self.assertRaises(approvals.ApprovalError):
            approvals.approve(sub["approval_id"], username="admin")
        with self.assertRaises(approvals.ApprovalError):
            approvals.cancel(sub["approval_id"], username="admin")


class TestRollbackRiskAndUniqueness(Base):
    """F12：回退计入风险；回退提案唯一性。"""

    def test_rollback_risk_counts_overall(self):
        stage = {"title": "健康", "target_type": "cluster",
                 "target_id": self.cluster_id,
                 "actions": [{"kind": "service_health"}],
                 "verification": None,
                 "rollback_actions": [{"kind": "service_benchmark",
                                       "concurrency": 16}]}
        result = self.create([stage])
        self.assertEqual(result["transaction"]["risk_level"], "high")
        rollback = result["transaction"]["stages"][0]["rollback_actions"]
        self.assertEqual(rollback[0]["risk"], "high")
        with self.assertRaises(transactions.TransactionError):
            self.create([stage], role="readonly")
        transactions.cancel_transaction(result["transaction_id"],
                                        username="admin")

    def test_transaction_rollback_unique(self):
        stage = self.host_stage(
            rollback=[{"kind": "host_command",
                       "command": "rmdir /data/v303 || true"}])
        result = self.create([stage])
        transactions.approve_transaction(result["transaction_id"],
                                         username="admin")
        first = transactions.propose_rollback(
            result["transaction_id"], username="admin", role="admin")
        self.assertEqual(first["kind"], "pending")
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.propose_rollback(
                result["transaction_id"], username="admin", role="admin")
        self.assertEqual(cm.exception.status, 409)
        transactions.cancel_transaction(first["transaction_id"],
                                        username="admin")

    def test_approval_rollback_unique_and_risk(self):
        sub = approvals.submit_command(
            self.device_id, "", username="admin", role="admin",
            command_sequence=["system-view", "vlan 360", "quit"])
        outcome = approvals.approve(sub["approval_id"],
                                    username="admin")
        self.assertEqual(outcome["kind"], "executed")
        self.assertIn("rollback_risk_level", outcome["approval"])
        first = approvals.propose_rollback(
            sub["approval_id"], username="admin", role="admin")
        self.assertEqual(first["kind"], "pending")
        with self.assertRaises(approvals.ApprovalError) as cm:
            approvals.propose_rollback(
                sub["approval_id"], username="admin", role="admin")
        self.assertEqual(cm.exception.status, 409)
        approvals.cancel(first["approval_id"], username="admin")


class TestDemoFlow(Base):
    """正常演示集群流程不误伤：分发 + 跨目标验证执行成功。"""

    def test_demo_file_transfer_with_verification(self):
        stage = {"title": "权重同步", "target_type": "host",
                 "target_id": self.host_ids[0],
                 "actions": [{"kind": "file_transfer",
                              "source_host_id": self.host_ids[0],
                              "dest_host_id": self.host_ids[1],
                              "source_path": "/data/models/Qwen/",
                              "dest_path": "/data/models/Qwen/",
                              "long_task": True, "timeout_sec": 14400}],
                 "verification": {"kind": "host_command",
                                  "target_type": "host",
                                  "target_id": self.host_ids[1],
                                  "command": "ls /data/models",
                                  "expect_contains": "Qwen3.5"},
                 "rollback_actions": []}
        result = self.create([stage], cluster_id=self.cluster_id)
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "executed", txn["summary"])
        self.assertTrue(txn["summary"]["success"])


if __name__ == "__main__":
    unittest.main()
