"""v3.0.0 验收矩阵：目标+拓扑 Agent 与 AI 算力集群场景。

覆盖：三类纳管对象、主机命令分级、集群画像/fabric 核查、跨目标
分阶段事务（整单/逐阶段/验证失败停步/高风险二次确认/灾难硬拦/
占位拦截/回退提案）、文件分发进度、推理服务启停与健康检查、
测速 sanity、集群巡检告警、Agent 工具通用路径。
全部走演示 Mock（与真机同一代码路径）；真机未验证项见 CHANGELOG。
运行：python -m unittest tests.test_v300_cluster -v
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v300-"))

from app import agent, cluster_ops, db, targets, transactions  # noqa: E402
from app.host_transport import (classify_host_command,  # noqa: E402
                                reset_mock_hosts, run_host_command,
                                validate_host_readonly)


class ClusterBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        reset_mock_hosts()
        cls.seed = targets.seed_demo_cluster(username="admin")
        cls.cluster_id = cls.seed["cluster_id"]
        cls.host_ids = cls.seed["host_ids"]
        cls.switch_id = cls.seed["switch_device_id"]

    def ctx(self, role="admin"):
        return {"username": "admin", "role": role, "fernet_key": None,
                "cluster_id": self.cluster_id,
                "target_type": "cluster", "target_id": self.cluster_id}


class TestHostClassification(unittest.TestCase):
    def test_readonly_commands(self):
        for cmd in ("ls -la /data/models", "nvidia-smi", "docker ps",
                    "ip -br addr", "ibdev2netdev", "show_gids",
                    "ethtool enp1s0f0np0", "sysctl net.ipv4.conf.all.arp_ignore",
                    "ping -c 3 -M do -s 8972 10.20.1.12",
                    "curl -s http://127.0.0.1:30000/v1/models",
                    "free -h; df -h /", "docker logs --tail 50 inference",
                    "systemctl status docker", "grep -r NCCL /etc/profile"):
            ok, reason = validate_host_readonly(cmd)
            self.assertTrue(ok, f"{cmd} 应为只读：{reason}")

    def test_change_and_high_risk(self):
        cases = {
            "docker run -d --name inference img": "medium",
            "docker stop inference": "high",
            "docker rmi scitrera/dgx-spark-sglang:0.5.10": "high",
            "sudo netplan apply": "high",
            "sudo sysctl -w net.ipv4.conf.all.arp_ignore=1": "high",
            "ip addr add 10.20.1.11/24 dev enp1s0f0np0": "high",
            "reboot": "high",
            "rm -rf /data/models/old": "high",
            "mkdir -p /data/models": "medium",
            "echo x > /etc/netplan/40-cx7.yaml": "medium",
            "rsync -avP /data/models/ spark@10.20.1.12:/data/models/": "medium",
            "ls /data && rm -rf /data/tmp": "high",
        }
        for cmd, risk in cases.items():
            result = classify_host_command(cmd)
            self.assertEqual(result["classification"], "change", cmd)
            self.assertEqual(result["risk"], risk, cmd)

    def test_catastrophic_blocked(self):
        for cmd in ("rm -rf /", "mkfs.ext4 /dev/nvme0n1",
                    "dd if=/dev/zero of=/dev/nvme0n1"):
            result = classify_host_command(cmd)
            self.assertEqual(result["classification"], "dangerous", cmd)
            ok, _ = validate_host_readonly(cmd)
            self.assertFalse(ok)

    def test_dangerous_word_in_filter_not_blocked(self):
        ok, _ = validate_host_readonly("grep -r reboot /var/log/syslog")
        self.assertTrue(ok)


class TestTargetsAndProfile(ClusterBase):
    def test_three_target_types_listed(self):
        types = {t["type"] for t in targets.list_targets()}
        self.assertEqual(types, {"device", "host", "cluster"})

    def test_cluster_profile(self):
        cluster = targets.get_cluster(self.cluster_id)
        self.assertEqual(len(cluster["members"]), 4)
        self.assertEqual(cluster["members"][0]["role"], "head")
        profile = cluster["profile"]
        self.assertEqual(profile["node_count"], 4)
        node = profile["nodes"][0]
        self.assertIn("GB10", node["gpu"])
        self.assertEqual(node["memory_gb"], 121.0)
        self.assertTrue(node["rdma"])
        self.assertTrue(node["roce_gids"])
        self.assertEqual(cluster["service"]["engine"], "sglang")

    def test_host_profile_refresh(self):
        result = targets.refresh_host_profile(self.host_ids[0])
        profile = result["profile"]
        self.assertIn("Ubuntu", profile["os"])
        self.assertEqual(profile["cpu_cores"], 20)
        ifaces = {i["name"]: i for i in profile["interfaces"]}
        self.assertEqual(ifaces["enp1s0f0np0"]["mtu"], 9000)

    def test_cluster_context_text(self):
        text = targets.cluster_context_text(self.cluster_id)
        self.assertIn("四机 Spark 集群", text)
        self.assertIn("host_id=", text)
        self.assertIn("Qwen3.5-397B", text)


class TestFabricAndService(ClusterBase):
    def test_fabric_checks(self):
        result = cluster_ops.fabric_checks(self.cluster_id)
        names = [c["name"] for c in result["checks"]]
        self.assertTrue(any("巨帧 ping" in n for n in names))
        self.assertTrue(any("GID" in n for n in names))
        ping = next(c for c in result["checks"] if "巨帧 ping" in c["name"])
        self.assertEqual(ping["status"], "ok")
        bridge = next(c for c in result["checks"]
                      if "桥硬件卸载" in c["name"])
        l2mtu = next(c for c in result["checks"] if c["name"] == "交换机 L2MTU")
        self.assertEqual(bridge["status"], "ok", bridge)
        self.assertEqual(l2mtu["status"], "ok", l2mtu)
        self.assertFalse([a for a in result["anomalies"]
                          if a["category"] == "fabric"])

    def test_nccl_env_check(self):
        result = cluster_ops.nccl_env_check(self.cluster_id)
        self.assertEqual(len(result["nodes"]), 4)
        self.assertIn("NCCL_IB_HCA", result["nodes"][0]["env"])

    def test_ib_write_bw_parse(self):
        parsed = cluster_ops.parse_ib_write_bw(
            "BW average: 194.56 Gb/sec")
        self.assertEqual(parsed["gbps"], 194.56)

    def test_service_lifecycle_via_transaction(self):
        cluster = targets.get_cluster(self.cluster_id)
        stages = cluster_ops.build_service_stages(cluster, "start")
        result = transactions.create_transaction(
            {"title": "启动推理服务", "cluster_id": self.cluster_id,
             "stages": stages}, username="admin", role="admin",
            source="service")
        self.assertEqual(result["kind"], "pending")
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin",
            confirm_high_risk=True)
        self.assertEqual(txn["status"], "executed", txn["summary"])
        health = cluster_ops.service_health(self.cluster_id)
        self.assertTrue(health["ok"])
        bench = cluster_ops.service_benchmark(self.cluster_id,
                                              concurrency=8)
        self.assertTrue(bench["ok"])
        self.assertGreater(bench["aggregate_tok_s"], 50)
        self.assertTrue(bench["mock"])

    def test_benchmark_sanity_collapse(self):
        # 输出塌缩必须判失败，不看 tok/s（防假吞吐）
        from app.host_transport import _mock_state
        head = targets.get_host_row(self.host_ids[0])
        state = _mock_state(head)
        state["service_up"] = True
        state["collapse_output"] = True
        try:
            bench = cluster_ops.service_benchmark(self.cluster_id)
            self.assertFalse(bench["ok"])
            self.assertIn("塌缩", bench["sanity"]["reason"])
        finally:
            state["collapse_output"] = False
        sanity = cluster_ops.check_output_sanity("!" * 64)
        self.assertFalse(sanity["ok"])
        self.assertTrue(cluster_ops.check_output_sanity(
            "这是一段正常中文回答，内容完整。")["ok"])

    def test_cluster_inspection_alerts(self):
        result = cluster_ops.cluster_inspection(self.cluster_id,
                                                username="admin")
        self.assertEqual(len(result["nodes"]), 4)
        self.assertIn("anomalies", result)
        self.assertIn("fabric", result)


class TestTransactions(ClusterBase):
    def _stage(self, host_id, command, title="阶段", verification=None,
               rollback=None):
        return {"title": title, "target_type": "host",
                "target_id": host_id,
                "actions": [{"kind": "host_command", "command": command}],
                "verification": verification,
                "rollback_actions": rollback or []}

    def test_stage_by_stage_approval(self):
        stages = [self._stage(self.host_ids[0], "mkdir -p /data/a", "建目录A"),
                  self._stage(self.host_ids[1], "mkdir -p /data/b", "建目录B")]
        result = transactions.create_transaction(
            {"title": "逐阶段测试", "stages": stages},
            username="admin", role="admin")
        txn_id = result["transaction_id"]
        txn = transactions.approve_transaction(
            txn_id, username="admin", mode="stage", stage_index=1)
        self.assertEqual(txn["status"], "partial")
        self.assertEqual(txn["stages"][0]["status"], "executed")
        self.assertEqual(txn["stages"][1]["status"], "pending")
        txn = transactions.approve_transaction(
            txn_id, username="admin", mode="stage", stage_index=2)
        self.assertEqual(txn["status"], "executed")

    def test_verification_failure_stops_and_feeds_back(self):
        stages = [
            self._stage(self.host_ids[0], "mkdir -p /data/c", "建目录",
                        verification={
                            "kind": "host_command",
                            "command": "ls /data/models",
                            "expect_contains": "不存在的模型名XYZ"}),
            self._stage(self.host_ids[1], "mkdir -p /data/d", "不应执行"),
        ]
        result = transactions.create_transaction(
            {"title": "验证失败停步", "stages": stages},
            username="admin", role="admin")
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "failed")
        self.assertEqual(txn["stages"][0]["status"], "failed")
        self.assertEqual(txn["stages"][1]["status"], "skipped")
        self.assertIn("已确认事实", txn["summary"]["feedback_for_model"])

    def test_high_risk_requires_second_confirmation(self):
        stages = [self._stage(self.host_ids[0], "docker stop inference",
                              "停服务")]
        result = transactions.create_transaction(
            {"title": "停服务", "stages": stages},
            username="admin", role="admin")
        self.assertEqual(result["transaction"]["risk_level"], "high")
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(result["transaction_id"],
                                             username="admin")
        self.assertEqual(cm.exception.status, 409)
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin",
            confirm_high_risk=True)
        self.assertEqual(txn["status"], "executed")

    def test_catastrophic_visible_block(self):
        stages = [self._stage(self.host_ids[0], "rm -rf /", "删根")]
        result = transactions.create_transaction(
            {"title": "灾难", "stages": stages},
            username="admin", role="admin")
        self.assertEqual(result["kind"], "blocked")
        self.assertIn("拦截", result["message"])
        self.assertIsNone(result["transaction_id"])

    def test_placeholder_blocks_approval(self):
        stages = [self._stage(
            self.host_ids[0],
            "docker pull 【待填:推理镜像】", "拉镜像")]
        result = transactions.create_transaction(
            {"title": "占位", "stages": stages},
            username="admin", role="admin")
        self.assertEqual(result["kind"], "pending")
        self.assertIn("推理镜像", result["placeholders"])
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.approve_transaction(result["transaction_id"],
                                             username="admin")
        self.assertEqual(cm.exception.status, 409)

    def test_file_transfer_progress(self):
        stages = [{"title": "同步模型", "target_type": "host",
                   "target_id": self.host_ids[0],
                   "actions": [{"kind": "file_transfer",
                                "source_host_id": self.host_ids[0],
                                "dest_host_id": self.host_ids[1],
                                "source_path": "/data/models/Qwen/",
                                "dest_path": "/data/models/Qwen/",
                                "long_task": True}],
                   "verification": {"kind": "host_command",
                                    "target_type": "host",
                                    "target_id": self.host_ids[1],
                                    "command": "ls /data/models",
                                    "expect_contains": "Qwen3.5"},
                   "rollback_actions": []}]
        result = transactions.create_transaction(
            {"title": "分发", "cluster_id": self.cluster_id,
             "stages": stages}, username="admin", role="admin")
        txn = transactions.approve_transaction(
            result["transaction_id"], username="admin")
        self.assertEqual(txn["status"], "executed", txn["summary"])
        self.assertEqual(txn["progress"]["percent"], 100)

    def test_rollback_proposal(self):
        stages = [self._stage(
            self.host_ids[0], "mkdir -p /data/e", "建目录",
            rollback=[{"kind": "host_command",
                       "command": "rmdir /data/e || true"}])]
        result = transactions.create_transaction(
            {"title": "可回退", "stages": stages},
            username="admin", role="admin")
        transactions.approve_transaction(result["transaction_id"],
                                         username="admin")
        rollback = transactions.propose_rollback(
            result["transaction_id"], username="admin", role="admin")
        self.assertEqual(rollback["kind"], "pending")
        self.assertEqual(rollback["transaction"]["rollback_of"],
                         result["transaction_id"])

    def test_readonly_role_cannot_propose_change(self):
        stages = [self._stage(self.host_ids[0], "mkdir -p /data/f")]
        with self.assertRaises(transactions.TransactionError) as cm:
            transactions.create_transaction(
                {"title": "只读提案", "stages": stages},
                username="viewer", role="readonly")
        self.assertEqual(cm.exception.status, 403)

    def test_deploy_stages_shape(self):
        cluster = targets.get_cluster(self.cluster_id)
        stages = cluster_ops.build_deploy_stages(cluster)
        titles = [s["title"] for s in stages]
        self.assertTrue(any("拉取推理镜像" in t for t in titles))
        self.assertTrue(any("下载模型" in t for t in titles))
        self.assertTrue(any("同步" in t for t in titles))
        self.assertTrue(any("健康检查" in t for t in titles))
        long_actions = [a for s in stages for a in s["actions"]
                        if a.get("long_task")]
        self.assertTrue(long_actions)


class TestAgentTools(ClusterBase):
    def test_list_targets_tool(self):
        result = json.loads(agent.tool_list_targets(self.ctx(), {}))
        self.assertTrue(any(t["type"] == "cluster"
                            for t in result["targets"]))

    def test_readonly_on_host_tool(self):
        result = json.loads(agent.tool_run_readonly_on_target(self.ctx(), {
            "target_type": "host", "target_id": self.host_ids[0],
            "command": "nvidia-smi"}))
        self.assertTrue(result["ok"])
        self.assertIn("GB10", result["output"])

    def test_readonly_tool_blocks_change_visibly(self):
        result = json.loads(agent.tool_run_readonly_on_target(self.ctx(), {
            "target_type": "host", "target_id": self.host_ids[0],
            "command": "docker stop inference"}))
        self.assertFalse(result["ok"])
        self.assertEqual(result["kind"], "blocked")
        self.assertIn("propose_transaction", result["guidance"])

    def test_propose_transaction_tool(self):
        result = json.loads(agent.tool_propose_transaction(self.ctx(), {
            "title": "节点建目录", "goal": "准备模型目录",
            "stages": [{"title": "建目录", "target_type": "host",
                        "target_id": self.host_ids[0],
                        "actions": [{"kind": "host_command",
                                     "command": "mkdir -p /data/models"}],
                        "verification": {"kind": "host_command",
                                         "command": "ls /data",
                                         "expect_contains": "models"}}]}))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["kind"], "pending")
        self.assertIn("批准前不会执行", result["message"])

    def test_cluster_checks_tool(self):
        # v3.0.3 5-4：演示服务未启动时 health 内层未通过，外层 ok
        # 必须如实为 False（不再恒「已完成」），result 仍回传明细
        result = json.loads(agent.tool_cluster_checks(self.ctx(), {
            "cluster_id": self.cluster_id, "check": "health"}))
        self.assertIn("result", result)
        self.assertEqual(result["ok"],
                         bool(result["result"].get("ok")))
        if not result["result"].get("ok"):
            self.assertFalse(result["ok"])

    def test_tools_schema_registered(self):
        names = {t["function"]["name"] for t in agent.TOOLS_SCHEMA}
        for name in ("list_targets", "get_cluster_status",
                     "run_readonly_on_target", "propose_transaction",
                     "cluster_checks", "propose_command"):
            self.assertIn(name, names)
            self.assertIn(name, agent.TOOLS_IMPL)


class TestHostMockDirect(ClusterBase):
    def test_mock_host_commands(self):
        row = targets.get_host_row(self.host_ids[0])
        result = run_host_command(row, "ib_write_bw -d rocep1s0f0 -x 3")
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("Gb/sec", result["output"])


if __name__ == "__main__":
    unittest.main()
