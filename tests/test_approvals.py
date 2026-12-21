"""命令审批后端测试：分级 / 提案 / 批准执行 / 拒绝 / 权限 / 过期 /
审计 / Agent propose_command / 工作台状态。演示设备端到端。
运行：python -m unittest tests.test_approvals -v
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-appr-"))

from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import agent, approvals, db  # noqa: E402
from app.approvals import classify_command  # noqa: E402
from app.devices.transport import reset_mock_state  # noqa: E402
from app.main import app  # noqa: E402

ADMIN_PW = "AdminPass#2026"
VIEWER_PW = "ViewerPass#2026"


class TestClassify(unittest.TestCase):
    def test_readonly_four_vendors(self):
        for cmd in ["display cpu-usage",            # 华为
                    "display interface brief",      # 华三
                    "show interfaces status",       # 锐捷
                    "show ip route",                # 思科
                    "display current-configuration",
                    "show running-config",
                    "ping 10.0.0.1", "tracert 10.0.0.254",
                    "traceroute 10.0.0.254",
                    "display current-configuration | include 254",
                    "display version | include Huawei",
                    "show running-config | section interface"]:
            self.assertEqual(classify_command(cmd), "readonly", cmd)

    def test_change_commands(self):
        for cmd in ["system-view", "vlan 100", "vlan batch 10 20",
                    "interface GigabitEthernet0/0/1", "configure terminal",
                    "hostname core-sw", "sysname core-sw", "shutdown",
                    "no shutdown", "undo shutdown", "undo vlan 10",
                    "save", "write memory", "description delete-uplink",
                    "copy running-config startup-config",
                    "ip address 10.0.0.1 255.255.255.0"]:
            self.assertEqual(classify_command(cmd), "change", cmd)

    def test_dangerous_commands(self):
        # v1.7：仅灾难级硬拦截；重启/重定向等改走高风险审批
        for cmd in ["format flash:", "delete startup.cfg",
                    "delete flash:/vrpcfg.zip", "reset saved-configuration",
                    "erase startup-config",
                    "write erase", "factory-reset", "clear configuration",
                    "initialize", "", "  "]:
            self.assertEqual(classify_command(cmd), "dangerous", cmd)
        for cmd in ["reload", "reboot", "vlan 10; reboot",
                    "display version | redirect flash:/x.txt",
                    "display version | reboot", "delete flash:/old.txt"]:
            detail = approvals.classify_command_detail(cmd)
            self.assertEqual(detail["classification"], "change", cmd)
            self.assertEqual(detail["risk_level"], "high", cmd)
            self.assertTrue(detail["can_approve"], cmd)

    def test_detail_reason(self):
        detail = approvals.classify_command_detail("format flash:")
        self.assertEqual(detail["classification"], "dangerous")
        self.assertIn("format", detail["reason"])


class ApprovalApiBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        for table in ("command_approvals", "console_sessions",
                      "console_captures", "config_backups",
                      "inspection_results", "inspections", "devices",
                      "audit_logs", "users", "alerts"):
            try:
                db.execute(f"DELETE FROM {table}")
            except Exception:
                pass
        reset_mock_state()
        cls.client = TestClient(app)
        cls.client.__enter__()
        resp = cls.client.post("/api/auth/setup",
                               json={"username": "admin", "password": ADMIN_PW})
        if resp.status_code != 200:
            resp = cls.client.post(
                "/api/auth/login",
                json={"username": "admin", "password": ADMIN_PW})
        assert resp.status_code == 200, resp.text
        resp = cls.client.post("/api/demo/load")
        assert resp.status_code == 200, resp.text
        devices = cls.client.get("/api/devices").json()
        cls.ssh_device = next(d for d in devices
                              if d["connection_type"] == "ssh")
        cls.console_device = next(d for d in devices
                                  if d["connection_type"] == "console")

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def viewer_client(self) -> TestClient:
        self.client.post("/api/users", json={
            "username": "viewer", "password": VIEWER_PW, "role": "readonly"})
        viewer = TestClient(app)
        viewer.__enter__()
        self.addCleanup(viewer.__exit__, None, None, None)
        resp = viewer.post("/api/auth/login",
                           json={"username": "viewer", "password": VIEWER_PW})
        self.assertEqual(resp.status_code, 200, resp.text)
        return viewer

    def propose(self, command, device=None, source="manual", context=""):
        device = device or self.ssh_device
        return self.client.post("/api/approvals", json={
            "device_id": device["id"], "command": command,
            "source": source, "context": context})

    def audit_actions(self):
        return [r["action"] for r in db.query(
            "SELECT action FROM audit_logs ORDER BY id")]


class TestSubmitAndApprove(ApprovalApiBase):
    def test_readonly_direct_execute_no_approval(self):
        before = db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals")["c"]
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.ssh_device["id"],
            "command": "display cpu-usage"})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "executed")
        self.assertEqual(body["classification"], "readonly")
        self.assertIsNone(body["approval_id"])
        self.assertTrue(body["output"])
        after = db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals")["c"]
        self.assertEqual(before, after)
        self.assertIn("命令执行", self.audit_actions())

    def test_change_pending_then_approve_executes(self):
        resp = self.propose("vlan 100", context="新增办公 VLAN")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "pending")
        self.assertEqual(body["classification"], "change")
        approval_id = body["approval_id"]
        self.assertEqual(body["approval"]["status"], "pending")
        self.assertEqual(body["approval"]["username"], "admin")
        self.assertEqual(body["approval"]["context"], "新增办公 VLAN")
        self.assertTrue(body["approval"]["expires_at"])

        listed = self.client.get(
            "/api/approvals", params={"status": "pending",
                                      "device_id": self.ssh_device["id"]})
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertIn(approval_id,
                      [i["id"] for i in listed.json()["items"]])
        self.assertGreaterEqual(listed.json()["pending_count"], 1)

        detail = self.client.get(f"/api/approvals/{approval_id}")
        self.assertEqual(detail.json()["command"], "vlan 100")

        approved = self.client.post(f"/api/approvals/{approval_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.text)
        result = approved.json()
        self.assertEqual(result["kind"], "executed")
        self.assertEqual(result["approval"]["status"], "executed")
        self.assertEqual(result["approval"]["approver"], "admin")
        self.assertTrue(result["approval"]["decided_at"])
        self.assertTrue(result["approval"]["executed_at"])
        self.assertIn("vlan 100", result["output"])
        row = db.query_one("SELECT * FROM command_approvals WHERE id=?",
                           (approval_id,))
        self.assertEqual(row["status"], "executed")
        self.assertIn("vlan 100", row["output"])
        for action in ("命令提案", "命令批准", "命令执行"):
            self.assertIn(action, self.audit_actions())
        # 重复批准 409
        again = self.client.post(f"/api/approvals/{approval_id}/approve")
        self.assertEqual(again.status_code, 409)

    def test_reject_flow(self):
        approval_id = self.propose("vlan 101").json()["approval_id"]
        resp = self.client.post(f"/api/approvals/{approval_id}/reject",
                                json={"reason": "窗口期不对"})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "rejected")
        self.assertEqual(body["approval"]["status"], "rejected")
        self.assertEqual(body["approval"]["reject_reason"], "窗口期不对")
        self.assertEqual(body["approval"]["approver"], "admin")
        self.assertIn("命令拒绝", self.audit_actions())
        self.assertEqual(
            self.client.post(f"/api/approvals/{approval_id}/approve")
            .status_code, 409)
        self.assertEqual(
            self.client.post(f"/api/approvals/{approval_id}/reject",
                             json={}).status_code, 409)

    def test_dangerous_blocked_no_approval(self):
        before = db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals")["c"]
        for path in ("/api/approvals", "/api/workbench/exec"):
            resp = self.client.post(path, json={
                "device_id": self.ssh_device["id"],
                "command": "delete startup.cfg"})
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertEqual(body["kind"], "blocked")
            self.assertEqual(body["classification"], "dangerous")
            self.assertIsNone(body["approval_id"])
            self.assertIn("灾难级", body["reason"])
        after = db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals")["c"]
        self.assertEqual(before, after)
        self.assertIn("命令拦截", self.audit_actions())

    def test_console_device_change_approve(self):
        resp = self.propose("vlan 200", device=self.console_device)
        self.assertEqual(resp.json()["kind"], "pending")
        approval_id = resp.json()["approval_id"]
        approved = self.client.post(f"/api/approvals/{approval_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.text)
        self.assertEqual(approved.json()["approval"]["status"], "executed")

    def test_validation_errors(self):
        self.assertEqual(self.propose("").status_code, 400)
        self.assertEqual(self.client.post("/api/approvals", json={
            "device_id": 999999, "command": "vlan 1"}).status_code, 404)
        self.assertEqual(self.client.post("/api/approvals", json={
            "device_id": self.ssh_device["id"], "command": "vlan 1",
            "source": "hacker"}).status_code, 400)
        self.assertEqual(self.client.get("/api/approvals/999999")
                         .status_code, 404)
        self.assertEqual(self.client.get(
            "/api/approvals", params={"status": "bogus"}).status_code, 400)


class TestPermissionsAndExpiry(ApprovalApiBase):
    def test_readonly_role_limits(self):
        viewer = self.viewer_client()
        # 只读命令可直接执行
        resp = viewer.post("/api/workbench/exec", json={
            "device_id": self.ssh_device["id"],
            "command": "display cpu-usage"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["kind"], "executed")
        # 变更提案 403
        resp = viewer.post("/api/approvals", json={
            "device_id": self.ssh_device["id"], "command": "vlan 300"})
        self.assertEqual(resp.status_code, 403, resp.text)
        # 队列可看，批准/拒绝 403
        approval_id = self.propose("vlan 301").json()["approval_id"]
        self.assertEqual(viewer.get("/api/approvals").status_code, 200)
        self.assertEqual(
            viewer.post(f"/api/approvals/{approval_id}/approve")
            .status_code, 403)
        self.assertEqual(
            viewer.post(f"/api/approvals/{approval_id}/reject", json={})
            .status_code, 403)
        self.client.post(f"/api/approvals/{approval_id}/reject", json={})

    def test_expired_cannot_approve(self):
        approval_id = self.propose("vlan 400").json()["approval_id"]
        db.execute("UPDATE command_approvals SET expires_at='2000-01-01 00:00:00'"
                   " WHERE id=?", (approval_id,))
        detail = self.client.get(f"/api/approvals/{approval_id}")
        self.assertEqual(detail.json()["status"], "expired")
        resp = self.client.post(f"/api/approvals/{approval_id}/approve")
        self.assertEqual(resp.status_code, 409)
        listed = self.client.get("/api/approvals",
                                 params={"status": "pending"})
        self.assertNotIn(approval_id,
                         [i["id"] for i in listed.json()["items"]])
        self.assertIn("审批过期", self.audit_actions())


class TestWorkbenchStatus(ApprovalApiBase):
    def test_device_status_without_and_with_inspection(self):
        device_id = self.ssh_device["id"]
        resp = self.client.get(f"/api/workbench/device-status/{device_id}")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["device_id"], device_id)
        self.assertEqual(body["name"], self.ssh_device["name"])
        self.assertEqual(body["connection_type"], "ssh")
        self.assertIn("online_status", body)
        self.assertIsNone(body["cpu_percent"])       # 无巡检如实为空
        self.assertIsNone(body["latest_inspection"])
        self.assertIsInstance(body["pending_approvals"], int)

        inspection_id = db.execute(
            "INSERT INTO inspections(started_at, finished_at, status,"
            " summary_json) VALUES (?, ?, 'done', '{}')",
            (db.now_iso(), db.now_iso()))
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id,"
            " device_name, status, data_json, raw_json, anomalies_json)"
            " VALUES (?, ?, ?, 'warn', ?, '{}', ?)",
            (inspection_id, device_id, self.ssh_device["name"],
             db.dumps({"cpu_percent": 87.0, "memory_percent": 62.0}),
             db.dumps([{"level": "warn", "category": "CPU",
                        "message": "CPU 高"}])))
        approval_id = self.propose("vlan 500").json()["approval_id"]
        body = self.client.get(
            f"/api/workbench/device-status/{device_id}").json()
        self.assertEqual(body["cpu_percent"], 87.0)
        self.assertEqual(body["memory_percent"], 62.0)
        self.assertEqual(body["anomaly_count"], 1)
        self.assertEqual(body["latest_inspection"]["inspection_id"],
                         inspection_id)
        self.assertGreaterEqual(body["pending_approvals"], 1)
        self.client.post(f"/api/approvals/{approval_id}/reject", json={})
        db.execute("DELETE FROM inspection_results WHERE inspection_id=?",
                   (inspection_id,))
        db.execute("DELETE FROM inspections WHERE id=?", (inspection_id,))

    def test_device_status_404(self):
        self.assertEqual(
            self.client.get("/api/workbench/device-status/999999")
            .status_code, 404)


class TestAgentPropose(ApprovalApiBase):
    def ctx(self, role="admin"):
        return {"username": "admin" if role == "admin" else "viewer",
                "role": role, "fernet_key": Fernet.generate_key()}

    def test_tool_change_creates_pending(self):
        raw = agent.tool_propose_command(self.ctx(), {
            "device_id": self.ssh_device["id"], "command": "vlan 600",
            "reason": "业务扩容"})
        result = json.loads(raw)
        self.assertEqual(result["kind"], "pending")
        self.assertTrue(result["approval_id"])
        self.assertIn("已提交审批，等待管理员批准", result["message"])
        row = db.query_one("SELECT * FROM command_approvals WHERE id=?",
                           (result["approval_id"],))
        self.assertEqual(row["source"], "agent")
        self.assertEqual(row["context"], "业务扩容")
        self.assertEqual(row["status"], "pending")
        self.client.post(
            f"/api/approvals/{result['approval_id']}/reject", json={})

    def test_tool_readonly_executes_and_dangerous_blocked(self):
        result = json.loads(agent.tool_propose_command(self.ctx(), {
            "device_id": self.ssh_device["id"],
            "command": "display cpu-usage", "reason": "查 CPU"}))
        self.assertEqual(result["kind"], "executed")
        self.assertTrue(result["output"])
        result = json.loads(agent.tool_propose_command(self.ctx(), {
            "device_id": self.ssh_device["id"], "command": "format flash:",
            "reason": "格式化"}))
        self.assertEqual(result["kind"], "blocked")
        self.assertIsNone(result["approval_id"])

    def test_tool_readonly_role_forbidden(self):
        result = json.loads(agent.tool_propose_command(
            self.ctx(role="readonly"), {
                "device_id": self.ssh_device["id"], "command": "vlan 601",
                "reason": "试探"}))
        self.assertEqual(result["kind"], "forbidden")
        self.assertIsNone(result["approval_id"])

    def test_run_agent_tool_calls_detail(self):
        device_id = self.ssh_device["id"]
        responses = [
            {"content": "", "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "propose_command", "arguments": json.dumps({
                    "device_id": device_id, "command": "vlan 700",
                    "reason": "扩容"}, ensure_ascii=False)}}]},
            {"content": "已提交审批，等待管理员批准。", "tool_calls": []},
        ]
        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "ollama"}), \
                mock.patch.object(agent.llm, "check_available",
                                  return_value=(True, "")), \
                mock.patch.object(agent.llm, "chat_completion",
                                  side_effect=responses):
            result = agent.run_agent(self.ctx(), [], "给核心交换机加 vlan 700")
        self.assertTrue(result["llm_available"])
        self.assertIn("已提交审批", result["reply"])
        self.assertEqual(len(result["tool_calls"]), 1)
        call = result["tool_calls"][0]
        self.assertEqual(call["tool"], "propose_command")   # 旧字段兼容
        self.assertEqual(call["name"], "propose_command")
        self.assertEqual(call["status"], "pending")
        self.assertTrue(call["approval_id"])
        self.assertEqual(call["args"]["command"], "vlan 700")
        self.assertTrue(call["output_summary"])
        self.assertEqual(result["tool_trace"], result["tool_calls"])
        self.client.post(f"/api/approvals/{call['approval_id']}/reject",
                         json={})


if __name__ == "__main__":
    unittest.main()
