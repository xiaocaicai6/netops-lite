"""v2.1.0 真机反馈回归：华为 S5700 批量端口划 VLAN 全流程。

夹具来自用户截图与原话：
1. 审批单 #13 被事前拦截：「序列中的接口 GigabitEthernet0/0/1 与
   目标接口 GigabitEthernet0/0/1~GigabitEthernet0/0/24 不一致」——
   范围目标 vs 序列内单个接口是包含关系，绝不能拦；98 行逐口展开
   应合并为端口组短序列。
2. Agent 只读命令连环失败只显示「失败」不给原因（含 ^ 锚点管道、
   串口被终端占用）。
3. 审批执行完没完成不知道：要有进度与完成汇总。
4. 退出登录单独占导航大功能位。
运行：python -m unittest tests.test_v210_regression -v
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v210-"))

from app import agent, approvals, command_policy, db  # noqa: E402
from tests.test_approvals import ApprovalApiBase  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
RANGE = "GigabitEthernet0/0/1~GigabitEthernet0/0/24"


def expanded_batch():
    seq = []
    for i in range(1, 25):
        seq += [f"interface GigabitEthernet0/0/{i}",
                "port link-type access", "port default vlan 100", "quit"]
    return seq


class TestInterfaceRangePolicy(unittest.TestCase):
    def test_parse_range_forms(self):
        for text in (RANGE, "GigabitEthernet0/0/1~24",
                     "GigabitEthernet0/0/1 to GigabitEthernet0/0/24",
                     "GigabitEthernet0/0/1-24", "GE0/0/1~GE0/0/24"):
            parsed = command_policy.parse_interface_target(text)
            self.assertIsNotNone(parsed, text)
            self.assertEqual(parsed["count"], 24, text)
        listed = command_policy.parse_interface_target(
            "GigabitEthernet0/0/1,3,5")
        # 列表中的裸数字不是完整接口名，应拒绝而不是编造
        self.assertIsNone(listed)
        listed = command_policy.parse_interface_target(
            "GigabitEthernet0/0/1,GigabitEthernet0/0/3")
        self.assertEqual(listed["count"], 2)

    def test_containment_not_intercepted(self):
        # 截图原案：目标是范围、序列里是单个接口 -> 包含关系，不拦
        self.assertTrue(command_policy.interface_in_target(
            "GigabitEthernet0/0/2", RANGE))
        normalized = command_policy.normalize_sequence(
            expanded_batch(), vendor="huawei", target_interface=RANGE)
        self.assertTrue(normalized["ok"], normalized.get("reason"))
        self.assertFalse(any("不一致" in w for w in normalized["warnings"]))
        # 范围外接口只提醒不硬拦，仍可建单审批
        outside = command_policy.normalize_sequence(
            ["interface GigabitEthernet0/0/25", "port link-type access",
             "quit"], vendor="huawei", target_interface=RANGE)
        self.assertTrue(outside["ok"])
        self.assertTrue(any("不在" in w and "批准前请确认" in w
                            for w in outside["warnings"]))

    def test_expanded_batch_compressed_to_port_group(self):
        normalized = command_policy.normalize_sequence(
            expanded_batch(), vendor="huawei", target_interface=RANGE)
        commands = [i["command"] for i in normalized["items"]]
        self.assertEqual(commands, [
            "system-view",
            "port-group group-member GigabitEthernet0/0/1 to "
            "GigabitEthernet0/0/24",
            "port link-type access", "port default vlan 100",
            "quit", "return"])
        self.assertEqual(normalized["impact"]["interface_count"], 24)
        self.assertIn("影响 24 个接口", normalized["impact"]["summary"])
        self.assertIn("display vlan 100",
                      normalized["verification_commands"])
        rollback = [i["command"] for i in normalized["rollback_sequence"]]
        self.assertTrue(any("port-group group-member" in c for c in rollback))

    def test_bare_change_with_range_target(self):
        normalized = command_policy.normalize_sequence(
            ["port link-type access", "port default vlan 100"],
            vendor="huawei", target_interface=RANGE)
        self.assertTrue(normalized["ok"])
        commands = [i["command"] for i in normalized["items"]]
        self.assertIn("port-group group-member GigabitEthernet0/0/1 to "
                      "GigabitEthernet0/0/24", commands)

    def test_vendor_range_syntax(self):
        cases = {
            "huawei": "port-group group-member GigabitEthernet0/0/1 to "
                      "GigabitEthernet0/0/24",
            "h3c": "interface range GigabitEthernet0/0/1 to "
                   "GigabitEthernet0/0/24",
            "cisco": "interface range GigabitEthernet0/0/1-24",
            "ruijie": "interface range GigabitEthernet0/0/1-24",
        }
        for vendor, nav in cases.items():
            body = (["switchport mode access", "switchport access vlan 100"]
                    if vendor in ("cisco", "ruijie")
                    else ["port link-type access", "port default vlan 100"])
            normalized = command_policy.normalize_sequence(
                body, vendor=vendor, target_interface=RANGE)
            self.assertTrue(normalized["ok"], (vendor, normalized))
            self.assertIn(nav, [i["command"] for i in normalized["items"]],
                          vendor)


class TestReadonlyFallback(unittest.TestCase):
    def test_anchor_pattern_local_filter(self):
        calls = []

        def run(cmd):
            calls.append(cmd)
            return ("interface GigabitEthernet0/0/1\n port link-type access\n"
                    "interface GigabitEthernet0/0/2\n")

        result = command_policy.run_readonly_with_fallback(
            run, "display current-configuration | include ^interface "
                 "GigabitEthernet")
        self.assertTrue(result["local_filtered"])
        self.assertEqual(calls, ["display current-configuration"])
        self.assertIn("GigabitEthernet0/0/1", result["output"])
        self.assertNotIn("port link-type", result["output"])

    def test_device_pipe_error_local_filter(self):
        def run(cmd):
            if "|" in cmd:
                return ("Error: Unrecognized command found at '^' position.")
            return "port link-type access\nport link-type trunk\nsysname SW\n"

        result = command_policy.run_readonly_with_fallback(
            run, "display current-configuration | include port link-type")
        self.assertTrue(result["local_filtered"])
        self.assertEqual(result["output"].count("port link-type"), 2)

    def test_occupancy_not_retried(self):
        calls = []

        def run(cmd):
            calls.append(cmd)
            raise RuntimeError("串口 COM4 已被占用：终端会话（始于 21:00）")

        with self.assertRaises(RuntimeError):
            command_policy.run_readonly_with_fallback(
                run, "display interface brief | include GigabitEthernet")
        self.assertEqual(len(calls), 1)  # 占用不连环重试

    def test_agent_occupancy_human_message(self):
        device = {"id": 1, "name": "s5700接入交换机", "vendor": "huawei",
                  "password_enc": ""}
        ctx = {"username": "admin", "fernet_key": None, "role": "admin"}
        fake = mock.Mock()
        fake.run_command.side_effect = RuntimeError(
            "串口 COM4 已被占用：终端会话（始于 21:00）")
        with mock.patch.object(agent, "_device_or_error", return_value=device), \
                mock.patch.object(agent, "make_transport", return_value=fake), \
                mock.patch.object(agent.db, "audit"):
            result = json.loads(agent.tool_run_readonly_command(ctx, {
                "device_id": 1,
                "command": "display interface brief | include GigabitEthernet"}))
        self.assertEqual(result["error_classification"]["category"],
                         "serial_occupied")
        self.assertIn("断开", result["guidance"])
        self.assertIn("占用", result["message"])

    def test_agent_device_error_has_reason(self):
        device = {"id": 1, "name": "s5700", "vendor": "huawei"}
        result = agent.structured_command_result(
            device, "display interface brief | include GigabitEthernet",
            "Error: Unrecognized command found at '^' position.")
        self.assertEqual(result["status"], "device_error")
        self.assertIn("设备返回错误", result["message"])


class TestBatchApprovalFlow(ApprovalApiBase):
    def test_batch_vlan_propose_approve_summary(self):
        device = self.console_device
        resp = self.client.post("/api/approvals", json={
            "device_id": device["id"], "source": "agent",
            "command_sequence": expanded_batch(),
            "target_interface": RANGE,
            "context": "批量把 GE0/0/1~24 划到 VLAN100"})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "pending", body)
        self.assertEqual(body["impact"]["interface_count"], 24)
        commands = [i["command"] for i in body["command_sequence"]]
        self.assertLessEqual(len(commands), 6, commands)
        self.assertTrue(any("port-group group-member" in c for c in commands))
        approval_id = body["approval_id"]

        resp = self.client.post(f"/api/approvals/{approval_id}/approve",
                                json={})
        self.assertEqual(resp.status_code, 200, resp.text)
        result = resp.json()
        self.assertEqual(result["kind"], "executed", result)
        summary = result["execution_summary"]
        self.assertTrue(summary["success"])
        self.assertIn("已执行完成", summary["headline"])
        self.assertEqual(summary["executed_count"], summary["total_count"])
        # 汇总落库，刷新后仍可见
        detail = self.client.get(f"/api/approvals/{approval_id}").json()
        self.assertEqual(detail["status"], "executed")
        self.assertIn("已执行完成",
                      detail["execution_summary"]["headline"])
        self.assertEqual(detail["impact"]["interface_count"], 24)

    def test_progress_callback_and_registry(self):
        seen = []
        approvals._set_progress(999001, phase="running", current=2, total=6,
                                label="执行中 2/6 行")
        self.assertEqual(approvals.execution_progress(999001)["current"], 2)
        approvals._clear_progress(999001)
        self.assertEqual(approvals.execution_progress(999001), {})

        from app.devices.transport import MockTransport
        device = {"vendor": "huawei", "mock_key": "mock_huawei_core",
                  "connection_type": "ssh", "is_mock": 1}
        try:
            transport = MockTransport(device)
        except Exception:
            self.skipTest("演示设备数据不可用")
        normalized = command_policy.normalize_sequence(
            ["port link-type access", "port default vlan 100"],
            vendor="huawei", target_interface=RANGE)
        execution = transport.execute_sequence(
            normalized["items"],
            progress_callback=lambda c, t, cmd, st: seen.append((c, t, cmd)))
        self.assertTrue(execution["success"])
        self.assertEqual(len(seen), len(normalized["items"]))
        self.assertEqual(seen[0][0], 1)


class TestAgentContextAndFrontend(unittest.TestCase):
    def test_device_context_and_prompt(self):
        text = agent.build_device_context({
            "id": 7, "name": "s5700接入交换机", "vendor": "huawei",
            "model": "S5700", "connection_type": "console",
            "serial_port": "COM4"})
        self.assertIn("S5700", text)
        self.assertIn("COM4", text)
        self.assertIn("批量", agent.SYSTEM_PROMPT)
        self.assertIn("port-group", agent.SYSTEM_PROMPT)
        self.assertIn("串口被终端占用", agent.SYSTEM_PROMPT)

    def test_logout_not_in_nav(self):
        self.assertNotIn('<div class="nav-item" onclick="doLogout()">', HTML)
        self.assertIn('class="logout-link"', HTML)
        self.assertIn("who-box", HTML)

    def test_frontend_progress_summary_impact(self):
        for marker in ("approvalProgressHtml", "approvalSummaryHtml",
                       "approvalImpactHtml", "execution_summary",
                       "setInterval(async () =>", "/api/approvals/${id}",
                       "appendChat('assistant', finalNote",
                       "toast(finalNote)"):
            self.assertIn(marker, HTML, marker)
        # 只读失败行默认展开看原因
        self.assertIn("activity-attention${isError ? ' is-error' : ''}\" open",
                      HTML)

    def test_js_syntax(self):
        scripts = re.findall(r"<script>(.*?)</script>", HTML, re.S)
        self.assertTrue(scripts)
        for script in scripts:
            with tempfile.NamedTemporaryFile(
                    "w", suffix=".js", delete=False) as fh:
                fh.write(script)
                path = fh.name
            try:
                proc = subprocess.run(["node", "--check", path],
                                      capture_output=True, text=True, encoding="utf-8", errors="replace")
            finally:
                os.unlink(path)
            self.assertEqual(proc.returncode, 0, proc.stderr[:500])


if __name__ == "__main__":
    unittest.main()
