"""v2.5.2 验收矩阵：一次做对、全面自查。

每个场景断言最终用户看到的是结论或提案，不是空气泡、不是连环
失败、不是模板卡。假模型脚本驱动，设备为演示 Console（华为形态）。
运行：python -m unittest tests.test_v252_matrix -v
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      __import__("tempfile").mkdtemp(prefix="netops-v252m-"))

from app import agent, approvals, llm  # noqa: E402
from tests.test_v250_llm_first import DOT1X_MSG, LlmFirstBase, tool_call  # noqa: E402

EMPTY = {"content": "", "tool_calls": [], "finish_reason": "length",
         "reasoning_content": "思考…", "usage": {}}


def text_reply(text):
    return {"content": text, "tool_calls": []}


class MatrixBase(LlmFirstBase):
    def assert_conclusion_or_proposal(self, result):
        reply = (result.get("reply") or "").strip()
        self.assertTrue(reply, "回复为空气泡")
        self.assertNotIn("模型未返回内容）", reply)
        self.assertNotIn("确认环境状态", reply)


class TestMatrix(MatrixBase):
    def test_pure_qa_no_tools(self):
        result, calls = self.run_fake_model(
            [text_reply("结论：EAP 是可扩展认证协议，802.1X 常用。")],
            "什么是EAP模式")
        self.assertEqual(len(calls), 1)
        self.assert_conclusion_or_proposal(result)

    def test_config_explain(self):
        result, _ = self.run_fake_model(
            [text_reply("结论：这段把 GE0/0/5 设为 access 并划入 VLAN100，"
                        "未打标流量进 VLAN100。")],
            "解释一下：interface GigabitEthernet0/0/5 port link-type "
            "access port default vlan 100 是什么意思")
        self.assert_conclusion_or_proposal(result)

    def test_troubleshoot_iterates_then_concludes(self):
        device_id = self.console_device["id"]
        responses = [
            tool_call("run_readonly_batch", {
                "device_id": device_id,
                "commands": ["display interface brief"]}),
            tool_call("run_readonly_batch", {
                "device_id": device_id,
                "commands": ["display logbuffer"]}, call_id="call_2"),
            text_reply("结论：端口 down 是对端未接线，日志无硬件告警。"),
        ]
        result, calls = self.run_fake_model(responses, "5口为什么down了")
        self.assertEqual(len(calls), 3)
        self.assert_conclusion_or_proposal(result)

    def test_dot1x_original_with_empty_reply_midway(self):
        device_id = self.console_device["id"]
        responses = [
            tool_call("run_readonly_batch", {
                "device_id": device_id, "commands": ["display dot1x"]}),
            dict(EMPTY),
            tool_call("propose_command", {
                "device_id": device_id,
                "command_sequence": [
                    "system-view", "radius-server template radiustest",
                    "radius-server authentication 172.16.0.2 1812",
                    "radius-server shared-key cipher 【待填:RADIUS共享密钥】",
                    "quit", "dot1x-access-profile name test",
                    "dot1x authentication-method eap", "quit",
                    "authentication-profile name test",
                    "dot1x-access-profile test", "quit",
                    "interface GigabitEthernet0/0/5",
                    "authentication-profile test", "quit", "return"],
                "reason": "模板test/radiustest/5口EAP，密钥占位"},
                call_id="call_2"),
            text_reply("结论：已提交审批，共享密钥占位待补。"),
        ]
        result, _ = self.run_fake_model(responses, DOT1X_MSG)
        self.assert_conclusion_or_proposal(result)
        proposals = [t for t in result["tool_calls"]
                     if t["tool"] == "propose_command"]
        self.assertEqual(proposals[0]["status"], "pending")

    def test_off_list_config(self):
        device_id = self.console_device["id"]
        responses = [
            tool_call("propose_command", {
                "device_id": device_id,
                "command_sequence": ["system-view", "dhcp enable",
                                     "dhcp snooping enable", "quit",
                                     "return"],
                "reason": "开启 DHCP Snooping 防私设服务器"}),
            text_reply("结论：已提交审批，开启 DHCP Snooping。"),
        ]
        result, _ = self.run_fake_model(responses, "把dhcp snooping打开")
        self.assert_conclusion_or_proposal(result)

    def test_pasted_config_block(self):
        # 整段配置粘贴走确定性解析提案，不依赖模型
        msg = ("interface GigabitEthernet0/0/5\n"
               " port link-type access\n"
               " port default vlan 100\n"
               "#\n")
        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "custom",
                                             "model": "fake",
                                             "channel_name": "默认通道"}):
            result = agent.run_agent(self.ctx(), [], msg)
        self.assert_conclusion_or_proposal(result)
        self.assertIn("审批", result["reply"])

    def test_batch_ports_range(self):
        device_id = self.console_device["id"]
        responses = [
            tool_call("propose_command", {
                "device_id": device_id,
                "command_sequence": ["port link-type access",
                                     "port default vlan 100"],
                "target_interface":
                    "GigabitEthernet0/0/1~GigabitEthernet0/0/24",
                "reason": "1-24口批量划VLAN100"}),
            text_reply("结论：已提交审批，1-24 口划入 VLAN100。"),
        ]
        result, _ = self.run_fake_model(responses, "1到24口划到vlan100")
        self.assert_conclusion_or_proposal(result)
        proposals = [t for t in result["tool_calls"]
                     if t["tool"] == "propose_command"]
        self.assertEqual(proposals[0]["status"], "pending")

    def test_model_only_tools_never_concludes(self):
        device_id = self.console_device["id"]
        responses = [tool_call("run_readonly_batch", {
            "device_id": device_id, "commands": ["display version"]},
            call_id=f"call_{i}") for i in range(20)]
        result, calls = self.run_fake_model(responses, "查一下设备状态")
        # 16 轮上限收口汇总，仍是结论不是空气泡
        self.assertLessEqual(len(calls), 16)
        self.assert_conclusion_or_proposal(result)

    def test_model_error_gives_switch_hint(self):
        def boom(config, messages, tools):
            raise llm.LLMError("连接超时")

        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "custom",
                                             "model": "fake",
                                             "channel_name": "默认通道"}), \
                mock.patch.object(agent.llm, "check_available",
                                  return_value=(True, "")), \
                mock.patch.object(agent.llm, "chat_completion",
                                  side_effect=boom):
            result = agent.run_agent(self.ctx(), [], "你好")
        self.assertIn("模型调用失败", result["reply"])
        self.assertIn("连接超时", result["reply"])

    def test_tool_args_malformed_json_recovers(self):
        bad = {"content": "", "tool_calls": [{
            "id": "call_bad", "type": "function",
            "function": {"name": "run_readonly_batch",
                         "arguments": "{不是JSON"}}]}
        responses = [bad, text_reply("结论：参数修正后已确认，设备正常。")]
        result, calls = self.run_fake_model(responses, "查状态")
        self.assertEqual(len(calls), 2)
        self.assert_conclusion_or_proposal(result)
        # 错误回喂了模型（第二轮 messages 含工具错误结果）
        tool_msgs = [m for m in calls[1]["messages"]
                     if m.get("role") == "tool"]
        self.assertIn("合法 JSON", tool_msgs[-1]["content"])

    def test_approval_execute_success_and_nav_tail(self):
        # 审批执行成功 + 导航尾行 return 不判失败（v2.4 口径回归）
        device_id = self.console_device["id"]
        sub = approvals.submit_command(
            device_id, "", source="manual", context="矩阵",
            username="admin", role="admin",
            command_sequence=["system-view", "vlan 100", "quit", "return"])
        self.assertEqual(sub["kind"], "pending")
        outcome = approvals.approve(
            sub["approval_id"], username="admin",
            fernet_key=self.ctx()["fernet_key"])
        self.assertEqual(outcome["kind"], "executed")

    def test_placeholder_approval_blocked(self):
        device_id = self.console_device["id"]
        sub = approvals.submit_command(
            device_id, "", source="manual", context="矩阵",
            username="admin", role="admin",
            command_sequence=["system-view",
                              "radius-server template radiustest",
                              "radius-server shared-key cipher "
                              "【待填:RADIUS共享密钥】", "quit", "return"])
        self.assertEqual(sub["kind"], "pending")
        with self.assertRaises(approvals.ApprovalError):
            approvals.approve(sub["approval_id"], username="admin",
                              fernet_key=self.ctx()["fernet_key"])


if __name__ == "__main__":
    unittest.main()
