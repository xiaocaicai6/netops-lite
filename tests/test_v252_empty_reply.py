"""v2.5.2 测试：模型空回复自恢复 + 计划卡移除 + 顺带三项。

真机原案（2026-12-22 复测 dot1x）：Agent 回复「（模型未返回内容）」
空气泡，下方挂固定计划模板卡，执行 4 条只读后停住无提案无结论。
运行：python -m unittest tests.test_v252_empty_reply -v
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      __import__("tempfile").mkdtemp(prefix="netops-v252-"))

from app import agent, db, llm  # noqa: E402
from tests.test_v250_llm_first import DOT1X_MSG, LlmFirstBase, tool_call  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")

EMPTY = {"content": "", "tool_calls": [], "finish_reason": "length",
         "reasoning_content": "思考了很久……", "usage": {"total_tokens": 2048}}


class TestEmptyReplyRecovery(LlmFirstBase):
    def test_empty_then_conclusion_recovers(self):
        """空 content 后自动续跑，拿到正式结论，不甩空气泡。"""
        responses = [dict(EMPTY),
                     {"content": "结论：GE0/0/5 当前未开启 dot1x。",
                      "tool_calls": []}]
        result, calls = self.run_fake_model(responses, "5口开了dot1x吗")
        self.assertEqual(len(calls), 2)
        self.assertIn("结论", result["reply"])
        self.assertNotIn("模型未返回内容", result["reply"])
        # 续跑提示回喂了平台提示
        nudge = calls[1]["messages"][-1]["content"]
        self.assertIn("没有返回任何内容", nudge)
        self.assertIn("缩短思考", nudge)  # finish_reason=length 专项提示

    def test_reasoning_only_then_proposal(self):
        """reasoning-only 空回复后续跑生成提案（dot1x 原案形态）。"""
        device_id = self.console_device["id"]
        responses = [
            tool_call("run_readonly_batch", {
                "device_id": device_id,
                "commands": ["display dot1x"]}),
            dict(EMPTY),  # 工具后空转
            tool_call("propose_command", {
                "device_id": device_id,
                "command_sequence": ["system-view",
                                     "dot1x-access-profile name test",
                                     "dot1x authentication-method eap",
                                     "quit", "return"],
                "reason": "模板 test，EAP 模式"}, call_id="call_2"),
            {"content": "结论：已提交审批，模板 test、EAP 模式。",
             "tool_calls": []},
        ]
        result, calls = self.run_fake_model(responses, DOT1X_MSG)
        self.assertEqual(len(calls), 4)
        proposals = [t for t in result["tool_calls"]
                     if t["tool"] == "propose_command"]
        self.assertEqual(len(proposals), 1)
        self.assertIn("已提交审批", result["reply"])
        # 思考过程不当结论展示
        self.assertNotIn("思考了很久", result["reply"])

    def test_continuous_empty_exhausts_with_summary(self):
        """连续空回复预算耗尽：如实汇总，不只甩一句未返回内容。"""
        responses = [dict(EMPTY) for _ in range(10)]
        result, calls = self.run_fake_model(responses, DOT1X_MSG)
        # 默认续跑 3 次：首次 + 3 次续跑 = 4 次调用后收口
        self.assertEqual(len(calls), 4)
        self.assertIn("连续多次未返回内容", result["reply"])
        self.assertNotEqual(result["reply"].strip(), "（模型未返回内容）")

    def test_empty_retries_setting_zero(self):
        """续跑次数可配为 0：一次空回复即汇总收口，仍非空气泡。"""
        db.set_setting("agent_empty_reply_retries", "0")
        try:
            responses = [dict(EMPTY) for _ in range(5)]
            result, calls = self.run_fake_model(responses, "你好")
            self.assertEqual(len(calls), 1)
            self.assertIn("未返回内容", result["reply"])
        finally:
            db.set_setting("agent_empty_reply_retries", "3")


class TestLlmResponseParsing(unittest.TestCase):
    def test_openai_reasoning_and_finish_reason_parsed(self):
        class Resp:
            status_code = 200
            text = ""

            def json(self):
                return {"choices": [{"finish_reason": "length",
                                     "message": {
                                         "content": "",
                                         "reasoning_content": "思考…",
                                         "tool_calls": []}}],
                        "usage": {"total_tokens": 2048}}

        config = {"provider": "custom", "protocol": "openai",
                  "model": "deepseek-v4.1-flash", "base_url": "http://x/v1",
                  "api_key": "k", "temperature": 0.2}
        with mock.patch.object(llm, "_http", return_value=Resp()):
            out = llm.chat_completion(config, [{"role": "user",
                                                "content": "hi"}])
        self.assertEqual(out["finish_reason"], "length")
        self.assertEqual(out["reasoning_content"], "思考…")
        self.assertEqual(out["usage"]["total_tokens"], 2048)

    def test_anthropic_thinking_block_parsed(self):
        out = llm.parse_anthropic_response({
            "stop_reason": "max_tokens", "usage": {"output_tokens": 10},
            "content": [{"type": "thinking", "thinking": "想…"},
                        {"type": "text", "text": ""}]})
        self.assertEqual(out["finish_reason"], "max_tokens")
        self.assertEqual(out["reasoning_content"], "想…")


class TestFrontendAndParsing(unittest.TestCase):
    def test_plan_card_not_rendered(self):
        append = HTML.split("function appendChat")[1].split("\nfunction ")[0]
        self.assertNotIn("agent-plan", append)
        self.assertNotIn("复用画像/经验", append)

    def test_kb_no_result_neutral_style(self):
        # plainSummary 仅真错误状态套红色类，正常无结果走 muted
        self.assertIn("activity-error-reason' : 'muted'", HTML)

    def test_config_key_fields_trustworthy(self):
        # 片段/截断：数量未知而非假 0
        frag = "\n".join(f"! line {i}" for i in range(25))
        fields = agent._config_key_fields(frag)
        self.assertIsNone(fields["vlan_count"])
        self.assertIsNone(fields["interface_config_count"])
        self.assertIn("未知", fields["parse_note"])
        # 华为 vlan batch 展开 + 接口计数
        full = ("sysname XLY-24P\nvlan batch 10 100\n"
                "vlan 200\n description x\n"
                + "".join(f"interface GigabitEthernet0/0/{i}\n"
                          " port link-type access\n" for i in range(1, 25)))
        fields = agent._config_key_fields(full)
        self.assertEqual(fields["vlan_count"], 3)
        self.assertEqual(fields["interface_config_count"], 24)
        self.assertEqual(fields["sysname"], "XLY-24P")


if __name__ == "__main__":
    unittest.main()
