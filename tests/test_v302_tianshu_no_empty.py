"""v3.0.2 回归：改名「天枢智能运维」+ 对话永不空气泡。

用户口径：他说什么，Agent 要拿出方案来改，而不是显示模型
没有回答。各路径（空回复耗尽/模型报错/工具异常/护栏拒绝/
轮次耗尽/仅标点回复）最终落到结论、提案、一个阻塞问题或
结构化收尾（已查到/还没确认/可执行方案）。
运行：python -m unittest tests.test_v302_tianshu_no_empty -v
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v302-"))

import app  # noqa: E402
from app import agent, llm  # noqa: E402
from tests.test_v250_llm_first import LlmFirstBase, tool_call  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
EMPTY = {"content": "", "tool_calls": [], "finish_reason": "stop",
         "reasoning_content": "", "usage": {}}
AIR = ("模型未返回内容", "没有回答", "（模型未返回")


def assert_no_air(test, reply):
    test.assertTrue(reply.strip(), "回复为空气泡")
    for token in AIR:
        test.assertNotIn(token, reply)


class TestRename(unittest.TestCase):
    def test_version_and_ui_name(self):
        self.assertEqual(app.__version__, "3.0.3")
        self.assertIn("<title>天枢智能运维</title>", HTML)
        self.assertIn("天枢智能运维 Tianshu Ops", HTML)
        self.assertIn('id="about-version">v3.0.3<', HTML)
        self.assertNotIn("网络智能运维助手", HTML)

    def test_docs_and_alerts_name(self):
        for rel in ("README.md", "docs/DEPLOY.md", "docs/ARCHITECTURE.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("天枢智能运维", text, rel)
            for line in text.splitlines():
                if "NetOps Lite" in line:
                    self.assertIn("原 NetOps Lite", line, (rel, line))
        alerts = (ROOT / "app" / "alerts.py").read_text(encoding="utf-8")
        self.assertIn("【天枢告警", alerts)
        self.assertNotIn("NetOps", alerts)
        main = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn('title="天枢智能运维 Tianshu Ops"', main)
        self.assertIn("tianshu-platform-logs.json", main)
        self.assertNotIn("netops-backup-", main)

    def test_frontend_fallback_is_structured(self):
        self.assertNotIn("模型未返回内容", HTML)
        self.assertIn("可执行方案", HTML)


class NoEmptyBase(LlmFirstBase):
    def run_script(self, script, message):
        """script 元素可为 dict 响应或异常实例。"""
        calls = []

        def fake(config, messages, tools):
            calls.append(messages)
            item = script.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "custom",
                                             "model": "fake-flash",
                                             "channel_name": "默认通道"}), \
                mock.patch.object(agent.llm, "check_available",
                                  return_value=(True, "")), \
                mock.patch.object(agent.llm, "chat_completion",
                                  side_effect=fake):
            return agent.run_agent(self.ctx(), [], message), calls


class TestNoEmptyBubble(NoEmptyBase):
    def test_empty_after_cluster_tool_structured_with_facts(self):
        script = [tool_call("list_targets", {})] + [dict(EMPTY)] * 6
        result, _ = self.run_script(script, "把四台 Spark 组起来跑大模型")
        assert_no_air(self, result["reply"])
        self.assertIn("已查到", result["reply"])
        self.assertIn("list_targets", result["reply"])
        self.assertIn("还没确认", result["reply"])
        self.assertIn("可执行方案", result["reply"])

    def test_model_error_after_tool_keeps_facts_and_plan(self):
        script = [tool_call("list_targets", {}),
                  llm.LLMError("连接超时")]
        result, _ = self.run_script(script, "集群现在什么状态")
        assert_no_air(self, result["reply"])
        self.assertIn("模型调用失败", result["reply"])
        self.assertIn("已查到", result["reply"])
        self.assertIn("可执行方案", result["reply"])

    def test_tool_exception_fed_back_model_recovers(self):
        def boom(ctx, args):
            raise RuntimeError("模拟工具崩溃")
        script = [tool_call("list_targets", {}),
                  {"content": "结论：目标清单工具异常，已改用现有画像，"
                              "方案为先只读巡检再提案。", "tool_calls": []}]
        with mock.patch.dict(agent.TOOLS_IMPL, {"list_targets": boom}):
            result, _ = self.run_script(script, "看看纳管了哪些目标")
        assert_no_air(self, result["reply"])
        self.assertIn("方案", result["reply"])
        self.assertEqual(result["tool_trace"][0]["status"], "error")

    def test_trivial_reply_continues_to_conclusion(self):
        script = [{"content": "。", "tool_calls": []},
                  {"content": "结论：方案是先配桥与巨帧，再逐阶段审批执行。",
                   "tool_calls": []}]
        result, calls = self.run_script(script, "高速交换机怎么配")
        self.assertEqual(len(calls), 2)
        self.assertIn("方案", result["reply"])

    def test_transaction_blocked_then_empty_structured(self):
        script = [tool_call("propose_transaction", {
                      "title": "格式化节点",
                      "stages": [{"title": "清盘", "target_type": "host",
                                  "target_id": 99999,
                                  "actions": [{"kind": "host_command",
                                               "command": "rm -rf /"}]}]})] \
            + [dict(EMPTY)] * 6
        result, _ = self.run_script(script, "把节点清掉重装")
        assert_no_air(self, result["reply"])
        self.assertIn("可执行方案", result["reply"])

    def test_rounds_exhausted_structured(self):
        script = [tool_call("list_targets", {}, call_id=f"c{i}")
                  for i in range(16)]
        result, _ = self.run_script(script, "一直查目标清单")
        assert_no_air(self, result["reply"])
        self.assertIn("已查到", result["reply"])
        self.assertIn("可执行方案", result["reply"])

    def test_prompt_demands_plan_by_default(self):
        self.assertIn("产出方案是默认动作", agent.SYSTEM_PROMPT)
        self.assertIn("propose_transaction", agent.SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
