"""v2.5.0 测试：LLM-first 意图理解 + 平台护栏/预算兜底。

用户纠正口径：不建任务配方库、不做参数抽取硬路径；意图理解与配置
生成归接入的大模型，平台提供设备上下文、只读/提案工具、安全分级与
审批、视图校验、错误分类回喂、经验记忆与任务预算兜底。
真机原案（2026-12-22 09:52 dot1x）用假模型脚本验证流程：
模型一次理解 → 少量确认 → 直接提案；清单外需求同样走通用路径。
运行：python -m unittest tests.test_v250_llm_first -v
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v250-"))

from cryptography.fernet import Fernet  # noqa: E402

from app import adaptive, agent, approvals, db, topology  # noqa: E402
from app.devices.command_errors import classify_device_error  # noqa: E402
from tests.test_approvals import ApprovalApiBase  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")

DOT1X_MSG = ("开启dot1x，模板命名为test，freeip设置为172.16.0.2 和 "
             "172.16.0.3，这两个IP是radius服务器IP，radius服务器名称"
             "命名为radiustest，5口开启dot1x，并且为eap模式")

DOT1X_SEQUENCE = [
    "system-view",
    "radius-server template radiustest",
    "radius-server authentication 172.16.0.2 1812",
    "radius-server authentication 172.16.0.3 1812",
    "radius-server accounting 172.16.0.2 1813",
    "radius-server accounting 172.16.0.3 1813",
    "radius-server shared-key cipher 【待填:RADIUS共享密钥】",
    "quit", "aaa",
    "authentication-scheme test", "authentication-mode radius", "quit",
    "accounting-scheme test", "accounting-mode radius", "quit",
    "domain test", "authentication-scheme test",
    "accounting-scheme test", "radius-server radiustest", "quit", "quit",
    "dot1x-access-profile name test",
    "dot1x authentication-method eap", "quit",
    "free-rule-template name test",
    "free-rule 1 destination ip 172.16.0.2 mask 255.255.255.255",
    "free-rule 2 destination ip 172.16.0.3 mask 255.255.255.255",
    "quit",
    "authentication-profile name test",
    "dot1x-access-profile test", "free-rule-template test",
    "access-domain test force", "quit",
    "interface GigabitEthernet0/0/5", "authentication-profile test",
    "quit", "return",
]


def tool_call(name, args, call_id="call_1"):
    return {"content": "", "tool_calls": [{
        "id": call_id, "type": "function",
        "function": {"name": name,
                     "arguments": json.dumps(args, ensure_ascii=False)}}]}


class LlmFirstBase(ApprovalApiBase):
    def ctx(self, role="admin"):
        # 华为 Console 演示设备（与真机 S5700 同厂商形态）
        return {"username": "admin", "role": role,
                "fernet_key": Fernet.generate_key(),
                "device_id": self.console_device["id"]}

    def run_fake_model(self, responses, message):
        calls = []

        def fake(config, messages, tools):
            calls.append({"messages": list(messages), "tools": tools})
            return responses.pop(0)

        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "custom",
                                             "model": "fake-flash",
                                             "channel_name": "默认通道"}), \
                mock.patch.object(agent.llm, "check_available",
                                  return_value=(True, "")), \
                mock.patch.object(agent.llm, "chat_completion",
                                  side_effect=fake):
            result = agent.run_agent(self.ctx(), [], message)
        return result, calls


class TestDot1xOriginalCase(LlmFirstBase):
    def test_model_understands_and_proposes_without_exploration_loop(self):
        """dot1x 原案：模型少量确认后直接提案，平台不强制探索批次。"""
        device_id = self.console_device["id"]
        responses = [
            tool_call("run_readonly_batch", {
                "device_id": device_id,
                "commands": ["display dot1x",
                             "display interface GigabitEthernet0/0/5"]}),
            tool_call("propose_command", {
                "device_id": device_id,
                "command_sequence": DOT1X_SEQUENCE,
                "target_interface": "GigabitEthernet0/0/5",
                "verification_commands": [
                    "display dot1x interface GigabitEthernet0/0/5"],
                "reason": "模板=test；RADIUS模板=radiustest，服务器"
                          "172.16.0.2/172.16.0.3；free-ip 同址放行；"
                          "GE0/0/5 绑定 EAP；共享密钥未给，占位待填"},
                call_id="call_2"),
            {"content": "结论：已提交审批。模板 test、RADIUS radiustest"
                        "（172.16.0.2/0.3）、GE0/0/5 EAP；共享密钥占位，"
                        "批准前须补齐。", "tool_calls": []},
        ]
        result, calls = self.run_fake_model(responses, DOT1X_MSG)
        # 3 次模型调用收敛（真机原案 6 次调用 22 条探测无提案）
        self.assertEqual(len(calls), 3)
        proposals = [t for t in result["tool_calls"]
                     if t["tool"] == "propose_command"]
        self.assertEqual(len(proposals), 1)
        self.assertEqual(proposals[0]["status"], "pending")
        approval = approvals.get_approval(proposals[0]["approval_id"])
        commands = [i["command"] for i in approval["command_sequence"]]
        for expected in ("radius-server template radiustest",
                         "radius-server authentication 172.16.0.2 1812",
                         "authentication-profile name test",
                         "free-rule 1 destination ip 172.16.0.2 "
                         "mask 255.255.255.255",
                         "interface GigabitEthernet0/0/5",
                         "authentication-profile test"):
            self.assertIn(expected, commands)
        # 视图校验护栏：序列未被自动导航拆乱（无多余 return/system-view 插入）
        self.assertEqual(commands, DOT1X_SEQUENCE)
        self.assertEqual(result["plan"]["budget"]["explore_used"], 1)
        self.assertTrue(result["plan"]["budget"]["proposed"])
        # 占位护栏：含【待填】批准被拦截，不下发字面量
        with self.assertRaises(approvals.ApprovalError) as cm:
            approvals.approve(proposals[0]["approval_id"],
                              username="admin",
                              fernet_key=Fernet.generate_key())
        self.assertEqual(cm.exception.status, 409)
        self.assertIn("待填", cm.exception.detail)
        self.client.post(
            f"/api/approvals/{proposals[0]['approval_id']}/reject", json={})

    def test_prompt_is_generic_not_recipe_list(self):
        self.assertIn("不依赖预设任务清单", agent.SYSTEM_PROMPT)
        self.assertIn("口语化中文指令", agent.SYSTEM_PROMPT)
        self.assertIn("参数齐全直接提案", agent.SYSTEM_PROMPT)
        self.assertNotIn("配置形态参考", agent.SYSTEM_PROMPT)
        self.assertFalse((ROOT / "app" / "recipes.py").exists())


class TestOffListDemand(LlmFirstBase):
    def test_unlisted_demand_uses_generic_path(self):
        """清单外需求（DHCP Snooping）同样理解→确认→提案。"""
        device_id = self.console_device["id"]
        sequence = ["system-view", "dhcp enable", "dhcp snooping enable",
                    "interface GigabitEthernet0/0/24",
                    "dhcp snooping trusted", "quit", "return"]
        responses = [
            tool_call("run_readonly_batch", {
                "device_id": device_id,
                "commands": ["display dhcp snooping"]}),
            tool_call("propose_command", {
                "device_id": device_id, "command_sequence": sequence,
                "target_interface": "GigabitEthernet0/0/24",
                "verification_commands": ["display dhcp snooping"],
                "reason": "开启 DHCP Snooping，24 口上联设为信任口"},
                call_id="call_2"),
            {"content": "结论：已提交审批，DHCP Snooping 开启、"
                        "GE0/0/24 为信任口。", "tool_calls": []},
        ]
        result, calls = self.run_fake_model(
            responses, "把交换机做成DHCP snooping，上联24口信任，"
                       "其他口防私接小路由")
        self.assertEqual(len(calls), 3)
        proposals = [t for t in result["tool_calls"]
                     if t["tool"] == "propose_command"]
        self.assertEqual(proposals[0]["status"], "pending")
        self.client.post(
            f"/api/approvals/{proposals[0]['approval_id']}/reject", json={})


class TestConvergenceBackstop(LlmFirstBase):
    def test_explore_budget_forces_propose_or_ask(self):
        """模型连续无效探索时平台回喂事实并收窄工具，要求提案/提问。"""
        db.set_setting("agent_explore_batches", "2")
        db.set_setting("agent_task_budget_sec", "600")
        device_id = self.console_device["id"]
        batch = lambda cid: tool_call("run_readonly_batch", {  # noqa: E731
            "device_id": device_id, "commands": ["display version"]}, cid)
        responses = [
            batch("c1"), batch("c2"),
            tool_call("propose_command", {
                "device_id": device_id,
                "command_sequence": ["system-view", "vlan 888", "quit",
                                     "return"],
                "reason": "收敛后提案"}, call_id="c3"),
            {"content": "结论：已提交审批。", "tool_calls": []},
        ]
        result, calls = self.run_fake_model(responses, "配置一个新VLAN 888")
        # 第 3 次调用工具被收窄为仅 propose_command，且带收敛提示
        third_tools = [t["function"]["name"] for t in calls[2]["tools"]]
        self.assertEqual(third_tools, ["propose_command",
                                       "propose_transaction"])  # v3.0 收窄含事务提案
        self.assertTrue(any("收敛提示" in str(m.get("content"))
                            for m in calls[2]["messages"]))
        proposals = [t for t in result["tool_calls"]
                     if t["tool"] == "propose_command"]
        self.assertEqual(proposals[0]["status"], "pending")
        self.client.post(
            f"/api/approvals/{proposals[0]['approval_id']}/reject", json={})


class TestClassificationAndExperience(unittest.TestCase):
    def test_display_dot1x_substantive_output_is_success(self):
        output = ("Max users: 1024\nCurrent users: 0\n"
                  "Global default domain is default\n"
                  "Quiet function is Enabled\n"
                  "Mc-trigger port-up-send is Disabled\n"
                  "dot1x URL: Not configed.\n")
        result = classify_device_error(output, command="display dot1x",
                                       vendor="huawei")
        self.assertEqual(result["category"], "none")

    def test_lldp_not_enabled_still_feature_disabled(self):
        result = classify_device_error(
            "Info: Global LLDP is not enabled.",
            command="display lldp neighbor brief", vendor="huawei")
        self.assertEqual(result["category"], "feature_disabled")

    def test_signature_preserves_command_word_digits(self):
        self.assertIn("dot1x", adaptive._normalize_pattern("display dot1x"))
        self.assertIn("vlan100",
                      adaptive._normalize_pattern("display vlan100"))
        self.assertEqual(
            adaptive._normalize_pattern(
                "display interface GigabitEthernet0/0/5"),
            "display interface GigabitEthernet#")
        self.assertEqual(
            adaptive.command_signature("display dot1x interface "
                                       "GigabitEthernet0/0/5"),
            adaptive.command_signature("display dot1x interface "
                                       "GigabitEthernet0/0/9"))

    def test_routine_display_success_not_recorded(self):
        device = {"id": 9902, "name": "模拟", "vendor": "huawei"}
        db.init_db()
        db.execute("DELETE FROM agent_experience WHERE device_id=9902")
        result = adaptive.execute_readonly_adaptive(
            device, "display dot1x",
            lambda cmd: "Max users: 1024\nCurrent users: 0\n"
                        "Quiet function is Enabled\n"
                        "Mc-trigger port-up-send is Disabled\n")
        self.assertFalse(result["exhausted"])
        rows = db.query("SELECT * FROM agent_experience WHERE device_id=9902")
        self.assertEqual(rows, [])

    def test_unknown_view_syntax_heals_once_not_burn_budget(self):
        device = {"id": 9903, "name": "模拟", "vendor": "huawei"}
        db.init_db()
        db.execute("DELETE FROM agent_experience WHERE device_id=9903")
        calls = []

        def runner(cmd):
            calls.append(cmd)
            return "Error: Unrecognized command found at '^' position."

        result = adaptive.execute_readonly_adaptive(
            device, "display dot1x-access-profile name test", runner)
        self.assertTrue(result["exhausted"])
        # 原命令 + 至多 1 次换路，不连环试同类写法烧满预算 4
        self.assertLessEqual(len(calls), 2)


class TestTopologyLogDedup(unittest.TestCase):
    def test_same_cause_logged_once_recovery_logged(self):
        db.init_db()
        db.set_setting("topology_log_state", "{}")
        self.assertTrue(topology._log_state_changed("k", "lldp_off"))
        self.assertFalse(topology._log_state_changed("k", "lldp_off"))
        self.assertFalse(topology._log_state_changed("k", "lldp_off"))
        self.assertTrue(topology._log_state_changed("k", "other_error"))
        self.assertTrue(topology._log_state_changed("k", ""))
        self.assertFalse(topology._log_state_changed("k", ""))


class TestSettingsBudgetFields(unittest.TestCase):
    def test_budget_settings_in_ui_and_defaults(self):
        self.assertIn("set-agent-explore-batches", HTML)
        self.assertIn("set-agent-task-budget-sec", HTML)
        db.init_db()
        settings = db.get_settings()
        self.assertIn("agent_explore_batches", settings)
        self.assertIn("agent_task_budget_sec", settings)


if __name__ == "__main__":
    unittest.main()


class TestThinHarnessModes(LlmFirstBase):
    """薄 harness：问答/理解/排障/执行自然融合，工具不强制、轮次充足。"""

    def test_pure_qa_no_tools_forced(self):
        responses = [{"content": "结论：EAP 中继是交换机透传 EAPOL 报文"
                                 "给 RADIUS 服务器完成认证，交换机不终结"
                                 "EAP 会话。", "tool_calls": []}]
        result, calls = self.run_fake_model(
            responses, "dot1x的EAP中继和终结有什么区别？")
        self.assertEqual(len(calls), 1)
        self.assertEqual(result["tool_calls"], [])
        self.assertIn("EAP 中继", result["reply"])
        # 上下文完整：系统提示含设备上下文与通用原则，无计划模板步骤
        system = calls[0]["messages"][0]["content"]
        self.assertIn("运维专家", system)  # v3.0 角色扩至算力基础设施
        self.assertNotIn("执行计划", system)
        self.assertNotIn("步骤：", system)

    def test_config_explanation_mode(self):
        responses = [{"content": "结论：这段是把 GE0/0/5 绑到认证模板 "
                                 "test，未认证终端先走 free-rule 放行地址。",
                      "tool_calls": []}]
        result, calls = self.run_fake_model(
            responses,
            "解释一下这段配置：interface GigabitEthernet0/0/5\n"
            " authentication-profile test")
        self.assertEqual(result["tool_calls"], [])
        self.assertIn("认证模板", result["reply"])

    def test_troubleshooting_many_rounds_not_cut(self):
        """排障假设-验证迭代轮次给足：8 批只读后给结论不被平台接管。"""
        device_id = self.console_device["id"]
        responses = [
            tool_call("run_readonly_batch", {
                "device_id": device_id, "commands": ["display version"]},
                call_id=f"c{i}")
            for i in range(8)
        ] + [{"content": "结论：故障定位为上联口光衰过大。", "tool_calls": []}]
        result, calls = self.run_fake_model(
            responses, "5口终端频繁掉线，帮我排查")
        self.assertEqual(len(calls), 9)
        self.assertIn("光衰", result["reply"])
        # 工具全程可用，未被收窄（排障非变更意图不触发收敛接管）
        for call in calls:
            names = [t["function"]["name"] for t in call["tools"]]
            self.assertIn("run_readonly_batch", names)
            self.assertIn("propose_command", names)
