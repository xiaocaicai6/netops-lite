"""v2.3.1 真机日志回归：执行成功却报错（审批单 #14/#15/#16/#17）。

夹具来自用户上传的平台日志 2026-12-21 23:09-23:15：
1. #14 序列前 5 行全成功（配置已生效），quit 后提示符落在接口视图
   [XLY-24P-GigabitEthernet0/0/17]，尾行 return 被视图预检拒绝，
   整单判失败、目标未达成、自动生成回退单 #16、经验记 failure。
2. 回退单 #16「undo port default vlan 100」语法错误（Too many
   parameters），华为正确形态不带 VLAN 号。
3. #15 目标判定数「提到 VLAN 100 的行数=2」判未达成并生成修正
   提案 #17；成员清单折行时行数与接口数无关，证据不足≠未达成。
运行：python -m unittest tests.test_v231_regression -v
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v231-"))

from app import adaptive, approvals, command_policy, db  # noqa: E402
from app.devices.mock_syntax import judge_command  # noqa: E402
from app.devices.transport import MockTransport, reset_mock_state  # noqa: E402
from tests.test_approvals import ApprovalApiBase  # noqa: E402

GOAL_TEXT = ("帮我配置以下所示的配置：\n"
             "- GE0/0/1~GE0/0/20配置为Access口，加入VLAN100。\n"
             "- GE0/0/21~GE0/0/23配置为Access口，加入VLAN10。\n"
             "- GE0/0/24配置为Trunk口，允许VLAN 2-4094通过。")
SEQ_14 = ["system-view",
          "port-group group-member GigabitEthernet0/0/1 to "
          "GigabitEthernet0/0/20",
          "port link-type access", "port default vlan 100",
          "quit", "return"]


class TestNavigationTail(unittest.TestCase):
    def test_pure_navigation_policy(self):
        self.assertTrue(command_policy.is_pure_navigation("return"))
        self.assertTrue(command_policy.navigation_should_skip("return", "user"))
        self.assertFalse(
            command_policy.navigation_should_skip("return", "interface"))
        # 华为用户视图 quit 会登出，必须跳过
        self.assertTrue(command_policy.navigation_should_skip("quit", "user"))
        self.assertFalse(
            command_policy.navigation_should_skip("quit", "interface"))

    def test_mock_quit_lands_interface_then_return_executes(self):
        """#14 原案：quit 后落接口视图，return 按实际提示符发送。"""
        reset_mock_state()
        normalized = command_policy.normalize_sequence(
            SEQ_14, vendor="huawei")
        items = normalized["items"]
        # 模拟真机落点：quit 的 view_after 是接口视图而非系统视图
        for item in items:
            if item["command"] == "quit":
                item["view_after"] = {
                    "kind": "interface", "target": "GigabitEthernet0/0/17",
                    "label": "接口视图（GigabitEthernet0/0/17）", "prompt": ""}
        device = {"vendor": "huawei", "mock_key": "mock_huawei_core"}
        result = MockTransport(device).execute_sequence(items)
        self.assertTrue(result["success"], result)
        self.assertIsNone(result["stopped_at"])
        self.assertEqual([l["status"] for l in result["lines"]],
                         ["executed"] * 6)


class TestRollbackSyntax(unittest.TestCase):
    def test_huawei_undo_forms_without_params(self):
        normalized = command_policy.normalize_sequence(
            SEQ_14, vendor="huawei")
        rollback = [i["command"] for i in normalized["rollback_sequence"]]
        self.assertIn("undo port default vlan", rollback)
        self.assertIn("undo port link-type", rollback)
        self.assertNotIn("undo port default vlan 100", rollback)
        self.assertNotIn("undo port link-type access", rollback)

    def test_vendor_rollback_forms(self):
        cases = {
            "h3c": (["port link-mode bridge", "port access vlan 100"],
                    "GigabitEthernet0/0/1~GigabitEthernet0/0/4",
                    ["undo port access vlan", "undo port link-mode"]),
            "cisco": (["switchport mode access",
                       "switchport access vlan 100"],
                      "GigabitEthernet0/0/1~GigabitEthernet0/0/4",
                      ["no switchport access vlan", "no switchport mode"]),
            "ruijie": (["switchport mode access",
                        "switchport access vlan 100"],
                       "GigabitEthernet0/0/1~GigabitEthernet0/0/4",
                       ["no switchport access vlan", "no switchport mode"]),
        }
        for vendor, (body, target, expected) in cases.items():
            normalized = command_policy.normalize_sequence(
                body, vendor=vendor, target_interface=target)
            rollback = [i["command"]
                        for i in normalized["rollback_sequence"]]
            for command in expected:
                self.assertIn(command, rollback, (vendor, rollback))

    def test_dry_run_flags_wrong_undo_forms(self):
        self.assertEqual(
            judge_command("huawei", "undo port default vlan 100")["verdict"],
            "suspicious")
        self.assertEqual(
            judge_command("huawei", "undo port default vlan")["verdict"],
            "ok")
        self.assertEqual(
            judge_command("cisco", "no switchport access vlan 100")["verdict"],
            "suspicious")
        self.assertEqual(
            judge_command("cisco", "no switchport access vlan")["verdict"],
            "ok")


class TestGoalEvaluation(unittest.TestCase):
    def test_display_vlan_wrapped_untagged_list(self):
        """#15 原案形态：成员折行，只有 2 行提到 VLAN 号，接口有 20 个。"""
        members = [f"GE0/0/{i}" for i in range(1, 21)]
        wrapped = [" ".join(members[i:i + 4]) for i in range(0, 20, 4)]
        output = ("VID  Status  Property      MAC-LRN  Statistics  "
                  "Description\n"
                  "100  enable  default       enable   disable     "
                  "VLAN 0100\n"
                  "Tagged   Port: GE0/0/24\n"
                  "Untagged Port: " + "\n               ".join(wrapped))
        goal = adaptive.extract_goal(GOAL_TEXT)
        scoped = adaptive.scope_goal_to_sequence(goal, [
            {"command": c} for c in SEQ_14])
        result = adaptive.evaluate_goal(scoped, [{
            "command": "display vlan 100", "status": "passed",
            "output": output}], True)
        self.assertEqual(result["status"], "achieved", result)
        self.assertEqual(result["checks"][0]["actual_count"], 20)

    def test_display_port_vlan_table_and_ranges(self):
        rows = ["Port                     Link Type    PVID  "
                "Trunk VLAN List", "-" * 79]
        rows += [f"GigabitEthernet0/0/{i:<8} access       100   -"
                 for i in range(1, 21)]
        parsed = adaptive.parse_vlan_membership(
            [{"command": "display port vlan", "output": "\n".join(rows)}],
            100)
        self.assertEqual(len(parsed["interfaces"]), 20)
        ranged = adaptive.parse_vlan_membership([{
            "command": "display vlan 100",
            "output": "Untagged Port: GE0/0/1 to GE0/0/20\n"
                      "Tagged Port: GE0/0/24"}], 100)
        self.assertEqual(len(ranged["interfaces"]), 20)

    def test_insufficient_evidence_is_unknown_not_unmet(self):
        goal = adaptive.extract_goal(
            "GigabitEthernet0/0/1~GigabitEthernet0/0/20 划到 VLAN 100")
        result = adaptive.evaluate_goal(goal, [{
            "command": "display vlan 100", "status": "passed",
            "output": "VLAN 100 enable\nGE0/0/1"}], True)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("不等于未达成", result["diagnosis"])

    def test_explicit_missing_is_not_achieved(self):
        goal = adaptive.extract_goal(
            "GigabitEthernet0/0/1~GigabitEthernet0/0/20 划到 VLAN 100")
        result = adaptive.evaluate_goal(goal, [{
            "command": "display vlan 100", "status": "passed",
            "output": "Untagged Port: GE0/0/1 GE0/0/2\n"
                      "Tagged Port: GE0/0/24"}], True)
        self.assertEqual(result["status"], "not_achieved")
        self.assertEqual(len(result["checks"][0]["missing_interfaces"]), 18)

    def test_goal_scoped_per_approval(self):
        """同一需求拆两单：#15 只带 VLAN10 标准，不带 VLAN100。"""
        goal = adaptive.extract_goal(GOAL_TEXT)
        self.assertEqual([c["vlan"] for c in goal["criteria"]], [100, 10])
        seq_15 = ["system-view",
                  "port-group group-member GigabitEthernet0/0/21 to "
                  "GigabitEthernet0/0/23",
                  "port link-type access", "port default vlan 10",
                  "quit", "return"]
        scoped = adaptive.scope_goal_to_sequence(
            goal, [{"command": c} for c in seq_15])
        self.assertEqual(len(scoped["criteria"]), 1)
        self.assertEqual(scoped["criteria"][0]["vlan"], 10)
        self.assertEqual(scoped["criteria"][0]["expected_count"], 3)


class TestApprovalFlow231(ApprovalApiBase):
    def test_14_console_sequence_succeeds_without_noise(self):
        """#14 全流程：Console 执行成功只报成功，无回退/修正/失败字样。"""
        reset_mock_state()
        goal = adaptive.extract_goal(
            GOAL_TEXT, {"id": self.console_device["id"]})
        result = approvals.submit_command(
            self.console_device["id"], source="agent", context="批量划 VLAN",
            username="admin", role="admin", command_sequence=SEQ_14,
            goal=goal)
        self.assertEqual(result["kind"], "pending", result)
        # 回退序列语法正确（不再生成 #16 那种必错单）
        rollback = [i["command"] for i in result["rollback_sequence"]]
        self.assertIn("undo port default vlan", rollback)
        self.assertNotIn("undo port default vlan 100", rollback)
        # 自动校验优先 display vlan 100
        self.assertIn("display vlan 100", result["verification_commands"])
        approved = approvals.approve(result["approval_id"],
                                     username="admin")
        self.assertEqual(approved["kind"], "executed", approved["reason"])
        execution = approved["execution"]
        self.assertTrue(execution["success"])
        self.assertNotIn("rollback_approval_id", execution)
        self.assertNotIn("correction_approval_id", execution)
        self.assertEqual(execution["goal_result"]["status"], "achieved",
                         execution["goal_result"])
        headline = approved["execution_summary"]["headline"]
        self.assertNotIn("失败", headline)
        self.assertNotIn("未达成", headline)
        # 经验沉淀记 success，不记 failure
        exp = db.query_one(
            "SELECT outcome FROM agent_experience WHERE device_id=? "
            "ORDER BY id DESC LIMIT 1", (self.console_device["id"],))
        if exp:
            self.assertEqual(exp["outcome"], "success")

    def test_unknown_goal_no_correction_proposal(self):
        goal = adaptive.extract_goal(
            "GigabitEthernet0/0/1~GigabitEthernet0/0/20 划到 VLAN 100",
            {"id": self.ssh_device["id"]})
        result = approvals.submit_command(
            self.ssh_device["id"], source="agent", context="批量划 VLAN",
            username="admin", role="admin",
            command_sequence=["port link-type access",
                              "port default vlan 100"],
            target_interface="GigabitEthernet0/0/1~GigabitEthernet0/0/20",
            verification_commands=["display version"], goal=goal)
        approved = approvals.approve(result["approval_id"],
                                     username="admin")
        self.assertEqual(approved["kind"], "executed", approved["reason"])
        self.assertEqual(approved["execution"]["goal_result"]["status"],
                         "unknown")
        self.assertNotIn("correction_approval_id", approved["execution"])
        self.assertNotIn("未达成",
                         approved["execution_summary"]["headline"])

    def test_explicit_unmet_goal_creates_correction(self):
        goal = adaptive.extract_goal(
            "GigabitEthernet0/0/1~GigabitEthernet0/0/20 划到 VLAN 100",
            {"id": self.ssh_device["id"]})
        result = approvals.submit_command(
            self.ssh_device["id"], source="agent", context="批量划 VLAN",
            username="admin", role="admin",
            command_sequence=["port link-type access",
                              "port default vlan 100"],
            target_interface="GigabitEthernet0/0/1~GigabitEthernet0/0/20",
            verification_commands=["display vlan 100"], goal=goal)
        original = MockTransport.run_command

        def fake_run(self_transport, command):
            if command.strip() == "display vlan 100":
                return ("Untagged Port: GE0/0/1\n"
                        "Tagged Port: GE0/0/24")
            return original(self_transport, command)

        with mock.patch.object(MockTransport, "run_command", fake_run):
            approved = approvals.approve(result["approval_id"],
                                         username="admin")
        self.assertEqual(approved["execution"]["goal_result"]["status"],
                         "not_achieved")
        self.assertIn("correction_approval_id", approved["execution"])


if __name__ == "__main__":
    unittest.main()
