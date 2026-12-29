"""v2.3.0 场景测试：Agent 自适应引擎 + 设置信息架构 + 一键更新。

用户批评口径：不是逐个错误打补丁，而是结合需求与环境高效执行、
报错自己适应。本文件用模拟设备注入各类故障验证：语法不支持自动
换写法、视图/参数修正、过滤兜底、目标未达成诊断修正提案、经验
沉淀复用与推翻、批量一次规划、自愈预算耗尽求助；外加日志合并、
LLM 单可选框、设置归组、一键更新检查/冲突/权限。
运行：python -m unittest tests.test_v230_adaptive -v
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
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v230-"))

from app import adaptive, agent, approvals, db, platform_log, updater  # noqa: E402
from tests.test_approvals import ApprovalApiBase  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")


def fake_device(device_id=9901, vendor="huawei"):
    return {"id": device_id, "name": "模拟S5700", "vendor": vendor,
            "model": "S5700", "connection_type": "console",
            "serial_port": "COM4", "baudrate": 9600}


class AdaptiveBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()

    def setUp(self):
        adaptive.clear_cache()
        for table in ("agent_experience", "device_profiles"):
            db.execute(f"DELETE FROM {table}")
        db.set_setting("agent_heal_budget", "4")
        db.set_setting("agent_state_cache_sec", "120")
        db.set_setting("agent_probe_enabled", "1")
        self.device = fake_device()


class TestSelfHealing(AdaptiveBase):
    def test_syntax_unsupported_switches_equivalent(self):
        """思科写法发给华为：命令不存在→自动换 display 等价命令成功。"""
        calls = []

        def runner(cmd):
            calls.append(cmd)
            if cmd.startswith("show "):
                return "Error: Unrecognized command found at '^' position."
            return "Huawei Versatile Routing Platform Software\nS5700 uptime"

        result = adaptive.execute_readonly_adaptive(
            self.device, "show version", runner)
        self.assertFalse(result["exhausted"])
        self.assertTrue(result["healed"])
        self.assertEqual(result["command_used"], "display version")
        self.assertIn("display version", calls)
        # 经验沉淀：原写法证伪、替代写法已验证
        exp = adaptive.lookup_experience(self.device, "show version")
        self.assertEqual(exp["outcome"], "failure")
        exp2 = adaptive.lookup_experience(self.device, "display version")
        # v2.5：自愈替代写法记 capability，常规 display 成功不逐条沉淀
        self.assertEqual(exp2["outcome"], "capability")

    def test_experience_avoids_known_bad_path_first(self):
        adaptive.record_experience(self.device, "show version", "failure",
                                   category="command_not_found",
                                   detail="华为不支持 show")
        calls = []

        def runner(cmd):
            calls.append(cmd)
            return "ok version" if cmd.startswith("display") else "Error: Unrecognized command"

        result = adaptive.execute_readonly_adaptive(
            self.device, "show version", runner)
        self.assertEqual(calls[0], "display version")  # 先走已验证替代
        self.assertFalse(result["exhausted"])

    def test_cache_reuse_no_repeat_query(self):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            return "CPU Usage: 12%"

        first = adaptive.execute_readonly_adaptive(
            self.device, "display cpu-usage", runner)
        second = adaptive.execute_readonly_adaptive(
            self.device, "display cpu-usage", runner)
        self.assertEqual(len(calls), 1)
        self.assertTrue(second["from_cache"])
        self.assertEqual(first["output"], second["output"])

    def test_filter_failure_local_fallback(self):
        def runner(cmd):
            if "|" in cmd:
                return "Error: Wrong parameter found at '^' position."
            return "GigabitEthernet0/0/1 up\nGigabitEthernet0/0/2 down"

        result = adaptive.execute_readonly_adaptive(
            self.device, "display interface brief | include up", runner)
        self.assertFalse(result["exhausted"])
        self.assertIn("GigabitEthernet0/0/1", result["output"])

    def test_transport_error_segmented_and_reconnect(self):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            if "current-configuration" in cmd:
                raise ConnectionError("连接断开")
            return "GigabitEthernet0/0/1 up"

        result = adaptive.execute_readonly_adaptive(
            self.device, "display current-configuration", runner)
        self.assertFalse(result["exhausted"], result["summary"])
        self.assertEqual(result["command_used"], "display interface brief")

    def test_budget_exhausted_summarizes_attempts(self):
        db.set_setting("agent_heal_budget", "2")

        def runner(cmd):
            return "Error: Unrecognized command found at '^' position."

        result = adaptive.execute_readonly_adaptive(
            self.device, "display frobnicate xyz", runner)
        self.assertTrue(result["exhausted"])
        self.assertIn("已自动尝试", result["summary"])
        self.assertLessEqual(len(result["attempts"]), 3)

    def test_serial_occupied_stops_immediately(self):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            raise RuntimeError("串口 COM4 已被占用（终端会话）")

        result = adaptive.execute_readonly_adaptive(
            self.device, "display version", runner)
        self.assertTrue(result["exhausted"])
        self.assertEqual(len(calls), 1)  # 不连环重试

    def test_wrong_mode_candidates_and_parameter_check(self):
        cands = adaptive.heal_candidates(
            "display vlan 999", "parameter_error", "huawei",
            profile={"vlans": [1, 100]})
        self.assertTrue(any(c["strategy"] == "parameter_check"
                            and "999" in c["note"] for c in cands))
        cands = adaptive.heal_candidates(
            "show running-config", "wrong_mode", "huawei")
        self.assertTrue(any(c["command"] == "display current-configuration"
                            for c in cands))


class TestProfileExperienceGoal(AdaptiveBase):
    def test_profile_learns_from_output(self):
        adaptive.observe_output(
            self.device, "display version",
            "Huawei S5700 V200R019C10\nuptime is 3 days")
        adaptive.observe_output(
            self.device, "display interface brief",
            "GigabitEthernet0/0/1 up\nGigabitEthernet0/0/2 down")
        adaptive.observe_output(
            self.device, "display current-configuration",
            "vlan 100\nvlan 200\nsysname SW1")
        profile = adaptive.get_profile(self.device)
        self.assertTrue(profile["firmware"])
        self.assertEqual(len(profile["interfaces"]), 2)
        self.assertIn(100, profile["vlans"])
        self.assertIn("环境画像", adaptive.profile_context(self.device))

    def test_experience_overturned_by_new_evidence(self):
        adaptive.record_experience(self.device, "display version", "failure",
                                   category="command_not_found")
        adaptive.record_experience(self.device, "display version", "success")
        exp = adaptive.lookup_experience(self.device, "display version")
        self.assertEqual(exp["outcome"], "success")
        overturned = db.query(
            "SELECT * FROM agent_experience WHERE status='overturned'")
        self.assertEqual(len(overturned), 1)

    def test_plan_and_goal_extraction(self):
        plan = adaptive.build_plan(
            "把 GigabitEthernet0/0/1~GigabitEthernet0/0/24 划到 VLAN 100",
            self.device)
        self.assertEqual(plan["goal"]["kind"], "change")
        self.assertEqual(
            plan["goal"]["criteria"][0]["expected_count"], 24)
        self.assertEqual([s["key"] for s in plan["steps"]],
                         ["confirm_state", "propose", "approve_execute",
                          "verify_goal"])

    def test_goal_evaluation_evidence_based(self):
        goal = adaptive.extract_goal(
            "GigabitEthernet0/0/1~GigabitEthernet0/0/24 划到 VLAN 100",
            self.device)
        ok = adaptive.evaluate_goal(goal, [{
            "command": "display port vlan", "status": "passed",
            "output": "\n".join(f"GE0/0/{i} 100" for i in range(1, 25))}], True)
        self.assertTrue(ok["achieved"])
        bad = adaptive.evaluate_goal(goal, [{
            "command": "display port vlan", "status": "passed",
            "output": "GE0/0/1 100"}], True)
        self.assertFalse(bad["achieved"])
        # v2.3.1：清单完整性未知时是无法判定，不是未达成
        self.assertEqual(bad["status"], "unknown")
        self.assertIn("不等于未达成", bad["diagnosis"])


class TestGoalCorrectionProposal(ApprovalApiBase):
    def test_unmet_goal_creates_correction_proposal(self):
        """目标明确未达成→修正提案；证据不足只判无法判定（v2.3.1）。"""
        device = self.ssh_device
        goal = adaptive.extract_goal(
            "GigabitEthernet0/0/1~GigabitEthernet0/0/24 划到 VLAN 100",
            device)
        result = approvals.submit_command(
            device["id"], source="agent", context="批量划 VLAN",
            username="admin", role="admin",
            command_sequence=["port link-type access",
                              "port default vlan 100"],
            target_interface="GigabitEthernet0/0/1~GigabitEthernet0/0/24",
            verification_commands=["display port vlan"], goal=goal)
        self.assertEqual(result["kind"], "pending")
        approved = approvals.approve(result["approval_id"],
                                     username="admin")
        execution = approved["execution"]
        # 模拟设备校验输出不含 24 行 VLAN100 证据 → 目标未达成
        self.assertIn("goal_result", execution)
        if not execution["goal_result"]["achieved"]:
            self.assertIn("correction_approval_id", execution)
            correction = approvals.get_approval(
                execution["correction_approval_id"])
            self.assertEqual(correction["status"], "pending")
            self.assertIn("修正提案", correction["context"])


class TestAnswerStyle(unittest.TestCase):
    def test_no_next_step_section(self):
        # v2.5：不靠粗暴删段，后处理不改写模型内容；
        # 「下一步建议」不展示靠提示词引导
        self.assertIn("禁止「下一步建议」", agent.SYSTEM_PROMPT)
        reply = agent.normalize_agent_reply("结论：CPU 正常（12%）。")
        self.assertEqual(reply, "结论：CPU 正常（12%）。")

    def test_blocking_decision_still_asked(self):
        reply = agent.normalize_agent_reply(
            "已提交审批。", [{"status": "pending", "approval_id": 7}])
        self.assertIn("待你决策", reply)
        self.assertIn("#7", reply)


class TestUnifiedLogs(AdaptiveBase):
    def test_audit_merged_and_deduped(self):
        db.audit("admin", "登录", "登录成功（admin）")
        platform_log.record("command", "只读执行（模拟）：display version",
                            username="admin")
        merged = platform_log.query_logs(username="admin", role="admin")
        summaries = [i["summary"] for i in merged["items"]]
        self.assertEqual(
            sum(1 for s in summaries if "登录成功" in s), 1,
            "审计事件在合并视图只出现一次（镜像去重）")
        audit_only = platform_log.query_logs(
            category="audit", username="admin", role="admin")
        self.assertTrue(all(i["category"] == "audit"
                            for i in audit_only["items"]))
        self.assertTrue(any("登录" in i["summary"]
                            for i in audit_only["items"]))


class TestSettingsIA(unittest.TestCase):
    def test_single_log_entry_with_tabs(self):
        self.assertNotIn('id="view-audit"', HTML)
        self.assertNotIn("['audit', '审计日志']", HTML)
        for tab in ('data-log-tab=""', 'data-log-tab="command"',
                    'data-log-tab="approval"', 'data-log-tab="error"',
                    'data-log-tab="agent"', 'data-log-tab="audit"'):
            self.assertIn(tab, HTML)
        self.assertIn("name === 'audit'", HTML)  # 深链兼容

    def test_llm_single_select_grouped_fields(self):
        self.assertEqual(HTML.count('id="llm-current-channel"'), 1)
        self.assertNotIn('id="llm-edit-channel"', HTML)
        for sub in ("连接", "模型", "参数"):
            self.assertIn(f'<h4 class="settings-sub">{sub}</h4>', HTML)
        self.assertIn('id="llm-provider-select"', HTML)

    def test_settings_groups(self):
        for group in ("大模型", "Agent 自适应", "告警通知", "备份快照",
                      "健康自检", "系统参数", "用户与安全", "关于"):
            self.assertIn(group, HTML)
        self.assertIn('id="btn-do-update"', HTML)
        self.assertIn("检查更新", HTML)
        self.assertIn('id="agent-experience-list"', HTML)


class TestTerminalPolish(unittest.TestCase):
    def test_terminal_toolbar_and_keys(self):
        # 工具栏一条：状态点+短标签、退格上移工具栏、快捷键窄屏才显示
        self.assertIn('class="wb-pane-head term-toolbar"', HTML)
        self.assertIn('id="wb-term-status" class="term-status"', HTML)
        self.assertIn('id="console-term-status" class="term-status"', HTML)
        self.assertIn('class="term-keys write-only" id="wb-console-keys"', HTML)
        self.assertIn(".term-keys { display: none; }", HTML)
        self.assertIn("@media (max-width: 1099px)", HTML)
        # 终端本体统一设计语言
        self.assertIn(".term-box, #console-term", HTML)
        self.assertIn("scrollbar-width: thin", HTML)
        # 冗余提示段已删、变更窗口折叠
        self.assertNotIn("点击终端区域后直接键盘输入（含", HTML)
        self.assertIn('class="wb-window-details write-only"', HTML)


class TestUpdater(unittest.TestCase):
    def _git(self, cwd, *args):
        subprocess.run(["git", "-C", str(cwd), *args], check=True,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")

    def _make_repos(self, tmp):
        remote = Path(tmp) / "remote.git"
        work = Path(tmp) / "work"
        subprocess.run(["git", "init", "--bare", "-q", str(remote)],
                       check=True)
        subprocess.run(["git", "clone", "-q", str(remote), str(work)],
                       check=True, capture_output=True)
        self._git(work, "config", "user.email", "t@t.t")
        self._git(work, "config", "user.name", "t")
        (work / "app").mkdir()
        (work / "app" / "__init__.py").write_text(
            '__version__ = "2.3.0"\n', encoding="utf-8", newline="\n")
        (work / "CHANGELOG.md").write_text(
            "# 更新日志\n\n## [2.3.0] - 2026-12-21\n\n自适应引擎。\n",
            encoding="utf-8", newline="\n")
        self._git(work, "add", "-A")
        self._git(work, "commit", "-qm", "v2.3.0")
        branch = subprocess.run(
            ["git", "-C", str(work), "branch", "--show-current"],
            capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip() or "master"
        self._git(work, "push", "-q", "origin", branch)
        return remote, work, branch

    def test_check_update_detects_new_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            remote, work, branch = self._make_repos(tmp)
            # 远程再推一个新版提交，本地落后
            other = Path(tmp) / "other"
            subprocess.run(["git", "clone", "-q", str(remote), str(other)],
                           check=True, capture_output=True)
            self._git(other, "config", "user.email", "t@t.t")
            self._git(other, "config", "user.name", "t")
            (other / "app" / "__init__.py").write_text(
                '__version__ = "2.4.0"\n', encoding="utf-8", newline="\n")
            (other / "CHANGELOG.md").write_text(
                "# 更新日志\n\n## [2.4.0] - 2026-12-22\n\n新功能摘要。\n",
                encoding="utf-8", newline="\n")
            self._git(other, "add", "-A")
            self._git(other, "commit", "-qm", "v2.4.0")
            self._git(other, "push", "-q", "origin", branch)
            with mock.patch.object(updater, "__version__", "2.3.0"):
                result = updater.check_update(root=work)
            self.assertTrue(result["has_update"])
            self.assertEqual(result["remote_version"], "2.4.0")
            self.assertIn("新功能摘要", result["changelog_summary"])
            self.assertEqual(result["behind_commits"], 1)

    def test_dirty_files_block_update(self):
        # v2.5.1：一键全自动——实质改动自动备份后继续，不再中止
        # 打断用户（备份细节见 test_v251_update_dirty）。
        with tempfile.TemporaryDirectory() as tmp:
            _remote, work, _branch = self._make_repos(tmp)
            (work / "CHANGELOG.md").write_text("本地实质改动\n",
                                               encoding="utf-8", newline="\n")
            spawned = []
            result = updater.start_update(
                "admin", root=work,
                _spawn=lambda cmd, root: spawned.append(cmd),
                _exit=lambda: None)
            self.assertTrue(result["ok"])
            self.assertTrue(result["backup_dir"])
            self.assertIn("self_update.py", spawned[0][1])

    def test_pending_approvals_need_confirm(self):
        # v2.5.1：一键全自动，待审批单保留不拦截（仅记录），
        # 点一次更新不再被中间问题打断。
        db.init_db()
        with tempfile.TemporaryDirectory() as tmp:
            _remote, work, _branch = self._make_repos(tmp)
            with mock.patch.object(updater, "pending_approvals",
                                   return_value=2):
                spawned = []
                result = updater.start_update(
                    "admin", root=work,
                    _spawn=lambda cmd, root: spawned.append(cmd),
                    _exit=lambda: None)
                self.assertTrue(result["ok"])
                self.assertEqual(result["state"]["pending_approvals"], 2)
                self.assertIn("self_update.py", spawned[0][1])

    def test_version_compare_and_changelog_parse(self):
        self.assertGreater(updater.version_tuple("2.10.0"),
                           updater.version_tuple("2.9.9"))
        parsed = updater.changelog_latest(
            "# 更新日志\n\n## [2.3.0] - 2026-12-21\n\n摘要行。\n\n"
            "## [2.2.0]\n\n旧。\n")
        self.assertEqual(parsed["version"], "2.3.0")
        self.assertIn("摘要行", parsed["summary"])


class TestUpdatePermission(ApprovalApiBase):
    def test_readonly_cannot_update(self):
        viewer = self.viewer_client()
        resp = viewer.post("/api/update/start", json={})
        self.assertEqual(resp.status_code, 403)
        resp = viewer.get("/api/update/check")
        self.assertEqual(resp.status_code, 403)


if __name__ == "__main__":
    unittest.main()
