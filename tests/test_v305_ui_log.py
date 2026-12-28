"""v3.0.5 追加回归：审批卡布局塌陷、favicon/登录页、日志降噪。

用户截图实证：审批序列命令列被风险说明挤成逐字竖排。
日志实证：Console 连接失败连点刷屏、经验沉淀重复记录、
拓扑定时刷新无变化刷日志、「密码错误」被脱敏误伤。
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v305ui-"))

from app import console_service, platform_log  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")


class TestApprovalLayout(unittest.TestCase):
    def test_seq_line_grid_keeps_command_width(self):
        self.assertIn("grid-template-columns: 22px minmax(58px, 92px) "
                      "minmax(190px, 1fr) auto auto", HTML)
        self.assertIn('grid-template-areas: "idx view code risk status" '
                      '". . meta meta meta"', HTML)
        # 命令不再逐字断：去掉 break-all，改 anywhere 兜底长词
        self.assertIn("overflow-wrap: anywhere; word-break: normal", HTML)

    def test_risk_reason_moves_to_meta_row(self):
        self.assertIn('class="approval-seq-meta"', HTML)
        self.assertIn('class="approval-seq-risk"', HTML)
        # 徽标不换行
        self.assertIn(".tag { display: inline-block; white-space: nowrap;", HTML)
        self.assertIn(".approval-seq-status { grid-area: status; "
                      "white-space: nowrap;", HTML)

    def test_narrow_screen_stacks(self):
        self.assertIn("@media (max-width: 680px)", HTML)
        self.assertIn('". code code code"', HTML)


class TestFaviconAndLogin(unittest.TestCase):
    def test_favicon_inline_svg(self):
        self.assertIn('<link rel="icon" href="data:image/svg+xml,', HTML)
        self.assertIn("<title>天枢智能运维</title>", HTML)

    def test_login_brand_toggle_and_inline_error(self):
        self.assertIn('class="auth-brand"', HTML)
        self.assertIn('id="auth-pwd-toggle"', HTML)
        self.assertIn("function toggleAuthPassword()", HTML)
        self.assertIn('id="auth-error"', HTML)
        self.assertIn("autocomplete=\"current-password\"", HTML)
        # 无口号副标题
        self.assertNotIn("单机版 · 只读优先", HTML)


class TestConsoleConnectGuard(unittest.TestCase):
    def test_frontend_connecting_guard(self):
        self.assertIn("let consoleConnecting = false", HTML)
        self.assertIn("consoleConnectCooldownUntil", HTML)
        self.assertIn("c.disabled = !!consoleWs || consoleConnecting", HTML)


class TestLogNoise(unittest.TestCase):
    def test_console_failure_audit_deduped(self):
        console_service._console_failure_log.clear()
        device = {"id": 999001, "name": "测试设备"}
        with mock.patch.object(console_service.db, "audit") as audit:
            for _ in range(5):
                console_service._audit_console_failure(
                    "admin", device, "打开串口失败")
            self.assertEqual(audit.call_count, 1)
            console_service._audit_console_failure(
                "admin", device, "另一种失败")
            self.assertEqual(audit.call_count, 2)

    def test_redact_keeps_status_words(self):
        self.assertEqual(platform_log.redact_text("用户名或密码错误"),
                         "用户名或密码错误")
        self.assertEqual(platform_log.redact_text("主密码同时用于加密凭证"),
                         "主密码同时用于加密凭证")
        self.assertIn("***", platform_log.redact_text("密码：abc12345"))
        self.assertIn("***", platform_log.redact_text("password cipher xyz"))


if __name__ == "__main__":
    unittest.main()
