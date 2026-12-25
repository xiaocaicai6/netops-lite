"""MikroTik RouterOS 子表达式与 file = 策略回归。

覆盖：where [...] 内脚本冒号命令/脚本块/嵌套括号/未知与变更动词
一律不按只读直达，[...] 只允许 find/get/print 只读子查询；
/export、print 的 file = 写文件参数空格/引号形态通用拦截；
validate_readonly_command 与 classify_command_detail/risk_level
判定一致（不只读即 change 且风险至少 medium，脚本类 high，
灾难级 dangerous 除外）。正常 where 与 [find ...] 子查询保持只读。
运行：python -m unittest tests.test_v301_mikrotik_policy -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v301-"))

from app import command_policy as cp  # noqa: E402

V = "mikrotik"
ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "catastrophic": 4}


class RosPolicyCase(unittest.TestCase):
    def assert_consistent(self, cmd, vendor=V):
        ok, _reason = cp.validate_readonly_command(cmd, vendor)
        detail = cp.classify_command_detail(cmd, vendor)
        self.assertEqual(ok, detail["classification"] == "readonly", cmd)
        self.assertEqual(cp.risk_level(cmd, vendor)[0],
                         detail["risk_level"], cmd)
        return detail

    def assert_readonly(self, cmd, vendor=V):
        detail = self.assert_consistent(cmd, vendor)
        self.assertEqual(detail["classification"], "readonly", cmd)
        self.assertEqual(detail["risk_level"], "none", cmd)

    def assert_change(self, cmd, level, vendor=V):
        detail = self.assert_consistent(cmd, vendor)
        self.assertEqual(detail["classification"], "change", cmd)
        self.assertEqual(detail["risk_level"], level, cmd)
        self.assertGreaterEqual(ORDER[detail["risk_level"]],
                                ORDER["medium"], cmd)
        self.assertTrue(detail["can_approve"], cmd)


class TestReadonlyKept(RosPolicyCase):
    def test_plain_where(self):
        for cmd in (
            "/interface/print where name=ether1",
            "/ip/route/print where dst-address=0.0.0.0/0",
            "/interface/print where rx-byte>1000 && tx-byte>1000",
            "/interface/print where !(disabled=yes)",
            "/export", "/export verbose", "/interface/print",
        ):
            self.assert_readonly(cmd)

    def test_find_get_print_subqueries(self):
        for cmd in (
            "/interface/print where [find name=ether1]",
            "/interface/print where name=[find disabled=no]",
            "/interface/print where [/interface/find name=ether1]",
            "/interface/print where [/interface/bridge/port/find "
            "interface=qsfp28-1-1]",
            "/interface/print where [interface find name=ether1]",
            "/interface/print where [get ether1 name]",
            "/interface/print where [/system/identity/get name]",
            "/interface/print where [/interface/print]",
            "/interface/print where [find name=ether1] | include ether",
            "print where [find name=ether1]",
        ):
            self.assert_readonly(cmd)

    def test_quoted_text_not_subexpression(self):
        # 引号内是参数值/匹配文本：脚本、括号、file= 都不触发
        for cmd in (
            '/interface/print where comment~"[:execute]"',
            '/interface/print where comment~"reset-configuration"',
            '/interface/print where comment~"file=backup"',
            '/interface/print where [find comment="[:execute]"]',
            '/interface/print where [find comment="a]b"]',
            "/interface/print | include [:execute]",
        ):
            self.assert_readonly(cmd)

    def test_colon_and_file_lookalikes(self):
        # IPv6/MAC/时间里的冒号不是脚本命令；profile=/file-name=
        # 不是 file 写文件参数
        for cmd in (
            "/interface/print where address=2001:db8::1/64",
            "/interface/print where mac-address=AA:BB:CC:DD:EE:FF",
            "/interface/print where profile=default",
            "/interface/print where file-name=backup",
            "/interface/print where name=file=x",
        ):
            self.assert_readonly(cmd)


class TestScriptBlocked(RosPolicyCase):
    def test_script_in_where_brackets_high(self):
        for cmd in (
            '/interface/print where [:execute "beep"]',
            "/interface/print where [ :set x 1 ]",
            "/interface/print where [:put 1]",
            "/interface/print where [:global x]",
            "/interface/print where [:local x 1]",
            "/interface/print where [:foreach i in=[find] do={:put $i}]",
            "/interface/print where [:while (1) do={:put 1}]",
            "/interface/print where [:do {:put 1}]",
            "/interface/print where [:len $x]>0",
        ):
            self.assert_change(cmd, "high")

    def test_script_block_and_top_level_high(self):
        for cmd in (
            '/interface/print where { :execute "x" }',
            "/interface/print where {:put 1}",
            ':execute "beep"',
            ':foreach i in=[find] do={:put $i}',
            '{ :execute "x" }',
            '/system/identity/set name=[:execute "x"]',
        ):
            self.assert_change(cmd, "high")

    def test_unknown_vendor_absolute_path_script(self):
        # 未知厂商时绝对路径形态仍按 RouterOS 判定，不直达
        self.assert_change('/interface/print where [:execute "x"]',
                           "high", vendor=None)


class TestBracketVerbsBlocked(RosPolicyCase):
    def test_unknown_and_action_verbs_high(self):
        for cmd in (
            "/interface/print where [/ip/address/flush]",
            "/interface/print where [flush]",
            "/interface/print where [send to=ops@example.com]",
            "/interface/print where [/tool/e-mail/send to=ops@example.com]",
            "/interface/print where [sign certificate=ca]",
            "/interface/print where [undo]",
            "/interface/print where [info]",
            "/interface/print where [ssh 10.0.0.1]",
            "/interface/print where [frobnicate]",
            "/interface/print where [frobnicate x=1]",
        ):
            self.assert_change(cmd, "high")

    def test_change_verbs_high(self):
        for cmd in (
            "/interface/print where [set name=ether1]",
            "/interface/print where [remove ether1]",
            "/interface/print where [add name=ether1]",
            "/interface/print where [/system/reboot]",
            "/interface/print where [import file=config.rsc]",
        ):
            self.assert_change(cmd, "high")

    def test_non_whitelisted_readonly_verbs_medium(self):
        # export/ping/monitor 等顶层只读动词作子查询不在白名单内，
        # 拿不准判变更走审批（至少 medium）
        for cmd in (
            "/interface/print where [/export]",
            "/interface/print where [ping 10.0.0.1]",
            "/interface/print where [monitor ether1 once]",
        ):
            self.assert_change(cmd, "medium")

    def test_nested_unbalanced_empty_medium(self):
        for cmd in (
            "/interface/print where [[find]]",
            "/interface/print where [find name=[get ether1 name]]",
            "/interface/print where [find name=ether1",
            "/interface/print where name=ether1]",
            "/interface/print where []",
            "/interface/print where [0]",
            "/interface/print where [$id]",
        ):
            self.assert_change(cmd, "medium")

    def test_nested_script_or_change_still_high(self):
        self.assert_change("/interface/print where [[set name=ether1]]",
                           "high")
        self.assert_change('/interface/print where [find name=[:execute "x"]]',
                           "high")

    def test_catastrophic_in_brackets_dangerous(self):
        cmd = "/interface/print where [/system/reset-configuration]"
        detail = self.assert_consistent(cmd)
        self.assertEqual(detail["classification"], "dangerous")
        self.assertEqual(detail["risk_level"], "catastrophic")
        self.assertFalse(detail["can_approve"])


class TestFileWriteBlocked(RosPolicyCase):
    def test_export_file_spacing_forms_medium(self):
        for cmd in (
            "/export file=backup",
            "/export file = backup",
            "/export file= backup",
            "/export file =backup",
            '/export file="backup"',
            '/export file = "backup"',
            "/export verbose file = backup",
            "/export FILE = backup",
            "/export\tfile\t=\tbackup",
            "export file = backup",
        ):
            self.assert_change(cmd, "medium")

    def test_print_file_spacing_forms_medium(self):
        for cmd in (
            "/interface/print file=out.txt",
            "/interface/print file = out.txt",
            'print file = "out.txt"',
            "/interface/print where name=ether1 file = out.txt",
            "/interface/print where [print file = out.txt]",
        ):
            self.assert_change(cmd, "medium")

    def test_export_without_file_readonly(self):
        self.assert_readonly("/export")
        self.assert_readonly("/export verbose")


class TestExistingPolicyKept(RosPolicyCase):
    def test_set_find_selector_is_change(self):
        # where 外的 [find ...] 目标选择器随变更动词走审批，
        # 允许的子查询本身不抬高/降低原有分级
        self.assert_change(
            "/interface/bridge/port/set [find interface=qsfp28-1-1] "
            "pvid=100", "high")
        detail = self.assert_consistent(
            '/interface/ethernet/set [find name=ether1] comment="x"')
        self.assertEqual(detail["classification"], "change")
        self.assertEqual(detail["risk_level"], "low")

    def test_menu_and_identity_low_kept(self):
        for cmd in ("/interface/bridge/port",
                    "/system/identity/set name=CRS804"):
            detail = self.assert_consistent(cmd)
            self.assertEqual(detail["classification"], "change", cmd)
            self.assertEqual(detail["risk_level"], "low", cmd)

    def test_import_file_stays_high(self):
        self.assert_change("/import file=config.rsc", "high")

    def test_sequence_classification(self):
        seq = cp.normalize_sequence(
            ['/interface/print where [:execute "x"]'], vendor=V)
        self.assertTrue(seq["ok"], seq)
        self.assertEqual(seq["classification"], "change")
        self.assertEqual(seq["risk_level"], "high")
        self.assertEqual(seq["items"][0]["classification"], "change")

        seq = cp.normalize_sequence(["/export file = backup"], vendor=V)
        self.assertTrue(seq["ok"], seq)
        self.assertEqual(seq["classification"], "change")
        self.assertEqual(seq["risk_level"], "medium")

        seq = cp.normalize_sequence(
            ["/interface/print where [find name=ether1]"], vendor=V)
        self.assertTrue(seq["ok"], seq)
        self.assertEqual(seq["classification"], "readonly")

    def test_verification_command_must_be_readonly(self):
        seq = cp.normalize_sequence(
            ["/interface/ethernet/disable ether1"], vendor=V,
            verification_commands=['/interface/print where [:execute "x"]'])
        self.assertTrue(seq["ok"], seq)
        self.assertEqual(seq["verification_commands"], [])
        self.assertTrue(any("不是只读命令" in w for w in seq["warnings"]))


if __name__ == "__main__":
    unittest.main()
