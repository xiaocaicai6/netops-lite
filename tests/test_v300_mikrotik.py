"""v3.0.0 MikroTik RouterOS 厂商支持回归。

覆盖：vendor 识别/巡检模板、只读/变更/高风险/灾难分类、提示符、
序列归一不插导航、占位与管道护栏、Mock 回显与 RouterOS 风格报错、
未知厂商兜底不回归。未真机验证（无 CRS804/CRS504 实机）。
运行：python -m unittest tests.test_v300_mikrotik -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v300-"))

from app import command_policy as cp  # noqa: E402
from app.devices.mock_data import MOCK_KEY_BY_VENDOR  # noqa: E402
from app.devices.mock_syntax import judge_command  # noqa: E402
from app.devices.templates import (ALL_ITEMS, INSPECTION_ITEMS, VENDORS,  # noqa: E402
                                   vendor_commands)
from app.devices.transport import MockTransport, reset_mock_state  # noqa: E402

V = "mikrotik"


def detail(cmd, vendor=V):
    return cp.classify_command_detail(cmd, vendor)


class TestVendorAndTemplates(unittest.TestCase):
    def test_normalize_and_family(self):
        self.assertEqual(cp.normalize_vendor("mikrotik"), "mikrotik")
        self.assertEqual(cp.normalize_vendor("RouterOS"), "mikrotik")
        self.assertEqual(cp.normalize_vendor("huawei"), "huawei")
        self.assertEqual(cp.normalize_vendor("juniper"), "unknown")
        self.assertEqual(cp.syntax_family("mikrotik"), "mikrotik")
        self.assertEqual(cp.syntax_family(None, ["/interface/print"]),
                         "mikrotik")
        self.assertEqual(cp.syntax_family(None, ["display version"]), "cn")
        self.assertEqual(cp.syntax_family("cisco"), "ios")

    def test_templates_netmiko_and_readonly(self):
        entry = VENDORS["mikrotik"]
        self.assertEqual(entry["netmiko_type"], "mikrotik_routeros")
        cmds = vendor_commands("mikrotik")
        self.assertEqual(cmds["version"], "/system/resource/print")
        self.assertEqual(cmds["interfaces"], "/interface/print")
        self.assertEqual(cmds["config"], "/export")
        self.assertEqual(cmds["lldp"], "/ip/neighbor/print")
        for item in INSPECTION_ITEMS + ALL_ITEMS + ["config"]:
            ok, reason = cp.validate_readonly_command(cmds[item], V)
            self.assertTrue(ok, (item, cmds[item], reason))
            self.assertEqual(detail(cmds[item])["classification"],
                             "readonly", item)
        self.assertEqual(MOCK_KEY_BY_VENDOR["mikrotik"], "mock_mikrotik_crs")


class TestClassification(unittest.TestCase):
    def test_readonly(self):
        for cmd in (
            "/system/resource/print", "/interface/print",
            "/interface/bridge/port/print", "/interface bridge port print",
            "/export", "/export verbose", "/ip/neighbor/print",
            "/ip/route/print where dst-address=0.0.0.0/0",
            "/interface/ethernet/monitor qsfp28-1-1 once",
            "/system/identity/get name", "/log/print",
            "/ping 10.0.0.1 count=5", "ping 10.0.0.1 count=5",
            "/interface/print | include qsfp",
            '/interface/print where comment~"reset-configuration"',
            "/interface/print where rx-byte>1000 && tx-byte>1000",
        ):
            d = detail(cmd)
            self.assertEqual(d["classification"], "readonly", cmd)
            self.assertEqual(d["risk_level"], "none", cmd)

    def test_change_medium_low(self):
        cases = {
            "/ip/address/add address=10.0.0.6/24 interface=bridge1": "medium",
            "/ip/route/add dst-address=0.0.0.0/0 gateway=10.0.0.254": "medium",
            "/interface/ethernet/disable ether1": "medium",
            "/interface/ethernet/enable ether1": "medium",
            "add bridge=bridge1 interface=qsfp28-1-1": "medium",
            "/interface/bridge/port": "low",
            "/system/identity/set name=CRS804": "low",
            '/interface/ethernet/set ether1 comment="reboot uplink"': "low",
            "/export file=backup": "medium",
            "/interface/print file=out.txt": "medium",
        }
        for cmd, level in cases.items():
            d = detail(cmd)
            self.assertEqual(d["classification"], "change", cmd)
            self.assertEqual(d["risk_level"], level, cmd)
            self.assertTrue(d["can_approve"], cmd)

    def test_high_risk(self):
        for cmd in (
            "/system/reboot", "/system/shutdown", "/user/remove admin",
            "/user/disable admin", "/ip/service/disable ssh",
            "/interface/bridge/port/set [find interface=qsfp28-1-1] pvid=100",
            "/interface/bridge/vlan/add bridge=bridge1 vlan-ids=100 tagged=qsfp28-1-1",
            "/interface/ethernet/set qsfp28-1-1 l2mtu=9000",
            "/interface/ethernet/set qsfp28-1-1 fec-mode=fec91",
            "/interface/bridge/set bridge1 vlan-filtering=yes",
            "/qos/hw/set qos-hw-offload=yes",
            "/import file=config.rsc", "/system/backup/load name=backup",
            "/system/package/upgrade", "/file/remove backup.backup",
            "/system/script/run cleanup", ":execute \"beep\"",
            "/interface/print | reboot",
            "/interface/print; /system/reboot",
        ):
            d = detail(cmd)
            self.assertEqual(d["classification"], "change", cmd)
            self.assertEqual(d["risk_level"], "high", cmd)
            self.assertTrue(d["can_approve"], cmd)

    def test_catastrophic_hard_block(self):
        for cmd in ("/system/reset-configuration",
                    "/system/reset-configuration keep-users=yes",
                    "/disk/format-drive drive=slot1"):
            d = detail(cmd)
            self.assertEqual(d["classification"], "dangerous", cmd)
            self.assertEqual(d["risk_level"], "catastrophic", cmd)
            self.assertFalse(d["can_approve"], cmd)
        seq = cp.normalize_sequence(
            ["/interface/print", "/system/reset-configuration"], vendor=V)
        self.assertFalse(seq["ok"])
        self.assertEqual(seq["kind"], "blocked")

    def test_wrong_vendor_not_readonly(self):
        # 厂商明确是华为时 RouterOS 命令不直达；mikrotik 上 display 不直达
        self.assertNotEqual(detail("/interface/print", "huawei")
                            ["classification"], "readonly")
        self.assertNotEqual(detail("display version", V)
                            ["classification"], "readonly")
        # 未知厂商：绝对路径形态可识别，只读兜底不回归
        self.assertEqual(detail("/interface/print", None)["classification"],
                         "readonly")
        self.assertEqual(detail("display version", None)["classification"],
                         "readonly")
        self.assertEqual(detail("format flash:", None)["classification"],
                         "dangerous")


class TestPromptAndSequence(unittest.TestCase):
    def test_prompt(self):
        root = cp.view_from_prompt("[admin@MikroTik] >")
        self.assertEqual(root["kind"], "user")
        self.assertEqual(root["target"], "")
        menu = cp.view_from_prompt("[admin@CRS804] /interface/bridge>")
        self.assertEqual(menu["kind"], "user")
        self.assertEqual(menu["target"], "/interface/bridge")
        self.assertIn("RouterOS", menu["label"])
        # 旧厂商提示符不回归
        self.assertEqual(cp.view_from_prompt("[HUAWEI]")["kind"], "system")
        self.assertEqual(cp.view_from_prompt("<HUAWEI>")["kind"], "user")
        self.assertEqual(cp.view_from_prompt("Switch(config)#")["kind"],
                         "system")

    def test_required_views_none(self):
        required, label = cp.required_views(
            "/interface/bridge/port/set [find interface=qsfp28-1-1] pvid=100",
            V)
        self.assertIsNone(required)
        self.assertIn("RouterOS", label)

    def test_sequence_no_navigation_inserted(self):
        commands = ["/interface bridge vlan",
                    "add bridge=bridge1 tagged=qsfp28-1-1 vlan-ids=100",
                    "/interface/ethernet/disable ether1"]
        seq = cp.normalize_sequence(commands, vendor=V)
        self.assertTrue(seq["ok"], seq)
        self.assertEqual([i["command"] for i in seq["items"]], commands)
        self.assertNotIn("system-view",
                         [i["command"] for i in seq["items"]])
        self.assertNotIn("return", [i["command"] for i in seq["items"]])
        self.assertEqual(seq["family"], "mikrotik")
        # 菜单上下文使相对 add 判 fabric 高风险，并自动加校验
        self.assertEqual(seq["items"][1]["risk_level"], "high")
        self.assertEqual(seq["risk_level"], "high")
        self.assertEqual(seq["verification_commands"],
                         ["/interface/bridge/vlan/print"])
        # disable 的可靠回退是 enable
        self.assertIn("/interface/ethernet/enable ether1",
                      [i["command"] for i in seq["rollback_sequence"]])
        self.assertTrue(all(i["view_before"]["kind"] == "user"
                            for i in seq["items"]))

    def test_placeholder_preserved_as_proposal(self):
        cmd = "/ip/address/add address=【待填:管理地址】 interface=bridge1"
        seq = cp.normalize_sequence([cmd], vendor=V)
        self.assertTrue(seq["ok"], seq)
        self.assertEqual(seq["items"][0]["command"], cmd)
        self.assertEqual(seq["items"][0]["classification"], "change")

    def test_parse_export_text(self):
        text = ("/interface bridge port\n"
                'add bridge=bridge1 interface=qsfp28-1-1 comment="上联口"\n'
                "/interface bridge vlan\n"
                "add bridge=bridge1 vlan-ids=100 tagged=qsfp28-1-1")
        parsed = cp.parse_config_text(text)
        self.assertEqual(parsed["detected_vendor"], "mikrotik")
        self.assertTrue(parsed["is_config"])
        self.assertEqual(len(parsed["commands"]), 4)
        seq = cp.normalize_sequence(parsed["commands"], vendor=V,
                                    config_mode=True)
        self.assertTrue(seq["ok"], seq)
        self.assertEqual(len(seq["items"]), 4)


class TestMockAndSyntax(unittest.TestCase):
    def setUp(self):
        reset_mock_state()
        self.transport = MockTransport(
            {"mock_key": "mock_mikrotik_crs", "vendor": "mikrotik",
             "name": "CRS804"})

    def test_mock_readonly_outputs(self):
        self.assertIn("version:", self.transport.run_command(
            "/system/resource/print"))
        self.assertIn("qsfp28-1-1", self.transport.run_command(
            "/interface/print"))
        bridge_port = self.transport.run_command(
            "/interface/bridge/port/print")
        self.assertIn("H - HW-OFFLOAD", bridge_port)
        self.assertIn(" H qsfp28-1-1", bridge_port)
        self.assertIn("/interface bridge", self.transport.run_command(
            "/export"))
        raw = self.transport.collect(
            "mikrotik", ["version", "interfaces", "lldp", "environment"])
        for item, output in raw.items():
            self.assertTrue(output and "采集失败" not in output,
                            (item, output))

    def test_mock_change_and_error(self):
        seq = cp.normalize_sequence(
            ["/interface bridge vlan",
             "add bridge=bridge1 tagged=qsfp28-1-1 vlan-ids=300"],
            vendor=V)
        result = self.transport.execute_sequence(seq["items"])
        self.assertTrue(result["success"], result)
        self.assertIn("vlan-ids=300", self.transport.run_command("/export"))
        bad = self.transport.run_command("/frobnicate/print")
        self.assertIn("bad command name", bad)
        bad2 = self.transport.send_config(
            ["/interface/bridge/vlan/add bridge=bridge1 vlan-ids=9999"])
        self.assertIn("syntax error", bad2)

    def test_judge_command(self):
        self.assertEqual(judge_command(
            V, "/interface/bridge/port/print")["verdict"], "ok")
        self.assertEqual(judge_command(
            V, 'add bridge=bridge1 comment="上联口"')["verdict"], "ok")
        self.assertEqual(judge_command(
            V, "display version")["verdict"], "suspicious")
        self.assertEqual(judge_command(
            "huawei", "/interface/print")["verdict"], "suspicious")
        self.assertEqual(judge_command(
            V, "/interface/bridge/vlan/add bridge=bridge1 vlan-ids=9999")
            ["verdict"], "suspicious")
        self.assertEqual(judge_command(
            V, "/ip/address/add address=999.0.0.1/24 interface=bridge1")
            ["verdict"], "suspicious")


if __name__ == "__main__":
    unittest.main()
