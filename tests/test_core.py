"""单元测试：解析器 / 只读白名单 / 加密 / 巡检规则 / Anthropic 协议适配。
运行：python -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-"))

from app import crypto, llm  # noqa: E402
from app.agent import validate_readonly_command  # noqa: E402
from app.devices import parsers  # noqa: E402
from app.devices.mock_data import MOCK_BY_KEY  # noqa: E402
from app.inspection import evaluate_rules, parse_device_data  # noqa: E402

THRESHOLDS = {"cpu_warn": 80, "cpu_crit": 90, "mem_warn": 85, "mem_crit": 95,
              "err_warn": 100, "err_crit": 1000}


class TestParsers(unittest.TestCase):
    def test_huawei_core(self):
        out = MOCK_BY_KEY["mock_huawei_core"]["outputs"]
        self.assertEqual(parsers.parse_cpu(out["cpu"]), 87.0)
        self.assertEqual(parsers.parse_memory(out["memory"]), 62.0)
        ifaces = parsers.parse_interfaces(out["interfaces"])
        by_name = {i["name"]: i for i in ifaces}
        self.assertEqual(by_name["GE0/0/24"]["status"], "down")
        self.assertEqual(by_name["XGE0/0/1"]["in_errors"], 12)
        routes = parsers.parse_routes(out["routes"])
        self.assertEqual(routes["total"], 128)
        self.assertTrue(routes["has_default"])
        neighbors = parsers.parse_lldp(out["lldp"])
        self.assertEqual(len(neighbors), 2)
        self.assertEqual(neighbors[0]["neighbor"], "汇聚交换机-锐捷")
        env = parsers.parse_environment(out["environment"])
        self.assertEqual(env["temperature_c"], 41.0)
        self.assertEqual(env["power"], "Normal")

    def test_h3c_errors(self):
        out = MOCK_BY_KEY["mock_h3c_acc"]["outputs"]
        ifaces = {i["name"]: i for i in parsers.parse_interfaces(out["interfaces"])}
        self.assertEqual(ifaces["GE1/0/12"]["in_errors"], 15234)
        self.assertEqual(ifaces["GE1/0/12"]["out_errors"], 128)
        log = parsers.parse_log(out["log"])
        self.assertTrue(any("CRC" in ln for ln in log["error_lines"]))

    def test_empty_input_no_crash(self):
        self.assertIsNone(parsers.parse_cpu(""))
        self.assertEqual(parsers.parse_interfaces(""), [])
        self.assertEqual(parsers.parse_lldp(""), [])


class TestWhitelist(unittest.TestCase):
    def test_allowed(self):
        for cmd in ["display cpu-usage", "show interfaces", "display interface brief",
                    "ping 10.0.0.1", "tracert 10.0.0.254", "show ip route",
                    "display current-configuration"]:
            ok, reason = validate_readonly_command(cmd)
            self.assertTrue(ok, f"{cmd} 应放行却被拦截：{reason}")

    def test_blocked(self):
        for cmd in ["system-view", "configure terminal", "undo vlan 10",
                    "reset saved-configuration", "delete flash:/x.cfg", "save",
                    "display cpu-usage; reboot", "show run | redirect tftp://1.2.3.4/x",
                    "display version > file.txt", "reload", "shutdown",
                    "interface GigabitEthernet0/0/1", "", "ping 10.0.0.1 && reboot"]:
            ok, _ = validate_readonly_command(cmd)
            self.assertFalse(ok, f"{cmd} 应拦截却放行")


class TestCrypto(unittest.TestCase):
    def test_password_and_fernet_roundtrip(self):
        pw_salt, kdf_salt = crypto.new_salt(), crypto.new_salt()
        h = crypto.hash_password("MyMaster#2026", pw_salt)
        self.assertTrue(crypto.verify_password("MyMaster#2026", pw_salt, h))
        self.assertFalse(crypto.verify_password("wrong-password", pw_salt, h))
        key = crypto.derive_fernet_key("MyMaster#2026", kdf_salt)
        token = crypto.encrypt_text(key, "device-secret")
        self.assertNotIn("device-secret", token)
        self.assertEqual(crypto.decrypt_text(key, token), "device-secret")
        wrong_key = crypto.derive_fernet_key("other-password", kdf_salt)
        self.assertEqual(crypto.decrypt_text(wrong_key, token), "")


class TestRules(unittest.TestCase):
    def test_demo_anomalies_detected(self):
        core = parse_device_data(MOCK_BY_KEY["mock_huawei_core"]["outputs"])
        anomalies = evaluate_rules(core, THRESHOLDS)
        cats = {(a["level"], a["category"]) for a in anomalies}
        self.assertIn(("warn", "CPU"), cats)
        self.assertIn(("warn", "接口状态"), cats)

        acc = parse_device_data(MOCK_BY_KEY["mock_h3c_acc"]["outputs"])
        anomalies = evaluate_rules(acc, THRESHOLDS)
        self.assertTrue(any(a["level"] == "crit" and a["category"] == "接口错包"
                            for a in anomalies))

    def test_healthy_no_anomaly(self):
        data = {"cpu_percent": 20, "memory_percent": 30,
                "interfaces": [{"name": "GE0/0/1", "status": "up",
                                "in_errors": 0, "out_errors": 0}],
                "routes": {"total": 10, "has_default": True},
                "log": {"error_lines": []},
                "environment": {"temperature_c": 40, "power": "Normal", "fan": "Normal"}}
        self.assertEqual(evaluate_rules(data, THRESHOLDS), [])


class TestAnthropicAdapter(unittest.TestCase):
    def test_request_conversion(self):
        messages = [
            {"role": "system", "content": "你是助手"},
            {"role": "user", "content": "核心交换机健康吗"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "toolu_1", "type": "function",
                 "function": {"name": "list_devices", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "toolu_1", "content": "[{\"id\":1}]"},
        ]
        tools = [{"type": "function", "function": {
            "name": "list_devices", "description": "列设备",
            "parameters": {"type": "object", "properties": {}}}}]
        payload = llm.to_anthropic_request(messages, tools, "claude-sonnet-4-5", 1024)
        self.assertEqual(payload["system"], "你是助手")
        self.assertEqual(payload["model"], "claude-sonnet-4-5")
        self.assertEqual(payload["tools"][0]["name"], "list_devices")
        self.assertIn("input_schema", payload["tools"][0])
        assistant = payload["messages"][1]
        self.assertEqual(assistant["content"][0]["type"], "tool_use")
        self.assertEqual(assistant["content"][0]["id"], "toolu_1")
        tool_msg = payload["messages"][2]
        self.assertEqual(tool_msg["role"], "user")
        self.assertEqual(tool_msg["content"][0]["type"], "tool_result")
        self.assertEqual(tool_msg["content"][0]["tool_use_id"], "toolu_1")

    def test_response_parse_tool_use(self):
        data = {"content": [
            {"type": "text", "text": "我来查一下。"},
            {"type": "tool_use", "id": "toolu_9", "name": "run_readonly_command",
             "input": {"device_id": 1, "command": "display cpu-usage"}},
        ], "stop_reason": "tool_use"}
        parsed = llm.parse_anthropic_response(data)
        self.assertEqual(parsed["content"], "我来查一下。")
        self.assertEqual(len(parsed["tool_calls"]), 1)
        call = parsed["tool_calls"][0]
        self.assertEqual(call["id"], "toolu_9")
        self.assertEqual(call["function"]["name"], "run_readonly_command")
        self.assertEqual(json.loads(call["function"]["arguments"])["device_id"], 1)

    def test_response_parse_text_only(self):
        parsed = llm.parse_anthropic_response(
            {"content": [{"type": "text", "text": "你好"}], "stop_reason": "end_turn"})
        self.assertEqual(parsed["content"], "你好")
        self.assertEqual(parsed["tool_calls"], [])


class TestLLMConfig(unittest.TestCase):
    def test_mask_key(self):
        self.assertEqual(llm.mask_key("sk-abcdef123456"), "••••3456")
        self.assertEqual(llm.mask_key(""), "")

    def test_provider_defaults(self):
        self.assertEqual(llm.PROVIDERS["ollama"]["default_base_url"], "http://localhost:11434")
        self.assertEqual(llm.PROVIDERS["openai"]["default_base_url"], "https://api.openai.com/v1")
        self.assertEqual(llm.PROVIDERS["anthropic"]["default_base_url"], "https://api.anthropic.com")
        self.assertEqual(llm.PROVIDERS["custom"]["default_base_url"], "")

    def test_tool_unsupported_detection(self):
        self.assertTrue(llm._looks_like_tool_unsupported(
            400, '{"error":"tools are not supported by this model"}'))
        self.assertFalse(llm._looks_like_tool_unsupported(401, "invalid api key"))


if __name__ == "__main__":
    unittest.main()
