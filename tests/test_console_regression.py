"""v1.2.1 真机回归测试：Console 首字符损坏、提示符同步、LLDP 未开启。"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-"))

from app import db, inspection  # noqa: E402
from app.devices import parsers  # noqa: E402
from app.devices.console_protocol import (  # noqa: E402
    ByteStream, ConsoleError, ConsoleSession)
from app.devices.serial_transport import SerialStream  # noqa: E402
from app.devices.transport import SSHTransport  # noqa: E402


class ScriptedStream(ByteStream):
    def __init__(self, on_write, initial=b""):
        self.on_write = on_write
        self._out = bytearray(initial)
        self.written = []

    def read_chunk(self, timeout):
        if self._out:
            chunk = bytes(self._out[:4096])
            del self._out[:4096]
            return chunk
        return b""

    def write(self, data):
        self.written.append(bytes(data))
        response = self.on_write(bytes(data), self)
        if response:
            self._out += response if isinstance(response, bytes) else response.encode()

    def close(self):
        pass

    def written_text(self):
        return b"".join(self.written).decode("utf-8", "replace")


def logged_in_session(stream):
    session = ConsoleSession(stream, vendor="huawei", username="admin",
                             password="secret", timeout=3, login_timeout=3,
                             recovery_timeout=0.1, prompt_settle_seconds=0)
    session.logged_in = True
    session.prompt = "<HW>"
    session.hostname = "HW"
    session.mode = "user"
    session.paging_disabled = True
    return session


class TestFirstCharacterCorruption(unittest.TestCase):
    def test_readonly_command_retries_once_after_corrupted_echo(self):
        attempts = {"config": 0}

        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if not line:
                return "<HW>"
            if line == "display current-configuration":
                attempts["config"] += 1
                if attempts["config"] == 1:
                    return ("�isplay current-configuration\r\n"
                            "         ^\r\n"
                            "Error: Unrecognized command found at '^' position.\r\n"
                            "<HW>")
                return ("display current-configuration\r\n"
                        "sysname HW-CORE\r\nreturn\r\n<HW>")
            return f"{line}\r\n<HW>"

        stream = ScriptedStream(on_write)
        session = logged_in_session(stream)
        output = session.run_command("display current-configuration",
                                     allow_retry=True)
        self.assertIn("sysname HW-CORE", output)
        self.assertEqual(attempts["config"], 2)
        # 重发前必须先空回车同步提示符
        self.assertIn(b"\r\n", stream.written)

    def test_readonly_command_still_corrupted_raises_not_completed(self):
        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if not line:
                return "<HW>"
            return ("�isplay version\r\nError: Unrecognized command\r\n<HW>")

        session = logged_in_session(ScriptedStream(on_write))
        with self.assertRaises(ConsoleError) as ctx:
            session.run_command("display version", allow_retry=True)
        self.assertIn("自动重发一次仍未恢复", str(ctx.exception))

    def test_change_command_never_auto_retries(self):
        counts = {"config_line": 0}

        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if not line:
                return "[HW]" if counts["config_line"] else "<HW>"
            if line == "system-view":
                return "system-view\r\n[HW]"
            if line == "lldp enable":
                counts["config_line"] += 1
                return ("�ldp enable\r\n"
                        "Error: Unrecognized command found at '^' position.\r\n"
                        "[HW]")
            if line == "return":
                return "return\r\n<HW>"
            return f"{line}\r\n[HW]"

        stream = ScriptedStream(on_write)
        session = logged_in_session(stream)
        with self.assertRaises(ConsoleError) as ctx:
            session.send_config(["lldp enable"])
        self.assertIn("未自动重发", str(ctx.exception))
        self.assertEqual(counts["config_line"], 1)
        self.assertEqual(stream.written_text().count("lldp enable"), 1)

    def test_login_synchronizes_prompt_before_paging_and_first_command(self):
        state = {"stage": "username"}

        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if state["stage"] == "username":
                if not line:
                    return "Username:"
                state["stage"] = "password"
                return f"{line}\r\nPassword:"
            if state["stage"] == "password":
                state["stage"] = "logged_in"
                return "\r\nWelcome\r\n<HW>"
            if not line:
                return "<HW>"
            if line == "screen-length 0 temporary":
                return line + "\r\n<HW>"
            if line == "display version":
                return line + "\r\nHUAWEI S5735\r\n<HW>"
            return f"{line}\r\n<HW>"

        stream = ScriptedStream(
            on_write, initial=b"Huawei VRP S5735\r\nUsername:")
        session = ConsoleSession(
            stream, vendor="huawei", username="admin", password="secret",
            timeout=3, login_timeout=3, recovery_timeout=0.1,
            prompt_settle_seconds=0)
        self.assertEqual(session.login(), "<HW>")
        written = stream.written
        paging_idx = written.index(b"screen-length 0 temporary\r\n")
        # 登录后、关分页前至少有一次空回车同步；关分页后还有一次
        self.assertIn(b"\r\n", written[:paging_idx])
        self.assertIn(b"\r\n", written[paging_idx + 1:])
        self.assertIn("S5735", session.run_command(
            "display version", allow_retry=True))

    def test_paging_disable_retries_after_corrupted_echo(self):
        attempts = {"paging": 0}

        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if not line:
                return "<HW>"
            if line == "screen-length 0 temporary":
                attempts["paging"] += 1
                if attempts["paging"] == 1:
                    return ("�creen-length 0 temporary\r\n"
                            "Error: Unrecognized command\r\n<HW>")
                return line + "\r\n<HW>"
            return f"{line}\r\n<HW>"

        stream = ScriptedStream(on_write, initial=b"Huawei VRP\r\n<HW>")
        session = ConsoleSession(
            stream, vendor="huawei", username="admin", password="secret",
            timeout=3, login_timeout=3, recovery_timeout=0.1,
            prompt_settle_seconds=0)
        session.login()
        self.assertTrue(session.paging_disabled)
        self.assertEqual(attempts["paging"], 2)

    def test_residual_output_drained_before_command(self):
        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if line == "display version":
                return line + "\r\nHUAWEI S5735\r\n<HW>"
            return "<HW>"

        stream = ScriptedStream(on_write)
        session = logged_in_session(stream)
        session.prompt_settle_seconds = 0.01
        session._pending = "Info: delayed log line\r\n<HW>"
        output = session.run_command("display version", allow_retry=True)
        self.assertIn("S5735", output)
        self.assertNotIn("delayed log", output)


class TestSerialPacingAndSshRetry(unittest.TestCase):
    def test_serial_stream_paces_bytes(self):
        class FakeSerial:
            def __init__(self):
                self.writes = []
                self.flushes = 0

            def write(self, data):
                self.writes.append(bytes(data))
                return len(data)

            def flush(self):
                self.flushes += 1

            def close(self):
                pass

        fake = FakeSerial()
        stream = SerialStream(fake, char_delay=0.002)
        with mock.patch("app.devices.serial_transport.time.sleep") as sleep:
            stream.write(b"display\r\n")
        self.assertEqual(b"".join(fake.writes), b"display\r\n")
        self.assertTrue(all(len(w) == 1 for w in fake.writes))
        self.assertEqual(sleep.call_count, len(b"display\r\n") - 1)

    def test_ssh_readonly_retries_once_on_command_error(self):
        class FakeConn:
            def __init__(self):
                self.calls = []

            def send_command(self, command, read_timeout=60):
                self.calls.append((command, read_timeout))
                if len(self.calls) == 1:
                    return "Error: Unrecognized command found at '^' position."
                return "sysname HW-CORE"

        transport = SSHTransport(
            {"vendor": "huawei", "ip": "192.0.2.1", "username": "admin"},
            "secret")
        transport._conn = FakeConn()
        with mock.patch.object(transport, "_synchronize_prompt") as sync:
            output = transport.run_command("display current-configuration")
        self.assertIn("sysname", output)
        self.assertEqual(len(transport._conn.calls), 2)
        self.assertEqual(transport._conn.calls[0][1], 180)
        sync.assert_called_once()


class TestLldpDisabled(unittest.TestCase):
    def test_detect_four_vendor_wording(self):
        samples = [
            "Info: Global LLDP is not enabled.",
            "Error: LLDP is not enabled globally.",
            "% LLDP is disabled",
            "LLDP is not enabled",
            "LLDP 未开启",
        ]
        for text in samples:
            with self.subTest(text=text):
                self.assertTrue(parsers.detect_lldp_disabled(text))
        self.assertFalse(parsers.detect_lldp_disabled(
            "Local Interface: GE0/0/1 Neighbor Device: SW2"))

    def test_inspection_status_and_anomaly(self):
        data = inspection.parse_device_data(
            {"lldp": "Info: Global LLDP is not enabled."})
        self.assertEqual(data["lldp_status"], "disabled")
        self.assertEqual(data["lldp_neighbors"], [])
        anomalies = inspection.evaluate_rules(data, {})
        self.assertTrue(any(
            a["category"] == "LLDP" and "拓扑无法自动发现" in a["message"]
            and "审批" in a["message"] for a in anomalies))

    def test_topology_warning_with_approval_suggestion(self):
        db.init_db()
        for table in ("inspection_results", "inspections",
                      "topology_overrides", "devices"):
            db.execute(f"DELETE FROM {table}")
        device_id = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, status, created_at)"
            " VALUES ('华为真机', 'huawei', '', '', 22, 'admin', '',"
            " '默认分组', 0, 'online', ?)", (db.now_iso(),))
        inspection_id = db.execute(
            "INSERT INTO inspections(started_at, status) VALUES (?, 'done')",
            (db.now_iso(),))
        data = inspection.parse_device_data(
            {"lldp": "Info: Global LLDP is not enabled."})
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id,"
            " device_name, status, data_json, raw_json, anomalies_json)"
            " VALUES (?, ?, '华为真机', 'ok', ?, ?, '[]')",
            (inspection_id, device_id, db.dumps(data),
             db.dumps({"lldp": "Info: Global LLDP is not enabled."})))
        topo = inspection.build_topology()
        self.assertEqual(topo["links"], [])
        self.assertEqual(len(topo["warnings"]), 1)
        warning = topo["warnings"][0]
        self.assertEqual(warning["kind"], "lldp_disabled")
        self.assertEqual(warning["suggested_command"], "lldp enable")
        self.assertTrue(warning["approval_required"])
        self.assertIn("未开启 LLDP", warning["message"])


if __name__ == "__main__":
    unittest.main()


class TestGenericRobustnessMatrix(unittest.TestCase):
    def test_prompt_matrix_four_vendors_and_unknown(self):
        from app.devices.console_protocol import detect_prompt
        cases = [
            ("<HW-CORE>", "huawei", "user"),
            ("[HW-CORE-GigabitEthernet0/0/1]", "huawei", "config"),
            ("[H3C-CORE]", "h3c", "config"),
            ("Ruijie>", "ruijie", "user"),
            ("Ruijie#", "ruijie", "privileged"),
            ("Cisco(config-if)#", "cisco", "config"),
            ("Unknown-Switch#", "unknown", "privileged"),
            ("核心交换机]", "unknown", "config"),
        ]
        for prompt, vendor, mode in cases:
            with self.subTest(prompt=prompt):
                info = detect_prompt(prompt, vendor)
                self.assertIsNotNone(info)
                self.assertEqual(info["mode"], mode)

    def test_unknown_vendor_login_paging_and_gbk_output(self):
        def on_write(data, _stream):
            line = data.decode("utf-8", "replace").strip()
            if line == "show version":
                return ("show version\r\n设备型号 XYZ-100\r\n"
                        "Press SPACE to continue").encode("gbk")
            if data == b" ":
                return "第二页内容\r\nSwitch-01#".encode("gbk")
            return "Switch-01#"
        stream = ScriptedStream(on_write, initial="Welcome\r\nSwitch-01#".encode())
        session = ConsoleSession(stream, vendor="unknown", username="",
                                 password="", timeout=2, login_timeout=2,
                                 recovery_timeout=0.1, prompt_settle_seconds=0)
        session.login()
        self.assertEqual(session.vendor, "unknown")
        output = session.run_command("show version", allow_retry=True)
        self.assertIn("设备型号 XYZ-100", output)
        self.assertIn("第二页内容", output)
        self.assertNotIn("�", output)

    def test_error_classification_matrix(self):
        from app.devices.command_errors import classify_device_error
        cases = [
            ("Error: Unrecognized command found at '^' position.",
             "display current-configuration", "cisco", "command_not_found",
             "show running-config"),
            ("% Invalid input detected at '^' marker.",
             "show running-config", "huawei", "command_not_found",
             "display current-configuration"),
            ("% Ambiguous command", "show in", "cisco", "syntax_error", ""),
            ("Error: Permission denied", "display version", "huawei",
             "permission_denied", ""),
            ("Please enter system view first", "lldp enable", "huawei",
             "wrong_mode", ""),
            ("Info: Global LLDP is not enabled.",
             "display lldp neighbor brief", "huawei", "feature_disabled", ""),
            ("Error: something odd happened", "display version", "unknown",
             "unknown_error", ""),
        ]
        for output, command, vendor, category, equivalent in cases:
            with self.subTest(category=category, vendor=vendor):
                result = classify_device_error(output, command, vendor)
                self.assertEqual(result["category"], category)
                self.assertTrue(result["suggested_action"])
                if equivalent:
                    self.assertEqual(result["equivalent_command"], equivalent)
        lldp = classify_device_error(
            "Info: Global LLDP is not enabled.",
            "display lldp neighbor brief", "huawei")
        self.assertTrue(lldp["approval_required"])
        self.assertEqual(lldp["enable_command"], "lldp enable")

    def test_serial_readonly_reconnects_once_after_disconnect(self):
        from app.devices.serial_transport import SerialTransport
        from app.devices.transport import TransportError
        device = {"vendor": "huawei", "connection_type": "console",
                  "serial_port": "COM77", "baudrate": 9600}
        transport = SerialTransport(device, "secret")
        sessions = []

        class FakeSession:
            def __init__(self, fail):
                self.fail = fail
            def run_command(self, command, allow_retry=False):
                if self.fail:
                    raise TransportError("串口已断开")
                return "version ok"
            def close(self):
                pass
        def fake_connect():
            session = FakeSession(fail=not sessions)
            sessions.append(session)
            transport.session = session
            return session
        with mock.patch.object(transport, "_connect", side_effect=fake_connect):
            self.assertEqual(transport.run_command("display version"),
                             "version ok")
        self.assertEqual(len(sessions), 2)

    def test_ssh_readonly_reconnects_once_after_disconnect(self):
        from app.devices.transport import TransportError
        transport = SSHTransport({"vendor": "unknown", "ip": "10.0.0.1"}, "x")
        attempts = {"n": 0}
        def once(command):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise TransportError("channel closed")
            return "ok"
        with mock.patch.object(transport, "_run_command_once", side_effect=once):
            self.assertEqual(transport.run_command("show version"), "ok")
        self.assertEqual(attempts["n"], 2)

    def test_parse_degradation_isolates_single_item(self):
        raw = {"version": "完全无法解析的回显", "cpu": "CPU Usage: 42%",
               "memory": "Memory Usage: 55%", "interfaces": "",
               "routes": "", "log": "", "lldp": "Info: Global LLDP is not enabled.",
               "environment": ""}
        data = inspection.parse_device_data(raw)
        self.assertEqual(data["cpu_percent"], 42.0)
        self.assertEqual(data["parse_status"]["version"], "unstructured")
        self.assertEqual(data["parse_status"]["lldp"], "disabled")
        anomalies = inspection.evaluate_rules(data, inspection.get_thresholds())
        self.assertTrue(any("未结构化" in a["message"] for a in anomalies))
        self.assertTrue(any("LLDP" in a["message"] for a in anomalies))


class TestAgentSummaryContract(unittest.TestCase):
    def test_structured_tool_result_key_fields_and_classification(self):
        from app import agent
        result = agent.structured_command_result(
            {"id": 1, "name": "核心", "vendor": "huawei"},
            "display cpu-usage", "CPU Usage: 87%")
        self.assertEqual(result["key_fields"]["cpu_percent"], 87.0)
        self.assertEqual(result["parse_status"], "structured")
        self.assertIn("raw_excerpt", result)
        lldp = agent.structured_command_result(
            {"id": 1, "name": "核心", "vendor": "huawei"},
            "display lldp neighbor brief",
            "Info: Global LLDP is not enabled.")
        self.assertEqual(lldp["status"], "feature_disabled")
        self.assertTrue(
            lldp["error_classification"]["approval_required"])

    def test_system_prompt_requires_conclusion_first_summary(self):
        from app import agent
        for phrase in ("先给一句话结论", "关键发现", "下一步建议",
                       "正文不要倾倒大段回显", "error_classification",
                       "equivalent_command"):
            self.assertIn(phrase, agent.SYSTEM_PROMPT)

    def test_fake_llm_receives_summary_prompt(self):
        from app import agent
        captured = {}
        def fake_chat(config, messages, tools):
            captured["messages"] = messages
            return {"content": "结论：正常。", "tool_calls": []}
        with mock.patch.object(agent.llm, "get_llm_config", return_value={}), \
             mock.patch.object(agent.llm, "check_available",
                               return_value=(True, "")), \
             mock.patch.object(agent.llm, "chat_completion",
                               side_effect=fake_chat):
            result = agent.run_agent(
                {"username": "admin", "fernet_key": b"x"}, [], "查一下 CPU")
        self.assertEqual(result["reply"], "结论：正常。")
        self.assertIn("先给一句话结论",
                      captured["messages"][0]["content"])

    def test_frontend_markdown_escapes_before_rendering(self):
        from pathlib import Path
        html = (Path(__file__).parent.parent / "app" / "static"
                / "index.html").read_text(encoding="utf-8")
        self.assertIn("const inline = s => esc(s)", html)
        self.assertIn("renderAssistantAnswer(text)", html)
        self.assertIn("toolActivityHtml", html)
        self.assertIn("完整回显见终端区与审计记录", html)
        self.assertNotIn("tool-card", html)
