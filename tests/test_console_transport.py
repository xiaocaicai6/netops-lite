"""Console 串口协议与传输层测试。

覆盖：四厂商登录状态机（脚本回显流）、提示符判定、分页关闭命令、--More--、
首次改密、认证失败、超时恢复、波特率探测、串口独占锁、开局命令、
密码恢复引导、开机日志分析、Mock Console 巡检/备份/下发/回滚/终端捕获，
以及（本机有 pyserial + socat 时）真实 pyserial 虚拟串口集成测试。
运行：python -m unittest tests.test_console_transport -v
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-"))

from app.devices.console_protocol import (  # noqa: E402
    ByteStream, ChangePasswordRequired, ConsoleAuthError, ConsoleSession,
    ConsoleTimeoutError, analyze_boot_log, detect_baudrate, detect_prompt,
    identify_vendor_model, initial_config_commands, password_recovery_guide)
from app.devices.mock_data import (  # noqa: E402
    MOCK_BY_KEY, MOCK_CONSOLE_DEVICE, MOCK_DEVICES)
from app.devices.serial_transport import (  # noqa: E402
    MockSerialTransport, SerialTransport, acquire_serial_port,
    list_serial_ports, make_raw_console, release_serial_port,
    serial_port_in_use, serial_ports_status)
from app.devices.transport import (  # noqa: E402
    MockTransport, TransportError, make_transport, reset_mock_state)


# ---------------------------------------------------------------------------
# 脚本回显流与四厂商模拟设备
# ---------------------------------------------------------------------------
class ScriptedStream(ByteStream):
    """按 on_write 回调生成回显的字节流，可按 chunk_size 切分模拟碎片到达。"""

    def __init__(self, on_write, initial=b"", chunk_size=4096):
        self.on_write = on_write
        self._out = bytearray(initial)
        self.chunk_size = chunk_size
        self.written = []
        self.closed = False

    def read_chunk(self, timeout):
        if self._out:
            chunk = bytes(self._out[:self.chunk_size])
            del self._out[:self.chunk_size]
            return chunk
        if timeout:
            time.sleep(min(timeout, 0.01))
        return b""

    def write(self, data):
        self.written.append(bytes(data))
        response = self.on_write(bytes(data), self)
        if response:
            self._out += response if isinstance(response, bytes) \
                else response.encode()

    def close(self):
        self.closed = True

    def written_text(self):
        return b"".join(self.written).decode("utf-8", "replace")


VENDOR_SIM = {
    "huawei": {
        "banner": "Huawei Versatile Routing Platform Software\r\n"
                  "VRP (R) software, Version 5.170 (S5735 V200R021C00)\r\n"
                  "HUAWEI S5735-L24T4S-A uptime is 3 days\r\n",
        "prompt": "<HW>", "priv_prompt": "<HW>", "config_prompt": "[HW]",
        "paging": "screen-length 0 temporary", "enter": "system-view",
        "exit": "return", "enable": "super",
        "version_cmd": "display version",
        "version_out": "HUAWEI S5735-L24T4S-A VRP Version 5.170",
    },
    "h3c": {
        "banner": "H3C Comware Software, Version 7.1.070\r\n"
                  "H3C S5130S-52S-EI uptime is 45 days\r\n",
        "prompt": "<H3C>", "priv_prompt": "<H3C>", "config_prompt": "[H3C]",
        "paging": "screen-length disable", "enter": "system-view",
        "exit": "return", "enable": "super",
        "version_cmd": "display version",
        "version_out": "H3C S5130S-52S-EI Comware Version 7.1.070",
    },
    "ruijie": {
        "banner": "Ruijie Networks RG-S5750C-28GT4XS-H\r\n"
                  "System software Version 12.5(4)B0701\r\n",
        "prompt": "RJ>", "priv_prompt": "RJ#", "config_prompt": "RJ(config)#",
        "paging": "terminal length 0", "enter": "configure terminal",
        "exit": "end", "enable": "enable",
        "version_cmd": "show version",
        "version_out": "Ruijie RG-S5750C-28GT4XS-H Version 12.5",
    },
    "cisco": {
        "banner": "Cisco IOS XE Software, Version 17.09\r\n"
                  "Cisco Catalyst 9300 Series Switch\r\n",
        "prompt": "SW>", "priv_prompt": "SW#", "config_prompt": "SW(config)#",
        "paging": "terminal length 0", "enter": "configure terminal",
        "exit": "end", "enable": "enable",
        "version_cmd": "show version",
        "version_out": "Cisco Catalyst 9300 IOS XE 17.09",
    },
}


def make_vendor_stream(vendor, chunk_size=7):
    """四厂商模拟设备：横幅→Username→Password→提示符→enable/super→配置模式。"""
    sim = VENDOR_SIM[vendor]
    state = {"stage": "username", "mode": "user"}

    def current_prompt():
        if state["mode"] == "config":
            return sim["config_prompt"]
        if state["mode"] == "privileged":
            return sim["priv_prompt"]
        return sim["prompt"]

    def on_write(data, _stream):
        line = data.decode("utf-8", "replace").strip()
        if state["stage"] == "username":
            if not line:
                return "Username:"
            state["stage"] = "password"
            return f"{line}\r\nPassword:"
        if state["stage"] == "password":
            state["stage"] = "logged_in"
            return f"\r\nWelcome\r\n{current_prompt()}"
        if state["stage"] == "enable_password":
            state["stage"] = "logged_in"
            state["mode"] = "privileged"
            return f"\r\n{current_prompt()}"
        echo = f"{line}\r\n" if line else ""
        if not line:
            return current_prompt()
        if line == sim["paging"]:
            return echo + current_prompt()
        if line == sim["enable"]:
            state["stage"] = "enable_password"
            return echo + "Password:"
        if line == sim["enter"]:
            state["mode"] = "config"
            return echo + current_prompt()
        if line == sim["exit"]:
            state["mode"] = "privileged" if vendor in ("ruijie", "cisco") else "user"
            return echo + current_prompt()
        if line == sim["version_cmd"]:
            return echo + sim["version_out"] + "\r\n" + current_prompt()
        return echo + current_prompt()

    return ScriptedStream(on_write, initial=(sim["banner"] + "Username:").encode(),
                          chunk_size=chunk_size)


class TestPromptDetection(unittest.TestCase):
    def test_prompts(self):
        cases = [
            ("output\r\n<HUAWEI>", "huawei", "user", "HUAWEI"),
            ("[HUAWEI]", "huawei", "config", "HUAWEI"),
            ("[HUAWEI-GigabitEthernet0/0/1]", "huawei", "config", "HUAWEI"),
            ("<H3C>", "h3c", "user", "H3C"),
            ("[H3C-Vlan-interface10]", "h3c", "config", "H3C"),
            ("Router>", "cisco", "user", "Router"),
            ("Router#", "cisco", "privileged", "Router"),
            ("Router(config)#", "cisco", "config", "Router"),
            ("Router(config-if)#", "ruijie", "config", "Router"),
            ("SW-CORE-01#", None, "privileged", "SW-CORE-01"),
        ]
        for text, vendor, mode, hostname in cases:
            with self.subTest(text=text):
                info = detect_prompt(text, vendor)
                self.assertIsNotNone(info)
                self.assertEqual(info["mode"], mode)
                self.assertEqual(info["hostname"], hostname)

    def test_non_prompts(self):
        for text in ("", "Username:", "Password:", "display version",
                     "Interface GE0/0/1 is up", "---- More ----"):
            self.assertIsNone(detect_prompt(text, "huawei"), text)
            self.assertIsNone(detect_prompt(text, "cisco"), text)

    def test_config_subview(self):
        info = detect_prompt("[HW-GigabitEthernet0/0/1]", "huawei")
        self.assertEqual(info["subview"], "GigabitEthernet0/0/1")
        info = detect_prompt("Router(config-if)#", "cisco")
        self.assertEqual(info["subview"], "config-if")


class TestVendorLoginStateMachine(unittest.TestCase):
    def test_login_four_vendors(self):
        for vendor, sim in VENDOR_SIM.items():
            with self.subTest(vendor=vendor):
                stream = make_vendor_stream(vendor)
                session = ConsoleSession(
                    stream, vendor=vendor, username="admin", password="secret",
                    enable_password="enable-secret",
                    timeout=5, login_timeout=5, recovery_timeout=0.2)
                prompt = session.login()
                self.assertEqual(prompt, sim["priv_prompt"])
                self.assertTrue(session.logged_in)
                self.assertTrue(session.privileged)
                self.assertTrue(session.paging_disabled)
                self.assertEqual(session.detected_vendor, vendor)
                written = stream.written_text()
                self.assertIn("admin", written)
                self.assertIn(sim["enable"], written)
                # 分页关闭命令必须按厂商发送
                self.assertIn(sim["paging"], written)
                out = session.run_command(sim["version_cmd"])
                self.assertIn(sim["version_out"], out)
                # send_config 自动进出配置模式（导航行被跳过不重复发送）
                session.send_config([sim["enter"], "description TEST", sim["exit"]])
                written = stream.written_text()
                self.assertEqual(written.count(sim["enter"]), 1)
                self.assertEqual(written.count(sim["exit"]), 1)
                self.assertIn("description TEST", written)
                session.close()
                session.close()  # 可重复关闭

    def test_auth_failure(self):
        def on_write(data, _s):
            line = data.decode().strip()
            if line == "admin":
                return "admin\r\nPassword:"
            if line == "wrong":
                return "\r\n% Login invalid\r\nUsername:"
            return "Username:"

        stream = ScriptedStream(on_write, initial=b"Username:")
        session = ConsoleSession(stream, vendor="cisco", username="admin",
                                 password="wrong", login_timeout=3,
                                 recovery_timeout=0.1)
        with self.assertRaises(ConsoleAuthError):
            session.login()

    def test_first_login_change_password(self):
        def make_stream():
            state = {"stage": "username"}

            def on_write(data, _s):
                line = data.decode().strip()
                stage = state["stage"]
                if stage == "username":
                    if not line:
                        return "Username:"
                    state["stage"] = "password"
                    return "admin\r\nPassword:"
                if stage == "password":
                    state["stage"] = "old"
                    return ("\r\nWarning: The initial password poses security "
                            "risks. Please change the password.\r\nOld password:")
                if stage == "old":
                    state["stage"] = "new"
                    return "\r\nNew password:"
                if stage == "new":
                    state["stage"] = "confirm"
                    return "\r\nConfirm password:"
                if stage == "confirm":
                    state["stage"] = "done"
                    return "\r\nInfo: Password changed.\r\n<HW>"
                if line == "screen-length 0 temporary":
                    return line + "\r\n<HW>"
                return "<HW>"

            return ScriptedStream(on_write, initial=b"Huawei\r\nUsername:")

        # 提供了新密码：走完改密流程
        stream = make_stream()
        session = ConsoleSession(stream, vendor="huawei", username="admin",
                                 password="Admin@123", new_password="NewPass@456",
                                 login_timeout=3, recovery_timeout=0.1)
        self.assertEqual(session.login(), "<HW>")
        self.assertIn("NewPass@456", stream.written_text())
        session.close()

        # 未提供新密码：明确报错，不卡死
        stream = make_stream()
        session = ConsoleSession(stream, vendor="huawei", username="admin",
                                 password="Admin@123", login_timeout=3,
                                 recovery_timeout=0.1)
        with self.assertRaises(ChangePasswordRequired):
            session.login()


class TestMorePagingAndTimeout(unittest.TestCase):
    def _prompt_only_stream(self, on_command):
        state = {"logged": False}

        def on_write(data, stream):
            line = data.decode("utf-8", "replace").strip()
            if data == b" ":
                return on_command("__SPACE__", stream)
            if not state["logged"]:
                state["logged"] = True
                return "\r\n<HW>"
            if line in ("", "screen-length 0 temporary"):
                return (line + "\r\n<HW>") if line else "<HW>"
            return on_command(line, stream)

        return ScriptedStream(on_write, initial=b"Huawei S5735\r\n<HW>")

    def test_more_paging(self):
        def on_command(line, _s):
            if line == "display current-configuration":
                return ("display current-configuration\r\nline1\r\nline2\r\n"
                        "---- More ----")
            if line == "__SPACE__":
                return "\r\nline3\r\nline4\r\n<HW>"
            return "<HW>"

        stream = self._prompt_only_stream(on_command)
        session = ConsoleSession(stream, vendor="huawei", username="admin",
                                 timeout=3, login_timeout=3, recovery_timeout=0.1)
        session.login()
        out = session.run_command("display current-configuration")
        self.assertIn("line1", out)
        self.assertIn("line4", out)
        self.assertNotIn("More", out)
        self.assertIn(b" ", stream.written)  # 自动发送空格翻页
        session.close()

    def test_timeout_recovery_probe(self):
        def on_command(line, _s):
            if line == "display version":
                return "display version\r\nHUAWEI S5735\r\n<HW>"
            return None  # display hang 永不回显

        stream = self._prompt_only_stream(on_command)
        # Ctrl-C 后回车应能探测到提示符
        orig_on_write = stream.on_write

        def on_write(data, s):
            if data == b"\x03":
                return "^C\r\n"
            if data == b"\r\n" and b"\x03" in b"".join(s.written):
                return "<HW>"
            return orig_on_write(data, s)

        stream.on_write = on_write
        session = ConsoleSession(stream, vendor="huawei", username="admin",
                                 timeout=0.4, login_timeout=3,
                                 recovery_timeout=0.5)
        session.login()
        with self.assertRaises(ConsoleTimeoutError) as ctx:
            session.run_command("display hang")
        self.assertIn("恢复", str(ctx.exception))
        self.assertIn(b"\x03", stream.written)
        # 恢复后会话可继续使用
        self.assertIn("S5735", session.run_command("display version"))
        session.close()


class TestIdentifyAndBaudrate(unittest.TestCase):
    def test_identify_vendor_model(self):
        samples = [
            ("HUAWEI S5735-L24T4S-A Routing Switch", "huawei", "S5735-L24T4S-A"),
            ("H3C Comware Software\nH3C S5130S-52S-EI uptime", "h3c", "S5130S-52S-EI"),
            ("Ruijie Networks RG-S5750C-28GT4XS-H", "ruijie", "RG-S5750C-28GT4XS-H"),
            ("Cisco IOS XE\nCisco Catalyst 9300 Series", "cisco", "Catalyst 9300"),
            ("random text without clues", "unknown", ""),
        ]
        for text, vendor, model in samples:
            with self.subTest(vendor=vendor):
                result = identify_vendor_model(text)
                self.assertEqual(result["vendor"], vendor)
                self.assertEqual(result["model"], model)

    def test_detect_baudrate_skips_garbled(self):
        def factory(baud):
            if baud == 9600:
                return ScriptedStream(lambda d, s: b"\xff\xfe\x00\x9c\x80\x01" * 8)
            if baud == 115200:
                return ScriptedStream(
                    lambda d, s: b"Huawei VRP S5735\r\nUsername:")
            return ScriptedStream(lambda d, s: b"")

        result = detect_baudrate(factory, candidates=[9600, 115200, 57600],
                                 timeout_per_candidate=0.3)
        self.assertEqual(result["baudrate"], 115200)
        self.assertEqual(result["vendor"], "huawei")
        self.assertEqual(len(result["attempts"]), 2)

    def test_detect_baudrate_none(self):
        result = detect_baudrate(
            lambda baud: ScriptedStream(lambda d, s: b"\xff\x00\xfe" * 4),
            candidates=[9600, 19200], timeout_per_candidate=0.2)
        self.assertIsNone(result["baudrate"])
        self.assertEqual(len(result["attempts"]), 2)


class TestInitialConfig(unittest.TestCase):
    PARAMS = {"hostname": "SW-CORE-01", "mgmt_ip": "192.168.10.2",
              "prefix_length": 24, "gateway": "192.168.10.1",
              "username": "netops", "password": "Str0ng@Pass", "mgmt_vlan": 10}

    def test_four_vendors(self):
        expected = {
            "huawei": ["sysname SW-CORE-01", "interface Vlanif10",
                       "ip address 192.168.10.2 255.255.255.0",
                       "ip route-static 0.0.0.0 0.0.0.0 192.168.10.1",
                       "local-user netops password cipher Str0ng@Pass",
                       "stelnet server enable", "save"],
            "h3c": ["sysname SW-CORE-01", "interface Vlan-interface10",
                    "ip route-static 0.0.0.0 0 192.168.10.1",
                    "local-user netops class manage", "ssh server enable", "save"],
            "ruijie": ["hostname SW-CORE-01", "interface vlan 10",
                       "ip route 0.0.0.0 0.0.0.0 192.168.10.1",
                       "username netops privilege 15 password Str0ng@Pass",
                       "enable service ssh-server", "write"],
            "cisco": ["hostname SW-CORE-01", "interface Vlan10",
                      "ip route 0.0.0.0 0.0.0.0 192.168.10.1",
                      "username netops privilege 15 secret Str0ng@Pass",
                      "crypto key generate rsa modulus 2048",
                      "ip ssh version 2", "write memory"],
        }
        for vendor, fragments in expected.items():
            with self.subTest(vendor=vendor):
                cmds = initial_config_commands(vendor, self.PARAMS)
                joined = "\n".join(cmds)
                for fragment in fragments:
                    self.assertIn(fragment, joined)

    def test_netmask_param_and_validation(self):
        cmds = initial_config_commands(
            "huawei", dict(self.PARAMS, prefix_length=None,
                           netmask="255.255.255.128"))
        self.assertIn("ip address 192.168.10.2 255.255.255.128", "\n".join(cmds))
        bad_params = [
            dict(self.PARAMS, mgmt_ip="999.1.1.1"),
            dict(self.PARAMS, netmask="255.255.0.255", prefix_length=None),
            dict(self.PARAMS, prefix_length=33),
            dict(self.PARAMS, hostname="-bad host!"),
            dict(self.PARAMS, username="9bad user"),
            dict(self.PARAMS, password=""),
            dict(self.PARAMS, gateway="not-an-ip"),
            dict(self.PARAMS, mgmt_vlan=5000),
        ]
        for params in bad_params:
            with self.subTest(params=params):
                with self.assertRaises(ValueError):
                    initial_config_commands("huawei", params)
        with self.assertRaises(ValueError):
            initial_config_commands("unknown-vendor", self.PARAMS)


class TestRecoveryGuideAndBootLog(unittest.TestCase):
    def test_recovery_guide_four_vendors(self):
        keywords = {"huawei": "BootROM", "h3c": "BootWare",
                    "ruijie": "Boot", "cisco": "ROMMON"}
        for vendor, keyword in keywords.items():
            with self.subTest(vendor=vendor):
                steps = password_recovery_guide(vendor)
                self.assertGreaterEqual(len(steps), 6)
                for step in steps:
                    for key in ("id", "title", "detail", "warning",
                                "action_type", "action_value", "requires_confirm"):
                        self.assertIn(key, step)
                joined = " ".join(s["title"] + s["detail"] for s in steps)
                self.assertIn(keyword, joined)
                self.assertTrue(any(s["requires_confirm"] for s in steps))
        cisco = password_recovery_guide("cisco")
        self.assertTrue(any("0x2142" in s["detail"] + s["action_value"]
                            for s in cisco))
        with self.assertRaises(ValueError):
            password_recovery_guide("unknown")

    def test_analyze_boot_log(self):
        result = analyze_boot_log(MOCK_CONSOLE_DEVICE["boot_log"])
        self.assertTrue(result["boot_success"])
        self.assertEqual(result["severity"], "critical")
        self.assertTrue(any(f["category"] == "fan" for f in result["findings"]))

        cases = [
            ("File system is corrupt, please repair", "filesystem", "critical"),
            ("Error: configuration file not found", "filesystem", "warning"),
            ("% Invalid input detected at '^' marker", "config", "warning"),
            ("Power supply failed, redundancy lost", "power", "critical"),
            ("Warning: temperature too high", "temperature", "warning"),
            ("Kernel panic - not syncing", "system", "critical"),
        ]
        for text, category, severity in cases:
            with self.subTest(text=text):
                result = analyze_boot_log(text)
                self.assertTrue(any(f["category"] == category
                                    for f in result["findings"]))
                self.assertEqual(result["severity"], severity)

        ok = analyze_boot_log("Starting...\nPress ENTER to get started.\nUsername:")
        self.assertTrue(ok["boot_success"])
        self.assertEqual(ok["severity"], "info")

        empty = analyze_boot_log("")
        self.assertFalse(empty["boot_success"])
        self.assertIn("为空", empty["summary"])


class TestSerialLockAndPorts(unittest.TestCase):
    def test_lock_registry(self):
        owner = acquire_serial_port("COM9")
        try:
            self.assertTrue(serial_port_in_use("com9"))  # COM 口大小写不敏感
            with self.assertRaises(TransportError) as ctx:
                acquire_serial_port("COM9")
            self.assertIn("已被占用", str(ctx.exception))
        finally:
            release_serial_port("COM9", owner)
        self.assertFalse(serial_port_in_use("COM9"))
        release_serial_port("COM9", owner)  # 重复释放不报错

    def test_list_ports_no_crash(self):
        self.assertIsInstance(list_serial_ports(), list)
        status = serial_ports_status()
        self.assertIn("available", status)
        self.assertIn("ports", status)
        self.assertIn("hint", status)

    def test_serial_transport_lock_conflict(self):
        class FakeSerial:
            """最小 pyserial 替身：内部跑华为模拟设备脚本流。"""

            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.timeout = 0.2
                self._stream = make_vendor_stream("huawei", chunk_size=4096)
                self._buf = bytearray()
                self._write_buf = bytearray()

            @property
            def in_waiting(self):
                return len(self._buf)

            def read(self, n=1):
                if not self._buf:
                    self._buf += self._stream.read_chunk(0.05)
                chunk = bytes(self._buf[:n])
                del self._buf[:n]
                return chunk

            def write(self, data):
                # 真实 UART 按字节累积，设备在回车后才处理整行；
                # 串口节流逐字节发送时不能把每个字节当一条命令。
                self._write_buf += data
                while b"\n" in self._write_buf:
                    idx = self._write_buf.index(b"\n") + 1
                    line = bytes(self._write_buf[:idx])
                    del self._write_buf[:idx]
                    self._stream.write(line)
                return len(data)

            def flush(self):
                pass

            def close(self):
                self._stream.close()

        device = {"vendor": "huawei", "username": "admin",
                  "connection_type": "console", "serial_port": "COM9",
                  "baudrate": 9600, "data_bits": 8, "parity": "N", "stop_bits": 1}
        t1 = SerialTransport(device, "secret", serial_factory=FakeSerial,
                             login_timeout=3, command_timeout=3)
        t2 = SerialTransport(device, "secret", serial_factory=FakeSerial,
                             login_timeout=3, command_timeout=3)
        try:
            self.assertIn("S5735", t1.run_command("display version"))
            with self.assertRaises(TransportError) as ctx:
                t2.run_command("display version")
            self.assertIn("已被占用", str(ctx.exception))
        finally:
            t1.close()
            t1.close()  # 可重复关闭
        try:
            self.assertIn("S5735", t2.run_command("display version"))
        finally:
            t2.close()


class TestMockConsoleTransport(unittest.TestCase):
    def setUp(self):
        reset_mock_state()
        self.device = dict(MOCK_CONSOLE_DEVICE, is_mock=1)

    def tearDown(self):
        reset_mock_state()

    def test_console_device_not_in_mock_devices(self):
        self.assertEqual(len(MOCK_DEVICES), 3)
        self.assertNotIn("mock_console_huawei",
                         [d["mock_key"] for d in MOCK_DEVICES])
        self.assertIs(MOCK_BY_KEY["mock_console_huawei"], MOCK_CONSOLE_DEVICE)
        self.assertEqual(MOCK_CONSOLE_DEVICE["connection_type"], "console")

    def test_collect_backup_send_config_rollback(self):
        transport = make_transport(self.device, "")
        self.assertIsInstance(transport, MockSerialTransport)
        try:
            self.assertIn("S5735", transport.test_connection("huawei"))
            self.assertEqual(transport.detected_vendor, "huawei")
            self.assertIn("Huawei", transport.banner)
            raw = transport.collect(
                "huawei", ["version", "cpu", "memory", "interfaces", "log"])
            self.assertIn("CPU Usage: 23%", raw["cpu"])
            self.assertIn("GE0/0/1", raw["interfaces"])
            original = transport.run_command("display current-configuration")
            self.assertIn("sysname CONSOLE-HW", original)

            out = transport.send_config(
                ["system-view", "vlan batch 99", "return", "save"])
            self.assertIn("Save succeeded", out)  # 确认提示已自动应答
            changed = transport.run_command("display current-configuration")
            self.assertIn("vlan batch 99", changed)

            # 回滚：下发回滚点全文，配置恢复且变更消失
            transport.send_config(original.splitlines())
            rolled = transport.run_command("display current-configuration")
            self.assertIn("sysname CONSOLE-HW", rolled)
            self.assertNotIn("vlan batch 99", rolled)
        finally:
            transport.close()
            transport.close()

    def test_raw_terminal_and_boot_capture(self):
        raw = make_raw_console(self.device)
        try:
            data = self._read_until(raw, b"Username:")
            self.assertIn(b"Huawei", data)
            self.assertEqual(raw.detected_vendor, "huawei")
            raw.write("admin\r\n")
            self.assertIn(b"Password:", self._read_until(raw, b"Password:"))
            raw.write("any-password\r\n")
            self.assertIn(b"<CONSOLE-HW>",
                          self._read_until(raw, b"<CONSOLE-HW>"))
            # 分页：未关分页时拉长配置应出现 More，空格继续
            raw.write("display current-configuration\r\n")
            data = self._read_until(raw, b"More")
            self.assertIn(b"sysname CONSOLE-HW", data)
            raw.write(" ")
            self._read_until(raw, b"<CONSOLE-HW>")

            # 捕获开机日志：开始捕获后能读到 boot log（含风扇告警）
            raw.start_capture()
            data = self._read_until(raw, b"Username:")
            self.assertIn(b"Fan 2", data)
            captured = raw.stop_capture()
            self.assertIn("Fan 2", captured)
            analysis = analyze_boot_log(captured)
            self.assertTrue(any(f["category"] == "fan"
                                for f in analysis["findings"]))
            # 捕获（模拟重启）后可重新登录并结构化执行命令
            self.assertEqual(raw.login(), "<CONSOLE-HW>")
            self.assertIn("CPU Usage", raw.run_command("display cpu-usage"))
        finally:
            raw.close()
            raw.close()

    def test_mock_lock_conflict_and_idle(self):
        raw = make_raw_console(self.device)
        transport = make_transport(self.device, "")
        try:
            with self.assertRaises(TransportError) as ctx:
                transport.run_command("display version")
            self.assertIn("已被占用", str(ctx.exception))
        finally:
            raw.close()
        try:
            self.assertIn("S5735", transport.run_command("display version"))
        finally:
            transport.close()

        idle = make_transport(self.device, "")
        idle.idle_timeout = 0.05
        try:
            idle.run_command("display version")
            self.assertIsNotNone(idle.last_activity)
            time.sleep(0.08)
            self.assertTrue(idle.check_idle())   # 空闲超时自动断开
            self.assertIsNone(idle.session)
            self.assertIn("S5735", idle.run_command("display version"))  # 自动重连
        finally:
            idle.close()

    @staticmethod
    def _read_until(raw, marker, timeout=3.0):
        data, deadline = b"", time.time() + timeout
        while marker not in data and time.time() < deadline:
            chunk = raw.read_available(0.1)
            if chunk:
                data += chunk
        return data


class TestMakeTransportRouting(unittest.TestCase):
    def test_routing(self):
        ssh_mock = {"mock_key": "mock_huawei_core", "vendor": "huawei",
                    "is_mock": 1}
        self.assertIsInstance(make_transport(ssh_mock, ""), MockTransport)

        console_mock = dict(MOCK_CONSOLE_DEVICE, is_mock=1)
        transport = make_transport(console_mock, "")
        self.assertIsInstance(transport, MockSerialTransport)
        transport.close()

        console_real = {"vendor": "cisco", "connection_type": "console",
                        "serial_port": "COM4", "baudrate": 9600,
                        "username": "admin", "is_mock": 0}
        transport = make_transport(console_real, "secret")
        self.assertIsInstance(transport, SerialTransport)
        transport.close()
        transport.close()

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),
                         "需要 cryptography 才能验证 enable 密码解密")
    def test_enable_password_decrypt(self):
        from app import crypto

        key = crypto.derive_fernet_key("master-password", crypto.new_salt())
        device = {"vendor": "cisco", "connection_type": "console",
                  "serial_port": "COM4", "baudrate": 9600, "username": "admin",
                  "is_mock": 0,
                  "enable_password_enc": crypto.encrypt_text(key, "enable-secret")}
        transport = make_transport(device, "secret", fernet_key=key)
        self.assertEqual(transport.enable_password, "enable-secret")
        transport.close()
        # 未传 fernet_key 时不解密、不报错
        transport = make_transport(device, "secret")
        self.assertEqual(transport.enable_password, "")
        transport.close()


@unittest.skipUnless(importlib.util.find_spec("serial") and shutil.which("socat"),
                     "需要 pyserial 与 socat 才能跑虚拟串口集成测试")
class TestSocatPyserialIntegration(unittest.TestCase):
    def test_real_pyserial_over_socat_pty(self):
        import serial

        tmp = tempfile.mkdtemp(prefix="netops-pty-")
        link_a = os.path.join(tmp, "ttyA")
        link_b = os.path.join(tmp, "ttyB")
        proc = subprocess.Popen(
            ["socat", f"PTY,link={link_a},raw,echo=0",
             f"PTY,link={link_b},raw,echo=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stop = threading.Event()
        thread = None
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not (
                    os.path.exists(link_a) and os.path.exists(link_b)):
                time.sleep(0.05)
            self.assertTrue(os.path.exists(link_a), "socat PTY 未创建")

            def device_simulator():
                ser = serial.Serial(link_b, 9600, timeout=0.2)
                try:
                    # 横幅在收到第一个回车后才发（模拟按回车唤醒 Console，
                    # 也避免横幅在对端打开 PTY 前被丢弃）
                    stage, buf = "username", b""
                    while not stop.is_set():
                        chunk = ser.read(64)
                        if not chunk:
                            continue
                        buf += chunk
                        while b"\n" in buf or b"\r" in buf:
                            line, _, rest = buf.partition(b"\n") \
                                if b"\n" in buf else buf.partition(b"\r")
                            buf = rest.lstrip(b"\r\n")
                            text = line.decode("utf-8", "replace").strip()
                            if stage == "username":
                                if text:
                                    stage = "password"
                                    ser.write(text.encode() + b"\r\nPassword:")
                                else:
                                    ser.write(b"Huawei VRP S5735-L24T4S-A\r\n"
                                              b"Username:")
                            elif stage == "password":
                                stage = "logged_in"
                                ser.write(b"\r\n<HW>")
                            elif text == "display version":
                                ser.write(b"display version\r\n"
                                          b"HUAWEI S5735 VRP 5.170\r\n<HW>")
                            elif text:
                                ser.write(text.encode() + b"\r\n<HW>")
                            else:
                                ser.write(b"<HW>")
                finally:
                    ser.close()

            thread = threading.Thread(target=device_simulator, daemon=True)
            thread.start()
            time.sleep(0.2)
            device = {"vendor": "huawei", "username": "admin",
                      "connection_type": "console", "serial_port": link_a,
                      "baudrate": 9600, "data_bits": 8, "parity": "N",
                      "stop_bits": 1, "is_mock": 0}
            transport = SerialTransport(device, "secret", login_timeout=5,
                                        command_timeout=5)
            try:
                self.assertIn("S5735", transport.run_command("display version"))
                self.assertEqual(transport.detected_vendor, "huawei")
            finally:
                transport.close()
        finally:
            stop.set()
            if thread is not None:
                thread.join(timeout=2)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    unittest.main()
