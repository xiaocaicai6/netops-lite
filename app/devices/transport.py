"""采集层传输抽象：SSH（netmiko）、Console 串口（pyserial）与 Mock（演示），同一接口。

上层（巡检/备份/对话工具/配置下发）只依赖 Transport 接口，
演示设备与真设备走完全相同的代码路径。
只读命令走 run_command；配置变更只能走 send_config（下发流程专用，
对话助手与巡检永远拿不到这个通道）。
"""
import re
import threading
import time
from abc import ABC, abstractmethod

from . import hostkeys
from .mock_data import MOCK_BY_KEY, TRAFFIC_PROFILES
from .templates import VENDORS, vendor_commands


class TransportError(Exception):
    pass


class Transport(ABC):
    @abstractmethod
    def run_command(self, command: str) -> str:
        """执行一条只读命令，返回原始回显文本。"""

    @abstractmethod
    def send_config(self, lines: list[str]) -> str:
        """下发配置命令序列（变更通道，仅配置下发流程调用），返回回显。"""

    def collect(self, vendor: str, items: list[str]) -> dict:
        """按厂商模板批量采集，单项失败不中断整体，错误写入回显。"""
        cmds = vendor_commands(vendor)
        raw = {}
        for item in items:
            cmd = cmds.get(item)
            if not cmd:
                continue
            try:
                raw[item] = self.run_command(cmd)
            except Exception as e:  # noqa: BLE001 - 单项失败降级
                raw[item] = f"[采集失败] {e}"
        return raw

    def test_connection(self, vendor: str) -> str:
        return self.run_command(vendor_commands(vendor)["version"])

    def close(self):
        """释放连接；所有实现都必须可重复调用。默认无操作，子类按需覆写。"""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


_SSH_COMMAND_ERROR_RE = re.compile(
    r"(?i)(unrecognized command|unknown command|invalid input|ambiguous command"
    r"|incomplete command|%\s*(invalid|error|unknown|ambiguous)"
    r"|error:\s*(unrecognized|invalid|unknown))")


class SSHTransport(Transport):
    def __init__(self, device: dict, password: str):
        self.device = device
        self.password = password
        self._conn = None

    def _connect(self):
        if self._conn is not None:
            return self._conn
        from netmiko import ConnectHandler

        vendor = VENDORS.get(self.device.get("vendor"), VENDORS["unknown"])
        host = self.device["ip"]
        port = int(self.device.get("port") or 22)
        # 登录前先校验主机密钥（首次自动记录指纹，变更即拒绝，
        # 且拒绝发生在发送账号密码之前）；正式登录再严格校验一次。
        try:
            hostkeys.ensure_pinned(host, port)
        except hostkeys.HostKeyChangedError as e:
            raise TransportError(str(e)) from e
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"SSH 连接失败（取主机密钥阶段）：{e}") from e
        try:
            self._conn = ConnectHandler(
                device_type=vendor["netmiko_type"],
                host=host,
                port=port,
                ssh_strict=True,
                alt_host_keys=True,
                alt_key_file=str(hostkeys.known_hosts_path()),
                username=self.device.get("username") or "",
                password=self.password,
                timeout=15,
                banner_timeout=15,
                auth_timeout=15,
            )
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"SSH 连接失败：{e}") from e
        self._synchronize_prompt()
        return self._conn

    def _synchronize_prompt(self) -> None:
        """登录后空回车同步提示符，避免首条命令与横幅/日志粘连。"""
        conn = self._conn
        try:
            conn.find_prompt()
            conn.write_channel("\r\n")
            conn.read_until_prompt(read_timeout=15)
        except Exception as e:  # noqa: BLE001
            self.close()
            raise TransportError(f"SSH 登录后提示符同步失败：{e}") from e

    def run_command(self, command: str) -> str:
        """只读命令：命令错误同步后重发一次；会话断开自动重连一次。

        配置变更走 send_config，绝不自动重发。
        """
        try:
            return self._run_command_once(command)
        except TransportError as e:
            text = str(e).lower()
            if any(token in text for token in (
                    "断开", "closed", "disconnect", "eof", "socket",
                    "connection reset", "broken pipe", "channel")):
                self.close()
                return self._run_command_once(command)
            raise

    def _run_command_once(self, command: str) -> str:
        conn = self._connect()
        if re.search(r"(?i)(current-configuration|running-config|"
                     r"startup-config)", command or ""):
            read_timeout = 180
        elif re.search(r"(?i)^(ping|tracert|traceroute)\b", command or ""):
            read_timeout = 120
        elif re.search(r"(?i)(logbuffer|logging|interface|routing-table|"
                       r"mac-address|arp)\b", command or ""):
            read_timeout = 90
        else:
            read_timeout = 60
        try:
            output = conn.send_command(command, read_timeout=read_timeout)
            if _SSH_COMMAND_ERROR_RE.search(output or ""):
                self._synchronize_prompt()
                output = conn.send_command(command, read_timeout=read_timeout)
            return output
        except TransportError:
            raise
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"命令执行失败（{command}）：{e}") from e

    def send_config(self, lines: list[str]) -> str:
        conn = self._connect()
        try:
            return conn.send_config_set(lines, read_timeout=120)
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"配置下发失败：{e}") from e

    def close(self):
        if self._conn is not None:
            try:
                self._conn.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self._conn = None


# Mock 状态：同一演示设备第二次拉配置时返回变更后的版本，便于演示 diff；
# 一旦走过配置下发，切换为有状态模式（下发/回滚真实改变当前配置）。
_mock_state: dict[str, dict] = {}
_mock_lock = threading.Lock()
_mock_started_at = time.time()


def _state_for(key: str, data: dict) -> dict:
    with _mock_lock:
        state = _mock_state.get(key)
        if state is None:
            state = {"config": data["configs"][0], "config_calls": 0, "deployed": False}
            _mock_state[key] = state
        return state


def reset_mock_state() -> None:
    """测试/演示重置用：清空模拟设备状态。"""
    with _mock_lock:
        _mock_state.clear()


class MockTransport(Transport):
    def __init__(self, device: dict):
        self.device = device
        self.data = MOCK_BY_KEY[device["mock_key"]]
        self.state = _state_for(device["mock_key"], self.data)

    def run_command(self, command: str) -> str:
        cmds = vendor_commands(self.device["vendor"])
        # 精确匹配模板命令
        for item, tpl in cmds.items():
            if command.strip().lower() == tpl.lower():
                if item == "config":
                    return self._next_config()
                if item == "traffic":
                    return self._traffic_output()
                return self.data["outputs"].get(item, "")
        # 对话助手自由只读命令：按关键词映射到最接近的回显
        low = command.lower()
        keyword_map = [
            ("transceiver", "optical"), ("optical", "optical"),
            ("dhcp", "dhcp"), ("stp", "stp"), ("spanning", "stp"),
            ("arp", "arp"), ("mac", "mac"),
            ("cpu", "cpu"), ("memory", "memory"), ("interface", "interfaces"),
            ("route", "routes"), ("log", "log"), ("lldp", "lldp"),
            ("environment", "environment"), ("version", "version"),
            ("current-configuration", "config"), ("running-config", "config"),
        ]
        for kw, item in keyword_map:
            if kw in low:
                if item == "config":
                    return self._next_config()
                return self.data["outputs"].get(item, "")
        if low.startswith("ping"):
            return (
                "PING 10.0.0.254: 56 data bytes, press CTRL_C to break\n"
                "Reply from 10.0.0.254: bytes=56 Sequence=1 ttl=255 time=1 ms\n"
                "Reply from 10.0.0.254: bytes=56 Sequence=2 ttl=255 time=1 ms\n"
                "--- 10.0.0.254 ping statistics ---\n"
                "2 packet(s) transmitted, 2 packet(s) received, 0.00% packet loss"
            )
        return f"[演示模式] 模拟设备未预置命令回显：{command}"

    def _traffic_output(self) -> str:
        """按流量画像动态生成计数器：基数 + 速率 × 进程运行秒数。"""
        profile = TRAFFIC_PROFILES.get(self.device["mock_key"], {})
        elapsed = max(0.0, time.time() - _mock_started_at)
        lines = ["Interface          InOctets       OutOctets      InErrors  OutErrors"]
        for iface, (in_base, out_base, in_rate, out_rate, in_err, out_err) in profile.items():
            lines.append(
                f"{iface:<18} {int(in_base + in_rate * elapsed):<14} "
                f"{int(out_base + out_rate * elapsed):<14} {in_err:<9} {out_err}"
            )
        return "\n".join(lines)

    def _next_config(self) -> str:
        with _mock_lock:
            self.state["config_calls"] += 1
            # 未下发过配置时：第二次拉取自动切换到变更版，演示 diff
            if not self.state["deployed"] and self.state["config_calls"] >= 2:
                configs = self.data["configs"]
                self.state["config"] = configs[min(1, len(configs) - 1)]
            return self.state["config"]

    def send_config(self, lines: list[str]) -> str:
        """模拟下发：把配置行合并进当前配置（同名行不重复添加），回显逐行确认。

        回滚时下发的是回滚点全文（行数很多且含 sysname/hostname 头），
        此时直接以全文替换当前配置，模拟真实回滚效果。
        """
        clean = [ln.rstrip() for ln in lines if ln.strip() and ln.strip() != "#"]
        with _mock_lock:
            self.state["deployed"] = True
            if len(clean) >= 8 and any(
                ln.strip().startswith(("sysname", "hostname", "!Software"))
                for ln in clean[:3]
            ):
                self.state["config"] = "\n".join(clean) + "\n"
            else:
                current_lines = self.state["config"].splitlines()
                existing = {ln.strip() for ln in current_lines}
                insert_at = len(current_lines)
                for i, ln in enumerate(current_lines):
                    if ln.strip() in ("return", "end"):
                        insert_at = i
                        break
                added = [ln for ln in clean if ln.strip() not in existing]
                new_lines = (current_lines[:insert_at] + ["#"] + added
                             + current_lines[insert_at:])
                self.state["config"] = "\n".join(new_lines) + "\n"
        return "\n".join(f"[演示模式] 已执行: {ln}" for ln in clean)

    def close(self):
        pass


def make_transport(device: dict, password: str = "",
                   fernet_key: bytes | None = None) -> Transport:
    """按设备类型创建传输：

    - connection_type='console' 且 is_mock -> MockSerialTransport（演示串口）
    - connection_type='console' 且非 mock -> SerialTransport（真实串口）
    - is_mock（SSH 演示）-> MockTransport；其余 -> SSHTransport

    fernet_key 提供时，用它解密 device['enable_password_enc'] 作为
    Console 特权（enable/super）密码；解密走延迟导入，避免与 crypto 循环依赖。
    调用方用完应 close()（可重复调用），Console 会释放串口独占锁。
    """
    connection_type = str(device.get("connection_type") or "ssh").lower()
    if connection_type == "console":
        enable_password = ""
        enable_enc = device.get("enable_password_enc") or ""
        new_enc = device.get("console_new_password_enc") or ""
        new_password = None
        if fernet_key and (enable_enc or new_enc):
            from ..crypto import decrypt_text  # 延迟导入，避免循环

            if enable_enc:
                enable_password = decrypt_text(fernet_key, enable_enc)
            if new_enc:
                new_password = decrypt_text(fernet_key, new_enc) or None
        # 延迟导入：serial_transport 反过来依赖本模块的 Transport 基类
        from .serial_transport import MockSerialTransport, SerialTransport

        if device.get("is_mock"):
            return MockSerialTransport(device, password, enable_password, new_password)
        return SerialTransport(device, password, enable_password, new_password)
    if device.get("is_mock"):
        return MockTransport(device)
    return SSHTransport(device, password)
