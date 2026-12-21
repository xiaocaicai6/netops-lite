"""Console 串口传输层：pyserial 真实串口 + Mock 模拟串口，同一 Transport 接口。

- list_serial_ports() / serial_ports_status()：枚举串口，无 pyserial/无串口不崩溃。
- 串口独占锁注册表：同一物理端口同时只允许一个会话（巡检/终端/捕获互斥），
  冲突抛 TransportError 中文说明。锁在进程内有效（单机单进程部署）。
- SerialTransport：真实串口，参数可配（端口/波特率/数据位/校验/停止位），
  登录后 run_command/send_config；空闲超时自动断开，下次操作自动重连。
- MockSerialTransport：演示设备，走与真机相同的 ConsoleSession 状态机，
  模拟横幅/登录/分页/巡检回显/配置有状态下发与回滚/开机日志。
- make_raw_console()：原始会话（终端直通/开机日志捕获/密码恢复引导用）。

pyserial 延迟导入：未安装时 SSH/Mock 功能不受影响，只有打开真实串口才报错。
"""
import os
import re
import threading
import time
import uuid
from datetime import datetime

from .console_protocol import (ByteStream, ConsoleError, ConsoleSession,
                               identify_vendor_model)
from .mock_data import MOCK_BY_KEY
from .transport import MockTransport, Transport, TransportError

DEFAULT_IDLE_TIMEOUT = 300.0  # 秒；0/None 表示不自动断开


# ---------------------------------------------------------------------------
# 串口枚举
# ---------------------------------------------------------------------------
def list_serial_ports() -> list[dict]:
    """枚举本机串口：[{device, description, hwid, manufacturer}]。

    无 pyserial 或无串口时返回 []，不抛异常；需要区分原因时用
    serial_ports_status() 拿 hint。
    """
    try:
        from serial.tools import list_ports
    except Exception:  # noqa: BLE001 - 未装 pyserial 等情况一律降级为空列表
        return []
    ports = []
    try:
        for info in list_ports.comports():
            ports.append({
                "device": info.device or "",
                "description": info.description or "",
                "hwid": info.hwid or "",
                "manufacturer": getattr(info, "manufacturer", "") or "",
            })
    except Exception:  # noqa: BLE001 - 驱动异常不应让设备列表页崩溃
        return []
    return ports


def serial_ports_status() -> dict:
    """串口可用性状态：{available, ports, hint}，hint 为中文处理建议。"""
    try:
        import serial  # noqa: F401
    except Exception:  # noqa: BLE001
        return {"available": False, "ports": [],
                "hint": "未安装 pyserial，无法使用真实串口 Console。"
                        "请执行 pip install pyserial（纯 Python，Windows ARM64 可用）后重启。"}
    ports = list_serial_ports()
    if not ports:
        return {"available": True, "ports": [],
                "hint": "未检测到串口：请确认 USB 转串口线已插入且驱动已安装，"
                        "或在设备管理器中查看 COM 口是否出现。"}
    return {"available": True, "ports": ports, "hint": ""}


# ---------------------------------------------------------------------------
# 串口独占锁注册表
# ---------------------------------------------------------------------------
# v1.8：锁条目带占用会话标签与开始时间，占用报错可指明是谁在用；
# closer 为强制释放时真关会话的回调（由传输层注册），无 closer 的
# 同步型在途操作只能清锁，其操作可能随之报错（审计中注明）。
_port_locks: dict[str, dict] = {}   # key -> {token, label, started_at, closer}
_port_locks_guard = threading.Lock()


def _normalize_port_key(port: str) -> str:
    key = str(port or "").strip()
    # Windows COM 口大小写不敏感；Linux /dev/ttyUSB0 路径大小写敏感，原样保留
    if key.upper().startswith("COM") and key[3:].strip().isdigit():
        return key.upper()
    return key


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def acquire_serial_port(port: str, owner: str | None = None,
                        label: str = "", closer=None) -> str:
    """占用串口，返回 owner 令牌；已被占用抛 TransportError（中文，
    带占用会话与开始时间）。label 描述占用会话（如「核心交换机
    Console 会话」），closer 为强制释放时关闭会话的回调。"""
    key = _normalize_port_key(port)
    if not key:
        raise TransportError("未指定串口（serial_port 为空），无法打开 Console。")
    token = owner or uuid.uuid4().hex
    with _port_locks_guard:
        current = _port_locks.get(key)
        if current:
            occupant = current.get("label") or "未知会话"
            started = current.get("started_at") or "未知时间"
            raise TransportError(
                f"串口 {port} 已被占用：{occupant}（始于 {started}），"
                "请先关闭该会话再重试，或由管理员在设备列表一键强制释放"
                "（同一串口同时只允许一个会话）。")
        _port_locks[key] = {"token": token, "label": label or "Console 会话",
                            "started_at": _now_text(), "closer": closer}
    return token


def register_serial_closer(port: str, owner: str, closer) -> None:
    """会话建立后补注册强制释放回调（令牌匹配才生效）。"""
    key = _normalize_port_key(port)
    with _port_locks_guard:
        current = _port_locks.get(key)
        if current and current.get("token") == owner:
            current["closer"] = closer


def release_serial_port(port: str, owner: str | None = None) -> None:
    """释放串口占用；owner 不匹配时不释放他人的锁。可重复调用。"""
    key = _normalize_port_key(port)
    with _port_locks_guard:
        current = _port_locks.get(key)
        if current and (owner is None or current.get("token") == owner):
            del _port_locks[key]


def serial_port_in_use(port: str) -> bool:
    with _port_locks_guard:
        return _normalize_port_key(port) in _port_locks


def serial_port_occupancy(port: str) -> dict | None:
    """串口占用详情 {port, label, started_at}；未占用返回 None。"""
    key = _normalize_port_key(port)
    with _port_locks_guard:
        current = _port_locks.get(key)
        if not current:
            return None
        return {"port": key, "label": current.get("label") or "Console 会话",
                "started_at": current.get("started_at") or ""}


def force_release_serial_port(port: str) -> dict | None:
    """管理员强制释放：先摘锁，再在锁外调用 closer 真关会话。

    返回被释放的占用详情（含 closer 是否执行/报错）；未占用返回 None。
    无 closer 的同步型在途操作只能清锁，调用方应在审计中注明。
    """
    key = _normalize_port_key(port)
    with _port_locks_guard:
        current = _port_locks.pop(key, None)
    if not current:
        return None
    info = {"port": key, "label": current.get("label") or "Console 会话",
            "started_at": current.get("started_at") or "",
            "closer_called": False, "closer_error": ""}
    closer = current.get("closer")
    if callable(closer):
        info["closer_called"] = True
        try:
            closer()
        except Exception as e:  # noqa: BLE001 - 强制释放不因关闭失败而失败
            info["closer_error"] = str(e)
    return info


# ---------------------------------------------------------------------------
# pyserial 字节流适配
# ---------------------------------------------------------------------------
class SerialStream(ByteStream):
    """把 pyserial Serial 对象适配为 console_protocol.ByteStream。

    char_delay 为逐字节发送间隔（秒）：USB 转串口整行突发写入时，
    个别设备 CLI 可能丢/损坏首字节，默认 2ms 节流；可用环境变量
    NETOPS_SERIAL_CHAR_DELAY_MS 或设备字段 char_delay_ms 调整（0 关闭）。
    """

    def __init__(self, serial_obj, char_delay: float = 0.002):
        self._ser = serial_obj
        self.char_delay = max(0.0, float(char_delay))

    def read_chunk(self, timeout: float) -> bytes:
        try:
            self._ser.timeout = max(0.0, float(timeout))
            first = self._ser.read(1)
            if not first:
                return b""
            waiting = 0
            try:
                waiting = int(self._ser.in_waiting or 0)
            except Exception:  # noqa: BLE001
                waiting = 0
            rest = self._ser.read(waiting) if waiting > 0 else b""
            return first + (rest or b"")
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"串口读取失败（线缆可能已拔出）：{e}") from e

    def write(self, data: bytes) -> None:
        try:
            if self.char_delay > 0 and len(data) > 1:
                for idx, byte in enumerate(data):
                    self._ser.write(bytes([byte]))
                    self._ser.flush()
                    if idx + 1 < len(data):
                        time.sleep(self.char_delay)
            else:
                self._ser.write(data)
                self._ser.flush()
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"串口写入失败（线缆可能已拔出）：{e}") from e

    def close(self) -> None:
        try:
            self._ser.close()
        except Exception:  # noqa: BLE001
            pass


def _serial_params(device: dict) -> dict:
    """校验并归一化串口参数（端口/波特率/数据位/校验/停止位）。"""
    port = str(device.get("serial_port") or device.get("port") or "").strip()
    if not port:
        raise TransportError("该 Console 设备未配置串口（serial_port），"
                             "请先在设备设置中选择 COM 口。")
    try:
        baudrate = int(device.get("baudrate") or 9600)
    except (TypeError, ValueError):
        raise TransportError(f"波特率不合法：{device.get('baudrate')!r}") from None
    if baudrate <= 0:
        raise TransportError(f"波特率不合法：{baudrate}")
    try:
        data_bits = int(device.get("data_bits") or 8)
    except (TypeError, ValueError):
        raise TransportError(f"数据位不合法：{device.get('data_bits')!r}") from None
    if data_bits not in (5, 6, 7, 8):
        raise TransportError(f"数据位必须是 5/6/7/8，当前为 {data_bits}。")
    parity = str(device.get("parity") or "N").strip().upper()
    if parity not in ("N", "E", "O", "M", "S"):
        raise TransportError(f"校验位必须是 N/E/O/M/S 之一，当前为 {parity!r}。")
    try:
        stop_bits = float(device.get("stop_bits") or 1)
    except (TypeError, ValueError):
        raise TransportError(f"停止位不合法：{device.get('stop_bits')!r}") from None
    if stop_bits not in (1.0, 1.5, 2.0):
        raise TransportError(f"停止位必须是 1/1.5/2，当前为 {stop_bits:g}。")
    return {"port": port, "baudrate": baudrate, "data_bits": data_bits,
            "parity": parity, "stop_bits": stop_bits}


def _serial_char_delay(device: dict) -> float:
    raw = device.get("char_delay_ms")
    if raw is None:
        raw = os.environ.get("NETOPS_SERIAL_CHAR_DELAY_MS", "2")
    try:
        ms = float(raw)
    except (TypeError, ValueError):
        ms = 2.0
    return min(max(ms, 0.0), 20.0) / 1000.0


def _open_serial_stream(device: dict, serial_factory=None) -> SerialStream:
    """打开真实串口。serial_factory 供测试注入，签名同 serial.Serial 关键字参数。"""
    params = _serial_params(device)
    if serial_factory is not None:
        try:
            ser = serial_factory(**params)
        except Exception as e:  # noqa: BLE001
            raise TransportError(
                f"打开串口 {params['port']} 失败：{e}") from e
        return SerialStream(ser, char_delay=_serial_char_delay(device))
    try:
        import serial
    except Exception as e:  # noqa: BLE001
        raise TransportError(
            "未安装 pyserial，无法打开真实串口 Console。"
            "请执行 pip install pyserial（纯 Python，Windows ARM64 可用）后重启。"
        ) from e
    bytesize_map = {5: serial.FIVEBITS, 6: serial.SIXBITS,
                    7: serial.SEVENBITS, 8: serial.EIGHTBITS}
    parity_map = {"N": serial.PARITY_NONE, "E": serial.PARITY_EVEN,
                  "O": serial.PARITY_ODD, "M": serial.PARITY_MARK,
                  "S": serial.PARITY_SPACE}
    stopbits_map = {1.0: serial.STOPBITS_ONE, 1.5: serial.STOPBITS_ONE_POINT_FIVE,
                    2.0: serial.STOPBITS_TWO}
    try:
        ser = serial.Serial(
            port=params["port"], baudrate=params["baudrate"],
            bytesize=bytesize_map[params["data_bits"]],
            parity=parity_map[params["parity"]],
            stopbits=stopbits_map[params["stop_bits"]],
            timeout=0.2, write_timeout=5)
    except Exception as e:  # noqa: BLE001 - pyserial 抛 SerialException 等
        message = str(e)
        hint = ""
        low = message.lower()
        if "permission" in low or "access is denied" in low or "拒绝访问" in message:
            hint = "（该串口可能正被其他程序占用，或当前用户无访问权限）"
        elif "no such" in low or "not found" in low or "cannot find" in low \
                or "找不到" in message:
            hint = "（串口不存在：请确认 USB 转串口线已插入、驱动正常，COM 号无误）"
        raise TransportError(
            f"打开串口 {params['port']}（{params['baudrate']} "
            f"{params['data_bits']}{params['parity']}{params['stop_bits']:g}）"
            f"失败：{message}{hint}") from e
    return SerialStream(ser, char_delay=_serial_char_delay(device))


# ---------------------------------------------------------------------------
# Console Transport 基类（真实/Mock 共用会话管理）
# ---------------------------------------------------------------------------
class _ConsoleTransportBase(Transport):
    def __init__(self, device: dict, password: str = "",
                 enable_password: str = "", new_password: str | None = None,
                 idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT,
                 command_timeout: float = 60.0, login_timeout: float = 30.0):
        self.device = device
        self.password = password or ""
        self.enable_password = enable_password or ""
        self.new_password = new_password
        self.idle_timeout = idle_timeout
        self.command_timeout = float(command_timeout)
        self.login_timeout = float(login_timeout)
        self.session: ConsoleSession | None = None
        self.last_activity: float | None = None
        self._lock_owner: str | None = None

    # 子类实现
    def _port_key(self) -> str:
        raise NotImplementedError

    def _port_label(self) -> str:
        return self._port_key()

    def _open_stream(self) -> ByteStream:
        raise NotImplementedError

    def _default_username(self) -> str:
        return str(self.device.get("username") or "")

    def _default_password(self) -> str:
        return self.password

    @property
    def banner(self) -> str:
        return self.session.banner if self.session else ""

    @property
    def prompt(self) -> str:
        return self.session.prompt if self.session else ""

    @property
    def detected_vendor(self) -> str:
        return self.session.detected_vendor if self.session else ""

    @property
    def detected_model(self) -> str:
        return self.session.detected_model if self.session else ""

    def _idle_expired(self) -> bool:
        return bool(self.session and self.idle_timeout
                    and self.last_activity is not None
                    and time.time() - self.last_activity > self.idle_timeout)

    def check_idle(self) -> bool:
        """空闲超时则自动断开并释放串口；返回是否已断开（可由调度器周期调用）。"""
        if self._idle_expired():
            self.close()
            return True
        return False

    def _connect(self) -> ConsoleSession:
        if self.session is not None:
            if not self._idle_expired():
                return self.session
            self.close()  # 空闲超时自动断开，下方重新建立会话
        device_name = str(self.device.get("name") or "设备")
        owner = acquire_serial_port(
            self._port_key(),
            label=f"{device_name} Console 会话（巡检/审批/备份）")
        stream = None
        try:
            stream = self._open_stream()
            session = ConsoleSession(
                stream, vendor=self.device.get("vendor") or "unknown",
                username=self._default_username(),
                password=self._default_password(),
                enable_password=self.enable_password,
                new_password=self.new_password,
                timeout=self.command_timeout,
                login_timeout=self.login_timeout)
            session.login()
        except TransportError:
            if stream is not None:
                stream.close()
            release_serial_port(self._port_key(), owner)
            raise
        except ConsoleError as e:
            if stream is not None:
                stream.close()
            release_serial_port(self._port_key(), owner)
            raise TransportError(str(e)) from e
        self._lock_owner = owner
        self.session = session
        self.last_activity = time.time()
        # 强制释放时真关本会话（close 可重复调用）
        register_serial_closer(self._port_key(), owner, self.close)
        return session

    @staticmethod
    def _is_disconnect(error: Exception) -> bool:
        text = str(error).lower()
        return isinstance(error, OSError) or any(
            token in text for token in (
                "串口", "serial", "断开", "closed", "disconnect",
                "device disconnected", "input/output error", "会话已关闭"))

    def run_command(self, command: str) -> str:
        # Transport.run_command 按契约只承载只读命令：回显损坏可重发，
        # 会话异常断开可自动重连一次并恢复上下文；变更命令不走这里。
        last_error = None
        for attempt in range(2):
            session = self._connect()
            try:
                return session.run_command(command, allow_retry=True)
            except (ConsoleError, TransportError, OSError) as e:
                last_error = e
                if attempt == 0 and self._is_disconnect(e):
                    self.close()
                    continue
                raise TransportError(str(e)) from e
            finally:
                self.last_activity = time.time()
        raise TransportError(str(last_error))

    def send_config(self, lines: list[str]) -> str:
        session = self._connect()
        try:
            return session.send_config(lines)
        except ConsoleError as e:
            raise TransportError(str(e)) from e
        finally:
            self.last_activity = time.time()

    def execute_sequence(self, items: list[dict], progress_callback=None) -> dict:
        session = self._connect()
        try:
            return session.execute_sequence(
                items, progress_callback=progress_callback)
        except ConsoleError as e:
            raise TransportError(str(e)) from e
        finally:
            self.last_activity = time.time()

    def close(self) -> None:
        """可重复调用；释放串口独占锁。"""
        if self.session is not None:
            self.session.close()
            self.session = None
        if self._lock_owner is not None:
            release_serial_port(self._port_key(), self._lock_owner)
            self._lock_owner = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class SerialTransport(_ConsoleTransportBase):
    """真实串口 Console 传输（pyserial，延迟导入、懒连接）。"""

    def __init__(self, device: dict, password: str = "",
                 enable_password: str = "", new_password: str | None = None,
                 idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT,
                 command_timeout: float = 60.0, login_timeout: float = 30.0,
                 serial_factory=None):
        super().__init__(device, password, enable_password, new_password,
                         idle_timeout, command_timeout, login_timeout)
        self.serial_factory = serial_factory

    def _port_key(self) -> str:
        return str(self.device.get("serial_port")
                   or self.device.get("port") or "").strip()

    def _open_stream(self) -> ByteStream:
        return _open_serial_stream(self.device, self.serial_factory)


# ---------------------------------------------------------------------------
# Mock Console：模拟华为设备串口（与真机走同一 ConsoleSession 状态机）
# ---------------------------------------------------------------------------
class MockConsoleStream(ByteStream):
    """模拟设备侧串口：横幅/用户名/密码/提示符/分页/确认/开机日志。

    命令回显复用 MockTransport 的演示数据与有状态配置（下发/回滚真实改变
    当前配置，状态与 SSH 演示共用同一份 _mock_state）。
    演示口令：任意非空密码均可登录（用户名任意非空），空密码登录失败。
    """

    _PAGE_LINES = 12

    def __init__(self, device: dict):
        self.device = device
        self.data = MOCK_BY_KEY[device["mock_key"]]
        self.backend = MockTransport(device)
        self.hostname = "CONSOLE-HW"
        self._out = bytearray()
        self._inbuf = b""
        self._stage = "username"  # username/password/enable_password/logged_in
        self._view = "user"       # user/system
        self._subview = ""
        self._port_group_last = ""  # port-group quit 后真机落在成员接口视图
        self._privileged = False
        self._paging_disabled = False
        self._waiting_more: str | None = None
        self._waiting_confirm: str | None = None  # save/reboot
        self._pending_config: list[str] = []
        self._closed = False
        self._last_was_cr = False
        self._escape_buf = b""
        self._history: list[str] = []
        self._history_pos: int | None = None
        banner = self.data.get("banner") or "Huawei Versatile Routing Platform Software"
        self._enqueue(banner + "\r\nUsername:")

    # -- ByteStream 接口 -----------------------------------------------------
    def read_chunk(self, timeout: float) -> bytes:
        if self._out:
            chunk = bytes(self._out[:4096])
            del self._out[:4096]
            return chunk
        if timeout and timeout > 0:
            time.sleep(min(float(timeout), 0.02))
        return b""

    def write(self, data: bytes) -> None:
        if self._closed:
            raise TransportError("演示串口会话已关闭")
        if self._waiting_more is not None:
            if b" " in data or b"\r" in data or b"\n" in data:
                rest, self._waiting_more = self._waiting_more, None
                self._enqueue("\r\n" + rest + "\r\n" + self._prompt())
            return
        if self._waiting_confirm is not None:
            answer = data.decode("utf-8", "replace").strip().lower()
            kind, self._waiting_confirm = self._waiting_confirm, None
            self._handle_confirm(kind, answer.startswith("y"))
            return
        for byte in data:
            if byte == 0x0A and self._last_was_cr:
                self._last_was_cr = False
                continue  # \r\n 只算一次回车
            self._last_was_cr = byte == 0x0D
            # ANSI 方向键/Home/End/Delete：消费完整转义序列，不污染命令缓冲。
            if self._escape_buf or byte == 0x1B:
                self._escape_buf += bytes([byte])
                if len(self._escape_buf) == 1:
                    continue
                if self._escape_buf[1:2] != b"[":
                    self._escape_buf = b""
                    continue
                if len(self._escape_buf) > 2 and 0x40 <= byte <= 0x7E:
                    sequence, self._escape_buf = self._escape_buf, b""
                    self._handle_escape(sequence)
                elif len(self._escape_buf) > 12:
                    self._escape_buf = b""
                continue
            if byte == 0x03:  # Ctrl-C：中断当前输入，回到提示符/登录提示
                self._inbuf = b""
                self._history_pos = None
                self._enqueue("^C\r\n" + self._current_prompt())
            elif byte == 0x15:  # Ctrl-U：删除整行
                if self._stage != "password" and self._inbuf:
                    self._enqueue("\b \b" * len(self._inbuf.decode("utf-8", "replace")))
                self._inbuf = b""
            elif byte == 0x17:  # Ctrl-W：删除前一个词
                text = self._inbuf.decode("utf-8", "replace")
                trimmed = re.sub(r"\s*\S+\s*$", "", text)
                if self._stage != "password":
                    self._enqueue("\b \b" * (len(text) - len(trimmed)))
                self._inbuf = trimmed.encode()
            elif byte == 0x09:  # Tab：模拟常见命令补全
                text = self._inbuf.decode("utf-8", "replace")
                candidates = ["display ", "display current-configuration",
                              "display interface brief", "system-view",
                              "interface ", "quit", "return", "save"]
                matches = [c for c in candidates if c.startswith(text) and c != text]
                if len(matches) == 1:
                    suffix = matches[0][len(text):]
                    self._inbuf += suffix.encode()
                    if self._stage != "password":
                        self._enqueue(suffix)
                elif matches and self._stage != "password":
                    self._enqueue("\r\n" + "  ".join(matches) + "\r\n"
                                  + self._current_prompt() + text)
            elif byte in (0x0D, 0x0A):
                line = self._inbuf.decode("utf-8", "replace").strip()
                self._inbuf = b""
                self._history_pos = None
                if line and self._stage == "logged_in":
                    self._history.append(line)
                if self._stage != "password":
                    self._enqueue("\r\n")
                self._handle_line(line)
            elif byte in (0x7F, 0x08):  # Backspace：DEL 与 BS 都接受
                if self._inbuf:
                    # 按 UTF-8 字符删，避免中文输入删半个字节。
                    text = self._inbuf.decode("utf-8", "replace")
                    self._inbuf = text[:-1].encode()
                    if self._stage != "password":
                        self._enqueue("\b \b")
            elif byte >= 0x20:
                self._inbuf += bytes([byte])
                if self._stage != "password":
                    self._enqueue(bytes([byte]))  # 终端回显（密码不回显）

    def _handle_escape(self, sequence: bytes) -> None:
        if self._stage != "logged_in":
            return
        if sequence in (b"\x1b[A", b"\x1b[B") and self._history:
            if self._history_pos is None:
                self._history_pos = len(self._history)
            self._history_pos += -1 if sequence == b"\x1b[A" else 1
            self._history_pos = max(0, min(len(self._history), self._history_pos))
            text = (self._history[self._history_pos]
                    if self._history_pos < len(self._history) else "")
            self._inbuf = text.encode()
            self._enqueue("\r\x1b[K" + self._prompt() + text)
        elif sequence in (b"\x1b[C", b"\x1b[D", b"\x1b[H", b"\x1b[F",
                          b"\x1b[1~", b"\x1b[4~", b"\x1b[3~"):
            # 光标键回显转义序列，前端终端状态机据此移动光标。
            self._enqueue(sequence)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._flush_pending_config()

    # -- 捕获开机日志 ---------------------------------------------------------
    def start_capture(self) -> None:
        """模拟设备重启：输出开机日志（含风扇告警）并回到登录提示。"""
        self._flush_pending_config()
        self._stage = "username"
        self._view = "user"
        self._subview = ""
        self._privileged = False
        self._paging_disabled = False
        self._waiting_more = None
        self._waiting_confirm = None
        boot_log = self.data.get("boot_log") or ""
        self._enqueue("\r\n" + boot_log.replace("\n", "\r\n"))

    # -- 内部 -----------------------------------------------------------------
    def _enqueue(self, data) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        self._out += data

    def _prompt(self) -> str:
        if self._view == "system":
            if self._subview:
                return f"[{self.hostname}-{self._subview}]"
            return f"[{self.hostname}]"
        return f"<{self.hostname}>"

    def _current_prompt(self) -> str:
        if self._stage == "username":
            return "Username:"
        if self._stage in ("password", "enable_password"):
            return "Password:"
        return self._prompt()

    def _flush_pending_config(self) -> None:
        if self._pending_config:
            lines, self._pending_config = self._pending_config, []
            self.backend.send_config(lines)

    def _handle_confirm(self, kind: str, yes: bool) -> None:
        if kind == "save":
            self._enqueue("\r\nInfo: Save succeeded." if yes
                          else "\r\nInfo: Save cancelled.")
            self._enqueue("\r\n" + self._prompt())
        elif kind == "reboot":
            if yes:
                self.start_capture()
            else:
                self._enqueue("\r\nInfo: Reboot cancelled.\r\n" + self._prompt())

    def _output_with_paging(self, text: str) -> None:
        lines = text.splitlines()
        if not self._paging_disabled and len(lines) > self._PAGE_LINES:
            head = "\r\n".join(lines[:self._PAGE_LINES])
            self._waiting_more = "\r\n".join(lines[self._PAGE_LINES:])
            self._enqueue(head + "\r\n---- More ----")
        else:
            self._enqueue(text.replace("\n", "\r\n") + "\r\n" + self._prompt())

    def _handle_line(self, line: str) -> None:
        if self._stage == "username":
            if not line:
                self._enqueue("Username:")
            else:
                self._stage = "password"
                self._enqueue("Password:")
            return
        if self._stage == "password":
            if not line:
                self._stage = "username"
                self._enqueue("\r\nError: Failed to login. "
                              "Please check the username and password.\r\nUsername:")
            else:
                self._stage = "logged_in"
                self._enqueue(f"\r\nWelcome to {self.hostname} (演示 Console，"
                              f"任意非空密码可登录)\r\n" + self._prompt())
            return
        if self._stage == "enable_password":
            self._stage = "logged_in"
            if line:
                self._privileged = True
                self._enqueue("\r\n" + self._prompt())
            else:
                self._enqueue("\r\nError: Failed to login.\r\n" + self._prompt())
            return

        low = line.lower()
        if not line:
            self._enqueue(self._prompt())
        elif low.startswith("screen-length 0") or low == "screen-length disable" \
                or low == "terminal length 0":
            self._paging_disabled = True
            self._enqueue(self._prompt())
        elif low in ("system-view", "sys", "configure terminal", "conf t"):
            self._view = "system"
            self._subview = ""
            self._enqueue(self._prompt())
        elif low in ("return", "end"):
            self._flush_pending_config()
            self._view = "user"
            self._subview = ""
            self._enqueue(self._prompt())
        elif low in ("quit", "exit"):
            if self._subview == "port-group" and self._port_group_last:
                # v2.3.1 真机原案：port-group 里 quit 后提示符落在成员
                # 接口视图（如 [XLY-24P-GigabitEthernet0/0/17]），不是
                # 系统视图；后续 return 必须按实际提示符发送。
                self._subview = self._port_group_last
            elif self._subview:
                self._subview = ""
            elif self._view == "system":
                self._flush_pending_config()
                self._view = "user"
            self._enqueue(self._prompt())
        elif low in ("super", "enable") or low.startswith("super "):
            if self._privileged:
                self._enqueue(self._prompt())
            else:
                self._stage = "enable_password"
                self._enqueue("Password:")
        elif low.startswith(("display ", "show ", "ping ", "tracert ", "traceroute ")):
            # 只读命令在用户/系统/子视图均可查；管道过滤由后端模拟。
            self._flush_pending_config()
            output = self.backend.run_command(line)
            self._output_with_paging(output)
        elif low in ("save", "write", "write memory", "save force"):
            if self._view == "system":
                self._enqueue("Error: Unrecognized command found at '^' position.\r\n"
                              + self._prompt())
                return
            self._waiting_confirm = "save"
            self._enqueue("Warning: All the configuration will be saved. "
                          "Continue? [Y/N]:")
        elif low == "reboot":
            self._waiting_confirm = "reboot"
            self._enqueue("Warning: System will reboot. Continue? [Y/N]:")
        elif self._view == "system":
            # 模拟真机视图校验：接口命令不在接口视图必须报错，不能假成功。
            interface_only = re.match(
                r"(?i)(undo\s+|no\s+)?(ip\s+address|ipv6\s+address|shutdown|"
                r"port\s+link-type|port\s+default\s+vlan|switchport)\b", line)
            is_interface = bool(re.match(
                r"(?i)(gigabitethernet|ethernet|xgigabitethernet|vlanif|loopback|"
                r"meth|serial|tunnel|bridge-aggregation|port-group)",
                self._subview or ""))
            if interface_only and not is_interface:
                self._enqueue("            ^\r\n"
                              "Error: Unrecognized command found at '^' position.\r\n"
                              + self._prompt())
                return
            if low.startswith("sysname ") and self._subview:
                self._enqueue("Error: Unrecognized command found at '^' position.\r\n"
                              + self._prompt())
                return
            if re.match(r"(?i)undo\s+port\s+(default\s+vlan\s+\d+|"
                        r"link-type\s+(access|trunk|hybrid))\s*$", line):
                # 真机：undo 形态不带原参数，带参报 Too many parameters
                self._enqueue("                          ^\r\n"
                              "Error: Too many parameters found at '^' "
                              "position.\r\n" + self._prompt())
                return
            known_config = re.match(
                r"(?i)(undo\s+|no\s+)?(interface|vlan|ip|ipv6|description|"
                r"shutdown|port|switchport|speed|duplex|mtu|sysname|hostname|"
                r"ospf|bgp|acl|rule|aaa|local-user|user-interface|"
                r"authentication|snmp-agent|ntp|dhcp|lldp|stp|lacp|"
                r"eth-trunk|qos|traffic|classifier|behavior|policy|"
                r"route-policy|ip-prefix|prefix-list|static|name|mode|"
                r"peer|network|area|import-route|default-route|gateway|"
                r"dns|domain|clock|info-center|logbuffer|header|banner|"
                r"protocol|transport|idle-timeout|screen-length|"
                r"history-command|user|service-type|password|"
                r"gateway-list|dns-list|lease|option|ssh|stelnet|telnet|"
                r"radius-server|hwtacacs-server|port-group|undo)\b",
                line)
            if not known_config:
                self._enqueue("            ^\r\n"
                              "Error: Unrecognized command found at '^' position.\r\n"
                              + self._prompt())
                return
            # 配置行：缓冲到退出配置时一次性合并进演示配置（支持回滚全文替换）
            self._pending_config.append(line)
            if low.startswith("sysname "):
                self.hostname = line.split(None, 1)[1].strip() or self.hostname
                self._subview = ""
            elif low.startswith("port-group"):
                self._subview = "port-group"
                members = re.findall(
                    r"(?i)(GigabitEthernet\d+(?:/\d+){1,3})", line)
                self._port_group_last = members[-1] if members else ""
            elif low.startswith("interface "):
                self._subview = line.split(None, 1)[1].strip()
            elif re.match(r"(?i)vlan\s+\d+\s*$", line):
                self._subview = "vlan" + line.split()[1]
            elif low.startswith("ospf"):
                parts = line.split()
                self._subview = "ospf-" + (parts[1] if len(parts) > 1 else "1")
            elif low.startswith("bgp "):
                self._subview = "bgp-" + line.split()[1]
            elif low.startswith("acl"):
                parts = line.split()
                self._subview = "acl-" + (parts[-1] if parts else "")
            elif low == "aaa":
                self._subview = "aaa"
            elif low.startswith("user-interface"):
                self._subview = "ui-" + line.split(None, 1)[1].replace(" ", "")
            self._enqueue(self._prompt())
        elif re.match(r"(?i)(undo\s+|no\s+)?(ip\s+address|shutdown|vlan\s+\d+|"
                      r"sysname\s+|interface\s+)", line):
            # 用户视图裸变更命令与真机一致报错。
            self._enqueue("            ^\r\n"
                          "Error: Unrecognized command found at '^' position.\r\n"
                          + self._prompt())
        else:
            output = self.backend.run_command(line)
            self._output_with_paging(output)


class MockSerialTransport(_ConsoleTransportBase):
    """演示 Console 传输：模拟串口 + 与真机相同的登录状态机。"""

    def _port_key(self) -> str:
        # 演示端口与真实 COM 口隔离命名，避免与真机串口锁互相误伤
        return f"mock:{self.device.get('mock_key') or 'console'}"

    def _port_label(self) -> str:
        return str(self.device.get("serial_port") or "COM3（演示）")

    def _open_stream(self) -> ByteStream:
        return MockConsoleStream(self.device)

    def _default_username(self) -> str:
        return str(self.device.get("username") or "admin")

    def _default_password(self) -> str:
        return self.password or "Admin@123"


# ---------------------------------------------------------------------------
# 原始 Console 会话（终端直通 / 开机日志捕获 / 密码恢复）
# ---------------------------------------------------------------------------
class RawConsoleSession:
    """原始字节会话：供 Web 终端、开机日志捕获、密码恢复引导使用。

    - read_available(timeout)->bytes / write(data)：终端直通；
    - login() / run_command() / send_config()：结构化操作（与 Transport 相同）；
    - start_capture() / get_capture() / stop_capture()：捕获输出文本
      （Mock 设备 start_capture 会模拟重启并输出开机日志）；
    - banner / detected_vendor / detected_model / prompt 属性；
    - 空闲超时自动断开：超时后再操作抛 TransportError；
    - close() 可重复调用，释放串口独占锁。
    """

    def __init__(self, stream: ByteStream, session: ConsoleSession,
                 port_key: str, lock_owner: str,
                 idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT):
        self.stream = stream
        self.session = session
        self.idle_timeout = idle_timeout
        self.last_activity = time.time()
        self._port_key = port_key
        self._lock_owner = lock_owner
        self._closed = False
        self._seen_text = ""
        self._capturing = False
        self._capture_buf = ""

    @property
    def banner(self) -> str:
        return self.session.banner or self._seen_text.strip()

    @property
    def prompt(self) -> str:
        return self.session.prompt

    @property
    def detected_vendor(self) -> str:
        if self.session.detected_vendor:
            return self.session.detected_vendor
        return identify_vendor_model(self._seen_text)["vendor"]

    @property
    def detected_model(self) -> str:
        if self.session.detected_model:
            return self.session.detected_model
        return identify_vendor_model(self._seen_text)["model"]

    @property
    def logged_in(self) -> bool:
        return self.session.logged_in

    def _check_idle(self) -> None:
        if self._closed:
            raise TransportError("Console 会话已关闭")
        if self.idle_timeout and \
                time.time() - self.last_activity > self.idle_timeout:
            self.close()
            raise TransportError(
                f"Console 会话空闲超过 {self.idle_timeout:g} 秒，已自动断开并释放串口。")

    def read_available(self, timeout: float = 0.1) -> bytes:
        self._check_idle()
        data = self.session.read_available(timeout)
        if data:
            self.last_activity = time.time()
            text = data.decode("utf-8", "replace")
            self._seen_text = (self._seen_text + text)[-8000:]
            if self._capturing:
                self._capture_buf += text
        return data

    def write(self, data) -> None:
        self._check_idle()
        self.session.write(data)
        self.last_activity = time.time()

    def login(self) -> str:
        self._check_idle()
        try:
            prompt = self.session.login()
        except ConsoleError as e:
            raise TransportError(str(e)) from e
        self.last_activity = time.time()
        return prompt

    def run_command(self, command: str, allow_retry: bool = True) -> str:
        """结构化只读命令（识别/校验等）；默认允许回显损坏时重发一次。"""
        self._check_idle()
        try:
            return self.session.run_command(command, allow_retry=allow_retry)
        except ConsoleError as e:
            raise TransportError(str(e)) from e
        finally:
            self.last_activity = time.time()

    def send_config(self, lines: list[str]) -> str:
        self._check_idle()
        try:
            return self.session.send_config(lines)
        except ConsoleError as e:
            raise TransportError(str(e)) from e
        finally:
            self.last_activity = time.time()

    def execute_sequence(self, items: list[dict]) -> dict:
        self._check_idle()
        try:
            return self.session.execute_sequence(items)
        except ConsoleError as e:
            raise TransportError(str(e)) from e
        finally:
            self.last_activity = time.time()

    def start_capture(self) -> None:
        """开始捕获输出；Mock 设备同时模拟重启输出开机日志。"""
        self._check_idle()
        self._capturing = True
        self._capture_buf = ""
        hook = getattr(self.stream, "start_capture", None)
        if callable(hook):
            hook()
            # 模拟重启后登录状态失效，结构化操作需重新登录
            self.session.logged_in = False
            self.session.prompt = ""
            self.session.mode = ""

    def get_capture(self) -> str:
        return self._capture_buf

    def stop_capture(self) -> str:
        self._capturing = False
        return self._capture_buf

    def close(self) -> None:
        """可重复调用。"""
        if self._closed:
            return
        self._closed = True
        self.session.close()
        release_serial_port(self._port_key, self._lock_owner)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def make_raw_console(device: dict, password: str = "",
                     enable_password: str = "", auto_login: bool = False,
                     new_password: str | None = None,
                     idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT,
                     command_timeout: float = 60.0,
                     login_timeout: float = 30.0,
                     serial_factory=None) -> RawConsoleSession:
    """打开原始 Console 会话（立即占用串口独占锁）。

    device 为演示设备（is_mock 或 mock_key=mock_console_huawei）时返回
    Mock 原始会话；否则打开真实串口。auto_login=True 时立即走登录状态机，
    失败则释放串口并抛 TransportError。调用方用完必须 close()。
    """
    is_mock = bool(device.get("is_mock")) or \
        device.get("mock_key") == "mock_console_huawei"
    if is_mock:
        port_key = f"mock:{device.get('mock_key') or 'mock_console_huawei'}"
        username = str(device.get("username") or "admin")
        effective_password = password or "Admin@123"
    else:
        port_key = _normalize_port_key(
            str(device.get("serial_port") or device.get("port") or ""))
        username = str(device.get("username") or "")
        effective_password = password or ""
    owner = acquire_serial_port(
        port_key,
        label=f"{device.get('name') or '设备'} 原始 Console 会话（终端/捕获/恢复）")
    stream = None
    try:
        if is_mock:
            stream = MockConsoleStream(device)
        else:
            stream = _open_serial_stream(device, serial_factory)
        session = ConsoleSession(
            stream, vendor=device.get("vendor") or "unknown",
            username=username, password=effective_password,
            enable_password=enable_password or "", new_password=new_password,
            timeout=command_timeout, login_timeout=login_timeout)
        raw = RawConsoleSession(stream, session, port_key, owner,
                                idle_timeout=idle_timeout)
        register_serial_closer(port_key, owner, raw.close)
        if auto_login:
            raw.login()
        return raw
    except BaseException:
        if stream is not None:
            stream.close()
        release_serial_port(port_key, owner)
        raise
