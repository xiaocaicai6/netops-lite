"""Console（串口）接入服务层：串口枚举/识别/波特率探测/开机日志捕获/
开局向导/密码恢复引导/会话记录/Web 终端。

串口层（app.devices.serial_transport / app.devices.console_protocol）
由并行模块提供，本模块全部延迟导入并按契约调用；串口层未就绪时
返回明确的中文错误（503），不影响 SSH 既有功能。

安全红线：
- 本模块所有写操作由 main.py 以 require_admin 把关（只读仅可看
  会话/捕获列表与详情）。
- 设备密码 / enable 密码 / 向导新密码永不进审计明文、永不回显；
  transcript 落盘前脱敏（输入按行缓冲后整体脱敏）。
- 开局向导下发走门禁：validate_config 校验 -> backup_one 回滚点
  -> send_config -> 拉配置校验关键行 -> 审计。
"""
import asyncio
import inspect
import ipaddress
import json
import re
import threading
import time
from pathlib import Path

from . import db, llm, platform_log
from .crypto import decrypt_text
from .devices.templates import VENDORS, vendor_commands
from .devices.transport import make_transport

COMMON_BAUDRATES = [300, 1200, 2400, 4800, 9600, 19200, 38400, 57600,
                    115200, 230400, 460800, 921600]

RISK_RECOVERY = ("⚠️ 高风险操作：密码恢复通常需要重启设备并中断业务，"
                 "部分步骤（如清空配置/恢复出厂）不可逆。"
                 "请确认已备份配置、已通知业务方，并严格按每步人工确认执行。")
RISK_WIZARD = ("⚠️ 开局向导将直接通过 Console 下发配置并可能保存；"
               "下发前会自动备份当前配置作为回滚点，请核对管理 IP/网关，"
               "错误的管理地址可能导致设备失联。")

_NO_PORT_HINT = (
    "未枚举到任何串口。排查提示：1) 确认 USB 转串口线已插好、设备 Console 口线缆接对"
    "（RJ45 Console 线与网线不同）；2) 在设备管理器/系统设置中确认串口已出现"
    "（如 FTDI 芯片的 USB 转串口线在 Windows 11 ARM64 需装对应 ARM64 驱动，"
    "正常时会出现 COM4 之类的端口）；3) 关闭占用串口的其他程序"
    "（SecureCRT/PuTTY/串口助手等）；4) 若本服务跑在虚拟机/WSL/容器里，"
    "需把宿主机串口透传进来，否则枚举不到；5) 换一个 USB 口或重新插拔后刷新。")

_MASK = "******"
_PASSWORD_LINE_RE = re.compile(
    r"(?i)((?:password|passwd|secret|enable\s+password|set\s+authentication\s+password)"
    r"\s*(?:cipher|simple|md5|sha256)?\s*)(\S+)")


class ConsoleError(Exception):
    """带 HTTP 状态码的中文业务错误，main.py 转成 HTTPException。"""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ------------------------------------------------------------------ 基础工具

def natural_port_key(name: str):
    """串口自然排序键：COM 口在前且 COM2 在 COM10 前；
    其他端口（/dev/ttyUSB2 等）随后自然排序（ttyUSB2 在 ttyUSB10 前）。"""
    text = str(name or "")
    match = re.fullmatch(r"(?i)com(\d+)", text.strip())
    if match:
        return (0, ((0, int(match.group(1))),))
    parts = re.split(r"(\d+)", text)
    return (1, tuple((0, int(p)) if p.isdigit() else (1, p.lower())
                     for p in parts))


def redact_text(text, secrets=()) -> str:
    """把已知密码与常见 password 行脱敏。"""
    out = "" if text is None else str(text)
    for secret in secrets or ():
        if secret and len(str(secret)) >= 1:
            out = out.replace(str(secret), _MASK)
    return _PASSWORD_LINE_RE.sub(lambda m: m.group(1) + _MASK, out)


def mask_lines(lines, secrets=()) -> list[str]:
    return [redact_text(line, secrets) for line in (lines or [])]


def idle_timeout_seconds() -> float:
    try:
        minutes = float(db.get_settings().get("console_idle_timeout_min", "15"))
    except (ValueError, TypeError):
        minutes = 15.0
    return max(10.0, minutes * 60)


def _jsonable(value):
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _serial_transport():
    try:
        from .devices import serial_transport
        return serial_transport
    except Exception as e:  # noqa: BLE001
        raise ConsoleError(
            503, f"串口层未就绪（app.devices.serial_transport 不可用）：{e}") from e


def _protocol():
    try:
        from .devices import console_protocol
        return console_protocol
    except Exception as e:  # noqa: BLE001
        raise ConsoleError(
            503, f"Console 协议层未就绪（app.devices.console_protocol 不可用）：{e}") from e


def make_transport_compat(device: dict, password: str = "", fernet_key=None):
    """make_transport 契约含 fernet_key 参数；旧签名时自动降级调用。"""
    try:
        params = inspect.signature(make_transport).parameters
    except (TypeError, ValueError):
        params = {}
    if "fernet_key" in params:
        return make_transport(device, password, fernet_key=fernet_key)
    return make_transport(device, password)


# ------------------------------------------------------------------ 设备辅助

def get_device(device_id) -> dict:
    try:
        device = db.query_one("SELECT * FROM devices WHERE id=?", (int(device_id),))
    except (TypeError, ValueError):
        device = None
    if not device:
        raise ConsoleError(404, "设备不存在")
    return device


def is_console_device(device: dict) -> bool:
    return ((device.get("connection_type") or "ssh") == "console"
            or device.get("mock_key") == "mock_console_huawei")


def require_console_device(device: dict) -> dict:
    if not is_console_device(device):
        raise ConsoleError(
            400, f"设备「{device.get('name')}」是 SSH 接入，Console 功能仅适用于 "
                 "Console（串口）设备；请先在台账中把连接方式改为 Console 并填写串口")
    return device


def device_secrets(device: dict, fernet_key) -> tuple[str, str, str]:
    """解密 (登录密码, enable 密码, 首次改密新密码)；无密钥返回空串。"""
    if not fernet_key:
        return "", "", ""
    return (decrypt_text(fernet_key, device.get("password_enc") or ""),
            decrypt_text(fernet_key, device.get("enable_password_enc") or ""),
            decrypt_text(fernet_key, device.get("console_new_password_enc") or ""))


def open_raw_console(device: dict, fernet_key, auto_login: bool = False):
    """按契约打开 raw console 会话：make_raw_console(device, password,
    enable_password, auto_login)。"""
    module = _serial_transport()
    make_raw = getattr(module, "make_raw_console", None)
    if make_raw is None:
        raise ConsoleError(503, "串口层未提供 make_raw_console，无法打开 Console 会话")
    password, enable_password, new_password = device_secrets(device, fernet_key)
    kwargs = {"password": password, "enable_password": enable_password,
              "auto_login": auto_login}
    try:
        if "new_password" in inspect.signature(make_raw).parameters:
            kwargs["new_password"] = new_password or None
    except (TypeError, ValueError):
        pass
    try:
        if "idle_timeout" in inspect.signature(make_raw).parameters:
            kwargs["idle_timeout"] = idle_timeout_seconds() + 120
    except (TypeError, ValueError):
        pass
    try:
        return make_raw(device, **kwargs)
    except ConsoleError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ConsoleError(502, f"打开 Console 串口失败（{device.get('name')} "
                                f"{device.get('serial_port') or ''}）：{e}") from e


def _session_attr(session, name, default=""):
    try:
        value = getattr(session, name, default)
    except Exception:  # noqa: BLE001
        return default
    return default if value is None else value


def _close_quietly(session) -> None:
    try:
        if session is not None:
            session.close()
    except Exception:  # noqa: BLE001
        pass


def _read_text(session, timeout: float = 0.5) -> str:
    try:
        data = session.read_available(timeout)
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8", errors="replace")
    return str(data or "")


# ------------------------------------------------------------------ 串口占用注册表

_registry_lock = threading.Lock()

_console_failure_log: dict = {}
_console_failure_lock = threading.Lock()


def _audit_console_failure(username, device, detail) -> None:
    """同设备同因连接失败 60 秒内只记首次，避免连点/重连刷爆平台日志。"""
    key = (device.get("id"), str(detail))
    now = time.monotonic()
    with _console_failure_lock:
        last, suppressed = _console_failure_log.get(key, (0.0, 0))
        if now - last < 60:
            _console_failure_log[key] = (last, suppressed + 1)
            return
        _console_failure_log[key] = (now, 0)
    suffix = f"（此前 60 秒内同因失败 {suppressed} 次已合并）" if suppressed else ""
    db.audit(username, "Console终端连接失败",
             f"{device['name']}：{detail}{suffix}")

_active_ports: dict[str, dict] = {}   # port_key -> {kind, device_id, device_name, username, started_at}
_terminals: dict[str, dict] = {}      # port_key -> {stop_event, device_id, username, started_at}


def _port_key(device: dict) -> str:
    port = str(device.get("serial_port") or "").strip()
    if port:
        return port.upper() if re.fullmatch(r"(?i)com\d+", port) else port
    return f"device:{device.get('id')}"


def _serial_layer_key(device: dict) -> str:
    """串口层锁 key：演示设备为 mock:<mock_key>，真设备为串口名。"""
    if device.get("is_mock") or device.get("mock_key") == "mock_console_huawei":
        return f"mock:{device.get('mock_key') or 'mock_console_huawei'}"
    return str(device.get("serial_port") or "").strip()


def _external_occupancy(device: dict) -> dict | None:
    """串口层占用详情 {port, label, started_at}；未占用/不可用返回 None。"""
    try:
        from .devices import serial_transport as st
        fn = getattr(st, "serial_port_occupancy", None)
        if callable(fn):
            return fn(_serial_layer_key(device))
    except Exception:  # noqa: BLE001
        return None
    return None


def acquire_port(device: dict, kind: str, username: str) -> str:
    """占用串口（终端/捕获/恢复/向导等互斥）；已被占用抛 409，
    报错带占用会话与开始时间（先查本层注册表，再查串口层锁）。"""
    try:
        _cleanup_expired_recovery()
    except Exception:  # noqa: BLE001
        pass
    key = _port_key(device)
    with _registry_lock:
        current = _active_ports.get(key)
        if current:
            raise ConsoleError(
                409, f"串口 {device.get('serial_port') or key} 正被占用："
                     f"{current.get('device_name')} 的{current.get('kind')}会话"
                     f"（{current.get('username')}，始于 {current.get('started_at')}），"
                     "请先结束该会话再试，或由管理员在设备列表一键强制释放")
        external = _external_occupancy(device)
        if external:
            raise ConsoleError(
                409, f"串口 {device.get('serial_port') or key} 正被占用："
                     f"{external.get('label')}（始于 {external.get('started_at')}），"
                     "请先结束该会话再试，或由管理员在设备列表一键强制释放")
        _active_ports[key] = {"kind": kind, "device_id": device.get("id"),
                              "device_name": device.get("name"), "username": username,
                              "started_at": db.now_iso()}
    return key


def release_port(key: str) -> None:
    with _registry_lock:
        _active_ports.pop(key, None)


def _external_port_locked(device: dict):
    """串口层是否被占用（兼容旧调用）；未知返回 None。"""
    try:
        from .devices import serial_transport as st
        fn = getattr(st, "serial_port_in_use", None)
        if callable(fn):
            return bool(fn(_serial_layer_key(device)))
    except Exception:  # noqa: BLE001
        return None
    return None


def port_occupancy(device: dict) -> dict:
    """占用状态：occupant 统一为 {kind, label, device_name, username,
    started_at}，本层会话与串口层会话（巡检/审批等）都能展示。"""
    with _registry_lock:
        current = _active_ports.get(_port_key(device))
    external = _external_occupancy(device)
    occupant = None
    if current:
        occupant = {**current, "label": f"{current.get('kind')}会话"}
    elif external:
        occupant = {"kind": "串口会话", "label": external.get("label"),
                    "device_id": device.get("id"),
                    "device_name": device.get("name"), "username": "",
                    "started_at": external.get("started_at") or ""}
    return {"occupied": bool(current) or bool(external),
            "occupant": occupant,
            "external_locked": bool(external)}


def force_release_port(device_id, username: str) -> dict:
    """管理员一键强制释放串口：真停会话而非只清锁。

    顺序：停开机日志捕获（stop_event+join）→ 停 Web 终端（stop_event
    等其走正常关闭流程）→ 串口层强制释放（调用注册的 closer 真关
    巡检/审批等会话）→ 清本层注册表。同步型在途操作（识别/探测/
    向导/恢复）无可停句柄时只能清登记，审计中注明其可能随之报错。
    动作写审计 + 平台日志。
    """
    device = require_console_device(get_device(device_id))
    key = _port_key(device)
    before = port_occupancy(device)
    actions: list[str] = []

    # 1) 开机日志捕获
    with _captures_lock:
        capture_state = next(
            (state for state in _captures.values()
             if state["device"].get("id") == device.get("id")), None)
        capture_id = next(
            (cid for cid, state in _captures.items()
             if state["device"].get("id") == device.get("id")), None)
    if capture_state is not None:
        capture_state["stop_event"].set()
        thread = capture_state.get("thread")
        if thread is not None:
            thread.join(timeout=10)
        actions.append(f"已停止开机日志捕获 #{capture_id}")

    # 2) Web 终端
    with _registry_lock:
        terminal = _terminals.get(key)
    if terminal is not None:
        terminal["stop_event"].set()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with _registry_lock:
                if key not in _terminals:
                    break
            time.sleep(0.1)
        actions.append("已断开 Web 终端会话")

    # 3) 串口层锁（巡检/审批/备份等会话的 closer 真关）
    external_info = None
    try:
        from .devices import serial_transport as st
        force_fn = getattr(st, "force_release_serial_port", None)
        if callable(force_fn):
            external_info = force_fn(_serial_layer_key(device))
    except Exception as e:  # noqa: BLE001
        actions.append(f"串口层强制释放异常：{e}")
    if external_info:
        if external_info.get("closer_called"):
            actions.append(
                f"已关闭串口会话：{external_info.get('label')}"
                f"（始于 {external_info.get('started_at')}）")
        else:
            actions.append(
                f"已清除串口占用登记：{external_info.get('label')}"
                f"（始于 {external_info.get('started_at')}；"
                "同步型在途操作可能随之报错，请确认后重试）")

    # 4) 本层注册表兜底清理
    with _registry_lock:
        leftover = _active_ports.pop(key, None)
        _terminals.pop(key, None)
    if leftover and not actions:
        actions.append(
            f"已清除{leftover.get('kind')}会话占用登记"
            f"（{leftover.get('username')}，始于 {leftover.get('started_at')}；"
            "同步型在途操作可能随之报错，请确认后重试）")

    released = bool(actions)
    occupant = before.get("occupant") or {}
    detail = (f"{device['name']}（{device.get('serial_port') or key}）："
              + ("；".join(actions) if actions
                 else "串口当前未被占用，无需释放"))
    db.audit(username, "串口强制释放", detail)
    platform_log.record(
        "device", f"串口强制释放（{device['name']}）：{detail}",
        level="warn" if released else "info", username=username,
        device_id=device.get("id"), device_name=device.get("name"),
        detail={"serial_port": device.get("serial_port") or "",
                "occupant": occupant, "actions": actions})
    return {"ok": True, "released": released,
            "device_id": device.get("id"), "device_name": device.get("name"),
            "serial_port": device.get("serial_port") or "",
            "occupant": occupant, "actions": actions,
            "message": detail}


# ------------------------------------------------------------------ 会话/捕获落盘

def transcript_dir() -> Path:
    path = db.DATA_DIR / "console_transcripts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def capture_dir() -> Path:
    path = db.DATA_DIR / "console_captures"
    path.mkdir(parents=True, exist_ok=True)
    return path


def create_console_session(device: dict, username: str, kind: str,
                           detail: str = "") -> tuple[int, Path]:
    session_id = db.execute(
        "INSERT INTO console_sessions(device_id, device_name, username, kind,"
        " started_at, status, detail) VALUES (?, ?, ?, ?, ?, 'running', ?)",
        (device.get("id"), device.get("name") or "", username or "", kind,
         db.now_iso(), detail[:500]))
    path = transcript_dir() / f"session-{session_id}-{device.get('id')}.log"
    path.write_text(
        f"# Console 会话 #{session_id} 设备={device.get('name')} 类型={kind} "
        f"操作人={username} 开始={db.now_iso()}\n", encoding="utf-8", newline="\n")
    db.execute("UPDATE console_sessions SET transcript_path=? WHERE id=?",
               (str(path), session_id))
    return session_id, path


def append_transcript(path, text: str, secrets=()) -> None:
    if not text:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(redact_text(text, secrets))
    except OSError:
        pass


def finish_console_session(session_id: int, status: str, detail: str = "") -> None:
    row = db.query_one("SELECT detail FROM console_sessions WHERE id=?", (session_id,))
    merged = ((row or {}).get("detail") or "")
    if detail:
        merged = (merged + "；" + detail) if merged else detail
    db.execute(
        "UPDATE console_sessions SET ended_at=?, status=?, detail=? WHERE id=?",
        (db.now_iso(), status, merged[:1000], session_id))


def recover_stale() -> None:
    """进程重启后把上次未正常结束的捕获/会话标记为 interrupted。"""
    now = db.now_iso()
    db.execute("UPDATE console_captures SET status='interrupted', ended_at=?"
               " WHERE status='running'", (now,))
    db.execute("UPDATE console_sessions SET status='interrupted', ended_at=?"
               " WHERE status='running'", (now,))


class TranscriptWriter:
    """终端 transcript 脱敏写入：输出先缓冲，落盘时对已知密码脱敏；
    缓冲尾部若是某密码的前缀则暂扣，避免密码被分片回显时漏脱敏。"""

    def __init__(self, path, secrets=()):
        self.path = path
        self.secrets = [str(s) for s in secrets if s]
        self._buffer = ""
        self._input_line = ""
        self._skip_lf = False
        self._escape_buf = ""

    def write_output(self, text: str) -> None:
        self._buffer += text or ""
        if len(self._buffer) >= 4096:
            self.flush()

    def write_input(self, text) -> None:
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", errors="replace")
        for ch in text or "":
            if self._escape_buf or ch == "\x1b":
                self._escape_buf += ch
                if len(self._escape_buf) == 1:
                    continue
                if self._escape_buf[1:2] != "[":
                    self._escape_buf = ""
                    continue
                if "@" <= ch <= "~":
                    self._escape_buf = ""
                elif len(self._escape_buf) > 12:
                    self._escape_buf = ""
                continue
            if ch == "\n" and self._skip_lf:
                self._skip_lf = False
                continue
            self._skip_lf = ch == "\r"
            if ch in ("\r", "\n"):
                self._buffer += redact_text(self._input_line, self.secrets) + "\n"
                self._input_line = ""
            elif ch in ("\x7f", "\x08"):
                self._input_line = self._input_line[:-1]
            elif ch == "\x15":  # Ctrl-U 删整行
                self._input_line = ""
            elif ch == "\x17":  # Ctrl-W 删前一词
                self._input_line = re.sub(r"\s*\S+\s*$", "", self._input_line)
            elif ch == "\x03":
                self._flush_input_line("<Ctrl+C>")
            elif ch == "\x02":
                self._flush_input_line("<Ctrl+B>")
            elif ch == "\t":
                self._input_line += "\t"
            elif ord(ch) < 0x20:
                self._flush_input_line(f"<0x{ord(ch):02X}>")
            else:
                self._input_line += ch
        if len(self._buffer) >= 4096:
            self.flush()

    def _flush_input_line(self, marker: str) -> None:
        if self._input_line:
            self._buffer += redact_text(self._input_line, self.secrets)
            self._input_line = ""
        self._buffer += marker + "\n"

    def flush(self, final: bool = False) -> None:
        if final and self._input_line:
            self._buffer += redact_text(self._input_line, self.secrets) + "\n"
            self._input_line = ""
        if not self._buffer:
            return
        hold = 0
        if not final:
            for secret in self.secrets:
                for n in range(min(len(secret) - 1, len(self._buffer)), 0, -1):
                    if self._buffer.endswith(secret[:n]):
                        hold = max(hold, n)
                        break
        emit = self._buffer[:len(self._buffer) - hold] if hold else self._buffer
        self._buffer = self._buffer[len(emit):]
        append_transcript(self.path, emit, self.secrets)


# ------------------------------------------------------------------ 串口枚举与状态

def list_ports() -> dict:
    """串口列表：原样列出全部枚举结果（不按描述/厂商过滤，COM4 等原样返回），
    自然排序（COM2 在 COM10 前）。无串口时给排查 hint。"""
    status_hint = ""
    available = True
    try:
        module = _serial_transport()
        status_fn = getattr(module, "serial_ports_status", None)
        if callable(status_fn):
            status = status_fn() or {}
            raw_ports = status.get("ports") or []
            available = bool(status.get("available", True))
            status_hint = str(status.get("hint") or "")
        else:
            list_fn = getattr(module, "list_serial_ports", None)
            if list_fn is None:
                raise ConsoleError(503, "串口层未提供 list_serial_ports")
            raw_ports = list_fn() or []
    except ConsoleError as e:
        return {"ports": [], "available": False, "hint": e.detail + "。" + _NO_PORT_HINT}
    except Exception as e:  # noqa: BLE001
        return {"ports": [], "available": False,
                "hint": f"串口枚举失败：{e}。" + _NO_PORT_HINT}
    ports = []
    for item in raw_ports:
        if isinstance(item, dict):
            entry = dict(item)
        else:
            entry = {"device": str(item)}
        entry.setdefault("device", "")
        entry.setdefault("description", "")
        entry.setdefault("hwid", "")
        entry.setdefault("manufacturer", "")
        ports.append(entry)
    ports.sort(key=lambda p: natural_port_key(p.get("device", "")))
    if ports:
        hint = ""
    elif status_hint and status_hint not in _NO_PORT_HINT:
        hint = status_hint + " " + _NO_PORT_HINT
    else:
        hint = _NO_PORT_HINT
    return {"ports": ports, "available": available, "hint": hint}


def _port_present(serial_port: str):
    """串口是否在枚举结果中（COM 口大小写不敏感）；枚举不可用返回 None。"""
    result = list_ports()
    if not result.get("available"):
        return None
    target = str(serial_port or "").strip()
    for port in result["ports"]:
        name = str(port.get("device") or "").strip()
        if name == target or name.upper() == target.upper():
            return True
    return False


def console_status(device_id) -> dict:
    _cleanup_expired_recovery()
    device = get_device(device_id)
    occupancy = port_occupancy(device)
    present = None
    if is_console_device(device) and not device.get("is_mock"):
        present = _port_present(device.get("serial_port") or "")
    elif device.get("is_mock"):
        present = True
    active_capture = None
    with _captures_lock:
        for capture_id, state in _captures.items():
            if state["device"].get("id") == device.get("id"):
                active_capture = capture_id
                break
    return {
        "device_id": device.get("id"), "device_name": device.get("name"),
        "connection_type": device.get("connection_type") or "ssh",
        "serial_port": device.get("serial_port") or "",
        "baudrate": device.get("baudrate") or 9600,
        "data_bits": device.get("data_bits") or 8,
        "parity": device.get("parity") or "N",
        "stop_bits": device.get("stop_bits") or 1,
        "is_mock": bool(device.get("is_mock")),
        "port_present": present,
        "occupied": occupancy["occupied"], "occupant": occupancy["occupant"],
        "external_locked": occupancy["external_locked"],
        "active_capture_id": active_capture,
        "hint": ("" if present is not False else
                 f"串口 {device.get('serial_port')} 未在系统中枚举到。" + _NO_PORT_HINT),
    }


# ------------------------------------------------------------------ 识别与波特率探测

def identify_device(device_id, fernet_key, username: str) -> dict:
    """连接登录识别厂商/型号，返回建议回填（不自动改台账）。"""
    device = require_console_device(get_device(device_id))
    secrets = device_secrets(device, fernet_key)
    key = acquire_port(device, "识别", username)
    session_id, path = create_console_session(device, username, "identify", "设备识别")
    raw = None
    try:
        raw = open_raw_console(device, fernet_key, auto_login=False)
        banner = str(_session_attr(raw, "banner", "") or "")
        text = banner + "\n" + _read_text(raw, 0.5)
        login_output = ""
        login_ok = True
        try:
            result = raw.login()
            login_output = result if isinstance(result, str) else _read_text(raw, 0.5)
        except Exception as e:  # noqa: BLE001 - 登录失败仍用 banner 识别
            login_ok = False
            login_output = f"[登录提示] {e}"
        text += "\n" + login_output
        vendor_hint = device.get("vendor") or "huawei"
        if vendor_hint in VENDORS:
            try:
                text += "\n" + str(raw.run_command(
                    vendor_commands(vendor_hint)["version"]) or "")
            except Exception:  # noqa: BLE001
                pass
        detected_vendor = str(_session_attr(raw, "detected_vendor", "") or "")
        detected_model = str(_session_attr(raw, "detected_model", "") or "")
        prompt = str(_session_attr(raw, "prompt", "") or "")
        identify_info = {}
        try:
            info = _protocol().identify_vendor_model(text)
            if isinstance(info, dict):
                identify_info = _jsonable(info)
        except ConsoleError:
            raise
        except Exception:  # noqa: BLE001 - 识别函数异常时降级用会话探测结果
            identify_info = {}
        vendor = (identify_info.get("vendor") or identify_info.get("detected_vendor")
                  or detected_vendor or "")
        if vendor == "unknown":
            vendor = detected_vendor if detected_vendor != "unknown" else ""
        model = (identify_info.get("model") or identify_info.get("detected_model")
                 or detected_model or "")
        banner_out = str(_session_attr(raw, "banner", "") or "") or text.strip()
        append_transcript(path, text + f"\n[识别结果] vendor={vendor} model={model}\n",
                          secrets)
        finish_console_session(session_id, "completed",
                               f"识别 vendor={vendor or '未知'} model={model or '未知'}")
        db.execute("UPDATE devices SET status='online', last_seen=?, last_check=?"
                   " WHERE id=?", (db.now_iso(), db.now_iso(), device["id"]))
        db.audit(username, "Console设备识别",
                 f"{device['name']}（{device.get('serial_port') or ''}）："
                 f"vendor={vendor or '未知'} model={model or '未知'}（未自动改台账）")
        return {"ok": True, "device_id": device["id"], "device_name": device["name"],
                "vendor": vendor, "model": model,
                "banner": redact_text(banner_out, secrets)[:2000],
                "prompt": prompt,
                "suggested": {"vendor": vendor, "model": model},
                "suggested_fill": {"vendor": vendor, "model": model},
                "confidence": identify_info.get("confidence"),
                "login_ok": login_ok,
                "identify": identify_info, "session_id": session_id}
    except ConsoleError:
        finish_console_session(session_id, "error", "识别失败")
        raise
    finally:
        _close_quietly(raw)
        release_port(key)


def _baud_stream_factory(device: dict | None, serial_port: str):
    """构造 detect_baudrate 需要的 open_stream_factory(baudrate)->ByteStream，
    并在探测期间持有串口层独占锁（与巡检/终端互斥）。返回 (factory, release)。"""
    module = _serial_transport()
    base = dict(device or {})
    base["serial_port"] = serial_port
    owner = None
    acquire = getattr(module, "acquire_serial_port", None)
    release_fn = getattr(module, "release_serial_port", None)
    if callable(acquire):
        try:
            owner = acquire(serial_port)
        except Exception as e:  # noqa: BLE001
            raise ConsoleError(409, f"串口 {serial_port} 正被占用，"
                                    f"无法探测波特率：{e}") from e

    def factory(baudrate):
        probe_device = {**base, "baudrate": int(baudrate)}
        opener = getattr(module, "_open_serial_stream", None) \
            or getattr(module, "open_serial_stream", None)
        if opener is None:
            raise ConsoleError(503, "串口层未提供打开串口流的接口，无法探测波特率")
        return opener(probe_device)

    def release():
        if callable(release_fn) and owner is not None:
            try:
                release_fn(serial_port, owner)
            except Exception:  # noqa: BLE001
                pass

    return factory, release


def _call_detect_baudrate(fn, device: dict | None, serial_port: str):
    """detect_baudrate(open_stream_factory, candidates) 契约调用；
    签名不同时按参数名自适应降级。"""
    try:
        names = [p.name for p in inspect.signature(fn).parameters.values()
                 if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                               p.KEYWORD_ONLY)]
    except (TypeError, ValueError):
        names = []
    if "open_stream_factory" in names or "factory" in names:
        factory, release = _baud_stream_factory(device, serial_port)
        try:
            return fn(factory, list(COMMON_BAUDRATES))
        finally:
            release()
    kwargs = {}
    if "device" in names and device is not None:
        kwargs["device"] = device
    for name in ("serial_port", "port", "port_name", "device_name"):
        if name in names and name not in kwargs:
            kwargs[name] = serial_port
    if "candidates" in names:
        kwargs["candidates"] = list(COMMON_BAUDRATES)
    if "baudrates" in names:
        kwargs["baudrates"] = list(COMMON_BAUDRATES)
    if kwargs:
        return fn(**kwargs)
    if device is not None:
        try:
            return fn(device)
        except TypeError:
            pass
    try:
        return fn(serial_port)
    except TypeError:
        return fn(serial_port, list(COMMON_BAUDRATES))


def baud_detect(device_id, serial_port: str, fernet_key, username: str) -> dict:
    """探测波特率：传 device_id 或 serial_port；Mock 设备返回其波特率。"""
    device = None
    if device_id is not None:
        device = get_device(device_id)
        serial_port = serial_port or (device.get("serial_port") or "")
        if device.get("is_mock") or device.get("mock_key") == "mock_console_huawei":
            baudrate = int(device.get("baudrate") or 9600)
            db.audit(username, "Console波特率探测",
                     f"{device['name']}（演示设备）：{baudrate}")
            return {"ok": True, "device_id": device["id"],
                    "serial_port": serial_port, "baudrate": baudrate,
                    "source": "mock", "detail": "演示设备，直接返回台账波特率"}
        require_console_device(device)
    if not str(serial_port or "").strip():
        raise ConsoleError(400, "请提供 device_id 或 serial_port")
    key = acquire_port(device or {"id": None, "name": serial_port,
                                   "serial_port": serial_port}, "波特率探测", username)
    try:
        result = _call_detect_baudrate(_protocol().detect_baudrate,
                                       device, str(serial_port).strip())
    except ConsoleError:
        raise
    except Exception as e:  # noqa: BLE001
        db.audit(username, "Console波特率探测",
                 f"{serial_port} 探测失败：{e}")
        raise ConsoleError(502, f"波特率探测失败（{serial_port}）：{e}") from e
    finally:
        release_port(key)
    baudrate = None
    detail = ""
    if isinstance(result, dict):
        for field in ("baudrate", "baud", "detected_baudrate", "rate", "value"):
            if result.get(field):
                baudrate = result[field]
                break
        detail = str(result.get("detail") or result.get("message") or "")
    elif isinstance(result, (int, float)):
        baudrate = result
    elif isinstance(result, str) and result.strip().isdigit():
        baudrate = int(result.strip())
    try:
        baudrate = int(baudrate) if baudrate else None
    except (TypeError, ValueError):
        baudrate = None
    db.audit(username, "Console波特率探测",
             f"{(device or {}).get('name') or serial_port}（{serial_port}）："
             f"{baudrate or '未探测到'}")
    return {"ok": baudrate is not None,
            "device_id": (device or {}).get("id"),
            "serial_port": serial_port, "baudrate": baudrate,
            "source": "detect", "detail": detail,
            "raw": _jsonable(result) if isinstance(result, dict) else result}


# ------------------------------------------------------------------ 开机日志捕获

_captures_lock = threading.Lock()
_captures: dict[int, dict] = {}   # capture_id -> 运行状态


def _capture_public(row: dict, tail_chars: int = 2000, secrets=()) -> dict:
    text_tail = ""
    path = Path(row.get("file_path") or "")
    if row.get("file_path") and path.exists():
        try:
            data = path.read_bytes()
            text_tail = data[-max(tail_chars * 2, 4096):].decode(
                "utf-8", errors="replace")[-tail_chars:]
        except OSError:
            text_tail = ""
    analysis = db.loads(row.get("analysis_json") or "", None)
    return {"id": row["id"], "device_id": row.get("device_id"),
            "device_name": row.get("device_name"),
            "started_at": row.get("started_at"), "ended_at": row.get("ended_at"),
            "status": row.get("status"), "file_path": row.get("file_path"),
            "size": row.get("size") or 0, "created_by": row.get("created_by"),
            "text_tail": redact_text(text_tail, secrets),
            "analysis": analysis}


def _capture_loop(capture_id: int, state: dict) -> None:
    """后台 raw 读取落盘：跨设备重启持续，直到手动停止/空闲超时/串口错误。"""
    raw = state["raw"]
    file_path = state["file_path"]
    last_data_at = time.monotonic()
    last_size_sync = 0.0
    reason = "stopped"
    error_detail = ""
    try:
        with open(file_path, "ab") as fh:
            banner = str(_session_attr(raw, "banner", "") or "")
            if banner:
                fh.write(banner.encode("utf-8", errors="replace"))
                fh.flush()
            while not state["stop_event"].is_set():
                try:
                    data = raw.read_available(0.5)
                except Exception as e:  # noqa: BLE001
                    reason, error_detail = "error", str(e)
                    fh.write(f"\n[捕获中断] 串口读取失败：{e}\n".encode())
                    fh.flush()
                    break
                if data:
                    if isinstance(data, str):
                        data = data.encode("utf-8", errors="replace")
                    fh.write(bytes(data))
                    fh.flush()
                    last_data_at = time.monotonic()
                    if time.monotonic() - last_size_sync > 2:
                        last_size_sync = time.monotonic()
                        db.execute("UPDATE console_captures SET size=? WHERE id=?",
                                   (file_path.stat().st_size, capture_id))
                elif time.monotonic() - last_data_at > idle_timeout_seconds():
                    reason = "idle_timeout"
                    break
    except OSError as e:
        reason, error_detail = "error", str(e)
    finally:
        _close_quietly(raw)
        release_port(state["port_key"])
        size = file_path.stat().st_size if file_path.exists() else 0
        db.execute("UPDATE console_captures SET ended_at=?, status=?, size=?"
                   " WHERE id=?", (db.now_iso(), reason, size, capture_id))
        finish_console_session(state["session_id"],
                               "completed" if reason == "stopped" else reason,
                               f"开机日志捕获#{capture_id} {reason} {size} 字节"
                               + (f"：{error_detail}" if error_detail else ""))
        with _captures_lock:
            _captures.pop(capture_id, None)
        db.audit(state["username"], "Console开机日志捕获结束",
                 f"{state['device'].get('name')} 捕获#{capture_id} {reason}，"
                 f"{size} 字节")


def start_capture(device_id, fernet_key, username: str) -> dict:
    device = require_console_device(get_device(device_id))
    with _captures_lock:
        for capture_id, state in _captures.items():
            if state["device"].get("id") == device["id"]:
                raise ConsoleError(
                    409, f"设备「{device['name']}」已有进行中的开机日志捕获"
                         f"（#{capture_id}），请先停止")
    key = acquire_port(device, "开机日志捕获", username)
    capture_id = db.execute(
        "INSERT INTO console_captures(device_id, device_name, started_at, status,"
        " created_by) VALUES (?, ?, ?, 'running', ?)",
        (device["id"], device["name"], db.now_iso(), username))
    file_path = capture_dir() / f"capture-{capture_id}-{device['id']}.log"
    file_path.write_bytes(b"")
    db.execute("UPDATE console_captures SET file_path=? WHERE id=?",
               (str(file_path), capture_id))
    session_id, transcript_path = create_console_session(
        device, username, "capture", f"开机日志捕获#{capture_id}")
    append_transcript(transcript_path,
                      f"捕获文件：{file_path}\n（正文见捕获文件）\n")
    try:
        raw = open_raw_console(device, fernet_key, auto_login=False)
        start_hook = getattr(raw, "start_capture", None)
        if callable(start_hook):
            start_hook()
    except ConsoleError:
        db.execute("UPDATE console_captures SET ended_at=?, status='error' WHERE id=?",
                   (db.now_iso(), capture_id))
        finish_console_session(session_id, "error", "打开串口失败")
        release_port(key)
        raise
    state = {"device": device, "username": username, "raw": raw,
             "file_path": file_path, "port_key": key, "session_id": session_id,
             "stop_event": threading.Event()}
    thread = threading.Thread(target=_capture_loop, args=(capture_id, state),
                              daemon=True, name=f"console-capture-{capture_id}")
    state["thread"] = thread
    with _captures_lock:
        _captures[capture_id] = state
    thread.start()
    db.audit(username, "Console开机日志捕获开始",
             f"{device['name']}（{device.get('serial_port') or ''}）捕获#{capture_id}，"
             f"空闲超时 {int(idle_timeout_seconds() // 60)} 分钟")
    row = db.query_one("SELECT * FROM console_captures WHERE id=?", (capture_id,))
    return {"ok": True, **_capture_public(row)}


def stop_capture(capture_id, username: str) -> dict:
    row = db.query_one("SELECT * FROM console_captures WHERE id=?", (int(capture_id),))
    if not row:
        raise ConsoleError(404, "捕获记录不存在")
    with _captures_lock:
        state = _captures.get(int(capture_id))
    if state:
        state["stop_event"].set()
        state["thread"].join(timeout=10)
    elif row.get("status") == "running":
        # 进程重启等原因导致后台线程已不在：直接落库标记停止
        size = row.get("size") or 0
        path = Path(row.get("file_path") or "")
        if row.get("file_path") and path.exists():
            size = path.stat().st_size
        db.execute("UPDATE console_captures SET ended_at=?, status='stopped', size=?"
                   " WHERE id=?", (db.now_iso(), size, int(capture_id)))
    db.audit(username, "Console开机日志捕获停止",
             f"{row.get('device_name')} 捕获#{capture_id}")
    row = db.query_one("SELECT * FROM console_captures WHERE id=?", (int(capture_id),))
    return {"ok": True, **_capture_public(row, tail_chars=20000)}


def list_captures(limit: int = 50) -> list[dict]:
    rows = db.query("SELECT * FROM console_captures ORDER BY id DESC LIMIT ?",
                    (max(1, min(int(limit or 50), 200)),))
    return [_capture_public(row) for row in rows]


def get_capture(capture_id, fernet_key=None) -> dict:
    row = db.query_one("SELECT * FROM console_captures WHERE id=?", (int(capture_id),))
    if not row:
        raise ConsoleError(404, "捕获记录不存在")
    secrets = ()
    if fernet_key and row.get("device_id"):
        device = db.query_one("SELECT * FROM devices WHERE id=?", (row["device_id"],))
        if device:
            secrets = device_secrets(device, fernet_key)
    return _capture_public(row, tail_chars=50000, secrets=secrets)


def _local_boot_analysis(text: str) -> dict:
    """协议层 analyze_boot_log 不可用时的本地规则兜底。"""
    low = (text or "").lower()
    issues = []
    for keyword, label in (("error", "日志含 error"), ("fail", "日志含 fail"),
                           ("panic", "疑似内核 panic"), ("watchdog", "疑似看门狗触发"),
                           ("crc", "CRC 校验异常"), ("bootrom", "停留在 BootROM 阶段"),
                           ("press ctrl", "出现启动菜单中断提示")):
        count = low.count(keyword)
        if count:
            issues.append({"keyword": keyword, "label": label, "count": count})
    reached_prompt = bool(re.search(r"[<\[][\w\-]+[>\]]\s*$", text or "", re.M))
    return {"source": "local_fallback", "issues": issues,
            "reached_prompt": reached_prompt,
            "summary": ("已到达命令行提示符" if reached_prompt
                        else "未检测到命令行提示符，设备可能仍在启动或卡在启动阶段"),
            "line_count": len((text or "").splitlines())}


def analyze_capture(capture_id, fernet_key, username: str) -> dict:
    """规则分析 + 有 LLM 时大模型分析；LLM 失败降级规则版并注明。结果落库。"""
    row = db.query_one("SELECT * FROM console_captures WHERE id=?", (int(capture_id),))
    if not row:
        raise ConsoleError(404, "捕获记录不存在")
    path = Path(row.get("file_path") or "")
    text = ""
    if row.get("file_path") and path.exists():
        text = path.read_bytes().decode("utf-8", errors="replace")
    secrets = ()
    if row.get("device_id"):
        device = db.query_one("SELECT * FROM devices WHERE id=?", (row["device_id"],))
        if device:
            secrets = device_secrets(device, fernet_key)
    safe_text = redact_text(text[-2000000:], secrets)
    try:
        rule = _protocol().analyze_boot_log(safe_text)
        rule_analysis = _jsonable(rule) if isinstance(rule, dict) else {"result": str(rule)}
    except Exception as e:  # noqa: BLE001 - 协议层缺失/异常时本地规则兜底
        rule_analysis = _local_boot_analysis(safe_text)
        rule_analysis["protocol_error"] = str(getattr(e, "detail", e))
    llm_analysis = None
    llm_note = ""
    try:
        config = llm.get_llm_config(fernet_key)
        available, reason = llm.check_available(config)
        if not available:
            llm_note = f"大模型不可用（{reason}），已降级为规则版分析"
        else:
            prompt = (
                "你是网络设备（华为/华三/锐捷/思科）开机日志分析专家。"
                "请分析下面这段 Console 开机日志，用简体中文输出："
                "1) 启动结论（是否正常到达命令行）；2) 异常与证据（引用原文关键行）；"
                "3) 可能原因；4) 下一步排查建议。不要编造日志中没有的信息。\n\n"
                f"设备：{row.get('device_name')}\n日志（尾部）：\n{safe_text[-12000:]}")
            message = llm.chat_completion(
                config, [{"role": "user", "content": prompt}], tools=None)
            llm_analysis = (message.get("content") or "").strip() or None
            if not llm_analysis:
                llm_note = "模型本轮无可用输出，已用规则版分析给出结论"
    except Exception as e:  # noqa: BLE001
        llm_analysis = None
        llm_note = f"大模型分析失败（{e}），已降级为规则版分析"
    analysis = {"rule_analysis": rule_analysis, "llm_analysis": llm_analysis,
                "llm_note": llm_note, "analyzed_at": db.now_iso(),
                "analyzed_by": username}
    db.execute("UPDATE console_captures SET analysis_json=? WHERE id=?",
               (db.dumps(analysis), int(capture_id)))
    db.audit(username, "Console开机日志分析",
             f"{row.get('device_name')} 捕获#{capture_id}："
             + ("规则+大模型" if llm_analysis else "仅规则版"))
    return {"ok": True, "capture_id": int(capture_id), "analysis": analysis,
            "rule_analysis": rule_analysis, "llm_analysis": llm_analysis,
            "llm_note": llm_note}


# ------------------------------------------------------------------ 开局向导

def _wizard_params(device: dict, body: dict) -> dict:
    hostname = str(body.get("hostname") or "").strip()
    mgmt_ip = str(body.get("mgmt_ip") or "").strip()
    netmask = str(body.get("netmask_or_prefix") or "").strip()
    gateway = str(body.get("gateway") or "").strip()
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    if not hostname:
        raise ConsoleError(400, "开局向导需要填写设备名称（hostname）")
    if not mgmt_ip:
        raise ConsoleError(400, "开局向导需要填写管理 IP（mgmt_ip）")
    if not re.fullmatch(r"[\w\-]{1,64}", hostname):
        raise ConsoleError(400, "hostname 只能包含字母、数字、下划线和连字符（最长 64）")
    for label, value in (("管理 IP", mgmt_ip), ("网关", gateway)):
        if value:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                raise ConsoleError(400, f"{label} 格式不正确：{value}") from None
    if netmask:
        normalized = netmask.lstrip("/")
        if normalized.isdigit():
            if not 0 <= int(normalized) <= 32:
                raise ConsoleError(400, "前缀长度应在 0-32 之间")
        else:
            try:
                ipaddress.ip_address(normalized)
            except ValueError:
                raise ConsoleError(
                    400, f"掩码/前缀格式不正确：{netmask}（填 24 或 255.255.255.0）") from None
    if username and not password:
        raise ConsoleError(400, "填写了登录用户名时必须同时设置登录密码")
    # netmask_or_prefix 区分：纯数字/前缀 -> prefix，点分十进制 -> netmask
    if netmask.lstrip("/").isdigit():
        prefix_value, mask_value = int(netmask.lstrip("/")), ""
    elif netmask:
        prefix_value, mask_value = "", netmask
    else:
        prefix_value, mask_value = 24, ""
    # 多别名参数：initial_config_commands(vendor, params) 按需取用
    return {
        "vendor": device.get("vendor") or "huawei",
        "model": device.get("model") or "",
        "hostname": hostname, "sysname": hostname, "device_name": hostname,
        "mgmt_ip": mgmt_ip, "management_ip": mgmt_ip, "ip": mgmt_ip,
        "netmask_or_prefix": netmask, "netmask": mask_value,
        "prefix": prefix_value, "prefix_length": prefix_value,
        "mask": mask_value,
        "gateway": gateway, "default_gateway": gateway,
        "username": username, "user": username, "admin_user": username,
        "password": password, "admin_password": password,
        "enable_ssh": bool(body.get("enable_ssh", True)),
        "ssh": bool(body.get("enable_ssh", True)),
        "save_config": bool(body.get("save_config", True)),
        "save": bool(body.get("save_config", True)),
    }


def _wizard_commands(device: dict, params: dict) -> list[str]:
    try:
        commands = _protocol().initial_config_commands(
            device.get("vendor") or "huawei", params)
    except ConsoleError:
        raise
    except ValueError as e:
        raise ConsoleError(400, f"开局参数不合法：{e}") from e
    except Exception as e:  # noqa: BLE001
        raise ConsoleError(502, f"生成开局命令失败：{e}") from e
    lines = [str(line) for line in (commands or []) if str(line).strip()]
    if not lines:
        raise ConsoleError(502, "开局命令生成结果为空，请检查厂商与参数")
    return lines


def wizard_preview(device_id, body: dict, username: str) -> dict:
    device = require_console_device(get_device(device_id))
    params = _wizard_params(device, body or {})
    commands = _wizard_commands(device, params)
    masked = mask_lines(commands, [params["password"]])
    db.audit(username, "Console开局向导预览",
             f"{device['name']} hostname={params['hostname']} "
             f"mgmt_ip={params['mgmt_ip'] or '-'} 共 {len(commands)} 行（未下发）")
    return {"ok": True, "device_id": device["id"], "device_name": device["name"],
            "vendor": device.get("vendor"), "commands": masked,
            "command_count": len(masked), "risk_warning": RISK_WIZARD}


def wizard_execute(device_id, body: dict, confirm_text: str,
                   fernet_key, username: str) -> dict:
    """门禁下发：确认文本 -> validate_config -> backup_one 回滚点 ->
    send_config -> 拉配置校验关键行 -> 审计。密码不落库、不进审计明文。"""
    if str(confirm_text or "").strip() != "确认下发":
        raise ConsoleError(400, "二次确认未通过：请输入「确认下发」后再执行")
    device = require_console_device(get_device(device_id))
    params = _wizard_params(device, body or {})
    commands = _wizard_commands(device, params)
    secrets = list(device_secrets(device, fernet_key)) + [params["password"]]
    masked = mask_lines(commands, secrets)
    from . import deploy, inspection
    validation = deploy.validate_config("\n".join(commands))
    if not validation.get("ok"):
        errors = [redact_text(e, secrets) for e in validation.get("errors", [])]
        db.audit(username, "Console开局向导拦截",
                 f"{device['name']} 配置校验未通过：{'; '.join(errors)[:300]}")
        raise ConsoleError(400, "开局命令校验未通过，已拦截下发：" + "；".join(errors))
    key = acquire_port(device, "开局向导下发", username)
    session_id, path = create_console_session(
        device, username, "terminal", f"开局向导下发 hostname={params['hostname']}")
    raw = None
    try:
        try:
            backup = inspection.backup_one(device["id"], fernet_key, username,
                                           source="console_wizard")
        except Exception as e:  # noqa: BLE001
            raise ConsoleError(
                502, f"下发前备份回滚点失败，已中止下发：{e}") from e
        append_transcript(path, "# 开局向导命令（密码已脱敏）\n"
                          + "\n".join(masked) + "\n", secrets)
        raw = open_raw_console(device, fernet_key, auto_login=True)
        try:
            output = raw.send_config(commands)
        except Exception as e:  # noqa: BLE001
            db.audit(username, "Console开局向导失败",
                     f"{device['name']} send_config 失败：{redact_text(str(e), secrets)}"
                     f"（回滚点备份#{backup.get('backup_id')}）")
            raise ConsoleError(502, f"开局配置下发失败：{e}"
                                    f"（回滚点备份#{backup.get('backup_id')}）") from e
        output_text = output if isinstance(output, str) else str(output or "")
        append_transcript(path, "\n# 下发回显\n" + output_text + "\n", secrets)
        # 拉配置校验关键行（hostname / 管理 IP 应出现在当前配置中）
        verify = {"ok": False, "checks": [], "error": ""}
        try:
            config_text = str(raw.run_command(
                vendor_commands(device.get("vendor") or "huawei")["config"]) or "")
            keywords = [params["hostname"]]
            if params["mgmt_ip"]:
                keywords.append(params["mgmt_ip"])
            verify["checks"] = [{"keyword": kw, "found": kw in config_text}
                                for kw in keywords]
            verify["ok"] = all(c["found"] for c in verify["checks"])
            # v1.9.1：开局下发后以变更后配置更新漂移基线
            if config_text:
                try:
                    from . import config_drift
                    config_drift.record_platform_config(
                        device, config_text, source="console_wizard",
                        username=username)
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            verify["error"] = redact_text(str(e), secrets)
        append_transcript(path, f"\n# 校验结果 {json.dumps(verify, ensure_ascii=False)}\n",
                          secrets)
        finish_console_session(
            session_id, "completed",
            f"开局下发 {len(commands)} 行，回滚点备份#{backup.get('backup_id')}，"
            f"校验{'通过' if verify['ok'] else '未通过'}")
        db.execute("UPDATE devices SET status='online', last_seen=?, last_check=?"
                   " WHERE id=?", (db.now_iso(), db.now_iso(), device["id"]))
        db.audit(username, "Console开局向导下发",
                 f"{device['name']} hostname={params['hostname']} "
                 f"mgmt_ip={params['mgmt_ip'] or '-'} 共 {len(commands)} 行，"
                 f"回滚点备份#{backup.get('backup_id')}，"
                 f"校验{'通过' if verify['ok'] else '未通过'}")
        return {"ok": True, "device_id": device["id"],
                "device_name": device["name"], "commands": masked,
                "backup_id": backup.get("backup_id"),
                "warnings": [redact_text(w, secrets)
                             for w in validation.get("warnings", [])],
                "output": redact_text(output_text, secrets)[-4000:],
                "verify": verify, "session_id": session_id,
                "risk_warning": RISK_WIZARD}
    except ConsoleError:
        finish_console_session(session_id, "error", "开局向导下发失败/中止")
        raise
    finally:
        _close_quietly(raw)
        release_port(key)


# ------------------------------------------------------------------ 密码恢复

_recovery_lock = threading.Lock()
_recovery_sessions: dict[int, dict] = {}   # device_id -> 保持打开的恢复会话


def _normalize_recovery_steps(raw_steps) -> list[dict]:
    steps = []
    for index, item in enumerate(raw_steps or []):
        if isinstance(item, dict):
            step = dict(item)
        else:
            step = {"title": str(item)}
        payload = None
        for field in ("action_value", "send", "command", "keys", "input", "key",
                      "action_command", "send_text"):
            if step.get(field) not in (None, ""):
                payload = step[field]
                break
        steps.append({
            "step_id": str(step.get("step_id") or step.get("id") or index + 1),
            "index": index,
            "title": str(step.get("title") or step.get("name")
                         or f"步骤 {index + 1}"),
            "description": str(step.get("description") or step.get("detail")
                               or step.get("instruction") or step.get("text") or ""),
            "detail": str(step.get("detail") or step.get("description") or ""),
            "command": _payload_preview(payload),
            "send": payload,
            "action_type": str(step.get("action_type") or
                               ("send_command" if payload else "manual")),
            "action_value": _payload_preview(payload),
            "warning": str(step.get("warning") or step.get("risk") or ""),
            "risk": str(step.get("risk") or step.get("warning") or ""),
            "requires_confirm": True,
        })
    return steps


def _payload_preview(payload) -> str:
    if payload in (None, ""):
        return ""
    if isinstance(payload, (list, tuple)):
        return " + ".join(_payload_preview(p) for p in payload)
    text = str(payload)
    return "".join(ch if ch.isprintable() else f"<0x{ord(ch):02X}>" for ch in text)


_CONTROL_TOKENS = {
    "ctrl+b": "\x02", "ctrl+c": "\x03", "ctrl+z": "\x1a", "ctrl+]": "\x1d",
    "enter": "\r", "return": "\r", "esc": "\x1b", "escape": "\x1b",
    "space": " ", "tab": "\t", "backspace": "\x7f",
}


def _payload_to_text(payload) -> str:
    """把引导步骤的发送内容转成实际按键/命令文本。"""
    if payload in (None, ""):
        return ""
    if isinstance(payload, (list, tuple)):
        return "".join(_payload_to_text(p) for p in payload)
    if isinstance(payload, dict):
        for field in ("send", "command", "keys", "input", "key", "text"):
            if payload.get(field):
                return _payload_to_text(payload[field])
        return ""
    text = str(payload)
    token = text.strip().strip("<>").lower().replace(" ", "")
    if token in _CONTROL_TOKENS:
        return _CONTROL_TOKENS[token]
    if len(text) > 1 and not text.endswith(("\r", "\n")):
        text += "\r"   # 命令行类步骤自动回车执行；单键菜单选择不加回车
    return text


def password_recovery_guide(vendor: str) -> dict:
    vendor = str(vendor or "").strip().lower()
    if vendor not in VENDORS:
        raise ConsoleError(400, f"不支持的厂商：{vendor}"
                                f"（可选 {'/'.join(VENDORS)}）")
    try:
        raw_steps = _protocol().password_recovery_guide(vendor)
    except ConsoleError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ConsoleError(502, f"获取密码恢复引导失败：{e}") from e
    steps = _normalize_recovery_steps(raw_steps)
    return {"ok": True, "vendor": vendor, "risk_warning": RISK_RECOVERY,
            "steps": [{**s, "id": s["step_id"],
                       "send": _payload_preview(s["send"])} for s in steps]}


def _cleanup_expired_recovery() -> None:
    now = time.monotonic()
    expired = []
    with _recovery_lock:
        for device_id, state in list(_recovery_sessions.items()):
            if now - state["last_at"] > idle_timeout_seconds():
                expired.append((device_id, state))
                _recovery_sessions.pop(device_id, None)
    for _device_id, state in expired:
        _close_quietly(state["raw"])
        release_port(state["port_key"])
        finish_console_session(state["session_id"], "idle_timeout",
                               "密码恢复会话空闲超时自动关闭")
        db.audit(state["username"], "Console密码恢复会话超时",
                 f"{state['device'].get('name')} 恢复会话空闲超时已关闭")


def password_recovery_step(device_id, step_id, confirm,
                           fernet_key, username: str) -> dict:
    """每步必须人工确认（confirm=true）后才发送按键/命令；未确认拒绝。"""
    if confirm is not True:
        raise ConsoleError(
            400, "密码恢复步骤未确认：请逐项阅读风险并确认后再执行（confirm=true）。"
                 + RISK_RECOVERY)
    _cleanup_expired_recovery()
    device = require_console_device(get_device(device_id))
    vendor = device.get("vendor") or "huawei"
    try:
        steps = _normalize_recovery_steps(_protocol().password_recovery_guide(vendor))
    except ConsoleError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ConsoleError(502, f"获取密码恢复引导失败：{e}") from e
    step = next((s for s in steps if s["step_id"] == str(step_id)), None)
    if step is None and str(step_id).isdigit():
        index = int(step_id) - 1
        if 0 <= index < len(steps):
            step = steps[index]
    if step is None:
        raise ConsoleError(404, f"密码恢复步骤不存在：{step_id}")
    secrets = device_secrets(device, fernet_key)
    with _recovery_lock:
        state = _recovery_sessions.get(device["id"])
    if state is None:
        key = acquire_port(device, "密码恢复", username)
        session_id, path = create_console_session(
            device, username, "recovery", f"密码恢复引导（{vendor}）")
        try:
            raw = open_raw_console(device, fernet_key, auto_login=False)
        except ConsoleError:
            finish_console_session(session_id, "error", "打开串口失败")
            release_port(key)
            raise
        state = {"device": device, "username": username, "raw": raw,
                 "port_key": key, "session_id": session_id, "path": path,
                 "last_at": time.monotonic()}
        with _recovery_lock:
            _recovery_sessions[device["id"]] = state
        append_transcript(path, str(_session_attr(raw, "banner", "") or "") + "\n",
                          secrets)
    send_text = _payload_to_text(step["send"])
    output = ""
    try:
        if str(step["send"] or "").strip().lower().replace(" ", "") in (
                "ctrl+break", "<ctrl+break>", "break"):
            send_break = getattr(state["raw"], "send_break", None) or getattr(
                getattr(state["raw"], "stream", None), "send_break", None)
            if callable(send_break):
                send_break()
                send_text = "<Break>"
            else:
                send_text = ""
                output = ("[提示] 当前串口会话不支持程序发送 Break 信号，"
                          "请在终端中手动发送 Ctrl+Break 后继续下一步。")
            time.sleep(0.2)
            output += _read_text(state["raw"], 1.0)
        elif send_text:
            state["raw"].write(send_text)
            time.sleep(0.2)
            output = _read_text(state["raw"], 1.0)
    except Exception as e:  # noqa: BLE001
        db.audit(username, "Console密码恢复步骤失败",
                 f"{device['name']} 步骤 {step['step_id']} {step['title']}：{e}")
        raise ConsoleError(502, f"发送恢复步骤失败：{e}") from e
    state["last_at"] = time.monotonic()
    append_transcript(
        state["path"],
        f"\n# 恢复步骤 {step['step_id']}：{step['title']}"
        f"（发送：{_payload_preview(step['send']) or '无，人工操作'}）\n{output}\n",
        secrets)
    is_last = step["index"] == len(steps) - 1
    db.audit(username, "Console密码恢复步骤",
             f"{device['name']} 步骤 {step['step_id']}「{step['title']}」"
             f"{'已发送：' + _payload_preview(step['send']) if send_text else '人工操作确认'}")
    if is_last:
        with _recovery_lock:
            _recovery_sessions.pop(device["id"], None)
        _close_quietly(state["raw"])
        release_port(state["port_key"])
        finish_console_session(state["session_id"], "completed",
                               "密码恢复引导全部步骤完成")
    next_step = steps[step["index"] + 1]["step_id"] if not is_last else None
    return {"ok": True, "device_id": device["id"], "device_name": device["name"],
            "step_id": step["step_id"], "title": step["title"],
            "sent": bool(send_text),
            "sent_preview": _payload_preview(step["send"]),
            "output": redact_text(output, secrets)[-4000:],
            "is_last_step": is_last, "next_step_id": next_step,
            "risk_warning": RISK_RECOVERY,
            "risk": step["risk"] or RISK_RECOVERY}


# ------------------------------------------------------------------ 会话记录

def list_sessions(limit: int = 50, device_id=None) -> list[dict]:
    if device_id is not None:
        rows = db.query(
            "SELECT * FROM console_sessions WHERE device_id=? ORDER BY id DESC LIMIT ?",
            (int(device_id), max(1, min(int(limit or 50), 200))))
    else:
        rows = db.query("SELECT * FROM console_sessions ORDER BY id DESC LIMIT ?",
                        (max(1, min(int(limit or 50), 200)),))
    return rows


def get_session(session_id, fernet_key=None) -> dict:
    row = db.query_one("SELECT * FROM console_sessions WHERE id=?", (int(session_id),))
    if not row:
        raise ConsoleError(404, "会话记录不存在")
    transcript = ""
    path = Path(row.get("transcript_path") or "")
    if row.get("transcript_path") and path.exists():
        transcript = path.read_bytes()[-400000:].decode("utf-8", errors="replace")
    secrets = ()
    if fernet_key and row.get("device_id"):
        device = db.query_one("SELECT * FROM devices WHERE id=?", (row["device_id"],))
        if device:
            secrets = device_secrets(device, fernet_key)
    return {**row, "transcript": redact_text(transcript, secrets)}


# ------------------------------------------------------------------ Web 终端

async def run_terminal_websocket(websocket, device: dict, username: str,
                                 fernet_key) -> None:
    """WebSocket raw 双向转发。鉴权（管理员）在 main.py 完成；
    本函数负责占用串口、录制 transcript（脱敏）、空闲超时与审计。
    协议：双向二进制帧原样转发字节，兼容旧文本帧；退格/方向键/Ctrl
    组合等控制字节不转义、不吞掉。"""
    from starlette.websockets import WebSocketDisconnect

    secrets = device_secrets(device, fernet_key)
    try:
        key = acquire_port(device, "Web终端", username)
    except ConsoleError as e:
        await websocket.send_bytes(f"\r\n[拒绝] {e.detail}\r\n".encode())
        await websocket.close(code=4409)
        return
    session_id, path = create_console_session(device, username, "terminal", "Web 终端")
    # v1.8：注册终端 stop_event，管理员强制释放时真停本会话
    stop_event = threading.Event()
    with _registry_lock:
        _terminals[key] = {"stop_event": stop_event,
                           "device_id": device.get("id"),
                           "username": username, "started_at": db.now_iso()}
    writer = TranscriptWriter(path, secrets)
    raw = None
    status, detail = "completed", "正常断开"
    started = time.monotonic()
    last_input_at = time.monotonic()
    try:
        raw = open_raw_console(device, fernet_key, auto_login=False)
    except ConsoleError as e:
        finish_console_session(session_id, "error", e.detail)
        with _registry_lock:
            _terminals.pop(key, None)
        release_port(key)
        _audit_console_failure(username, device, e.detail)
        await websocket.send_bytes(f"\r\n[错误] {e.detail}\r\n".encode())
        await websocket.close(code=4502)
        return
    db.audit(username, "Console终端连接",
             f"{device['name']}（{device.get('serial_port') or ''} "
             f"{device.get('baudrate') or 9600}）会话#{session_id}")
    banner = str(_session_attr(raw, "banner", "") or "")
    prompt = str(_session_attr(raw, "prompt", "") or "")
    hello = (f"[Console 已连接：{device['name']} "
             f"{device.get('serial_port') or ''} {device.get('baudrate') or 9600} "
             f"{device.get('data_bits') or 8}{device.get('parity') or 'N'}"
             f"{device.get('stop_bits') or 1}，空闲 "
             f"{int(idle_timeout_seconds() // 60)} 分钟自动断开]\r\n")
    writer.write_output(hello + banner + prompt)
    await websocket.send_bytes((hello + banner + prompt).encode())

    stop_reason = {"status": "completed", "detail": "正常断开"}

    async def reader():
        idle_flush_ticks = 0
        while True:
            if stop_event.is_set():
                stop_reason.update(
                    status="stopped",
                    detail="管理员强制释放串口，终端已断开")
                try:
                    await websocket.send_bytes(
                        "\r\n[管理员已强制释放串口，Console 终端已断开]\r\n"
                        .encode())
                except Exception:  # noqa: BLE001
                    pass
                return
            data = await asyncio.to_thread(raw.read_available, 0.3)
            if data:
                idle_flush_ticks = 0
                raw_bytes = (bytes(data) if isinstance(data, (bytes, bytearray))
                             else str(data).encode())
                writer.write_output(raw_bytes.decode("utf-8", errors="replace"))
                await websocket.send_bytes(raw_bytes)
            else:
                idle_flush_ticks += 1
                if idle_flush_ticks >= 4:   # 约 1.2 秒无新数据时落盘缓冲
                    writer.flush()
                    idle_flush_ticks = 0
            if time.monotonic() - last_input_at > idle_timeout_seconds():
                stop_reason.update(status="idle_timeout", detail="空闲超时断开")
                try:
                    await websocket.send_bytes("\r\n[空闲超时，Console 已自动断开]\r\n".encode())
                except Exception:  # noqa: BLE001
                    pass
                return

    async def receiver():
        nonlocal last_input_at
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                raise WebSocketDisconnect(message.get("code") or 1000)
            data = message.get("bytes")
            if data is None:
                data = str(message.get("text") or "").encode()
            last_input_at = time.monotonic()
            writer.write_input(data)
            await asyncio.to_thread(raw.write, data)

    reader_task = asyncio.create_task(reader())
    receiver_task = asyncio.create_task(receiver())
    try:
        done, pending = await asyncio.wait(
            {reader_task, receiver_task}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in done:
            exc = task.exception()
            if exc is not None and not isinstance(exc, WebSocketDisconnect):
                if stop_reason["status"] == "completed":
                    stop_reason.update(status="error", detail=f"终端异常：{exc}")
        status, detail = stop_reason["status"], stop_reason["detail"]
    finally:
        for task in (reader_task, receiver_task):
            if not task.done():
                task.cancel()
        writer.flush(final=True)
        _close_quietly(raw)
        with _registry_lock:
            _terminals.pop(key, None)
        release_port(key)
        duration = int(time.monotonic() - started)
        finish_console_session(session_id, status, f"{detail}，时长 {duration} 秒")
        db.audit(username, "Console终端断开",
                 f"{device['name']} 会话#{session_id} {detail}，时长 {duration} 秒")
        try:
            await websocket.close()
        except Exception:  # noqa: BLE001
            pass
