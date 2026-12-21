"""Console 串口协议层：四厂商（华为/华三/锐捷/思科）登录状态机与提示符识别。

本模块只依赖抽象字节流，不依赖 pyserial：
    stream.read_chunk(timeout: float) -> bytes   # 超时返回 b""
    stream.write(data: bytes) -> None
    stream.close() -> None                       # 可选
真实串口（serial_transport.SerialStream）、演示模拟流
（serial_transport.MockConsoleStream）与单元测试的脚本流都实现同一接口，
因此演示与真机走完全相同的状态机代码路径。

提供：
- ConsoleSession：登录（用户名/密码/enable/super/首次改密）、关分页、
  run_command（--More-- 自动翻页、确认提示自动应答、超时 Ctrl-C 恢复探测）、
  send_config（自动进出配置模式、跳过导航行、save 特殊处理）。
- identify_vendor_model(text)：由横幅/回显识别厂商与型号。
- detect_baudrate(open_stream_factory, candidates)：逐个波特率探测可读横幅。
- initial_config_commands(vendor, params)：开局配置命令生成（含参数校验）。
- password_recovery_guide(vendor)：密码恢复分步引导数据（只引导，不执行）。
- analyze_boot_log(text)：开机日志规则版分析。
"""
import difflib
import ipaddress
import re
import time
from abc import ABC, abstractmethod
from copy import deepcopy

from ..command_policy import (command_timeout, is_pure_navigation,
                              navigation_should_skip, view_from_prompt)
from .command_errors import classify_device_error

VENDORS = ("huawei", "h3c", "ruijie", "cisco")
VENDOR_LABELS = {"huawei": "华为", "h3c": "华三 H3C", "ruijie": "锐捷", "cisco": "思科 Cisco"}

# 登录后关闭分页的命令（各厂商不同，登录成功后自动发送）
PAGING_DISABLE_COMMANDS = {
    "huawei": "screen-length 0 temporary",
    "h3c": "screen-length disable",
    "ruijie": "terminal length 0",
    "cisco": "terminal length 0",
}
CONFIG_ENTER_COMMANDS = {
    "huawei": "system-view",
    "h3c": "system-view",
    "ruijie": "configure terminal",
    "cisco": "configure terminal",
}
CONFIG_EXIT_COMMANDS = {
    "huawei": "return",
    "h3c": "return",
    "ruijie": "end",
    "cisco": "end",
}
ENABLE_COMMANDS = {
    "huawei": "super",
    "h3c": "super",
    "ruijie": "enable",
    "cisco": "enable",
}
SAVE_COMMANDS = {
    "huawei": "save",
    "h3c": "save",
    "ruijie": "write",
    "cisco": "write memory",
}
DEFAULT_BAUDRATES = [9600, 115200, 57600, 38400, 19200]


class ConsoleError(Exception):
    """Console 会话错误（中文信息，可直接展示给用户）。"""


class ConsoleTimeoutError(ConsoleError):
    pass


class ConsoleAuthError(ConsoleError):
    pass


class ChangePasswordRequired(ConsoleError):
    """设备要求首次登录改密，但调用方未提供 new_password。"""


class ByteStream(ABC):
    """抽象字节流接口。真实串口/模拟流/测试脚本流均实现它（鸭子类型亦可）。"""

    @abstractmethod
    def read_chunk(self, timeout: float) -> bytes:
        """读取一块数据；timeout 秒内无数据返回 b""。"""

    @abstractmethod
    def write(self, data: bytes) -> None:
        """写入字节。"""

    def close(self) -> None:  # noqa: B027 - 默认无操作，子类可覆写
        pass


# ---------------------------------------------------------------------------
# 提示符识别
# ---------------------------------------------------------------------------
# 华为/华三：用户视图 <HOST>，系统视图 [HOST]，子视图 [HOST-GigabitEthernet0/0/1]
_BRACKET_PROMPT_RE = re.compile(
    r"^(?:<(?P<uhost>[^>\r\n]{1,60})>|\[(?P<chost>[^\]\r\n]{1,60}?)(?:-(?P<sub>[A-Za-z][^\]]*))?\])$"
)
_GENERIC_PROMPT_RE = re.compile(
    r"^(?P<host>[\w.\-\u4e00-\u9fff]{1,60})(?:\((?P<sub>[^)]+)\))?(?P<sym>[>#\]])$")
# 锐捷/思科：用户模式 HOST>，特权模式 HOST#，配置模式 HOST(config)# / HOST(config-if)#
_CISCO_PROMPT_RE = re.compile(
    r"^(?P<host>[\w.\-]+)(?:\((?P<sub>[^)]+)\))?(?P<sym>[>#])$"
)


def detect_prompt(text: str, vendor: str | None = None) -> dict | None:
    """判断文本尾部是否为设备提示符（即一条命令已执行完毕）。

    返回 {"prompt", "hostname", "mode", "subview", "vendor"} 或 None。
    mode 取值：user（用户视图/模式）/ privileged（特权）/ config（配置，
    含子视图，subview 给出子视图名）。
    """
    if not text:
        return None
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # 取最后一个非空行作为候选提示符行
    candidate = ""
    for line in reversed(lines):
        if line.strip():
            candidate = line.strip()
            break
    if not candidate or len(candidate) > 80:
        return None
    # 残留提示符与新提示符粘连时（如 <HW><HW>、Router#Router#），
    # 只取尾部最后一个完整提示符，避免登录/同步误判超时。
    bracket_idx = max(candidate.rfind("<"), candidate.rfind("["))
    if bracket_idx > 0 and _BRACKET_PROMPT_RE.match(candidate[bracket_idx:]):
        candidate = candidate[bracket_idx:]
    else:
        m = re.search(r"(?:^|[>#])([\w.\-]+(?:\([^)]+\))?[>#])$", candidate)
        if m and m.start(1) > 0:
            candidate = m.group(1)

    def _bracket():
        m = _BRACKET_PROMPT_RE.match(candidate)
        if not m:
            return None
        if m.group("uhost"):
            return {"prompt": candidate, "hostname": m.group("uhost"),
                    "mode": "user", "subview": "", "style": "bracket",
                    "vendor": vendor if vendor in ("huawei", "h3c") else ""}
        return {"prompt": candidate, "hostname": m.group("chost"),
                "mode": "config", "subview": m.group("sub") or "",
                "style": "bracket",
                "vendor": vendor if vendor in ("huawei", "h3c") else ""}

    def _cisco():
        m = _CISCO_PROMPT_RE.match(candidate)
        if not m:
            return None
        sub = m.group("sub") or ""
        if sub:
            mode = "config" if sub.startswith("config") else "privileged"
        elif m.group("sym") == "#":
            mode = "privileged"
        else:
            mode = "user"
        return {"prompt": candidate, "hostname": m.group("host"),
                "mode": mode, "subview": sub, "style": "cisco",
                "vendor": vendor if vendor in ("ruijie", "cisco") else ""}

    if vendor in ("huawei", "h3c"):
        return _bracket() or _cisco()
    if vendor in ("ruijie", "cisco"):
        return _cisco() or _bracket()
    result = _bracket() or _cisco()
    if result:
        return result
    m = _GENERIC_PROMPT_RE.match(candidate)
    if not m:
        return None
    sub = m.group("sub") or ""
    mode = "config" if sub or m.group("sym") == "]" else (
        "privileged" if m.group("sym") == "#" else "user")
    return {"prompt": candidate, "hostname": m.group("host"), "mode": mode,
            "subview": sub, "style": "generic", "vendor": ""}


def is_prompt_line(line: str, vendor: str | None = None) -> bool:
    return detect_prompt(line, vendor) is not None


# ---------------------------------------------------------------------------
# 厂商/型号识别
# ---------------------------------------------------------------------------
_VENDOR_KEYWORDS = [
    ("huawei", [r"\bhuawei\b", r"\bvrp\b", r"versatile routing platform"]),
    ("h3c", [r"\bh3c\b", r"\bcomware\b", r"new h3c"]),
    ("ruijie", [r"\bruijie\b", r"\brgos\b", r"\brg-[a-z0-9]"]),
    ("cisco", [r"\bcisco\b", r"cisco ios", r"\bios[- ]xe\b", r"\bcatalyst\b"]),
]
_MODEL_PATTERNS = {
    "huawei": r"\b(?:S\d{4}[A-Z0-9\-]*|CE\d{4}[A-Z0-9\-]*|AR\d{3,4}[A-Z0-9\-]*"
              r"|NE\d{4}[A-Z0-9\-]*|USG\d{3,4}[A-Z0-9\-]*|ME60[A-Z0-9\-]*)\b",
    "h3c": r"\b(?:S\d{4}[A-Z0-9\-]*|MSR\d+[A-Z0-9\-]*|SR\d{4}[A-Z0-9\-]*"
           r"|WX\d{4}[A-Z0-9\-]*|CR\d{4}[A-Z0-9\-]*)\b",
    "ruijie": r"\bRG-[A-Z0-9][A-Z0-9\-]*\b",
    "cisco": r"\b(?:Catalyst\s*\d{4}[A-Z0-9\-]*|ISR\d{4}[A-Z0-9\-]*"
             r"|ASR\d{4}[A-Z0-9\-]*|C\d{4}[A-Z0-9\-]*|WS-C\d{4}[A-Z0-9\-]*)\b",
}


def identify_vendor_model(text: str) -> dict:
    """从横幅/版本回显识别厂商与型号。

    返回 {"vendor": huawei|h3c|ruijie|cisco|unknown, "model": str,
          "confidence": 0~1, "evidence": 命中的原文行}。
    """
    if not text:
        return {"vendor": "unknown", "model": "", "confidence": 0.0, "evidence": ""}
    low = text.lower()
    vendor, evidence, hits = "unknown", "", 0
    for name, patterns in _VENDOR_KEYWORDS:
        count = 0
        first_line = ""
        for pat in patterns:
            m = re.search(pat, low)
            if m:
                count += 1
                if not first_line:
                    start = low.rfind("\n", 0, m.start()) + 1
                    end = low.find("\n", m.end())
                    first_line = text[start:end if end >= 0 else len(text)].strip()
        if count > hits:
            vendor, evidence, hits = name, first_line, count
    model = ""
    if vendor != "unknown":
        m = re.search(_MODEL_PATTERNS[vendor], text, re.IGNORECASE)
        if m:
            model = m.group(0)
    else:
        # 无厂商关键词时，靠强特征型号反推（RG- 必为锐捷，Catalyst 必为思科）
        for name in ("ruijie", "cisco"):
            m = re.search(_MODEL_PATTERNS[name], text, re.IGNORECASE)
            if m:
                vendor, model, hits = name, m.group(0), 1
                break
    if vendor == "unknown":
        confidence = 0.0
    elif model and hits >= 2:
        confidence = 0.95
    elif model or hits >= 2:
        confidence = 0.85
    else:
        confidence = 0.6
    return {"vendor": vendor, "model": model,
            "confidence": confidence, "evidence": evidence[:200]}


# ---------------------------------------------------------------------------
# 登录状态机
# ---------------------------------------------------------------------------
_USERNAME_RE = re.compile(
    r"(?i)(username|user name|login|account|用户名)\s*[:：]\s*$")
_PASSWORD_RE = re.compile(r"(?i)(password|passwd|密码)\s*[:：]\s*$")
_OLD_PASSWORD_RE = re.compile(
    r"(?i)(old|current|original|旧|原).{0,12}(password|密码)\s*[:：]\s*$")
_NEW_PASSWORD_RE = re.compile(
    r"(?i)(new|新).{0,12}(password|密码)\s*[:：]\s*$")
_CONFIRM_PASSWORD_RE = re.compile(
    r"(?i)(confirm|re-?enter|retype|again|确认|再次).{0,16}(password|密码)\s*[:：]\s*$")
_CHANGE_PWD_YN_RE = re.compile(
    r"(?i)(change|modify|更改|修改).{0,24}(password|密码).{0,24}"
    r"(\[y/n\]|\(y/n\)|\[yes/no\])\s*[:：]?\s*$")
_CONFIRM_YN_RE = re.compile(
    r"(?i)(\[y/n\]|\(y/n\)|\[yes/no\]|\(yes/no\)|\[y/n/q\])\s*[:：]?\s*$")
_PRESS_ENTER_RE = re.compile(
    r"(?i)(press\s+(enter|return|any key)|press\s+<enter>|按回车|任意键).{0,40}$")
_AUTH_FAIL_RE = re.compile(
    r"(?i)(login invalid|authentication failed|login incorrect|login failed"
    r"|bad passwords?|password is incorrect|failed to login|invalid password"
    r"|用户名或密码错误|登录失败|认证失败)")
_MORE_RE = re.compile(
    r"(?i)(?:-{2,}\s*more\s*-{0,}|<-+\s*more\s*-+>|\[more\]|--more--"
    r"|press\s+(?:space|any key)\s+to\s+continue"
    r"|按空格键继续|按任意键继续).*$")
_COMMAND_ERROR_RE = re.compile(
    r"(?i)(unrecognized command|unknown command|invalid input|ambiguous command"
    r"|incomplete command|%\s*(invalid|error|unknown|ambiguous)"
    r"|error:\s*(unrecognized|invalid|unknown)|命令.*(不识别|无效|错误))")


def _tail_line(text: str) -> tuple[str, int]:
    """返回最后一行（去 \r）及其在 text 中的起始下标。"""
    idx = max(text.rfind("\n"), text.rfind("\r"))
    return text[idx + 1:], idx + 1


class ConsoleSession:
    """一条 Console 会话：登录状态机 + 命令执行。线程不安全，单会话单线程用。"""

    def __init__(self, stream, vendor: str = "huawei", username: str = "",
                 password: str = "", enable_password: str = "",
                 new_password: str | None = None, timeout: float = 30.0,
                 login_timeout: float = 30.0, recovery_timeout: float = 1.0,
                 encoding: str = "utf-8", prompt_settle_seconds: float = 0.05):
        self.stream = stream
        self.vendor = vendor if vendor in VENDORS else "unknown"
        self.username = username or ""
        self.password = password or ""
        self.enable_password = enable_password or ""
        self.new_password = new_password
        self.timeout = float(timeout)
        self.login_timeout = float(login_timeout)
        self.recovery_timeout = float(recovery_timeout)
        self.encoding = encoding
        self.prompt_settle_seconds = max(0.0, float(prompt_settle_seconds))
        self.banner = ""
        self.prompt = ""
        self.hostname = ""
        self.mode = ""
        self.subview = ""
        self.prompt_style = ""
        self._decode_buffer = b""
        self.logged_in = False
        self.privileged = False
        self.paging_disabled = False
        self.detected_vendor = ""
        self.detected_model = ""
        self.last_activity = time.time()
        self._pending = ""
        self._closed = False

    # -- 基础读写 ---------------------------------------------------------
    def write(self, data) -> None:
        if self._closed:
            raise ConsoleError("Console 会话已关闭")
        raw = data.encode(self.encoding, "replace") if isinstance(data, str) else bytes(data)
        self.stream.write(raw)
        self.last_activity = time.time()

    def _decode_bytes(self, chunk: bytes) -> str:
        """UTF-8 优先，失败回退 GB18030；跨 chunk 的半个字符先缓存。

        无法解码的字节直接剔除，避免替换字符污染提示符/结构化解析。
        """
        data = self._decode_buffer + chunk
        self._decode_buffer = b""
        for encoding in (self.encoding, "gb18030"):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError as e:
                # 尾部不完整多字节字符留到下一 chunk；其余错误尝试下一种编码
                if e.reason == "unexpected end of data" and e.start > 0:
                    self._decode_buffer = data[e.start:]
                    return data[:e.start].decode(encoding, "replace")
                continue
        text = data.decode(self.encoding, "replace")
        return "".join(ch for ch in text
                       if ch not in "\ufffd" and (ord(ch) >= 0x20 or ch in "\r\n\t"))

    def _read_text(self, timeout: float) -> str:
        chunk = self.stream.read_chunk(max(0.0, timeout))
        if not chunk:
            return ""
        self.last_activity = time.time()
        return self._decode_bytes(chunk)

    def read_available(self, timeout: float = 0.1) -> bytes:
        """终端直通读：优先返回状态机残留缓冲，其余直接读流。"""
        if self._pending:
            data, self._pending = self._pending, ""
            return data.encode(self.encoding, "replace")
        chunk = self.stream.read_chunk(max(0.0, timeout))
        if chunk:
            self.last_activity = time.time()
        return chunk or b""

    def close(self) -> None:
        """可重复调用。"""
        if self._closed:
            return
        self._closed = True
        self.logged_in = False
        try:
            self.stream.close()
        except Exception:  # noqa: BLE001 - 关闭失败不掩盖原错误
            pass

    # -- 内部：读到提示符 ---------------------------------------------------
    def _update_prompt(self, info: dict) -> None:
        self.prompt = info["prompt"]
        self.hostname = info["hostname"]
        self.mode = info["mode"]
        self.subview = info.get("subview", "")
        self.prompt_style = info.get("style", self.prompt_style)
        if info["mode"] in ("privileged", "config"):
            self.privileged = True

    def _read_until_prompt(self, timeout: float, auto_confirm: bool = False,
                           confirm_answer: str = "y",
                           description: str = "命令") -> tuple[str, dict]:
        """读到提示符为止，返回 (提示符之前的文本, 提示符信息)。

        处理 --More-- 分页（自动发空格）与 [Y/N] 确认（auto_confirm 时应答）。
        超时先做 Ctrl-C/回车恢复探测，再抛 ConsoleTimeoutError。
        """
        buf, self._pending = self._pending, ""
        deadline = time.time() + timeout
        while True:
            tail, tail_start = _tail_line(buf)
            if _MORE_RE.search(tail):
                buf = buf[:tail_start]
                self.write(b" ")
                continue
            if auto_confirm and _CONFIRM_YN_RE.search(tail):
                buf = buf[:tail_start] + tail + "\n"
                self.write(confirm_answer + "\r\n")
                continue
            info = detect_prompt(buf, self.vendor)
            if info:
                # 提示符行之前的文本为回显；提示符之后若有残留存入 pending
                idx = buf.rfind(info["prompt"])
                self._pending = buf[idx + len(info["prompt"]):].lstrip("\r\n ")
                self._update_prompt(info)
                return buf[:idx], info
            remaining = deadline - time.time()
            if remaining <= 0:
                recovered = self._recover_probe()
                hint = ("已发送 Ctrl-C/回车恢复探测并见到提示符，会话可继续使用"
                        if recovered else "Ctrl-C/回车恢复探测未见提示符，建议重连")
                raise ConsoleTimeoutError(
                    f"{description}等待设备回显超时（{timeout:g} 秒），{hint}。"
                    f"最后收到：{buf.strip()[-200:] or '（无数据）'}")
            chunk = self._read_text(min(0.2, remaining))
            if chunk:
                buf += chunk
            else:
                time.sleep(0.01)

    def _recover_probe(self) -> bool:
        """超时恢复：发 Ctrl-C 中断当前输出，再回车探测提示符。"""
        try:
            self.write(b"\x03")
            time.sleep(0.05)
            self.write(b"\r\n")
        except Exception:  # noqa: BLE001
            return False
        buf, deadline = "", time.time() + self.recovery_timeout
        while time.time() < deadline:
            chunk = self._read_text(min(0.2, max(0.0, deadline - time.time())))
            if chunk:
                buf += chunk
                info = detect_prompt(buf, self.vendor)
                if info:
                    self._update_prompt(info)
                    self._pending = ""
                    return True
            else:
                time.sleep(0.01)
        return False

    def _drain_residual_input(self, max_seconds: float = 0.6,
                              quiet_seconds: float | None = None) -> str:
        """发送命令前排空提示符后的残留输出，避免日志/横幅与命令粘连。

        最多等待 max_seconds；连续 quiet_seconds 无新数据即认为链路已安静。
        残留中若出现提示符则同步更新会话状态。返回被排空的文本。
        """
        quiet = self.prompt_settle_seconds if quiet_seconds is None else max(
            0.0, float(quiet_seconds))
        buf, self._pending = self._pending, ""
        deadline = time.time() + max(0.0, float(max_seconds))
        last_data_at = time.time()
        while True:
            now = time.time()
            if now >= deadline or now - last_data_at >= quiet:
                break
            wait = min(0.05, deadline - now, quiet - (now - last_data_at))
            chunk = self._read_text(max(0.0, wait))
            if chunk:
                buf += chunk
                last_data_at = time.time()
            else:
                time.sleep(0.005)
        if buf:
            info = detect_prompt(buf, self.vendor)
            if info:
                self._update_prompt(info)
        return buf

    def _synchronize_prompt(self, timeout: float | None = None) -> str:
        """空回车提示符同步：排空残留 -> 发空回车 -> 等新提示符 -> 再排空。

        登录完成、进入特权、关闭分页前后调用，确保第一条真实命令发出时
        设备 CLI 已稳定在提示符状态，而不是仍在输出横幅/日志。
        """
        self._drain_residual_input()
        self.write(b"\r\n")
        _text, info = self._read_until_prompt(
            min(self.timeout, 10.0) if timeout is None else float(timeout),
            description="提示符同步")
        self._drain_residual_input()
        return info["prompt"]

    @staticmethod
    def _echo_candidate(raw_text: str, prompt: str = "") -> str:
        """提取首个非空行作为命令回显候选，并剥离提示符前缀。"""
        normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
        for line in normalized.split("\n"):
            candidate = line.strip()
            if not candidate:
                continue
            if prompt and candidate.startswith(prompt):
                candidate = candidate[len(prompt):].strip()
            else:
                # <HW>display ... / [HW] display ... / Router#show ...
                candidate = re.sub(
                    r"^(?:<[^>]+>|\[[^\]]+\]|[\w.\-]+(?:\([^)]+\))?[>#])\s*",
                    "", candidate)
            return candidate.strip()
        return ""

    @classmethod
    def _echo_status(cls, raw_text: str, command: str,
                     prompt: str = "") -> tuple[str, str]:
        """判定回显状态：exact / corrupted / absent，并返回回显候选。

        设备关闭回显时首行通常是正常输出，不应误判；只有候选与命令高度
        相似但不完全一致（首字符乱码/丢失/多余字符）才判 corrupted。
        """
        cmd = command.strip()
        candidate = cls._echo_candidate(raw_text, prompt)
        if candidate == cmd:
            return "exact", candidate
        if not candidate:
            return "absent", candidate
        similar = (
            candidate.endswith(cmd[1:]) or cmd.endswith(candidate[1:])
            or difflib.SequenceMatcher(None, candidate, cmd).ratio() >= 0.75)
        # 回显中出现替换字符/控制字符且主体与命令相同，是串口首字节损坏的典型形态
        has_garble = any(ord(ch) < 0x20 or ord(ch) == 0xFFFD
                         for ch in candidate)
        if similar or (has_garble and cmd[1:] in candidate):
            return "corrupted", candidate
        return "absent", candidate

    @classmethod
    def _command_echo_failed(cls, raw_text: str, command: str,
                             prompt: str = "") -> tuple[bool, str, str]:
        """回显损坏，或无回显且设备明确报命令错误时，判定本次发送失败。"""
        status, candidate = cls._echo_status(raw_text, command, prompt)
        has_error = bool(_COMMAND_ERROR_RE.search(raw_text or ""))
        return status == "corrupted" or (status == "absent" and has_error), status, candidate

    # -- 登录 ---------------------------------------------------------------
    def login(self, timeout: float | None = None) -> str:
        """登录状态机：横幅→用户名→密码→(改密)→提示符→特权→关分页。

        返回登录后的提示符。已登录时直接返回当前提示符（幂等）。
        首次登录强制改密且未传 new_password 时抛 ChangePasswordRequired，
        不会卡死等待。
        """
        if self._closed:
            raise ConsoleError("Console 会话已关闭")
        if self.logged_in and self.prompt:
            return self.prompt
        timeout = self.login_timeout if timeout is None else float(timeout)
        deadline = time.time() + timeout
        buf, self._pending = self._pending, ""
        handled_upto = 0
        username_sent = password_sent = False
        change_stage = ""  # old/new/confirm 已应答阶段记录，防重复
        self.write(b"\r\n")
        while True:
            tail, tail_start = _tail_line(buf)
            fresh_tail = tail if tail_start >= handled_upto else ""
            # 1) 首次改密：旧/新/确认密码字段（优先级最高）
            change_kind = None
            if _CONFIRM_PASSWORD_RE.search(fresh_tail):
                change_kind = "confirm"
            elif _NEW_PASSWORD_RE.search(fresh_tail):
                change_kind = "new"
            elif _OLD_PASSWORD_RE.search(fresh_tail):
                change_kind = "old"
            if change_kind:
                if not self.new_password:
                    raise ChangePasswordRequired(
                        "设备要求首次登录修改密码，但未提供新密码（new_password），"
                        "已中止登录以免卡死；请在设备设置中填写新密码后重试，"
                        "或先用终端手动登录改密。")
                answer = self.password if change_kind == "old" else self.new_password
                self.write(answer + "\r\n")
                if change_kind == "confirm":
                    self.password = self.new_password
                change_stage = change_kind
                handled_upto = len(buf)
                continue
            # 2) 可选改密询问 [Y/N]：给了新密码选 Y，否则选 N 继续
            if _CHANGE_PWD_YN_RE.search(fresh_tail):
                self.write(("y" if self.new_password else "n") + "\r\n")
                handled_upto = len(buf)
                continue
            # 3) 认证失败（只看未处理的新增文本，避免横幅误触发）
            if _AUTH_FAIL_RE.search(buf[handled_upto:]):
                raise ConsoleAuthError(
                    "Console 登录认证失败：用户名或密码不正确"
                    "（部分设备连续失败会锁定账号，请核对后重试）。")
            # 4) 用户名提示
            if _USERNAME_RE.search(fresh_tail):
                if username_sent and password_sent:
                    raise ConsoleAuthError(
                        "Console 登录认证失败：密码提交后设备再次要求输入用户名，"
                        "用户名或密码不正确。")
                if not self.username:
                    raise ConsoleAuthError(
                        "设备要求输入用户名，但该设备未配置 Console 用户名。")
                self.write(self.username + "\r\n")
                username_sent = True
                handled_upto = len(buf)
                continue
            # 5) 密码提示（普通登录密码；enable 密码在 _enter_privileged 处理）
            if _PASSWORD_RE.search(fresh_tail):
                if password_sent and not change_stage:
                    raise ConsoleAuthError(
                        "Console 登录认证失败：密码提交后设备再次要求输入密码。")
                self.write(self.password + "\r\n")
                password_sent = True
                handled_upto = len(buf)
                continue
            # 6) Press ENTER / 任意键
            if _PRESS_ENTER_RE.search(fresh_tail):
                self.write(b"\r\n")
                handled_upto = len(buf)
                continue
            # 7) 到达提示符 = 登录成功
            info = detect_prompt(buf, self.vendor)
            if info:
                self.banner = buf[:buf.rfind(info["prompt"])].strip()
                self._update_prompt(info)
                break
            remaining = deadline - time.time()
            if remaining <= 0:
                recovered = self._recover_probe()
                if recovered and self.prompt:
                    self.banner = buf.strip()
                    break
                raise ConsoleTimeoutError(
                    f"Console 登录超时（{timeout:g} 秒）：未等到登录提示或提示符。"
                    "请检查串口线缆、波特率（常见 9600 8N1）与设备是否已开机。"
                    f"最后收到：{buf.strip()[-200:] or '（无数据）'}")
            chunk = self._read_text(min(0.2, remaining))
            if chunk:
                buf += chunk
            else:
                time.sleep(0.01)

        identified = identify_vendor_model(self.banner)
        self.detected_vendor = identified["vendor"]
        self.detected_model = identified["model"]
        if self.vendor == "unknown" and identified["vendor"] in VENDORS:
            # 台账厂商未知/填错时按横幅自动适配；识别失败也不阻塞只读命令
            self.vendor = identified["vendor"]
        self.logged_in = True
        # 登录提示符刚出现时设备可能仍在输出横幅/日志，先空回车同步，
        # 避免 enable/关分页/第一条业务命令与残留输出粘连而损坏首字符。
        self._synchronize_prompt(timeout=min(timeout, 10.0))
        # 特权模式：配了 enable/super 密码才进；没配则停留在用户视图
        if self.enable_password and self.mode == "user":
            self._enter_privileged(timeout=min(timeout, 15.0))
            self._synchronize_prompt(timeout=min(timeout, 10.0))
        self._disable_paging()
        self._synchronize_prompt(timeout=min(timeout, 10.0))
        return self.prompt

    def _vendor_command(self, mapping: dict, generic_bracket: str,
                        generic_cisco: str) -> str:
        if self.vendor in mapping:
            return mapping[self.vendor]
        return generic_bracket if self.prompt_style == "bracket" else generic_cisco

    def _enter_privileged(self, timeout: float = 15.0) -> None:
        """enable（锐捷/思科）/ super（华为/华三）进入特权。"""
        cmd = self._vendor_command(ENABLE_COMMANDS, "super", "enable")
        self._drain_residual_input()
        self.write(cmd + "\r\n")
        buf, deadline = "", time.time() + timeout
        password_sent = False
        while True:
            tail, _ = _tail_line(buf)
            if _PASSWORD_RE.search(tail) and not password_sent:
                if not self.enable_password:
                    self.write(b"\x03")
                    raise ConsoleAuthError(
                        f"设备要求特权密码（{cmd}），但未配置 enable/super 密码。")
                self.write(self.enable_password + "\r\n")
                password_sent = True
                buf += "\n"  # 防止同一密码提示被重复应答
                continue
            if _AUTH_FAIL_RE.search(buf):
                raise ConsoleAuthError("特权密码（enable/super）不正确。")
            info = detect_prompt(buf, self.vendor)
            if info:
                self._update_prompt(info)
                self.privileged = True
                return
            remaining = deadline - time.time()
            if remaining <= 0:
                self._recover_probe()
                raise ConsoleTimeoutError(f"进入特权模式（{cmd}）超时。")
            chunk = self._read_text(min(0.2, remaining))
            if chunk:
                buf += chunk
            else:
                time.sleep(0.01)

    def _disable_paging(self) -> None:
        if self.vendor not in PAGING_DISABLE_COMMANDS:
            # 未知厂商不乱发分页命令，靠多形态 --More-- 自动翻页兜底
            self.paging_disabled = False
            return
        cmd = PAGING_DISABLE_COMMANDS[self.vendor]
        for attempt in range(2):
            try:
                self._drain_residual_input()
                self.write(cmd + "\r\n")
                text, _ = self._read_until_prompt(
                    timeout=min(self.timeout, 10.0), description="关闭分页")
                failed, _status, _candidate = self._command_echo_failed(
                    text, cmd, self.prompt)
                if not failed:
                    self.paging_disabled = True
                    return
                # 关分页是会话级设置，重发安全；先同步提示符再重试一次
                if attempt == 0:
                    self._synchronize_prompt(timeout=min(self.timeout, 10.0))
                    continue
            except ConsoleError:
                break
        # 关分页失败不阻断登录：后续命令靠 --More-- 自动翻页兜底
        self.paging_disabled = False

    # -- 命令 ---------------------------------------------------------------
    def _effective_command_timeout(self, command: str,
                                   timeout: float | None) -> float:
        # v1.8 统一超时分级（command_policy.command_timeout）：完整配置
        # 180s（9600 波特率大配置）、大输出 120s、日志 90s、ping 按计数；
        # 显式传入的 timeout 作为 base，分级只放大不缩小（ping 除外）。
        base = self.timeout if timeout is None else float(timeout)
        return command_timeout(command, base=base)

    def _run_command_once(self, cmd: str, timeout: float) -> tuple[str, str]:
        """发送一次命令，返回 (原始回显文本, 清理后输出)。"""
        self._drain_residual_input(
            quiet_seconds=min(0.03, self.prompt_settle_seconds))
        self.write(cmd + "\r\n")
        text, _ = self._read_until_prompt(
            timeout, auto_confirm=True, description=f"命令 {cmd}")
        return text, _clean_output(text, cmd)

    def run_command(self, command: str, timeout: float | None = None,
                    allow_retry: bool = False) -> str:
        """执行一条命令，返回去掉命令回显与尾部提示符的回显文本。

        --More-- 自动翻页；[Y/N] 确认自动应答 y（如 save 保存确认）。
        allow_retry 只能由上层在确认命令为只读时开启：回显首字符损坏/
        与发送命令不一致且设备报命令错误时，先同步提示符再自动重发一次。
        变更命令绝不自动重发，避免重复执行。
        """
        if not self.logged_in:
            self.login()
        cmd = command.strip()
        effective_timeout = self._effective_command_timeout(cmd, timeout)
        text, output = self._run_command_once(cmd, effective_timeout)
        failed, status, candidate = self._command_echo_failed(
            text, cmd, self.prompt)
        if failed and allow_retry:
            self._synchronize_prompt(timeout=min(effective_timeout, 10.0))
            text, output = self._run_command_once(cmd, effective_timeout)
            failed, status, candidate = self._command_echo_failed(
                text, cmd, self.prompt)
            if failed:
                raise ConsoleError(
                    f"命令回显异常，已自动重发一次仍未恢复：发送 {cmd!r}，"
                    f"设备回显 {candidate!r}（状态 {status}）。"
                    "请检查 Console 线缆、波特率/流控与设备提示符状态后重试。"
                    f"最后回显：{output.strip()[-300:] or '（无输出）'}")
        elif failed:
            raise ConsoleError(
                f"命令回显异常且未自动重发（非只读通道）：发送 {cmd!r}，"
                f"设备回显 {candidate!r}（状态 {status}）。"
                f"最后回显：{output.strip()[-300:] or '（无输出）'}")
        if self.detected_vendor in ("", "unknown"):
            # 横幅可能在连接前已发出而丢失，用版本类命令回显补识别
            identified = identify_vendor_model(output)
            if identified["vendor"] != "unknown":
                self.detected_vendor = identified["vendor"]
                self.detected_model = identified["model"]
        return output

    @property
    def current_view(self) -> dict:
        """根据最近提示符判定当前视图（用户/系统/接口等）。"""
        return view_from_prompt(self.prompt, self.vendor)

    def execute_sequence(self, items: list[dict],
                         timeout: float | None = None,
                         progress_callback=None) -> dict:
        """在同一 Console 会话内按审批序列逐行执行。

        每行发送前用提示符核对视图；变更行报错/回显损坏/视图不符立即
        停止，后续行标 skipped，并尝试 return/end 恢复用户视图。纯导航
        行（return/quit/end/exit 等）豁免视图预检、按实际提示符发送或
        跳过，导航失败只记警告不决定整单成败（v2.3.1）。只读与
        导航行回显损坏可同步后重发一次，变更行绝不自动重发。
        """
        if not self.logged_in:
            self.login()
        per_cmd_timeout = self.timeout if timeout is None else float(timeout)
        lines = [deepcopy(item) for item in (items or [])]
        for idx, item in enumerate(lines, start=1):
            item.setdefault("index", idx)
            item["status"] = "pending"
            item.setdefault("output", "")
            item.setdefault("error_classification", {})
        result = {"success": True, "lines": lines, "stopped_at": None,
                  "final_view": self.current_view, "cleanup": "",
                  "warnings": []}
        if not lines:
            result.update(success=False, stopped_at=0)
            return result
        # 序列以用户/特权视图为起点；若会话残留在配置子视图，先恢复。
        if self.mode == "config":
            try:
                self._exit_config(per_cmd_timeout)
                result["cleanup"] = "执行前已从残留配置视图恢复到用户/特权视图"
            except ConsoleError as exc:
                result.update(success=False, stopped_at=0,
                              cleanup=f"恢复视图失败：{exc}")
                for item in lines:
                    item["status"] = "skipped"
                return result

        def fail(index: int, item: dict, message: str,
                 classification: dict | None = None) -> dict:
            item["status"] = "failed"
            item["error"] = message
            item["error_classification"] = classification or {
                "category": "unknown_error", "label": "执行失败",
                "suggested_action": message}
            for rest in lines[index + 1:]:
                rest["status"] = "skipped"
            result.update(success=False, stopped_at=item.get("index", index),
                          final_view=self.current_view)
            if self.mode == "config":
                try:
                    self._exit_config(per_cmd_timeout)
                    result["cleanup"] = "失败后已 return/end 恢复到用户/特权视图，未自动回退已执行行"
                except ConsoleError:
                    self._recover_probe()
                    result["cleanup"] = "失败后尝试恢复视图未确认，请人工核对提示符"
            result["final_view"] = self.current_view
            return result

        def nav_warn(item: dict, message: str) -> None:
            """纯导航行失败/跳过：只记警告，继续后续行，不判整单失败。"""
            item["status"] = "skipped"
            item["navigation_warning"] = message
            item["error"] = ""
            item["error_classification"] = {}
            item["actual_view_after"] = self.current_view
            result["warnings"].append(
                f"第 {item.get('index')} 行导航「{item.get('command')}」"
                f"未完成（{message}），不影响已生效配置。")

        for pos, item in enumerate(lines):
            command = str(item.get("command") or "").strip()
            expected = (item.get("view_before") or {}).get("kind") or "unknown"
            actual_view = self.current_view
            actual = actual_view.get("kind") or "unknown"
            # IOS 设备登录后可能停在用户模式；进配置前先 enable/super。
            if command.lower() in ("configure terminal", "conf t", "configure") \
                    and actual == "user":
                try:
                    self._enter_privileged(timeout=min(per_cmd_timeout, 15.0))
                    actual_view = self.current_view
                    actual = actual_view.get("kind") or "unknown"
                except ConsoleError as exc:
                    return fail(pos, item, f"进入特权模式失败：{exc}", {
                        "category": "permission_denied", "label": "权限不足",
                        "suggested_action": "请核对 enable/super 密码或账号权限后重新提案。"})
            pure_nav = is_pure_navigation(command)
            if pure_nav and navigation_should_skip(command, actual):
                item["status"] = "executed"
                item["skipped_navigation"] = True
                item["actual_view_before"] = actual_view
                item["actual_view_after"] = actual_view
                item["note"] = (f"已在{actual_view.get('label') or actual}，"
                                "导航行无需发送，视为完成")
                if progress_callback is not None:
                    try:
                        progress_callback(pos + 1, len(lines), command,
                                          "running")
                    except Exception:  # noqa: BLE001
                        pass
                continue
            compatible = (
                pure_nav
                or expected == "unknown" or actual == "unknown"
                or expected == actual
                or {expected, actual} <= {"user", "privileged"})
            if not compatible:
                message = (f"视图不符，未发送该行：期望{item.get('view_label') or expected}，"
                           f"设备当前为{actual_view.get('label') or actual}（{self.prompt}）。")
                return fail(pos, item, message, {
                    "category": "wrong_mode", "label": "视图/模式不对",
                    "suggested_action": "已在发送前停住，避免命令落入错误视图；请按完整序列重新提案。"})
            if actual == "unknown" and expected != "unknown" and not pure_nav:
                result["warnings"].append(
                    f"第 {item.get('index')} 行提示符无法判定视图，按审批序列继续：{self.prompt}")
            item["status"] = "running"
            item["actual_view_before"] = actual_view
            if progress_callback is not None:
                try:
                    progress_callback(pos + 1, len(lines), command, "running")
                except Exception:  # noqa: BLE001 - 进度回调不影响执行
                    pass
            effective_timeout = self._effective_command_timeout(command, per_cmd_timeout)
            try:
                text, output = self._run_command_once(command, effective_timeout)
                echo_failed, echo_status, candidate = self._command_echo_failed(
                    text, command, self.prompt)
                retryable = item.get("classification") == "readonly" or item.get("is_navigation")
                if echo_failed and retryable:
                    self._synchronize_prompt(timeout=min(effective_timeout, 10.0))
                    text, output = self._run_command_once(command, effective_timeout)
                    echo_failed, echo_status, candidate = self._command_echo_failed(
                        text, command, self.prompt)
            except ConsoleError as exc:
                item["output"] = str(exc)[-2000:]
                if pure_nav:
                    nav_warn(item, str(exc))
                    continue
                return fail(pos, item, str(exc), {
                    "category": "transport_error", "label": "传输/超时错误",
                    "suggested_action": "已停止后续行；请核对串口、波特率与设备状态，确认已执行行影响后再决定回退。"})
            item["output"] = (output or "")[:8000]
            item["actual_view_after"] = self.current_view
            if echo_failed:
                message = (f"命令回显异常，已停止且未自动重发变更行：发送 {command!r}，"
                           f"设备回显 {candidate!r}（状态 {echo_status}）。")
                if pure_nav:
                    nav_warn(item, message)
                    continue
                return fail(pos, item, message, {
                    "category": "echo_corrupted", "label": "回显损坏",
                    "suggested_action": "请人工核对设备当前配置，确认该行是否已生效后再决定回退或重新提案。"})
            classification = classify_device_error(
                output, command=command, vendor=self.vendor, mode=actual)
            item["error_classification"] = classification
            if classification.get("category") not in (None, "", "none"):
                if pure_nav:
                    nav_warn(item, (output or "").strip()[-300:]
                             or classification.get("label") or "导航未完成")
                    continue
                return fail(pos, item,
                            f"第 {item.get('index')} 行执行失败（{classification.get('label')}）："
                            f"{(output or '').strip()[-500:]}", classification)
            item["status"] = "executed"
            expected_after = (item.get("view_after") or {}).get("kind") or "unknown"
            actual_after = self.current_view.get("kind") or "unknown"
            if not pure_nav and expected_after != "unknown" \
                    and actual_after != "unknown" \
                    and expected_after != actual_after \
                    and not ({expected_after, actual_after} <= {"user", "privileged"}):
                result["warnings"].append(
                    f"第 {item.get('index')} 行后提示符视图为{self.current_view.get('label')}，"
                    f"与预期{expected_after}不一致；下一行发送前会再次校验。")
        result["final_view"] = self.current_view
        return result

    _NAV_SKIP = {
        "system-view", "sys", "configure terminal", "conf t", "configure",
        "enable", "super", "return", "end",
    }
    _SAVE_LINES = {"save", "write", "write memory",
                   "copy running-config startup-config", "save force"}

    def send_config(self, lines: list[str], timeout: float | None = None) -> str:
        """下发配置：自动进出配置模式，跳过导航行，处理确认提示。

        - 跳过 system-view/configure terminal/return/end/enable/super 等
          顶层导航行与 # / ! 分隔行（进出配置由本方法负责）；
        - exit/quit 保留（退出接口等子视图需要）；
        - save/write 等保存命令自动先退到用户/特权视图再执行；
        - 单行报错（% Invalid 等）不中断，原文保留在返回回显中供上层判定。
        """
        if not self.logged_in:
            self.login()
        per_cmd_timeout = self.timeout if timeout is None else float(timeout)
        clean_lines = []
        for ln in lines:
            stripped = ln.strip()
            if not stripped or stripped in ("#", "!"):
                continue
            if stripped.startswith("!Software"):
                continue
            if stripped.lower() in self._NAV_SKIP:
                continue
            clean_lines.append(ln.rstrip())
        if not clean_lines:
            return ""
        outputs: list[str] = []
        try:
            for line in clean_lines:
                if line.strip().lower() in self._SAVE_LINES:
                    if self.mode == "config":
                        self._exit_config(per_cmd_timeout)
                    outputs.append(self.run_command(
                        line.strip(),
                        timeout=self._effective_command_timeout(
                            line.strip(), per_cmd_timeout)))
                    continue
                if self.mode != "config":
                    self._enter_config(per_cmd_timeout)
                self._drain_residual_input(
                    quiet_seconds=min(0.03, self.prompt_settle_seconds))
                self.write(line.strip() + "\r\n")
                text, _ = self._read_until_prompt(
                    self._effective_command_timeout(line.strip(),
                                                    per_cmd_timeout),
                    auto_confirm=True,
                    description=f"配置命令 {line.strip()}")
                failed, status, candidate = self._command_echo_failed(
                    text, line.strip(), self.prompt)
                if failed:
                    # 变更命令绝不自动重发；立即中止，避免后续配置在未知状态继续下发
                    raise ConsoleError(
                        f"配置命令回显异常，已中止且未自动重发：发送 {line.strip()!r}，"
                        f"设备回显 {candidate!r}（状态 {status}）。"
                        "请检查 Console 线缆/波特率后人工确认设备当前配置。")
                cleaned = _clean_output(text, line.strip())
                outputs.append(cleaned if cleaned else line.strip())
        finally:
            if self.mode == "config":
                try:
                    self._exit_config(per_cmd_timeout)
                except ConsoleError:
                    self._recover_probe()
        return "\n".join(outputs)

    def _enter_config(self, timeout: float) -> None:
        if self.mode == "user" and (self.vendor in ("ruijie", "cisco")
                                    or self.prompt_style == "cisco"):
            # 思科/锐捷必须先特权才能进配置
            self._enter_privileged(timeout=min(timeout, 15.0))
        cmd = self._vendor_command(CONFIG_ENTER_COMMANDS,
                                   "system-view", "configure terminal")
        self._drain_residual_input(
            quiet_seconds=min(0.03, self.prompt_settle_seconds))
        self.write(cmd + "\r\n")
        text, info = self._read_until_prompt(timeout, auto_confirm=True,
                                             description="进入配置模式")
        if info["mode"] != "config":
            raise ConsoleError(
                f"进入配置模式失败（{cmd} 后提示符为 {info['prompt']}）："
                f"{_clean_output(text, cmd)[-200:]}")

    def _exit_config(self, timeout: float) -> None:
        cmd = self._vendor_command(CONFIG_EXIT_COMMANDS, "return", "end")
        self._drain_residual_input(
            quiet_seconds=min(0.03, self.prompt_settle_seconds))
        self.write(cmd + "\r\n")
        self._read_until_prompt(min(timeout, 15.0), auto_confirm=True,
                                description="退出配置模式")


def _clean_output(text: str, command: str) -> str:
    """去掉命令回显首行、分页残留与首尾空行。"""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.rstrip() for ln in normalized.split("\n")]
    lines = [ln for ln in lines if not _MORE_RE.search(ln)]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines:
        first = re.sub(
            r"^(?:<[^>]+>|\[[^\]]+\]|[\w.\-]+(?:\([^)]+\))?[>#])\s*",
            "", lines[0].strip())
        if first == command.strip():
            lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 波特率探测
# ---------------------------------------------------------------------------
_READABLE_KEYWORDS = re.compile(
    r"(?i)(username|login|password|press|welcome|copyright|huawei|h3c|ruijie"
    r"|cisco|comware|vrp|boot|version|system|console)")


def _text_quality(text: str) -> float:
    """可读性评分 0~1：可打印字符占比为主，关键词/提示符加分。"""
    if not text:
        return 0.0
    printable = sum(1 for ch in text
                    if ch in "\r\n\t" or 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0x4E00)
    ratio = printable / len(text)
    score = ratio
    if _READABLE_KEYWORDS.search(text) or detect_prompt(text):
        score = min(1.0, score + 0.15)
    return score


def _is_readable_banner(text: str) -> bool:
    if len(text.strip()) < 2:
        return False
    if _text_quality(text) < 0.85:
        return False
    # 错波特率也可能产生可打印乱码，必须见到关键词或提示符才算命中
    return bool(_READABLE_KEYWORDS.search(text) or detect_prompt(text))


def detect_baudrate(open_stream_factory, candidates=None,
                    timeout_per_candidate: float = 1.5,
                    probe: bytes = b"\r\n") -> dict:
    """逐个波特率探测：乱码/无响应依次试，找到可读横幅/提示符即停。

    open_stream_factory(baudrate) -> ByteStream（须有 read_chunk/write/close）。
    返回 {"baudrate": int|None, "banner": str, "vendor": str, "model": str,
          "confidence": float, "attempts": [{baudrate, banner, quality, error}]}。
    每个候选流探测后都会关闭，调用方按返回的 baudrate 重新打开正式会话。
    未找到时 baudrate 为 None（不抛异常，便于 UI 展示 attempts）。
    """
    candidates = list(candidates) if candidates else list(DEFAULT_BAUDRATES)
    attempts = []
    for baud in candidates:
        stream = None
        text, error = "", ""
        try:
            stream = open_stream_factory(baud)
            stream.write(probe)
            deadline = time.time() + timeout_per_candidate
            buf = b""
            while time.time() < deadline:
                chunk = stream.read_chunk(min(0.2, max(0.0, deadline - time.time())))
                if chunk:
                    buf += chunk
                    if _is_readable_banner(buf.decode("utf-8", "replace")):
                        break
                else:
                    time.sleep(0.01)
            text = buf.decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001 - 单个波特率失败继续试下一个
            error = str(e)
        finally:
            if stream is not None:
                try:
                    stream.close()
                except Exception:  # noqa: BLE001
                    pass
        attempts.append({"baudrate": baud, "banner": text.strip()[:500],
                         "quality": round(_text_quality(text), 3), "error": error})
        if not error and _is_readable_banner(text):
            identified = identify_vendor_model(text)
            return {"baudrate": baud, "banner": text.strip(),
                    "vendor": identified["vendor"], "model": identified["model"],
                    "confidence": identified["confidence"], "attempts": attempts}
    return {"baudrate": None, "banner": "", "vendor": "unknown", "model": "",
            "confidence": 0.0, "attempts": attempts}


# ---------------------------------------------------------------------------
# 开局配置命令生成
# ---------------------------------------------------------------------------
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-_]{0,62}$")
_USERNAME_VALID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9\-_@.]{0,63}$")


def _validate_ipv4(value, label: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(value).strip()))
    except (ValueError, AttributeError):
        raise ValueError(f"{label}不是合法的 IPv4 地址：{value!r}") from None


def _resolve_netmask(params: dict, ip: str) -> tuple[str, int]:
    """由 netmask/mask 或 prefix_length/prefix 解析掩码，返回 (掩码, 前缀长度)。"""
    mask = params.get("netmask") or params.get("mask")
    prefix = params.get("prefix_length", params.get("prefix"))
    if mask:
        mask = _validate_ipv4(mask, "子网掩码")
        try:
            network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        except ValueError:
            raise ValueError(f"子网掩码不连续或不合法：{mask}") from None
        return mask, network.prefixlen
    if prefix is None:
        prefix = 24
    try:
        prefix = int(prefix)
    except (TypeError, ValueError):
        raise ValueError(f"前缀长度必须是 0~32 的整数：{prefix!r}") from None
    if not 0 <= prefix <= 32:
        raise ValueError(f"前缀长度必须是 0~32 的整数：{prefix}")
    mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    return mask, prefix


def initial_config_commands(vendor: str, params: dict) -> list[str]:
    """生成开局配置命令序列（主机名/管理IP/网关/SSH/本地用户/保存）。

    params 键（别名任选其一）：
      hostname|sysname、mgmt_ip|ip|address、netmask|mask 或
      prefix_length|prefix（默认 24）、gateway、username、password、
      mgmt_vlan|vlan_id（默认 1）、interface（管理接口名，覆盖 VLAN 接口）、
      domain（思科生成 RSA 密钥用，默认 netops.local）、
      enable_ssh（默认 True）、save（默认 True）。
    参数不合法抛 ValueError（中文）。返回的序列含进/出配置导航行，
    可直接交给 ConsoleSession.send_config（导航行会被跳过、save 自动处理），
    也可逐行粘贴到终端手动执行。
    """
    if vendor not in VENDORS:
        raise ValueError(f"不支持的厂商：{vendor!r}（应为 {'/'.join(VENDORS)}）")
    params = dict(params or {})
    hostname = str(params.get("hostname") or params.get("sysname") or "").strip()
    if not _HOSTNAME_RE.match(hostname) or hostname.endswith("-"):
        raise ValueError(
            f"主机名不合法：{hostname!r}（字母/数字开头，仅含字母数字与 -_，最长 63）")
    ip_raw = params.get("mgmt_ip") or params.get("ip") or params.get("address")
    if not ip_raw:
        raise ValueError("缺少管理 IP（mgmt_ip）")
    ip = _validate_ipv4(ip_raw, "管理 IP")
    mask, _prefix = _resolve_netmask(params, ip)
    gateway = params.get("gateway")
    gateway = _validate_ipv4(gateway, "网关") if gateway else ""
    username = str(params.get("username") or "").strip()
    password = str(params.get("password") or "")
    if username and not _USERNAME_VALID_RE.match(username):
        raise ValueError(f"用户名不合法：{username!r}")
    if username and not password:
        raise ValueError("配置了本地用户但未提供密码（password）")
    if any(ch.isspace() for ch in password):
        raise ValueError("密码不能包含空白字符（命令行无法可靠下发）")
    try:
        vlan = int(params.get("mgmt_vlan", params.get("vlan_id", 1)))
    except (TypeError, ValueError):
        raise ValueError("管理 VLAN 必须是 1~4094 的整数") from None
    if not 1 <= vlan <= 4094:
        raise ValueError("管理 VLAN 必须是 1~4094 的整数")
    interface = str(params.get("interface") or "").strip()
    enable_ssh = params.get("enable_ssh", True)
    do_save = params.get("save", True)
    domain = str(params.get("domain") or "netops.local").strip()

    cmds: list[str] = []
    if vendor == "huawei":
        cmds += ["system-view", f"sysname {hostname}"]
        if vlan != 1 and not interface:
            cmds.append(f"vlan batch {vlan}")
        cmds.append(f"interface {interface or f'Vlanif{vlan}'}")
        cmds += [f" ip address {ip} {mask}", "quit"]
        if gateway:
            cmds.append(f"ip route-static 0.0.0.0 0.0.0.0 {gateway}")
        if username:
            cmds += ["aaa",
                     f" local-user {username} password cipher {password}",
                     f" local-user {username} privilege level 15",
                     f" local-user {username} service-type ssh",
                     "quit"]
        if enable_ssh:
            cmds += ["stelnet server enable",
                     "user-interface vty 0 4",
                     " authentication-mode aaa",
                     " protocol inbound ssh",
                     "quit"]
        cmds.append("return")
    elif vendor == "h3c":
        cmds += ["system-view", f"sysname {hostname}"]
        if vlan != 1 and not interface:
            cmds.append(f"vlan {vlan}")
            cmds.append("quit")
        cmds.append(f"interface {interface or f'Vlan-interface{vlan}'}")
        cmds += [f" ip address {ip} {mask}", "quit"]
        if gateway:
            cmds.append(f"ip route-static 0.0.0.0 0 {gateway}")
        if username:
            cmds += [f"local-user {username} class manage",
                     f" password simple {password}",
                     " service-type ssh",
                     " authorization-attribute user-role network-admin",
                     "quit"]
        if enable_ssh:
            cmds += ["ssh server enable",
                     "user-interface vty 0 4",
                     " authentication-mode scheme",
                     " protocol inbound ssh",
                     "quit"]
        cmds.append("return")
    elif vendor == "ruijie":
        cmds += ["configure terminal", f"hostname {hostname}"]
        if vlan != 1 and not interface:
            cmds.append(f"vlan {vlan}")
            cmds.append("exit")
        cmds.append(f"interface {interface or f'vlan {vlan}'}")
        cmds += [f" ip address {ip} {mask}", " no shutdown", "exit"]
        if gateway:
            cmds.append(f"ip route 0.0.0.0 0.0.0.0 {gateway}")
        if username:
            cmds.append(f"username {username} privilege 15 password {password}")
        if enable_ssh:
            cmds += ["enable service ssh-server",
                     "line vty 0 4",
                     " login local",
                     " transport input ssh",
                     "exit"]
        cmds.append("end")
    else:  # cisco
        cmds += ["configure terminal", f"hostname {hostname}"]
        if vlan != 1 and not interface:
            cmds.append(f"vlan {vlan}")
            cmds.append("exit")
        cmds.append(f"interface {interface or f'Vlan{vlan}'}")
        cmds += [f" ip address {ip} {mask}", " no shutdown", "exit"]
        if gateway:
            cmds.append(f"ip route 0.0.0.0 0.0.0.0 {gateway}")
        if username:
            cmds.append(f"username {username} privilege 15 secret {password}")
        if enable_ssh:
            cmds += [f"ip domain-name {domain}",
                     "crypto key generate rsa modulus 2048",
                     "ip ssh version 2",
                     "line vty 0 4",
                     " login local",
                     " transport input ssh",
                     "exit"]
        cmds.append("end")
    if do_save:
        cmds.append(SAVE_COMMANDS[vendor])
    return cmds


# ---------------------------------------------------------------------------
# 密码恢复引导（只引导，不自动执行任何一步）
# ---------------------------------------------------------------------------
def _step(step_id, title, detail, warning="", action_type="manual",
          action_value="", requires_confirm=False):
    return {"id": step_id, "title": title, "detail": detail,
            "warning": warning, "action_type": action_type,
            "action_value": action_value, "requires_confirm": requires_confirm}


_RECOVERY_COMMON_HEAD = [
    _step("prepare", "确认维护窗口与影响",
          "密码恢复需要重启设备并中断业务，先确认维护窗口、通知相关方，"
          "并记录设备型号、当前版本与最近一次配置备份位置。",
          warning="重启会造成业务中断；恢复过程切勿断电。",
          action_type="confirm", requires_confirm=True),
    _step("connect", "连接 Console 并开始捕获日志",
          "用 Console 线连接设备串口（默认 9600、8 数据位、无校验、1 停止位），"
          "在终端中开启日志捕获，确认能看到设备输出后再继续。",
          action_type="manual"),
]
_RECOVERY_COMMON_TAIL = [
    _step("set_password", "登录后立即设置新密码",
          "用恢复后的空/默认口令登录，第一时间设置强口令的本地用户并开启 SSH，"
          "可使用本工具的「开局配置」生成命令后逐行确认下发。",
          warning="恢复后设备处于弱口令状态，务必当场改密，不要留到事后。",
          action_type="manual"),
    _step("save_verify", "保存配置并验证",
          "保存配置（save/write），新开一个 SSH 会话验证新账号可登录、"
          "原有业务配置完整，再关闭 Console 终端并归档捕获日志。",
          action_type="manual"),
]

_RECOVERY_VENDOR_STEPS = {
    "huawei": [
        _step("reboot", "重启设备",
              "对设备断电重启（或在可登录时执行 reboot），盯住 Console 输出。",
              warning="确认已进入维护窗口再重启。",
              action_type="confirm", requires_confirm=True),
        _step("enter_bootrom", "进入 BootROM 菜单",
              "出现 “Press Ctrl+B to enter BootROM menu” 提示时立即按 Ctrl+B，"
              "输入 BootROM 密码（出厂默认常见为 Admin@huawei.com，"
              "如已被修改请以设备手册/原管理员记录为准）。",
              action_type="send_key", action_value="Ctrl+B"),
        _step("clear_password", "选择清除 Console 密码",
              "在 BootROM 菜单中选择 “Clear password for console user”"
              "（菜单编号随版本不同，以屏幕显示为准），确认后选择重启。",
              warning="只清 Console 密码，不要选格式化/恢复出厂等选项，"
                      "那会清除全部配置。",
              action_type="manual", requires_confirm=True),
        _step("login_no_password", "无密码登录",
              "设备重启完成后 Console 登录不再要求密码（或使用空密码），"
              "进入系统视图后重新设置本地用户密码。",
              action_type="wait"),
    ],
    "h3c": [
        _step("reboot", "重启设备",
              "对设备断电重启，盯住 Console 输出的 BootWare 提示。",
              warning="确认已进入维护窗口再重启。",
              action_type="confirm", requires_confirm=True),
        _step("enter_bootware", "进入 BootWare 菜单",
              "出现 “Press Ctrl+B to enter BootWare menu” 时按 Ctrl+B，"
              "输入 BootWare 密码（出厂默认常见为空或以手册为准）。",
              action_type="send_key", action_value="Ctrl+B"),
        _step("skip_config", "跳过系统配置启动",
              "在 BootWare 菜单中选择 “Skip Current System Configuration”"
              "（跳过当前配置启动，菜单编号以屏幕为准），然后重启设备。"
              "原配置不会被删除，只是本次不加载。",
              warning="不要选择恢复出厂/格式化 Flash；跳过配置启动期间"
                      "业务配置不生效，操作要连贯。",
              action_type="manual", requires_confirm=True),
        _step("login_default", "空配置登录并恢复配置",
              "设备以空配置启动后登录，进入系统视图，先把原配置恢复加载"
              "（如 display saved-configuration 确认原配置仍在），"
              "再修改本地用户密码并保存。",
              warning="保存前务必确认已恢复原业务配置，"
                      "否则会把空配置覆盖掉原配置。",
              action_type="manual", requires_confirm=True),
    ],
    "ruijie": [
        _step("reboot", "重启设备",
              "对设备断电重启，盯住 Console 输出的启动提示。",
              warning="确认已进入维护窗口再重启。",
              action_type="confirm", requires_confirm=True),
        _step("enter_boot", "进入 Boot 监控菜单",
              "启动自检阶段按屏幕提示按键进入 Boot 菜单"
              "（常见为 Ctrl+C 或 Esc，以屏幕提示为准，不同系列不同）。",
              action_type="send_key", action_value="Ctrl+C"),
        _step("rename_config", "重命名配置文件",
              "在 Boot 菜单中将配置文件 config.text 重命名为 config.bak"
              "（或选择跳过配置启动选项，以菜单为准），然后重启。"
              "原配置保留在 config.bak 中，不要删除。",
              warning="切勿格式化 Flash 或删除 config.bak，"
                      "那是恢复业务配置的唯一副本。",
              action_type="manual", requires_confirm=True),
        _step("login_default", "空配置登录并恢复",
              "设备以空配置启动后登录，把 config.bak 复制回运行配置"
              "（copy flash:config.bak running-config），"
              "修改本地用户密码后保存。",
              warning="保存前确认业务配置已完整恢复。",
              action_type="manual", requires_confirm=True),
    ],
    "cisco": [
        _step("reboot", "重启设备",
              "对设备断电重启，在启动的最初 60 秒内准备发送中断信号。",
              warning="确认已进入维护窗口再重启。",
              action_type="confirm", requires_confirm=True),
        _step("enter_rommon", "进入 ROMMON",
              "启动阶段发送 Break 信号（Ctrl+Break）进入 rommon> 提示符。",
              action_type="send_key", action_value="Ctrl+Break"),
        _step("confreg", "设置跳过配置启动",
              "在 ROMMON 执行 confreg 0x2142（忽略 startup-config 启动），"
              "再执行 reset 重启。原配置不会被删除。",
              action_type="send_command", action_value="confreg 0x2142",
              requires_confirm=True),
        _step("login_default", "空配置登录并恢复配置",
              "设备启动后进入特权模式，执行 copy startup-config running-config "
              "恢复原配置，修改 enable/本地用户密码，"
              "再把配置寄存器改回 0x2102（config-register 0x2102）。",
              warning="忘记改回 0x2102 会导致下次重启再次跳过配置；"
                      "保存前确认已恢复原配置。",
              action_type="send_command",
              action_value="copy startup-config running-config",
              requires_confirm=True),
    ],
}


def password_recovery_guide(vendor: str) -> list[dict]:
    """返回密码恢复分步引导数据（只引导，绝不自动执行）。

    每步含 id/title/detail/warning/action_type/action_value/requires_confirm；
    action_type 取值：manual（人工操作）/confirm（需确认）/send_key（发送按键）/
    send_command（发送命令）/wait（等待）。前端应逐步展示，
    requires_confirm 的步骤必须经用户确认后才可代发按键/命令。
    """
    if vendor not in VENDORS:
        raise ValueError(f"不支持的厂商：{vendor!r}（应为 {'/'.join(VENDORS)}）")
    steps = (_RECOVERY_COMMON_HEAD + _RECOVERY_VENDOR_STEPS[vendor]
             + _RECOVERY_COMMON_TAIL)
    return [dict(s) for s in steps]


# ---------------------------------------------------------------------------
# 开机日志规则分析
# ---------------------------------------------------------------------------
_BOOT_RULES = [
    # (category, severity, title, 正则, 建议)
    ("filesystem", "critical", "文件系统/Flash 损坏迹象",
     r"(?i)(file ?system (is )?(corrupt|damaged|error)|flash (error|corrupt|damaged)"
     r"|bad block|文件系统损坏|闪存.*(错误|损坏))",
     "先备份现有配置与日志，避免反复重启；按厂商手册做文件系统修复，"
     "必要时更换 Flash/整机并联系厂商支持。"),
    ("filesystem", "warning", "启动文件/配置文件缺失",
     r"(?i)((startup|boot|config(uration)?) file (not found|missing|does not exist)"
     r"|can'?t (open|find|load) (the )?(file|config)|no such file"
     r"|配置文件不存在|找不到.*文件)",
     "确认启动文件与配置文件名/路径是否正确，必要时用 TFTP/Console 重新上传系统与配置。"),
    ("config", "warning", "配置加载错误",
     r"(?i)(invalid input|unrecognized command|configuration (error|failed)"
     r"|error.*(loading|applying) config|配置.*(错误|失败)|命令.*不识别)",
     "对照报错行检查配置语法与版本兼容性，修正后重新保存；"
     "版本升级后旧命令失效是常见原因。"),
    ("hardware", "critical", "硬件告警/模块故障",
     r"(?i)(hardware (failure|error|alarm)|module (failed|failure|fault)"
     r"|board (failed|fault)|memory (test )?(failed|error)|ecc error"
     r"|硬件.*(故障|告警)|单板.*故障)",
     "记录告警模块位置，检查插紧与供电；仍复现则更换模块并联系厂商。"),
    ("fan", "critical", "风扇故障/缺失",
     r"(?i)(fan\s*\d*\s*(is\s*)?(failed|failure|fault|absent|not present|error|stopped)"
     r"|fan.*alarm|风扇.*(故障|告警|缺失|停转))",
     "立即检查风扇模块与风道，长时间无风扇运行会触发高温关机；更换风扇模块。"),
    ("power", "critical", "电源故障/冗余丢失",
     r"(?i)(power (supply )?(failed|failure|fault|absent|error|lost)"
     r"|psu.*(fail|alarm)|电源.*(故障|告警|缺失|掉电))",
     "检查电源模块、电源线与机房供电；冗余丢失期间避免再动另一路电源。"),
    ("temperature", "warning", "温度过高告警",
     r"(?i)(temperature (is )?(too high|high|alarm|exceeded|critical)"
     r"|overheat|温度.*(过高|告警|超限))",
     "检查机房空调、风扇与进出风口遮挡；持续高温先降载/关机保护硬件。"),
    ("system", "critical", "系统崩溃/看门狗重启",
     r"(?i)(kernel panic|watchdog (timeout|reset|reboot)|system (crashed|crash)"
     r"|fatal error|系统崩溃|看门狗)",
     "保存完整启动日志与崩溃转储，确认软件版本已知缺陷，联系厂商支持。"),
    ("boot_success", "info", "启动完成迹象",
     r"(?i)(press enter to get started|system is ready|initialization (finished|complete)"
     r"|startup (finished|complete|success)|%sys-5-restart|启动完成|系统.*就绪)",
     "设备已完成启动，可尝试 Console 登录验证。"),
    ("login_ready", "info", "已到达登录提示",
     r"(?im)^\s*(username|login)\s*[:：]\s*$",
     "已出现登录提示，可输入账号密码登录。"),
]
_SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


def analyze_boot_log(text: str) -> dict:
    """规则版开机日志分析。

    返回 {"findings": [{category, severity, title, evidence, suggestion}],
          "severity": info|warning|critical, "summary": str,
          "boot_success": bool}。
    规则未命中且无启动完成迹象时，summary 会提示可能仍在启动或已卡死。
    """
    findings = []
    seen = set()
    lines = (text or "").replace("\r\n", "\n").split("\n")
    for category, severity, title, pattern, suggestion in _BOOT_RULES:
        regex = re.compile(pattern)
        for line in lines:
            if regex.search(line):
                key = (category, title, line.strip())
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "category": category, "severity": severity, "title": title,
                    "evidence": line.strip()[:300], "suggestion": suggestion,
                })
                break  # 每条规则只报第一处证据，避免刷屏
    severity = "info"
    for f in findings:
        if _SEVERITY_RANK[f["severity"]] > _SEVERITY_RANK[severity]:
            severity = f["severity"]
    boot_success = any(f["category"] in ("boot_success", "login_ready")
                       for f in findings)
    problems = [f for f in findings if f["severity"] != "info"]
    if problems:
        titles = "、".join(f["title"] for f in problems)
        summary = f"发现 {len(problems)} 类问题：{titles}。"
        summary += "设备已到达登录阶段。" if boot_success else \
            "且未见启动完成迹象，设备可能未正常启动。"
    elif boot_success:
        summary = "未发现明显异常，设备已完成启动并到达登录阶段。"
    elif (text or "").strip():
        summary = ("未命中已知异常规则，也未见启动完成迹象："
                   "设备可能仍在启动中，或卡在 BootROM/自检阶段，"
                   "建议继续捕获 2~3 分钟观察。")
    else:
        summary = "日志为空：未收到任何输出，请检查串口线缆、波特率与设备供电。"
    return {"findings": findings, "severity": severity,
            "summary": summary, "boot_success": boot_success}
