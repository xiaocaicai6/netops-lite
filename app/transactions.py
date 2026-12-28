"""跨目标分阶段审批事务（v3.0）。

审批单位从单设备命令序列升级为多阶段事务：每阶段标明目标
（设备/主机/集群）、动作序列、预期结果、验证方式、风险等级。
支持整单批准与逐阶段批准；执行实时进度（阶段+行级）；阶段验证
不过即停、事实落库供模型重新提案；完成汇总如实判定；回退按阶段
生成新提案，绝不直接执行回退。

安全分级与单设备审批同一口径：
- 只读动作不进事务（直接执行通道）；
- 变更走审批；高风险（改 fabric 桥/MTU/PFC、重启/停服务、删模型/
  镜像、改 IP）批准时二次确认；
- 灾难级硬拦截且可见（返回 blocked 与原因，不建单）；
- 占位参数【待填:…】可建单，批准时拦截，字面量绝不下发。
"""
import hashlib
import ipaddress
import json
import math
import re
import shlex
import sys
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from . import db, platform_log, targets
from .command_policy import classify_command_detail, normalize_sequence
from .command_policy import find_placeholders, scan_placeholders  # 与另一审批通道共用占位识别
from .crypto import decrypt_text
from .devices.transport import make_transport
from .host_transport import (classify_host_command, run_host_command,
                             _decode_ip_host, is_metadata_host)

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RISK_LABELS = {"low": "低风险", "medium": "中风险", "high": "高风险",
               "critical": "灾难级"}
ACTION_KINDS = ("device_sequence", "host_command", "file_transfer",
                "service_health", "service_benchmark", "http_check", "wait")
# 动作 kind 与阶段目标类型的合法组合（审批所见=实际执行）：
# 设备动作只能落在 device 阶段、主机命令/文件分发只能落在 host 阶段
# （file_transfer 在 source 主机上跑 rsync，阶段目标必须是 source，
# dest 是分发对象、单独明示校验）、服务健康/测速只能落在 cluster
# 阶段；http_check/wait 不绑定目标类型，任意阶段可用。
KIND_TARGET_TYPES = {
    "device_sequence": ("device",),
    "host_command": ("host",),
    "file_transfer": ("host",),
    "service_health": ("cluster",),
    "service_benchmark": ("cluster",),
    "http_check": ("device", "host", "cluster"),
    "wait": ("device", "host", "cluster"),
}
EXPIRE_MINUTES = 24 * 60
_PLACEHOLDER_RE = re.compile(r"【待填:([^】]+)】")

_progress_lock = threading.Lock()
_progress: dict[int, dict] = {}
# 批准抢占锁：只护住「读状态→校验→CAS 置 executing」临界区，
# 执行本身在锁外；跨进程靠 DB CAS（status + stages_json 双条件）。
_claim_lock = threading.Lock()


class TransactionError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _placeholder_names(found) -> list[str]:
    """统一占位展示名：【待填:x】取 x，其余形态取字面量本身。"""
    names = []
    for item in found or []:
        text = str(item)
        match = re.fullmatch(r"【待填[:：]([^】]*)】", text)
        names.append(match.group(1) if match and match.group(1) else text)
    return names


# 服务端盖章/执行回填字段不是下发输入，不参与占位扫描（目标名含
# TODO 等字样、回显含占位字面量都不应误拦后续阶段批准）。
_SCAN_EXCLUDE_TOP = ("output", "error", "target_snapshot",
                     "dest_snapshot", "target_name",
                     "source_host_name", "dest_host_name")


def _scan_placeholders(obj, _top=False) -> list[str]:
    """递归扫描全部字符串值（含键、url、expect、nested dict/list），
    识别口径与单目标审批共用 command_policy.scan_placeholders。"""
    if _top and isinstance(obj, dict):
        obj = {k: v for k, v in obj.items()
               if k not in _SCAN_EXCLUDE_TOP}
    return _placeholder_names(scan_placeholders(obj))


def _stage_placeholders(stages) -> list[str]:
    """建单与批准共用同一扫描口径：阶段标题、action、verification、
    rollback 的全部字符串字段都扫，字面量绝不下发。"""
    found: list[str] = []
    for stage in stages or []:
        if not isinstance(stage, dict):
            continue
        found.extend(_scan_placeholders(stage.get("title") or ""))
        for action in stage.get("actions") or []:
            found.extend(_scan_placeholders(action, _top=True))
        if stage.get("verification"):
            found.extend(_scan_placeholders(stage["verification"],
                                            _top=True))
        for action in stage.get("rollback_actions") or []:
            found.extend(_scan_placeholders(action, _top=True))
    return found


# ------------------------------------------------------------ 严格类型校验
def _bad_type(field, want, value, status=400):
    raise TransactionError(
        status, f"{field} 类型不合法：须为 {want}，收到 "
                f"{type(value).__name__}，拒绝建单/批准")


def _require_int(value, field, status=400, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        _bad_type(field, "整数", value, status)
    # 超大整数（>2^63）进 SQLite 绑定会 OverflowError 抛 500，
    # 结构化拒绝
    if abs(value) > 2 ** 62:
        raise TransactionError(
            status, f"{field} 超出范围：整数过大，拒绝建单/批准")
    if minimum is not None and value < minimum:
        raise TransactionError(status, f"{field} 超出范围：{value} < {minimum}")
    if maximum is not None and value > maximum:
        raise TransactionError(status, f"{field} 超出范围：{value} > {maximum}")
    return value


def _require_number(value, field, status=400, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _bad_type(field, "数字", value, status)
    try:
        finite = math.isfinite(float(value))
    except OverflowError:
        finite = False
    if not finite:
        _bad_type(field, "有限数字", value, status)
    if minimum is not None and value < minimum:
        raise TransactionError(status, f"{field} 超出范围：{value} < {minimum}")
    if maximum is not None and value > maximum:
        raise TransactionError(status, f"{field} 超出范围：{value} > {maximum}")
    return value


def _require_str(value, field, status=400, allow_empty=True):
    if not isinstance(value, str):
        _bad_type(field, "字符串", value, status)
    if not allow_empty and not value.strip():
        raise TransactionError(status, f"{field} 不能为空")
    return value


# action 字段按 kind 白名单：诱饵字段（host_command 带 commands、
# device_sequence 同时带 command 与 commands、file_transfer 带
# command 等）与未知字段一律拒绝建单，审批所见=分类=执行共用
# 同一字段选择，骗批无处藏。服务端盖章字段建单时覆盖重置。
_ACTION_COMMON_FIELDS = {
    "kind", "target_type", "target_id", "expected", "timeout_sec",
    "long_task", "expect_contains", "expect_not_contains",
    "expect_regex",
}
_ACTION_KIND_FIELDS = {
    "device_sequence": {"commands", "command", "vendor"},
    "host_command": {"command"},
    "file_transfer": {"source_path", "dest_path", "source_host_id",
                      "dest_host_id"},
    "service_health": set(),
    "service_benchmark": {"concurrency", "max_tokens", "prompt"},
    "http_check": {"url"},
    "wait": {"seconds"},
}
_ACTION_SERVER_FIELDS = {
    "status", "output", "error", "classification", "risk",
    "risk_reason", "target_snapshot", "dest_snapshot", "target_name",
    "source_host_name", "dest_host_name",
}
_STAGE_FIELDS = {
    "title", "target_type", "target_id", "actions", "verification",
    "rollback_actions", "index", "target_name", "target_snapshot",
    "risk", "risk_label", "status", "output", "error",
    "verification_result", "verification_unknown_confirmed",
}


def _canonical_commands(action) -> list:
    """动作的真实执行命令列表（渲染/分类/执行共用同一选择）。

    device_sequence 只认 commands（或单条 command，二者同带在
    建单时已拒绝）；host_command 只认 command。"""
    if not isinstance(action, dict):
        return []
    if action.get("kind") == "device_sequence":
        commands = action.get("commands")
        if isinstance(commands, list) and commands:
            return list(commands)
        return [action["command"]] if action.get("command") else []
    if action.get("kind") == "host_command":
        return [action["command"]] if action.get("command") else []
    return []


def _validate_json_safe(obj, status=400, _depth=0, _count=None):
    """输入规模与 JSON 合法性闸门：NaN/Inf、超深嵌套、超大结构
    结构化拒绝（NaN 曾产出非法 JSON 让待审批单在前端消失）。"""
    if _count is None:
        _count = [0]
    _count[0] += 1
    if _count[0] > 20000 or _depth > 24:
        raise TransactionError(status, "提案结构过大/嵌套过深，拒绝建单")
    if isinstance(obj, float) and not math.isfinite(obj):
        raise TransactionError(
            status, "提案含 NaN/Infinity 非法 JSON 数值，拒绝建单")
    if isinstance(obj, str) and len(obj) > 65536:
        raise TransactionError(status, "提案字符串过长，拒绝建单")
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise TransactionError(status, "提案字段名须为字符串")
            _validate_json_safe(value, status, _depth + 1, _count)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            _validate_json_safe(value, status, _depth + 1, _count)


def _expect_regex_issue(pattern: str) -> str | None:
    """expect_regex ReDoS 面判定：返回问题说明或 None。

    拒绝反向引用（\\1、(?P=name)、\\k<name>、递归 (?R/(?&name)）、
    量词作用于含交替/量词/可选的组（(a|aa)+、(a+)+、(a?)*、
    ((a)+)+ 等指数回溯形态），以及可变长原子串：相邻 ≥3 个
    （a*a*a*b、.*.*.*x），或被必选单字/短分隔隔开但分隔字
    能被可变长原子吞掉时累计 >3 个（.*a.*a.*a.*a+b、
    a*a a*a a*a a*b——单字分隔不清零计数）。零长/可空组
    （(?:)、(?:a{0})、(?:|)）不算分隔，a*(?:) 重复与
    a*a*a* 同样拒绝。分隔字与两侧可变长原子字符集不交时
    分区确定、不累计（\\d+\\.\\d+\\.\\d+\\.\\d+ 放行）。
    定长交替组量词放行（(abc|def)+、(a|b)+：各分支等长且
    首字集不交）；有界小量词作用于带不交必选分隔的组放行
    （IP 形态 \\d{1,3}(\\.\\d{1,3}){3}）。全局标志形态
    (?i)ok、(?s).* 合法放行。标志语义建模：(?i)（全局与
    (?i:...) 作用域、(?-i:...) 关闭）使字符集大小写折叠后
    再判重叠（(?i)[a]*A 重复、(?i)(aB|Ab)+ 不放行）；
    (?x) 下类外空白与 # 注释不是必选分隔（(?x)a* a* 重复
    按相邻串判），类内空白、\\ 、\\# 仍是字面量。字符类内
    转义正确解码建集（[\\x41]=A、[\\101]=A、[\\b]=退格），
    类外 \\xHH/\\uHHHH/\\0oo 同样解码；拿不准按重叠拒。
    判定只是第一层：执行层 _expect_regex_search 另有子进程
    超时兜底，判定放行但实际回溯过久的形态判验证失败。"""
    if len(pattern) > 200:
        return "过长（上限 200 字符）"
    INF = float("inf")
    ANY = frozenset({("any", "")})

    def char_set(ch):
        return frozenset({("char", ch)})

    def sets_overlap(left, right):
        """两个原子字符集是否可能匹配同一字符（拿不准按重叠）。"""
        if not left or not right:
            return True
        for kind_a, val_a in left:
            for kind_b, val_b in right:
                if kind_a == "any" or kind_b == "any":
                    return True
                if kind_a == "char" and kind_b == "char":
                    if val_a == val_b:
                        return True
                elif kind_a == "char" or kind_b == "char":
                    ch, kind = (val_a, kind_b) if kind_a == "char" \
                        else (val_b, kind_a)
                    if kind == "digit" and ch.isdigit():
                        return True
                    if kind == "word" and (ch.isalnum() or ch == "_"):
                        return True
                    if kind == "space" and ch.isspace():
                        return True
                elif kind_a == kind_b:
                    return True
                elif {kind_a, kind_b} == {"digit", "word"}:
                    return True
        return False

    # (?i) 大小写折叠的特殊等价类（Python re IGNORECASE 口径）：
    # i/İ/ı、s/ſ、k/K 互认，只按 lower/upper 会漏判重叠。
    _FOLD_GROUPS = (frozenset("iIİı"), frozenset("sSſ"),
                    frozenset("kKK"), frozenset("ßẞ"))

    def fold_charset(charset, ignorecase):
        """(?i) 下把字符集按大小写折叠展开后再判重叠。"""
        if not ignorecase:
            return charset
        result = set(charset)
        for kind, val in charset:
            if kind != "char":
                continue
            for variant in (val.lower(), val.upper(),
                            val.title(), val.swapcase(),
                            val.casefold()):
                if len(variant) == 1:
                    result.add(("char", variant))
            for group in _FOLD_GROUPS:
                if val in group:
                    result |= {("char", c) for c in group}
        return frozenset(result)

    def escape_charset(nxt):
        if nxt == "d":
            return frozenset({("digit", "")})
        if nxt == "w":
            return frozenset({("word", "")})
        if nxt == "s":
            return frozenset({("space", "")})
        if nxt in "DWS":
            return ANY
        return char_set({"n": "\n", "r": "\r", "t": "\t",
                         "f": "\f", "v": "\v", "a": "\a",
                         "0": "\0"}.get(nxt, nxt))

    def decode_escape(text, pos, in_class):
        """解码 text[pos] 为反斜杠处的转义，返回 (字符集,
        单字或 None, 新 pos)。\\xHH/\\uHHHH/\\UHHHHHHHH/八进制
        正确解码（[\\x41]=[\\101]=A）；类内 \\b 是退格、类外
        是词界（调用方先行处理）；\\N{...}/非法形态按 any
        （拿不准按重叠拒），不把转义字母误算进字符集。"""
        nxt = text[pos + 1:pos + 2]
        if not nxt:
            return ANY, None, pos + 1
        if nxt in "dwsDWS":
            return escape_charset(nxt), None, pos + 2
        if nxt in "xuU":
            width = {"x": 2, "u": 4, "U": 8}[nxt]
            digits = text[pos + 2:pos + 2 + width]
            if len(digits) == width and all(
                    c in "0123456789abcdefABCDEF" for c in digits):
                ch = chr(int(digits, 16))
                return char_set(ch), ch, pos + 2 + width
            return ANY, None, pos + 2
        if nxt == "N":
            end = text.find("}", pos + 2)
            return ANY, None, (end + 1 if end >= 0 else pos + 2)
        if nxt in "01234567":
            # 类内八进制 1-3 位（\101=A、\1=\x01）；类外仅
            # \0 开头是八进制（\012），\1-\9 是反向引用已在
            # 调用方拒绝。最多取 3 位。
            end = pos + 1
            while end < len(text) and end < pos + 4 \
                    and text[end] in "01234567":
                end += 1
            ch = chr(int(text[pos + 1:end], 8))
            return char_set(ch), ch, end
        lit = {"n": "\n", "r": "\r", "t": "\t", "f": "\f",
               "v": "\v", "a": "\a"}.get(nxt)
        if lit is None and nxt == "b" and in_class:
            lit = "\x08"  # 类内 \b 是退格，不是词界
        if lit is None:
            if nxt.isalnum():
                return ANY, None, pos + 2  # 未知字母转义拿不准
            lit = nxt  # \- \] \\ \space \# 等字面量
        return char_set(lit), lit, pos + 2

    def class_charset(content, ignorecase=False):
        """字符类内容 -> 字符集；取反/大范围/复杂形态按 any。

        类内转义经 decode_escape 解码（[\\x41]/[\\101]/[\\b]
        与字面 A/退格同集），范围端点同样可为转义
        （[\\x41-\\x5a]）；(?i) 下整集大小写折叠。"""
        if content.startswith("^"):
            return ANY
        items = []  # (单字或 None, 字符集)
        i = 0
        while i < len(content):
            ch = content[i]
            if ch == "\\" and i + 1 < len(content):
                charset, lit, i = decode_escape(content, i, True)
                if charset == ANY:
                    return ANY
                items.append((lit, charset))
                continue
            items.append((ch, char_set(ch)))
            i += 1
        result = set()
        idx = 0
        while idx < len(items):
            if idx + 2 < len(items) \
                    and items[idx + 1][0] == "-" \
                    and items[idx][0] is not None \
                    and items[idx + 2][0] is not None:
                lo, hi = ord(items[idx][0]), ord(items[idx + 2][0])
                if hi < lo or hi - lo > 128:
                    return ANY
                for code in range(lo, hi + 1):
                    result.add(("char", chr(code)))
                idx += 3
                continue
            if items[idx][0] == "-" and idx > 0 \
                    and idx + 1 < len(items) \
                    and (items[idx - 1][0] is None
                         or items[idx + 1][0] is None):
                return ANY  # [\d-z] 类非法范围，拿不准按 any
            result |= items[idx][1]
            idx += 1
        if not result:
            return ANY
        return fold_charset(frozenset(result), ignorecase)

    # 组栈帧：alt/quant/optional 供量词作用组判定；branch/cur
    # 长度区间供可变长/定长组判定；run/total 供可变长原子串
    # 判定（run=相邻串，total=被可吞分隔隔开的累计危险链，
    # 组原子按组内累计权重计入 total）；sig/first 供定长交替
    # 分支重复/首字重叠判定；charset 为帧内全部原子字符集并。
    def new_frame(flags=None):
        return {"alt": False, "quant": False, "optional": False,
                "atomic": False, "lookaround": False,
                # 标志作用域：子组继承父帧，(?i:)/(?x:) 只改
                # 本帧、(?-i:)/(?-x:) 关闭，全局 (?i)/(?x)
                # 改全部帧（作用于其后全部内容）
                "flags": dict(flags) if flags
                else {"i": False, "x": False},
                "branches": [], "branch_sigs": [],
                "branch_firsts": [], "cur_min": 0, "cur_max": 0,
                "run": 0, "total": 0, "max_total": 0,
                "last_amb": None, "separators": [],
                "sig": [], "first": None, "charset": frozenset(),
                "alt_groups": [],
                "amb_charsets": [], "mandatory_charsets": [],
                "pending": None}
    stack = [new_frame()]

    def finalize(frame):
        """结算待定原子。零长原子（max==0）透明：不分隔、
        不清零、不计入字符集。"""
        pending = frame["pending"]
        if pending is None:
            return None
        frame["pending"] = None
        if pending["max"] == 0:
            return None
        frame["cur_min"] += pending["min"]
        frame["cur_max"] = INF if INF in (frame["cur_max"],
                                          pending["max"]) \
            else frame["cur_max"] + pending["max"]
        frame["charset"] = frame["charset"] | pending["charset"]
        if frame["first"] is None:
            frame["first"] = pending["first"]
        frame["sig"].append(pending["sig"])
        if pending["ambiguous"]:
            frame["amb_charsets"].append(pending["charset"])
            weight = pending.get("weight") or 1
            if frame["total"] == 0:
                frame["run"] = 1
                frame["total"] = weight
            elif frame["separators"]:
                strong = all(
                    not sets_overlap(sep, frame["last_amb"])
                    and not sets_overlap(sep, pending["charset"])
                    for sep in frame["separators"])
                frame["run"] = 1
                frame["total"] = weight if strong \
                    else frame["total"] + weight
            else:
                frame["run"] += 1
                frame["total"] += weight
            frame["separators"] = []
            frame["last_amb"] = pending["charset"]
            if frame["run"] >= 3 or frame["total"] > 3:
                return ("可变长量词/组串累计过多（a*a*a*b、"
                        ".*a.*a.*a.*a+b、a*(?:) 重复等 ReDoS 面）")
        else:
            frame["mandatory_charsets"].append(pending["charset"])
            if frame["total"]:
                frame["separators"].append(pending["charset"])
        return None

    def add_atom(frame, atom_min, atom_max, ambiguous,
                 charset=ANY, sig="?", group=None, weight=1,
                 first=None):
        issue = finalize(frame)
        if issue:
            return issue
        frame["pending"] = {"min": atom_min, "max": atom_max,
                            "ambiguous": ambiguous,
                            "charset": charset,
                            "first": first if first is not None
                            else charset,
                            "sig": sig, "weight": weight,
                            "group": group}
        return None

    def close_branch(frame):
        frame["branches"].append((frame["cur_min"],
                                  frame["cur_max"]))
        frame["branch_sigs"].append(tuple(frame["sig"]))
        frame["branch_firsts"].append(frame["first"])
        frame["max_total"] = max(frame["max_total"],
                                 frame["total"])
        frame["cur_min"] = frame["cur_max"] = 0
        frame["run"] = frame["total"] = 0
        frame["last_amb"] = None
        frame["separators"] = []
        frame["sig"] = []
        frame["first"] = None

    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        frame = stack[-1]
        if frame["flags"]["x"] and ch in " \t\n\r\f\v#":
            # (?x) verbose：类外空白忽略、# 注释到行尾忽略，
            # 都不是必选分隔，不清零可变长串计数；待定原子
            # 不结算（a * 仍是 a*）。类内空白走字符类分支，
            # \space/\# 走转义分支，仍是字面量。
            if ch == "#":
                end = pattern.find("\n", i)
                i = n if end < 0 else end + 1
            else:
                i += 1
            continue
        if ch == "\\":
            nxt = pattern[i + 1:i + 2]
            if nxt.isdigit() and nxt != "0":
                return "含反向引用"
            if nxt == "k" and pattern[i + 2:i + 3] in ("<", "'", "{"):
                return "含反向引用"
            if nxt in ("b", "B", "A", "z", "Z", "G"):
                i += 2  # 类外 \b/\B/\A/\z/\Z/\G 是零宽断言
                continue
            # \xHH/\uHHHH/\0oo 解码为字面字（\x41=A，不按
            # any 误算也不漏判分隔重叠）；(?i) 下折叠。
            charset, _lit, end = decode_escape(pattern, i, False)
            issue = add_atom(
                frame, 1, 1, False,
                fold_charset(charset, frame["flags"]["i"]),
                sig=pattern[i:end])
            if issue:
                return issue
            i = end
            continue
        if ch == "[":
            j = i + 1
            if pattern[j:j + 1] == "^":
                j += 1
            if pattern[j:j + 1] == "]":
                j += 1
            while j < n:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if pattern[j] == "]":
                    break
                j += 1
            if j >= n:
                return "字符类不闭合"
            content = pattern[i + 1:j]
            charset = ANY if "[:" in content else \
                class_charset(content, frame["flags"]["i"])
            issue = add_atom(frame, 1, 1, False, charset,
                             sig=pattern[i:j + 1])
            if issue:
                return issue
            i = j + 1
            continue
        if ch == "(":
            if pattern.startswith("(?P=", i) or \
                    pattern.startswith("(?R", i) or \
                    pattern.startswith("(?&", i):
                return "含反向引用/递归"
            m = re.match(r"\(\?([aiLmsuxU]+)(?:-[aiLmsuxU]*)?\)",
                         pattern[i:])
            if m:
                # 全局标志作用于其后全部内容（含外层帧组后
                # 部分）；只开不关——(?i-m) 在 Python 本就
                # 非法，关标志拿不准按仍开启判（更严）。
                for open_frame in stack:
                    if "i" in m.group(1):
                        open_frame["flags"]["i"] = True
                    if "x" in m.group(1):
                        open_frame["flags"]["x"] = True
                i += m.end()
                continue
            if pattern.startswith("(?#", i):
                end = pattern.find(")", i)
                if end < 0:
                    return "括号不闭合"
                i = end + 1
                continue
            issue = finalize(frame)
            if issue:
                return issue
            child = new_frame(frame["flags"])
            i += 1
            m = re.match(r"\?(?:P<[^>]+>|[aiLmsuxU-]*[:=!)<>])",
                         pattern[i:])
            if m:
                prefix = m.group(0)
                if prefix.endswith(">") and prefix.startswith("?>"):
                    child["atomic"] = True
                if prefix[-1] in "=!":
                    child["lookaround"] = True
                if prefix.endswith("<=") or prefix.endswith("<!"):
                    child["lookaround"] = True
                # 作用域标志 (?i:)/(?x:)/(?i-m:)/(?-i:) 只改
                # 本帧，组外恢复父帧标志
                scoped = re.fullmatch(
                    r"\?([aiLmsuxU]*)(?:-([aiLmsuxU]*))?:", prefix)
                if scoped:
                    for flag in ("i", "x"):
                        if flag in scoped.group(1):
                            child["flags"][flag] = True
                        if flag in (scoped.group(2) or ""):
                            child["flags"][flag] = False
                i += m.end()
            stack.append(child)
            continue
        if ch == ")":
            if len(stack) == 1:
                return "括号不配平"
            issue = finalize(frame)
            if issue:
                return issue
            close_branch(frame)
            stack.pop()
            parent = stack[-1]
            if frame["lookaround"]:
                i += 1
                continue
            group_min = min(b[0] for b in frame["branches"])
            group_max = max(b[1] for b in frame["branches"])
            variable = group_max > group_min and (
                frame["alt"] or frame["quant"] or frame["optional"])
            first = frozenset().union(
                *[f for f in frame["branch_firsts"] if f]) \
                if any(frame["branch_firsts"]) else ANY
            group_info = {
                "alt": frame["alt"], "quant": frame["quant"],
                "optional": frame["optional"],
                "atomic": frame["atomic"],
                "min": group_min, "max": group_max,
                "branches": frame["branches"],
                "branch_firsts": frame["branch_firsts"],
                "branch_sigs": frame["branch_sigs"],
                # 各层交替的分支首字集：包装组 ((aB|Ab))+
                # 不得丢掉内层交替重叠信息
                "alt_groups": frame["alt_groups"] + (
                    [frame["branch_firsts"]] if frame["alt"]
                    else []),
                "mandatory_charsets": frame["mandatory_charsets"],
                "amb_charsets": frame["amb_charsets"]}
            parent["pending"] = {
                "min": group_min, "max": group_max,
                "ambiguous": bool(variable
                                  and not frame["atomic"]),
                "charset": frame["charset"] or ANY,
                "first": first,
                "sig": "(" + "|".join(
                    "".join(s) for s in frame["branch_sigs"]) + ")",
                "weight": max(1, frame["max_total"]),
                "group": group_info}
            parent["alt_groups"].extend(group_info["alt_groups"])
            if len(stack) > 1:
                grand = stack[-1]
                grand["alt"] = grand["alt"] or frame["alt"]
                grand["quant"] = grand["quant"] or frame["quant"]
                grand["optional"] = grand["optional"] or \
                    frame["optional"]
            i += 1
            continue
        if ch == "|":
            issue = finalize(frame)
            if issue:
                return issue
            close_branch(frame)
            frame["alt"] = True
            i += 1
            continue
        if ch in "+*?" or (ch == "{" and re.match(
                r"\{(\d*)(,(\d*))?\}", pattern[i:])
                and (re.match(r"\{(\d*)(,(\d*))?\}",
                              pattern[i:]).group(1)
                     or re.match(r"\{(\d*)(,(\d*))?\}",
                                 pattern[i:]).group(3))):
            if ch == "{":
                m = re.match(r"\{(\d*)(,(\d*))?\}", pattern[i:])
                lo = int(m.group(1)) if m.group(1) else 0
                hi = int(m.group(3)) if m.group(3) else \
                    (lo if m.group(2) is None else None)
                quant_sig = m.group(0)
                i += m.end()
            elif ch == "*":
                lo, hi, quant_sig = 0, None, "*"
                i += 1
            elif ch == "+":
                lo, hi, quant_sig = 1, None, "+"
                i += 1
            else:
                lo, hi, quant_sig = 0, 1, "?"
                i += 1
            possessive = pattern[i:i + 1] == "+"
            if pattern[i:i + 1] in ("?", "+"):
                quant_sig += pattern[i]
                i += 1
            pending = frame["pending"]
            if pending is None:
                continue
            group = pending.get("group")
            if group and not group["atomic"] and (
                    group["alt"] or group["quant"]
                    or group["optional"]):
                fixed = group["min"] == group["max"] \
                    and group["min"] > 0
                if fixed and group["alt"]:
                    # 每层交替分支首字集都须两两不交，包装组
                    # ((aB|Ab))+ 与直写 (?i)(aB|Ab)+ 同判
                    fixed = all(
                        all(firsts) and all(
                            not sets_overlap(firsts[a], firsts[b])
                            for a in range(len(firsts))
                            for b in range(a + 1, len(firsts)))
                        for firsts in group["alt_groups"])
                bounded = hi is not None and hi <= 4 \
                    and group["min"] >= 2 and any(
                        all(not sets_overlap(mand, amb)
                            for amb in group["amb_charsets"])
                        for mand in group["mandatory_charsets"])
                if not (fixed or bounded):
                    return "量词作用于含交替/量词/可选的组（ReDoS 面）"
            frame["quant"] = True
            if lo == 0:
                frame["optional"] = True
            new_min = pending["min"] * lo
            new_max = INF if hi is None or pending["max"] == INF \
                else pending["max"] * hi
            if hi is not None and pending["max"] == 0:
                new_max = 0
            pending["min"], pending["max"] = new_min, new_max
            pending["sig"] += quant_sig
            pending["ambiguous"] = bool(
                not possessive and new_max > new_min)
            continue
        if ch in "^$":
            i += 1
            continue
        charset = ANY if ch == "." else fold_charset(
            char_set(ch), frame["flags"]["i"])
        issue = add_atom(frame, 1, 1, False, charset, sig=ch)
        if issue:
            return issue
        i += 1
    if len(stack) > 1:
        return "括号不闭合"
    issue = finalize(stack[0])
    if issue:
        return issue
    return None


_EXPECT_REGEX_TIMEOUT_SEC = 2.0
_EXPECT_REGEX_CHILD = (
    "import json,re,sys\n"
    "data=json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
    "print(1 if re.search(data['pattern'], data['text']) else 0)\n")


def _expect_regex_search(pattern: str, text: str,
                         timeout: float | None = None):
    """子进程内执行 expect_regex 搜索，超时可杀、不挂调用线程。

    返回 True/False；超时、子进程失败或正则非法返回 None
    （调用方判验证 failed）。判定层放行但实际回溯过久的
    形态（如 .*a.*a.*a+b 长输出）在此兜底：subprocess.run
    超时杀子进程，不留烧 CPU 的僵尸线程。pattern/text 经
    stdin JSON 传递，不进 shell。"""
    limit = _EXPECT_REGEX_TIMEOUT_SEC if timeout is None else timeout
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _EXPECT_REGEX_CHILD],
            input=json.dumps(
                {"pattern": pattern, "text": text[:8000]},
                ensure_ascii=False).encode("utf-8"),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=limit)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() == b"1"


def _validate_action_fields(action, idx, label="动作", status=400,
                            reset_server_fields=True):
    """action/verification/rollback 已知字段建单即全校验类型与范围。

    未知扩展字段保留（模型可带 params 等上下文，占位扫描仍覆盖），
    但 status/output/error/classification/risk 等服务端字段一律
    覆盖，提案预置不得冒充已执行/低风险。
    """
    if not isinstance(action, dict):
        _bad_type(f"阶段 {idx} {label}", "对象", action, status)
    _validate_json_safe(action, status)
    kind = action.get("kind")
    if kind is not None:
        _require_str(kind, f"阶段 {idx} {label}.kind", status)
        if kind in _ACTION_KIND_FIELDS:
            allowed = (_ACTION_COMMON_FIELDS
                       | _ACTION_KIND_FIELDS[kind]
                       | _ACTION_SERVER_FIELDS)
            unknown = sorted(set(action) - allowed)
            if unknown:
                raise TransactionError(
                    status,
                    f"阶段 {idx} {label}（{kind}）含不允许字段 "
                    f"{'、'.join(unknown)}：审批所见必须等于实际执行，"
                    "诱饵/未知字段拒绝建单，请只保留该动作的执行字段")
            if kind == "device_sequence" and action.get("commands") \
                    and action.get("command"):
                raise TransactionError(
                    status,
                    f"阶段 {idx} {label} device_sequence 同时给出 "
                    "command 与 commands，字段选择歧义（诱饵骗批面），"
                    "拒绝建单，请只保留 commands 数组")
    for field in ("kind", "command", "url", "source_path", "dest_path",
                  "target_type", "vendor", "expected", "expect_contains",
                  "expect_not_contains", "expect_regex", "prompt"):
        if action.get(field) is not None:
            _require_str(action[field], f"阶段 {idx} {label}.{field}",
                         status)
    if action.get("commands") is not None:
        commands = action["commands"]
        if not isinstance(commands, list):
            _bad_type(f"阶段 {idx} {label}.commands", "字符串数组",
                      commands, status)
        for pos, command in enumerate(commands, start=1):
            _require_str(command,
                         f"阶段 {idx} {label}.commands[{pos}]", status,
                         allow_empty=False)
    for field in ("target_id", "source_host_id", "dest_host_id"):
        if action.get(field) is not None:
            _require_int(action[field], f"阶段 {idx} {label}.{field}",
                         status)
    if action.get("seconds") is not None:
        _require_number(action["seconds"], f"阶段 {idx} {label}.seconds",
                        status, minimum=0, maximum=600)
    if action.get("timeout_sec") is not None:
        _require_number(action["timeout_sec"],
                        f"阶段 {idx} {label}.timeout_sec", status,
                        minimum=1, maximum=86400)
    if action.get("concurrency") is not None:
        _require_int(action["concurrency"],
                     f"阶段 {idx} {label}.concurrency", status,
                     minimum=1, maximum=32)
    if action.get("max_tokens") is not None:
        _require_int(action["max_tokens"],
                     f"阶段 {idx} {label}.max_tokens", status,
                     minimum=1, maximum=8192)
    if action.get("long_task") is not None and \
            not isinstance(action["long_task"], bool):
        _bad_type(f"阶段 {idx} {label}.long_task", "布尔",
                  action["long_task"], status)
    if action.get("expect_regex"):
        pattern = action["expect_regex"]
        issue = _expect_regex_issue(pattern)
        if issue:
            raise TransactionError(
                status, f"阶段 {idx} {label}.expect_regex {issue}"
                        "（ReDoS 面），拒绝建单/批准；"
                        "请改用简单子串 expect_contains")
        try:
            re.compile(pattern)
        except re.error as e:
            raise TransactionError(
                status, f"阶段 {idx} {label}.expect_regex 不是合法"
                        f"正则：{e}") from e
    if reset_server_fields:
        # 服务端字段覆盖：预置 status/output 不得冒充已执行
        action["status"] = "pending"
        action["output"] = ""
        action["error"] = ""
        for field in ("classification", "risk", "risk_reason",
                      "target_snapshot", "dest_snapshot"):
            action.pop(field, None)
    return action


def _require_action_content(action, idx, label="动作", status=400):
    kind = action.get("kind")
    if kind == "device_sequence" and not (
            action.get("commands") or (action.get("command") or "").strip()):
        raise TransactionError(
            status, f"阶段 {idx} {label} device_sequence 必须给出 "
                    "commands 数组（或 command）")
    if kind == "host_command" and not (action.get("command") or "").strip():
        raise TransactionError(
            status, f"阶段 {idx} {label} host_command 必须给出 command")
    if kind == "file_transfer":
        for field in ("source_path", "dest_path"):
            if not (action.get(field) or "").strip():
                raise TransactionError(
                    status, f"阶段 {idx} {label} file_transfer 必须给出 "
                            f"{field}")
    if kind == "http_check" and not (action.get("url") or "").strip():
        raise TransactionError(
            status, f"阶段 {idx} {label} http_check 必须给出 url")


# ------------------------------------------------------------ 目标快照
def _secret_fingerprint(value) -> str:
    """连接凭证指纹：只存密文哈希，不含明文/密文本身。"""
    if not value:
        return ""
    return hashlib.sha256(str(value).encode()).hexdigest()[:16]


def _target_snapshot(target_type, resolved) -> dict:
    """建单时快照目标关键字段（vendor/ip/连接参数/服务绑定）。

    批准与每个动作执行前逐项比对：目标被改指向别的设备/主机/服务
    时停步报错回喂，绝不按旧审批下发到新目标（TOCTOU）。
    """
    row = resolved["row"]
    if target_type == "device":
        snap = {
            "target_type": "device", "target_id": row["id"],
            "name": row.get("name") or "", "vendor": row.get("vendor"),
            "model": row.get("model") or "", "ip": row.get("ip") or "",
            "port": row.get("port"), "username": row.get("username") or "",
            "connection_type": row.get("connection_type") or "ssh",
            "serial_port": row.get("serial_port") or "",
            "baudrate": row.get("baudrate"),
            # Console 帧格式与强制改密新密码同为真实执行参数，
            # 批准后篡改须与快照不一致停步
            "data_bits": row.get("data_bits"),
            "parity": row.get("parity") or "",
            "stop_bits": row.get("stop_bits"),
            "is_mock": bool(row.get("is_mock")),
            "mock_key": row.get("mock_key") or "",
            "password_fp": _secret_fingerprint(row.get("password_enc")),
            "enable_password_fp": _secret_fingerprint(
                row.get("enable_password_enc")),
            "console_new_password_fp": _secret_fingerprint(
                row.get("console_new_password_enc")),
        }
    elif target_type == "host":
        snap = {
            "target_type": "host", "target_id": row["id"],
            "name": row.get("name") or "", "ip": row.get("ip") or "",
            "port": row.get("port"), "username": row.get("username") or "",
            "key_path": row.get("key_path") or "",
            "is_mock": bool(row.get("is_mock")),
            "mock_key": row.get("mock_key") or "",
            "password_fp": _secret_fingerprint(row.get("password_enc")),
        }
    else:
        cluster = resolved.get("cluster") or {}
        svc = cluster.get("service") or {}
        snap = {
            "target_type": "cluster", "target_id": row["id"],
            "name": row.get("name") or "",
            "switch_device_id": row.get("switch_device_id"),
            "is_mock": bool(row.get("is_mock")),
            "mock_key": row.get("mock_key") or "",
            "service": {k: svc.get(k) for k in (
                "engine", "model", "image", "port", "container",
                "base_url")},
            "members": [{
                "id": m.get("id"), "ip": m.get("ip") or "",
                "port": m.get("port"), "username": m.get("username") or "",
                "key_path": m.get("key_path") or "",
                "role": m.get("role") or "",
                "fabric_ips": m.get("fabric_ips") or [],
                "password_fp": _secret_fingerprint(
                    (db.query_one(
                        "SELECT password_enc FROM hosts WHERE id=?",
                        (m.get("id"),)) or {}).get("password_enc")),
            } for m in cluster.get("members") or []],
            "switch": ({**{k: (cluster.get("switch") or {}).get(k)
                           for k in ("id", "vendor", "ip", "port",
                                     "username", "connection_type",
                                     "serial_port", "baudrate",
                                     "data_bits", "parity",
                                     "stop_bits")},
                        "password_fp": _secret_fingerprint(
                            (db.query_one(
                                "SELECT password_enc FROM devices"
                                " WHERE id=?",
                                ((cluster.get("switch") or {}).get("id"),))
                             or {}).get("password_enc"))}
                       if cluster.get("switch") else None),
        }
    snap["fingerprint"] = _snapshot_fingerprint(snap)
    return snap


def _snapshot_fingerprint(snap: dict) -> str:
    core = {k: v for k, v in snap.items()
            if k not in ("name", "fingerprint")}
    return hashlib.sha256(json.dumps(
        core, sort_keys=True, ensure_ascii=False,
        default=str).encode()).hexdigest()[:24]


def _snapshot_diff(old: dict, new: dict) -> list[str]:
    keys = (set(old) | set(new)) - {"name", "fingerprint"}
    return sorted(k for k in keys if old.get(k) != new.get(k))


def _check_snapshot(snapshot, target_type, target_id):
    """比对存量快照与当前目标；返回 (diff_keys, current_snapshot)。

    无快照（老单）返回 (None, current)，由调用方按实际目标复核
    分类兜底；目标已不存在抛 TransactionError(409)。
    """
    try:
        resolved = targets.resolve_target(target_type, target_id)
    except Exception as e:  # noqa: BLE001
        raise TransactionError(
            409, f"目标已不存在（{target_type} id={target_id}）：{e}，"
                 "已停步未执行") from e
    current = _target_snapshot(target_type, resolved)
    if not snapshot:
        return None, current
    if snapshot.get("fingerprint") == current["fingerprint"]:
        return [], current
    return _snapshot_diff(snapshot, current), current


def _same_id(a, b) -> bool:
    try:
        return int(a) == int(b)
    except (TypeError, ValueError):
        return str(a) == str(b)


def _actual_vendor(target_type, target_id):
    """分类 vendor 只认目标设备实际 vendor，绝不信提案 action.vendor。"""
    if target_type != "device" or target_id is None:
        return None
    row = db.query_one("SELECT vendor FROM devices WHERE id=?",
                       (target_id,))
    return row.get("vendor") if row else None


def _validate_kind_target(kind, target_type, idx, label="动作",
                          status=400) -> None:
    allowed = KIND_TARGET_TYPES.get(kind, ())
    if target_type not in allowed:
        raise TransactionError(
            status, f"阶段 {idx} {label}类型 {kind} 与目标类型 "
                    f"{target_type} 不匹配（{kind} 只能用于 "
                    f"{'/'.join(allowed)} 目标），拒绝建单/批准，"
                    "请按实际执行目标重新提案")


def _validate_action_target(action, target_type, target_id, idx,
                            label="动作", status=400) -> None:
    """action 自带 target_type/target_id 与阶段目标不一致直接拒绝。

    审批人看的是阶段目标，执行却跑去别的设备/主机，是最典型的
    「审批所见≠实际执行」，不做静默纠正、直接拒绝重新提案。
    file_transfer 例外形态：执行机是 source_host_id，必须等于阶段
    目标；dest_host_id 是分发对象、允许不同，但必须真实存在。
    """
    if action.get("target_type") not in (None, "") and \
            str(action["target_type"]) != str(target_type):
        raise TransactionError(
            status, f"阶段 {idx} {label} target_type="
                    f"{action['target_type']} 与阶段目标类型 "
                    f"{target_type} 不一致，拒绝建单/批准")
    if action.get("target_id") not in (None, "") and \
            not _same_id(action["target_id"], target_id):
        raise TransactionError(
            status, f"阶段 {idx} {label} target_id="
                    f"{action['target_id']} 与阶段目标 id={target_id} "
                    "不一致，拒绝建单/批准")
    if action.get("kind") == "file_transfer":
        source_id = action.get("source_host_id")
        dest_id = action.get("dest_host_id")
        if source_id in (None, "") or dest_id in (None, ""):
            raise TransactionError(
                status, f"阶段 {idx} {label} file_transfer 必须给出 "
                        "source_host_id 与 dest_host_id")
        if not _same_id(source_id, target_id):
            raise TransactionError(
                status, f"阶段 {idx} {label} file_transfer 的 "
                        f"source_host_id={source_id} 与阶段目标 "
                        f"id={target_id} 不一致（rsync 在 source 上执行，"
                        "阶段目标必须是执行机），拒绝建单/批准")
        for role, host_id in (("source", source_id), ("dest", dest_id)):
            try:
                row = targets.get_host_row(host_id)
            except Exception as e:  # noqa: BLE001
                raise TransactionError(
                    status, f"阶段 {idx} {label} file_transfer 的 "
                            f"{role}_host_id={host_id} 不存在：{e}") from e
            action[f"{role}_host_name"] = row.get("name") or ""
            if role == "dest" and not action.get("dest_snapshot"):
                action["dest_snapshot"] = _target_snapshot(
                    "host", {"row": row})


def _stamp_action(action, target_type, target_id, vendor=None) -> None:
    """把实际执行目标/vendor 写回 action，审批所见=执行。"""
    action["target_type"] = target_type
    action["target_id"] = target_id
    if action.get("kind") == "device_sequence" and \
            target_type == "device":
        action["vendor"] = vendor
    else:
        # 非设备动作不留 vendor，避免误导审批人以为按某厂商分类。
        action.pop("vendor", None)


def _set_progress(txn_id, **fields):
    with _progress_lock:
        current = _progress.get(int(txn_id), {})
        current.update(fields)
        _progress[int(txn_id)] = current
    try:
        db.execute("UPDATE approval_transactions SET progress_json=?"
                   " WHERE id=?", (db.dumps(current), txn_id))
    except Exception:  # noqa: BLE001
        pass


def get_progress(txn_id) -> dict:
    with _progress_lock:
        if int(txn_id) in _progress:
            return dict(_progress[int(txn_id)])
    row = db.query_one("SELECT progress_json FROM approval_transactions"
                       " WHERE id=?", (txn_id,))
    return db.loads(row["progress_json"], {}) if row else {}


def _expire_at() -> str:
    return (datetime.now(timezone.utc).astimezone()
            + timedelta(minutes=EXPIRE_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------ 阶段校验分级
_SHELL_META_RE = re.compile(r"[;|&`$<>(){}\n\r]|\$\(|&&|\|\|")
# 元数据集合与归一共用 host_transport.is_metadata_host


def _target_addresses(target_type, resolved) -> tuple[set, dict]:
    """目标可绑定地址集合与集群服务端点（host, port）。"""
    row = resolved["row"]
    addresses: set[str] = set()
    service_endpoint: dict = {}
    if target_type in ("device", "host"):
        if row.get("ip"):
            addresses.add(str(row["ip"]).lower())
    else:
        cluster = resolved.get("cluster") or {}
        for member in cluster.get("members") or []:
            if member.get("ip"):
                addresses.add(str(member["ip"]).lower())
            for ip in member.get("fabric_ips") or []:
                addresses.add(str(ip).lower())
        switch = cluster.get("switch") or {}
        if switch.get("ip"):
            addresses.add(str(switch["ip"]).lower())
        svc = cluster.get("service") or {}
        base_url = str(svc.get("base_url") or "")
        if base_url:
            parsed = urllib.parse.urlparse(base_url)
            if parsed.hostname:
                addresses.add(parsed.hostname.lower())
                service_endpoint = {
                    "host": parsed.hostname.lower(),
                    "port": parsed.port or
                    (443 if parsed.scheme == "https" else 80)}
        if not service_endpoint:
            members = cluster.get("members") or []
            head = next((m for m in members if m.get("role") == "head"),
                        members[0] if members else None)
            try:
                port = int(svc.get("port") or 8000)
            except (TypeError, ValueError):
                port = 8000
            if head and head.get("ip"):
                service_endpoint = {"host": str(head["ip"]).lower(),
                                    "port": port}
    return addresses, service_endpoint


def _classify_http_check(action, target_type, resolved, err_status):
    """http_check 不再恒只读：绑定目标服务才低风险。

    - 元数据地址（169.254.169.254/metadata.google 等）直接拒绝；
    - 私网/回环/链路本地未绑定目标地址拒绝（SSRF 打内网）；
    - 集群服务地址+端口精确绑定：只读低风险（GET 健康检查）；
    - 绑定目标设备/主机地址但非服务端口、或公网/域名未绑定：
      按变更计（只读角色不可建、走审批，域名另抬高风险防解析内网）。
    重定向执行层不跟随（见 _execute_action），跳转到内网同样被截。
    """
    url = (action.get("url") or "").strip()
    if find_placeholders(url):
        return {"classification": "change", "risk": "medium",
                "reason": "http_check 地址含占位，补齐后按目标服务"
                          "绑定复核；批准前拦截字面下发"}
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise TransactionError(
            err_status, f"http_check url 不合法（须 http/https 且含"
                        f"主机）：{url!r}，拒绝建单/批准")
    if parsed.username or parsed.password:
        raise TransactionError(
            err_status, "http_check url 不得内嵌账号密码，拒绝建单/批准")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as e:
        raise TransactionError(
            err_status, f"http_check url 端口不合法：{url!r}") from e
    host = parsed.hostname.lower()
    decoded = _decode_ip_host(host)
    if is_metadata_host(host):
        raise TransactionError(
            err_status, f"http_check 指向云元数据地址 {host}，已拒绝"
                        "（SSRF 防护，含整数/十六进制 IP 形态），"
                        "请改查目标服务健康端点")
    addresses, endpoint = _target_addresses(target_type, resolved)
    bound = host in addresses or (decoded and decoded in addresses)
    if decoded:
        host = decoded
    if endpoint and port == endpoint.get("port") and (
            host == endpoint.get("host")
            or (host in ("127.0.0.1", "localhost", "::1")
                and target_type == "cluster")):
        return {"classification": "readonly", "risk": "low",
                "reason": "http_check 已绑定目标集群服务地址与端口，"
                          "GET 只读检查"}
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback
                           or ip.is_link_local or ip.is_reserved
                           or ip.is_multicast or ip.is_unspecified):
        if not bound:
            raise TransactionError(
                err_status, f"http_check 指向未绑定的内网地址 {host}，"
                            "与目标服务地址不一致，已拒绝（SSRF 防护）；"
                            "请使用目标集群/主机/设备的服务地址")
        return {"classification": "change", "risk": "medium",
                "reason": "http_check 绑定目标地址但非集群服务端口，"
                          "按变更走审批"}
    if bound:
        return {"classification": "change", "risk": "medium",
                "reason": "http_check 绑定目标地址，按变更走审批"}
    if ip is None:
        return {"classification": "change", "risk": "high",
                "reason": "http_check 域名未绑定目标服务，可能解析到"
                          "内网，按高风险变更走审批并二次确认"}
    return {"classification": "change", "risk": "medium",
            "reason": "http_check 公网地址未绑定目标服务，按变更走审批"}


def _classify_action(action: dict, stage_target_type: str,
                     stage_target_id, resolved=None,
                     err_status=400) -> dict:
    """单个动作分级：返回 {classification, risk, reason, blocked}。"""
    kind = action.get("kind") or "host_command"
    if kind == "device_sequence":
        commands = _canonical_commands(action)
        # vendor 只取目标设备实际值，忽略提案自带 action.vendor：
        # 否则把 MikroTik 设备谎报成 huawei 即可绕过 RouterOS
        # 灾难级/高风险分类。目标非 device 时 vendor 一律忽略（None）。
        vendor = _actual_vendor(stage_target_type, stage_target_id)
        # 与执行通道同一口径：normalize_sequence 上下文 effective
        # command 分类。RouterOS 相对菜单行（先 /interface/bridge
        # 再 set bridge1 mtu=9000）按绝对形态判 high，不因相对
        # 写法降为 medium；action/verification/rollback 共用此
        # 一处，两通道同口径。
        normalized = normalize_sequence(commands, vendor=vendor)
        if not normalized.get("ok"):
            if normalized.get("classification") == "dangerous" or \
                    normalized.get("kind") == "blocked":
                return {"classification": "dangerous",
                        "risk": "critical",
                        "reason": normalized.get("reason") or "",
                        "blocked": normalized.get("blocked_command")
                        or (commands[0] if commands else "")}
            risk = normalized.get("risk_level") or "medium"
            if risk not in RISK_ORDER:
                risk = "medium"
            return {"classification": "change", "risk": risk,
                    "reason": normalized.get("reason") or ""}
        if normalized.get("classification") != "change":
            return {"classification": "readonly", "risk": "low",
                    "reason": "只读命令序列"}
        risk = normalized.get("risk_level") or "medium"
        if risk in ("none", "low"):
            risk = "low"
        reason = ""
        for item in normalized.get("items") or []:
            if item.get("risk_level") == normalized.get("risk_level") \
                    and item.get("classification") == "change":
                reason = item.get("risk_reason") or ""
                break
        return {"classification": "change", "risk": risk,
                "reason": reason or "设备配置变更"}
    if kind == "host_command":
        result = classify_host_command(action.get("command") or "")
        return {"classification": result["classification"],
                "risk": result["risk"], "reason": result.get("reason", ""),
                "blocked": (action.get("command")
                            if result["classification"] == "dangerous"
                            else "")}
    if kind == "file_transfer":
        paths = [action.get("source_path") or "",
                 action.get("dest_path") or ""]
        # rsync 远程规格（host:path / user@host:path / rsync://）
        # 会让数据来源脱离台账绑定的 source 主机，拒绝建单；
        # 相对路径依赖远端 cwd 同样拒绝（占位路径批准前拦截，
        # 建单时放行占位形态）
        for path in paths:
            if find_placeholders(path):
                continue
            if "://" in path or re.match(r"^[^/\s]+:", path):
                raise TransactionError(
                    err_status,
                    f"file_transfer 路径 {path!r} 是 rsync 远程规格，"
                    "数据来源/目标必须绑定台账主机，拒绝建单；"
                    "请填 source/dest 主机上的绝对路径")
            if not path.startswith("/"):
                raise TransactionError(
                    err_status,
                    f"file_transfer 路径 {path!r} 不是绝对路径，"
                    "拒绝建单；请填以 / 开头的绝对路径")
        meta = [path for path in paths
                if _SHELL_META_RE.search(path)
                or path.lstrip().startswith("-")]
        if meta:
            return {"classification": "change", "risk": "high",
                    "reason": "跨节点文件分发路径含 shell 元字符/选项"
                              "形态（执行时已 shlex.quote 并加 -- "
                              "分隔），按高风险变更审批：" + "、".join(meta)}
        # 路径规范化后判敏感：//etc/shadow、/data/../etc/shadow、
        # /etc/./shadow 与完整写法同级；/dev 与目录形态（/etc、
        # /root、/home/x/.ssh 本身）同样敏感；含 .. 穿越段一律
        # 抬 high（目标与审批所见路径不一致面）。
        def _path_issue(path):
            if find_placeholders(path):
                return ""
            segments = []
            traversal = False
            for part in path.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    traversal = True
                    if segments:
                        segments.pop()
                    continue
                segments.append(part)
            if traversal:
                return "穿越"
            if not segments:
                return "敏感"
            if segments[0] in ("etc", "root", "boot", "sys",
                               "proc", "dev"):
                return "敏感"
            if segments[:2] in (["usr", "bin"], ["usr", "sbin"]):
                return "敏感"
            if segments[:3] in (["usr", "local", "bin"],
                                ["usr", "local", "sbin"],
                                ["var", "spool", "cron"]):
                return "敏感"
            if any(seg in ("cron.d", "cron.daily", "cron.hourly",
                           "cron.weekly", "cron.monthly")
                   for seg in segments):
                return "敏感"
            if any(seg in (".ssh", ".gnupg", ".aws", ".kube",
                           ".docker") for seg in segments):
                return "敏感"
            last = segments[-1]
            if last in ("shadow", "gshadow", "credentials",
                        ".netrc", ".pgpass", "id_rsa", "id_dsa",
                        "id_ecdsa", "id_ed25519", "authorized_keys",
                        ".bashrc", ".bash_profile", ".profile",
                        ".zshrc", "crontab") or \
                    last == ".env" or last.startswith(".env.") or \
                    re.search(r"\.(?:pem|key|kdbx)$", last):
                return "敏感"
            return ""
        sensitive = [path for path in paths if _path_issue(path)]
        if sensitive:
            return {"classification": "change", "risk": "high",
                    "reason": "跨节点文件分发涉及敏感/穿越路径"
                              "（系统目录/私钥/凭据/设备/.. 穿越），"
                              "按高风险变更审批并二次确认："
                              + "、".join(sensitive)}
        return {"classification": "change", "risk": "medium",
                "reason": "跨节点文件分发"}
    if kind == "service_benchmark":
        # 测速是真实加压（预热+并发推理请求），按变更计：只读角色
        # 不可建、作 verification 时整单风险一并抬升。
        concurrency = action.get("concurrency") or 1
        return {"classification": "change",
                "risk": "high" if concurrency > 8 else "medium",
                "reason": f"推理服务测速（并发 {concurrency}，真实加压）"}
    if kind == "service_health":
        # 绑定集群目标（kind 约束 cluster 阶段）：/v1/models GET +
        # 一次固定小冒烟，无任意 URL/并发参数，只读角色无法借此
        # 加压，保留只读低风险。
        return {"classification": "readonly", "risk": "low",
                "reason": "绑定目标集群服务的健康检查（固定端点）"}
    if kind == "http_check":
        if resolved is None:
            resolved = targets.resolve_target(stage_target_type,
                                              stage_target_id)
        return _classify_http_check(action, stage_target_type, resolved,
                                    err_status)
    if kind == "wait":
        return {"classification": "readonly", "risk": "low",
                "reason": "等待"}
    return {"classification": "change", "risk": "medium",
            "reason": f"未知动作类型 {kind}，保守按变更"}


def _default_kind(target_type, obj):
    if target_type == "device":
        return "device_sequence"
    if target_type == "host":
        return "host_command"
    return "http_check" if obj.get("url") else "service_health"


def _grade_and_stamp(action, target_type, target_id, resolved, idx,
                     label="动作", err_status=400):
    """分类并盖章单个动作，返回 grading；灾难级抛 422 可见拦截。"""
    grading = _classify_action(action, target_type, target_id,
                               resolved=resolved, err_status=err_status)
    if grading["classification"] == "dangerous":
        raise TransactionError(
            422, f"灾难级{label}已拦截（阶段 {idx}）："
                 f"{grading['reason']}。平台无审批通道，"
                 "请改走人工处理或调整方案。")
    action["classification"] = grading["classification"]
    action["risk"] = grading["risk"]
    action["risk_reason"] = grading.get("reason", "")
    return grading


def _normalize_stages(stages) -> tuple[list[dict], dict]:
    """校验并分级阶段；返回 (stages, summary)。灾难级抛 TransactionError
    带 blocked 信息由调用方转成可见拦截结果。类型非法一律 400 不建单。"""
    if not isinstance(stages, list):
        _bad_type("stages", "阶段数组", stages)
    if not stages:
        raise TransactionError(400, "事务至少需要一个阶段")
    if len(stages) > 50:
        raise TransactionError(400, "事务阶段过多（上限 50），拒绝建单")
    _validate_json_safe(stages)
    normalized = []
    overall_risk = "low"
    has_change = False
    for idx, stage in enumerate(stages, start=1):
        if not isinstance(stage, dict):
            _bad_type(f"阶段 {idx}", "对象", stage)
        unknown_stage = sorted(set(stage) - _STAGE_FIELDS)
        if unknown_stage:
            raise TransactionError(
                400, f"阶段 {idx} 含不允许字段 "
                     f"{'、'.join(unknown_stage)}，拒绝建单")
        if stage.get("title") is not None:
            _require_str(stage["title"], f"阶段 {idx}.title")
        target_type = stage.get("target_type") or "host"
        _require_str(target_type, f"阶段 {idx}.target_type")
        if target_type not in ("device", "host", "cluster"):
            raise TransactionError(400, f"阶段 {idx} 目标类型不支持："
                                        f"{target_type}")
        if stage.get("target_id") is None:
            raise TransactionError(400, f"阶段 {idx} 必须给出 target_id")
        target_id = _require_int(stage["target_id"],
                                 f"阶段 {idx}.target_id")
        try:
            resolved = targets.resolve_target(target_type, target_id)
        except Exception as e:  # noqa: BLE001
            raise TransactionError(
                400, f"阶段 {idx} 目标不存在"
                     f"（{target_type} id={target_id}）：{e}") from e
        target_id = resolved["id"]
        vendor = (resolved["row"].get("vendor")
                  if target_type == "device" else None)
        snapshot = _target_snapshot(target_type, resolved)
        actions = stage.get("actions")
        if not isinstance(actions, list) or not actions:
            raise TransactionError(400, f"阶段 {idx} 没有动作"
                                        "（actions 须为非空数组）")
        if len(actions) > 100:
            raise TransactionError(
                400, f"阶段 {idx} 动作过多（上限 100），拒绝建单")
        stage_risk = "low"
        norm_actions = []
        for action in actions:
            action = dict(action) if isinstance(action, dict) else action
            if isinstance(action, dict) and not action.get("kind"):
                action["kind"] = _default_kind(target_type, action)
            _validate_action_fields(action, idx)
            kind = action.get("kind")
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(400, f"阶段 {idx} 动作类型不支持：{kind}")
            _require_action_content(action, idx)
            _validate_kind_target(kind, target_type, idx)
            _validate_action_target(action, target_type, target_id, idx)
            _stamp_action(action, target_type, target_id, vendor)
            action["target_snapshot"] = snapshot
            grading = _grade_and_stamp(action, target_type, target_id,
                                       resolved, idx)
            if grading["classification"] == "change":
                has_change = True
            if RISK_ORDER[grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = grading["risk"]
            norm_actions.append(action)
        # 回退动作同样校验目标/kind、分类计入整单风险并盖快照：
        # 审批人看到的回退就是日后回退提案真正会执行的那份，
        # 高风险回退不得藏在低风险单里。
        rollback_actions = stage.get("rollback_actions") or []
        if not isinstance(rollback_actions, list):
            _bad_type(f"阶段 {idx}.rollback_actions", "数组",
                      rollback_actions)
        norm_rollback = []
        for action in rollback_actions:
            action = dict(action) if isinstance(action, dict) else action
            if isinstance(action, dict) and not action.get("kind"):
                action["kind"] = _default_kind(target_type, action)
            _validate_action_fields(action, idx, label="回退动作")
            kind = action.get("kind")
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(
                    400, f"阶段 {idx} 回退动作类型不支持：{kind}")
            _require_action_content(action, idx, label="回退动作")
            _validate_kind_target(kind, target_type, idx, label="回退动作")
            _validate_action_target(action, target_type, target_id, idx,
                                    label="回退动作")
            _stamp_action(action, target_type, target_id, vendor)
            action["target_snapshot"] = snapshot
            grading = _grade_and_stamp(action, target_type, target_id,
                                       resolved, idx, label="回退动作")
            if grading["classification"] == "change":
                has_change = True
            if RISK_ORDER[grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = grading["risk"]
            norm_rollback.append(action)
        verification = stage.get("verification")
        if verification is not None:
            if not isinstance(verification, dict):
                _bad_type(f"阶段 {idx}.verification", "对象", verification)
            verification = dict(verification)
            if not verification.get("kind"):
                verification["kind"] = _default_kind(
                    verification.get("target_type") or target_type,
                    verification)
            _validate_action_fields(verification, idx, label="验证动作")
            # verification 允许跨目标（合法用法：权重同步阶段目标是
            # head、验证要到 member 上 du 核对），但必须建单时校验
            # 目标真实存在、kind 与其实际目标匹配、按其实际目标
            # 分类（device 取实际 vendor），并把目标 id/名称明示在
            # stage 数据里供审批人看见——不静默跑去未明示的目标。
            v_type = verification.get("target_type") or target_type
            _require_str(v_type, f"阶段 {idx}.verification.target_type")
            v_id = verification.get("target_id")
            if v_id is None:
                v_id = target_id
            else:
                v_id = _require_int(
                    v_id, f"阶段 {idx}.verification.target_id")
            if v_type not in ("device", "host", "cluster"):
                raise TransactionError(
                    400, f"阶段 {idx} 验证目标类型不支持：{v_type}")
            try:
                v_resolved = targets.resolve_target(v_type, v_id)
            except Exception as e:  # noqa: BLE001
                raise TransactionError(
                    400, f"阶段 {idx} 验证目标不存在"
                         f"（{v_type} id={v_id}）：{e}") from e
            v_id = v_resolved["id"]
            v_vendor = (v_resolved["row"].get("vendor")
                        if v_type == "device" else None)
            verification.setdefault(
                "kind", _default_kind(v_type, verification))
            if verification["kind"] not in ACTION_KINDS:
                raise TransactionError(
                    400, f"阶段 {idx} 验证动作类型不支持："
                         f"{verification['kind']}")
            _require_action_content(verification, idx, label="验证动作")
            _validate_kind_target(verification["kind"], v_type, idx,
                                  label="验证动作")
            if verification["kind"] == "file_transfer":
                _validate_action_target(verification, v_type, v_id, idx,
                                        label="验证动作")
            _stamp_action(verification, v_type, v_id, v_vendor)
            verification["target_name"] = v_resolved["name"]
            verification["target_snapshot"] = _target_snapshot(
                v_type, v_resolved)
            v_grading = _grade_and_stamp(
                {**verification,
                 "commands": verification.get("commands") or
                 ([verification["command"]]
                  if verification.get("command") else [])},
                v_type, v_id, v_resolved, idx, label="验证动作")
            # 验证原则只读；测速/未绑定 http 本身加压或外联，允许作
            # 验证但按变更计入整单风险与只读角色禁建口径，不再假装
            # 只读低风险。其余变更类验证直接拒绝。
            if v_grading["classification"] != "readonly" and                     verification["kind"] not in ("service_benchmark",
                                                 "http_check"):
                raise TransactionError(
                    400, f"阶段 {idx} 验证动作必须是只读"
                         f"（{v_grading.get('reason', '')}）")
            verification["classification"] = v_grading["classification"]
            verification["risk"] = v_grading["risk"]
            verification["risk_reason"] = v_grading.get("reason", "")
            if v_grading["classification"] == "change":
                has_change = True
            if RISK_ORDER[v_grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = v_grading["risk"]
        if RISK_ORDER[stage_risk] > RISK_ORDER[overall_risk]:
            overall_risk = stage_risk
        normalized.append({
            "index": idx,
            "title": str(stage.get("title") or f"阶段 {idx}"),
            "target_type": target_type, "target_id": target_id,
            "target_name": resolved["name"],
            "target_snapshot": snapshot,
            "actions": norm_actions,
            "verification": verification,
            "risk": stage_risk, "risk_label": RISK_LABELS[stage_risk],
            "status": "pending", "output": "", "error": "",
            "rollback_actions": norm_rollback,
        })
    placeholders = _stage_placeholders(normalized)
    return normalized, {"risk_level": overall_risk,
                        "has_change": has_change,
                        "placeholders": placeholders}



def _public(row: dict) -> dict:
    stages = db.loads(row.get("stages_json") or "[]", [])
    progress = get_progress(row["id"]) or db.loads(
        row.get("progress_json") or "{}", {})
    return {
        "id": row["id"], "title": row.get("title") or "",
        "goal": row.get("goal") or "", "cluster_id": row.get("cluster_id"),
        "source": row.get("source") or "agent",
        "username": row.get("username") or "",
        "status": row.get("status") or "pending",
        "risk_level": row.get("risk_level") or "medium",
        "risk_label": RISK_LABELS.get(row.get("risk_level") or "medium", ""),
        "stages": stages, "progress": progress,
        "summary": db.loads(row.get("summary_json") or "{}", {}),
        "approver": row.get("approver") or "",
        "decided_at": row.get("decided_at") or "",
        "reject_reason": row.get("reject_reason") or "",
        "rollback_of": row.get("rollback_of"),
        "cancel_requested": bool(row.get("cancel_requested")),
        "created_at": row.get("created_at") or "",
        "expires_at": row.get("expires_at") or "",
        "executed_at": row.get("executed_at") or "",
    }


def get_transaction(txn_id) -> dict:
    _require_int(txn_id, "txn_id")
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    _expire_if_stale(row)
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    return _public(row)


def list_transactions(status=None, cluster_id=None, limit=100) -> dict:
    sql = "SELECT * FROM approval_transactions WHERE 1=1"
    params: list = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if cluster_id:
        sql += " AND cluster_id=?"
        params.append(cluster_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    rows = db.query(sql, params)
    for row in rows:
        _expire_if_stale(row)
    return {"transactions": [_public(r) for r in rows]}


def _expire_if_stale(row: dict) -> None:
    if row.get("status") in ("pending", "partial") and row.get("expires_at"):
        if row["expires_at"] < db.now_iso():
            db.execute("UPDATE approval_transactions SET status='expired'"
                       " WHERE id=? AND status IN ('pending','partial')",
                       (row["id"],))
            row["status"] = "expired"


def create_transaction(payload: dict, username="", role="readonly",
                       source="agent", rollback_of=None) -> dict:
    """建跨目标事务单。灾难级返回 kind=blocked 可见拦截，不建单。"""
    if not isinstance(payload, dict):
        _bad_type("payload", "对象", payload)
    _validate_json_safe(payload)
    unknown_payload = sorted(
        set(payload) - {"title", "goal", "cluster_id", "stages"})
    if unknown_payload:
        raise TransactionError(
            400, f"事务提案含不允许字段 {'、'.join(unknown_payload)}，"
                 "拒绝建单")
    for field in ("title", "goal"):
        if payload.get(field) is not None:
            _require_str(payload[field], field)
    cluster_id = payload.get("cluster_id")
    if cluster_id is not None:
        cluster_id = _require_int(cluster_id, "cluster_id")
        if not db.query_one("SELECT id FROM clusters WHERE id=?",
                            (cluster_id,)):
            raise TransactionError(400, f"cluster_id 不存在：{cluster_id}，"
                                        "拒绝建单")
    if rollback_of is not None:
        rollback_of = _require_int(rollback_of, "rollback_of")
    title = str(payload.get("title") or "").strip() or "跨目标变更事务"
    try:
        stages, summary = _normalize_stages(payload.get("stages"))
    except TransactionError as e:
        if e.status == 422:
            platform_log.record("approval", f"事务拦截：{e.detail}",
                                level="warn", username=username,
                                detail={"title": title})
            return {"kind": "blocked", "ok": False, "transaction_id": None,
                    "reason": e.detail,
                    "message": f"已拦截，未提交审批：{e.detail}"}
        raise
    if summary["has_change"] and role != "admin":
        raise TransactionError(403, "只读账号无权提交变更事务提案，"
                                    "请使用管理员账号")
    txn_id = db.execute(
        "INSERT INTO approval_transactions(title, goal, cluster_id, source,"
        " username, status, risk_level, stages_json, progress_json,"
        " summary_json, rollback_of, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, '{}', '{}', ?, ?, ?)",
        (title, str(payload.get("goal") or ""),
         cluster_id, source, username,
         summary["risk_level"], db.dumps(stages), rollback_of,
         db.now_iso(), _expire_at()))
    db.audit(username, "提交跨目标事务",
             f"#{txn_id} {title}（{len(stages)} 阶段，"
             f"{RISK_LABELS[summary['risk_level']]}）")
    platform_log.record(
        "approval", f"跨目标事务待审批 #{txn_id}：{title}",
        username=username, ref_type="transaction", ref_id=txn_id,
        detail={"stages": len(stages), "risk": summary["risk_level"],
                "placeholders": summary["placeholders"]})
    txn = get_transaction(txn_id)
    return {"kind": "pending", "ok": True, "transaction_id": txn_id,
            "transaction": txn, "placeholders": summary["placeholders"],
            "message": (f"已提交跨目标审批事务 #{txn_id}（{len(stages)} 阶段，"
                        f"{RISK_LABELS[summary['risk_level']]}），"
                        "批准前不会执行。")}


# ------------------------------------------------------------ 动作执行
def _device_password(row: dict, fernet_key) -> str:
    if row.get("password_enc") and fernet_key:
        try:
            return decrypt_text(fernet_key, row["password_enc"]) or ""
        except Exception:  # noqa: BLE001
            return ""
    return ""


def _execute_device_sequence(device_row: dict, commands: list[str],
                             fernet_key, progress_callback=None) -> dict:
    normalized = normalize_sequence(commands,
                                    vendor=device_row.get("vendor"))
    if not normalized.get("ok"):
        return {"success": False,
                "error": normalized.get("reason") or "序列校验未通过",
                "output": ""}
    items = normalized.get("items") or []
    with make_transport(device_row,
                        _device_password(device_row, fernet_key)) as transport:
        execution = transport.execute_sequence(
            items, progress_callback=progress_callback)
    if not isinstance(execution, dict):
        return {"success": False, "output": "",
                "error": "设备执行器未返回结构化结果，无法判定是否成功；"
                         "请核查设备实际配置后决定，勿直接重复执行"}
    lines = execution.get("lines") or []
    # 成败以变更行为准：尾部导航失败不判失败（与单设备审批同一口径）
    change_failed = [l for l in lines if l.get("status") == "failed"
                     and not l.get("is_navigation")]
    output = "\n".join(
        f"$ {l.get('command')}\n{l.get('output') or l.get('error') or ''}"
        for l in lines)
    if change_failed:
        return {"success": False, "output": output[:16000],
                "error": change_failed[0].get("error") or "变更行执行失败",
                "lines": lines,
                "warnings": execution.get("warnings") or []}
    if execution.get("success") is False:
        # 执行器整体报失败却没有失败变更行（连接中断/超时/会话异常
        # 等）：绝不能因为「没找到失败行」就误报成功。
        detail = (execution.get("error") or execution.get("detail")
                  or execution.get("reason") or "")
        return {"success": False, "output": output[:16000],
                "error": "设备执行器报告失败（execution.success=False）"
                         + (f"：{detail}" if detail else
                            "，且未定位到失败变更行")
                         + "；无法判定变更是否已生效，请核查设备实际"
                           "配置后决定，勿直接重复执行",
                "lines": lines,
                "warnings": execution.get("warnings") or []}
    return {"success": True, "output": output[:16000], "error": "",
            "lines": lines,
            "warnings": execution.get("warnings") or []}


def _host_result(result: dict, timeout: float, label: str) -> dict:
    """主机类动作（host_command/file_transfer/service_logs 类）成败判定。

    exit_code=None 且非超时 = 拿不到退出状态（连接断开/通道异常），
    无法判定，绝不误报成功；超时同样无法判定。两者都给出恢复核查
    口径：先核查目标实际状态，勿直接重复执行（可能已生效/已传完）。
    """
    result = result or {}
    output = result.get("output") or ""
    exit_code = result.get("exit_code")
    if result.get("timeout"):
        return {"success": False, "timeout": True, "output": output,
                "exit_code": exit_code,
                "error": f"{label}超时（{timeout:.0f} 秒）未完成，"
                         "无法判定是否已生效/已传完，不判定为成功；"
                         "请核查目标状态（进程/文件完整性）后决定，"
                         "勿直接重复执行"}
    if exit_code is None:
        return {"success": False, "output": output, "exit_code": None,
                "error": f"{label}退出码为空（exit_code=None）且非超时，"
                         "无法判定是否成功，不判定为成功；请核查目标"
                         "实际状态后决定，勿直接重复执行"}
    if exit_code != 0:
        return {"success": False, "output": output,
                "exit_code": exit_code,
                "error": f"{label}退出码 {exit_code}"}
    return {"success": True, "output": output, "exit_code": 0, "error": ""}


def _execute_action(action: dict, stage: dict, fernet_key,
                    progress_callback=None, cancel_check=None) -> dict:
    kind = action.get("kind")
    target_type = action.get("target_type") or stage["target_type"]
    target_id = action.get("target_id") or stage["target_id"]
    # 执行前逐动作比对建单快照：目标 vendor/ip/连接参数/服务绑定
    # 已变则停步不执行，事实回喂重新提案（TOCTOU）。
    snapshot = action.get("target_snapshot") or stage.get("target_snapshot")
    if snapshot:
        try:
            diff, _current = _check_snapshot(snapshot, target_type,
                                             target_id)
        except TransactionError as e:
            return {"success": False, "error": e.detail}
        if diff:
            return {"success": False,
                    "error": "目标关键字段已变化（"
                             + "、".join(diff)
                             + "），与审批时快照不一致，已停步未执行；"
                               "请核查目标后重新提案"}
    if kind == "file_transfer" and action.get("dest_snapshot"):
        try:
            diff, _current = _check_snapshot(
                action["dest_snapshot"], "host",
                action.get("dest_host_id"))
        except TransactionError as e:
            return {"success": False, "error": e.detail}
        if diff:
            return {"success": False,
                    "error": "分发目标主机关键字段已变化（"
                             + "、".join(diff)
                             + "），与审批时快照不一致，已停步未执行；"
                               "请核查目标后重新提案"}
    if kind == "wait":
        try:
            seconds = float(_require_number(
                action.get("seconds", 5), "wait.seconds",
                minimum=0, maximum=600))
        except TransactionError as e:
            return {"success": False, "error": e.detail}
        time.sleep(seconds)
        return {"success": True, "output": f"等待 {seconds} 秒完成"}
    if kind == "device_sequence":
        row = db.query_one("SELECT * FROM devices WHERE id=?", (target_id,))
        if not row:
            return {"success": False, "error": f"设备不存在：{target_id}"}
        commands = _canonical_commands(action)
        return _execute_device_sequence(row, commands, fernet_key,
                                        progress_callback)
    if kind == "host_command":
        row = targets.get_host_row(target_id)
        timeout = float(action.get("timeout_sec") or
                        (3600 if action.get("long_task") else 300))
        result = run_host_command(
            row, action.get("command") or "",
            targets.host_password(row, fernet_key), timeout=timeout,
            progress_callback=progress_callback)
        return _host_result(result, timeout, "命令")
    if kind == "file_transfer":
        src = targets.get_host_row(action.get("source_host_id"))
        dst = targets.get_host_row(action.get("dest_host_id"))
        # 全部路径/主机参数 shlex.quote 后拼 shell：源路径本地引用、
        # 目标路径先按远端 shell 引用再整体引用，路径含空格/元字符
        # 只作字面路径；-- 分隔防路径被当 rsync 选项。
        dest_user = str(dst.get("username") or "")
        dest_ip = str(dst.get("ip") or "")
        if _SHELL_META_RE.search(dest_user) or \
                _SHELL_META_RE.search(dest_ip):
            return {"success": False,
                    "error": "分发目标主机用户名/IP 含 shell 元字符，"
                             "已停步未执行，请修正台账后重新提案"}
        dest_spec = (f"{dest_user}@{dest_ip}:"
                     f"{shlex.quote(str(action.get('dest_path') or ''))}")
        if src.get("is_mock") and dst.get("is_mock"):
            result = run_host_command(
                src, "rsync -avP -- "
                     f"{shlex.quote(str(action.get('source_path') or ''))} "
                     f"{shlex.quote(dest_spec)}",
                "", timeout=60, progress_callback=progress_callback)
            return _host_result(result, 60, "文件分发 rsync")
        try:
            dst_port = int(dst.get("port") or 22)
        except (TypeError, ValueError):
            return {"success": False,
                    "error": f"分发目标主机端口不合法：{dst.get('port')!r}，"
                             "已停步未执行"}
        ssh_cmd = (f"ssh -o StrictHostKeyChecking=accept-new "
                   f"-p {dst_port}")
        command = (
            f"rsync -avP --timeout=120 -e {shlex.quote(ssh_cmd)} -- "
            f"{shlex.quote(str(action.get('source_path') or ''))} "
            f"{shlex.quote(dest_spec)}")
        timeout = float(action.get("timeout_sec") or 14400)
        result = run_host_command(
            src, command, targets.host_password(src, fernet_key),
            timeout=timeout, progress_callback=progress_callback)
        return _host_result(result, timeout, "文件分发 rsync")
    if kind == "service_health":
        from . import cluster_ops
        health = cluster_ops.service_health(target_id, fernet_key=fernet_key)
        ok = bool((health or {}).get("ok"))
        return {"success": ok, "output": db.dumps(health or {}),
                "error": "" if ok else (health or {}).get(
                    "detail", "服务健康检查未通过/无法判定")}
    if kind == "service_benchmark":
        from . import cluster_ops
        bench = cluster_ops.service_benchmark(
            target_id, fernet_key=fernet_key,
            concurrency=int(action.get("concurrency") or 1))
        ok = bool((bench or {}).get("ok"))
        return {"success": ok, "output": db.dumps(bench or {}),
                "error": "" if ok else (bench or {}).get(
                    "detail", "服务测速未通过/无法判定")}
    if kind == "http_check":
        # 执行前按当前目标复核绑定（防建单后改台账/存量单绕过）；
        # 重定向不跟随：3xx 直接判失败，跳转内网/元数据被截断。
        try:
            resolved = targets.resolve_target(target_type, target_id)
            _classify_http_check(action, target_type, resolved, 409)
        except TransactionError as e:
            return {"success": False, "error": e.detail}
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": f"HTTP 检查目标复核失败：{e}"}

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers,
                                 newurl):
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        request = urllib.request.Request(action.get("url") or "",
                                         method="GET")
        try:
            with opener.open(
                    request,
                    timeout=float(action.get("timeout_sec") or 30)) as resp:
                status = resp.status
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                return {"success": False,
                        "error": f"HTTP {e.code} 重定向未跟随"
                                 "（防跳转内网），请直接提案目标服务地址"}
            status = e.code
            body = e.read().decode("utf-8", "replace") if e.fp else ""
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": f"HTTP 检查失败：{e}"}
        expect = action.get("expect_contains") or ""
        expect_not = action.get("expect_not_contains") or ""
        ok = status < 400 and (not expect or expect in body) \
            and (not expect_not or expect_not not in body)
        return {"success": ok, "output": body[:4000],
                "error": "" if ok else f"HTTP {status} 或内容不符"}
    return {"success": False, "error": f"不支持的动作类型：{kind}"}


def _run_verification(stage: dict, fernet_key) -> dict:
    verification = stage.get("verification")
    if not verification:
        return {"status": "skipped", "detail": "无验证动作"}
    action = dict(verification)
    if action.get("kind") == "device_sequence" and not action.get("commands"):
        action["commands"] = [action.get("command") or ""]
    result = _execute_action(action, stage, fernet_key)
    output = result.get("output") or ""
    expect = verification.get("expect_contains") or ""
    expect_not = verification.get("expect_not_contains") or ""
    expect_regex = verification.get("expect_regex") or ""
    if not result.get("success"):
        return {"status": "failed", "output": output[:4000],
                "detail": result.get("error") or "验证命令执行失败"}
    if expect and expect not in output:
        return {"status": "failed", "output": output[:4000],
                "detail": f"验证输出未包含期望内容「{expect}」"}
    if expect_not and expect_not in output:
        return {"status": "failed", "output": output[:4000],
                "detail": f"验证输出仍包含不应出现的内容「{expect_not}」"}
    if expect_regex and _expect_regex_issue(expect_regex):
        return {"status": "failed", "output": output[:4000],
                "detail": f"验证期望模式「{expect_regex}」含危险"
                          "正则形态（反向引用/嵌套量词 ReDoS 面），"
                          "拒绝执行，请改用 expect_contains 重新提案"}
    if expect_regex:
        matched = _expect_regex_search(expect_regex, output[:8000])
        if matched is None:
            return {"status": "failed", "output": output[:4000],
                    "detail": f"验证期望模式「{expect_regex}」匹配"
                              "超时或执行失败（回溯过久），判验证"
                              "失败，请改用 expect_contains 重新提案"}
        if not matched:
            return {"status": "failed", "output": output[:4000],
                    "detail": f"验证输出未匹配期望模式「{expect_regex}」"}
    if not (expect or expect_not or expect_regex):
        return {"status": "unknown", "output": output[:4000],
                "detail": "验证命令已执行但未给期望判据，无法自动判定"}
    return {"status": "passed", "output": output[:4000],
            "detail": "验证通过"}


def _save_stages(txn_id, stages, status=None, summary=None):
    sql = "UPDATE approval_transactions SET stages_json=?"
    params: list = [db.dumps(stages)]
    if status:
        sql += ", status=?"
        params.append(status)
    if summary is not None:
        sql += ", summary_json=?"
        params.append(db.dumps(summary))
    sql += " WHERE id=?"
    params.append(txn_id)
    db.execute(sql, params)


def _revalidate_stages(stages) -> str:
    """批准前按当前实际目标复核存量单，返回有效风险等级。

    建单后设备 vendor 可能被改、或存量单是旧版本建的（action 自带
    vendor/跨目标）：批准时重新按实际 vendor 分类、校验 kind/目标
    一致性与字段类型并覆盖 vendor/risk，灾难级在此硬拦；与建单
    快照不一致（vendor/ip/连接参数/服务绑定已变）同样停步，绝不
    按过期分类或旧目标下发。灾难级优先于快照差异报错。
    """
    if not isinstance(stages, list) or not stages:
        raise TransactionError(409, "事务阶段数据损坏，批准已拦截")
    overall = "low"
    snapshot_diffs: list[str] = []
    for stage in stages:
        if not isinstance(stage, dict):
            raise TransactionError(409, "事务阶段数据损坏，批准已拦截")
        idx = stage.get("index") or 0
        target_type = stage.get("target_type")
        target_id = stage.get("target_id")
        if target_type not in ("device", "host", "cluster") or \
                isinstance(target_id, bool) or \
                not isinstance(target_id, int):
            raise TransactionError(
                409, f"阶段 {idx} 目标字段不合法"
                     f"（{target_type} id={target_id!r}），批准已拦截")
        try:
            resolved = targets.resolve_target(target_type, target_id)
        except Exception as e:  # noqa: BLE001
            raise TransactionError(
                409, f"阶段 {idx} 目标已不存在"
                     f"（{target_type} id={target_id}）：{e}，批准已拦截"
                ) from e
        target_id = resolved["id"]
        stage["target_id"] = target_id
        stage["target_name"] = resolved["name"]
        vendor = (resolved["row"].get("vendor")
                  if target_type == "device" else None)
        current_snapshot = _target_snapshot(target_type, resolved)
        if stage.get("target_snapshot"):
            diff = _snapshot_diff(stage["target_snapshot"],
                                  current_snapshot) \
                if stage["target_snapshot"].get("fingerprint") != \
                current_snapshot["fingerprint"] else []
            if diff:
                snapshot_diffs.append(
                    f"阶段 {idx} 目标{'、'.join(diff)}已变")
        else:
            stage["target_snapshot"] = current_snapshot
        stage_risk = "low"

        def _recheck(action, label="动作"):
            nonlocal stage_risk
            if not action.get("kind"):
                action["kind"] = _default_kind(target_type, action)
            _validate_action_fields(action, idx, label=label, status=409,
                                    reset_server_fields=False)
            kind = action.get("kind")
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(
                    409, f"阶段 {idx} {label}类型不支持：{kind}，批准已拦截")
            _require_action_content(action, idx, label=label, status=409)
            _validate_kind_target(kind, target_type, idx, label=label,
                                  status=409)
            _validate_action_target(action, target_type, target_id, idx,
                                    label=label, status=409)
            _stamp_action(action, target_type, target_id, vendor)
            if action.get("target_snapshot"):
                diff = _snapshot_diff(action["target_snapshot"],
                                      current_snapshot) \
                    if action["target_snapshot"].get("fingerprint") != \
                    current_snapshot["fingerprint"] else []
                if diff:
                    snapshot_diffs.append(
                        f"阶段 {idx} {label}{'、'.join(diff)}已变")
            else:
                action["target_snapshot"] = current_snapshot
            if kind == "file_transfer" and action.get("dest_snapshot"):
                diff, _cur = _check_snapshot(
                    action["dest_snapshot"], "host",
                    action.get("dest_host_id"))
                if diff:
                    snapshot_diffs.append(
                        f"阶段 {idx} {label}分发目标{'、'.join(diff)}已变")
            grading = _grade_and_stamp(action, target_type, target_id,
                                       resolved, idx, label=label,
                                       err_status=409)
            if RISK_ORDER[grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = grading["risk"]
            return grading

        if not isinstance(stage.get("actions"), list) or \
                not stage["actions"]:
            raise TransactionError(409, f"阶段 {idx} 没有动作，批准已拦截")
        for action in stage["actions"]:
            if not isinstance(action, dict):
                raise TransactionError(
                    409, f"阶段 {idx} 动作数据损坏，批准已拦截")
            _recheck(action)
        rollback_actions = stage.get("rollback_actions") or []
        if not isinstance(rollback_actions, list):
            raise TransactionError(
                409, f"阶段 {idx} 回退动作数据损坏，批准已拦截")
        for action in rollback_actions:
            if not isinstance(action, dict):
                raise TransactionError(
                    409, f"阶段 {idx} 回退动作数据损坏，批准已拦截")
            _recheck(action, label="回退动作")
        verification = stage.get("verification")
        if verification:
            if not isinstance(verification, dict):
                raise TransactionError(
                    409, f"阶段 {idx} 验证数据损坏，批准已拦截")
            if not verification.get("kind"):
                verification["kind"] = _default_kind(
                    verification.get("target_type") or target_type,
                    verification)
            _validate_action_fields(verification, idx, label="验证动作",
                                    status=409, reset_server_fields=False)
            v_type = verification.get("target_type") or target_type
            v_id = verification.get("target_id")
            if v_id is None:
                v_id = target_id
            if v_type not in ("device", "host", "cluster") or \
                    isinstance(v_id, bool) or not isinstance(v_id, int):
                raise TransactionError(
                    409, f"阶段 {idx} 验证目标字段不合法，批准已拦截")
            try:
                v_resolved = targets.resolve_target(v_type, v_id)
            except Exception as e:  # noqa: BLE001
                raise TransactionError(
                    409, f"阶段 {idx} 验证目标已不存在"
                         f"（{v_type} id={v_id}）：{e}，批准已拦截") from e
            v_id = v_resolved["id"]
            v_vendor = (v_resolved["row"].get("vendor")
                        if v_type == "device" else None)
            verification.setdefault("kind",
                                    _default_kind(v_type, verification))
            if verification["kind"] not in ACTION_KINDS:
                raise TransactionError(
                    409, f"阶段 {idx} 验证动作类型不支持："
                         f"{verification['kind']}，批准已拦截")
            _require_action_content(verification, idx, label="验证动作",
                                    status=409)
            _validate_kind_target(verification["kind"], v_type, idx,
                                  label="验证动作", status=409)
            if verification["kind"] == "file_transfer":
                _validate_action_target(verification, v_type, v_id, idx,
                                        label="验证动作", status=409)
            _stamp_action(verification, v_type, v_id, v_vendor)
            verification["target_name"] = v_resolved["name"]
            v_snapshot = _target_snapshot(v_type, v_resolved)
            if verification.get("target_snapshot"):
                if verification["target_snapshot"].get("fingerprint") \
                        != v_snapshot["fingerprint"]:
                    snapshot_diffs.append(
                        f"阶段 {idx} 验证目标"
                        + "、".join(_snapshot_diff(
                            verification["target_snapshot"], v_snapshot))
                        + "已变")
            else:
                verification["target_snapshot"] = v_snapshot
            v_grading = _grade_and_stamp(
                {**verification,
                 "commands": verification.get("commands") or
                 ([verification["command"]]
                  if verification.get("command") else [])},
                v_type, v_id, v_resolved, idx, label="验证动作",
                err_status=409)
            if v_grading["classification"] != "readonly" and \
                    verification["kind"] not in ("service_benchmark",
                                                 "http_check"):
                raise TransactionError(
                    409, f"阶段 {idx} 验证动作必须是只读"
                         f"（按验证目标实际 vendor={v_vendor} 复核："
                         f"{v_grading.get('reason', '')}），批准已拦截")
            verification["classification"] = v_grading["classification"]
            verification["risk"] = v_grading["risk"]
            verification["risk_reason"] = v_grading.get("reason", "")
            if RISK_ORDER[v_grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = v_grading["risk"]
        stage["risk"] = stage_risk
        stage["risk_label"] = RISK_LABELS[stage_risk]
        if RISK_ORDER[stage_risk] > RISK_ORDER[overall]:
            overall = stage_risk
    if snapshot_diffs:
        raise TransactionError(
            409, "目标已变化，与审批时快照不一致（"
            + "；".join(snapshot_diffs)
            + "），批准已拦截未执行；请核查目标后重新提案")
    return overall


def _cancel_requested(txn_id) -> bool:
    row = db.query_one(
        "SELECT cancel_requested FROM approval_transactions WHERE id=?",
        (txn_id,))
    return bool(row and row["cancel_requested"])


def approve_transaction(txn_id, username="", fernet_key=None,
                        mode="all", stage_index=None,
                        confirm_high_risk=False,
                        confirm_unknown=False) -> dict:
    """批准并执行：mode=all 整单 / stage 逐阶段（只执行指定阶段）。

    并发口径：抢占临界区（进程内锁）内重读状态/阶段并校验，置
    executing 用 DB CAS（status IN pending/partial 且 stages_json
    与抢占时读到的一致）——同单并发批准只有一个能抢到；逐阶段
    并发批同一阶段时，落后一方要么看到 executing、要么阶段已
    executed、要么 stages_json 已变，都会被拒，绝不重复执行。
    执行全程异常兜底落 failed，绝不卡 executing。阶段强制按序
    批准（乱序拒绝）；已有 verification unknown 时继续批准须
    confirm_unknown=True 显式确认人工已核查。
    """
    _require_int(txn_id, "txn_id")
    for _field, _value in (("confirm_high_risk", confirm_high_risk),
                           ("confirm_unknown", confirm_unknown)):
        if not isinstance(_value, bool):
            _bad_type(_field, "布尔", _value)
    if mode not in ("all", "stage"):
        raise TransactionError(
            400, f"批准 mode 不支持：{mode!r}（只允许 all 整单 / "
                 "stage 逐阶段），拒绝按整单默认执行")
    with _claim_lock:
        row = db.query_one(
            "SELECT * FROM approval_transactions WHERE id=?", (txn_id,))
        if not row:
            raise TransactionError(404, f"事务单不存在：{txn_id}")
        _expire_if_stale(row)
        if row["status"] not in ("pending", "partial"):
            raise TransactionError(409, f"事务单状态为 {row['status']}，"
                                        "不可批准（可能已被并发批准）")
        stages = db.loads(row["stages_json"], [])
        # 占位拦截：与建单同一递归扫描，字面量绝不下发
        placeholders = _stage_placeholders(stages)
        if placeholders:
            raise TransactionError(
                409, "事务含占位参数（"
                + "、".join(sorted(set(placeholders)))
                + "），补齐后重新提案，批准已拦截")
        effective_risk = _revalidate_stages(stages)
        if (row["risk_level"] == "high" or effective_risk == "high") \
                and not confirm_high_risk:
            raise TransactionError(
                409, "高风险事务（改 fabric/重启服务/删模型镜像/改 IP 等）"
                     "批准需二次确认：请勾选已知风险后重试")
        unknown_before = [st["index"] for st in stages
                          if (st.get("verification_result") or {})
                          .get("status") == "unknown"
                          and not st.get("verification_unknown_confirmed")]
        if unknown_before and not confirm_unknown:
            raise TransactionError(
                409, "阶段 " + "、".join(str(i) for i in unknown_before)
                + " 验证无法判定（unknown），继续批准须人工核查后"
                  "显式确认（confirm_unknown=true），本次未执行")
        if unknown_before and confirm_unknown:
            for st in stages:
                if st["index"] in unknown_before:
                    st["verification_unknown_confirmed"] = True
        if mode == "stage":
            stage_index = _require_int(stage_index, "stage_index")
            if not (1 <= stage_index <= len(stages)):
                raise TransactionError(400, "逐阶段批准需给出有效 stage_index")
            todo = [stages[stage_index - 1]]
            if todo[0]["status"] == "executed":
                raise TransactionError(409, f"阶段 {stage_index} 已执行，"
                                            "不可重复批准")
            prior = [st for st in stages[:stage_index - 1]
                     if st["status"] != "executed"]
            if prior:
                raise TransactionError(
                    409, f"阶段必须按序批准：阶段 {stage_index} 之前"
                         f"阶段 {prior[0]['index']} 尚未执行完成"
                         f"（{prior[0]['status']}），乱序批准已拒绝")
            if todo[0]["status"] not in ("pending",):
                raise TransactionError(
                    409, f"阶段 {stage_index} 状态为 {todo[0]['status']}，"
                         "不可批准")
        else:
            todo = [st for st in stages if st["status"] == "pending"]
            blocked = [st for st in stages
                       if st["status"] not in ("executed", "pending")]
            if blocked:
                raise TransactionError(
                    409, f"阶段 {blocked[0]['index']} 状态为 "
                         f"{blocked[0]['status']}，整单批准已拒绝；"
                         "请基于已确认事实重新提案")
        claimed = db.execute_rowcount(
            "UPDATE approval_transactions SET status='executing',"
            " approver=?, decided_at=?, cancel_requested=0"
            " WHERE id=? AND status IN ('pending','partial')"
            " AND stages_json=?",
            (username, db.now_iso(), txn_id, row["stages_json"]))
        if claimed != 1:
            raise TransactionError(
                409, "事务单已被并发批准或状态已变化，本次批准未执行，"
                     "请刷新查看最新状态")
    total_actions = sum(len(s["actions"]) for s in stages)
    done_actions = sum(len(s["actions"]) for s in stages
                       if s["status"] == "executed")
    started = time.monotonic()
    stopped_stage = None
    failure_detail = ""
    cancelled = False
    unknown_stop = False
    current_stage = None
    current_action = None
    in_verification = False
    try:
        # 把复核覆盖后的 vendor/risk/目标落库（已抢占，状态 executing）
        _save_stages(txn_id, stages)
        for stage in todo:
            current_stage = stage
            current_action = None
            in_verification = False
            if _cancel_requested(txn_id):
                stage["status"] = "cancelled"
                for action in stage["actions"]:
                    if action.get("status") in ("pending", "executing", None):
                        action["status"] = "cancelled"
                stopped_stage = stage["index"]
                failure_detail = "用户取消执行"
                cancelled = True
                break
            stage["status"] = "executing"
            _save_stages(txn_id, stages)
            stage_outputs = []
            stage_failed = False
            for action in stage["actions"]:
                # 阶段内每个动作前都查取消，不只阶段之间
                if _cancel_requested(txn_id):
                    action["status"] = "cancelled"
                    for rest in stage["actions"]:
                        if rest.get("status") in ("pending", "executing",
                                                  None):
                            rest["status"] = "cancelled"
                    stage["status"] = "cancelled"
                    stopped_stage = stage["index"]
                    failure_detail = "用户取消执行"
                    cancelled = True
                    break
                current_action = action
                action["status"] = "executing"
                done_actions += 1
                _set_progress(
                    txn_id, stage=stage["index"], total_stages=len(stages),
                    line=done_actions, total_lines=total_actions,
                    percent=int(done_actions * 100 / max(total_actions, 1)),
                    message=f"阶段 {stage['index']}/{len(stages)} "
                            f"{stage['title']}："
                            f"{action.get('command') or action.get('kind')}")

                def _progress(current, total, command, status,
                              _stage=stage, _done=done_actions):
                    pct = int(current * 100 / total) if total else None
                    _set_progress(
                        txn_id, stage=_stage["index"],
                        total_stages=len(stages), line=_done,
                        total_lines=total_actions,
                        percent=pct if pct is not None else
                        int(_done * 100 / max(total_actions, 1)),
                        message=f"阶段 {_stage['index']} {_stage['title']}"
                                f"（{status}）")

                result = _execute_action(action, stage, fernet_key,
                                         progress_callback=_progress)
                result = result if isinstance(result, dict) else {
                    "success": False,
                    "error": "动作执行未返回结构化结果，无法判定是否成功；"
                             "请核查目标实际状态后决定，勿直接重复执行"}
                action["status"] = ("executed" if result.get("success")
                                    else "failed")
                action["output"] = (result.get("output") or "")[:8000]
                action["error"] = result.get("error") or ""
                stage_outputs.append(
                    f"[{action['kind']}] "
                    f"{action.get('command') or ' '.join(action.get('commands') or [])}"
                    f"\n{action['output']}")
                current_action = None
                if not result.get("success"):
                    stage_failed = True
                    failure_detail = (
                        f"阶段 {stage['index']}「{stage['title']}」"
                        f"动作失败：{action['error']}")
                    break
            stage["output"] = "\n".join(stage_outputs)[:16000]
            if cancelled:
                _save_stages(txn_id, stages)
                break
            if stage_failed:
                stage["status"] = "failed"
                stage["error"] = failure_detail
                stopped_stage = stage["index"]
                break
            if _cancel_requested(txn_id):
                stage["status"] = "cancelled"
                stopped_stage = stage["index"]
                failure_detail = "用户取消执行"
                cancelled = True
                _save_stages(txn_id, stages)
                break
            in_verification = True
            verification = _run_verification(stage, fernet_key)
            in_verification = False
            stage["verification_result"] = verification
            if verification["status"] == "failed":
                stage["status"] = "failed"
                stage["error"] = f"阶段验证未通过：{verification['detail']}"
                failure_detail = stage["error"]
                stopped_stage = stage["index"]
                break
            # 动作已真实执行：阶段记 executed（回退提案可覆盖它），
            # 但 verification unknown 时整单不得汇总 success（见下）。
            stage["status"] = "executed"
            if _cancel_requested(txn_id):
                stopped_stage = stage["index"]
                failure_detail = ("用户取消执行（阶段 "
                                  f"{stage['index']} 已生效，"
                                  "其余阶段未执行，可生成回退提案）")
                cancelled = True
                _save_stages(txn_id, stages)
                break
            if verification["status"] == "unknown":
                stage["error"] = (
                    "动作已执行，但验证无法判定"
                    f"（{verification['detail']}），待人工确认；"
                    "整单不判定为成功，后续阶段已停步")
                failure_detail = (
                    f"阶段 {stage['index']}「{stage['title']}」验证无法"
                    "判定，待人工确认")
                stopped_stage = stage["index"]
                unknown_stop = True
                _save_stages(txn_id, stages)
                break
            stage["error"] = ""
            _save_stages(txn_id, stages)
            try:
                first_cmd = (stage["actions"][0].get("command")
                             or " ".join(stage["actions"][0].get("commands")
                                         or []))
                targets.record_target_experience(
                    stage["target_type"], stage["target_id"], first_cmd,
                    "success",
                    f"事务 #{txn_id} 阶段「{stage['title']}」执行成功",
                    cluster_id=row.get("cluster_id"),
                    target_name=stage["target_name"])
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        # 执行/验证/保存任何异常都落 failed 并记原因，绝不卡 executing。
        failure_detail = (
            f"执行异常：{type(e).__name__}: {e}；已可能生效的动作请先"
            "核查目标实际状态后决定是否重新提案，勿直接重复执行")
        if current_action is not None and \
                current_action.get("status") == "executing":
            current_action["status"] = "failed"
            current_action["error"] = failure_detail
        if current_stage is not None:
            stopped_stage = current_stage["index"]
            if in_verification and \
                    not current_stage.get("verification_result"):
                current_stage["verification_result"] = {
                    "status": "failed", "output": "",
                    "detail": f"验证执行异常：{type(e).__name__}: {e}"}
            if current_stage.get("status") in ("executing", "pending"):
                current_stage["status"] = "failed"
                current_stage["error"] = failure_detail
                for action in current_stage["actions"]:
                    if action.get("status") in ("pending", "executing"):
                        action["status"] = "skipped"
    executed_stages = [s for s in stages if s["status"] == "executed"]
    unknown_stages = [s["index"] for s in stages
                      if (s.get("verification_result") or {}).get("status")
                      == "unknown"
                      and not s.get("verification_unknown_confirmed")]
    confirmed_unknown = [s["index"] for s in stages
                         if (s.get("verification_result") or {})
                         .get("status") == "unknown"
                         and s.get("verification_unknown_confirmed")]
    if cancelled:
        status = "cancelled"
        for stage in stages:
            if stage["status"] in ("pending", "executing") and \
                    stage["index"] != stopped_stage:
                stage["status"] = "skipped"
    elif stopped_stage and not unknown_stop:
        status = "failed"
        for stage in stages:
            if stage["status"] in ("pending", "executing") and \
                    stage["index"] != stopped_stage:
                stage["status"] = "skipped"
    elif unknown_stages:
        # 验证无法判定：整单 partial（可恢复——人工确认后可继续批准
        # 其余阶段，已执行阶段不会重跑），但 success 恒为 False，
        # 全部阶段执行完也不得汇总为 executed/success。
        status = "partial"
        if not failure_detail:
            failure_detail = (
                "阶段 " + "、".join(str(i) for i in unknown_stages)
                + " 验证无法判定，待人工确认")
    elif len(executed_stages) == len(stages):
        status = "executed"
    else:
        status = "partial"
    if status == "executed":
        headline = (f"事务 #{txn_id} 已执行完成：{len(executed_stages)}/"
                    f"{len(stages)} 阶段成功")
        if confirmed_unknown:
            headline += ("（阶段 "
                         + "、".join(str(i) for i in confirmed_unknown)
                         + " 验证曾无法判定，经人工核查显式确认后继续，"
                           "验证本身未判定为通过）")
    elif cancelled:
        headline = f"事务 #{txn_id} 已取消（停在阶段 {stopped_stage}）"
    elif unknown_stages and status == "partial":
        headline = (
            f"事务 #{txn_id} 已执行 {len(executed_stages)}/{len(stages)} "
            "阶段，但阶段 "
            + "、".join(str(i) for i in unknown_stages)
            + " 验证无法判定，待人工确认，整单不判定为成功")
    elif stopped_stage:
        headline = f"事务 #{txn_id} 停在阶段 {stopped_stage}：{failure_detail}"
    else:
        headline = (f"事务 #{txn_id} 已执行 {len(executed_stages)}/"
                    f"{len(stages)} 阶段，其余阶段待逐阶段批准")
    summary = {
        "success": status == "executed",
        "headline": headline,
        "executed_stages": len(executed_stages),
        "total_stages": len(stages),
        "stopped_stage": stopped_stage,
        "failure_detail": failure_detail,
        "verification_unknown_stages": unknown_stages,
        "verification_unknown_confirmed_stages": confirmed_unknown,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "feedback_for_model": (
            "" if status == "executed" else
            "已确认事实：" + "；".join(
                f"阶段{s['index']}「{s['title']}」{s['status']}"
                + (f"（{s['error']}）" if s.get("error") else "")
                for s in stages)
            + "。请基于以上事实重新提案或只问一个阻塞问题，"
              "不要重复已成功阶段"
            + ("；验证无法判定的阶段先人工核查目标状态/补判据，"
               "不要重复执行其动作。" if unknown_stages else "。")),
    }
    try:
        _save_stages(txn_id, stages, status=status, summary=summary)
    except Exception as e:  # noqa: BLE001
        # 收尾保存异常也要落 failed（重试一次最小保存），不留 executing。
        summary = {**summary, "success": False,
                   "failure_detail": (
                       f"执行收尾保存异常：{type(e).__name__}: {e}；"
                       + (failure_detail or
                          "请核查目标实际状态后决定，勿直接重复执行")),
                   "headline": f"事务 #{txn_id} 执行异常，已落 failed：{e}"}
        _save_stages(txn_id, stages, status="failed", summary=summary)
        status = "failed"
    try:
        db.execute("UPDATE approval_transactions SET executed_at=?"
                   " WHERE id=?", (db.now_iso(), txn_id))
    except Exception:  # noqa: BLE001
        pass
    _set_progress(txn_id, stage=stopped_stage or len(stages),
                  total_stages=len(stages), line=done_actions,
                  total_lines=total_actions,
                  percent=100 if status == "executed" else
                  int(done_actions * 100 / max(total_actions, 1)),
                  message=summary["headline"])
    try:
        db.audit(username, "批准跨目标事务",
                 f"#{txn_id} {row['title']} → {status}")
        platform_log.record(
            "approval", summary["headline"],
            level="info" if status == "executed" else "warn",
            username=username, ref_type="transaction", ref_id=txn_id,
            detail={"status": status, "mode": mode},
            duration_ms=summary["duration_ms"])
    except Exception:  # noqa: BLE001
        pass
    return get_transaction(txn_id)


def reject_transaction(txn_id, username="", reason="") -> dict:
    with _claim_lock:
        row = db.query_one(
            "SELECT * FROM approval_transactions WHERE id=?", (txn_id,))
        if not row:
            raise TransactionError(404, f"事务单不存在：{txn_id}")
        if row["status"] not in ("pending", "partial"):
            raise TransactionError(
                409, f"事务单状态为 {row['status']}，不可拒绝")
        # CAS：与并发批准抢占同一口径，执行中绝不被拒绝覆盖
        changed = db.execute_rowcount(
            "UPDATE approval_transactions SET status='rejected',"
            " approver=?, decided_at=?, reject_reason=?"
            " WHERE id=? AND status IN ('pending','partial')",
            (username, db.now_iso(), reason, txn_id))
        if changed != 1:
            raise TransactionError(
                409, "事务单状态已变化（可能已被并发批准），不可拒绝")
    db.audit(username, "拒绝跨目标事务", f"#{txn_id} {reason}")
    return get_transaction(txn_id)


def cancel_transaction(txn_id, username="") -> dict:
    """取消状态机：pending 真取消后不可批准；partial 取消剩余阶段
    并如实标注已生效阶段（可生成回退）；executing 置取消标志在
    动作间停步；终态取消明确 409 报错，不假装 ok。"""
    with _claim_lock:
        row = db.query_one(
            "SELECT * FROM approval_transactions WHERE id=?", (txn_id,))
        if not row:
            raise TransactionError(404, f"事务单不存在：{txn_id}")
        _expire_if_stale(row)
        status = row["status"]
        if status in ("executed", "failed", "rejected", "expired",
                      "cancelled"):
            raise TransactionError(
                409, f"事务单状态为 {status}（终态），不可取消；"
                     "如需撤销已生效变更请生成回退提案")
        if status == "executing":
            db.execute("UPDATE approval_transactions"
                       " SET cancel_requested=1 WHERE id=?", (txn_id,))
            db.audit(username, "取消跨目标事务", f"#{txn_id}（执行中请求）")
            return {"ok": True, "transaction_id": txn_id,
                    "status": "executing", "cancel_requested": True,
                    "message": "已请求取消，当前动作结束后停步；"
                               "已生效部分将在汇总中如实标注，"
                               "停步后可生成回退提案"}
        if status not in ("pending", "partial"):
            raise TransactionError(
                409, f"事务单状态为 {status}，不可取消")
        stages = db.loads(row["stages_json"], [])
        executed = [st["index"] for st in stages
                    if st.get("status") == "executed"]
        for stage in stages:
            if stage.get("status") in ("pending", "executing"):
                stage["status"] = "cancelled"
                for action in stage.get("actions") or []:
                    if action.get("status") in ("pending", "executing",
                                                None):
                        action["status"] = "cancelled"
        headline = (
            f"事务 #{txn_id} 已取消"
            + (f"：阶段 {'、'.join(str(i) for i in executed)} 已生效，"
               "其余阶段未执行，可生成回退提案" if executed
               else "：未执行任何阶段"))
        summary = {
            "success": False, "headline": headline,
            "executed_stages": len(executed),
            "total_stages": len(stages), "stopped_stage": None,
            "failure_detail": "用户取消",
            "verification_unknown_stages": [],
            "feedback_for_model": (
                "已确认事实：" + "；".join(
                    f"阶段{st['index']}「{st.get('title', '')}」"
                    f"{st.get('status')}" for st in stages)
                + "。已生效阶段如需撤销请提案回退，不要重复执行。"),
        }
        changed = db.execute_rowcount(
            "UPDATE approval_transactions SET status='cancelled',"
            " stages_json=?, summary_json=?, cancel_requested=1,"
            " approver=?, decided_at=?"
            " WHERE id=? AND status IN ('pending','partial')"
            " AND stages_json=?",
            (db.dumps(stages), db.dumps(summary), username,
             db.now_iso(), txn_id, row["stages_json"]))
        if changed != 1:
            raise TransactionError(
                409, "事务单状态已变化（可能已被并发批准），取消未生效，"
                     "请刷新查看最新状态")
    db.audit(username, "取消跨目标事务", f"#{txn_id}")
    platform_log.record("approval", headline, level="warn",
                        username=username, ref_type="transaction",
                        ref_id=txn_id)
    return {"ok": True, "transaction_id": txn_id, "status": "cancelled",
            "executed_stages": executed,
            "can_rollback": bool(executed),
            "transaction": get_transaction(txn_id),
            "message": headline}


def propose_rollback(txn_id, username="", role="readonly") -> dict:
    """按已执行阶段的 rollback_actions 逆序生成回退事务提案。

    状态门禁：未终结（pending/executing）/未执行/已回退原单
    不得生成回退单（防误删既有配置）；并发靠锁串行
    「查唯一性→建单」，同一事务至多一张未终结回退单，
    已执行回退单意味着原单已回退、拒绝再次生成。
    """
    if role != "admin":
        raise TransactionError(403, "只读账号无权提交回退提案")
    _require_int(txn_id, "txn_id")
    with _claim_lock:
        txn = get_transaction(txn_id)
        if txn["status"] not in ("executed", "failed", "partial",
                                 "cancelled"):
            raise TransactionError(
                409, f"事务 #{txn_id} 状态为 {txn['status']}，只有"
                     "已执行/失败/部分执行/取消的单可生成回退提案"
                     "（未终结/未执行不得回退）")
        existing = db.query(
            "SELECT id, status FROM approval_transactions"
            " WHERE rollback_of=? ORDER BY id DESC", (txn_id,))
        for row in existing:
            if row["status"] == "executed":
                raise TransactionError(
                    409, f"事务 #{txn_id} 已由回退单 #{row['id']} "
                         "回退完成，拒绝再次生成回退提案"
                         "（防误删既有配置）")
            if row["status"] in ("pending", "partial", "executing"):
                raise TransactionError(
                    409, f"事务 #{txn_id} 已有未终结回退单 "
                         f"#{row['id']}（{row['status']}），拒绝重复"
                         "生成；请先处理已有回退单")
        stages = []
        for stage in reversed(txn["stages"]):
            if stage["status"] != "executed":
                continue
            rollback = stage.get("rollback_actions") or []
            if not rollback:
                continue
            # 回退动作剥离服务端盖章字段后重新建单校验/分类
            clean = [{k: v for k, v in action.items()
                      if k not in _ACTION_SERVER_FIELDS
                      and k not in ("target_type", "target_id",
                                    "vendor")}
                     for action in rollback]
            stages.append({
                "title": f"回退：{stage['title']}",
                "target_type": stage["target_type"],
                "target_id": stage["target_id"],
                "actions": clean, "verification": None,
                "rollback_actions": []})
        if not stages:
            raise TransactionError(
                400, "该事务已执行阶段未提供回退动作，无法自动生成"
                     "回退提案；请让 Agent 基于已确认事实重新提案"
                     "回退方案")
        return create_transaction(
            {"title": f"回退事务 #{txn_id}：{txn['title']}",
             "goal": f"回退事务 #{txn_id} 已执行阶段",
             "cluster_id": txn.get("cluster_id"), "stages": stages},
            username=username, role=role, source="manual",
            rollback_of=txn_id)
