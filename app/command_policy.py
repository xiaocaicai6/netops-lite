"""统一命令策略：只读白名单、危险命令、视图规则与命令序列。

本模块是手动命令、Agent 工具、巡检模板与审批执行共同使用的单一事实源。
核心目标是把三类真机失败挡在执行前：

- ``display/show ... | include`` 是只读过滤，不应因管道符号被误拦；
- ``ip address`` 等命令必须带接口视图上下文，裸命令不能批准后才报错；
- 变更审批以完整命令序列为单位，逐行标明视图、自动补全与回退方式。

未知厂商/未知命令采取保守但不误拦的策略：危险清单仍拦截，视图规则未
覆盖时只给警告并按当前视图执行，避免换设备后大面积不可用。
"""
from __future__ import annotations

import re
from copy import deepcopy

MAX_COMMAND_LEN = 500
MAX_SEQUENCE_LINES = 100
READONLY_PREFIXES = ("display", "show", "ping", "tracert", "traceroute")
PIPE_FILTERS = ("include", "exclude", "begin", "count", "section")
CN_VENDORS = {"huawei", "h3c"}
IOS_VENDORS = {"ruijie", "cisco"}

# 危险命令清单与配置下发共用。只检查命令段首，不把管道过滤 pattern
# 中的普通词（例如 | include shutdown）误判为要执行 shutdown。
_DANGEROUS = [
    (r"reload\b", "reload（重启设备）"),
    (r"reboot\b", "reboot（重启设备）"),
    (r"format\b", "format（格式化存储）"),
    (r"erase\b", "erase（擦除配置/文件）"),
    (r"delete\b", "delete（删除文件/启动配置）"),
    (r"reset\s+saved-configuration\b", "reset saved-configuration（清空保存配置）"),
    (r"reset\b", "reset（重置类命令）"),
    (r"factory[-\s]reset\b", "factory-reset（恢复出厂）"),
    (r"write\s+erase\b", "write erase（擦除启动配置）"),
    (r"clear\s+configuration\b", "clear configuration（清空配置）"),
    (r"initialize\b", "initialize（初始化设备）"),
]
_DANGEROUS_RE = [(re.compile(r"^\s*(?:undo\s+|no\s+)?" + pat, re.I), label)
                 for pat, label in _DANGEROUS]

# 只读命令首段中禁止出现的变更动作。注意只检查首段，管道 pattern 不受影响。
_READONLY_BLOCKED = [
    "system-view", "configure", "undo", "reset", "delete", "save", "write",
    "erase", "reload", "reboot", "shutdown", "format", "copy", "ftp", "tftp",
    "telnet", "ssh", "debugging", "terminal", "sysname", "vlan batch",
]

VIEW_LABELS = {
    "user": "用户视图",
    "privileged": "特权视图",
    "system": "系统视图",
    "interface": "接口视图",
    "vlan": "VLAN 视图",
    "ospf": "OSPF 视图",
    "bgp": "BGP 视图",
    "acl": "ACL 视图",
    "aaa": "AAA 视图",
    "user-interface": "用户界面视图",
    "line": "Line 视图",
    "route-policy": "路由策略视图",
    "other-config": "配置子视图",
    "unknown": "未知视图",
}


def normalize_vendor(vendor: str | None) -> str:
    vendor = str(vendor or "unknown").strip().lower()
    return vendor if vendor in CN_VENDORS | IOS_VENDORS else "unknown"


def syntax_family(vendor: str | None, commands: list[str] | None = None) -> str:
    """返回 cn（华为/华三）或 ios（锐捷/思科）命令语法族。"""
    vendor = normalize_vendor(vendor)
    if vendor in IOS_VENDORS:
        return "ios"
    if vendor in CN_VENDORS:
        return "cn"
    text = "\n".join(commands or []).lower()
    if re.search(r"(?m)^\s*(configure terminal|conf t|show |hostname |"
                 r"router (ospf|bgp)|line (vty|console)|switchport)\b", text):
        return "ios"
    return "cn"


def split_pipe_segments(command: str) -> list[str]:
    """按引号外的 | 切分；引号内正则交替符不算管道。"""
    segments, buf, quote = [], [], ""
    for ch in str(command or ""):
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == "|":
            segments.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    segments.append("".join(buf).strip())
    return segments


def _symbol_reason(command: str) -> str:
    """返回真危险符号的人性化拦截说明；无命中返回空串。"""
    cmd = command or ""
    if "\x00" in cmd or any(ord(ch) < 0x20 and ch not in "\t" for ch in cmd):
        return ("命令含控制字符，可能把终端控制序列伪装成命令，已拦截。"
                "请只粘贴可见的单条命令。")
    if ";" in cmd:
        return ("分号会把多条命令拼在一起绕过逐条审批，已拦截。"
                "请拆成命令序列逐行提交，审批卡会逐行展示。")
    if "&&" in cmd or "||" in cmd or "&" in cmd:
        return ("&/&&/|| 会拼接或后台执行多条命令，已拦截。"
                "请拆成命令序列逐行提交。")
    if "`" in cmd or "$(" in cmd or "${" in cmd:
        return ("命令替换（反引号或 $(...)）可能在设备侧展开执行，已拦截。"
                "请写明最终要执行的命令原文。")
    if ">" in cmd or "<" in cmd:
        return ("重定向符号可能把输出写入文件或从文件读入命令，已拦截。"
                "只读过滤可改用 | include / | exclude / | begin / | count。")
    if "\\" in cmd:
        return ("反斜杠可能用于转义或续行拼接，已拦截。"
                "请写成完整单行命令；管道过滤可使用 | include <关键词>。")
    return ""


def validate_readonly_command(command: str, vendor: str | None = None) -> tuple[bool, str]:
    """校验只读命令，允许 display/show 的安全管道过滤段。

    每个管道段都必须是非执行型过滤器；pattern 中出现 shutdown/save 等
    普通词只是要匹配的文本，不会被当成命令执行，因此不误拦。
    """
    cmd = (command or "").strip()
    if not cmd:
        return False, "命令为空"
    if len(cmd) > MAX_COMMAND_LEN:
        return False, f"命令过长（上限 {MAX_COMMAND_LEN} 字符）"
    reason = _symbol_reason(cmd)
    if reason:
        return False, reason
    segments = split_pipe_segments(cmd)
    if any(not segment for segment in segments):
        return False, ("管道两侧不能为空。请写成 "
                       "display current-configuration | include 254 这样的完整过滤命令。")
    first = segments[0]
    first_word = first.lower().split()[0]
    if first_word not in READONLY_PREFIXES:
        return False, (f"只允许 display/show/ping/tracert/traceroute 开头的只读命令，"
                       f"收到：{first_word}。变更命令请提交审批序列。")
    low_first = first.lower()
    for keyword in _READONLY_BLOCKED:
        if re.search(r"(?<![\w-])" + re.escape(keyword) + r"(?![\w-])", low_first):
            return False, (f"只读命令首段包含变更关键词「{keyword}」，已拦截。"
                           "若只是想过滤包含该词的配置行，请写成 "
                           "display current-configuration | include "
                           f"{keyword}。")
    if first_word in ("ping", "tracert", "traceroute"):
        args = first.split()[1:]
        if not args or not all(re.fullmatch(r"[\w.\-:]+", arg) for arg in args):
            return False, "ping/tracert 参数不合法；请只填写目标地址及设备支持的简单参数。"
    for segment in segments[1:]:
        parts = segment.split(None, 1)
        action = parts[0].lower() if parts else ""
        if action not in PIPE_FILTERS:
            return False, (f"管道后只能接只读过滤段 include/exclude/begin/count/section，"
                           f"收到「{segment}」，已拦截，因为它可能执行第二条命令。"
                           "等价安全写法：display current-configuration | include 254。")
        if action != "count" and (len(parts) < 2 or not parts[1].strip()):
            return False, f"管道过滤段「{action}」缺少匹配内容，请补上关键词。"
        if action == "count" and len(parts) > 1 and parts[1].strip():
            # 部分设备允许 count 后带表达式；仍只把它当匹配文本，不执行。
            pass
    return True, ""


def dangerous_command_label(command: str | None) -> str | None:
    """单条命令危险判定；管道过滤 pattern 中的词不算命令。"""
    line = (command or "").strip()
    if not line or line.lower().startswith("description"):
        return None
    # 配置下发中 description 后可跟任意描述；审批分类同样不误判。
    segments = split_pipe_segments(line)
    candidates = []
    if segments:
        candidates.extend(re.split(r"[;&]+", segments[0]))
    for segment in segments[1:]:
        action = segment.lower().split(None, 1)[0] if segment else ""
        if action not in PIPE_FILTERS:
            candidates.extend(re.split(r"[;&]+", segment))
    for candidate in candidates:
        if candidate.lower().startswith("description"):
            continue
        for pattern, label in _DANGEROUS_RE:
            if pattern.search(candidate):
                return label
    return None


def classify_command_detail(command, vendor: str | None = None) -> dict:
    """返回 {classification, reason}，reason 为可直接展示的中文说明。"""
    cmd = (command or "").strip()
    if not cmd:
        return {"classification": "dangerous", "reason": "命令为空"}
    if len(cmd) > MAX_COMMAND_LEN:
        return {"classification": "dangerous",
                "reason": f"命令过长（上限 {MAX_COMMAND_LEN} 字符）"}
    if "\n" in cmd or "\r" in cmd:
        return {"classification": "dangerous",
                "reason": "单条命令字段不能包含换行；多行配置请用 command_sequence 逐行提交。"}
    ok, readonly_reason = validate_readonly_command(cmd, vendor)
    if ok:
        reason = "只读命令，可直接执行"
        if len(split_pipe_segments(cmd)) > 1:
            reason = "只读管道过滤命令，可直接执行"
        return {"classification": "readonly", "reason": reason}
    label = dangerous_command_label(cmd)
    if label:
        return {"classification": "dangerous",
                "reason": f"危险命令 {label}，已被安全策略拦截，不进入审批。"}
    symbol_reason = _symbol_reason(cmd)
    if symbol_reason:
        return {"classification": "dangerous", "reason": symbol_reason}
    segments = split_pipe_segments(cmd)
    if len(segments) > 1:
        return {"classification": "dangerous", "reason": readonly_reason}
    return {"classification": "change", "reason": "变更命令，需管理员审批后按完整序列执行"}


def classify_command(command, vendor: str | None = None) -> str:
    return classify_command_detail(command, vendor)["classification"]


# ------------------------------------------------------------------ 视图模型

def _view(kind: str, target: str = "", prompt: str = "") -> dict:
    label = VIEW_LABELS.get(kind, VIEW_LABELS["unknown"])
    if target and kind in ("interface", "vlan", "ospf", "bgp", "acl",
                           "user-interface", "line", "other-config"):
        label = f"{label}（{target}）"
    return {"kind": kind, "target": target or "", "label": label,
            "prompt": prompt or ""}


def view_from_prompt(prompt: str, vendor: str | None = None) -> dict:
    """根据四厂商提示符判定当前视图。无法识别时返回 unknown，不猜。"""
    text = str(prompt or "").strip()
    if not text:
        return _view("unknown")
    bracket = re.fullmatch(r"<([^>\r\n]{1,80})>", text)
    if bracket:
        return _view("user", prompt=text)
    bracket = re.fullmatch(r"\[([^\]\r\n]{1,100})\]", text)
    if bracket:
        content = bracket.group(1).strip()
        # 主机名本身常含连字符（如 CONSOLE-HW、CORE-SW-01）。逐个尝试切分，
        # 只把已知子视图后缀当子视图；都不认识时整段是主机名，即系统视图。
        # 这是真机可用性关键：不能把 [CONSOLE-HW] 误判成配置子视图。
        for idx, ch in enumerate(content):
            if ch != "-" or idx == 0:
                continue
            sub = content[idx + 1:].strip()
            kind = _subview_kind(sub)
            if kind != "other-config":
                return _view(kind, sub, text)
        return _view("system", prompt=text)
    ios = re.fullmatch(r"([\w.\-\u4e00-\u9fff]{1,80})(?:\(([^)]+)\))?([>#])", text)
    if ios:
        sub = (ios.group(2) or "").strip()
        if sub:
            return _view(_ios_subview_kind(sub), sub, text)
        return _view("privileged" if ios.group(3) == "#" else "user", prompt=text)
    return _view("unknown", prompt=text)


def _subview_kind(sub: str) -> str:
    low = sub.lower()
    if re.match(r"(gigabitethernet|ethernet|xgigabitethernet|tengigabitethernet|"
                r"100ge|25ge|10ge|ge\d|fe\d|vlanif|loopback|meth|management|"
                r"serial|pos|atm|dialer|tunnel|bridge-aggregation|route-aggregation|"
                r"null|inloopback|virtual-template|cellular|wlan|radio|eth-trunk)", low):
        return "interface"
    if re.fullmatch(r"vlan\d+", low):
        return "vlan"
    if low.startswith("ospf"):
        return "ospf"
    if low.startswith("bgp"):
        return "bgp"
    if low.startswith("acl"):
        return "acl"
    if low == "aaa" or low.startswith("aaa-"):
        return "aaa"
    if low.startswith(("ui-", "user-interface", "vty", "con")):
        return "user-interface"
    if low.startswith("route-policy"):
        return "route-policy"
    return "other-config"


def _ios_subview_kind(sub: str) -> str:
    low = sub.lower()
    if low == "config":
        return "system"
    if low in ("config-if", "config-subif"):
        return "interface"
    if low == "config-vlan":
        return "vlan"
    if low in ("config-router", "router"):
        return "other-config"
    if low in ("config-line", "line"):
        return "line"
    if "nacl" in low or "acl" in low:
        return "acl"
    if low.startswith("config"):
        return "other-config"
    return "other-config"


def _strip_negation(command: str) -> tuple[str, bool]:
    low = command.strip().lower()
    for prefix in ("undo ", "no "):
        if low.startswith(prefix):
            return command.strip()[len(prefix):].strip(), True
    return command.strip(), False


def navigation_transition(command: str, current: dict, family: str) -> dict | None:
    """若命令是视图导航，返回执行后视图；否则 None。"""
    cmd = (command or "").strip()
    low = cmd.lower()
    if low in ("system-view", "sys", "configure terminal", "conf t",
               "configure", "config terminal"):
        return _view("system")
    if low in ("return", "end"):
        return _view("privileged" if family == "ios" else "user")
    if low in ("quit", "exit"):
        if current.get("kind") in ("interface", "vlan", "ospf", "bgp", "acl",
                                   "aaa", "user-interface", "line",
                                   "route-policy", "other-config"):
            return _view("system")
        return _view("privileged" if family == "ios" else "user")
    if low in ("enable", "super") or low.startswith(("enable ", "super ")):
        return _view("privileged")
    match = re.match(r"(?i)interface\s+(\S+)", cmd)
    if match:
        return _view("interface", match.group(1))
    match = re.match(r"(?i)vlan\s+(\d+)\s*$", cmd)
    if match:
        return _view("vlan", f"vlan{match.group(1)}")
    match = re.fullmatch(r"(?i)ospf(?:\s+(\d+))?(?:\s+router-id\s+\S+)?", cmd)
    if match:
        return _view("ospf", f"ospf-{match.group(1)}" if match.group(1) else "ospf")
    match = re.match(r"(?i)bgp\s+(\S+)", cmd)
    if match:
        return _view("bgp", f"bgp-{match.group(1)}")
    match = re.match(r"(?i)router\s+(ospf|bgp)(?:\s+(\S+))?", cmd)
    if match:
        return _view(match.group(1).lower(),
                     f"{match.group(1).lower()}-{match.group(2) or ''}".rstrip("-"))
    match = re.match(r"(?i)acl(?:\s+(?:number|name))?\s+(\S+)", cmd)
    if match:
        return _view("acl", f"acl-{match.group(1)}")
    match = re.match(r"(?i)ip\s+access-list\s+(?:standard|extended)\s+(\S+)", cmd)
    if match:
        return _view("acl", match.group(1))
    if low == "aaa":
        return _view("aaa")
    match = re.match(r"(?i)user-interface\s+(.+)", cmd)
    if match:
        return _view("user-interface", match.group(1).strip())
    match = re.match(r"(?i)line\s+(.+)", cmd)
    if match:
        return _view("line", match.group(1).strip())
    match = re.match(r"(?i)route-policy\s+(\S+)", cmd)
    if match:
        return _view("route-policy", match.group(1))
    return None


def required_views(command: str, vendor: str | None = None) -> tuple[set[str] | None, str]:
    """常见命令所需视图。None 表示未内置规则，不误拦只提示。"""
    raw = (command or "").strip()
    base, _negated = _strip_negation(raw)
    low = base.lower()
    vendor = normalize_vendor(vendor)

    if validate_readonly_command(raw, vendor)[0]:
        return None, "只读命令"
    if low in ("save", "save force", "write", "write memory",
               "copy running-config startup-config"):
        return ({"user", "privileged", "system"} if vendor in IOS_VENDORS
                else {"user", "privileged"}), "保存配置"
    if re.match(r"(ip|ipv6)\s+address\b", low):
        return {"interface"}, "接口地址配置"
    if re.match(r"(shutdown|port\s+link-type|port\s+default\s+vlan|"
                r"port\s+trunk\b|port\s+hybrid\b|switchport\b|speed\b|duplex\b|"
                r"mtu\b|negotiation\b|flow-control\b|stp\s+edged-port\b|"
                r"dhcp\s+select\b|ip\s+helper-address\b|port-security\b|"
                r"trust\s+(dscp|8021p|cos)\b|qos\s+trust\b|eth-trunk\b|"
                r"lacp\b|mode\s+(lacp|manual)\b)", low):
        return {"interface"}, "接口配置"
    if low.startswith("description") or low.startswith("alias "):
        return {"interface", "vlan", "other-config"}, "描述配置"
    if re.match(r"(vlan\s+batch|undo\s+vlan|sysname|hostname|"
                r"ip\s+route-static|ip\s+route\b|ipv6\s+route-static|"
                r"dhcp\s+enable|stp\s+(mode|root|priority|enable|disable)|"
                r"snmp-agent|info-center|ntp-service|ntp\s+server|"
                r"clock\s+timezone|banner\b|aaa\b|user-interface\b|"
                r"local-user\b|radius-server|hwtacacs-server|"
                r"ip\s+http\b|http\s+server|telnet\s+server|"
                r"ssh\s+server|stelnet\s+server|undo\s+ip\s+route)", low):
        # 华为 local-user 在 AAA 视图，华三/思科 username 多在系统视图。
        if low.startswith("local-user") and vendor == "huawei":
            return {"aaa"}, "本地用户配置"
        return {"system"}, "系统配置"
    if low.startswith(("lldp enable", "lldp run", "cdp run")):
        return {"system", "interface"}, "LLDP/CDP 开启"
    if re.match(r"(rule\s+\d+|rule\s+(permit|deny)|permit\b|deny\b|remark\b)", low):
        return {"acl"}, "ACL 规则"
    if re.match(r"(peer\b|import-route\b|network\b|area\b|default-route-advertise\b|"
                r"preference\b|filter-policy\b|maximum\s+load-balancing\b)", low):
        return {"ospf", "bgp"}, "路由协议配置"
    if re.match(r"(authentication-mode|user\s+privilege|protocol\s+inbound|"
                r"transport\s+input|idle-timeout|screen-length|history-command|"
                r"set\s+authentication\s+password|password\b|login\b|"
                r"exec-timeout|logging\s+synchronous)", low):
        return {"user-interface", "line", "aaa"}, "登录/用户界面配置"
    if re.match(r"(interface\s+\S+|vlan\s+\d+\s*$|ospf\b|bgp\s+\S+|"
                r"router\s+(ospf|bgp)|acl\b|ip\s+access-list|route-policy\b)", low):
        return {"system"}, "进入配置子视图"
    if low in ("system-view", "sys", "configure terminal", "conf t", "configure"):
        return {"user", "privileged"}, "进入系统视图"
    if low in ("quit", "exit", "return", "end"):
        return None, "退出视图"
    return None, "未内置视图规则"


def _enter_system_command(family: str) -> str:
    return "configure terminal" if family == "ios" else "system-view"


def _exit_all_command(family: str) -> str:
    return "end" if family == "ios" else "return"


def _exit_one_command(family: str) -> str:
    return "exit" if family == "ios" else "quit"


def _context_navigation(required: set[str], target_interface: str,
                        target_context: str, family: str) -> tuple[list[str], dict | None, str]:
    """生成从系统视图进入目标子视图的导航行。"""
    if "interface" in required:
        if not target_interface:
            return [], None, "target_interface"
        return [f"interface {target_interface}"], _view("interface", target_interface), ""
    if "acl" in required:
        if not target_context:
            return [], None, "target_context"
        command = (target_context if target_context.lower().startswith(("acl", "ip access-list"))
                   else f"acl {target_context}")
        return [command], _view("acl", target_context), ""
    if "ospf" in required or "bgp" in required:
        if not target_context:
            return [], None, "target_context"
        command = target_context
        low = command.lower()
        if not low.startswith(("ospf", "bgp", "router ")):
            command = f"ospf {command}"
            low = command.lower()
        kind = "bgp" if "bgp" in low else "ospf"
        return [command], _view(kind, command), ""
    if "aaa" in required:
        return ["aaa"], _view("aaa"), ""
    if "user-interface" in required or "line" in required:
        if not target_context:
            return [], None, "target_context"
        command = target_context
        if not command.lower().startswith(("user-interface", "line ")):
            command = ("line " if family == "ios" else "user-interface ") + command
        kind = "line" if family == "ios" else "user-interface"
        return [command], _view(kind, command), ""
    if "vlan" in required:
        if not target_context:
            return [], None, "target_context"
        command = target_context if target_context.lower().startswith("vlan ") else f"vlan {target_context}"
        return [command], _view("vlan", command), ""
    return [], None, "target_context"


def _suggested_sequence(command: str, required: set[str] | None,
                        family: str, target_interface: str = "",
                        target_context: str = "") -> list[str]:
    if not required:
        return [command]
    if required & {"user", "privileged"} and "system" not in required:
        return [_exit_all_command(family), command]
    lines = [_enter_system_command(family)]
    nav, _view_after, missing = _context_navigation(
        required, target_interface or "<接口名，如 Vlanif1>",
        target_context or "<目标上下文>", family)
    if nav:
        lines.extend(nav)
    lines.append(command)
    if nav:
        lines.append(_exit_one_command(family))
    lines.append(_exit_all_command(family))
    return lines


def _inverse_command(command: str, family: str) -> str:
    raw = (command or "").strip()
    low = raw.lower()
    if low.startswith("undo "):
        return raw[5:].strip()
    if low.startswith("no "):
        return raw[3:].strip()
    if re.match(r"(?i)(ip|ipv6)\s+address\b", raw):
        return ("no " if family == "ios" else "undo ") + raw
    if low == "shutdown":
        return "no shutdown" if family == "ios" else "undo shutdown"
    if low.startswith(("description", "alias ")):
        return "no description" if family == "ios" else "undo description"
    if low.startswith("vlan batch"):
        return "undo " + raw
    if re.match(r"(?i)vlan\s+\d+\s*$", raw):
        return "undo " + raw if family == "cn" else "no " + raw
    if re.match(r"(?i)(ospf(?:\s+\d+)?|bgp\s+\S+|acl\b.*)$", raw):
        return ("no " if family == "ios" else "undo ") + raw
    if low.startswith(("lldp enable", "lldp run", "cdp run",
                       "ip route-static", "ip route ", "dhcp enable",
                       "port link-type", "port default vlan", "switchport",
                       "rule ", "permit ", "deny ", "peer ", "network ",
                       "area ", "import-route")):
        return ("no " if family == "ios" else "undo ") + raw
    return ""


def build_rollback_sequence(items: list[dict], family: str) -> tuple[list[dict], list[str]]:
    """根据已规范化序列生成回退提案；无法自动反推的行明确标注。"""
    rollback: list[dict] = []
    notes: list[str] = []
    # 逆序处理变更行；导航行本身不回退，保存/只读/未知行不编造逆命令。
    for item in reversed(items):
        if item.get("classification") != "change":
            continue
        if item.get("is_navigation") and not re.match(
                r"(?i)(vlan\s+\d+\s*$|ospf(?:\s+\d+)?\s*$|bgp\s+\S+|acl\b)",
                item.get("command") or ""):
            continue
        inverse = _inverse_command(item["command"], family)
        if item.get("is_navigation") and inverse:
            notes.append(f"回退「{item['command']}」会删除该上下文；若它在变更前已存在，请勿执行回退。")
        if not inverse:
            notes.append(f"「{item['command']}」无法自动生成可靠回退命令，需人工确认原配置后回退。")
            continue
        context = item.get("view_before") or {}
        rollback.append({
            "command": inverse,
            "view_before": deepcopy(context),
            "view_label": context.get("label") or VIEW_LABELS.get(context.get("kind"), ""),
            "classification": "change",
            "auto_completed": False,
            "is_navigation": False,
            "source": "rollback",
            "status": "pending",
            "output": "",
            "error_classification": {},
        })
    if not rollback:
        return [], notes
    # 把回退行重新规范化，自动补 system-view/interface/quit/return。
    raw = []
    for item in rollback:
        context = item["view_before"]
        if context.get("kind") == "interface" and context.get("target"):
            raw.extend([_enter_system_command(family),
                        f"interface {context['target']}", item["command"],
                        _exit_one_command(family), _exit_all_command(family)])
        elif context.get("kind") in ("vlan", "ospf", "bgp", "acl", "aaa",
                                     "user-interface", "line", "other-config"):
            target = str(context.get("target") or "")
            enter = {
                "aaa": "aaa",
            }.get(context.get("kind"), "")
            if not enter and context.get("kind") == "vlan":
                enter = "vlan " + re.sub(r"(?i)^vlan", "", target)
            elif not enter and context.get("kind") in ("ospf", "bgp"):
                enter = re.sub(r"^(ospf|bgp)-", r"\1 ", target)
            elif not enter and context.get("kind") == "acl":
                enter = target if target.lower().startswith(("acl ", "ip access-list")) else "acl " + re.sub(r"(?i)^acl-", "", target)
            elif not enter and context.get("kind") in ("user-interface", "line"):
                enter = target if target.lower().startswith(("user-interface", "line ")) else (
                    ("line " if family == "ios" else "user-interface ") + target)
            if enter:
                raw.extend([_enter_system_command(family), enter, item["command"],
                            _exit_one_command(family), _exit_all_command(family)])
            else:
                raw.extend([_enter_system_command(family), item["command"],
                            _exit_all_command(family)])
        elif context.get("kind") == "system":
            raw.extend([_enter_system_command(family), item["command"],
                        _exit_all_command(family)])
        else:
            raw.append(item["command"])
    normalized = normalize_sequence(raw, vendor="cisco" if family == "ios" else "huawei", _build_rollback=False)
    if normalized.get("ok"):
        return normalized["items"], notes
    return rollback, notes + ["回退序列自动补全未完全成功，提案前请人工核对视图。"]


def normalize_sequence(commands, vendor: str | None = None,
                       target_interface: str = "", target_context: str = "",
                       verification_commands=None, _build_rollback: bool = True) -> dict:
    """规范化并校验命令序列。

    返回 ok=True 时 items 可直接存审批单；ok=False 时 kind 为
    blocked/needs_input，并给 suggested_sequence。服务端绝不编造接口名。
    """
    if isinstance(commands, str):
        raw_commands = commands.splitlines()
    else:
        raw_commands = list(commands or [])
    cleaned: list[str] = []
    warnings: list[str] = []
    for raw in raw_commands:
        if isinstance(raw, dict):
            command = str(raw.get("command") or "").strip()
        else:
            command = str(raw or "").strip()
        if not command or command in ("#", "!"):
            continue
        if command.startswith(("#", "!")) and not command.lower().startswith("!software"):
            warnings.append(f"注释行未纳入执行序列：{command}")
            continue
        cleaned.append(command)
    if not cleaned:
        return {"ok": False, "kind": "blocked", "classification": "dangerous",
                "reason": "命令序列为空", "items": [], "warnings": warnings,
                "suggested_sequence": []}
    if len(cleaned) > MAX_SEQUENCE_LINES:
        return {"ok": False, "kind": "blocked", "classification": "dangerous",
                "reason": f"命令序列过长（上限 {MAX_SEQUENCE_LINES} 行）",
                "items": [], "warnings": warnings, "suggested_sequence": []}

    vendor = normalize_vendor(vendor)
    family = syntax_family(vendor, cleaned)
    target_interface = str(target_interface or "").strip()
    target_context = str(target_context or "").strip()
    current = _view("privileged" if family == "ios" else "user")
    items: list[dict] = []

    def add_item(command: str, before: dict, after: dict, auto: bool,
                 source: str = "submitted") -> dict:
        detail = classify_command_detail(command, vendor)
        item = {
            "index": len(items) + 1,
            "command": command,
            "view_before": deepcopy(before),
            "view_after": deepcopy(after),
            "view_label": before.get("label") or VIEW_LABELS.get(before.get("kind"), ""),
            "classification": detail["classification"],
            "auto_completed": bool(auto),
            "is_navigation": navigation_transition(command, before, family) is not None,
            "source": source,
            "status": "pending",
            "output": "",
            "error_classification": {},
        }
        items.append(item)
        return item

    def add_navigation(command: str) -> None:
        nonlocal current
        after = navigation_transition(command, current, family) or current
        add_item(command, current, after, True, "auto")
        current = after

    for command in cleaned:
        detail = classify_command_detail(command, vendor)
        if detail["classification"] == "dangerous":
            return {"ok": False, "kind": "blocked", "classification": "dangerous",
                    "reason": f"第 {len(items) + 1} 行被拦截：{detail['reason']}",
                    "items": items, "warnings": warnings,
                    "suggested_sequence": []}
        transition = navigation_transition(command, current, family)
        low = command.lower()
        required, rule_label = required_views(command, vendor)
        # 显式 interface 与 target_interface 不一致时事前拦截，避免改错口。
        iface_match = re.match(r"(?i)interface\s+(\S+)", command)
        if iface_match and target_interface and \
                iface_match.group(1).lower() != target_interface.lower():
            return {"ok": False, "kind": "needs_input",
                    "classification": "change",
                    "reason": (f"序列中的接口 {iface_match.group(1)} 与目标接口 "
                               f"{target_interface} 不一致，已事前拦截，请确认到底改哪个接口。"),
                    "items": items, "warnings": warnings,
                    "suggested_sequence": _suggested_sequence(
                        command, {"interface"}, family, target_interface),
                    "missing_field": "target_interface"}
        if transition is not None:
            # 进入子视图必须先在系统视图；自动补 system-view/configure terminal。
            if transition["kind"] in ("interface", "vlan", "ospf", "bgp", "acl",
                                      "aaa", "user-interface", "line",
                                      "route-policy", "other-config") \
                    and current["kind"] not in ("system", "other-config"):
                if current["kind"] in ("user", "privileged"):
                    add_navigation(_enter_system_command(family))
                else:
                    add_navigation(_exit_all_command(family))
                    add_navigation(_enter_system_command(family))
            if low in ("system-view", "sys", "configure terminal", "conf t",
                       "configure", "config terminal") and current["kind"] not in (
                    "user", "privileged", "system"):
                add_navigation(_exit_all_command(family))
            before = current
            add_item(command, before, transition, False)
            current = transition
            continue

        if required is not None and current["kind"] not in required:
            # 能自动补全的直接补；缺接口/上下文则事前拦截并给模板。
            if required & {"user", "privileged"} and "system" not in required:
                add_navigation(_exit_all_command(family))
            elif "system" in required and current["kind"] in ("user", "privileged"):
                add_navigation(_enter_system_command(family))
            elif required - {"system"}:
                nav, after, missing = _context_navigation(
                    required, target_interface, target_context, family)
                if missing:
                    field_label = "目标接口" if missing == "target_interface" else "目标上下文"
                    return {
                        "ok": False, "kind": "needs_input",
                        "classification": "change",
                        "reason": (f"「{command}」是{rule_label}，必须在"
                                   f"{'、'.join(VIEW_LABELS[k] for k in sorted(required))}执行；"
                                   f"当前序列没有给出{field_label}，已事前拦截，未建审批单。"
                                   "请补充目标后重新提案，系统不会编造接口名。"),
                        "items": items, "warnings": warnings,
                        "suggested_sequence": _suggested_sequence(
                            command, required, family, target_interface, target_context),
                        "missing_field": missing,
                    }
                if current["kind"] in ("user", "privileged"):
                    add_navigation(_enter_system_command(family))
                elif current["kind"] != "system":
                    # 已在别的子视图：先退回用户视图再按完整路径进入，避免串视图。
                    add_navigation(_exit_all_command(family))
                    add_navigation(_enter_system_command(family))
                for nav_command in nav:
                    add_navigation(nav_command)
                current = after or current
            elif "system" in required and current["kind"] not in ("system",):
                add_navigation(_exit_all_command(family))
                add_navigation(_enter_system_command(family))
        elif required is None and detail["classification"] == "change":
            warnings.append(f"「{command}」未内置视图规则，将按{current['label']}执行，请审批时确认。")

        before = current
        add_item(command, before, current, False)

    # 执行后恢复用户/特权视图，避免下一条命令落在未知子视图。
    if current["kind"] in ("interface", "vlan", "ospf", "bgp", "acl", "aaa",
                           "user-interface", "line", "route-policy", "other-config"):
        add_navigation(_exit_one_command(family))
        add_navigation(_exit_all_command(family))
    elif current["kind"] == "system":
        add_navigation(_exit_all_command(family))

    classifications = {item["classification"] for item in items}
    classification = "change" if "change" in classifications else "readonly"
    summary = next((item["command"] for item in items
                    if item["classification"] == "change"
                    and not item["is_navigation"]), cleaned[0])
    rollback, rollback_notes = (build_rollback_sequence(items, family) if _build_rollback else ([], []))
    verification = []
    for command in verification_commands or []:
        command = str(command or "").strip()
        if not command:
            continue
        ok, reason = validate_readonly_command(command, vendor)
        if not ok:
            return {"ok": False, "kind": "blocked", "classification": "dangerous",
                    "reason": f"校验命令不是只读命令：{reason}", "items": items,
                    "warnings": warnings, "suggested_sequence": []}
        verification.append(command)
    return {
        "ok": True, "kind": "pending" if classification == "change" else "readonly",
        "classification": classification, "reason": "",
        "vendor": vendor, "family": family,
        "target_interface": target_interface, "target_context": target_context,
        "summary_command": summary, "items": items, "warnings": warnings,
        "rollback_sequence": rollback, "rollback_notes": rollback_notes,
        "verification_commands": verification,
    }


def sequence_commands(items: list[dict]) -> list[str]:
    return [str(item.get("command") or "") for item in items or []]


def correction_sequence(command: str, vendor: str | None = None,
                        target_interface: str = "", target_context: str = "",
                        error_category: str = "") -> dict:
    """根据报错分类生成修正序列提案；不重复原错误裸命令。"""
    normalized = normalize_sequence(
        [command], vendor=vendor, target_interface=target_interface,
        target_context=target_context)
    if normalized.get("ok"):
        return {"ok": True, "items": normalized["items"],
                "explanation": "原命令缺少视图上下文，已补全为完整序列后重新提案。"}
    return {"ok": False, "items": [],
            "suggested_sequence": normalized.get("suggested_sequence") or [],
            "missing_field": normalized.get("missing_field") or "",
            "explanation": normalized.get("reason") or "需要补充目标上下文后才能生成修正序列。"}
