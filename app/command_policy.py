"""统一命令策略：只读白名单、风险分级、视图规则、命令序列与整段配置解析。

本模块是手动命令、Agent 工具、巡检模板与审批执行共同使用的单一事实源。
核心目标是把三类真机失败挡在执行前：

- ``display/show ... | include`` 是只读过滤，不应因管道符号被误拦；
- ``ip address`` 等命令必须带接口视图上下文，裸命令不能批准后才报错；
- 变更审批以完整命令序列为单位，逐行标明视图、自动补全与回退方式。

v1.7 拦截策略重构（用户真机反馈「太容易触发危险拦截、直接拦截我也
看不见」）：只有真正灾难性不可逆命令硬拦截（格式化存储、恢复出厂、
删除启动配置/系统文件、清空保存配置）；重启、删普通文件等高风险命令
走高风险审批（批准时二次确认）；其余变更一律走带风险标签的审批，
由管理员决定。过滤 pattern、注释、参数值中出现危险词不触发；只读
命令永不因内容词被拦。任何拦截都必须可见并说明如何改/如何走审批。

未知厂商/未知命令采取不误拦策略：灾难清单仍拦截，视图规则未覆盖时
只给警告并按当前视图执行，避免换设备后大面积不可用。
"""
from __future__ import annotations

import re
from copy import deepcopy

MAX_COMMAND_LEN = 2000
MAX_SEQUENCE_LINES = 1000
READONLY_PREFIXES = ("display", "show", "ping", "tracert", "traceroute")
PIPE_FILTERS = ("include", "exclude", "begin", "count", "section")
CN_VENDORS = {"huawei", "h3c"}
IOS_VENDORS = {"ruijie", "cisco"}
MIKROTIK_VENDORS = {"mikrotik"}
# RouterOS 路径式命令动词表（v3.0.0）：末段动词决定只读/变更。
ROS_READONLY_VERBS = {"print", "monitor", "get", "export", "ping",
                      "traceroute", "find", "torch", "check-installation"}
ROS_CHANGE_VERBS = {"set", "add", "remove", "enable", "disable", "move",
                    "comment", "unset", "edit", "copy", "reset",
                    "reset-counters", "reboot", "shutdown",
                    "reset-configuration", "import", "run", "execute",
                    "start", "stop", "upgrade", "downgrade", "install",
                    "uninstall", "save", "load", "fetch", "wol", "make",
                    "format-drive", "quit"}
ROS_VERBS = ROS_READONLY_VERBS | ROS_CHANGE_VERBS
# [...] 子表达式只读白名单：where/目标选择器里只有 find/get/print
# 这类已知只读子查询可随只读命令直达；脚本冒号命令、嵌套括号、
# 未知/动作动词（flush/send/sign/undo/info/ssh 等）一律走审批。
ROS_SUBQUERY_READONLY_VERBS = {"find", "get", "print"}

# RouterOS CLI 接受菜单/动词的唯一前缀缩写（reset-config、
# format-d、reb、prin 等），风险判定必须与完整写法对齐，不能因
# 缩写落到「菜单导航 low」。归一规则：段长 >=3 且在菜单+动词
# 词表内唯一前缀才展开；歧义缩写不猜，由风险层按候选动词抬级。
ROS_MENU_SEGMENTS = {
    "interface", "bridge", "port", "vlan", "ethernet", "bonding",
    "wireless", "system", "identity", "clock", "note", "package",
    "script", "backup", "license", "resource", "health", "history",
    "logging", "scheduler", "watchdog", "routerboard", "user",
    "group", "aaa", "active", "ssh", "ip", "ipv6", "address",
    "route", "routing", "firewall", "filter", "nat", "mangle",
    "raw", "service", "dhcp-server", "dhcp-client", "dns", "pool",
    "hotspot", "kid-control", "traffic-flow", "accounting", "bgp",
    "ospf", "rip", "mpls", "queue", "simple", "tree", "type",
    "tool", "bandwidth-test", "e-mail", "graph", "snmp",
    "community", "certificate", "file", "disk", "store", "radius",
    "ppp", "secret", "profile", "l2tp-server", "pptp-server",
    "sstp-server", "ovpn-server", "caps-man", "manager",
    "configuration", "registration-table", "provisioning",
    "dot1x", "detect-internet", "neighbor", "discovery-settings",
    "settings", "arp", "dhcp", "vrf", "rule", "route-cache",
    "socks", "proxy", "upnp", "cloud", "ddns", "ntp", "client",
    "server", "session", "tunnel", "gre", "ipip", "eoip", "vpls",
    "mpls", "ldp", "traffic-eng", "filter", "address-list",
    "layer7-protocol", "connection", "tracking", "service-port",
    "web-proxy", "cache", "access", "direct", "parent-proxy",
    "kid-control", "device", "time", "date", "manual", "lcd",
    "leds", "mode-button", "power", "reset-button", "usb",
    "console", "login", "screen", "special-login", "serial-terminal",
    "gps", "health", "environment", "voltage", "temperature",
    "log", "wifi", "wave2", "wireguard", "zerotier", "container",
    "app", "iot", "lora", "bluetooth", "key", "keys", "lease",
    "leases", "binding", "bindings", "network", "networks",
    "option", "options", "relay", "snooping", "storm-control",
    "switch", "rule", "rules", "list", "lists", "member",
    "members", "peer", "peers", "connection", "connections",
    "tracking", "service-port", "web-proxy", "cache", "access",
    "direct", "parent-proxy", "security-profiles", "security",
    "wps", "caps-man", "configuration", "registration-table",
    "provisioning", "datapath", "channel", "rates", "scan",
    "interworking", "access-list", "connect-list", "traffic",
    "generator", "sniffer", "ping", "traceroute", "bandwidth-test",
    "e-mail", "fetch", "wol", "netwatch", "sms", "call",
    "profile", "profiles", "secret", "secrets", "identity",
    "policy", "proposal", "mode-config", "keys", "statistics",
    "counters", "monitor", "torch", "check-installation",
    "installed", "update", "check-for-updates", "download",
    "firmware", "settings", "board", "irq", "resources",
    "cpu", "memory", "disk", "store", "file", "files",
    "host", "mdb", "cist", "mstp", "rstp", "stp", "settings",
    "vlan", "port", "bridge", "bonding", "ethernet", "wireless",
}


def _ros_expand_segment(segment: str) -> str:
    """唯一前缀缩写展开为完整菜单/动词段；精确命中或歧义不展开。"""
    seg = segment.lower()
    vocabulary = ROS_VERBS | ROS_MENU_SEGMENTS
    if seg in vocabulary or len(seg) < 3:
        return seg
    matches = [word for word in vocabulary if word.startswith(seg)]
    return matches[0] if len(matches) == 1 else seg


def _ros_verb_candidates(segment: str) -> list[str]:
    """段作为动词缩写的候选完整动词（精确命中返回自身）。

    2 字母缩写（ad/en/se/re/di）与 1 字母段同样有候选：
    RouterOS 接受唯一前缀缩写，歧义缩写按可能展开的最坏
    语义抬级，不依赖真机是否接受（fail-closed）。"""
    seg = segment.lower()
    if seg in ROS_VERBS:
        return [seg]
    if not seg:
        return []
    return [verb for verb in ROS_VERBS if verb.startswith(seg)]


def _ros_menu_candidates(segment: str) -> list[str]:
    """段作为菜单缩写的候选完整菜单段（精确命中返回自身）。"""
    seg = segment.lower()
    if seg in ROS_MENU_SEGMENTS:
        return [seg]
    if not seg:
        return []
    # 1 字母菜单段（/u/add、/i/se/enable、/s/script/add）同样
    # 按可能展开的最坏语义判定，不因过短跳过降为 medium
    return [word for word in ROS_MENU_SEGMENTS
            if word.startswith(seg)]


# ------------------------------------------------------------------ 占位参数
# 模型缺参数时以占位形态提案（【待填:参数名】等），批准/下发前必须
# 拦截，字面量绝不下发。识别口径：占位形态通用覆盖（中文待填的各种
# 括号/冒号、尖括号大写、{{模板}}、TODO/xxx/CHANGE_ME、语义占位名
# 的 ${DIR}/$DIR、零宽字符夹带），但正常命令不误伤——find 的 {}
# 占位符、awk 的 $1 字段、shell 真实变量 ${HOME}/${PATH}、docker
# --format '{{.Server.Version}}'、HTML 小写标签、glob 字符类 [A-Z]
# 都不是待填占位。${USER}/${HOST}/${IP} 等语义占位名按占位报，
# 即便 shell 里同名变量可能存在：审批下发场景宁可让用户确认。
_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad"
_PLACEHOLDER_WORDS = (
    "待填", "待补充", "待填写", "请填写", "请填入", "占位符", "占位",
    "待定", "待确认", "未定")
# ${NAME}/$NAME/%NAME% 的语义占位名（PATH/HOME/PWD 等真实环境变量不在内）
_SHELL_PLACEHOLDER_NAMES = {
    "DIR", "DIRECTORY", "HOST", "IP", "IPADDR", "IP_ADDRESS", "ADDRESS",
    "ADDR", "USER", "USERNAME", "PASSWORD", "PASSWD", "NAME", "TARGET",
    "INTERFACE", "IFACE", "VLAN", "SSID", "SECRET", "TOKEN", "API_KEY",
    "KEY", "IMAGE", "MODEL", "FILE", "FILENAME", "DEVICE", "GATEWAY",
    "NETMASK", "SUBNET", "URL", "DOMAIN", "EMAIL", "PORT", "XXX",
    "TODO", "TBD", "CHANGE_ME", "REPLACE_ME", "FILL_ME", "PLACEHOLDER",
}
_SHELL_PLACEHOLDER_SUFFIXES = (
    "_PASSWORD", "_PASSWD", "_SECRET", "_TOKEN", "_IP", "_HOST",
    "_DIR", "_DIRECTORY", "_NAME", "_USER", "_USERNAME", "_ADDRESS",
    "_INTERFACE", "_IFACE", "_IMAGE", "_MODEL", "_FILE", "_FILENAME",
    "_URL", "_PORT", "_VLAN", "_SSID", "_GATEWAY", "_DEVICE",
    "_TARGET", "_PATH", "_KEY")
_SHELL_PLACEHOLDER_PREFIXES = (
    "CHANGE_ME", "REPLACE_ME", "FILL_ME", "YOUR_", "TODO_", "XXX_",
    "TARGET_", "HOST_", "USER_", "DIR_")
_REAL_ENV_NAMES = {
    "HOME", "PATH", "PWD", "OLDPWD", "SHELL", "LOGNAME", "HOSTNAME",
    "LANG", "LANGUAGE", "TERM", "DISPLAY", "EDITOR", "VISUAL", "PAGER",
    "TMPDIR", "TMP", "TEMP", "TZ", "IFS", "OPTIND", "RANDOM", "SECONDS",
    "LINENO", "UID", "EUID", "PPID", "COLUMNS", "LINES", "HISTFILE",
    "HISTSIZE", "MAIL", "USERPROFILE", "SYSTEMROOT", "WINDIR",
    "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "COMPUTERNAME",
    "CUDA_HOME", "JAVA_HOME", "CARGO_HOME", "RUSTUP_HOME", "GOPATH",
    "GOROOT", "VIRTUAL_ENV", "CONDA_PREFIX", "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH", "PYTHONPATH", "NODE_PATH", "MANPATH",
    "INFOPATH", "PKG_CONFIG_PATH", "CMAKE_PREFIX_PATH",
}
# <>/[]/{{}} 内的语义占位名（小写归一，- 转 _）；path 在此语境是占位，
# 与 ${PATH} 真实变量区分
_BRACKET_PLACEHOLDER_NAMES = {
    "dir", "directory", "path", "host", "hostname", "ip", "ipaddr",
    "ip_address", "address", "addr", "user", "username", "password",
    "passwd", "name", "target", "interface", "iface", "vlan", "ssid",
    "secret", "token", "api_key", "key", "image", "model", "file",
    "filename", "device", "gateway", "netmask", "subnet", "url",
    "domain", "email", "port", "id", "value", "todo", "tbd", "xxx",
    "change_me", "replace_me", "fill_me", "placeholder",
}


def _is_shell_placeholder_name(name: str) -> bool:
    upper = name.upper()
    if upper in _REAL_ENV_NAMES:
        return False
    if upper in _SHELL_PLACEHOLDER_NAMES:
        return True
    if upper.startswith(_SHELL_PLACEHOLDER_PREFIXES):
        return True
    if upper.endswith(_SHELL_PLACEHOLDER_SUFFIXES):
        return True
    parts = upper.split("_")
    return any(part in ("TODO", "XXX", "TBD", "PLACEHOLDER")
               for part in parts)


def _is_bracket_placeholder_name(inner: str) -> bool:
    norm = inner.strip().lower().replace("-", "_")
    if norm in _BRACKET_PLACEHOLDER_NAMES:
        return True
    if norm.startswith(("your_", "my_", "example_", "target_",
                        "host_", "user_", "change_me", "replace_me",
                        "fill_me", "todo", "xxx")):
        return True
    return any(part in ("todo", "xxx", "tbd", "placeholder")
               for part in norm.split("_"))


def _placeholder_spans(text: str) -> list[tuple[int, int]]:
    """占位片段在原文中的 (起, 止) 跨度；零宽字符夹带同样识别，
    跨度含夹带的零宽字符。重叠形态只报最外层一处。"""
    raw = str(text or "")
    if not raw:
        return []
    # 去零宽字符做归一匹配，保留归一下标 -> 原文下标映射
    norm_chars, index_map = [], []
    for idx, ch in enumerate(raw):
        if ch in _ZERO_WIDTH:
            continue
        # 全角 ASCII 归一（ＸＸＸ/ＴＯＤＯ/＜ＤＩＲ＞ 同半角判定）
        if "\uff01" <= ch <= "\uff5e":
            ch = chr(ord(ch) - 0xFEE0)
        elif ch == "\u3000":
            ch = " "
        norm_chars.append(ch)
        index_map.append(idx)
    norm = "".join(norm_chars)
    spans: list[tuple[int, int]] = []

    def add(match):
        spans.append((match.start(), match.end()))

    words = "|".join(_PLACEHOLDER_WORDS)
    # 中文待填的各种括号/冒号形态：【待填:…】【待填：x】【待填:】
    # [待填] <待填> （待填） 【待补充…】等，及裸「待填/占位符」
    for m in re.finditer(
            r"[【\[<（(][^】\]>）)]*(?:"
            + words + r")[^】\]>）)]*[】\]>）)]", norm):
        add(m)
    for m in re.finditer(words, norm):
        add(m)
    # {{dir}} / {{ target_ip }} 模板占位；{{.Server.Version}} 等
    # Go 模板字段引用（点开头/含点路径/函数调用）不是待填占位
    for m in re.finditer(r"\{\{\s*([^}]*)\s*\}\}", norm):
        inner = m.group(1).strip()
        if inner and not inner.startswith(".") and re.fullmatch(
                r"[A-Za-z_\u4e00-\u9fff][A-Za-z0-9_\-\u4e00-\u9fff]*",
                inner):
            add(m)
        elif inner and re.search(
                r"(?i)\b(todo|tbd|xxx|change[_\- ]?me|"
                r"replace[_\- ]?me|fill[_\- ]?me)\b", inner):
            add(m)
    # <DIR> 类尖括号大写占位与语义名；<div> 等小写标签不报
    for m in re.finditer(r"<([A-Za-z][A-Za-z0-9_\-]{0,63})>", norm):
        inner = m.group(1)
        if re.fullmatch(r"[A-Z][A-Z0-9_\-]*", inner) and len(inner) >= 2:
            add(m)
        elif _is_bracket_placeholder_name(inner):
            add(m)
    # [DIR]/[target-ip] 语义名方括号占位；[A-Z] glob 字符类不报
    for m in re.finditer(r"\[([A-Za-z][A-Za-z0-9_\-]{0,63})\]", norm):
        if _is_bracket_placeholder_name(m.group(1)):
            add(m)
    # 【DIR】中文括号语义名
    for m in re.finditer(r"【([A-Za-z][A-Za-z0-9_\-]{0,63})】", norm):
        if _is_bracket_placeholder_name(m.group(1)) or re.fullmatch(
                r"[A-Z][A-Z0-9_\-]*", m.group(1)):
            add(m)
    # ${DIR} / $DIR / %DIR% 语义占位名；${HOME}/${PATH} 真实变量不报，
    # awk 的 $1 字段、find 的 {} 不在此列
    for m in re.finditer(
            r"\$\{[!#]?([A-Za-z_][A-Za-z0-9_]*)[^}]*\}", norm):
        if _is_shell_placeholder_name(m.group(1)):
            add(m)
    for m in re.finditer(r"\$([A-Za-z_][A-Za-z0-9_]*)", norm):
        if _is_shell_placeholder_name(m.group(1)):
            add(m)
    for m in re.finditer(r"%([A-Za-z_][A-Za-z0-9_]*)%", norm):
        if _is_shell_placeholder_name(m.group(1)):
            add(m)
    # TODO/TBD/FIXME、xxx、x.x.x.x、CHANGE_ME 类裸标记
    for m in re.finditer(r"(?i)\b(?:todo|tbd|fixme)\b", norm):
        add(m)
    for m in re.finditer(r"(?i)\bx{3,}(?:[-_.]x{2,})*\b", norm):
        add(m)
    for m in re.finditer(r"(?i)\bx\.x\.x\.x\b", norm):
        add(m)
    for m in re.finditer(
            r"(?i)\b(?:change[_\-]?me|replace[_\-]?me|fill[_\-]?me|"
            r"your[_\-](?:xxx|todo|token|password|host|ip|name|key|"
            r"secret|dir|path|user)(?:[_\-][a-z]+)*)\b", norm):
        add(m)
    # __DIR__/__VLAN__ 双下划线占位（大写或语义名；__name__ 等
    # Python dunder 小写名不误报）
    for m in re.finditer(r"__([A-Za-z][A-Za-z0-9_]*)__", norm):
        inner = m.group(1)
        if inner.lower() in ("name", "file", "main", "init", "doc",
                             "package", "spec", "loader", "builtins",
                             "all", "version", "author", "license"):
            continue
        if inner.upper() == inner and len(inner) >= 2 or \
                _is_bracket_placeholder_name(inner):
            add(m)
    # 【IP地址】/【接口名】等中文语义占位
    for m in re.finditer(
            r"[【\[<（(](?:IP地址|接口名|用户名|密码|主机名|设备名|"
            r"目标地址|网关地址|子网掩码|端口号|模型名|镜像名|目录|"
            r"文件名)[】\]>）)]", norm):
        add(m)
    if not spans:
        return []
    # 重叠去重：同起点取最长，嵌套形态只报外层
    spans.sort(key=lambda span: (span[0], -(span[1] - span[0])))
    kept: list[tuple[int, int]] = []
    for start, end in spans:
        if kept and start < kept[-1][1]:
            continue
        kept.append((start, end))
    # 归一跨度映射回原文跨度（含夹带零宽字符）
    return [(index_map[start], index_map[end - 1] + 1)
            for start, end in kept if end > start]


def find_placeholders(text) -> list[str]:
    """找出文本中的待填占位片段原文列表（无占位返回空列表）。

    覆盖【待填:…】全角冒号/空值、<DIR>、{{dir}}、TODO、xxx/XXX、
    零宽夹带、${DIR}、CHANGE_ME、<待填>、[待填] 等形态；
    find 的 {}、awk 的 $1、${HOME} 真实变量不误报。
    """
    raw = str(text or "")
    return [raw[start:end] for start, end in _placeholder_spans(raw)]


def scan_placeholders(obj) -> list[str]:
    """递归扫描 dict（含键）/list/tuple/set/str 中的待填占位片段。

    审批/下发前对提案结构整体扫描用；非字符串标量忽略，循环引用
    不无限递归。"""
    found: list[str] = []
    seen: set[int] = set()

    def walk(value):
        if isinstance(value, str):
            found.extend(find_placeholders(value))
            return
        if isinstance(value, dict):
            if id(value) in seen:
                return
            seen.add(id(value))
            for key, item in value.items():
                walk(key)
                walk(item)
            return
        if isinstance(value, (list, tuple, set, frozenset)):
            if id(value) in seen:
                return
            seen.add(id(value))
            for item in value:
                walk(item)

    walk(obj)
    return found


# ------------------------------------------------------------------ 风险分级
# 分级表（与 docs/ARCHITECTURE.md 同步）：
#   catastrophic 灾难级：硬拦截不建单。格式化存储、恢复出厂、删除启动
#     配置/系统文件、清空保存配置、初始化设备——不可逆且无审批价值。
#   high 高风险：走审批 + 批准二次确认。重启设备、删/擦普通文件、覆盖
#     启动配置、删除路由协议进程、关远程管理（可能锁死自己）、命令拼接/
#     重定向等语法风险。
#   medium 中风险：走审批。接口地址/开关、VLAN、路由、ACL、端口配置等
#     常规变更，可能影响业务但可回退。
#   low 低风险：走审批（只读不建单）。描述、sysname、LLDP 开启、保存
#     配置、视图导航等影响面小的变更。
# 只检查命令段首，不把管道过滤 pattern / 注释 / 参数值中的普通词
# （例如 | include shutdown、description delete-uplink）误判为命令。
RISK_LEVELS = ("low", "medium", "high", "catastrophic")
RISK_LABELS = {"low": "低风险", "medium": "中风险", "high": "高风险",
               "catastrophic": "灾难级（硬拦截）", "none": "只读"}
_RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "catastrophic": 4}

_CATASTROPHIC = [
    (r"format\b", "format（格式化存储，数据不可恢复）"),
    (r"factory[-\s]reset\b", "factory-reset（恢复出厂）"),
    (r"reset\s+saved-configuration\b", "reset saved-configuration（清空保存配置）"),
    (r"reset\s+factory", "reset factory（恢复出厂）"),
    (r"write\s+erase\b", "write erase（擦除启动配置）"),
    (r"erase\s+(startup-config|nvram|flash:?\s*$|slot\d+/flash:?\s*$)",
     "erase（擦除启动配置/整个存储）"),
    (r"(delete|erase)\s+\S*(startup-config|startup\.cfg|vrpcfg|saved-configuration)",
     "删除启动/保存配置文件"),
    (r"(delete|erase)\s+\S*\.(cc|bin|img|pkg)\b",
     "删除系统镜像文件"),
    (r"clear\s+configuration\b", "clear configuration（清空配置）"),
    (r"initialize\b", "initialize（初始化设备）"),
]
_CATASTROPHIC_RE = [(re.compile(r"^\s*(?:undo\s+|no\s+)?" + pat, re.I), label)
                    for pat, label in _CATASTROPHIC]

_HIGH_RISK = [
    (r"(reload|reboot|restart)\b", "重启设备，业务会中断直至重启完成"),
    (r"(delete|erase)\b", "删除/擦除文件，删错可能影响启动或回滚"),
    (r"copy\s+\S+\s+(startup-config|startup\.cfg|vrpcfg)",
     "覆盖启动配置，重启后按新配置生效"),
    (r"startup\s+saved-configuration\b", "指定下次启动配置"),
    (r"boot-loader\b", "修改启动镜像/BootLoader"),
    (r"(undo|no)\s+(ospf|bgp|isis|rip)\b", "删除路由协议进程，可能大面积断路"),
    (r"(undo|no)\s+(ssh|stelnet|telnet)\s+server\b",
     "关闭远程管理服务，可能把自己锁在设备外"),
    (r"reset\s+(boot-loader|factory)", "重置启动相关配置"),
]
_HIGH_RISK_RE = [(re.compile(r"^\s*" + pat, re.I), label)
                 for pat, label in _HIGH_RISK]

_LOW_RISK_PREFIXES = (
    "description", "alias ", "sysname", "hostname", "lldp enable",
    "lldp run", "cdp run", "save", "write memory", "write",
    "info-center", "clock timezone", "banner", "header",
    "system-view", "sys", "configure terminal", "conf t", "configure",
    "quit", "exit", "return", "end", "enable", "super", "commit",
    "screen-length", "terminal ", "history-command", "idle-timeout",
    "exec-timeout", "logging synchronous", "port-group", "interface ",
)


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

# 纯导航命令只改变会话所在视图、不改配置。v2.3.1 真机原案：port-group
# 里 quit 后设备落在接口视图，尾行 return 被严格视图预检拒绝，整单被
# 判失败（配置其实已生效）。纯导航豁免严格视图预检，且不决定整单成败。
PURE_NAVIGATION_COMMANDS = {
    "return", "end", "quit", "exit",
    "system-view", "sys", "configure terminal", "conf t", "configure",
    "config terminal", "enable", "super",
}


def is_pure_navigation(command: str | None) -> bool:
    text = str(command or "").strip().lower()
    if text in PURE_NAVIGATION_COMMANDS:
        return True
    # RouterOS 菜单导航行（/interface/bridge/port、..、/）只切换菜单
    # 上下文、不改配置，与 system-view 同口径。
    if text in ("/", ".."):
        return True
    parsed = parse_ros_command(text, "mikrotik")
    return bool(parsed and parsed["menu_only"])


def navigation_should_skip(command: str | None, actual_kind: str | None) -> bool:
    """纯导航在当前实际视图下是否无需发送（发送反而可能登出/报错）。

    - return/end：已在用户/特权视图跳过；其余任意配置视图直接发送
      （VRP/IOS 均合法，不看序列预期的落点视图）；
    - quit/exit：已在用户/特权视图跳过（华为用户视图 quit 会登出）；
      系统/子视图按实际提示符发送；
    - system-view/configure terminal：已在系统视图跳过；
    - enable/super：已在特权视图跳过。
    实际视图 unknown 时不跳过，按原命令发送并以回显判定。
    """
    low = str(command or "").strip().lower()
    actual = str(actual_kind or "unknown")
    if low in ("return", "end", "quit", "exit"):
        return actual in ("user", "privileged")
    if low in ("system-view", "sys", "configure terminal", "conf t",
               "configure", "config terminal"):
        return actual == "system"
    if low in ("enable", "super"):
        return actual == "privileged"
    return False


# ------------------------------------------------------------------ 超时分级
# v1.8 统一 SSH/Console 两通道口径（此前散落在两处且不一致）：
#   完整配置 180s：高于方案的 120s——9600 波特率下完整配置可达上百 KB，
#     保留真机经验值；保存类（save/write/copy running-config）120s；
#   大输出类 120s：接口详情/路由表/MAC/ARP/光模块诊断/LLDP 等；
#   日志类 90s：logbuffer/logging；tracert/traceroute 90s；
#   ping 按计数：clamp(15+3*count, 45, 300)，默认 5 个包即方案的 45s
#     （此前 SSH 固定 120s，默认 ping 白等近两分钟，故下调；大计数自动放大）；
#   其他命令用调用方 base（默认 60s）。分级只放大不缩小（ping 除外，
#   其时长由计数决定）。


def _ping_count(command: str) -> int:
    """解析 ping 包数：-c/-n/count/repeat 后跟数字，默认 5。"""
    match = re.search(r"(?:-c|-n|count|repeat)\s*=?\s*(\d+)", command, re.I)
    if match:
        return min(max(int(match.group(1)), 1), 1000)
    return 5


def command_timeout(command: str | None, base: float = 60.0) -> float:
    """按命令类型返回读超时秒数（SSH/Console 共用）。"""
    cmd = str(command or "").strip()
    low = cmd.lower()
    base = float(base or 60.0)
    if re.match(r"/?ping\b", low):
        return float(min(max(15 + 3 * _ping_count(low), 45), 300))
    if re.match(r"(tracert|traceroute)\b", low) \
            or re.match(r"/tool/traceroute\b", low):
        return max(base, 90.0)
    # RouterOS：/export 等价完整配置；/log/print 等价日志；print stats/detail 大输出
    if re.match(r"/export\b", low):
        return max(base, 180.0)
    if re.match(r"/log/print\b", low):
        return max(base, 90.0)
    if re.match(r"/\S+/print\s+(stats|detail)\b", low):
        return max(base, 120.0)
    if re.match(r"(save|write)\b", low) \
            or re.match(r"copy\s+running-config\b", low):
        return max(base, 120.0)
    if re.search(r"(current-configuration|running-config|startup-config)",
                 low):
        return max(base, 180.0)
    if re.search(r"\blogbuffer\b", low) \
            or re.match(r"(display|show)\b.*\blogging\b", low):
        return max(base, 90.0)
    if re.match(r"(display|show)\b", low):
        # 接口简表输出小，不放大；接口详情/路由/MAC/ARP 等大输出放大
        if re.search(r"\binterface\b", low) \
                and not re.search(r"\b(brief|status|description)\b", low):
            return max(base, 120.0)
        if re.search(r"(routing-table|\bip\s+route\b|mac-address"
                     r"|\barp\b|transceiver|lldp|spanning-tree|\bstp\b"
                     r"|dhcp)", low):
            return max(base, 120.0)
    return base


def normalize_vendor(vendor: str | None) -> str:
    vendor = str(vendor or "unknown").strip().lower()
    if vendor in ("routeros", "ros", "mikrotik-routeros"):
        vendor = "mikrotik"
    return vendor if vendor in CN_VENDORS | IOS_VENDORS | MIKROTIK_VENDORS \
        else "unknown"


def syntax_family(vendor: str | None, commands: list[str] | None = None) -> str:
    """返回 cn（华为/华三）/ ios（锐捷/思科）/ mikrotik（RouterOS）语法族。

    未知厂商时按命令形态识别：以 / 开头的路径式命令（如
    /interface/bridge/port/print）是 RouterOS 独有形态，判 mikrotik；
    其余维持原 cn 兜底，不回归。
    """
    vendor = normalize_vendor(vendor)
    if vendor in MIKROTIK_VENDORS:
        return "mikrotik"
    if vendor in IOS_VENDORS:
        return "ios"
    if vendor in CN_VENDORS:
        return "cn"
    text = "\n".join(commands or []).lower()
    if re.search(r"(?m)^\s*/[a-z][a-z0-9-]*(/[a-z][a-z0-9-]*)+", text) \
            or re.search(r"(?m)^\s*/(export|ping|quit)\b", text) \
            or re.search(
                r"(?m)^\s*/(interface|ip|ipv6|system|user|tool|file|"
                r"log|container|certificate|ppp|queue|routing|snmp|"
                r"radius|disk|store|caps-man|mpls)\b", text) \
            or (re.search(r"(?m)^\s*(interface|bridge|service|"
                          r"script|user|system|ip)\s*$", text)
                and re.search(
                    r"(?m)^\s*(add|set|enable|disable|remove|print)"
                    r"\s+\S+=", text)):
        # 嵌套菜单相对行序列（/ip + service + enable telnet、
        # user + add name=...）同样是 RouterOS 独有形态，
        # 未知厂商时不得落到 cn 口径降级。
        return "mikrotik"
    if re.search(r"(?m)^\s*(configure terminal|conf t|show |hostname |"
                 r"router (ospf|bgp)|line (vty|console)|switchport)\b", text):
        return "ios"
    return "cn"


# ------------------------------------------------------------------ RouterOS
# RouterOS 无视图层级：路径式命令自带菜单上下文，两种写法等价：
#   /interface/bridge/port/print      （斜杠分隔）
#   /interface bridge port print      （空格分隔，/export 输出即此形态）
# 导出配置是「菜单行 + 相对 add/set 行」两段式，相对行只有在
# mikrotik 厂商上下文才按 RouterOS 动词判定（裸 set 在 IOS 上是
# policy-map 语法，不能误判）。绝对路径命令在未知厂商时也可识别
# （形态独有）；厂商明确是华为/思科等时不按 RouterOS 放行只读，
# 避免错厂商命令直达真机。

def _ros_applicable(command: str, vendor: str | None) -> bool:
    """该命令是否按 RouterOS 口径判定。"""
    vendor = normalize_vendor(vendor)
    if vendor in MIKROTIK_VENDORS:
        return True
    if vendor != "unknown":
        return False
    return str(command or "").strip().startswith("/")


def _ros_tokens(command: str) -> list[str]:
    return re.findall(r'"[^"]*"|\[[^\]]*\]|\S+', str(command or "").strip())


def parse_ros_command(command: str, vendor: str | None = None) -> dict | None:
    """解析 RouterOS 命令为 {path, verb, args, menu_only, absolute}。

    path 为菜单段列表（如 [interface, bridge, port]），verb 为末段
    动词（print/set/add/...，菜单行无动词时为 ""），args 为动词后
    参数原文。无法按 RouterOS 形态解析返回 None。
    """
    cmd = str(command or "").strip()
    if not cmd or not _ros_applicable(cmd, vendor):
        return None
    if cmd == "/" or re.fullmatch(r"(?:\.\./)*\.\.", cmd):
        return {"path": [], "verb": "", "args": "", "menu_only": True,
                "absolute": cmd == "/", "nav": cmd}
    if cmd.startswith(":") or cmd.startswith("{"):
        return {"path": [], "verb": "script", "args": cmd,
                "menu_only": False, "absolute": False, "nav": ""}
    tokens = _ros_tokens(cmd)
    if not tokens:
        return None
    absolute = tokens[0].startswith("/")
    segments: list[str] = []
    idx = 0
    verb = ""
    verb_candidates: list[str] = []

    def append_segment(raw: str) -> None:
        # .. 回退一段：相对路径里与前段相消，消不掉的保留标记
        # 交序列上下文解析；绝对路径在根目录回退仍是根。
        if raw == ".":
            return
        if raw == "..":
            if segments and segments[-1] != "..":
                segments.pop()
            elif not absolute:
                segments.append("..")
            return
        segments.append(_ros_expand_segment(raw))

    def verb_abbrev_at(pos: int) -> list[str]:
        """pos 处 token 作为动词缩写的候选（带参数才成立）。

        ad name=x / en telnet / se bridge1 mtu= / re admin /
        di ssh 的首词是动词缩写；se en telnet 的 se 后跟动词
        缩写 en，是菜单段缩写（service）不是 set。精确菜单段
        （bridge/script/ssh）不当动词缩写。"""
        if pos >= len(tokens):
            return []
        low = tokens[pos].lower()
        if low in ROS_MENU_SEGMENTS or low in ROS_VERBS:
            return []
        if not re.fullmatch(r"[a-z][a-z-]*", low):
            return []
        candidates = _ros_verb_candidates(low)
        if not candidates or pos + 1 >= len(tokens):
            return []
        nxt = tokens[pos + 1].lower()
        if _ros_expand_segment(nxt) in ROS_VERBS:
            return []
        if verb_abbrev_at(pos + 1):
            return []
        return candidates

    if absolute or "/" in tokens[0]:
        # 斜杠路径（绝对 /user/add、相对 user/add、../user/add）
        for raw in tokens[0].split("/"):
            if raw:
                append_segment(raw.lower())
        idx = 1
    # 动词已在首段路径末尾（如 /user/remove admin、/user/dis admin）：
    # 其后全是参数，admin/ssh/where 等纯字母参数不能再吞成菜单段。
    if segments and segments[-1] in ROS_VERBS:
        verb = segments.pop()
        return {"path": segments, "verb": verb,
                "args": " ".join(tokens[idx:]),
                "menu_only": False, "absolute": absolute, "nav": ""}
    if segments and idx < len(tokens):
        last = segments[-1]
        candidates = _ros_verb_candidates(last) \
            if last not in ROS_MENU_SEGMENTS else []
        if candidates:
            segments.pop()
            verb_candidates = candidates
            verb = candidates[0] if len(candidates) == 1 else last
            return {"path": segments, "verb": verb,
                    "verb_candidates": verb_candidates,
                    "args": " ".join(tokens[idx:]),
                    "menu_only": False, "absolute": absolute,
                    "nav": ""}
    # 消费后续纯词 token 作为菜单段，直到命中动词或参数形态
    while idx < len(tokens):
        token = tokens[idx]
        low = token.lower()
        if low == "..":
            append_segment("..")
            idx += 1
            continue
        expanded = _ros_expand_segment(low)
        if expanded in ROS_VERBS:
            verb = expanded
            idx += 1
            break
        candidates = verb_abbrev_at(idx)
        if candidates:
            verb_candidates = candidates
            verb = candidates[0] if len(candidates) == 1 else low
            idx += 1
            break
        if re.fullmatch(r"[a-z][a-z-]*", low):
            # 菜单段为纯字母/连字符；ether1/qsfp28-1-1 等带数字的
            # 目标名是参数，不能吞成菜单段（否则动词判定错位）。
            # 缩写段归一（inter->interface、prin->print 已在上方判动词）。
            append_segment(low)
            idx += 1
            continue
        break
    if not verb and segments and segments[-1] in ROS_VERBS:
        verb = segments.pop()
    args = " ".join(tokens[idx:])
    if not verb and not args:
        # 菜单导航行：绝对路径，或相对逐段进入（bridge、service、
        # user、interface bridge、菜单缩写 se/br）。相对段必须
        # 是已知菜单段或菜单缩写候选，未知裸词不猜成导航。
        if absolute:
            menu_only = True
        else:
            menu_only = bool(segments) and all(
                seg == ".." or seg in ROS_MENU_SEGMENTS
                or _ros_menu_candidates(seg) for seg in segments)
            if not segments and "/" in tokens[0]:
                menu_only = True  # user/.. 等回退到当前菜单
        if menu_only:
            return {"path": segments, "verb": "", "args": "",
                    "menu_only": True, "absolute": absolute,
                    "nav": ""}
        return None
    if not absolute and not verb:
        return None
    result = {"path": segments, "verb": verb, "args": args,
              "menu_only": False, "absolute": absolute, "nav": ""}
    if verb_candidates:
        result["verb_candidates"] = verb_candidates
    return result

def _ros_strip_quoted(command: str) -> str:
    """去掉引号内文本，避免 comment="reboot" 等参数值误触发分级。"""
    return re.sub(r'"[^"]*"', '""', str(command or ""))


def _ros_embedded_verbs(command: str) -> list[str]:
    """[...] 子命令中的动词（如 [find ...] 只读、[/system/reboot] 变更）。"""
    verbs = []
    for inner in re.findall(r"\[([^\]]*)\]", _ros_strip_quoted(command)):
        parsed = parse_ros_command(inner.strip(), "mikrotik")
        if parsed and parsed["verb"]:
            verbs.append(parsed["verb"])
    return verbs


def _ros_mask_quoted(command: str) -> tuple[str, bool]:
    """等长掩码双引号内文本（感知 \\" 转义），返回 (掩码文本, 引号未闭合)。

    引号内的 [:execute]、[find]、file= 只是参数值/匹配文本，
    不能触发子表达式判定；掩码保留长度与引号本身，位置不漂移。
    """
    chars = list(str(command or ""))
    in_quote = False
    i = 0
    while i < len(chars):
        ch = chars[i]
        if in_quote:
            if ch == "\\" and i + 1 < len(chars):
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if ch == '"':
                in_quote = False
            else:
                chars[i] = " "
        elif ch == '"':
            in_quote = True
        i += 1
    return "".join(chars), in_quote


def _ros_file_write(masked: str) -> bool:
    """file 参数写文件判定：file=x / file = x / file= "x" 等空格形态通用。

    只认参数位 file（行首或空白/[/{/;/（ 之后），profile=、
    file-name=、name=file=x 等值内文本不触发；引号内已掩码。
    参数名缩写 fil=/fi=/f= 同样按 file 写文件 fail-closed，
    不因参数名过短跳过（/export fi=out、/interface/print
    fi=out.txt 不得只读直达）。
    """
    return bool(re.search(
        r"(?i)(?:^|[\s\[\{\(;])(?:file|fil|fi|f)\s*=", masked))


def _ros_param_abbrev(args_masked: str, full: str,
                      min_len: int = 1) -> bool:
    """参数区是否含 full 的缩写形态（裸词或 name= 参数名）。

    det/cont/fol/show-sens/inter= 这类缩写按完整参数的最坏
    语义判定，不依赖真机是否接受缩写；短参数名同样不跳过
    ——in=/i= 可能是 interval（挂死）、fi=/f= 可能是 file
    （写文件）、裸 d 可能是 detail、show/s 可能是
    show-sensitive（泄密），歧义按最坏语义判 change 走审批，
    与 fail-closed 口径一致。精确形态也算命中。裸词只认
    完整 token（where 值、name= 值不算），参数名只认
    = 前的名称位。正常巡检的完整参数（stats/where/
    count-only/detail 于非 file 菜单）不命中敏感/挂死表，
    不误伤。"""
    for token in re.split(r"[\s\[\](),;]+", args_masked.lower()):
        if not token:
            continue
        name = token.split("=", 1)[0] if "=" in token else token
        if len(name) >= min_len and full.startswith(name) \
                and re.fullmatch(r"[a-z][a-z-]*", name):
            return True
    return False


def _ros_bracket_spans(masked: str) -> tuple[list[tuple[int, int, int]], bool]:
    """引号感知地解析 [...] 区间，返回 ([(起, 止, 深度)], 是否不配平)。"""
    spans: list[tuple[int, int, int]] = []
    stack: list[int] = []
    unbalanced = False
    for idx, ch in enumerate(masked):
        if ch == "[":
            stack.append(idx)
        elif ch == "]":
            if stack:
                spans.append((stack.pop(), idx, len(stack) + 1))
            else:
                unbalanced = True
    if stack:
        unbalanced = True
    spans.sort()
    return spans, unbalanced


def _ros_subexpression_issue(command: str) -> tuple[str, str] | None:
    """RouterOS 子表达式风险：返回最重一项 (level, 说明)，无问题返回 None。

    通用规则（不逐字符串枚举）：解析引号外的 [...] 子表达式
    （引号感知、嵌套深度），只允许 find/get/print 只读子查询；
    脚本冒号命令（:execute/:set/:put/:global 等任意 :词）与脚本块
    { ... } 为 high，[...] 内变更/未知/动作动词为 high，其余
    只读动词作子查询、嵌套括号、括号/引号不配平、空/非动词子
    表达式与 file = 写文件参数至少 medium。调用方只传管道前段，
    管道过滤 pattern 是匹配文本不算子表达式。
    """
    masked, unterminated = _ros_mask_quoted(command)
    issues: list[tuple[str, str]] = []
    # 脚本冒号命令：冒号须在命令位（行首/空白/[/{/（/;/运算符后），
    # IPv6（2001:db8::1）、MAC、时间里的冒号前是字母数字，不触发。
    script = re.search(
        r"(?:^|[\s\[\{\(\;=&!<>\,\|/\"\'~\.\]\)\}]):([a-z][a-z0-9-]*)",
        masked, re.I)
    if script:
        issues.append(("high", f"含 RouterOS 脚本命令 :{script.group(1).lower()}，"
                               "脚本可批量改配置，不按只读直达，将走审批。"))
    if "{" in masked or "}" in masked:
        issues.append(("high", "含 RouterOS 脚本块 { ... }，脚本可批量改配置，"
                               "不按只读直达，将走审批。"))
    spans, unbalanced = _ros_bracket_spans(masked)
    if unbalanced:
        issues.append(("medium", "[...] 子表达式括号不配平，无法确认只读，"
                                 "不按只读直达，将走审批。"))
    if any(depth > 1 for _start, _end, depth in spans):
        issues.append(("medium", "[...] 子表达式含嵌套括号，无法确认只读，"
                                 "不按只读直达，将走审批。"))
    for start, end, _depth in spans:
        # 直接内容：把嵌套子区间挖空，逐层各判各的动词
        direct = list(masked[start + 1:end])
        has_child = False
        for child_start, child_end, _child_depth in spans:
            if start < child_start and child_end < end:
                has_child = True
                for pos in range(child_start - start - 1,
                                 child_end - start):
                    direct[pos] = " "
        content = "".join(direct).strip()
        if not content:
            if not has_child:
                issues.append(("medium", "[] 子表达式为空，无法确认只读，"
                                         "不按只读直达，将走审批。"))
            continue
        if content[0] in ":{":  # 脚本类已在上面按 high 记录
            continue
        parsed = parse_ros_command(content, "mikrotik")
        verb = parsed["verb"] if parsed else ""
        if verb in ROS_SUBQUERY_READONLY_VERBS:
            continue
        if verb in ROS_CHANGE_VERBS or verb == "script":
            issues.append(("high", f"命令的 [...] 子命令含变更动词 {verb}，"
                                   "不按只读直达，将走审批。"))
        elif verb in ROS_READONLY_VERBS:
            issues.append(("medium",
                           f"[...] 子查询动词 {verb} 不在只读子查询白名单"
                           "（find/get/print）内，无法确认只读，"
                           "不按只读直达，将走审批。"))
        else:
            # 无已知动词：路径末段或首词即动作/未知动词
            # （flush/send/sign/undo/info/ssh/frobnicate 等）
            if parsed and parsed["path"]:
                word = parsed["path"][-1]
            else:
                word = content.split()[0].strip("/").split("/")[-1]
            if re.fullmatch(r"[a-z][a-z0-9-]*", word.lower()):
                issues.append(("high",
                               f"[...] 子命令动词 {word.lower()} 未知或为"
                               "变更/动作动词（只允许 find/get/print "
                               "只读子查询），不按只读直达，将走审批。"))
            else:
                issues.append(("medium",
                               "[...] 子表达式无法确认是只读子查询"
                               "（只允许 find/get/print），"
                               "不按只读直达，将走审批。"))
    if _ros_file_write(masked):
        issues.append(("medium", "带 file = 参数会把输出写入设备文件"
                                 "（空格/引号形态同样），不按只读直达，"
                                 "将走审批。"))
    if unterminated:
        issues.append(("medium", "引号未闭合，无法确认命令边界，"
                                 "不按只读直达，将走审批。"))
    if not issues:
        return None
    return max(issues, key=lambda item: _RISK_ORDER[item[0]])


def _ros_catastrophic_label(command: str, vendor: str | None = None) -> str | None:
    """RouterOS 灾难级：恢复出厂/格式化存储，硬拦截（与现有口径一致）。"""
    if not _ros_applicable(command, vendor):
        return None
    text = _ros_strip_quoted(command).lower()
    # 缩写与完整写法同级：reset-config/reset-co、format-d/format
    # 都是唯一/歧义前缀缩写，设备端会展开执行，不能降为菜单 low。
    # reset-counters 及其缩写（reset-coun…）不是 reset-configuration
    # 的前缀，不误伤；裸 reset 在 /system 菜单下唯一指向恢复出厂。
    for token in re.split(r"[/\s\[\]{}();=]+", text):
        token = token.strip("\"'")
        if not token:
            continue
        if token.startswith("reset-") and \
                "reset-configuration".startswith(token):
            return "reset-configuration（恢复出厂，全部配置清空）"
        if token == "format" or (token.startswith("format-") and
                                  "format-drive".startswith(token)):
            return "format-drive（格式化存储，数据不可恢复）"
    if re.search(r"(?:^|/)system/reset(?:\s|$|\])", text):
        return "reset-configuration（恢复出厂，全部配置清空）"
    return None


def _split_joined(command: str, ros: bool = False) -> list[str]:
    """按引号外的拼接符拆行；RouterOS 只认分号（&&/|| 为逻辑符）。"""
    parts, buf, quote = [], [], ""
    i = 0
    text = str(command or "")
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == ";" or (not ros and text[i:i + 2] in ("&&", "||")):
            parts.append("".join(buf).strip())
            buf = []
            i += 1 if ch == ";" else 2
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return [p for p in parts if p]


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


# ------------------------------------------------------------------ 接口范围
# v2.1 批量语义：用户说「GE0/0/1~GE0/0/24 划到 VLAN100」时，目标是
# 一个范围，序列里逐个出现单个接口是完全正常的包含关系，绝不能判
# 「不一致」拦截。目标接口支持单口 / 范围（~、to、-）/ 列表（逗号）。

_IFACE_NAME_RE = re.compile(r"^([A-Za-z][A-Za-z\-]*?)(\d+(?:/\d+){0,3})$")
_IFACE_ALIASES = {
    "ge": "gigabitethernet", "gigabitethernet": "gigabitethernet",
    "xge": "xgigabitethernet", "xgigabitethernet": "xgigabitethernet",
    "10ge": "xgigabitethernet", "fe": "fastethernet",
    "fastethernet": "fastethernet", "eth": "ethernet",
    "ethernet": "ethernet", "vlanif": "vlanif", "vlan": "vlanif",
}


def _iface_parts(name: str) -> tuple[str, list[int]] | None:
    match = _IFACE_NAME_RE.match(str(name or "").strip())
    if not match:
        return None
    prefix, numbers = match.group(1), match.group(2)
    return prefix, [int(n) for n in numbers.split("/")]


def _iface_key(name: str) -> tuple[str, tuple[int, ...]] | None:
    parts = _iface_parts(name)
    if not parts:
        return None
    prefix, numbers = parts
    return _IFACE_ALIASES.get(prefix.lower(), prefix.lower()), tuple(numbers)


def _expand_iface_range(first: str, last: str) -> list[str] | None:
    """展开同前缀接口范围（仅末段编号递增）；不合法返回 None。"""
    a, b = _iface_parts(first), _iface_parts(last)
    if not a or not b:
        return None
    (prefix_a, nums_a), (prefix_b, nums_b) = a, b
    if _IFACE_ALIASES.get(prefix_a.lower(), prefix_a.lower()) != \
            _IFACE_ALIASES.get(prefix_b.lower(), prefix_b.lower()):
        return None
    if len(nums_a) != len(nums_b) or nums_a[:-1] != nums_b[:-1]:
        return None
    if nums_b[-1] < nums_a[-1] or nums_b[-1] - nums_a[-1] > 511:
        return None
    head = "/".join(str(n) for n in nums_a[:-1])
    return [prefix_a + (f"{head}/{n}" if head else str(n))
            for n in range(nums_a[-1], nums_b[-1] + 1)]


def parse_interface_target(text: str | None) -> dict | None:
    """解析目标接口：单口 / 范围 / 列表。

    支持 GigabitEthernet0/0/1、GigabitEthernet0/0/1~GigabitEthernet0/0/24、
    GigabitEthernet0/0/1~24、GigabitEthernet0/0/1 to GigabitEthernet0/0/24、
    GigabitEthernet0/0/1-24、逗号分隔列表（可含范围）。
    返回 {kind, label, interfaces, count, first, last}；无法解析返回 None。
    """
    raw = str(text or "").strip().strip(",;；、")
    if not raw:
        return None
    # 列表：逗号/顿号/分号分隔（接口名本身不含这些符号）
    if re.search(r"[,;；、]", raw):
        interfaces: list[str] = []
        labels = []
        for part in re.split(r"[,;；、]\s*", raw):
            parsed = parse_interface_target(part)
            if not parsed:
                return None
            interfaces.extend(parsed["interfaces"])
            labels.append(parsed["label"])
        if not interfaces or len(interfaces) > 512:
            return None
        return {"kind": "list", "label": "、".join(labels),
                "interfaces": interfaces, "count": len(interfaces),
                "first": interfaces[0], "last": interfaces[-1]}
    # 范围：~ / to / -（- 仅当左侧含 / 时，避免 Eth-Trunk1 误判）
    range_match = re.match(
        r"^(\S+?)\s*(?:~|～|\bto\b)\s*(\S+)$", raw, re.I) or re.match(
        r"^(\S+/\d+)\s*-\s*(\S+)$", raw)
    if range_match:
        first, last = range_match.group(1), range_match.group(2)
        if _iface_parts(last) is None and last.isdigit():
            parts = _iface_parts(first)
            if not parts:
                return None
            prefix, numbers = parts
            head = "/".join(str(n) for n in numbers[:-1])
            last = prefix + (f"{head}/{last}" if head else last)
        interfaces = _expand_iface_range(first, last)
        if not interfaces:
            return None
        return {"kind": "range",
                "label": f"{interfaces[0]}~{interfaces[-1]}",
                "interfaces": interfaces, "count": len(interfaces),
                "first": interfaces[0], "last": interfaces[-1]}
    if _iface_parts(raw):
        return {"kind": "single", "label": raw, "interfaces": [raw],
                "count": 1, "first": raw, "last": raw}
    return None


def interface_in_target(interface: str, target_text: str | None) -> bool | None:
    """接口是否落在目标（单口/范围/列表）内；目标无法解析返回 None。"""
    target = parse_interface_target(target_text)
    key = _iface_key(interface)
    if target is None or key is None:
        return None
    return key in {_iface_key(name) for name in target["interfaces"]}


def _member_runs(interfaces: list[str]) -> list[tuple[str, str]]:
    """把接口列表压成连续段 [(first,last), ...]，供端口组命令拼写。"""
    runs: list[tuple[str, str]] = []
    for name in interfaces:
        if runs:
            prev_first, prev_last = runs[-1]
            expanded = _expand_iface_range(prev_last, name)
            if expanded and len(expanded) == 2:
                runs[-1] = (prev_first, name)
                continue
        runs.append((name, name))
    return runs


def group_navigation_command(vendor: str | None, target) -> str:
    """批量接口的进视图命令：华为 port-group、华三/锐捷/思科 interface range。"""
    if isinstance(target, str):
        target = parse_interface_target(target)
    if not target:
        return ""
    interfaces = target["interfaces"]
    vendor = normalize_vendor(vendor)
    if vendor in MIKROTIK_VENDORS:
        return ""  # RouterOS 无 port-group/range，逐口路径式命令
    runs = _member_runs(interfaces)
    if vendor == "huawei" or (vendor == "unknown"):
        members = " ".join(
            first if first == last else f"{first} to {last}"
            for first, last in runs)
        return f"port-group group-member {members}"
    if vendor == "h3c":
        members = " ".join(
            first if first == last else f"{first} to {last}"
            for first, last in runs)
        return f"interface range {members}"
    # 锐捷/思科：interface range GigabitEthernet0/0/1-24，多段逗号分隔
    parts = []
    for first, last in runs:
        if first == last:
            parts.append(first)
        else:
            parts.append(f"{first}-{_iface_parts(last)[1][-1]}")
    return "interface range " + ", ".join(parts)


def _compress_port_groups(commands: list[str], vendor: str) -> tuple[list[str], list[str]]:
    """把逐口展开的相同配置块合并为端口组/range 短序列。

    识别连续的 interface X + 相同变更行 (+quit) 块（≥3 个接口）；
    98 行展开序列压成 5 行，审批卡一眼看清影响范围。不同 body、
    单/双口不合并，原文保留。
    """
    blocks = []  # (kind, payload) kind: line | iface_block
    i = 0
    while i < len(commands):
        command = commands[i]
        match = re.match(r"(?i)interface\s+(\S+)$", command.strip())
        if match and parse_interface_target(match.group(1)) and \
                parse_interface_target(match.group(1))["kind"] == "single":
            body = []
            j = i + 1
            while j < len(commands):
                nxt = commands[j].strip()
                if nxt.lower() in ("quit", "exit"):
                    j += 1
                    break
                if re.match(r"(?i)interface\s+\S+$", nxt) or \
                        nxt.lower() in ("return", "end", "system-view",
                                        "configure terminal"):
                    break
                body.append(commands[j])
                j += 1
            if body:
                blocks.append(("iface", match.group(1), tuple(body)))
                i = j
                continue
        blocks.append(("line", command, None))
        i += 1

    merged: list[str] = []
    notes: list[str] = []
    i = 0
    while i < len(blocks):
        if blocks[i][0] == "iface":
            j = i
            while j < len(blocks) and blocks[j][0] == "iface" \
                    and blocks[j][2] == blocks[i][2]:
                j += 1
            group = blocks[i:j]
            if len(group) >= 3:
                interfaces = [b[1] for b in group]
                target = {"kind": "range" if len(_member_runs(interfaces)) == 1
                          else "list",
                          "label": (f"{interfaces[0]}~{interfaces[-1]}"
                                    if len(_member_runs(interfaces)) == 1
                                    else "、".join(interfaces)),
                          "interfaces": interfaces, "count": len(interfaces),
                          "first": interfaces[0], "last": interfaces[-1]}
                nav = group_navigation_command(vendor, target)
                merged.append(nav)
                merged.extend(group[0][2])
                merged.append("exit" if normalize_vendor(vendor) in IOS_VENDORS
                              else "quit")
                notes.append(
                    f"已把 {len(interfaces)} 个接口（{target['label']}）的相同"
                    f"配置合并为一条批量命令「{nav}」，效果与逐口下发一致，"
                    "审批时确认影响范围即可。")
                i = j
                continue
            for _kind, iface, body in group:
                merged.append(f"interface {iface}")
                merged.extend(body)
                merged.append("exit" if normalize_vendor(vendor) in IOS_VENDORS
                              else "quit")
            i = j
            continue
        merged.append(blocks[i][1])
        i += 1
    return merged, notes


def _sequence_impact(items: list[dict], target_interface: str = "") -> dict:
    """审批卡影响范围：涉及接口范围与数量（人话摘要）。"""
    interfaces: list[str] = []
    seen = set()
    for item in items or []:
        command = str(item.get("command") or "")
        match = re.match(r"(?i)port-group\s+group-member\s+(.+)$", command) \
            or re.match(r"(?i)interface\s+range\s+(.+)$", command)
        if match:
            text = match.group(1).replace(",", " ")
            # group-member A to B C to D / range A-24 逐段解析
            tokens = text.split()
            k = 0
            while k < len(tokens):
                if k + 2 < len(tokens) and tokens[k + 1].lower() == "to":
                    parsed = parse_interface_target(
                        f"{tokens[k]}~{tokens[k + 2]}")
                    k += 3
                else:
                    parsed = parse_interface_target(tokens[k])
                    k += 1
                if parsed:
                    for name in parsed["interfaces"]:
                        key = _iface_key(name)
                        if key not in seen:
                            seen.add(key)
                            interfaces.append(name)
            continue
        match = re.match(r"(?i)interface\s+(\S+)$", command)
        if match:
            parsed = parse_interface_target(match.group(1))
            if parsed:
                for name in parsed["interfaces"]:
                    key = _iface_key(name)
                    if key not in seen:
                        seen.add(key)
                        interfaces.append(name)
    if not interfaces and target_interface:
        parsed = parse_interface_target(target_interface)
        if parsed:
            interfaces = parsed["interfaces"]
    if not interfaces:
        return {}
    runs = _member_runs(interfaces)
    label = "、".join(
        first if first == last else f"{first}~{last}"
        for first, last in runs)
    return {"interfaces_label": label, "interface_count": len(interfaces),
            "summary": f"影响 {len(interfaces)} 个接口：{label}"}


# ------------------------------------------------------------------ 管道本地过滤
# v2.1：设备端管道过滤失败（pattern 带 ^ 锚点等正则特殊字符、旧版本
# 不支持）时，拉全量在本地过滤，不让 Agent 连环失败。串口占用等传输
# 失败不重试（重试只会再等一轮）。

_DEVICE_ERROR_RE = re.compile(
    r"(?i)(unrecognized command|unknown command|invalid input|"
    r"incomplete command|ambiguous command|found at '\^' position|"
    r"error:\s*(unrecognized|invalid|unknown|wrong)|%\s*(invalid|error))")


def apply_pipe_filters(output: str, filters: list[str]) -> str:
    """本地模拟 include/exclude/begin/count/section 管道过滤。"""
    lines = (output or "").splitlines()
    for segment in filters:
        parts = segment.split(None, 1)
        action = parts[0].lower() if parts else ""
        pattern = parts[1].strip().strip("'\"") if len(parts) > 1 else ""
        try:
            regex = re.compile(pattern, re.I)
            matched = lambda line: bool(regex.search(line))  # noqa: E731
        except re.error:
            matched = lambda line: pattern.lower() in line.lower()  # noqa: E731
        if action == "include":
            lines = [line for line in lines if matched(line)]
        elif action == "exclude":
            lines = [line for line in lines if not matched(line)]
        elif action == "begin":
            start = next((i for i, line in enumerate(lines) if matched(line)),
                         len(lines))
            lines = lines[start:]
        elif action == "section":
            start = next((i for i, line in enumerate(lines) if matched(line)),
                         len(lines))
            section = []
            for line in lines[start:]:
                if section and line.strip() in ("#", "!"):
                    break
                section.append(line)
            lines = section
        elif action == "count":
            count = sum(1 for line in lines if matched(line)) if pattern \
                else len(lines)
            lines = [str(count)]
    return "\n".join(lines)


def _pipe_pattern_needs_local(command: str) -> bool:
    """pattern 带行首/行尾锚点等设备端易报错的正则时，直接本地过滤。"""
    for segment in split_pipe_segments(command)[1:]:
        parts = segment.split(None, 1)
        if len(parts) < 2:
            continue
        pattern = parts[1].strip().strip("'\"")
        if pattern.startswith("^") or pattern.endswith("$"):
            return True
    return False


def run_readonly_with_fallback(run, command: str) -> dict:
    """执行只读命令，管道过滤失败时自动本地过滤兜底。

    run: callable(command)->output（异常上抛）。返回
    {output, notes, local_filtered, attempts}。传输类异常（串口占用/
    断开/超时）不重试，直接上抛由调用方给人话原因。
    """
    segments = split_pipe_segments(command)
    if len(segments) <= 1:
        return {"output": run(command), "notes": [],
                "local_filtered": False, "attempts": [command]}
    base, filters = segments[0], segments[1:]
    if _pipe_pattern_needs_local(command):
        output = run(base)
        return {"output": apply_pipe_filters(output, filters),
                "notes": ["过滤条件带 ^/$ 锚点，设备端易报错，已拉取全量"
                          "在本地过滤（结果等价）。"],
                "local_filtered": True, "attempts": [base]}
    try:
        output = run(command)
    except Exception as exc:  # noqa: BLE001 - 仅语法类失败才本地兜底
        if not _DEVICE_ERROR_RE.search(str(exc)):
            raise
        output = run(base)
        return {"output": apply_pipe_filters(output, filters),
                "notes": [f"设备端管道过滤报错（{str(exc)[:120]}），"
                          "已拉取全量在本地过滤。"],
                "local_filtered": True, "attempts": [command, base]}
    if _DEVICE_ERROR_RE.search(output or ""):
        full = run(base)
        if _DEVICE_ERROR_RE.search(full or ""):
            return {"output": output, "notes": [],
                    "local_filtered": False, "attempts": [command, base]}
        return {"output": apply_pipe_filters(full, filters),
                "notes": ["设备端管道过滤报错，已拉取全量在本地过滤"
                          "（结果等价）。"],
                "local_filtered": True, "attempts": [command, base]}
    return {"output": output, "notes": [], "local_filtered": False,
            "attempts": [command]}


def symbol_risk(command: str, vendor: str | None = None) -> tuple[str, str]:
    """语法风险判定，返回 (risk_level, 说明)；无风险返回 ("", "")。

    v1.7 起分号/&/重定向/命令替换/反斜杠不再硬拦截：序列层会把拼接
    拆成逐行审批展示，重定向等按高风险审批由管理员决定。仅控制字符
    （终端控制序列伪装）仍硬拦截。description/remark/banner 等文本类
    命令的参数里出现这些符号是正常描述，不触发。
    """
    cmd = command or ""
    low = cmd.strip().lower()
    if low.startswith(("description", "remark", "banner", "header", "alias ")):
        return "", ""
    if "\x00" in cmd or any(ord(ch) < 0x20 and ch not in "\t" for ch in cmd):
        return "catastrophic", ("命令含控制字符，可能把终端控制序列伪装成命令，"
                                "已拦截。请只粘贴可见的命令文本。")
    if _ros_applicable(cmd, vendor):
        # RouterOS where 表达式合法使用 >/</&&/|| 比较与逻辑符，
        # 不是重定向/拼接；分号才是命令分隔符，反引号/$( 仍可疑。
        bare = _ros_strip_quoted(cmd)
        if ";" in bare:
            return "high", "分号拼接多条命令，将拆成逐行序列审批展示。"
        if "`" in bare or "$(" in bare or "${" in bare:
            return "high", "含命令替换（反引号或 $(...)），请审批时确认展开结果。"
        if "\\" in bare:
            return "high", "含反斜杠转义/续行，请审批时确认命令原文。"
        return "", ""
    if ";" in cmd:
        return "high", "分号拼接多条命令，将拆成逐行序列审批展示。"
    if "&&" in cmd or "||" in cmd or "&" in cmd:
        return "high", "&/&&/|| 拼接命令，将拆成逐行序列审批展示。"
    if "`" in cmd or "$(" in cmd or "${" in cmd:
        return "high", "含命令替换（反引号或 $(...)），请审批时确认展开结果。"
    if ">" in cmd or "<" in cmd:
        return "high", "含重定向符号，可能把输出写入文件，请审批时确认目标文件。"
    if "\\" in cmd:
        return "high", "含反斜杠转义/续行，请审批时确认命令原文。"
    return "", ""


def _symbol_reason(command: str) -> str:
    """兼容旧调用：仅硬拦截（控制字符）返回说明，其余返回空串。"""
    level, reason = symbol_risk(command)
    return reason if level == "catastrophic" else ""


# 本身打印凭据的菜单（print 即泄密面，与 show-sensitive 同口径）
_ROS_SENSITIVE_PATHS = (
    ("ppp", "secret"), ("snmp", "community"),
    ("ip", "ipsec", "identity"), ("radius",),
    ("ip", "hotspot", "user"), ("user-manager", "user"),
    ("interface", "wireless", "security-profiles"),
    ("interface", "wifi", "security-profiles"),
    ("caps-man", "security"),
    # 脚本源码常含明文口令，print 即泄密面
    ("system", "script"),
)


def _ros_sensitive_issue(parsed: dict, base: str):
    """show-sensitive / 凭据菜单敏感读面判定，返回说明或 None。"""
    masked = _ros_mask_quoted(base)[0].lower()
    args_masked = _ros_mask_quoted(parsed.get("args") or "")[0].lower()
    if "show-sensitive" in masked or _ros_param_abbrev(
            args_masked, "show-sensitive"):
        return ("show-sensitive（含缩写 show-sens）输出未脱敏凭据，"
                "不按只读直达，将走审批由管理员确认。")
    path = tuple(parsed.get("path") or ())
    for sensitive in _ROS_SENSITIVE_PATHS:
        if path[:len(sensitive)] == sensitive:
            return (f"/{'/'.join(sensitive)} 打印凭据类信息，"
                    "不按只读直达，将走审批由管理员确认。")
    # /file print detail|contents 读文件内容（普通 /file print
    # 只列文件名，保持只读）
    if path == ("file",) and parsed.get("verb") == "print":
        args = _ros_mask_quoted(parsed.get("args") or "")[0].lower()
        if _ros_param_abbrev(args, "detail") \
                or _ros_param_abbrev(args, "contents"):
            return ("/file print detail/contents（含缩写 det/cont）"
                    "读取文件内容，不按只读直达，"
                    "将走审批由管理员确认。")
    return None


def _ros_hang_issue(parsed: dict) -> str | None:
    """RouterOS 挂死形态：follow/interval=/无 once 的 monitor/
    torch/ping 无 count 或 count>100，持续输出不退出，不按
    只读直达（走审批，执行带超时与进度）。"""
    verb = parsed.get("verb") or ""
    args = _ros_mask_quoted(parsed.get("args") or "")[0].lower()
    if re.search(r"\bfollow(?:-only)?\b", args) \
            or _ros_param_abbrev(args, "follow") \
            or _ros_param_abbrev(args, "follow-only"):
        return "带 follow（含缩写 fol）持续跟随不退出"
    if re.search(r"\binterval\s*=", args) \
            or _ros_param_abbrev(args, "interval"):
        return "带 interval=（含缩写 inter=）周期刷新不退出"
    if verb == "monitor" and not re.search(r"\bonce\b", args):
        return "monitor 无 once 持续监听不退出"
    if verb == "torch":
        return "torch 持续抓流量统计不退出"
    if verb == "ping":
        m = re.search(r"\bcount\s*=\s*(\d+)", args)
        if not m:
            return "ping 无 count 持续发包不退出"
        if int(m.group(1)) > 100:
            return f"ping count={m.group(1)} 包数过大"
    return None


def _validate_ros_readonly(cmd: str, vendor: str | None) -> tuple[bool, str] | None:
    """RouterOS 只读判定；非 RouterOS 形态返回 None 交回通用逻辑。

    只读 = 路径末段动词为 print/monitor/get/export/ping/traceroute
    等且子表达式无风险：[...] 内只允许 find/get/print 只读子查询，
    无脚本冒号命令/脚本块/嵌套括号/未知动词，无 file = 写文件参数
    （空格形态通用）。管道过滤段沿用平台口径（include/exclude/...
    本地过滤等价），其 pattern 是匹配文本不算子表达式。
    """
    segments = split_pipe_segments(cmd)
    base = segments[0] if segments else cmd
    parsed = parse_ros_command(base, vendor)
    if parsed is None:
        if normalize_vendor(vendor) in MIKROTIK_VENDORS:
            issue = _ros_subexpression_issue(base)
            if issue and issue[0] == "high":
                return False, issue[1]
            first = base.lower().split()[0] if base.split() else ""
            if first in ("display", "show", "system-view", "configure",
                         "undo", "no"):
                return False, (f"RouterOS 不支持 {first} 语法，只读查看请用"
                               "路径式 print 命令（如 /interface/print）。")
        return None
    level, reason = symbol_risk(cmd, vendor)
    if level:
        return False, f"该命令含语法风险（{reason}）不按只读直达，将走审批。"
    catastrophic = _ros_catastrophic_label(cmd, vendor)
    if catastrophic:
        return False, f"灾难级命令 {catastrophic}，硬拦截不进入审批。"
    verb = parsed["verb"]
    issue = _ros_subexpression_issue(base)
    if issue and (verb in ROS_READONLY_VERBS or issue[0] == "high"):
        return False, issue[1]
    if parsed["menu_only"] or not verb:
        return False, "菜单导航行不改配置，但不是只读查询，将随变更序列走审批。"
    if verb not in ROS_READONLY_VERBS:
        return False, (f"RouterOS {verb} 是变更动词，不按只读直达，"
                       "请提交审批序列。")
    sensitive = _ros_sensitive_issue(parsed, base)
    if sensitive:
        return False, sensitive
    hang = _ros_hang_issue(parsed)
    if hang:
        return False, (f"RouterOS {hang}，不按只读直达，"
                       "将走审批由管理员确认。")
    unknown_menu = [seg for seg in parsed["path"]
                    if seg not in ROS_MENU_SEGMENTS
                    and seg not in ROS_VERBS]
    if unknown_menu:
        return False, (f"RouterOS 菜单段 {'/'.join(unknown_menu)} "
                       "未识别，无法确认只读，不按只读直达，"
                       "将走审批由管理员确认。")
    for segment in segments[1:]:
        parts = segment.split(None, 1)
        action = parts[0].lower() if parts else ""
        if action not in PIPE_FILTERS:
            return False, (f"管道后「{segment}」不是只读过滤段"
                           "（include/exclude/begin/count/section），"
                           "不按只读直达，将作为变更走审批由管理员确认。")
        if action != "count" and (len(parts) < 2 or not parts[1].strip()):
            return False, f"管道过滤段「{action}」缺少匹配内容，请补上关键词。"
    return True, ""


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
    # 缩写展开同级判定（dis ver 只读、reset saved-c 不只读）
    cmd = expand_device_abbreviations(cmd, vendor)
    level, reason = symbol_risk(cmd, vendor)
    if level == "catastrophic":
        return False, reason
    ros = _validate_ros_readonly(cmd, vendor)
    if ros is not None:
        return ros
    if level:
        return False, f"该命令含语法风险（{reason}）不按只读直达，将走审批。"
    segments = split_pipe_segments(cmd)
    if any(not segment for segment in segments):
        return False, ("管道两侧不能为空。请写成 "
                       "display current-configuration | include 254 这样的完整过滤命令。")
    first = segments[0]
    first_word = first.lower().split()[0]
    if first_word not in READONLY_PREFIXES:
        return False, (f"只允许 display/show/ping/tracert/traceroute 开头的只读命令，"
                       f"收到：{first_word}。变更命令请提交审批序列。")
    # v1.7：display/show 本身是只读动词，参数中出现 ssh/telnet/save/
    # shutdown 等词只是查询对象（如 display ssh server status），
    # 永不因内容词拦截；真风险只看管道段与语法符号。
    if first_word in ("ping", "tracert", "traceroute"):
        args = first.split()[1:]
        if not args or not all(re.fullmatch(r"[\w.\-:]+", arg) for arg in args):
            return False, "ping/tracert 参数不合法；请只填写目标地址及设备支持的简单参数。"
    for segment in segments[1:]:
        parts = segment.split(None, 1)
        action = parts[0].lower() if parts else ""
        if action not in PIPE_FILTERS:
            return False, (f"管道后「{segment}」不是只读过滤段"
                           "（include/exclude/begin/count/section），"
                           "不按只读直达，将作为变更走审批由管理员确认。")
        if action != "count" and (len(parts) < 2 or not parts[1].strip()):
            return False, f"管道过滤段「{action}」缺少匹配内容，请补上关键词。"
        if action == "count" and len(parts) > 1 and parts[1].strip():
            # 部分设备允许 count 后带表达式；仍只把它当匹配文本，不执行。
            pass
    return True, ""


# ------------------------------------------------------------------ 缩写展开
# 华为/华三（CN）与思科/锐捷（IOS）CLI 接受命令唯一前缀缩写：
# reset saved-c、fo flash:、wr er、era startup-config、rel 在
# 设备端都会展开为灾难/高风险命令，风险判定必须与完整写法
# 同级，不能因缩写降为 medium 可批准。归一规则：厂商已知时
# 最小缩写长 2、未知厂商用 CN+IOS 并集最小长 3；只有在命令
# 宇宙内唯一前缀才展开，歧义不猜（in/cl/de 首词歧义、含灾难
# 候选也不硬拦，设备端同样会报歧义）。RouterOS 有自己的缩写
# 归一（_ros_expand_segment），不走此路。
_CN_FIRST_WORDS = {
    "display", "delete", "debug", "description", "dhcp", "dns",
    "dot1x", "domain", "download", "format", "factory-reset",
    "ftp", "hostname", "info-center", "initialize", "interface",
    "ip", "ipv6", "isis", "lldp", "local-user", "logging",
    "mac-address", "ntp-service", "ospf", "bgp", "ping", "port",
    "port-group", "portswitch", "quit", "radius-server", "remark",
    "reload", "reboot", "restart", "reset", "return", "rip",
    "route-policy", "rule",
    "save", "screen-length", "shutdown", "snmp-agent", "ssh",
    "stelnet", "stp", "super", "sysname", "system-view", "telnet",
    "terminal", "tftp", "tracert", "traffic", "undo", "user-interface",
    "vlan", "vlanif", "aaa", "acl", "alias", "arp", "banner",
    "boot-loader", "clear", "clock", "commit", "copy", "cpu",
    "enable", "erase", "exit", "header", "http", "idle-timeout",
    "authentication-profile", "authorization-scheme",
    "accounting-scheme", "authentication-scheme", "service-scheme",
    "hwtacacs-server", "history-command", "user", "write",
    "startup", "peer", "network", "area", "permit", "deny",
    "gateway-list", "dns-list", "lease", "option", "speed",
    "duplex", "mtu", "negotiation", "flow-control", "eth-trunk",
    "lacp", "mode", "trust", "storm-control", "loopback-detect",
    "qos", "protocol", "transport", "password", "set",
}
_IOS_FIRST_WORDS = {
    "show", "shutdown", "switchport", "configure", "copy", "clear",
    "clock", "debug", "delete", "description", "dir", "disable",
    "enable", "end", "erase", "errdisable", "exit", "format",
    "hostname", "interface", "ip", "ipv6", "line", "logging",
    "mac-address", "no", "ntp", "ping", "reload", "reboot",
    "restart", "rename",
    "router", "service", "snmp-server", "spanning-tree", "speed",
    "duplex", "mtu", "terminal", "traceroute", "username", "vlan",
    "write", "aaa", "access-list", "archive", "banner", "boot",
    "cdp", "channel-group", "crypto", "domain", "duplex",
    "exec-timeout", "history", "idle-timeout", "lacp", "lldp",
    "mode", "monitor", "name", "neighbor", "network", "passive-interface",
    "permit", "deny", "redistribute", "remark", "route-map",
    "session", "setup", "standby", "switch", "transport", "trunk",
    "tunnel", "verify", "version", "voice", "vtp",
}
# 第二词上下文宇宙：首词决定候选集（wr er 的 er 在 write 上下文
# 唯一指向 erase；reset saved-c 的 saved-c 唯一指向
# saved-configuration）。无上下文时用通用词表。
_ABBREV_CONTEXT = {
    "reset": {"saved-configuration", "factory", "boot-loader",
              "counters", "interface", "ospf", "bgp", "isis"},
    "write": {"erase", "memory", "terminal", "network"},
    "erase": {"startup-config", "nvram", "flash", "slot0"},
    "delete": {"startup-config", "nvram", "flash"},
    "clear": {"configuration", "counters", "arp-cache", "logging",
              "ip", "mac-address", "route"},
    "copy": {"running-config", "startup-config", "tftp", "ftp",
             "flash", "usb"},
    "startup": {"saved-configuration", "system-software"},
    "boot": {"system", "config", "flash"},
    "undo": None,  # 后接首词宇宙（undo ospf/shutdown/port...）
    "no": None,
}
_ABBREV_GENERAL_WORDS = {
    "saved-configuration", "startup-config", "running-config",
    "configuration", "factory", "boot-loader", "memory", "terminal",
    "network", "nvram", "flash", "version", "interface", "vlan",
    "ospf", "bgp", "isis", "rip", "shutdown", "server", "route",
    "address", "route-static", "current-configuration", "counters",
    "logging", "arp", "mac-address", "ip", "ipv6", "ssh", "telnet",
    "stelnet", "http", "https", "enable", "disable", "batch",
    "default", "trunk", "access", "hybrid", "link-type", "pvid",
    "allow-pass", "permit", "group-member", "range", "brief",
    "status", "description", "name", "number", "standard",
    "extended", "source", "destination", "any", "host",
}


def _expand_abbrev_token(token: str, universe, min_len: int) -> str:
    low = token.lower()
    if len(low) < min_len or low in universe:
        return token
    # 厂商惯例缩写（唯一前缀有歧义但真机口径固定）：sh=show
    # （与 shutdown 歧义）、dis=display
    conventional = {"sh": "show", "dis": "display"}
    if low in conventional and conventional[low] in universe:
        return conventional[low]
    if not re.fullmatch(r"[a-z][a-z-]*", low):
        return token
    matches = [w for w in universe if w.startswith(low)]
    return matches[0] if len(matches) == 1 else token


def expand_device_abbreviations(command: str,
                                vendor: str | None = None) -> str:
    """把 CN/IOS 命令缩写展开为完整写法供风险判定（原文不变）。

    只展开管道前段的前几个词位：首词用厂商首词宇宙，第二词起
    用首词上下文宇宙（无上下文用通用词表）；undo/no 后第二词
    用首词宇宙。description/remark/banner 等文本命令与引号内
    内容不展开；RouterOS 路径式命令不走此归一。"""
    cmd = str(command or "").strip()
    if not cmd or cmd.startswith("/"):
        return cmd
    vendor_norm = normalize_vendor(vendor)
    if vendor_norm in MIKROTIK_VENDORS:
        return cmd
    if vendor_norm in CN_VENDORS:
        first_words, min_len = _CN_FIRST_WORDS, 2
    elif vendor_norm in IOS_VENDORS:
        first_words, min_len = _IOS_FIRST_WORDS, 2
    else:
        first_words, min_len = _CN_FIRST_WORDS | _IOS_FIRST_WORDS, 3
    segments = split_pipe_segments(cmd)
    head = segments[0]
    tokens = head.split()
    if not tokens:
        return cmd
    first = _expand_abbrev_token(tokens[0], first_words, min_len)
    expanded = [first]
    first_low = first.lower()
    if first_low in ("description", "remark", "banner", "header",
                     "alias", "sysname", "hostname"):
        expanded.extend(tokens[1:])
    else:
        for idx, token in enumerate(tokens[1:5], start=1):
            if '"' in token or "'" in token:
                expanded.append(token)
                continue
            if idx == 1 and first_low in _ABBREV_CONTEXT:
                universe = _ABBREV_CONTEXT[first_low] or first_words
            elif first_low == "copy":
                universe = _ABBREV_CONTEXT["copy"]
            else:
                universe = _ABBREV_GENERAL_WORDS
            expanded.append(
                _expand_abbrev_token(token, universe, min_len))
        expanded.extend(tokens[5:])
    result = " ".join(expanded)
    if len(segments) > 1:
        result += " | " + " | ".join(segments[1:])
    return result


def _command_candidates(line: str) -> list[str]:
    """拆出真正要执行的命令段首候选；管道过滤 pattern 不算命令。"""
    segments = split_pipe_segments(line)
    candidates = []
    if segments:
        candidates.extend(re.split(r"[;&]+", segments[0]))
    for segment in segments[1:]:
        action = segment.lower().split(None, 1)[0] if segment else ""
        if action not in PIPE_FILTERS:
            candidates.extend(re.split(r"[;&]+", segment))
    return [c.strip() for c in candidates if c.strip()]


def catastrophic_command_label(command: str | None,
                               vendor: str | None = None) -> str | None:
    """灾难级判定（硬拦截）：仅不可逆毁灭性命令。注释/描述/过滤词不触发。"""
    line = (command or "").strip()
    if not line or line.lower().startswith(("description", "remark", "banner")):
        return None
    ros_label = _ros_catastrophic_label(line, vendor)
    if ros_label:
        return ros_label
    for candidate in _command_candidates(line):
        # 缩写展开同级：reset saved-c / fo flash: / wr er /
        # era startup-config 与完整写法同为灾难级；歧义缩写
        # （in/cl/de）不展开、不硬拦。
        candidate = expand_device_abbreviations(candidate, vendor)
        if candidate.lower().startswith(("description", "remark", "banner")):
            continue
        for pattern, label in _CATASTROPHIC_RE:
            if pattern.search(candidate):
                return label
    return None


def dangerous_command_label(command: str | None,
                            vendor: str | None = None) -> str | None:
    """兼容旧名（配置下发共用）：v1.7 起仅灾难级返回标签并硬拦截；
    重启/删普通文件等高风险不再返回，改走高风险审批。"""
    return catastrophic_command_label(command, vendor)


def _ros_risk_for(path, verb, args_low, parsed, base, issue):
    """已展开的 (菜单路径, 动词) 风险判定，口径见 _ros_risk_level。"""
    if verb in ("reboot", "shutdown"):
        return "high", "重启/关闭设备，业务会中断直至恢复"
    if path[:1] == ["user"] and verb in ("add", "remove", "disable",
                                         "set"):
        return "high", "新增/删除/禁用/修改登录用户，可能把自己锁在设备外或留后门"
    if path[:2] == ["user", "group"] and verb in ROS_CHANGE_VERBS:
        return "high", "修改用户组权限，可能提权或锁死管理"
    if path[:2] in (["system", "script"], ["system", "scheduler"],
                    ["tool", "netwatch"]) and verb in (
            "add", "remove", "set", "enable", "disable"):
        return "high", "脚本/定时任务/Netwatch 增删改，可定时执行任意配置变更"
    if path[:1] == ["container"] and verb in ROS_CHANGE_VERBS:
        return "high", "容器增删改/启停，可在设备上运行任意镜像代码"
    if path[:2] == ["ip", "service"] and verb in (
            "enable", "disable", "set", "remove"):
        # 开明文/弱管理服务（telnet/ftp/www/api）高风险二次确认；
        # 明确开 ssh/https/winbox 中风险；enable 的未知/选择器/
        # 序号目标（[find]、[find name~"tel"]、0、无目标）可能
        # 命中 telnet 等明文服务，按最坏语义抬 high，不因没写出
        # 服务名降 medium；关/改远程管理可能锁死自己，保持 high。
        service = ""
        bare_tokens = [t for t in re.split(r"[\s\[\](),;]+", args_low)
                       if re.fullmatch(r"[a-z][a-z-]*", t)]
        for name in ("telnet", "ftp", "www-ssl", "www", "api-ssl",
                     "api", "ssh", "winbox", "https"):
            # 服务名缩写（tel/ft/win）按完整服务判定
            if re.search(rf"\b{name}\b", args_low) or any(
                    len(t) >= 1 and name.startswith(t)
                    for t in bare_tokens):
                service = name
                break
        opening = verb == "enable" or (
            verb == "set"
            and re.search(r"(?:disabled|disabl|disab|disa|dis|di|d)"
                          r"\s*=\s*(?:no|n)\b", args_low))
        if opening and service in ("telnet", "ftp", "www", "api",
                                   "api-ssl", "www-ssl"):
            return "high", (f"开启 {service} 管理服务（明文/弱认证"
                            "暴露面），批准时二次确认")
        # 明确的安全服务目标：裸服务名（可缩写/逗号多选全为
        # ssh/https/winbox）或选择器精确 name=<安全服务>；
        # 其余形态（[find]、name~ 正则、序号、未知词、无目标）
        # 都不是明确目标。
        safe_services = ("ssh", "https", "winbox")
        args_orig_low = str(parsed.get("args") or "").lower().strip()
        target_tokens = [t for t in re.split(r"[\s,]+", args_low)
                         if t]
        selector_safe = re.match(
            r"\[\s*find\s+name\s*=\s*\"?(?:ssh|https|winbox)"
            r"\"?\s*\]", args_orig_low)
        explicit_safe = bool(selector_safe) and (
            verb == "set"
            or selector_safe.end() == len(args_orig_low)) or (
            bool(target_tokens) and all(
                t in safe_services for t in target_tokens)) or (
            len(target_tokens) == 1 and service in safe_services
            and service.startswith(target_tokens[0])) or (
            # set ssh disabled=no：首目标明确为安全服务，
            # 其余是参数，与 enable ssh 同为 medium
            verb == "set" and service in safe_services
            and bool(target_tokens)
            and service.startswith(target_tokens[0]))
        if opening and explicit_safe:
            return "medium", ("开启 ssh/https/winbox 管理服务，"
                              "批准前核对来源限制")
        if verb in ("disable", "set", "remove"):
            return "high", "修改远程管理服务（ssh/winbox/api 等），可能锁死管理通道"
        if opening:
            return "high", ("开启远程管理服务但目标不明确"
                            "（选择器/序号/未知目标可能含 telnet "
                            "等明文服务），批准时二次确认")
        return "medium", "开启远程管理服务，批准前核对来源限制"
    if verb in ("import", "load") or path[:2] == ["system", "backup"] \
            and verb in ("load",):
        return "high", "导入配置/恢复备份，将覆盖现网配置"
    if path[:2] == ["system", "package"] and verb in (
            "upgrade", "downgrade", "install", "uninstall"):
        return "high", "系统软件包升级/安装，涉及重启与版本变更"
    if path[:2] == ["system", "script"] and verb == "run" or verb == "execute":
        return "high", "执行设备端脚本，可能批量改配置"
    if path[:1] == ["file"] and verb == "remove":
        return "high", "删除设备文件，删错可能影响启动或回滚"
    if verb == "fetch":
        return "high", "从外部地址抓取文件到设备，批准时确认来源与目标文件"
    # fabric 相关：bridge 转发面与高速口物理/QoS 参数
    fabric_path = path[:3] in (["interface", "bridge", "port"],
                               ["interface", "bridge", "vlan"]) \
        or "qos" in path or path[:2] == ["interface", "bonding"]
    fabric_param = re.search(
        r"(l2mtu|l2mt|l2m|fec-mode|fec|pfc|priority-flow-control|"
        r"hw-offload|hw-off|vlan-filtering|vlan-filt|"
        r"tx-flow-control|rx-flow-control)\s*=", args_low)
    if verb in ROS_CHANGE_VERBS and (fabric_path or fabric_param):
        return "high", ("fabric 相关变更（bridge port/vlan、l2mtu、"
                        "fec-mode、pfc/qos 等），可能影响整机转发，"
                        "批准时二次确认影响范围")
    if path == ["interface", "bridge"] and verb in ROS_CHANGE_VERBS:
        return "high", "修改 bridge 本体（vlan-filtering/协议模式等），可能影响整机转发"
    if issue:
        # medium 下限：嵌套括号/非白名单子查询/file = 写文件等，
        # 不被下面的 low 口径（comment/identity/quit）掩盖；
        # 上面的 high 口径已先返回，不会被降级。
        return issue
    if verb == "comment" or verb == "reset-counters":
        return "low", "影响面小的变更，可回退"
    if verb == "set" and path[:2] in (["system", "identity"],
                                      ["system", "clock"],
                                      ["system", "note"]) :
        return "low", "影响面小的变更，可回退"
    if verb == "set" and re.fullmatch(
            r"(\[[^\]]*\]|\S+)?\s*comment\s*=\S*", args_low.strip()):
        return "low", "仅修改注释，可回退"
    if verb == "quit":
        return "low", "退出 RouterOS 会话，不改配置"
    if verb in ROS_READONLY_VERBS:
        sensitive = _ros_sensitive_issue(parsed, base)
        if sensitive:
            return "medium", sensitive
        hang = _ros_hang_issue(parsed)
        if hang:
            return "medium", f"RouterOS {hang}，走审批执行"
        # 走到这里说明只读校验未放行（如 print file = 写文件）
        if _ros_file_write(_ros_mask_quoted(base)[0]):
            return "medium", "把输出写入设备文件，可能覆盖已有文件"
        return "medium", "RouterOS 查看类命令含风险参数，批准前核对"
    if verb in ROS_CHANGE_VERBS:
        return "medium", "常规配置变更，可能影响业务，批准前核对序列与回退"
    return "medium", "常规配置变更，可能影响业务，批准前核对序列与回退"



def _ros_risk_level(cmd: str, vendor: str | None) -> tuple[str, str] | None:
    """RouterOS 风险分级（与现有四级口径一致）；非 RouterOS 形态返回 None。

    catastrophic：reset-configuration/format-drive（硬拦截）；
    high：重启/关机、删用户、关远程管理、导入配置/备份恢复/系统
      升级、执行脚本、删文件，以及 fabric 相关变更（bridge port/
      bridge vlan、l2mtu、fec-mode、pfc/qos、hw-offload、vlan-filtering）
      ——高速交换机上这类改动可能整机转发中断或锁死管理，批准二次确认；
    medium：常规 set/add/remove/enable/disable/move/unset，以及
      子表达式拿不准（嵌套括号、非白名单子查询、file = 写文件）；
    low：菜单导航、comment、identity 名称、时钟、计数器清零。
    子表达式判定与只读校验共用 _ros_subexpression_issue：不只读
    的查看类命令至少 medium，脚本/未知/变更子动词 high，不出现
    「校验不放行但风险 low/none」的不一致。
    """
    base = split_pipe_segments(cmd)[0]
    parsed = parse_ros_command(base, vendor)
    if parsed is None:
        if normalize_vendor(vendor) in MIKROTIK_VENDORS:
            return _ros_subexpression_issue(base)
        return None
    label = _ros_catastrophic_label(cmd, vendor)
    if label:
        return "catastrophic", f"灾难级命令 {label}，硬拦截不进入审批"
    path = parsed["path"]
    verb = parsed["verb"]
    args_low = _ros_strip_quoted(parsed["args"]).lower()
    issue = _ros_subexpression_issue(base)
    if verb == "script":
        return "high", "RouterOS 脚本执行，可能批量改配置，批准时确认脚本内容"
    if issue and issue[0] == "high":
        return issue
    if not verb and path:
        # 歧义缩写末段（如 /user/dis、/interface/bridge/port/dis）：
        # 候选含变更动词时按变更动词抬级，不按菜单导航 low 放行；
        # 精确菜单段（/disk、/system/script）不在此列。
        # 纯字母参数会被解析成菜单段（/user/dis admin 的 admin），
        # 故逐段查缩写动词，不只看末段
        for last in path:
            if last in ROS_MENU_SEGMENTS:
                continue
            candidates = [v for v in _ros_verb_candidates(last)
                          if v in ROS_CHANGE_VERBS]
            if candidates:
                if any(v in ("reboot", "shutdown", "import", "load",
                             "fetch", "execute", "remove", "disable")
                       for v in candidates):
                    return "high", ("RouterOS 动词缩写 "
                                    f"{last}（候选 {'/'.join(sorted(candidates))}）"
                                    "为高风险变更，批准时二次确认")
                return "medium", ("RouterOS 动词缩写 "
                                  f"{last}（候选 {'/'.join(sorted(candidates))}）"
                                  "为变更动词，按变更审批核对")
    if parsed["menu_only"]:
        unknown = [seg for seg in path
                   if seg not in ROS_MENU_SEGMENTS]
        if unknown:
            # flush/send/sign 等未知动作动词不是菜单导航，
            # 风险不得低估为 low
            return "medium", (f"RouterOS 末段 {'/'.join(unknown)} "
                              "为未知动作/菜单，无法确认只读，"
                              "按变更审批核对")
        return "low", "菜单导航，只切换 RouterOS 菜单上下文，不改配置"
    if verb == "":
        # 路径末段不是已知动词又带参数（如 /tool/e-mail/send to=...），
        # 不是菜单导航，拿不准按变更核对。
        return "medium", "RouterOS 路径末段不是已知只读/菜单动词，无法确认只读，按变更审批核对"
    # 菜单段/动词缩写按可能展开的最坏语义判定：/us/add、
    # /ip/se/enable telnet、/interface/br/set ... mtu=9000、
    # /system/scr/add 与相对行 ad/en/se/re/di 都与完整写法
    # 同级，不因缩写降为 medium 绕二次确认。
    path_options = []
    for seg in path:
        if seg in ROS_MENU_SEGMENTS or seg in ROS_VERBS \
                or seg == "..":
            path_options.append([seg])
        else:
            candidates = _ros_menu_candidates(seg)
            path_options.append(candidates or [seg])
    verb_options = parsed.get("verb_candidates") or [verb]
    total = len(verb_options)
    for options in path_options:
        total *= len(options)
    if total > 4096:
        level = "high" if any(
            v in ROS_CHANGE_VERBS for v in verb_options) else "medium"
        return level, ("RouterOS 缩写歧义过大，无法确认展开形态，"
                       "按最坏语义走审批核对")
    best = None
    combos = [[]]
    for options in path_options:
        combos = [combo + [option] for combo in combos
                  for option in options]
    for combo in combos:
        for verb_option in verb_options:
            candidate = dict(parsed, path=combo, verb=verb_option)
            result = _ros_risk_for(combo, verb_option, args_low,
                                   candidate, base, issue)
            if best is None or _RISK_ORDER[result[0]] > \
                    _RISK_ORDER[best[0]]:
                best = result
    if total > 1 and best[0] in ("high", "medium"):
        return best[0], best[1] + "（缩写按可能展开的最坏语义判定）"
    return best


def risk_level(command: str | None, vendor: str | None = None) -> tuple[str, str]:
    """单条命令风险分级，返回 (level, 中文风险说明)。

    level: none（只读）/ low / medium / high / catastrophic。
    """
    cmd = (command or "").strip()
    if not cmd:
        return "catastrophic", "命令为空"
    if validate_readonly_command(cmd, vendor)[0]:
        return "none", "只读命令"
    label = catastrophic_command_label(cmd, vendor)
    if label:
        return "catastrophic", f"灾难级命令 {label}，硬拦截不进入审批"
    cmd = expand_device_abbreviations(cmd, vendor)
    level, reason = symbol_risk(cmd, vendor)
    if level == "catastrophic":
        return level, reason
    for candidate in _command_candidates(cmd):
        for pattern, label in _HIGH_RISK_RE:
            if pattern.search(candidate):
                return "high", label
    if level == "high":
        return "high", reason
    segments = split_pipe_segments(cmd)
    if len(segments) > 1 and any(
            (seg.lower().split(None, 1)[0] if seg else "") not in PIPE_FILTERS
            for seg in segments[1:]):
        return "high", "管道后接非只读过滤段，可能执行第二条命令或写文件"
    ros_risk = _ros_risk_level(cmd, vendor)
    if ros_risk is not None:
        return ros_risk
    low = cmd.lower()
    base, _neg = _strip_negation(cmd)
    if low.startswith(_LOW_RISK_PREFIXES) or base.lower().startswith(
            ("description", "alias ")):
        return "low", "影响面小的变更，可回退"
    if re.match(r"(?i)(shutdown|undo\s+shutdown|no\s+shutdown)\b", cmd):
        return "medium", "接口开关，可能中断该接口业务，可回退"
    return "medium", "常规配置变更，可能影响业务，批准前核对序列与回退"


def classify_command_detail(command, vendor: str | None = None) -> dict:
    """返回分类 + 风险分级，reason 为可直接展示的中文说明。

    classification: readonly（直达）/ change（走审批，含高风险）/
    dangerous（仅灾难级硬拦截）。can_approve 表示能否改为审批提案。
    """
    cmd = (command or "").strip()
    if not cmd:
        return {"classification": "dangerous", "reason": "命令为空",
                "risk_level": "catastrophic", "risk_label": RISK_LABELS["catastrophic"],
                "risk_reason": "命令为空", "can_approve": False}
    if len(cmd) > MAX_COMMAND_LEN:
        return {"classification": "dangerous",
                "reason": f"命令过长（上限 {MAX_COMMAND_LEN} 字符），请拆行提交",
                "risk_level": "catastrophic",
                "risk_label": RISK_LABELS["catastrophic"],
                "risk_reason": "命令过长", "can_approve": False}
    if "\n" in cmd or "\r" in cmd:
        return {"classification": "dangerous",
                "reason": "单条命令字段不能包含换行；多行配置请用 command_sequence 逐行提交。",
                "risk_level": "catastrophic",
                "risk_label": RISK_LABELS["catastrophic"],
                "risk_reason": "含换行", "can_approve": False}
    ok, readonly_reason = validate_readonly_command(cmd, vendor)
    if ok:
        reason = "只读命令，可直接执行"
        if len(split_pipe_segments(cmd)) > 1:
            reason = "只读管道过滤命令，可直接执行"
        return {"classification": "readonly", "reason": reason,
                "risk_level": "none", "risk_label": RISK_LABELS["none"],
                "risk_reason": reason, "can_approve": False}
    level, risk_reason = risk_level(cmd, vendor)
    if level == "catastrophic":
        return {"classification": "dangerous",
                "reason": f"{risk_reason}。如确需执行，请到设备本地控制台人工操作，"
                          "平台不提供该命令的审批通道。",
                "risk_level": level, "risk_label": RISK_LABELS[level],
                "risk_reason": risk_reason, "can_approve": False}
    return {"classification": "change",
            "reason": f"{RISK_LABELS[level]}变更，需管理员审批后按完整序列执行"
                      + ("，批准时需二次确认" if level == "high" else ""),
            "risk_level": level, "risk_label": RISK_LABELS[level],
            "risk_reason": risk_reason, "can_approve": True}


def classify_command(command, vendor: str | None = None) -> str:
    return classify_command_detail(command, vendor)["classification"]


def max_risk(items) -> str:
    """序列整体风险 = 逐行最高风险。"""
    level = "none"
    for item in items or []:
        item_level = item.get("risk_level") or "none"
        if _RISK_ORDER.get(item_level, 0) > _RISK_ORDER.get(level, 0):
            level = item_level
    return level


# ------------------------------------------------------------------ 视图模型

def _view(kind: str, target: str = "", prompt: str = "",
          parent: str = "") -> dict:
    label = VIEW_LABELS.get(kind, VIEW_LABELS["unknown"])
    if target and kind in ("interface", "vlan", "ospf", "bgp", "acl",
                           "user-interface", "line", "other-config"):
        label = f"{label}（{target}）"
    if kind == "user" and target.startswith("/"):
        # RouterOS 菜单上下文：无视图层级，kind 仍为 user（传输层
        # 视图校验/残留视图恢复都按 user 处理），target 记菜单路径。
        label = f"用户视图（RouterOS {target}）"
    return {"kind": kind, "target": target or "", "label": label,
            "prompt": prompt or "", "parent": parent or ""}


def view_from_prompt(prompt: str, vendor: str | None = None) -> dict:
    """根据各厂商提示符判定当前视图。无法识别时返回 unknown，不猜。

    RouterOS 提示符 [admin@CRS804] /interface/bridge> 无视图层级，
    返回 kind=user、target=当前菜单路径（根菜单 target 为空）。
    """
    text = str(prompt or "").strip()
    if not text:
        return _view("unknown")
    ros = re.fullmatch(
        r"\[[^\]@\s]+@[^\]\s]+\]\s*(?:<SAFE>\s*)?(/[^\s>]*)?\s*>?", text)
    if ros:
        return _view("user", (ros.group(1) or "").rstrip("/") or "",
                     prompt=text)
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
    if low.startswith("port-group"):
        return "interface"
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
    if family == "mikrotik":
        # RouterOS 只有菜单上下文：菜单行切换 target，其余命令不迁移。
        parsed = parse_ros_command(cmd, "mikrotik")
        if parsed and parsed["menu_only"]:
            if parsed["nav"] == "/":
                return _view("user")
            if parsed["nav"]:
                # .. / ../.. 逐级回退
                parts = [p for p in str(
                    current.get("target") or "").split("/") if p]
                for _ in range(parsed["nav"].count("..")):
                    if parts:
                        parts.pop()
                return _view("user",
                             "/" + "/".join(parts) if parts else "")
            if parsed["absolute"]:
                parts = list(parsed["path"])
            else:
                # 相对逐段进入：bridge/service/user 在当前菜单下
                # 追加一段，.. 标记回退一段后重入。
                parts = [p for p in str(
                    current.get("target") or "").split("/") if p]
                for seg in parsed["path"]:
                    if seg == "..":
                        if parts:
                            parts.pop()
                    else:
                        parts.append(seg)
            return _view("user",
                         "/" + "/".join(parts) if parts else "")
        return None
    if low in ("system-view", "sys", "configure terminal", "conf t",
               "configure", "config terminal"):
        return _view("system")
    if low in ("return", "end"):
        return _view("privileged" if family == "ios" else "user")
    if low in ("quit", "exit"):
        if current.get("kind") in ("interface", "vlan", "ospf", "bgp", "acl",
                                   "aaa", "user-interface", "line",
                                   "route-policy", "other-config"):
            # AAA 内方案/域子视图 quit 回 AAA，不直接回系统视图
            return _view(current.get("parent") or "system")
        return _view("privileged" if family == "ios" else "user")
    if low in ("enable", "super") or low.startswith(("enable ", "super ")):
        return _view("privileged")
    match = re.match(r"(?i)port-group\s+group-member\s+(.+)$", cmd) \
        or re.match(r"(?i)interface\s+range\s+(.+)$", cmd)
    if match:
        return _view("interface", match.group(1).strip())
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
    # AAA 内子视图：方案/域在 aaa 视图内进入，quit 回 aaa；域视图内的
    # authentication-scheme <名> 是绑定行，不是导航。
    if current.get("kind") == "aaa" and re.match(
            r"(?i)(authentication-scheme|authorization-scheme|"
            r"accounting-scheme|service-scheme|domain)\s+\S+\s*$", cmd):
        return _view("other-config", cmd, parent="aaa")
    # 模板类子视图（v2.5 dot1x 配方真机原案）：进入后内行在子视图执行。
    # 注意 authentication-profile <name>（无 name 关键字）是接口绑定行，
    # 不是导航；只有 authentication-profile name <name> 才进子视图。
    if re.match(r"(?i)(dhcp\s+server\s+ip-pool|ip\s+pool|isis\s+\S+|"
                r"authentication-profile\s+name\s+\S+|"
                r"dot1x-access-profile\s+name\s+\S+|"
                r"free-rule-template\s+name\s+\S+|"
                r"(radius-server|hwtacacs-server)\s+template\s+\S+|"
                r"radius\s+scheme\s+\S+|"
                r"traffic\s+(classifier|behavior|policy)\s+\S+|"
                r"qos-profile\s+\S+|ap-group\s+\S+|"
                r"wlan\s+\S+|security-profile\s+\S+)", cmd):
        return _view("other-config", cmd)
    return None


def required_views(command: str, vendor: str | None = None) -> tuple[set[str] | None, str]:
    """常见命令所需视图。None 表示未内置规则，不误拦只提示。

    RouterOS 路径式命令自带菜单上下文、无视图层级，返回
    (None, 说明)：序列规范化走 mikrotik 专用路径不补导航，
    其他调用方按「无视图要求」处理。
    """
    raw = (command or "").strip()
    base, _negated = _strip_negation(raw)
    low = base.lower()
    vendor = normalize_vendor(vendor)

    if vendor in MIKROTIK_VENDORS or parse_ros_command(raw, vendor):
        return None, "RouterOS 路径式命令自带上下文，无视图层级"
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
    # v2.5 模板/AAA 子视图内行（须在系统视图规则之前判定，否则
    # radius-server authentication 等会被拽回系统视图拆乱序列）
    if re.match(r"(radius-server|hwtacacs-server)\s+"
                r"(authentication|accounting|shared-key|retransmit|"
                r"timeout|dead-time|called-station-id|source-ip|"
                r"traffic-unit|nas-ip)\b", low):
        return {"other-config"}, "RADIUS 模板配置"
    if re.match(r"(primary|secondary)\s+(authentication|accounting)\b|"
                r"key\s+(authentication|accounting)\b", low):
        return {"other-config"}, "RADIUS 方案配置（华三）"
    if re.match(r"(authentication-mode|accounting-mode|"
                r"authorization-mode)\s+(radius|local|none|hwtacacs)\b", low):
        return {"aaa", "other-config"}, "AAA 方案配置"
    if re.match(r"(authentication|authorization|accounting)\s+"
                r"(lan-access|login|ppp)\b", low):
        return {"other-config"}, "AAA 域配置（华三）"
    if re.match(r"radius-server\s+\S+\s*$", low):
        return {"aaa", "other-config"}, "AAA 域绑定 RADIUS 模板"
    if re.match(r"(authentication-scheme|authorization-scheme|"
                r"accounting-scheme|service-scheme)\s+\S+\s*$", low):
        return {"aaa", "other-config"}, "AAA 方案/域绑定"
    if re.match(r"(dot1x\s+authentication-method|"
                r"dot1x-access-profile\s+\S+\s*$|"
                r"free-rule-template\s+\S+\s*$|"
                r"free-rule\s+\d+\b|access-domain\b)", low):
        return {"other-config"}, "dot1x/认证模板配置"
    if re.match(r"authentication-profile\s+(?!name\b)\S+\s*$", low):
        return {"interface"}, "接口绑定认证模板"
    if re.match(r"(authentication-profile|dot1x-access-profile|"
                r"free-rule-template)\s+name\s+\S+\s*$", low):
        return {"system"}, "进入认证模板子视图"
    if re.match(r"(authentication-scheme|authorization-scheme|"
                r"accounting-scheme|service-scheme|domain)\s+\S+\s*$", low):
        return {"aaa"}, "AAA 方案/域配置"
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
    if re.match(r"(authentication-scheme|authorization-scheme|"
                r"accounting-scheme|service-scheme)\b", low):
        return {"aaa"}, "AAA 方案配置"
    if re.match(r"(gateway-list|dns-list|lease\b|option\s+\d+|"
                r"domain-name\b|static-bind\b|expired\b)", low):
        return {"other-config"}, "DHCP 地址池配置"
    if re.match(r"(portswitch|traffic-policy\b|storm-control\b|"
                r"loopback-detect\b|bpdu\b|port-isolate\b|"
                r"dhcp\s+snooping\s+trust|arp\s+anti-attack|"
                r"mac-address\s+max|qos\s+(queue|car|gts)\b|"
                r"trust\s+(dscp|8021p|cos|exp)\b|undo\s+portswitch)", low):
        return {"interface"}, "接口配置"
    if re.match(r"(authentication-mode|user\s+privilege|protocol\s+inbound|"
                r"transport\s+input|idle-timeout|screen-length|history-command|"
                r"set\s+authentication\s+password|password\b|login\b|"
                r"exec-timeout|logging\s+synchronous)", low):
        return {"user-interface", "line", "aaa"}, "登录/用户界面配置"
    if re.match(r"(interface\s+\S+|port-group\s+group-member\b|"
                r"vlan\s+\d+\s*$|ospf\b|bgp\s+\S+|"
                r"router\s+(ospf|bgp)|acl\b|ip\s+access-list|route-policy\b)", low):
        return {"system"}, "进入配置子视图"
    if low in ("system-view", "sys", "configure terminal", "conf t", "configure"):
        return {"user", "privileged"}, "进入系统视图"
    if low in ("quit", "exit", "return", "end"):
        return None, "退出视图"
    return None, "未内置视图规则"


def _enter_system_command(family: str) -> str:
    if family == "mikrotik":
        return ""  # RouterOS 无系统视图，绝不插入导航
    return "configure terminal" if family == "ios" else "system-view"


def _exit_all_command(family: str) -> str:
    if family == "mikrotik":
        return ""
    return "end" if family == "ios" else "return"


def _exit_one_command(family: str) -> str:
    if family == "mikrotik":
        return ""
    return "exit" if family == "ios" else "quit"


def _context_navigation(required: set[str], target_interface: str,
                        target_context: str, family: str,
                        vendor: str | None = None) -> tuple[list[str], dict | None, str]:
    """生成从系统视图进入目标子视图的导航行。"""
    if "interface" in required:
        if not target_interface:
            return [], None, "target_interface"
        parsed = parse_interface_target(target_interface)
        if parsed and parsed["count"] > 1:
            # 批量目标走端口组/range，一条命令覆盖整个范围
            nav = group_navigation_command(
                vendor or ("cisco" if family == "ios" else "huawei"), parsed)
            return [nav], _view("interface", parsed["label"]), ""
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


def _inverse_command(command: str, family: str,
                     vendor: str | None = None) -> str:
    """按厂商正确语法生成逆命令；拿不准返回空（标注人工核对）。

    v2.3.1 真机原案：华为 ``undo port default vlan 100`` 报 Too many
    parameters——正确形态不带 VLAN 号。很多 undo/no 形态不带原参数，
    不能机械地给原命令加前缀。
    """
    raw = (command or "").strip()
    low = raw.lower()
    vendor = normalize_vendor(vendor)
    neg = "no " if family == "ios" else "undo "
    if low.startswith("undo "):
        return raw[5:].strip()
    if low.startswith("no "):
        return raw[3:].strip()
    # ---- 接口 VLAN/链路类型：undo/no 形态不带原参数（四厂商） ----
    if re.match(r"port\s+default\s+vlan\s+\d+\s*$", low):
        return "undo port default vlan"          # 华为
    if re.match(r"port\s+link-type\s+(access|trunk|hybrid)\s*$", low):
        return "undo port link-type"             # 华为
    if re.match(r"port\s+trunk\s+pvid\s+vlan\s+\d+\s*$", low):
        return "undo port trunk pvid vlan"       # 华为
    if re.match(r"port\s+hybrid\s+pvid\s+vlan\s+\d+\s*$", low):
        return "undo port hybrid pvid vlan"      # 华为
    if re.match(r"port\s+trunk\s+allow-pass\s+vlan\s+.+", low):
        return "undo " + raw                     # 华为：带 VLAN 列表撤销
    if re.match(r"port\s+hybrid\s+(tagged|untagged)\s+vlan\s+.+", low):
        return "undo " + raw                     # 华为：带 VLAN 列表撤销
    if re.match(r"port\s+access\s+vlan\s+\d+\s*$", low):
        return "undo port access vlan"           # 华三
    if re.match(r"port\s+link-mode\s+(bridge|route)\s*$", low):
        return "undo port link-mode"             # 华三
    if re.match(r"port\s+trunk\s+permit\s+vlan\s+.+", low):
        return "undo " + raw                     # 华三：带 VLAN 列表撤销
    if re.match(r"switchport\s+access\s+vlan\s+\d+\s*$", low):
        return "no switchport access vlan"       # 思科/锐捷
    if re.match(r"switchport\s+mode\s+(access|trunk|dynamic\s+\S+)\s*$", low):
        return "no switchport mode"              # 思科/锐捷
    if re.match(r"switchport\s+trunk\s+native\s+vlan\s+\d+\s*$", low):
        return "no switchport trunk native vlan"
    if re.match(r"switchport\s+voice\s+vlan\s+\d+\s*$", low):
        return "no switchport voice vlan"
    if re.match(r"switchport\s+trunk\s+allowed\s+vlan\s+.+", low):
        return "no " + raw                       # 带列表移除对应 VLAN
    if re.match(r"switchport\s+nonegotiate\s*$", low):
        return "no switchport nonegotiate"
    if re.match(r"channel-group\s+\d+\b", low):
        return "no channel-group"
    if re.match(r"eth-trunk\s+\d+\s*$", low):
        return "undo eth-trunk"                  # 华为接口视图
    if re.match(r"stp\s+edged-port\s+enable\s*$", low):
        return "undo stp edged-port"
    if re.match(r"(speed|duplex|mtu)\s+\S+\s*$", low):
        return neg + low.split()[0]
    if re.match(r"negotiation\s+(auto|disable)\s*$", low):
        return "undo negotiation auto" if family != "ios" else ""
    # ---- 通用形态 ----
    if re.match(r"(ip|ipv6)\s+address\b", low):
        return neg + raw
    if low == "shutdown":
        return "no shutdown" if family == "ios" else "undo shutdown"
    if low.startswith(("description", "alias ")):
        return "no description" if family == "ios" else "undo description"
    if low.startswith("vlan batch"):
        return "undo " + raw if family == "cn" else ""
    if re.match(r"vlan\s+\d+\s*$", low):
        return ("undo " if family == "cn" else "no ") + raw
    if re.match(r"(ospf(?:\s+\d+)?|bgp\s+\S+|acl\b.*)$", low):
        return neg + raw
    rule = re.match(r"rule\s+(\d+)\b", low)
    if rule:
        return f"undo rule {rule.group(1)}"      # 华为/华三 ACL 按编号撤销
    if low.startswith(("lldp enable", "lldp run", "cdp run",
                       "ip route-static", "ip route ", "dhcp enable",
                       "permit ", "deny ", "peer ", "network ",
                       "area ", "import-route")):
        return neg + raw
    # sysname/hostname、未知命令等逆形态不确定：不编造，标注人工核对。
    return ""


def build_rollback_sequence(items: list[dict], family: str,
                            vendor: str | None = None) -> tuple[list[dict], list[str]]:
    """根据已规范化序列生成回退提案；无法自动反推的行明确标注。"""
    if family == "mikrotik":
        # RouterOS 回退在 _normalize_ros_sequence 内生成（无导航插入）；
        # 直调此处不编造 system-view/return 序列。
        return [], ["RouterOS 回退需人工确认原配置（建议变更前 /export 备份）。"]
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
        inverse = _inverse_command(item["command"], family, vendor=vendor)
        if item.get("is_navigation") and inverse:
            notes.append(f"回退「{item['command']}」会删除该上下文；若它在变更前已存在，请勿执行回退。")
        if not inverse:
            notes.append(f"「{item['command']}」无法自动生成可靠回退命令，需人工确认原配置后回退。")
            continue
        # 生成后经 dry-run 语法检查：可疑形态不建必错的回退单；
        # 模拟未覆盖的保留但标注需人工核对。
        try:
            from .devices.mock_syntax import judge_command
            verdict = judge_command(
                vendor or ("cisco" if family == "ios" else "huawei"),
                inverse)
        except Exception:  # noqa: BLE001 - 预演不可用不阻断回退生成
            verdict = {"verdict": "unknown", "reason": "预演不可用"}
        if verdict.get("verdict") == "suspicious":
            notes.append(
                f"「{item['command']}」的自动回退「{inverse}」经语法预演"
                f"判定可疑（{verdict.get('reason') or ''}），未纳入回退单，"
                "需人工核对正确回退写法。")
            continue
        if verdict.get("verdict") == "unknown":
            notes.append(
                f"回退「{inverse}」语法模拟未覆盖，批准前请人工核对。")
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
            parsed = parse_interface_target(str(context["target"]))
            if parsed and parsed["count"] > 1:
                nav = group_navigation_command(
                    vendor or ("cisco" if family == "ios" else "huawei"),
                    parsed)
            elif re.match(r"(?i)(port-group|interface\s+range)\b",
                          str(context["target"])):
                nav = str(context["target"])
            else:
                nav = f"interface {context['target']}"
            raw.extend([_enter_system_command(family), nav, item["command"],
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
    normalized = normalize_sequence(
        raw, vendor=vendor or ("cisco" if family == "ios" else "huawei"),
        _build_rollback=False)
    if normalized.get("ok"):
        return normalized["items"], notes
    return rollback, notes + ["回退序列自动补全未完全成功，提案前请人工核对视图。"]


def _ros_inverse(command: str) -> str:
    """RouterOS 可靠逆命令：仅 enable/disable 与 disabled=yes/no 互换。

    add/set 的逆形态依赖原值（remove [find ...] 可能误删多条），
    拿不准不编造，返回空并由回退说明标注人工核对（与现有口径一致）。
    """
    parsed = parse_ros_command(command, "mikrotik")
    if not parsed:
        return ""
    verb, args = parsed["verb"], parsed["args"].strip()
    prefix = "/" + "/".join(parsed["path"]) if parsed["path"] else ""
    if verb in ("enable", "disable") and args:
        inverse = "disable" if verb == "enable" else "enable"
        return f"{prefix}/{inverse} {args}" if prefix else f"{inverse} {args}"
    if verb == "set":
        match = re.search(r"\bdisabled=(yes|no)\b", args)
        if match:
            flipped = "no" if match.group(1) == "yes" else "yes"
            new_args = args[:match.start()] + f"disabled={flipped}" \
                + args[match.end():]
            return f"{prefix}/set {new_args.strip()}" if prefix \
                else f"set {new_args.strip()}"
    return ""


def _normalize_ros_sequence(cleaned, warnings, target_interface,
                            target_context, verification_commands,
                            build_rollback, config_mode,
                            skipped_lines) -> dict:
    """RouterOS 序列规范化：原样保留逐行，绝不插入 system-view/return
    等导航，不拆乱菜单行 + 相对 add/set 行的导出形态。"""
    items: list[dict] = []
    current = _view("user")
    for command in cleaned:
        # 相对行（菜单行后的 add/set/...）结合当前菜单上下文判定
        # 风险：/interface bridge vlan 菜单下的 add 是 fabric 变更，
        # /system 菜单下的 reset-configuration 是灾难级。
        parsed = parse_ros_command(command, "mikrotik")
        effective = command
        if parsed and not parsed["absolute"] and not parsed["nav"]:
            # 相对行结合当前菜单上下文判定，与绝对形态同口径：
            # 逐段进入的菜单行（bridge/service/user）、相对动词行
            # （set/enable/add/print 及缩写 ad/en/se/re/di）、
            # .. 回退后重入都拼成绝对 effective command 分类。
            base = str(current.get("target") or "")
            if parsed["menu_only"]:
                parts = [p for p in base.split("/") if p]
                for seg in parsed["path"]:
                    if seg == "..":
                        if parts:
                            parts.pop()
                    else:
                        parts.append(seg)
                effective = "/" + "/".join(parts) if parts else "/"
            elif parsed["verb"]:
                effective = base + "/" + command if base \
                    else "/" + command
        detail = classify_command_detail(effective, "mikrotik")
        if detail["classification"] == "dangerous":
            return {"ok": False, "kind": "blocked",
                    "classification": "dangerous",
                    "reason": f"第 {len(items) + 1} 行被拦截：{detail['reason']}",
                    "items": items, "warnings": warnings,
                    "suggested_sequence": [], "can_approve": False,
                    "blocked_command": command,
                    "risk_level": "catastrophic",
                    "risk_label": RISK_LABELS["catastrophic"],
                    "skipped_lines": skipped_lines or []}
        transition = navigation_transition(command, current, "mikrotik")
        before = current
        after = transition or current
        items.append({
            "index": len(items) + 1,
            "command": command,
            "effective_command": effective,
            "view_before": deepcopy(before),
            "view_after": deepcopy(after),
            "view_label": before.get("label") or "用户视图",
            "classification": detail["classification"],
            "risk_level": detail.get("risk_level") or "none",
            "risk_label": detail.get("risk_label") or "",
            "risk_reason": detail.get("risk_reason") or "",
            "context_missing": False,
            "auto_completed": False,
            "is_navigation": transition is not None,
            "source": "submitted",
            "status": "pending",
            "output": "",
            "error_classification": {},
        })
        current = after
    if any(re.match(r"(?i)(display|show|system-view|configure)\b", c)
           for c in cleaned):
        warnings.append("序列含 display/show/system-view 等非 RouterOS "
                        "语法，RouterOS 设备会报错，请改路径式 print/set 命令。")
    # 菜单导航行不决定整单分类：菜单行 + 相对 print 是只读序列
    # （/interface/bridge 后 print 应只读直达，不过拦成变更）；
    # 纯导航序列仍按低风险变更建单展示。
    non_nav = [item for item in items if not item["is_navigation"]]
    classification = "change" if not non_nav or any(
        item["classification"] == "change" for item in non_nav) \
        else "readonly"
    summary = next((item["command"] for item in items
                    if item["classification"] == "change"
                    and not item["is_navigation"]), cleaned[0])
    # 回退：仅可靠逆命令建单，其余逐行标注人工核对
    rollback, rollback_notes = [], []
    if build_rollback and classification == "change":
        for item in reversed(items):
            if item["classification"] != "change" or item["is_navigation"]:
                continue
            inverse = _ros_inverse(item.get("effective_command")
                                   or item["command"])
            if not inverse:
                rollback_notes.append(
                    f"「{item['command']}」无法自动生成可靠回退命令，"
                    "需人工确认原配置后回退（建议变更前先 /export 备份）。")
                continue
            detail = classify_command_detail(inverse, "mikrotik")
            rollback.append({
                "index": len(rollback) + 1,
                "command": inverse,
                "view_before": _view("user"),
                "view_after": _view("user"),
                "view_label": "用户视图",
                "classification": "change",
                "risk_level": detail.get("risk_level") or "medium",
                "risk_label": detail.get("risk_label") or "",
                "risk_reason": detail.get("risk_reason") or "",
                "context_missing": False,
                "auto_completed": False,
                "is_navigation": False,
                "source": "rollback",
                "status": "pending",
                "output": "",
                "error_classification": {},
            })
    verification = []
    for command in verification_commands or []:
        command = str(command or "").strip()
        if not command:
            continue
        ok, reason = validate_readonly_command(command, "mikrotik")
        if not ok:
            warnings.append(f"校验命令「{command}」不是只读命令，已忽略：{reason}")
            continue
        verification.append(command)
    if classification == "change" and not verification:
        for item in items:
            parsed = parse_ros_command(
                item.get("effective_command") or item["command"], "mikrotik")
            if not parsed or parsed["verb"] not in ROS_CHANGE_VERBS:
                continue
            check = {("interface", "bridge", "vlan"):
                     "/interface/bridge/vlan/print",
                     ("interface", "bridge", "port"):
                     "/interface/bridge/port/print"}.get(
                         tuple(parsed["path"]))
            if check:
                verification.append(check)
                warnings.append(
                    f"已自动加执行后校验「{check}」，批准执行完会核对生效情况。")
                break
    # 影响范围：interface= 参数与 ethernet 目标口
    interfaces: list[str] = []
    for item in items:
        for name in re.findall(r"(?i)(?:^|\s)interface=([^\s,\]]+)",
                               item["command"]):
            if name not in interfaces:
                interfaces.append(name)
        parsed = parse_ros_command(item["command"], "mikrotik")
        if parsed and parsed["path"][:2] == ["interface", "ethernet"] \
                and parsed["verb"] in ROS_CHANGE_VERBS:
            target = parsed["args"].split()[0] if parsed["args"].split() else ""
            if target and "=" not in target and not target.startswith("[") \
                    and target not in interfaces:
                interfaces.append(target)
    impact = {}
    if interfaces:
        impact = {"interfaces_label": "、".join(interfaces),
                  "interface_count": len(interfaces),
                  "summary": f"影响 {len(interfaces)} 个接口："
                             + "、".join(interfaces)}
    overall_risk = max_risk(items) if classification == "change" \
        else "none"
    return {
        "ok": True, "kind": "pending" if classification == "change" else "readonly",
        "classification": classification, "reason": "",
        "risk_level": overall_risk,
        "risk_label": RISK_LABELS.get(overall_risk, ""),
        "can_approve": classification == "change",
        "config_mode": bool(config_mode),
        "skipped_lines": skipped_lines or [],
        "vendor": "mikrotik", "family": "mikrotik",
        "target_interface": target_interface,
        "target_context": target_context,
        "summary_command": summary, "items": items, "warnings": warnings,
        "rollback_sequence": rollback, "rollback_notes": rollback_notes,
        "verification_commands": verification, "impact": impact,
    }


def normalize_sequence(commands, vendor: str | None = None,
                       target_interface: str = "", target_context: str = "",
                       verification_commands=None, _build_rollback: bool = True,
                       config_mode: bool = False, skipped_lines=None) -> dict:
    """规范化并校验命令序列。

    返回 ok=True 时 items 可直接存审批单（逐行含视图与风险等级，整体
    risk_level 为逐行最高）；ok=False 时 kind 为 blocked（仅灾难级硬
    拦截）/needs_input（缺目标上下文），并给 suggested_sequence 与
    can_approve，拦截原因必须对用户可见。服务端绝不编造接口名。
    config_mode=True（整段配置粘贴）时，缺上下文/解析存疑的行不整段
    拒绝：保留在序列中并标 context_missing + 警告，审批时逐行确认。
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
        # 分号/&& 拼接拆成逐行，审批卡逐行展示，不再整条硬拦截；
        # description 等文本命令参数中的符号不拆，引号内符号不拆
        # （RouterOS comment="a;b"）；RouterOS 的 &&/|| 是 where
        # 逻辑符，只按分号拆。
        if not command.lower().startswith(
                ("description", "remark", "banner", "header", "alias ")):
            ros = normalize_vendor(vendor) in MIKROTIK_VENDORS \
                or command.startswith("/")
            parts = _split_joined(command, ros=ros)
            if len(parts) > 1:
                warnings.append(
                    f"拼接命令已拆成 {len(parts)} 行逐行审批：{command}")
                cleaned.extend(parts)
                continue
        cleaned.append(command)
    if not cleaned:
        return {"ok": False, "kind": "blocked", "classification": "dangerous",
                "reason": "命令序列为空", "items": [], "warnings": warnings,
                "suggested_sequence": [], "can_approve": False,
                "risk_level": "catastrophic",
                "skipped_lines": skipped_lines or []}
    if len(cleaned) > MAX_SEQUENCE_LINES:
        return {"ok": False, "kind": "blocked", "classification": "dangerous",
                "reason": f"命令序列过长（{len(cleaned)} 行，上限 "
                          f"{MAX_SEQUENCE_LINES} 行），请分段提交审批",
                "items": [], "warnings": warnings, "suggested_sequence": [],
                "can_approve": False, "risk_level": "catastrophic",
                "skipped_lines": skipped_lines or []}

    vendor = normalize_vendor(vendor)
    family = syntax_family(vendor, cleaned)
    if family == "mikrotik":
        return _normalize_ros_sequence(
            cleaned, warnings,
            str(target_interface or "").strip(),
            str(target_context or "").strip(),
            verification_commands, _build_rollback, config_mode,
            skipped_lines)
    # v2.1：逐口展开的相同配置合并为端口组/range（98 行 → 5 行）
    cleaned, compress_notes = _compress_port_groups(cleaned, vendor)
    warnings.extend(compress_notes)
    target_interface = str(target_interface or "").strip()
    target_context = str(target_context or "").strip()
    current = _view("privileged" if family == "ios" else "user")
    items: list[dict] = []

    def add_item(command: str, before: dict, after: dict, auto: bool,
                 source: str = "submitted", context_missing: bool = False) -> dict:
        detail = classify_command_detail(command, vendor)
        item = {
            "index": len(items) + 1,
            "command": command,
            "view_before": deepcopy(before),
            "view_after": deepcopy(after),
            "view_label": before.get("label") or VIEW_LABELS.get(before.get("kind"), ""),
            "classification": detail["classification"],
            "risk_level": detail.get("risk_level") or "none",
            "risk_label": detail.get("risk_label") or "",
            "risk_reason": detail.get("risk_reason") or "",
            "context_missing": bool(context_missing),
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
                    "suggested_sequence": [], "can_approve": False,
                    "blocked_command": command,
                    "risk_level": "catastrophic",
                    "risk_label": RISK_LABELS["catastrophic"],
                    "skipped_lines": skipped_lines or []}
        transition = navigation_transition(command, current, family)
        low = command.lower()
        required, rule_label = required_views(command, vendor)
        # v2.1 包含关系校验：目标是范围/列表时，序列内单个接口落在
        # 范围内即一致，绝不拦截；真正落在范围外也只用人话提醒并
        # 按序列原文建单，由审批确认影响范围，不硬拦。
        iface_match = re.match(r"(?i)interface\s+(\S+)$", command)
        if iface_match and target_interface:
            inside = interface_in_target(iface_match.group(1),
                                         target_interface)
            if inside is False:
                warnings.append(
                    f"注意：序列里要改的接口 {iface_match.group(1)} 不在"
                    f"声明的目标范围 {target_interface} 内。已按序列原文"
                    "建单，批准前请确认影响范围对不对。")
        if transition is not None:
            # 进入子视图必须先在系统视图；自动补 system-view/configure terminal。
            if transition["kind"] in ("interface", "vlan", "ospf", "bgp", "acl",
                                      "aaa", "user-interface", "line",
                                      "route-policy", "other-config") \
                    and current["kind"] not in ("system", "other-config") \
                    and transition.get("parent") != current["kind"]:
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
            elif current["kind"] not in ("user", "privileged", "system") \
                    and "interface" not in required \
                    and required != {"system"}:
                # 已在配置子视图（如 DHCP 地址池/AAA）内，子行按当前视图
                # 执行，不因规则表归类不同被拽出视图（整段配置常见）。
                warnings.append(
                    f"「{command}」按当前{current['label']}执行，请审批时确认。")
            elif required - {"system"}:
                nav, after, missing = _context_navigation(
                    required, target_interface, target_context, family,
                    vendor=vendor)
                if missing and config_mode:
                    # 整段配置：缺上下文行单独标出请审批确认，不整段拒绝。
                    warnings.append(
                        f"「{command}」缺少目标上下文（{rule_label}），"
                        f"将按{current['label']}执行，审批时请确认或先补全视图。")
                    add_item(command, current, current, False,
                             context_missing=True)
                    continue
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
                        "missing_field": missing, "can_approve": True,
                        "risk_level": detail.get("risk_level") or "medium",
                        "skipped_lines": skipped_lines or [],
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
    rollback, rollback_notes = (
        build_rollback_sequence(items, family, vendor=vendor)
        if _build_rollback else ([], []))
    verification = []
    for command in verification_commands or []:
        command = str(command or "").strip()
        if not command:
            continue
        ok, reason = validate_readonly_command(command, vendor)
        if not ok:
            warnings.append(f"校验命令「{command}」不是只读命令，已忽略：{reason}")
            continue
        verification.append(command)
    # 批量划 VLAN 未带校验命令时自动补。v2.3.1：优先证据最直接的
    # display vlan <id> / show vlan id <id>（成员接口清单可逐口核对），
    # 不再用 display port vlan 数「提到 VLAN 的行数」猜生效数。
    if classification == "change" and not verification:
        vlan_ids = []
        for item in items:
            match = re.match(
                r"(?i)(?:port\s+default\s+vlan|port\s+access\s+vlan|"
                r"switchport\s+access\s+vlan)\s+(\d+)", item["command"])
            if match and int(match.group(1)) not in vlan_ids:
                vlan_ids.append(int(match.group(1)))
        for vlan_id in vlan_ids:
            auto_check = (f"show vlan id {vlan_id}" if family == "ios"
                          else f"display vlan {vlan_id}")
            verification.append(auto_check)
            warnings.append(
                f"已自动加执行后校验「{auto_check}」，批准执行完会核对"
                "VLAN 生效情况并汇总给你。")
    impact = _sequence_impact(items, target_interface)
    overall_risk = max_risk(items)
    return {
        "ok": True, "kind": "pending" if classification == "change" else "readonly",
        "classification": classification, "reason": "",
        "risk_level": overall_risk, "risk_label": RISK_LABELS.get(overall_risk, ""),
        "can_approve": classification == "change",
        "config_mode": bool(config_mode),
        "skipped_lines": skipped_lines or [],
        "vendor": vendor, "family": family,
        "target_interface": target_interface, "target_context": target_context,
        "summary_command": summary, "items": items, "warnings": warnings,
        "rollback_sequence": rollback, "rollback_notes": rollback_notes,
        "verification_commands": verification, "impact": impact,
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


# ------------------------------------------------------------------ 整段配置解析

_CONFIG_PREFIXES = (
    "system-view", "sysname", "hostname", "interface", "vlan", "aaa",
    "user-interface", "line ", "ospf", "bgp", "isis", "acl", "ip ",
    "ipv6 ", "undo ", "no ", "shutdown", "description", "port ",
    "switchport", "stp ", "dhcp", "lldp", "snmp-agent", "info-center",
    "ntp", "clock", "banner", "header", "local-user", "username",
    "radius-server", "hwtacacs-server", "ssh ", "stelnet", "telnet",
    "http", "rule ", "permit", "deny", "peer ", "network ", "area ",
    "import-route", "route-policy", "ip-prefix", "traffic", "qos",
    "authentication", "authorization", "accounting", "domain ",
    "gateway-list", "dns-list", "lease", "option ", "speed", "duplex",
    "mtu", "negotiation", "flow-control", "eth-trunk", "lacp", "mode ",
    "trust ", "storm-control", "loopback-detect", "portswitch",
    "configure", "conf t", "router ", "enable", "save", "write",
    "quit", "exit", "return", "end", "commit", "reset ", "delete",
    "copy ", "startup", "boot-loader", "password", "set ", "protocol",
    "transport", "idle-timeout", "screen-length", "history-command",
    "user privilege", "service-scheme", "domain-name", "port-group",
    # RouterOS /export 形态：菜单行（/interface bridge port）+ 相对行
    "/", "add ", "remove ", "enable ", "disable ", "unset ", "move ",
)
_HEADER_PATTERNS = [
    re.compile(r"(?i)^!?\s*software version"),
    re.compile(r"(?i)^version\s+[\d.]+"),
    re.compile(r"(?i)^(building configuration|current configuration|"
               r"running configuration|last configuration|"
               r"nvram config last updated)"),
    re.compile(r"(?i)^time\s*[:：]"),
    re.compile(r"^[-=*_]{4,}$"),
    re.compile(r"(?i)^(sysname|hostname)\s+\S+\s*$"),  # 保留，见下
]
_PROMPT_RE = re.compile(
    r"^(?:\[[^\]@\s]+@[^\]\s]+\]\s*(?:<SAFE>\s*)?(?:/[^\s>]*)?\s*>\s*|"
    r"<[^>\r\n]{1,80}>|\[[^\]\r\n]{1,100}\]|"
    r"[\w.\-]{1,80}(?:\([^)]{1,40}\))?[>#])\s*")
_LINE_NO_RE = re.compile(r"^\d{1,5}\s*[.)、:：]\s+|^\d{1,5}\s{2,}(?=[A-Za-z])")
_APPLY_WORDS = ("应用", "下发", "执行", "刷进去", "刷入", "配置到", "配到",
                "改成这样", "按这个", "照这个", "帮我配", "帮我改", "生效",
                "apply", "deploy", "push")
_ANALYZE_WORDS = ("分析", "看看", "解释", "检查", "有没有问题", "对不对",
                  "什么意思", " review", "analyze", "check")


def _looks_like_config_line(command: str) -> bool:
    low = command.strip().lower()
    return low.startswith(_CONFIG_PREFIXES)


def _strip_trailing_comment(command: str) -> str:
    """剥整段配置行尾注释，只留命令本体。

    行尾中文注释（# 办公网、// 上联口、无标记的尾随中文）只剥
    注释保留命令，不整行丢弃。description/remark/banner/header/
    alias 的参数本身是文本（含中文/#）不剥；引号内 #（如
    comment="上联 #1"）不剥；ACL 序号行保留序号与规则本体，
    只剥其后注释。"""
    low = command.lower()
    if low.startswith(("description", "remark", "banner", "header",
                       "alias ", "sysname", "hostname", "local-user",
                       "username")):
        return command
    # ACL remark 形态（rule 10 remark 中文 / access-list 100
    # remark 中文）的中文是规则说明本体，不剥
    if re.search(r"\bremark\b", low):
        return command
    # 引号感知扫描：找引号外的 # 或 // 注释起点（须空白分隔，
    # 密码/URL 内的 #、// 不算），或首个引号外中文字符
    quote = None
    i, n = 0, len(command)
    cut = None
    while i < n:
        ch = command[i]
        if quote:
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "#" and i > 0 and command[i - 1] in " \t":
            cut = i
            break
        if command.startswith("//", i) and i > 0 \
                and command[i - 1] in " \t":
            cut = i
            break
        if "\u4e00" <= ch <= "\u9fff":
            # 占位符内中文（【待填：接口】、<待填>）是命令本体
            head = command[:i]
            if head.rfind("【") > head.rfind("】") or \
                    head.rfind("<") > head.rfind(">") or \
                    head.rfind("{{") > head.rfind("}}"):
                i += 1
                continue
            cut = i
            break
        i += 1
    if cut is None:
        return command
    head = command[:cut].rstrip()
    head = re.sub(r"(?:#|//|/\*|;)\s*$", "", head).rstrip()
    if not head:
        return command
    # 只有命令本体像配置行时才剥（散文行仍按无法解析跳过）
    if _looks_like_config_line(head) or head.startswith("/") \
            or re.match(r"(?i)(rule\s+\d+|\d+\s+(permit|deny)|"
                        r"add|set|remove|enable|disable)\b", head):
        return head
    return command


def parse_config_text(text: str, vendor: str | None = None) -> dict:
    """解析用户粘贴的整段设备配置，容错提取可执行命令序列。

    处理：Markdown 代码围栏、提示符前缀（<HUAWEI> / [HUAWEI-GE0/0/1] /
    Switch(config)#）、行号、# / ! 分隔与注释、空行、display 输出头、
    缩进层级（子行去缩进，视图由序列规范化按块补全）。
    解析不了的行（散文/意图说明/回显头）单独列入 skipped 并说明原因，
    不整段拒绝。返回 commands / skipped / detected_vendor / is_config。
    """
    commands: list[str] = []
    skipped: list[dict] = []
    config_like = 0
    for raw_line in str(text or "").splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("```"):
            continue
        indented = line[:1] in (" ", "\t")
        command = _LINE_NO_RE.sub("", stripped, count=1).strip()
        command = _PROMPT_RE.sub("", command, count=1).strip()
        command = _LINE_NO_RE.sub("", command, count=1).strip()
        if not command:
            continue
        if command in ("#", "!") or command.startswith(("#", "!")):
            skipped.append({"line": stripped, "reason": "注释/分隔行"})
            continue
        # 行尾注释只剥注释保留命令（中文注释不整行丢弃）
        command = _strip_trailing_comment(command)
        low = command.lower()
        if any(pat.search(command) for pat in _HEADER_PATTERNS[:-1]):
            skipped.append({"line": stripped, "reason": "配置回显头，非命令"})
            continue
        if re.match(r"(?i)^(display|show)\s+", command):
            skipped.append({"line": stripped, "reason": "查看命令（回显来源），非配置"})
            continue
        # 占位行是合法提案行（批准时拦截），不按中文文本行跳过：
        # 【待填:…】全角冒号/空值、<待填>、[待填]、{{接口}}、零宽
        # 夹带等新形态一并先挖掉占位片段再查中文；引号内中文
        # （RouterOS comment="上联口"）同样是合法参数值。
        without_placeholders = command
        for start, end in reversed(_placeholder_spans(command)):
            without_placeholders = (without_placeholders[:start] + " "
                                    + without_placeholders[end:])
        has_cjk = bool(re.search(
            r"[\u4e00-\u9fff]",
            _ros_strip_quoted(without_placeholders)))
        if has_cjk and not low.startswith(
                ("description", "remark", "sysname", "hostname", "banner",
                 "header", "alias ", "local-user", "username")) \
                and not re.search(r"\bremark\b", low):
            skipped.append({"line": stripped,
                            "reason": "无法解析为设备命令的文本行"})
            continue
        commands.append(command)
        if indented or _looks_like_config_line(command):
            config_like += 1
    detected = ""
    joined = "\n".join(commands).lower()
    if re.search(r"(?m)^/(interface|ip|ipv6|system|user|routing|queue|"
                 r"tool|export)\b", joined):
        detected = "mikrotik"
    elif re.search(r"(?m)^(sysname|system-view|user-interface|"
                 r"interface (gigabitethernet|xgigabitethernet)\d+/\d+/)", joined):
        detected = "huawei" if re.search(r"interface \w+0/0/", joined) else "h3c"
        if "sysname" in joined and not re.search(r"interface \w+0/0/", joined):
            detected = normalize_vendor(vendor) if vendor else "huawei"
    elif re.search(r"(?m)^(hostname|configure terminal|switchport|"
                   r"router (ospf|bgp)|line vty)", joined):
        detected = normalize_vendor(vendor) if normalize_vendor(vendor) in IOS_VENDORS else "cisco"
    is_config = len(commands) >= 3 and config_like >= max(2, len(commands) * 0.5)
    if len(commands) >= 2 and re.search(
            r"(?im)^(interface|vlan|aaa|user-interface|ospf|acl)\b", joined):
        is_config = True
    if len(commands) >= 2 and detected == "mikrotik":
        is_config = True
    return {"commands": commands, "skipped": skipped,
            "detected_vendor": detected, "is_config": bool(is_config),
            "config_line_count": len(commands)}


def config_intent(text: str) -> str:
    """整段配置的意图判定：apply（下发）/ analyze（分析）/ unknown。

    只看配置行之外的说明文字；无说明文字的纯配置粘贴按 apply 处理
    （用户给配置=要下发，走审批），明确说分析/看看则不自动提案。
    """
    prose_lines = []
    for raw in str(text or "").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("```"):
            continue
        command = _PROMPT_RE.sub("", stripped, count=1).strip()
        if _looks_like_config_line(command) and not re.search(
                r"[\u4e00-\u9fff]", command.split(None, 1)[0] if command else ""):
            continue
        prose_lines.append(stripped)
    prose = " ".join(prose_lines).lower()
    if any(word in prose for word in _ANALYZE_WORDS):
        return "analyze"
    if any(word in prose for word in _APPLY_WORDS):
        return "apply"
    return "unknown"
