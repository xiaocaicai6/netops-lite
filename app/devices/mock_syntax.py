"""Mock 配置命令语法判定（dry-run 预演用，v1.9.1 / 升级方案 3.2）。

盘点：既有 MockTransport 只做视图状态机 + 配置行合并，任何命令都
「执行成功」，无法预演语法错误。本模块补齐四厂商常见配置命令的
语法判定，dry-run 逐行给出三种结论：

- ok：模拟覆盖且语法合法（预期真机接受）；
- suspicious：可疑语法（错厂商语法、IP/掩码非法、VLAN 越界、
  缺参数、占位符未填等），预期真机报错；
- unknown：模拟未覆盖，如实标注，绝不假装通过。

判定口径：只管「语法对不对」，不管「顺序/视图对不对」（视图校验
在 command_policy.normalize_sequence，两者在预演结果中分开呈现）。
厂商族：华为/华三为 cn 族（VRP/Comware），锐捷/思科为 ios 族；
同族内再区分厂商专有语法（如华为 port link-type vs 华三
port link-mode，写反标可疑）。常见缩写（sys/conf t/int）真机接受，
判 ok；生僻缩写落 unknown，不误判可疑。
"""
import ipaddress
import re

VERDICTS = ("ok", "suspicious", "unknown")
VERDICT_LABELS = {"ok": "模拟通过", "suspicious": "可疑语法",
                  "unknown": "模拟未覆盖"}

_CN = {"huawei", "h3c"}
_IOS = {"ruijie", "cisco"}
_MIKROTIK = {"mikrotik", "routeros", "ros"}


def _ok(reason="语法合法，模拟预期真机接受"):
    return {"verdict": "ok", "label": VERDICT_LABELS["ok"], "reason": reason}


def _bad(reason):
    return {"verdict": "suspicious", "label": VERDICT_LABELS["suspicious"],
            "reason": reason}


def _unknown(reason="模拟未覆盖该命令语法，无法预演，真机结果未知"):
    return {"verdict": "unknown", "label": VERDICT_LABELS["unknown"],
            "reason": reason}


def _valid_ip(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except (ValueError, TypeError):
        return False


def _valid_mask(text):
    """点分掩码合法性：合法 IP 且二进制连续 1。"""
    if not _valid_ip(text):
        return False
    bits = "".join(f"{int(part):08b}" for part in text.split("."))
    return "01" not in bits


def _check_ip_address(rest: str, family: str):
    """ip address 参数校验，返回判定或 None（形态不识别时）。"""
    parts = rest.split()
    if not parts:
        return _bad("ip address 缺 IP 地址参数")
    addr = parts[0]
    if "/" in addr:
        ip_part, _, prefix = addr.partition("/")
        if family == "ios":
            return _bad("思科/锐捷 ip address 不支持 CIDR 写法，"
                        "应写 ip address <IP> <点分掩码>")
        if not _valid_ip(ip_part) or not prefix.isdigit() \
                or not (0 <= int(prefix) <= 32):
            return _bad(f"IP 地址/前缀不合法：{addr}")
        return _ok()
    if not _valid_ip(addr):
        return _bad(f"IP 地址不合法：{addr}")
    if len(parts) < 2:
        return _bad("ip address 缺子网掩码")
    mask = parts[1]
    if mask.isdigit():
        if family == "ios":
            return _bad("思科/锐捷 ip address 掩码应为点分十进制，"
                        "不能写前缀长度数字")
        if not (0 <= int(mask) <= 32):
            return _bad(f"掩码前缀长度越界：{mask}（应为 0-32）")
        return _ok()
    if not _valid_mask(mask):
        return _bad(f"子网掩码不合法（非连续掩码）：{mask}")
    return _ok()


def _check_vlan_ids(text: str):
    """VLAN ID 列表校验（空格/逗号/连字符范围）。"""
    ids = []
    for token in re.split(r"[\s,]+", text.strip()):
        if not token:
            continue
        if token.lower() in ("to", "all"):
            continue
        range_match = re.fullmatch(r"(\d+)-(\d+)", token)
        if range_match:
            ids.extend([int(range_match.group(1)), int(range_match.group(2))])
        elif token.isdigit():
            ids.append(int(token))
        else:
            return _bad(f"VLAN ID 不合法：{token}")
    if not ids:
        return _bad("缺 VLAN ID")
    for vlan_id in ids:
        if not (1 <= vlan_id <= 4094):
            return _bad(f"VLAN ID 越界：{vlan_id}（应为 1-4094）")
    return _ok()


# ------------------------------------------------------------------ 通用可疑

_PLACEHOLDER_RE = re.compile(r"<[^>]+>|\bx\.x\.x\.x\b|\bTODO\b|待填|待补充",
                             re.I)


def _generic_suspicious(cmd: str, low: str):
    if _PLACEHOLDER_RE.search(cmd) and not low.startswith(
            ("description", "banner", "header")):
        return _bad("命令含未填写的占位符（<...> / x.x.x.x / TODO），"
                    "真机必然报错，请填实参数")
    if cmd.count('"') % 2 == 1 or cmd.count("'") % 2 == 1:
        return _bad("命令含未闭合的引号")
    # 中文字符出现在非文本类命令中多为粘贴说明误入；引号内中文是
    # 合法参数值（RouterOS comment="上联口"），先剥掉再判定。
    if re.search(r"[\u4e00-\u9fff]", re.sub(r'"[^"]*"', '""', cmd)) \
            and not low.startswith(
            ("description", "banner", "header", "remark", "alias")):
        return _bad("命令含中文字符（非 description/banner 文本），"
                    "疑似说明文字误入命令序列")
    return None


# ------------------------------------------------------------------ cn 族

# cn 族已知命令前缀（华为/华三通用部分）：命中判 ok（参数级校验
# 在 _judge_cn 中对关键命令单独做）
_CN_OK_PREFIXES = (
    "system-view", "sys", "quit", "return", "save", "sysname",
    "vlan", "interface", "port-group", "description", "shutdown", "undo shutdown",
    "ip address", "undo ip address", "ip route-static", "undo ip route-static",
    "ospf", "bgp", "isis", "rip", "area", "network", "peer", "import-route",
    "acl", "rule", "user-interface", "authentication-mode",
    "protocol inbound", "idle-timeout", "aaa", "local-user",
    "password", "service-type", "authorization-attribute",
    "ssh", "stelnet", "telnet server", "snmp-agent", "ntp-service",
    "info-center", "clock timezone", "domain", "radius", "hwtacacs",
    "traffic-policy", "traffic classifier", "traffic behavior",
    "qos", "eth-trunk", "port link-aggregation", "speed", "duplex",
    "negotiation", "mtu", "dhcp", "ip pool", "gateway-list", "dns-list",
    "lease", "excluded-ip-address", "static-bind", "lldp", "stp",
    "port", "undo port", "undo vlan", "undo stp", "undo lldp",
    "undo dhcp", "undo description", "undo sysname", "undo acl",
    "undo ospf", "undo bgp", "undo snmp-agent", "undo ntp-service",
    "undo info-center", "undo local-user", "undo user-interface",
    "commit", "screen-length", "header", "banner", "alias",
    "route-policy", "ip-prefix", "apply", "if-match", "node",
    "security-policy", "source-zone", "destination-zone", "action",
    "service", "firewall", "ipsec", "ike", "tunnel-protocol",
    "gre", "source", "destination", "mpls", "ldp", "vsi", "bridge-domain",
    "mac-address", "arp", "ip binding", "dhcp snooping",
    "port-security", "storm-control", "broadcast-suppression",
    "multicast-suppression", "unicast-suppression", "loopback-detect",
    "bpdu", "root-protection", "loop-protection", "edged-port",
    "mirroring", "observe-port", "flow", "netstream", "sflow",
    "undo shutdown", "undo speed", "undo duplex", "undo mtu",
    "primary", "secondary", "sub", "vrrp", "track", "bfd",
    "nqa", "test-instance", "probe", "clock datetime", "display",
    "ping", "tracert", "reset", "debugging", "terminal",
    "super", "enable", "copy", "dir", "more", "startup",
    "boot-loader", "reload", "reboot", "delete", "rename",
    "format", "factory-reset",
)
# 华为专有（华三设备上出现可疑）
_HUAWEI_ONLY = (
    ("port link-type", "华为写法；华三应为 port link-mode bridge 后用 "
                       "port access/trunk 配置"),
    ("port default vlan", "华为写法；华三应为 port access vlan"),
    ("port trunk allow-pass", "华为写法；华三应为 port trunk permit vlan"),
    ("port hybrid", "华为写法；华三无 port hybrid，改用 access/trunk"),
    ("stelnet", "华为写法；华三为 ssh server enable"),
    ("vlanif", "华为接口名；华三应为 Vlan-interface"),
    ("eth-trunk", "华为聚合口名；华三应为 Bridge-Aggregation"),
)
# 华三专有（华为设备上出现可疑）
_H3C_ONLY = (
    ("port link-mode", "华三写法；华为应为 port link-type"),
    ("port access vlan", "华三写法；华为应为 port default vlan"),
    ("port trunk permit", "华三写法；华为应为 port trunk allow-pass vlan"),
    ("vlan-interface", "华三接口名；华为应为 Vlanif"),
    ("bridge-aggregation", "华三聚合口名；华为应为 Eth-Trunk"),
    ("ssh server enable", "华三写法；华为应为 stelnet server enable"),
    ("line vty", "华三/思科写法；华为应为 user-interface vty"),
)


def _judge_cn(vendor: str, cmd: str, low: str):
    if low.startswith("/"):
        return _bad("错厂商语法：路径式命令是 MikroTik RouterOS 语法，"
                    "华为/华三应为 display/system-view 等")
    # ios 族语法误入 cn 设备
    ios_markers = [
        ("configure terminal", "思科/锐捷写法；华为/华三应为 system-view"),
        ("conf t", "思科/锐捷写法；华为/华三应为 system-view"),
        ("hostname", "思科/锐捷写法；华为/华三应为 sysname"),
        ("switchport", "思科/锐捷写法；华为/华三用 port link-type/"
                       "port link-mode 等"),
        ("no shutdown", "思科/锐捷写法；华为/华三应为 undo shutdown"),
        ("show ", "思科/锐捷只读命令；华为/华三应为 display"),
        ("spanning-tree", "思科/锐捷写法；华为/华三应为 stp"),
        ("ip route ", "思科/锐捷写法；华为/华三应为 ip route-static"),
        ("line vty", None),  # 华三可用，单独处理
        ("transport input", "思科/锐捷写法；华为/华三应为 protocol inbound"),
        ("login local", "思科/锐捷写法；华为/华三用 authentication-mode aaa"),
        ("enable secret", "思科写法；华为/华三用 local-user/password"),
        ("snmp-server", "思科/锐捷写法；华为/华三应为 snmp-agent"),
        ("ntp server", "思科/锐捷写法；华为/华三应为 ntp-service unicast-server"),
        ("logging host", "思科/锐捷写法；华为/华三应为 info-center loghost"),
        ("write memory", "思科写法；华为/华三应为 save"),
        ("copy running-config", "思科写法；华为/华三应为 save"),
    ]
    for marker, hint in ios_markers:
        if low.startswith(marker) and hint:
            return _bad(f"错厂商语法：{hint}")
        if low.startswith("no ") and marker == "no shutdown":
            return _bad("错厂商语法：华为/华三撤销用 undo，不用 no")
    if low.startswith("no "):
        return _bad("错厂商语法：华为/华三撤销配置用 undo 开头，不用 no")
    # 同族厂商专有
    if vendor == "h3c":
        for marker, hint in _HUAWEI_ONLY:
            if marker in low:
                return _bad(f"错厂商语法：{hint}")
    if vendor == "huawei":
        for marker, hint in _H3C_ONLY:
            if marker in low:
                return _bad(f"错厂商语法：{hint}")
    # undo 形态不带原参数（v2.3.1 真机原案：undo port default vlan 100
    # 报 Too many parameters，正确为 undo port default vlan）
    for pattern, correct in (
            (r"undo\s+port\s+default\s+vlan\s+\d+\s*$",
             "undo port default vlan"),
            (r"undo\s+port\s+link-type\s+(access|trunk|hybrid)\s*$",
             "undo port link-type"),
            (r"undo\s+port\s+trunk\s+pvid\s+vlan\s+\d+\s*$",
             "undo port trunk pvid vlan"),
            (r"undo\s+port\s+hybrid\s+pvid\s+vlan\s+\d+\s*$",
             "undo port hybrid pvid vlan"),
            (r"undo\s+description\s+\S.*$", "undo description"),
            (r"undo\s+shutdown\s+\S.*$", "undo shutdown")):
        if re.match(pattern, low):
            return _bad(f"undo 形态不带原参数，应写「{correct}」")
    # 关键参数校验
    if low.startswith("ip address"):
        return _check_ip_address(cmd[len("ip address"):].strip(), "cn")
    if low.startswith("undo ip address"):
        return _ok()
    if re.match(r"vlan\s+batch\b", low):
        return _check_vlan_ids(cmd.split(None, 2)[2] if len(cmd.split()) > 2
                               else "")
    if re.match(r"vlan\s+\S", low):
        return _check_vlan_ids(cmd.split(None, 1)[1])
    if low in ("vlan", "interface", "description", "sysname", "acl",
               "user-interface", "local-user"):
        return _bad(f"{cmd} 缺参数")
    if low.startswith("interface range "):
        return _ok("批量接口范围语法合法")
    if low.startswith("interface "):
        name = cmd.split(None, 1)[1].strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9\-]*(?:\d+(?:/\d+){0,3})?"
                            r"(?:\.\d+)?", name):
            return _bad(f"接口名形态可疑：{name}")
        return _ok()
    if low.startswith("ip route-static"):
        parts = cmd.split()
        ips = [p for p in parts if _valid_ip(p)]
        if len(parts) < 4 or not ips:
            return _bad("ip route-static 参数不足（应为 目的网段 掩码 下一跳）")
        return _ok()
    if low.startswith("description") and len(cmd.split()) < 2:
        return _bad("description 缺描述文本")
    for prefix in _CN_OK_PREFIXES:
        if low == prefix or low.startswith(prefix + " ") \
                or low.startswith(prefix + "\t"):
            return _ok()
    # undo <已知命令> 形态
    if low.startswith("undo "):
        inner = low[5:]
        if any(inner == p or inner.startswith(p + " ")
               for p in _CN_OK_PREFIXES):
            return _ok()
    return _unknown()


# ------------------------------------------------------------------ ios 族

_IOS_OK_PREFIXES = (
    "enable", "configure terminal", "conf t", "configure", "end", "exit",
    "hostname", "vlan", "name", "interface", "description", "shutdown",
    "no shutdown", "ip address", "no ip address", "switchport",
    "spanning-tree", "lldp", "cdp", "ip route", "no ip route",
    "router", "network", "neighbor", "redistribute", "access-list",
    "ip access-list", "ip access-group", "permit", "deny", "remark",
    "line", "login", "transport input", "exec-timeout", "password",
    "username", "enable secret", "enable password",
    "service password-encryption", "service", "snmp-server", "ntp server",
    "ntp", "logging", "clock timezone", "aaa", "radius-server",
    "tacacs-server", "ip dhcp", "default-router", "dns-server", "lease",
    "channel-group", "mtu", "speed", "duplex", "standby", "ip helper-address",
    "storm-control", "errdisable", "banner", "archive", "crypto",
    "ip ssh", "ip domain-name", "ip name-server", "copy", "write",
    "reload", "boot", "ip routing", "ip cef", "ipv6", "mpls",
    "track", "bfd", "vrf", "route-map", "match", "set", "policy-map",
    "class-map", "class", "priority", "bandwidth", "shape", "police",
    "ip policy", "ip nat", "ip inspect", "zone", "parameter-map",
    "mac address-table", "arp", "ip arp", "port-security",
    "switchport port-security", "dhcp snooping", "ip dhcp snooping",
    "ip arp inspection", "monitor session", "flow", "ip flow",
    "sflow", "no", "show", "ping", "traceroute", "clear", "debug",
    "terminal", "dir", "more", "delete", "rename", "format",
    "enable service", "ssh-server", "telnet-server", "web-management",
    "snmp", "syslog", "info-center", "management", "stack",
    "virtual-system", "vsf", "mad", "irf", "member", "priority",
)


def _judge_ios(vendor: str, cmd: str, low: str):
    if low.startswith("/"):
        return _bad("错厂商语法：路径式命令是 MikroTik RouterOS 语法，"
                    "思科/锐捷应为 show/configure terminal 等")
    cn_markers = [
        ("system-view", "华为/华三写法；思科/锐捷应为 configure terminal"),
        ("sysname", "华为/华三写法；思科/锐捷应为 hostname"),
        ("undo ", "华为/华三撤销写法；思科/锐捷用 no 开头"),
        ("display ", "华为/华三只读命令；思科/锐捷应为 show"),
        ("port link-type", "华为写法；思科/锐捷应为 switchport mode"),
        ("port link-mode", "华三写法；思科/锐捷应为 switchport mode"),
        ("port default vlan", "华为写法；思科/锐捷应为 switchport access vlan"),
        ("port trunk allow-pass", "华为写法；思科/锐捷应为 "
                                  "switchport trunk allowed vlan"),
        ("port access vlan", "华三写法；思科/锐捷应为 switchport access vlan"),
        ("ip route-static", "华为/华三写法；思科/锐捷应为 ip route"),
        ("user-interface", "华为写法；思科/锐捷应为 line vty/console"),
        ("protocol inbound", "华为/华三写法；思科/锐捷应为 transport input"),
        ("authentication-mode", "华为/华三写法；思科/锐捷用 login/login local"),
        ("snmp-agent", "华为/华三写法；思科/锐捷应为 snmp-server"),
        ("ntp-service", "华为/华三写法；思科/锐捷应为 ntp server"),
        ("info-center", "华为/华三写法；思科/锐捷应为 logging"),
        ("vlan batch", "华为写法；思科/锐捷逐个 vlan <id> 或 vlan <id,id>"),
        ("stelnet", "华为写法；思科/锐捷用 ip ssh / enable service ssh-server"),
        ("save", "华为/华三写法；思科/锐捷应为 write memory / copy "
                 "running-config startup-config"),
        ("return", "华为/华三写法；思科/锐捷应为 end"),
        ("quit", "华为/华三写法；思科/锐捷应为 exit"),
        ("local-user", "华为/华三写法；思科/锐捷应为 username"),
        ("dhcp enable", "华为/华三写法；思科/锐捷用 ip dhcp pool/service dhcp"),
        ("stp enable", "华为/华三写法；思科/锐捷应为 spanning-tree mode"),
        ("lldp enable", "华为写法；思科/锐捷应为 lldp run"),
    ]
    for marker, hint in cn_markers:
        if low == marker.strip() or low.startswith(marker):
            # 锐捷部分命令与 cn 接近：info-center/lldp enable 锐捷可用
            if vendor == "ruijie" and marker in ("info-center", "lldp enable"):
                return _ok()
            return _bad(f"错厂商语法：{hint}")
    if vendor == "cisco" and low.startswith("enable service"):
        return _bad("锐捷写法；思科启用 SSH 用 ip ssh version + "
                    "crypto key generate rsa")
    if vendor == "ruijie" and low.startswith("crypto key generate"):
        return _unknown("锐捷 SSH 密钥生成语法模拟未覆盖，"
                        "常见为 enable service ssh-server")
    if low.startswith("ip address"):
        return _check_ip_address(cmd[len("ip address"):].strip(), "ios")
    if re.match(r"vlan\s+\S", low):
        return _check_vlan_ids(cmd.split(None, 1)[1])
    if low in ("vlan", "interface", "description", "hostname", "line",
               "router", "access-list"):
        return _bad(f"{cmd} 缺参数")
    if low.startswith("interface range "):
        return _ok("批量接口范围语法合法")
    if low.startswith("interface "):
        name = cmd.split(None, 1)[1].strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z\-]*(?:\d+(?:/\d+){0,3})?"
                            r"(?:\.\d+)?(?:\s+range\s+\S+)?", name):
            return _bad(f"接口名形态可疑：{name}")
        return _ok()
    if low.startswith("ip route "):
        parts = cmd.split()
        ips = [p for p in parts if _valid_ip(p)]
        if len(ips) < 2:
            return _bad("ip route 参数不足（应为 目的网段 掩码 下一跳）")
        return _ok()
    for pattern, correct in (
            (r"no\s+switchport\s+access\s+vlan\s+\d+\s*$",
             "no switchport access vlan"),
            (r"no\s+switchport\s+mode\s+\S.*$", "no switchport mode"),
            (r"no\s+switchport\s+trunk\s+native\s+vlan\s+\d+\s*$",
             "no switchport trunk native vlan"),
            (r"no\s+switchport\s+voice\s+vlan\s+\d+\s*$",
             "no switchport voice vlan"),
            (r"no\s+description\s+\S.*$", "no description"),
            (r"no\s+shutdown\s+\S.*$", "no shutdown")):
        if re.match(pattern, low):
            return _bad(f"no 形态不带原参数，应写「{correct}」")
    if low.startswith("switchport access vlan"):
        return _check_vlan_ids(cmd.rsplit(None, 1)[-1])
    if low.startswith("description") and len(cmd.split()) < 2:
        return _bad("description 缺描述文本")
    for prefix in _IOS_OK_PREFIXES:
        if low == prefix or low.startswith(prefix + " "):
            return _ok()
    return _unknown()


# ------------------------------------------------------------------ RouterOS

_ROS_MENUS = {
    "interface", "ip", "ipv6", "system", "user", "routing", "queue",
    "tool", "file", "disk", "certificate", "radius", "snmp", "mpls",
    "ppp", "caps-man", "container", "log", "port", "special-login",
    "driver", "wireless", "wifi", "qos", "switch",
}
_ROS_WRONG_VENDOR = [
    ("display ", "华为/华三只读命令；RouterOS 应为 /<菜单>/print"),
    ("show ", "思科/锐捷只读命令；RouterOS 应为 /<菜单>/print"),
    ("system-view", "华为/华三写法；RouterOS 无视图层级，路径自带上下文"),
    ("configure terminal", "思科/锐捷写法；RouterOS 无视图层级"),
    ("conf t", "思科/锐捷写法；RouterOS 无视图层级"),
    ("undo ", "华为/华三撤销写法；RouterOS 用 remove/unset/disable"),
    ("no ", "思科/锐捷撤销写法；RouterOS 用 remove/unset/disable"),
    ("switchport", "思科/锐捷写法；RouterOS 用 /interface/bridge/port|vlan"),
    ("port link-type", "华为写法；RouterOS 用 bridge port frame-types/pvid"),
    ("port link-mode", "华三写法；RouterOS 用 bridge port frame-types/pvid"),
    ("sysname", "华为/华三写法；RouterOS 应为 /system/identity/set name="),
    ("hostname", "思科/锐捷写法；RouterOS 应为 /system/identity/set name="),
    ("save", "华为写法；RouterOS 配置即时生效，备份用 /export 或 /system/backup/save"),
]


def _judge_mikrotik(cmd: str, low: str):
    from ..command_policy import ROS_VERBS, parse_ros_command

    for marker, hint in _ROS_WRONG_VENDOR:
        if low == marker.strip() or low.startswith(marker):
            return _bad(f"错厂商语法：{hint}")
    if low in ("/", ".."):
        return _ok("菜单导航语法合法")
    parsed = parse_ros_command(cmd, "mikrotik")
    if parsed is None:
        return _unknown("模拟未覆盖该 RouterOS 命令形态，无法预演")
    path, verb, args = parsed["path"], parsed["verb"], parsed["args"]
    if path and path[0] not in _ROS_MENUS:
        return _bad(f"RouterOS 无 /{path[0]} 菜单，预期真机报 bad command name")
    if parsed["menu_only"]:
        return _ok("菜单导航语法合法")
    if verb == "script":
        return _unknown("RouterOS 脚本模拟未覆盖，无法预演")
    if not verb:
        return _bad("命令缺动词（print/set/add/remove/...），"
                    "预期真机报 syntax error")
    if verb not in ROS_VERBS:
        return _bad(f"未知动词 {verb}，预期真机报 bad command name")
    # 参数级校验（只查拿得准的）
    for match in re.finditer(r"(?i)\b(vlan-ids|pvid)=([0-9,\-]+)", args):
        for token in match.group(2).split(","):
            if "-" in token:
                lo_s, _, hi_s = token.partition("-")
                ids = [int(lo_s), int(hi_s)] if lo_s.isdigit() \
                    and hi_s.isdigit() else []
            else:
                ids = [int(token)] if token.isdigit() else []
            if any(not (1 <= vlan_id <= 4094) for vlan_id in ids):
                return _bad(f"VLAN ID 越界：{token}（应为 1-4094）")
    addr = re.search(r"(?i)(?:^|\s)address=([0-9.]+)/(\d+)", args)
    if addr and (not _valid_ip(addr.group(1))
                 or not (0 <= int(addr.group(2)) <= 32)):
        return _bad(f"IP 地址/前缀不合法：{addr.group(1)}/{addr.group(2)}")
    disabled = re.search(r"(?i)\bdisabled=(\S+)", args)
    if disabled and disabled.group(1).strip('"').lower() not in (
            "yes", "no", "true", "false"):
        return _bad(f"disabled 应为 yes/no，收到：{disabled.group(1)}")
    l2mtu = re.search(r"(?i)\bl2mtu=(\S+)", args)
    if l2mtu and not l2mtu.group(1).isdigit():
        return _bad(f"l2mtu 应为数字，收到：{l2mtu.group(1)}")
    if verb in ("set", "add") and not args.strip():
        return _bad(f"{verb} 缺参数")
    return _ok("RouterOS 路径式命令语法合法，模拟预期真机接受")


def judge_command(vendor: str, command: str) -> dict:
    """判定一条配置命令在目标厂商上的语法，返回
    {verdict: ok|suspicious|unknown, label, reason}。"""
    cmd = str(command or "").strip()
    if not cmd:
        return _bad("空命令")
    low = cmd.lower()
    generic = _generic_suspicious(cmd, low)
    if generic:
        return generic
    vendor = (vendor or "unknown").strip().lower()
    if vendor in _MIKROTIK:
        return _judge_mikrotik(cmd, low)
    if vendor in _CN:
        return _judge_cn(vendor, cmd, low)
    if vendor in _IOS:
        return _judge_ios(vendor, cmd, low)
    if low.startswith("/"):
        return _judge_mikrotik(cmd, low)
    # 未知厂商：两族任一判 ok 则 ok，两族都可疑才可疑，否则未覆盖
    cn = _judge_cn("huawei", cmd, low)
    ios = _judge_ios("cisco", cmd, low)
    if "ok" in (cn["verdict"], ios["verdict"]):
        return _ok("未知厂商：命令在已知厂商语法中合法，模拟预期可接受")
    if cn["verdict"] == ios["verdict"] == "suspicious":
        return cn
    return _unknown("未知厂商且模拟未覆盖该命令语法")
