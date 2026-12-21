"""命令回显解析器：容错正则，解析不到就返回 None/空，绝不抛异常中断巡检。"""
import re

_IFACE_RE = re.compile(
    r"^\s*((?:GigabitEthernet|Ten-GigabitEthernet|XGigabitEthernet|FortyGigE|"
    r"GE|XGE|Ethernet|Vlanif|VLAN|LoopBack|Loopback|Meth|NULL|Gi|Te|Fa)[\w./-]*)\s+(.*)$",
    re.IGNORECASE,
)


def parse_cpu(text: str):
    """返回 CPU 使用率百分比（float）或 None。"""
    if not text:
        return None
    patterns = [
        r"CPU\s*Usage\s*[:=]?\s*(\d+(?:\.\d+)?)\s*%",
        r"CPU\s*utilization[^%\n]*?(\d+(?:\.\d+)?)\s*%",
        r"cpu[^%\n]*?(\d+(?:\.\d+)?)\s*%",
        r"5Sec\s*=\s*(\d+(?:\.\d+)?)\s*%",
    ]
    for p in patterns:
        m = re.search(p, text, re.IGNORECASE)
        if m:
            return float(m.group(1))
    return None


def parse_memory(text: str):
    """返回内存使用率百分比（float）或 None。"""
    if not text:
        return None
    patterns = [
        r"Memory Using Percentage Is\s*:\s*(\d+(?:\.\d+)?)\s*%",
        r"Memory usage\s*[:=]?\s*(\d+(?:\.\d+)?)\s*%",
        r"memory[^%\n]*?(\d+(?:\.\d+)?)\s*%",
    ]
    for p in patterns:
        m = re.search(p, text, re.IGNORECASE)
        if m:
            return float(m.group(1))
    # 思科式：Processor Pool Total: X Used: Y
    m = re.search(r"Total:\s*(\d+)\s+Used:\s*(\d+)", text)
    if m and int(m.group(1)) > 0:
        return round(int(m.group(2)) / int(m.group(1)) * 100, 1)
    return None


def parse_interfaces(text: str) -> list[dict]:
    """解析接口简表：[{name, status(up/down/admin-down), in_errors, out_errors}]"""
    result = []
    if not text:
        return result
    for line in text.splitlines():
        m = _IFACE_RE.match(line)
        if not m:
            continue
        name, rest = m.group(1), m.group(2)
        low = rest.lower()
        if "administratively down" in low or "admin" in low and "down" in low:
            status = "admin-down"
        elif re.search(r"\bup\b", low):
            status = "up"
        elif re.search(r"\bdown\b", low):
            status = "down"
        else:
            continue
        nums = [int(n) for n in re.findall(r"\b(\d+)\b", rest)]
        in_err = out_err = 0
        # 约定：行尾最后两个纯数字为 InErrors / OutErrors（模板回显与多数厂商简表一致）
        if len(nums) >= 2:
            in_err, out_err = nums[-2], nums[-1]
        result.append(
            {"name": name, "status": status, "in_errors": in_err, "out_errors": out_err}
        )
    return result


def parse_routes(text: str) -> dict:
    if not text:
        return {"total": None, "has_default": False}
    total = None
    m = re.search(r"(?:Total|total)[^\d\n]*(\d+)\s*(?:routes|entries)?", text)
    if m:
        total = int(m.group(1))
    else:
        # 数路由条目行（以协议字母开头或含 /掩码）
        lines = [ln for ln in text.splitlines() if re.search(r"\d+\.\d+\.\d+\.\d+/\d+", ln)]
        total = len(lines) if lines else None
    return {"total": total, "has_default": "0.0.0.0/0" in text}


def parse_log(text: str) -> dict:
    """日志尾部：保留最后 30 行，统计 error/down 关键词行。"""
    if not text:
        return {"tail": [], "error_lines": []}
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    error_lines = [
        ln for ln in lines
        if re.search(r"(error|fault|critical|down|failed|alarm|crc)", ln, re.IGNORECASE)
        and "no error" not in ln.lower()
    ]
    return {"tail": lines[-30:], "error_lines": error_lines[-10:]}


_LLDP_DISABLED_RE = re.compile(
    r"(?i)(global\s+lldp\s+is\s+not\s+enabled"
    r"|lldp\s+is\s+not\s+enabled(?:\s+globally)?"
    r"|lldp\s+is\s+disabled(?:\s+globally)?"
    r"|lldp\s+global\s+is\s+(?:not\s+enabled|disabled)"
    r"|%\s*lldp\s+is\s+(?:not\s+enabled|disabled)"
    r"|lldp.*(?:未开启|未启用|已禁用|没有开启))")

# 各厂商全局开启 LLDP 的单条配置命令（审批执行时传输层自动进配置视图）
LLDP_ENABLE_COMMANDS = {
    "huawei": "lldp enable",
    "h3c": "lldp global enable",
    "ruijie": "lldp run",
    "cisco": "lldp run",
}


def detect_lldp_disabled(text: str) -> bool:
    """识别四厂商 LLDP 全局未开启回显，避免把空拓扑误当正常无邻居。"""
    return bool(text and _LLDP_DISABLED_RE.search(text))


def lldp_enable_command(vendor: str) -> str:
    return LLDP_ENABLE_COMMANDS.get((vendor or "").lower(), "lldp enable")


_MGMT_IP_RE = re.compile(
    r"(?i)(?:management\s*address|mgmt\s*(?:ip|address)?|"
    r"neighbor\s*(?:management\s*)?(?:ip|address)|管理地址|管理IP)"
    r"\s*[:：]?\s*(\d{1,3}(?:\.\d{1,3}){3})")


def parse_lldp(text: str) -> list[dict]:
    """解析 LLDP 邻居：[{local_interface, neighbor, neighbor_interface,
    neighbor_mgmt_ip}]（管理地址采不到时为空串，v1.9 拓扑匹配用）。

    支持两种形态：
    1) 块格式：Local Interface: X / Neighbor Device: Y /
       Neighbor Interface: Z [/ Management Address: 10.0.0.1]
       （管理地址行可在块内任意位置，按块切分后逐块提取）
    2) 表格格式：<本端接口>  <邻居名>  <邻居接口> ...（华为 brief 表，
       无管理地址列，neighbor_mgmt_ip 为空）
    """
    neighbors = []
    if not text:
        return neighbors
    # 按 Local Interface/Port 切块，逐块提取邻居名/接口/管理地址，
    # 避免管理地址行出现在邻居接口行之前时正则跨块串扰
    chunks = re.split(r"(?i)(?=Local\s*(?:Interface|Port)\s*[:：])", text)
    for chunk in chunks:
        local_m = re.search(r"Local\s*(?:Interface|Port)\s*[:：]\s*(\S+)",
                            chunk, re.IGNORECASE)
        if not local_m:
            continue
        neigh_m = re.search(
            r"Neighbor\s*(?:Device|Name|System Name)?\s*[:：]\s*(\S+)",
            chunk, re.IGNORECASE)
        iface_m = re.search(
            r"Neighbor\s*(?:Interface|Port)\s*[:：]\s*(\S+)",
            chunk, re.IGNORECASE)
        if not neigh_m or not iface_m:
            continue
        mgmt_m = _MGMT_IP_RE.search(chunk)
        neighbors.append({
            "local_interface": local_m.group(1),
            "neighbor": neigh_m.group(1),
            "neighbor_interface": iface_m.group(1),
            "neighbor_mgmt_ip": mgmt_m.group(1) if mgmt_m else "",
        })
    if neighbors:
        return neighbors
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and _IFACE_RE.match(parts[0] + " x"):
            # 表格行：本端接口 邻居名 邻居接口 [过期时间]
            if _IFACE_RE.match(parts[2] + " x") or re.match(r"^(GE|XGE|Gi|Te|Ethernet)", parts[2]):
                neighbors.append(
                    {
                        "local_interface": parts[0],
                        "neighbor": parts[1],
                        "neighbor_interface": parts[2],
                        "neighbor_mgmt_ip": "",
                    }
                )
    return neighbors


def parse_environment(text: str) -> dict:
    """温度/电源：采得到就采。"""
    result = {"temperature_c": None, "power": None, "fan": None}
    if not text:
        return result
    m = re.search(r"[Tt]emperature[^0-9\n]*(\d+(?:\.\d+)?)", text)
    if m:
        result["temperature_c"] = float(m.group(1))
    m = re.search(r"[Pp]ower[^\n]*?\b(Normal|normal|Abnormal|abnormal|OK|Fail|failed)\b", text)
    if m:
        result["power"] = m.group(1)
    m = re.search(r"[Ff]an[^\n]*?\b(Normal|normal|Abnormal|abnormal|OK|Fail|failed)\b", text)
    if m:
        result["fan"] = m.group(1)
    return result


def parse_version(text: str) -> dict:
    result = {"model": None, "version": None, "uptime": None}
    if not text:
        return result
    m = re.search(r"(?:Version|version)\s*[:：]?\s*([0-9][\w.()\-]*)", text)
    if m:
        result["version"] = m.group(1)
    m = re.search(r"[Uu]ptime\s*(?:is|:)?\s*([^\n]+)", text)
    if m:
        result["uptime"] = m.group(1).strip()
    return result


def parse_traffic_counters(text: str) -> list[dict]:
    """解析接口流量计数器：[{name, in_octets, out_octets, in_errors, out_errors}]

    支持两种形态：
    1) 表格：接口名 InOctets OutOctets [InErrors OutErrors]
    2) 华为 display interface 分段：接口名行后跟 Input/Output ... bytes 行
    """
    result: dict[str, dict] = {}
    if not text:
        return []
    current = None
    for line in text.splitlines():
        m = _IFACE_RE.match(line)
        if m:
            name, rest = m.group(1), m.group(2)
            nums = [int(n.replace(",", "")) for n in re.findall(r"\b(\d[\d,]*)\b", rest)]
            # 表格形态：至少两个大计数器（>1000 或行内有 4 个数字）
            if len(nums) >= 2 and (nums[0] > 1000 or len(nums) >= 4):
                result[name] = {
                    "name": name, "in_octets": nums[0], "out_octets": nums[1],
                    "in_errors": nums[2] if len(nums) > 2 else 0,
                    "out_errors": nums[3] if len(nums) > 3 else 0,
                }
                current = None
                continue
            current = name
            continue
        if current:
            low = line.lower()
            entry = result.setdefault(current, {"name": current, "in_octets": 0,
                                                "out_octets": 0, "in_errors": 0,
                                                "out_errors": 0})
            m_in = re.search(r"input[:\s].*?(\d[\d,]*)\s*bytes", low)
            m_out = re.search(r"output[:\s].*?(\d[\d,]*)\s*bytes", low)
            if m_in:
                entry["in_octets"] = int(m_in.group(1).replace(",", ""))
            if m_out:
                entry["out_octets"] = int(m_out.group(1).replace(",", ""))
    return [v for v in result.values() if v["in_octets"] or v["out_octets"]]


def parse_optical(text: str) -> list[dict]:
    """解析光模块功率：[{name, rx_dbm, tx_dbm, temperature_c}]

    支持表格形态：接口名 RxPower TxPower [Temperature]，及 Rx Power: -8.5 dBm 键值形态。
    """
    result: dict[str, dict] = {}
    if not text:
        return []
    current = None
    for line in text.splitlines():
        m = _IFACE_RE.match(line)
        if m:
            name, rest = m.group(1), m.group(2)
            floats = [float(x) for x in re.findall(r"(-?\d+(?:\.\d+)?)", rest)]
            # 表格形态：前两个为负数功率值
            if len(floats) >= 2 and floats[0] < 0 and floats[1] < 5:
                result[name] = {"name": name, "rx_dbm": floats[0], "tx_dbm": floats[1],
                                "temperature_c": floats[2] if len(floats) > 2 else None}
                current = None
                continue
            current = name
            continue
        if current:
            entry = result.setdefault(current, {"name": current, "rx_dbm": None,
                                                "tx_dbm": None, "temperature_c": None})
            m_rx = re.search(r"(?:rx|receive|input)\s*power[^-\d]*(-?\d+(?:\.\d+)?)", line, re.I)
            m_tx = re.search(r"(?:tx|transmit|output)\s*power[^-\d]*(-?\d+(?:\.\d+)?)", line, re.I)
            if m_rx:
                entry["rx_dbm"] = float(m_rx.group(1))
            if m_tx:
                entry["tx_dbm"] = float(m_tx.group(1))
    return [v for v in result.values() if v["rx_dbm"] is not None or v["tx_dbm"] is not None]
