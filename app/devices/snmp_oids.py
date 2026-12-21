"""SNMP OID 映射与纯解析函数（v1.8 SNMP 采集通道）。

OID 来源与可信度（2026-12-21 经厂商 MIB 文档与公开 MIB 库核实）：
- 标准 MIB（sysUpTime/sysName、IF-MIB 接口计数器/状态/错包、LLDP-MIB、
  HOST-RESOURCES-MIB、ENTITY-SENSOR-MIB）：可信，优先使用。
- 华为 HUAWEI-ENTITY-EXTENT-MIB CPU/内存/光功率、华三 HH3C-ENTITY-EXT-MIB
  CPU/内存、HH3C-TRANSCEIVER-INFO-MIB 光功率、锐捷 RUIJIE-PROCESS-MIB CPU、
  思科 CISCO-PROCESS-MIB / CISCO-MEMORY-POOL-MIB：OID 已核实。
- 华为光功率单位在不同华为文档间不一致（S5700 文档称 uW、CloudEngine
  示例称百分之一 dBm），此处做启发式换算，单位待真机核实。
- 锐捷内存当前利用率列、锐捷光功率私有 OID 未查到确切值：不编造，
  内存走 HOST-RESOURCES-MIB 回退，光功率走 CLI 回退，待真机核实。

本模块只做映射与纯函数解析，不发网络请求；发包在 app/snmp.py。
rows 约定：{oid 字符串: 值}，值已由 snmp.py 转为 int/str/None。
"""
import math
import re

# ---------------------------------------------------------------- 标准 MIB
SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"

IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"      # 1=up 2=down 3=testing ...
IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
IF_IN_OCTETS_32 = "1.3.6.1.2.1.2.2.1.10"    # 32 位计数器（HC 不可用时回退）
IF_OUT_OCTETS_32 = "1.3.6.1.2.1.2.2.1.16"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"   # Counter64，高速接口防回绕
IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"

# HOST-RESOURCES-MIB（厂商私有 OID 采不到时的回退）
HR_PROCESSOR_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
HR_STORAGE_TYPE = "1.3.6.1.2.1.25.2.3.1.2"
HR_STORAGE_RAM_TYPE = "1.3.6.1.2.1.25.2.1.2"
HR_STORAGE_DESCR = "1.3.6.1.2.1.25.2.3.1.3"
HR_STORAGE_SIZE = "1.3.6.1.2.1.25.2.3.1.5"
HR_STORAGE_USED = "1.3.6.1.2.1.25.2.3.1.6"

ENT_PHYSICAL_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
# ENTITY-SENSOR-MIB（思科等光功率传感器）
ENT_SENSOR_TYPE = "1.3.6.1.2.1.99.1.1.1.1"       # 6=watts 14=dBm
ENT_SENSOR_SCALE = "1.3.6.1.2.1.99.1.1.1.2"
ENT_SENSOR_PRECISION = "1.3.6.1.2.1.99.1.1.1.3"
ENT_SENSOR_VALUE = "1.3.6.1.2.1.99.1.1.1.4"

# LLDP-MIB（为 1.2 拓扑预留；lldpRemTable 索引 timeMark.localPortNum.remIndex）
LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
LLDP_REM_CHASSIS_ID = "1.0.8802.1.1.2.1.4.1.1.5"
LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
LLDP_REM_SYS_DESC = "1.0.8802.1.1.2.1.4.1.1.10"
# lldpRemManAddrTable：管理地址在索引里（timeMark.localPortNum.remIndex.
# manAddrSubtype.manAddr），walk IfId 列取索引后缀解析 IPv4（subtype=1）
LLDP_REM_MAN_ADDR_IF_ID = "1.0.8802.1.1.2.1.4.2.1.2"

# ---------------------------------------------------------------- 厂商私有
# CPU/内存利用率（0-100 百分比；多实体取最大值，避免漏掉热点板卡）
VENDOR_CPU_OIDS = {
    # HUAWEI-ENTITY-EXTENT-MIB hwEntityCpuUsage，索引 entPhysicalIndex
    "huawei": ["1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5"],
    # HH3C-ENTITY-EXT-MIB hh3cEntityExtCpuUsage（仅 module 实体有值）
    "h3c": ["1.3.6.1.4.1.25506.2.6.1.1.1.1.6"],
    # RUIJIE-PROCESS-MIB ruijieCPUUtilization5Sec（标量，实例 .0）
    "ruijie": ["1.3.6.1.4.1.4881.1.1.10.2.36.1.1.1.0"],
    # CISCO-PROCESS-MIB cpmCPUTotal5minRev，旧列 cpmCPUTotal5min 回退
    "cisco": ["1.3.6.1.4.1.9.9.109.1.1.1.1.8",
              "1.3.6.1.4.1.9.9.109.1.1.1.1.5"],
}
VENDOR_MEM_OIDS = {
    # HUAWEI-ENTITY-EXTENT-MIB hwEntityMemUsage
    "huawei": ["1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7"],
    # HH3C-ENTITY-EXT-MIB hh3cEntityExtMemUsage
    "h3c": ["1.3.6.1.4.1.25506.2.6.1.1.1.1.8"],
    # 锐捷内存当前利用率列未核实（已知列为历史最大利用率，不能冒充当前值），
    # 走 HOST-RESOURCES-MIB 回退，待真机核实后补。
    "ruijie": [],
    # 思科内存池 used/free 需聚合计算，见 CISCO_MEM_* 与 cisco_memory_percent
    "cisco": [],
}
CISCO_MEM_USED = "1.3.6.1.4.1.9.9.48.1.1.1.5"   # ciscoMemoryPoolUsed
CISCO_MEM_FREE = "1.3.6.1.4.1.9.9.48.1.1.1.6"   # ciscoMemoryPoolFree

# 光功率：None 表示无已核实私有 OID，走 CLI 回退（不编造）
VENDOR_OPTICAL_OIDS = {
    # HUAWEI-ENTITY-EXTENT-MIB，索引 entPhysicalIndex，接口名靠 entPhysicalName；
    # 单位待真机核实（uW 与百分之一 dBm 两说，见 huawei_optical_dbm）
    "huawei": {"rx": "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.8",
               "tx": "1.3.6.1.4.1.2011.5.25.31.1.1.3.1.9",
               "index": "entity", "unit": "huawei_heuristic"},
    # HH3C-TRANSCEIVER-INFO-MIB，索引 ifIndex，单位百分之一 dBm，
    # 不支持时返回哨兵 2147483647 须过滤；温度列未核实不猜
    "h3c": {"rx": "1.3.6.1.4.1.25506.2.70.1.1.1.12",
            "tx": "1.3.6.1.4.1.25506.2.70.1.1.1.9",
            "index": "ifindex", "unit": "centi_dbm"},
    # 思科走标准 ENTITY-SENSOR-MIB 尝试，无数据回退 CLI
    "cisco": {"index": "entity_sensor", "unit": "sensor"},
    # 锐捷光功率私有 OID 未查到确切值，待真机核实，走 CLI 回退
    "ruijie": None,
}
OPTICAL_UNSUPPORTED_SENTINEL = 2147483647


# ---------------------------------------------------------------- 纯解析

def index_rows(rows: dict, base_oid: str) -> dict:
    """{oid: value} 按 base_oid 前缀切出 {索引元组: value}，过滤 None 值。"""
    base = tuple(int(x) for x in base_oid.split("."))
    out = {}
    for oid, value in (rows or {}).items():
        if value is None:
            continue
        try:
            parts = tuple(int(x) for x in str(oid).split("."))
        except ValueError:
            continue
        if parts[:len(base)] == base and len(parts) > len(base):
            out[parts[len(base):]] = value
    return out


def _to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def aggregate_percent(values) -> float | None:
    """多实体利用率聚合：过滤无效值（<0 或 >100），取最大值（热点板卡优先）。"""
    valid = []
    for value in values or []:
        number = _to_float(value)
        if number is not None and 0 <= number <= 100:
            valid.append(number)
    return round(max(valid), 1) if valid else None


def cisco_memory_percent(used_rows: dict, free_rows: dict) -> float | None:
    """思科内存池聚合：各池 used/(used+free)，取最大值；无效池过滤。"""
    used = index_rows(used_rows, CISCO_MEM_USED)
    free = index_rows(free_rows, CISCO_MEM_FREE)
    percents = []
    for index, used_value in used.items():
        used_n, free_n = _to_float(used_value), _to_float(free.get(index))
        if used_n is None or free_n is None or used_n < 0 or free_n < 0:
            continue
        total = used_n + free_n
        if total > 0:
            percents.append(used_n / total * 100)
    return aggregate_percent(percents)


def hr_memory_percent(type_rows: dict, size_rows: dict,
                      used_rows: dict) -> float | None:
    """HOST-RESOURCES-MIB 内存：只取 RAM 类型存储行 used/size，取最大值。"""
    types = index_rows(type_rows, HR_STORAGE_TYPE)
    sizes = index_rows(size_rows, HR_STORAGE_SIZE)
    used = index_rows(used_rows, HR_STORAGE_USED)
    percents = []
    for index, type_value in types.items():
        if str(type_value).strip() != HR_STORAGE_RAM_TYPE:
            continue
        size_n, used_n = _to_float(sizes.get(index)), _to_float(used.get(index))
        if size_n and used_n is not None and size_n > 0 and 0 <= used_n <= size_n:
            percents.append(used_n / size_n * 100)
    return aggregate_percent(percents)


def oper_status_label(code) -> str:
    """ifOperStatus -> 与 CLI 解析一致的 status 词表。"""
    try:
        code = int(code)
    except (TypeError, ValueError):
        return "unknown"
    if code == 1:
        return "up"
    if code == 2:
        return "down"
    # 3=testing 4=unknown 5=dormant 6=notPresent 7=lowerLayerDown：
    # 无法区分管理员关闭与链路故障，不冒充 admin-down，避免漏报/误报。
    return "down" if code == 7 else "unknown"


def merge_interfaces(name_rows, descr_rows, oper_rows, in_err_rows,
                     out_err_rows, in_octet_rows, out_octet_rows,
                     in_base=IF_HC_IN_OCTETS, out_base=IF_HC_OUT_OCTETS) -> list[dict]:
    """合并 IF-MIB 各列为接口清单（与 CLI 解析同构，另带计数器）。

    [{name, status, in_errors, out_errors, in_octets, out_octets, if_index}]
    接口名优先 ifName，缺失用 ifDescr；无名接口跳过。
    """
    names = index_rows(name_rows, IF_NAME)
    descrs = index_rows(descr_rows, IF_DESCR)
    opers = index_rows(oper_rows, IF_OPER_STATUS)
    in_errs = index_rows(in_err_rows, IF_IN_ERRORS)
    out_errs = index_rows(out_err_rows, IF_OUT_ERRORS)
    in_octets = index_rows(in_octet_rows, in_base)
    out_octets = index_rows(out_octet_rows, out_base)
    indexes = sorted(set(names) | set(descrs) | set(opers),
                     key=lambda idx: idx[0] if idx else 0)
    interfaces = []
    for index in indexes:
        name = str(names.get(index) or descrs.get(index) or "").strip()
        if not name:
            continue
        interfaces.append({
            "name": name,
            "status": oper_status_label(opers.get(index)),
            "in_errors": int(_to_float(in_errs.get(index)) or 0),
            "out_errors": int(_to_float(out_errs.get(index)) or 0),
            "in_octets": int(_to_float(in_octets.get(index)) or 0),
            "out_octets": int(_to_float(out_octets.get(index)) or 0),
            "if_index": index[0] if index else None,
        })
    return interfaces


def huawei_optical_dbm(raw) -> float | None:
    """华为光功率原始值 -> dBm（启发式，单位待真机核实）。

    S5700 文档称实际值为 uW（dBm=10*log10(uW/1000)）；CloudEngine 示例
    称值除以 100 为 dBm 且示例为负数。故：值 <=0 按百分之一 dBm；
    值 >0 按 uW 换算。哨兵/异常值返回 None。
    """
    value = _to_float(raw)
    if value is None or value == OPTICAL_UNSUPPORTED_SENTINEL:
        return None
    if value <= 0:
        dbm = value / 100.0
    else:
        dbm = 10 * math.log10(value / 1000.0)
    return round(dbm, 2) if -60 <= dbm <= 20 else None


def centi_dbm(raw) -> float | None:
    """百分之一 dBm -> dBm（华三）；哨兵 2147483647（不支持）返回 None。"""
    value = _to_float(raw)
    if value is None or value == OPTICAL_UNSUPPORTED_SENTINEL:
        return None
    dbm = value / 100.0
    return round(dbm, 2) if -60 <= dbm <= 20 else None


def optical_items(rx_rows, tx_rows, rx_base, tx_base, name_by_index,
                  convert) -> list[dict]:
    """按索引合并收/发光功率为 [{name, rx_dbm, tx_dbm, temperature_c}]。"""
    rx = index_rows(rx_rows, rx_base)
    tx = index_rows(tx_rows, tx_base)
    items = []
    for index in sorted(set(rx) | set(tx), key=lambda idx: idx[0] if idx else 0):
        rx_dbm = convert(rx.get(index)) if index in rx else None
        tx_dbm = convert(tx.get(index)) if index in tx else None
        if rx_dbm is None and tx_dbm is None:
            continue
        name = str(name_by_index.get(index) or "").strip() \
            or f"ifIndex {index[0] if index else '?'}"
        items.append({"name": name, "rx_dbm": rx_dbm, "tx_dbm": tx_dbm,
                      "temperature_c": None})
    return items


def sensor_optical_items(name_rows, type_rows, scale_rows, precision_rows,
                         value_rows) -> list[dict]:
    """ENTITY-SENSOR-MIB 光功率：筛 dBm(14)/watts(6) 传感器，按名称 Rx/Tx 配对。

    实际值 = value * 10^(((scale-9)*3)-precision)；watts 再换算 dBm。
    名称形如 "GigabitEthernet0/0/1 Rx Power" 时剥离 Rx/Tx 后缀作接口名。
    """
    names = index_rows(name_rows, ENT_PHYSICAL_NAME)
    types = index_rows(type_rows, ENT_SENSOR_TYPE)
    scales = index_rows(scale_rows, ENT_SENSOR_SCALE)
    precisions = index_rows(precision_rows, ENT_SENSOR_PRECISION)
    values = index_rows(value_rows, ENT_SENSOR_VALUE)
    by_interface: dict[str, dict] = {}
    for index, type_value in types.items():
        try:
            sensor_type = int(type_value)
        except (TypeError, ValueError):
            continue
        if sensor_type not in (6, 14):
            continue
        raw_name = str(names.get(index) or "").strip()
        raw_value = _to_float(values.get(index))
        if not raw_name or raw_value is None:
            continue
        try:
            scale = int(scales.get(index, 9))
            precision = int(precisions.get(index, 0))
        except (TypeError, ValueError):
            scale, precision = 9, 0
        actual = raw_value * (10 ** (((scale - 9) * 3) - precision))
        if sensor_type == 6:  # watts -> dBm
            if actual <= 0:
                continue
            dbm = 10 * math.log10(actual * 1000.0)
        else:
            dbm = actual
        if not -60 <= dbm <= 20:
            continue
        direction = None
        if re.search(r"(?i)\b(rx|receive|input)\b", raw_name):
            direction = "rx_dbm"
        elif re.search(r"(?i)\b(tx|transmit|output)\b", raw_name):
            direction = "tx_dbm"
        if direction is None:
            continue
        iface = re.sub(r"(?i)[\s\-_]*(rx|tx|receive|transmit|input|output)"
                       r"[\s\-_]*(power)?\s*$", "", raw_name).strip() or raw_name
        item = by_interface.setdefault(
            iface, {"name": iface, "rx_dbm": None, "tx_dbm": None,
                    "temperature_c": None})
        item[direction] = round(dbm, 2)
    return [by_interface[k] for k in sorted(by_interface)]


def _parse_man_addr_index(index) -> str:
    """lldpRemManAddrTable 索引后缀 -> IPv4 管理地址（解析不到返回空串）。

    索引：timeMark.localPortNum.remIndex.manAddrSubtype.manAddr；
    OCTET STRING 索引带长度前缀（subtype=1 IPv4 时为 1.4.a.b.c.d），
    个别厂商省略长度（1.a.b.c.d），两种都认。IPv6（subtype=2）暂不
    格式化，返回空串（台账匹配走系统名/认领）。"""
    rest = list(index[3:]) if len(index) > 3 else []
    if len(rest) >= 6 and rest[0] == 1 and rest[1] == 4:
        octets = rest[2:6]
    elif len(rest) >= 5 and rest[0] == 1:
        octets = rest[1:5]
    else:
        return ""
    if all(0 <= o <= 255 for o in octets):
        return ".".join(str(o) for o in octets)
    return ""


def parse_lldp_rows(loc_desc_rows, loc_id_rows, rem_chassis_rows,
                    rem_port_rows, rem_port_desc_rows,
                    rem_sys_name_rows, rem_man_addr_rows=None) -> list[dict]:
    """LLDP-MIB 行 -> [{local_interface, neighbor, neighbor_interface,
    neighbor_mgmt_ip}]。

    lldpRemTable 索引为 timeMark.localPortNum.remIndex，本端接口名由
    lldpLocPortDesc（优先）/lldpLocPortId 按 localPortNum 映射；
    管理地址由 lldpRemManAddrTable 索引解析（v1.9 拓扑匹配用，
    未传/采不到时为空串）。"""
    loc_desc = index_rows(loc_desc_rows, LLDP_LOC_PORT_DESC)
    loc_id = index_rows(loc_id_rows, LLDP_LOC_PORT_ID)
    chassis = index_rows(rem_chassis_rows, LLDP_REM_CHASSIS_ID)
    rem_port = index_rows(rem_port_rows, LLDP_REM_PORT_ID)
    rem_port_desc = index_rows(rem_port_desc_rows, LLDP_REM_PORT_DESC)
    rem_sys_name = index_rows(rem_sys_name_rows, LLDP_REM_SYS_NAME)
    man_addr = {}
    for index in index_rows(rem_man_addr_rows or {},
                            LLDP_REM_MAN_ADDR_IF_ID):
        if len(index) >= 3:
            addr = _parse_man_addr_index(index)
            if addr:
                man_addr.setdefault(tuple(index[:3]), addr)
    neighbors = []
    for index in sorted(set(chassis) | set(rem_port) | set(rem_sys_name)):
        if len(index) < 3:
            continue
        local_num = (index[1],)
        local = str(loc_desc.get(local_num) or loc_id.get(local_num)
                    or f"port{index[1]}").strip()
        neighbor = str(rem_sys_name.get(index) or chassis.get(index)
                       or "").strip()
        neighbor_iface = str(rem_port_desc.get(index)
                             or rem_port.get(index) or "").strip()
        if not neighbor and not neighbor_iface:
            continue
        neighbors.append({"local_interface": local,
                          "neighbor": neighbor or "未知邻居",
                          "neighbor_interface": neighbor_iface,
                          "neighbor_mgmt_ip": man_addr.get(tuple(index), "")})
    return neighbors


def format_uptime(ticks) -> str:
    """sysUpTime（百分之一秒）-> 中文时长。"""
    try:
        seconds = int(ticks) // 100
    except (TypeError, ValueError):
        return ""
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days} 天 {hours} 小时 {minutes} 分"
    if hours:
        return f"{hours} 小时 {minutes} 分"
    return f"{minutes} 分"
