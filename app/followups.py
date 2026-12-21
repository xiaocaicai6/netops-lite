"""Agent 后续命令建议（升级方案 4.1，v1.9.2）。

回答附带结构化 followup_commands，前端渲染可点击按钮：
- 只读建议点击走现有只读通道（POST /api/workbench/exec，服务端
  approvals.submit_command 再次分级，只读直达执行）；
- 变更建议点击走提案入口建审批单（同一入口，变更建 pending 单，
  危险分级沿用 command_policy，灾难级硬拦截）。

来源两路，服务端统一校验后才展示：
- 内置典型场景规则（CPU 高/内存高/光衰/DHCP 异常/接口错包-down/
  路由不通/LLDP 未开启），按厂商给命令；光衰含本端+对端（对端经
  topology_links 已匹配邻居解析，解析不到则明示需切到对端执行、
  按钮不可直接点）。
- 模型在回答末尾以 ```followup_commands JSON``` 给出建议，服务端
  校验：只读/变更分类、厂商适配（display 系 vs show 系写反丢弃）、
  灾难级丢弃、去重、限量（总计 ≤4，模型 ≤2）。不合规建议直接
  丢弃不展示，绝不把未校验命令渲染成按钮。
"""
from __future__ import annotations

import json
import re

from . import db
from .command_policy import classify_command_detail

MAX_FOLLOWUPS = 4
MAX_MODEL_FOLLOWUPS = 2
_DISPLAY_VENDORS = ("huawei", "h3c", "unknown", "")
_SHOW_VENDORS = ("ruijie", "cisco")
_IFACE_RE = re.compile(
    r"\b(?:GigabitEthernet|Ten-GigabitEthernet|XGigabitEthernet|FortyGigE|"
    r"GE|XGE|Ethernet|Vlanif|LoopBack|Meth|Gi|Te|Fa)[\w./-]*", re.IGNORECASE)

# 场景命令表：vendor 组 -> [(label, command 或 command_sequence)]
# {iface} 占位在已知接口时替换，未知时用不带接口的通用命令（见 _scenario_commands）
_SCENARIOS = {
    "cpu_high": {
        "display": [("查看 CPU 占用明细", "display cpu-usage"),
                    ("查看内存占用", "display memory-usage"),
                    ("查日志 CPU 告警", "display logbuffer | include CPU")],
        "h3c": [("查看 CPU 占用明细", "display cpu-usage"),
                ("查看内存占用", "display memory"),
                ("查日志 CPU 告警", "display logbuffer | include CPU")],
        "ruijie": [("查看 CPU 占用", "show cpu"),
                   ("查看内存占用", "show memory"),
                   ("查日志 CPU 告警", "show logging | include CPU")],
        "cisco": [("查看 CPU 占用排序", "show processes cpu sorted"),
                  ("查看 CPU 历史曲线", "show processes cpu history"),
                  ("查看内存占用", "show memory statistics")],
    },
    "memory_high": {
        "display": [("查看内存占用", "display memory-usage"),
                    ("查看 CPU 占用", "display cpu-usage")],
        "h3c": [("查看内存占用", "display memory"),
                ("查看 CPU 占用", "display cpu-usage")],
        "ruijie": [("查看内存占用", "show memory"),
                   ("查看 CPU 占用", "show cpu")],
        "cisco": [("查看内存占用", "show memory statistics"),
                  ("查看 CPU 占用排序", "show processes cpu sorted")],
    },
    "optical_low": {
        "display": [("查本端光功率详情", "display transceiver diagnosis interface {iface}")],
        "h3c": [("查本端光功率详情", "display transceiver diagnosis interface {iface}")],
        "ruijie": [("查本端光功率详情", "show interfaces transceiver diagnosis")],
        "cisco": [("查本端光功率详情", "show interfaces transceiver detail")],
    },
    "dhcp_fail": {
        "display": [("查 DHCP 应答统计", "display dhcp server statistics"),
                    ("查地址池状态", "display ip pool"),
                    ("查 ARP 表", "display arp all")],
        "h3c": [("查 DHCP 应答统计", "display dhcp server statistics"),
                ("查地址池占用", "display dhcp server ip-in-use all"),
                ("查 ARP 表", "display arp all")],
        "ruijie": [("查 DHCP 地址池", "show ip dhcp pool"),
                   ("查 DHCP 绑定", "show ip dhcp binding"),
                   ("查 DHCP 应答统计", "show ip dhcp server statistics")],
        "cisco": [("查 DHCP 地址池", "show ip dhcp pool"),
                  ("查 DHCP 绑定", "show ip dhcp binding"),
                  ("查 DHCP 应答统计", "show ip dhcp server statistics")],
    },
    "interface_bad": {
        "display": [("查接口状态与错包", "display interface brief"),
                    ("查日志链路变化", "display logbuffer | include DOWN")],
        "h3c": [("查接口状态与错包", "display interface brief"),
                ("查日志链路变化", "display logbuffer | include DOWN")],
        "ruijie": [("查接口状态", "show interfaces status"),
                   ("查接口错包计数", "show interfaces counters errors")],
        "cisco": [("查接口状态与错包", "show interfaces"),
                  ("查日志链路变化", "show logging | include changed")],
    },
    "route_fail": {
        "display": [("查路由表", "display ip routing-table"),
                    ("查 ARP 表", "display arp all")],
        "h3c": [("查路由表", "display ip routing-table"),
                ("查 ARP 表", "display arp all")],
        "ruijie": [("查路由表", "show ip route"),
                   ("查 ARP 表", "show arp")],
        "cisco": [("查路由表", "show ip route"),
                  ("查 ARP 表", "show ip arp")],
    },
    "lldp_disabled": {
        "display": [("提案开启 LLDP（走审批）",
                     ["system-view", "lldp enable", "quit"])],
        "h3c": [("提案开启 LLDP（走审批）",
                 ["system-view", "lldp global enable", "quit"])],
        "ruijie": [("提案开启 LLDP（走审批）",
                    ["configure terminal", "lldp run", "end"])],
        "cisco": [("提案开启 LLDP（走审批）",
                   ["configure terminal", "lldp run", "end"])],
    },
}

_SCENARIO_KEYWORDS = [
    ("cpu_high", ("cpu 高", "cpu过高", "cpu 过高", "cpu使用率", "cpu 使用率",
                  "cpu 占用", "cpu占用")),
    ("memory_high", ("内存高", "内存过高", "内存使用率", "内存占用")),
    ("optical_low", ("光衰", "收光", "光功率低", "光功率过低", "光模块")),
    ("dhcp_fail", ("dhcp", "地址池", "拿不到地址", "获取不到地址",
                   "分配不到 ip", "分配不到ip")),
    ("interface_bad", ("错包", "接口 down", "接口down", "链路抖动",
                       "频繁 up/down", "频繁up/down")),
    ("route_fail", ("路由不通", "无默认路由", "没有默认路由", "下一跳")),
    ("lldp_disabled", ("未开启 lldp", "lldp 未开启", "lldp未开启",
                       "未启用 lldp")),
]
_CATEGORY_SCENARIO = {
    "CPU": "cpu_high", "内存": "memory_high", "光功率": "optical_low",
    "光功率劣化": "optical_low", "接口错包": "interface_bad",
    "接口状态": "interface_bad", "路由": "route_fail",
    "LLDP": "lldp_disabled",
}


def _vendor_group(vendor: str) -> str:
    vendor = (vendor or "").lower()
    if vendor in ("ruijie", "cisco", "h3c"):
        return vendor
    return "display"  # huawei / unknown 按 display 系


def vendor_adapted(command: str, vendor: str) -> bool:
    """厂商适配：display 系命令不能给 show 系厂商，反之亦然。

    ping/tracert/traceroute 与变更命令不按此拦截（分类另行校验）。
    """
    first = (command or "").strip().split(None, 1)
    head = first[0].lower() if first else ""
    vendor = (vendor or "").lower()
    if head == "display":
        return vendor not in _SHOW_VENDORS
    if head == "show":
        return vendor not in ("huawei", "h3c")
    return True


def _device(device_id) -> dict | None:
    if not device_id:
        return None
    try:
        return db.query_one("SELECT * FROM devices WHERE id=?",
                            (int(device_id),))
    except (TypeError, ValueError):
        return None


def _make(label, command, device, source, scenario="", note="",
          actionable=True) -> dict | None:
    """校验并构造一条建议；不合规返回 None（丢弃不展示）。"""
    sequence: list[str] = []
    if isinstance(command, (list, tuple)):
        sequence = [str(c).strip() for c in command if str(c).strip()]
        if not sequence:
            return None
        command_text = " → ".join(sequence)
    else:
        command_text = str(command or "").strip()
        if not command_text or "\n" in command_text or len(command_text) > 300:
            return None
    vendor = (device or {}).get("vendor") or ""
    # 逐行分类：任一灾难级整条丢弃；整体分类取最重（change > readonly）
    classification = "readonly"
    risk_level, risk_label = "none", ""
    for line in sequence or [command_text]:
        if not vendor_adapted(line, vendor):
            return None
        detail = classify_command_detail(line, vendor or None)
        if detail["classification"] == "dangerous":
            return None
        if detail["classification"] == "change":
            classification = "change"
            if detail.get("risk_level") not in ("", "none"):
                risk_level = detail["risk_level"]
                risk_label = detail.get("risk_label") or ""
    return {
        "label": str(label or command_text)[:60],
        "command": command_text if not sequence else "",
        "command_sequence": sequence,
        "device_id": (device or {}).get("id"),
        "device_name": (device or {}).get("name") or "",
        "vendor": vendor,
        "classification": classification,
        "risk_level": risk_level, "risk_label": risk_label,
        "action": ("propose" if classification == "change" else "execute")
                  if actionable else "manual",
        "source": source, "scenario": scenario, "note": note,
    }


def validate_candidates(candidates, default_device_id=None,
                        source="model", limit=MAX_MODEL_FOLLOWUPS) -> list[dict]:
    """校验外部（模型）建议：分类/厂商适配/灾难级丢弃/去重/限量。"""
    out: list[dict] = []
    seen: set[str] = set()
    for cand in candidates or []:
        if len(out) >= limit:
            break
        if not isinstance(cand, dict):
            continue
        device = _device(cand.get("device_id") or default_device_id)
        if device is None:
            continue  # 无目标设备不展示（点了也不知道在哪执行）
        command = cand.get("command_sequence") or cand.get("command") or ""
        item = _make(cand.get("label") or cand.get("title") or "",
                     command, device, source,
                     note=str(cand.get("note") or "")[:120])
        if item is None:
            continue
        key = (str(item["device_id"]) + "|"
               + (item["command"] or "→".join(item["command_sequence"])).lower())
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def parse_model_followups(reply: str) -> tuple[str, list]:
    """从模型回答末尾解析 ```followup_commands JSON``` 块并剥离正文。

    解析失败返回空建议、正文原样（不把坏 JSON 展示给用户时由
    normalize 的长代码块规则兜底）。
    """
    text = str(reply or "")
    match = re.search(r"```followup_commands\s*\n(.*?)```", text, re.S)
    if not match:
        return text, []
    try:
        parsed = json.loads(match.group(1).strip())
    except ValueError:
        return text.replace(match.group(0), "").strip(), []
    if isinstance(parsed, dict):
        parsed = parsed.get("followup_commands") or []
    if not isinstance(parsed, list):
        parsed = []
    return text.replace(match.group(0), "").strip(), parsed


def _peer_optical(device: dict, iface: str) -> dict | None:
    """光衰对端建议：经 topology_links 已匹配邻居解析对端设备/接口。"""
    try:
        rows = db.query(
            "SELECT * FROM topology_links WHERE device_id=?"
            " AND neighbor_device_id IS NOT NULL AND status='active'"
            " ORDER BY last_seen DESC", (device["id"],))
    except Exception:  # noqa: BLE001 - 老库无表时降级为明示手动
        rows = []
    row = None
    if iface:
        suffix = re.search(r"(\d+(?:/\d+)*)$", iface)
        for r in rows:
            local = r.get("local_interface") or ""
            if local.lower() == iface.lower() or (
                    suffix and local.endswith(suffix.group(1))):
                row = r
                break
    if row is None and len(rows) == 1:
        row = rows[0]
    if row is not None:
        peer = _device(row.get("neighbor_device_id"))
        if peer is not None:
            group = _vendor_group(peer.get("vendor") or "")
            label, command = _SCENARIOS["optical_low"][group][0]
            peer_iface = row.get("neighbor_interface") or ""
            if "{iface}" in command:
                command = (command.replace("{iface}", peer_iface)
                           if peer_iface else
                           "display transceiver diagnosis interface")
            return _make(f"查对端光功率（{peer.get('name') or ''}）",
                         command, peer, "builtin", "optical_low",
                         note=f"对端接口 {peer_iface}" if peer_iface else "")
    # 解析不到对端：明示需切到对端设备执行，不给假按钮
    group = _vendor_group(device.get("vendor") or "")
    _label, command = _SCENARIOS["optical_low"][group][0]
    command = command.replace(" {iface}", "").replace("{iface}", "").strip()
    return _make("查对端光功率（需切到对端设备）", command, device,
                 "builtin", "optical_low",
                 note="拓扑未匹配到对端设备，请切换到对端设备后执行此命令",
                 actionable=False)


def _scenario_items(scenario: str, device: dict, iface: str) -> list[dict]:
    group = _vendor_group(device.get("vendor") or "")
    items = []
    for label, command in _SCENARIOS.get(scenario, {}).get(group, []):
        if isinstance(command, str) and "{iface}" in command:
            command = (command.replace("{iface}", iface) if iface else
                       command.replace(" {iface}", "").strip())
        item = _make(label, command, device, "builtin", scenario)
        if item:
            items.append(item)
    if scenario == "optical_low":
        peer = _peer_optical(device, iface)
        if peer:
            items.append(peer)
    return items


def detect_scenarios(user_message: str, reply: str, signals: dict) -> list[str]:
    """场景识别：巡检异常类别/关键字段优先，问答关键词兜底。"""
    scenarios: list[str] = []
    for anomaly in (signals or {}).get("anomalies") or []:
        scenario = _CATEGORY_SCENARIO.get(
            str((anomaly or {}).get("category") or ""))
        if scenario and scenario not in scenarios:
            scenarios.append(scenario)
    key_fields = (signals or {}).get("key_fields") or {}
    if (key_fields.get("cpu_percent") or 0) >= 80 \
            and "cpu_high" not in scenarios:
        scenarios.append("cpu_high")
    if (key_fields.get("memory_percent") or 0) >= 85 \
            and "memory_high" not in scenarios:
        scenarios.append("memory_high")
    if key_fields.get("lldp_status") == "disabled" \
            and "lldp_disabled" not in scenarios:
        scenarios.append("lldp_disabled")
    text = f"{user_message or ''}\n{reply or ''}".lower()
    for scenario, keywords in _SCENARIO_KEYWORDS:
        if scenario not in scenarios and any(k in text for k in keywords):
            scenarios.append(scenario)
    return scenarios


def build_followups(user_message: str, reply: str, signals: dict | None,
                    default_device_id=None,
                    model_candidates=None) -> list[dict]:
    """组装最终建议：内置场景优先 + 模型建议补充，去重、限量、
    剔除本轮已执行过的同命令。无目标设备时返回空（不给假按钮）。"""
    signals = signals or {}
    device = _device(signals.get("device_id") or default_device_id)
    if device is None:
        return []
    text = f"{user_message or ''} {reply or ''}"
    iface_match = _IFACE_RE.search(text)
    iface = iface_match.group(0) if iface_match else ""
    for anomaly in signals.get("anomalies") or []:
        m = _IFACE_RE.search(str((anomaly or {}).get("message") or ""))
        if m:
            iface = m.group(0)
            break
    executed = {str(c).strip().lower()
                for c in signals.get("executed_commands") or []}
    out: list[dict] = []
    seen: set[str] = set()

    def _add(item):
        if item is None or len(out) >= MAX_FOLLOWUPS:
            return
        command_key = (item["command"]
                       or "→".join(item["command_sequence"])).lower()
        key = f"{item['device_id']}|{item['action']}|{command_key}"
        if key in seen or command_key in executed:
            return
        seen.add(key)
        out.append(item)

    for scenario in detect_scenarios(user_message, reply, signals):
        for item in _scenario_items(scenario, device, iface):
            _add(item)
        if len(out) >= MAX_FOLLOWUPS:
            break
    for item in validate_candidates(model_candidates,
                                    default_device_id=device["id"]):
        _add(item)
    for idx, item in enumerate(out):
        item["id"] = idx
    return out
