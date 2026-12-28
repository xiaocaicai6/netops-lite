"""v2.2 Agent 自适应执行引擎：目标驱动 + 环境画像 + 经验记忆 + 通用自愈。

设计目标（用户原话）：不是逐个错误打补丁发版本，而是让 Agent 结合
用户需求与当前环境高效执行，遇到报错自己适应调整。

四层机制：
1. 目标驱动计划 build_plan()：先形成目标/需确认状态/步骤/验证方法，
   完成判定以目标达成验证为准（evaluate_goal），不以「命令发完」为准。
2. 环境画像 device_profiles：厂商/型号/固件/接口/VLAN/连接方式/已验证
   命令形态/踩过的坑，按设备持久化，执行前注入上下文；状态缓存带
   时间戳，短时间内复用不重复查。
3. 经验记忆 agent_experience：命令成功/失败及原因自动沉淀（与 kb_entries
   知识沉淀打通：成熟经验可一键转知识条目），同类任务优先复用已验证
   路径、避开已证伪写法；新证据可推翻旧经验（status=overturned）。
4. 通用自愈策略库 heal_candidates()：按错误类别给恢复策略（换等价
   语法/简化命令/本地过滤/分段采集/重连/能力探测），而非单命令补丁；
   自愈有预算（settings.agent_heal_budget），耗尽才向用户求助并汇总
   已尝试路径。只读自愈自动进行；变更自愈只生成修正提案走审批，
   绝不自动重发变更；灾难级仍硬拦（command_policy 口径不变）。

决策轨迹（计划/预期与实际/自愈切换/经验命中）写 platform_log 的
agent 类别，供后期调优。
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time

from . import db, platform_log
from .command_policy import parse_interface_target, split_pipe_segments
from .devices import parsers
from .devices.command_errors import classify_device_error, equivalent_command
from .platform_log import redact_text


def _setting_int(key, default, lo, hi):
    try:
        return min(max(int(float(db.get_settings().get(key, default))), lo), hi)
    except (TypeError, ValueError):
        return default


def heal_budget() -> int:
    """同一目标最多策略切换次数（不含首次尝试）。"""
    return _setting_int("agent_heal_budget", 4, 0, 12)


def state_cache_sec() -> int:
    return _setting_int("agent_state_cache_sec", 120, 0, 3600)


def probe_enabled() -> bool:
    return str(db.get_settings().get("agent_probe_enabled", "1")) != "0"


def explore_batches() -> int:
    """任务级探索预算：最多几批只读确认后必须提案或只问一个问题。"""
    return _setting_int("agent_explore_batches", 4, 0, 12)


def empty_reply_retries() -> int:
    """模型空回复（无 content 无工具调用）自动续跑次数上限。"""
    return _setting_int("agent_empty_reply_retries", 3, 0, 6)


def task_budget_sec() -> int:
    """任务级总时长预算（秒）：超限强制收敛，不无限探索。"""
    return _setting_int("agent_task_budget_sec", 180, 10, 900)


class TaskBudget:
    """单轮对话的任务级预算：探索批次、总时长、自愈次数累计。

    v2.5 真机原案：自愈预算按单命令计、探索无上限，Agent 22 条
    只读探测、6 次模型调用始终不提案。预算按任务累计后，超限由
    agent 层强制收敛（提案或只问一个阻塞问题）。
    """

    def __init__(self):
        self.started = time.monotonic()
        self.explore_limit = explore_batches()
        self.time_limit = task_budget_sec()
        self.explore_used = 0
        self.heal_used = 0
        self.readonly_commands = 0
        self.proposed = False
        self.confirmed_facts: list[str] = []

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def explore_exhausted(self) -> bool:
        return (self.explore_used >= self.explore_limit
                or self.elapsed() >= self.time_limit)

    def heal_remaining(self) -> int:
        return max(0, heal_budget() - self.heal_used)

    def note_fact(self, fact: str) -> None:
        fact = " ".join(str(fact or "").split())[:200]
        if fact and fact not in self.confirmed_facts:
            self.confirmed_facts.append(fact)


# ------------------------------------------------------------------ 状态缓存
_cache: dict = {}
_cache_lock = threading.Lock()


def _cache_key(device_id, command):
    return (int(device_id), " ".join(str(command or "").lower().split()))


def cache_get(device_id, command):
    ttl = state_cache_sec()
    if ttl <= 0:
        return None
    with _cache_lock:
        hit = _cache.get(_cache_key(device_id, command))
        if not hit:
            return None
        ts, output = hit
        if time.time() - ts > ttl:
            _cache.pop(_cache_key(device_id, command), None)
            return None
        return {"output": output, "age_sec": round(time.time() - ts, 1)}


def cache_put(device_id, command, output):
    if state_cache_sec() <= 0 or output is None:
        return
    with _cache_lock:
        if len(_cache) > 500:
            _cache.clear()
        _cache[_cache_key(device_id, command)] = (time.time(), str(output))


def invalidate_device(device_id):
    with _cache_lock:
        for key in [k for k in _cache if k[0] == int(device_id)]:
            _cache.pop(key, None)


def clear_cache():
    with _cache_lock:
        _cache.clear()


# ------------------------------------------------------------------ 环境画像

def _loads(text, default):
    try:
        value = json.loads(text or "")
        return value if isinstance(value, type(default)) else default
    except (ValueError, TypeError):
        return default


def get_profile(device: dict) -> dict:
    """设备环境画像：台账 + 持久化观测合并，缺失字段如实为空。"""
    row = None
    try:
        row = db.query_one(
            "SELECT * FROM device_profiles WHERE device_id=?", (device["id"],))
    except Exception:  # noqa: BLE001 - 老库未迁移时降级为空画像
        row = None
    profile = {
        "device_id": device["id"], "device_name": device.get("name") or "",
        "vendor": device.get("vendor") or "",
        "model": device.get("model") or "",
        "firmware": "", "connection_type": device.get("connection_type") or "ssh",
        "serial_port": device.get("serial_port") or "",
        "baudrate": device.get("baudrate"),
        "interfaces": [], "vlans": [], "facts": {},
        "verified_commands": [], "pitfalls": [], "updated_at": "",
    }
    if row:
        profile.update({
            "firmware": row.get("firmware") or "",
            "interfaces": _loads(row.get("interfaces_json"), []),
            "vlans": _loads(row.get("vlans_json"), []),
            "facts": _loads(row.get("facts_json"), {}),
            "verified_commands": _loads(row.get("verified_json"), []),
            "pitfalls": _loads(row.get("pitfalls_json"), []),
            "updated_at": row.get("updated_at") or "",
        })
        if row.get("model"):
            profile["model"] = row["model"]
    return profile


def update_profile(device: dict, *, firmware=None, model=None,
                   interfaces=None, vlans=None, facts=None,
                   verified_command=None, pitfall=None) -> dict:
    """增量更新画像（观测到什么记什么，不编造）。"""
    profile = get_profile(device)
    if firmware:
        profile["firmware"] = str(firmware)[:120]
    if model:
        profile["model"] = str(model)[:120]
    if interfaces:
        merged = {str(i.get("name")): i for i in profile["interfaces"]
                  if isinstance(i, dict) and i.get("name")}
        for item in interfaces:
            if isinstance(item, dict) and item.get("name"):
                merged[str(item["name"])] = {
                    "name": str(item["name"]),
                    "status": item.get("status") or ""}
        profile["interfaces"] = list(merged.values())[:200]
    if vlans:
        profile["vlans"] = sorted({int(v) for v in vlans
                                    if str(v).isdigit()})[:500]
    if facts:
        profile["facts"].update({str(k): v for k, v in facts.items()})
    if verified_command:
        cmd = " ".join(str(verified_command).split())
        if cmd and cmd not in profile["verified_commands"]:
            profile["verified_commands"] = (
                profile["verified_commands"] + [cmd])[-50:]
    if pitfall:
        text = redact_text(str(pitfall))[:300]
        if text and text not in profile["pitfalls"]:
            profile["pitfalls"] = (profile["pitfalls"] + [text])[-30:]
    try:
        db.execute(
            "INSERT INTO device_profiles(device_id, vendor, model, firmware,"
            " interfaces_json, vlans_json, facts_json, verified_json,"
            " pitfalls_json, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(device_id) DO UPDATE SET vendor=excluded.vendor,"
            " model=excluded.model, firmware=excluded.firmware,"
            " interfaces_json=excluded.interfaces_json,"
            " vlans_json=excluded.vlans_json, facts_json=excluded.facts_json,"
            " verified_json=excluded.verified_json,"
            " pitfalls_json=excluded.pitfalls_json,"
            " updated_at=excluded.updated_at",
            (device["id"], profile["vendor"], profile["model"],
             profile["firmware"], db.dumps(profile["interfaces"]),
             db.dumps(profile["vlans"]), db.dumps(profile["facts"]),
             db.dumps(profile["verified_commands"]),
             db.dumps(profile["pitfalls"]), db.now_iso()))
    except Exception:  # noqa: BLE001 - 画像写入失败不阻断执行
        pass
    return profile


def observe_output(device: dict, command: str, output: str) -> None:
    """从只读回显自动学习环境：版本/接口/VLAN 清单进画像。"""
    text = output or ""
    if not text or classify_device_error(
            text, command=command,
            vendor=device.get("vendor") or "")["category"] != "none":
        return
    low = (command or "").lower()
    kwargs = {}
    if "version" in low:
        version = parsers.parse_version(text)
        if version:
            kwargs["firmware"] = str(version)[:120]
    if "interface" in low:
        ifaces = parsers.parse_interfaces(text)
        if ifaces:
            kwargs["interfaces"] = ifaces
    vlans = [int(v) for v in re.findall(r"(?im)^\s*vlan\s+(\d+)\s*$", text)]
    if vlans:
        kwargs["vlans"] = vlans
    if kwargs:
        update_profile(device, **kwargs)


def profile_context(device: dict) -> str:
    """注入 Agent 上下文的画像摘要（紧凑，只给决策字段）。"""
    profile = get_profile(device)
    parts = []
    if profile["firmware"]:
        parts.append(f"固件/版本 {profile['firmware']}")
    if profile["interfaces"]:
        names = [i["name"] for i in profile["interfaces"]]
        up = sum(1 for i in profile["interfaces"] if i.get("status") == "up")
        parts.append(f"已知接口 {len(names)} 个（up {up}）："
                     + "、".join(names[:10])
                     + ("…" if len(names) > 10 else ""))
    if profile["vlans"]:
        parts.append("已知 VLAN：" + "、".join(
            str(v) for v in profile["vlans"][:30]))
    if profile["verified_commands"]:
        parts.append("本机已验证可用命令形态："
                     + "；".join(profile["verified_commands"][-6:]))
    if profile["pitfalls"]:
        parts.append("本机踩过的坑（避开）："
                     + "；".join(profile["pitfalls"][-5:]))
    if not parts:
        return ""
    return ("【设备环境画像】" + "。".join(parts)
            + "。优先复用已验证写法；画像与实时回显冲突时以实时为准并更新判断。")


# ------------------------------------------------------------------ 经验记忆

def _normalize_pattern(command: str) -> str:
    """经验签名归一：只归一参数型数字，不破坏命令词内数字。

    v2.5 真机原案：旧实现把 dot1x 归一成 dot#x、vlan100 变 vlan#，
    经验签名与命令词脱钩。规则：接口名/IP 先整体归一；其余仅把
    独立数字 token（两侧非字母数字）换 #，dot1x/802.1x/vlan100/
    eth-trunk1 等含数字命令词原样保留。
    """
    text = " ".join(str(command or "").split())
    text = re.sub(r"(?i)\b(GigabitEthernet|XGigabitEthernet|"
                  r"TenGigabitEthernet|Ethernet|GE|Vlanif|LoopBack|"
                  r"Eth-Trunk|Bridge-Aggregation|Port-channel)"
                  r"\d+(?:/\d+)*",
                  lambda m: m.group(1) + "#", text)
    text = re.sub(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
                  "#.#.#.#", text)
    text = re.sub(r"(?<![A-Za-z0-9])\d+(?![A-Za-z0-9])", "#", text)
    return text


def command_signature(command: str) -> str:
    """命令签名：参数数字归一（接口号/IP 不区分），命令词数字保留。"""
    normalized = _normalize_pattern(command).lower()
    return hashlib.sha1(normalized.encode()).hexdigest()[:16]


def record_experience(device: dict, command: str, outcome: str,
                      category: str = "", detail: str = "",
                      source: str = "agent") -> dict | None:
    """沉淀一条经验。outcome: success|failure|pitfall|capability。

    同签名新证据与旧结论矛盾时推翻旧经验（overturned），不让错误经验
    长期误导；同结论则累计命中。经验同时写入画像 verified/pitfalls。
    """
    if outcome not in ("success", "failure", "pitfall", "capability"):
        return None
    signature = command_signature(command)
    pattern = _normalize_pattern(command)
    now = db.now_iso()
    try:
        existing = db.query_one(
            "SELECT * FROM agent_experience WHERE device_id=? AND signature=?"
            " AND status='active' ORDER BY id DESC LIMIT 1",
            (device["id"], signature))
        if existing and existing["outcome"] != outcome and outcome in (
                "success", "failure") and existing["outcome"] in (
                "success", "failure"):
            db.execute(
                "UPDATE agent_experience SET status='overturned',"
                " updated_at=? WHERE id=?", (now, existing["id"]))
            existing = None
        is_new = not existing
        if existing:
            db.execute(
                "UPDATE agent_experience SET hits=hits+1, category=?,"
                " detail=?, last_seen_at=?, updated_at=? WHERE id=?",
                (category or existing["category"],
                 redact_text(detail)[:500], now, now, existing["id"]))
            entry_id = existing["id"]
        else:
            entry_id = db.execute(
                "INSERT INTO agent_experience(device_id, device_name, vendor,"
                " firmware, outcome, signature, command_pattern, category,"
                " detail, source, status, hits, created_at, updated_at,"
                " last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'active',1,?,?,?)",
                (device["id"], device.get("name") or "",
                 device.get("vendor") or "",
                 get_profile(device)["firmware"], outcome, signature,
                 pattern[:300], category or "", redact_text(detail)[:500],
                 source, now, now, now))
    except Exception:  # noqa: BLE001 - 经验写入失败不阻断执行
        return None
    if outcome == "success":
        update_profile(device, verified_command=command)
    elif outcome in ("failure", "pitfall"):
        update_profile(device, pitfall=(
            f"「{pattern}」{category or '失败'}"
            + (f"：{detail}" if detail else "")))
    if not is_new:
        return {"id": entry_id, "signature": signature, "outcome": outcome}
    platform_log.record(
        "agent", f"经验沉淀（{device.get('name')}）：{outcome} {pattern}"
        + (f"（{category}）" if category else ""),
        device_id=device["id"], device_name=device.get("name") or "",
        detail={"experience_id": entry_id, "outcome": outcome,
                "signature": signature, "category": category,
                "command_pattern": pattern})
    return {"id": entry_id, "signature": signature, "outcome": outcome}


def lookup_experience(device: dict, command: str) -> dict | None:
    """查同类命令的既有经验（优先本机，其次同厂商）。"""
    signature = command_signature(command)
    try:
        row = db.query_one(
            "SELECT * FROM agent_experience WHERE signature=?"
            " AND status='active' AND (device_id=? OR vendor=?)"
            " ORDER BY (device_id=?) DESC, hits DESC, id DESC LIMIT 1",
            (signature, device["id"], device.get("vendor") or "",
             device["id"]))
    except Exception:  # noqa: BLE001
        return None
    if not row:
        return None
    # 只在经验真正改变行为（避坑）时记日志，常规命中不刷屏
    if row["outcome"] == "failure":
        platform_log.record(
            "agent", f"经验避坑（{device.get('name')}）：{row['command_pattern']}"
            " 历史失败，优先换已验证写法",
            device_id=device["id"], device_name=device.get("name") or "",
            detail={"experience_id": row["id"], "outcome": row["outcome"],
                    "category": row["category"], "hits": row["hits"]})
    return dict(row)


def list_experience(device_id=None, limit=200) -> list[dict]:
    clauses, params = ["status='active'"], []
    if device_id not in (None, ""):
        clauses.append("device_id=?")
        params.append(int(device_id))
    try:
        return db.query(
            "SELECT * FROM agent_experience WHERE " + " AND ".join(clauses)
            + " ORDER BY hits DESC, id DESC LIMIT ?",
            (*params, min(max(int(limit), 1), 1000)))
    except Exception:  # noqa: BLE001
        return []


def delete_experience(entry_id) -> bool:
    try:
        return db.execute_rowcount(
            "DELETE FROM agent_experience WHERE id=?", (int(entry_id),)) > 0
    except (TypeError, ValueError):
        return False


def experience_to_knowledge(entry_id, username="") -> dict:
    """成熟经验转知识条目（打通 v2.0 知识沉淀），返回新条目。"""
    from . import knowledge
    row = db.query_one("SELECT * FROM agent_experience WHERE id=?",
                       (int(entry_id),))
    if not row:
        raise ValueError(f"经验条目不存在：id={entry_id}")
    return knowledge.create_entry({
        "title": f"经验：{row['command_pattern']}（{row['outcome']}）",
        "source": "manual", "status": "published",
        "device_id": row["device_id"], "device_name": row["device_name"],
        "device_type": f"{row['vendor']} {row['firmware']}".strip(),
        "feature": row["command_pattern"],
        "phenomenon": row["category"] or row["outcome"],
        "resolution": row["detail"] or "",
        "verification": "同类命令再次执行时自动复用/避开，结论以实时回显为准",
    }, username=username)


# ------------------------------------------------------------------ 目标与计划

_CHANGE_RE = re.compile(
    r"(改|配置|下发|划|开启|关闭|启用|禁用|设置|创建|删除|添加|调整|"
    r"vlan|ip\s*address|shutdown|undo|no\s)", re.I)
_QUERY_RE = re.compile(r"(查|看|显示|多少|状态|怎么样|巡检|display|show)", re.I)


def extract_goal(message: str, device: dict | None = None) -> dict:
    """从用户需求提炼可验证目标（确定性规则，不依赖模型猜测）。

    多段需求逐段提取（如 1~20 划 VLAN100、21~23 划 VLAN10 分别成
    标准）；trunk 允许 VLAN 范围不是 access 生效接口数标准，不误提。
    """
    text = str(message or "")
    criteria = []
    segments = [seg.strip() for seg in re.split(r"[\n；;。]", text) if seg.strip()]
    for segment in segments or [text]:
        if re.search(r"(?i)trunk|允许.*通过|allow-pass|allowed\s+vlan",
                     segment):
            continue
        vlan = re.search(r"(?i)vlan\s*(\d{1,4})", segment)
        iface_range = re.search(
            r"([A-Za-z][\w\-]*\d+(?:/\d+){1,3}\s*(?:~|to|-)\s*"
            r"(?:[A-Za-z][\w\-]*)?\d*(?:/\d+){0,3})", segment)
        target = (parse_interface_target(iface_range.group(1))
                  if iface_range else None)
        if vlan and target:
            criterion = {
                "type": "vlan_interface_count", "vlan": int(vlan.group(1)),
                "expected_count": target["count"],
                "interfaces": target["interfaces"],
                "label": f"VLAN {vlan.group(1)} 生效接口数={target['count']}"}
            if criterion not in criteria:
                criteria.append(criterion)
    if not criteria:
        vlan = re.search(r"(?i)vlan\s*(\d{1,4})", text)
        if vlan and _CHANGE_RE.search(text) and not re.search(
                r"(?i)trunk|允许.*通过", text):
            criteria.append({"type": "vlan_exists",
                             "vlan": int(vlan.group(1)),
                             "label": f"VLAN {vlan.group(1)} 已存在/生效"})
    kind = "change" if _CHANGE_RE.search(text) else (
        "query" if _QUERY_RE.search(text) else "general")
    return {"kind": kind, "text": text[:300], "criteria": criteria,
            "device_id": (device or {}).get("id")}


def _sequence_interfaces(items, target_interface="") -> list[str]:
    interfaces: list[str] = []
    for item in items or []:
        command = str(item.get("command") or "") if isinstance(item, dict) \
            else str(item or "")
        nav = re.match(r"(?i)port-group\s+group-member\s+(.+)$", command) \
            or re.match(r"(?i)interface\s+range\s+(.+)$", command)
        if nav:
            tokens = nav.group(1).replace(",", " ").split()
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
                    interfaces.extend(parsed["interfaces"])
            continue
        iface = re.match(r"(?i)interface\s+(\S+)$", command)
        if iface:
            parsed = parse_interface_target(iface.group(1))
            if parsed:
                interfaces.extend(parsed["interfaces"])
    if not interfaces and target_interface:
        parsed = parse_interface_target(target_interface)
        if parsed:
            interfaces = parsed["interfaces"]
    seen, out = set(), []
    for name in interfaces:
        key = _canonical_interface(name)
        if key not in seen:
            seen.add(key)
            out.append(name)
    return out


def scope_goal_to_sequence(goal: dict, items,
                           target_interface: str = "") -> dict:
    """把整段用户目标收窄到本张审批单实际执行的范围。

    v2.3.1 真机原案：同一需求拆成 #14（VLAN100）/#15（VLAN10）两单，
    两单都带着 VLAN100 标准，#15 因此被误判。按本单序列的 VLAN 分配
    与接口范围重建标准；本单不涉及的标准不带进来。
    """
    goal = dict(goal or {})
    commands = [str(i.get("command") or "") if isinstance(i, dict)
                else str(i or "") for i in items or []]
    assignments = []
    for command in commands:
        match = re.match(
            r"(?i)(?:port\s+default\s+vlan|port\s+access\s+vlan|"
            r"switchport\s+access\s+vlan)\s+(\d+)\s*$", command.strip())
        if match and int(match.group(1)) not in assignments:
            assignments.append(int(match.group(1)))
    interfaces = _sequence_interfaces(items, target_interface)
    if assignments and interfaces:
        goal["criteria"] = [{
            "type": "vlan_interface_count", "vlan": vlan_id,
            "expected_count": len(interfaces), "interfaces": interfaces,
            "label": f"VLAN {vlan_id} 生效接口数={len(interfaces)}"}
            for vlan_id in assignments]
        return goal
    if assignments:
        scoped = [c for c in goal.get("criteria") or []
                  if c.get("vlan") in assignments]
        goal["criteria"] = scoped or [{
            "type": "vlan_exists", "vlan": vlan_id,
            "label": f"VLAN {vlan_id} 已存在/生效"}
            for vlan_id in assignments]
        return goal
    sequence_vlans = {int(m.group(1)) for command in commands
                      for m in re.finditer(r"(?i)vlan\s*(\d{1,4})", command)}
    if sequence_vlans and goal.get("criteria"):
        goal["criteria"] = [c for c in goal["criteria"]
                            if c.get("vlan") in sequence_vlans]
    return goal


def build_plan(message: str, device: dict | None = None) -> dict:
    """目标驱动计划：目标/需确认状态/步骤/验证方法。简单任务快速路径。"""
    goal = extract_goal(message, device)
    profile = get_profile(device) if device else {}
    known = bool(profile.get("interfaces") or profile.get("vlans")
                 or profile.get("verified_commands"))
    if goal["kind"] == "change":
        steps = [
            {"key": "confirm_state", "label": "确认环境状态（接口/VLAN 现状）",
             "status": "done" if known else "pending",
             "note": "复用环境画像/缓存" if known else "批量只读采集"},
            {"key": "propose", "label": "生成命令序列提案（走审批）",
             "status": "pending", "note": ""},
            {"key": "approve_execute", "label": "管理员批准后执行",
             "status": "pending", "note": ""},
            {"key": "verify_goal", "label": "验证目标达成",
             "status": "pending",
             "note": "；".join(c["label"] for c in goal["criteria"])
             or "校验命令通过"},
        ]
    elif goal["kind"] == "query":
        steps = [
            {"key": "collect", "label": "批量采集（合并往返/复用缓存）",
             "status": "pending", "note": ""},
            {"key": "answer", "label": "提炼结论回答", "status": "pending",
             "note": ""},
        ]
    else:
        steps = [{"key": "understand", "label": "理解需求并执行",
                  "status": "pending", "note": ""}]
    plan = {"goal": goal, "steps": steps,
            "fast_path": known and goal["kind"] != "general",
            "heal_budget": heal_budget(), "heal_attempts": []}
    if device:
        platform_log.record(
            "agent",
            f"执行计划（{device.get('name')}）：目标「{goal['text'][:80]}」"
            f" 类型 {goal['kind']}"
            + ("，快速路径（复用画像）" if plan["fast_path"] else ""),
            device_id=device["id"], device_name=device.get("name") or "",
            detail={"goal": goal, "steps": [s["key"] for s in steps],
                    "fast_path": plan["fast_path"]})
    return plan


_IFACE_TOKEN = (
    r"(?:Ten-GigabitEthernet|XGigabitEthernet|GigabitEthernet|"
    r"FastEthernet|Ethernet|Eth-Trunk|Bridge-Aggregation|"
    r"Vlan-interface|Vlanif|LoopBack|Loopback|Management|Meth|"
    r"XGE|GE|FE|Eth)\s*\d+(?:/\d+){0,3}(?:\.\d+)?")
_IFACE_RE = re.compile(rf"(?i)\b({_IFACE_TOKEN})\b")
_IFACE_RANGE_RE = re.compile(
    rf"(?i)\b({_IFACE_TOKEN})\s*(?:~|to|-)\s*"
    rf"({_IFACE_TOKEN}|\d+)\b")
_IFACE_ALIAS = {
    "ge": "gigabitethernet", "gigabitethernet": "gigabitethernet",
    "xge": "xgigabitethernet", "xgigabitethernet": "xgigabitethernet",
    "tengigabitethernet": "xgigabitethernet",
    "fe": "fastethernet", "fastethernet": "fastethernet",
    "eth": "ethernet", "ethernet": "ethernet",
    "vlanif": "vlanif", "vlaninterface": "vlanif",
}


def _canonical_interface(name: str) -> str:
    text = re.sub(r"\s+", "", str(name or ""))
    match = re.match(r"^([A-Za-z\-]+?)(\d+(?:/\d+){0,3}(?:\.\d+)?)$", text)
    if not match:
        return text.lower()
    prefix = match.group(1).replace("-", "").lower()
    return _IFACE_ALIAS.get(prefix, prefix) + match.group(2)


def _extract_interfaces(text: str) -> dict:
    """从一段文本提取接口集合（含范围写法），返回 {canonical: 显示名}。"""
    found: dict[str, str] = {}
    rest = str(text or "")
    for match in _IFACE_RANGE_RE.finditer(rest):
        first, last = match.group(1), match.group(2)
        parsed = parse_interface_target(f"{first}~{last}")
        if parsed:
            for name in parsed["interfaces"]:
                found[_canonical_interface(name)] = name
    for match in _IFACE_RE.finditer(rest):
        name = re.sub(r"\s+", "", match.group(1))
        found.setdefault(_canonical_interface(name), name)
    return found


def parse_vlan_membership(verification, vlan_id: int) -> dict:
    """解析校验输出中的 VLAN 成员接口集合（v2.3.1）。

    覆盖 display vlan <id> 的 Untagged/Tagged/UT/TG 清单（含折行与
    范围写法）、display port vlan 表格（接口+Link Type+PVID）、
    show vlan id 的 Ports 列、以及「接口 VLAN」逐行形态。
    返回 {interfaces:{canonical:显示名}, complete, parseable,
    not_exist, evidence}。complete 表示清单完整、缺口即明确矛盾；
    解析不出清单时 parseable=False，证据不足不等于未达成。
    """
    interfaces: dict[str, str] = {}
    complete = False
    parseable = False
    not_exist = False
    evidence_parts: list[str] = []
    for check in verification or []:
        command = str(check.get("command") or "")
        output = str(check.get("output") or "")
        if not output.strip():
            continue
        if re.search(r"(?i)(vlan\s+does\s+not\s+exist|"
                     r"the\s+vlan\s+does\s+not\s+exist|"
                     r"vlan\s+not\s+found|不存在)", output) and \
                re.search(rf"(?i)vlan\s*(?:id\s*)?{vlan_id}\b", command + output):
            not_exist = True
            complete = True
            parseable = True
            evidence_parts.append(f"校验「{command}」明确显示 VLAN {vlan_id} 不存在")
            continue
        lines = output.splitlines()
        # 1) Untagged/Tagged/UT/TG 分节清单
        section = None
        section_found = False
        untagged: dict[str, str] = {}
        tagged: dict[str, str] = {}
        for line in lines:
            label = re.match(
                r"(?i)^\s*(untagged|tagged|ut|tg)(?:\s+port)?\s*:\s*(.*)$",
                line)
            if label:
                section_found = True
                section = ("untagged" if label.group(1).lower() in
                           ("untagged", "ut") else "tagged")
                target = untagged if section == "untagged" else tagged
                target.update(_extract_interfaces(label.group(2)))
                continue
            if section and re.match(r"^\s*[A-Za-z][\w\- ]{0,30}:", line) \
                    and not _IFACE_RE.search(line.split(":", 1)[0]):
                section = None
                continue
            if section:
                target = untagged if section == "untagged" else tagged
                target.update(_extract_interfaces(line))
        if section_found:
            parseable = True
            complete = True
            # access 生效看 untagged；无 untagged 节时才用 tagged 兜底
            chosen = untagged if untagged else tagged
            interfaces.update(chosen)
            evidence_parts.append(
                f"校验「{command}」解析到 VLAN {vlan_id} "
                f"{'untagged' if untagged else 'tagged'} 接口 "
                f"{len(chosen)} 个")
            continue
        # 2) display port vlan 表格：接口 LinkType PVID ...
        table_rows = 0
        table_hits: dict[str, str] = {}
        for line in lines:
            row = re.match(
                rf"(?i)^\s*({_IFACE_TOKEN})\s+"
                r"(access|trunk|hybrid|dot1q-tunnel)\s+(\d+)\b", line)
            if row:
                table_rows += 1
                if int(row.group(3)) == vlan_id:
                    name = re.sub(r"\s+", "", row.group(1))
                    table_hits[_canonical_interface(name)] = name
        if table_rows:
            parseable = True
            interfaces.update(table_hits)
            evidence_parts.append(
                f"校验「{command}」表格 {table_rows} 行中 PVID={vlan_id} "
                f"的接口 {len(table_hits)} 个")
            # 表格是否完整由调用方结合期望接口覆盖度判定
            continue
        # 3) show vlan id <id>：Ports 列即成员清单
        if re.match(rf"(?i)show\s+vlan\s+(?:id\s*)?{vlan_id}\b", command):
            found = _extract_interfaces(output)
            if found or re.search(r"(?i)\bports\b", output):
                parseable = True
                complete = True
                interfaces.update(found)
                evidence_parts.append(
                    f"校验「{command}」Ports 列解析到接口 {len(found)} 个")
                continue
        # 4) 逐行「接口 ... VLAN号」形态（部分证据，不保证完整）
        generic: dict[str, str] = {}
        for line in lines:
            if re.search(rf"\b{vlan_id}\b", line):
                generic.update(_extract_interfaces(line))
        if generic:
            parseable = True
            interfaces.update(generic)
            evidence_parts.append(
                f"校验「{command}」逐行解析到 VLAN {vlan_id} 接口 "
                f"{len(generic)} 个（清单完整性未知）")
    return {"interfaces": interfaces, "complete": complete,
            "parseable": parseable, "not_exist": not_exist,
            "evidence": "；".join(evidence_parts)}


def evaluate_goal(goal: dict, verification: list[dict],
                  execution_success: bool) -> dict:
    """目标达成三态判定：达成 / 未达成（证据明确矛盾）/ 无法判定。

    v2.3.1：证据不足或解析不了成员清单时是「无法判定」，不报未达成、
    不生成修正提案；只有清单完整且缺口明确、或 VLAN 明确不存在，
    才判未达成。成功就报成功，不附带失败噪音。
    """
    criteria = (goal or {}).get("criteria") or []
    outputs = "\n".join(str(v.get("output") or "") for v in verification or [])
    checks = []
    for criterion in criteria:
        if criterion["type"] == "vlan_interface_count":
            vlan = criterion["vlan"]
            expected = criterion.get("interfaces") or []
            expected_keys = {_canonical_interface(n) for n in expected}
            parsed = parse_vlan_membership(verification, vlan)
            actual_keys = set(parsed["interfaces"])
            matched = expected_keys & actual_keys
            actual = len(matched) if expected_keys else len(actual_keys)
            if expected_keys and matched == expected_keys:
                status = "achieved"
            elif not expected_keys and parsed["parseable"] and \
                    len(actual_keys) >= criterion["expected_count"]:
                status = "achieved"
            elif parsed["not_exist"]:
                status = "not_achieved"
            elif parsed["complete"] and parsed["parseable"]:
                status = "not_achieved"
            elif expected_keys and parsed["parseable"] and \
                    _port_table_covers(verification, expected_keys):
                status = "not_achieved"
            else:
                status = "unknown"
            missing = [n for n in expected
                       if _canonical_interface(n) not in actual_keys]
            evidence = parsed["evidence"] or (
                f"校验输出未能解析出 VLAN {vlan} 成员接口清单")
            if status == "achieved":
                evidence += f"，目标 {criterion['expected_count']} 个接口全部生效"
            elif status == "not_achieved" and missing:
                evidence += f"，缺失 {len(missing)} 个（如 {missing[0]}）"
            elif status == "unknown":
                summary = " ".join(outputs.split())[:160]
                evidence += (f"；原始证据摘要：{summary or '（校验无输出）'}")
            checks.append({**criterion, "actual_count": actual,
                           "status": status,
                           "achieved": status == "achieved",
                           "missing_interfaces": missing,
                           "evidence": evidence})
        elif criterion["type"] == "vlan_exists":
            vlan = criterion["vlan"]
            parsed = parse_vlan_membership(verification, vlan)
            header = bool(re.search(
                rf"(?im)^\s*(?:vid|vlan\s*id)?\s*{vlan}\s+"
                r"(enable|active|common|default)\b", outputs)) or bool(
                re.search(rf"(?i)display\s+vlan\s+{vlan}\b",
                          " ".join(str(v.get("command") or "")
                                   for v in verification or []))
                and parsed["parseable"])
            if parsed["not_exist"]:
                status = "not_achieved"
            elif parsed["interfaces"] or header:
                status = "achieved"
            else:
                status = "unknown"
            checks.append({**criterion, "status": status,
                           "achieved": status == "achieved",
                           "evidence": parsed["evidence"] or
                           f"校验输出未解析出 VLAN {vlan} 存在证据"})
    if not execution_success:
        status = "not_achieved"
        diagnosis = "序列执行未全部成功，目标未达成；先看失败行分类再修正提案。"
    elif checks:
        if all(c["status"] == "achieved" for c in checks):
            status, diagnosis = "achieved", ""
        elif any(c["status"] == "not_achieved" for c in checks):
            failed = [c for c in checks if c["status"] == "not_achieved"]
            status = "not_achieved"
            diagnosis = ("命令已执行但目标明确未达成：" + "；".join(
                f"{c['label']}（{c['evidence']}）" for c in failed)
                + "。已生成修正提案走审批。")
        else:
            unknown = [c for c in checks if c["status"] == "unknown"]
            status = "unknown"
            diagnosis = ("命令已执行成功；校验方式未能确认目标"
                         "（证据不足，不等于未达成）：" + "；".join(
                             f"{c['label']}（{c['evidence']}）"
                             for c in unknown))
    else:
        if all(v.get("status") == "passed" for v in verification or []):
            status, diagnosis = "achieved", ""
        else:
            status = "unknown"
            diagnosis = "命令已执行成功；校验未全部通过，目标无法判定，请人工核对校验输出。"
    labels = {"achieved": "目标已达成", "not_achieved": "目标未达成",
              "unknown": "目标无法判定"}
    return {"achieved": status == "achieved", "status": status,
            "checks": checks, "diagnosis": diagnosis,
            "label": labels[status]}


def _port_table_covers(verification, expected_keys: set) -> bool:
    """display port vlan 表格是否覆盖全部期望接口（覆盖则缺口即矛盾）。"""
    covered = set()
    for check in verification or []:
        for line in str(check.get("output") or "").splitlines():
            row = re.match(
                rf"(?i)^\s*({_IFACE_TOKEN})\s+"
                r"(access|trunk|hybrid|dot1q-tunnel)\s+(\d+)\b", line)
            if row:
                covered.add(_canonical_interface(
                    re.sub(r"\s+", "", row.group(1))))
    return bool(expected_keys) and expected_keys <= covered


# ------------------------------------------------------------------ 通用自愈

def _swap_verb(command: str, vendor: str) -> str:
    low = command.lower()
    if low.startswith("display ") and vendor in ("cisco", "ruijie"):
        return "show " + command[8:]
    if low.startswith("show ") and vendor in ("huawei", "h3c"):
        return "display " + command[5:]
    return ""


def _simplify(command: str) -> list[str]:
    """简化命令：去管道、逐级去掉尾部参数（保留动词+对象）。"""
    base = split_pipe_segments(command)[0].strip()
    variants = []
    if base != command.strip():
        variants.append(base)
    tokens = base.split()
    while len(tokens) > 2:
        tokens = tokens[:-1]
        variants.append(" ".join(tokens))
    return variants


def _segmented(command: str, vendor: str) -> str:
    """大输出命令分段采集替代：全配置→接口简表等轻量命令。"""
    low = command.lower()
    cn = vendor in ("huawei", "h3c")
    if "current-configuration" in low or "running-config" in low:
        return "display interface brief" if cn else "show interfaces status"
    if "interface" in low and "brief" not in low and "status" not in low:
        return "display interface brief" if cn else "show interfaces status"
    return ""


def heal_candidates(command: str, category: str, vendor: str,
                    profile: dict | None = None) -> list[dict]:
    """按错误类别的通用恢复策略（有序、去重、不含原命令）。

    每条 {strategy, command, note}；command 为空表示非换命令策略
    （本地过滤/重连/求助），由执行引擎处理。
    """
    vendor = vendor or ""
    out, seen = [], {command.strip().lower()}

    def add(strategy, cmd, note):
        if cmd and cmd.strip().lower() not in seen:
            seen.add(cmd.strip().lower())
            out.append({"strategy": strategy, "command": cmd, "note": note})

    equiv = equivalent_command(split_pipe_segments(command)[0].strip(), vendor)
    if category in ("command_not_found", "syntax_error", "unknown_error"):
        add("equivalent", equiv, "换厂商等价命令")
        add("verb_swap", _swap_verb(command, vendor), "display/show 动词适配")
        for variant in _simplify(command):
            add("simplify", variant, "简化参数后重试")
        if probe_enabled():
            base = split_pipe_segments(command)[0].split()
            if len(base) >= 2:
                add("capability_probe", " ".join(base[:2]) + " ?",
                    "只读探测设备支持的语法")
    elif category == "wrong_mode":
        add("equivalent", equiv, "换对应视图等价只读命令")
        for variant in _simplify(command):
            add("simplify", variant, "简化后在当前视图重试")
    elif category in ("transport_error", "timeout"):
        add("segmented", _segmented(command, vendor), "分段/轻量采集替代大输出")
        out.append({"strategy": "reconnect", "command": "",
                    "note": "重连会话后重试一次"})
    elif category == "parameter_error":
        vlans = (profile or {}).get("vlans") or []
        m = re.search(r"(?i)vlan\s*(\d+)", command)
        if m and vlans and int(m.group(1)) not in vlans:
            out.append({"strategy": "parameter_check", "command": "",
                        "note": f"VLAN {m.group(1)} 不在已知清单 {vlans[:20]}，"
                                "先确认 VLAN 是否存在"})
        for variant in _simplify(command):
            add("simplify", variant, "去掉可疑参数重试")
    if len(split_pipe_segments(command)) > 1:
        out.append({"strategy": "local_filter", "command": "",
                    "note": "拉全量本地过滤"})
    return out


def execute_readonly_adaptive(device: dict, command: str, runner,
                              username: str = "",
                              task_budget: TaskBudget | None = None) -> dict:
    """只读自适应执行：缓存→经验避坑→执行→分类自愈（预算内）→沉淀。

    runner(command)->output 负责真实传输（可复用同一会话批量执行）；
    抛异常视为传输错误。返回 {output, command_used, attempts[],
    from_cache, healed, exhausted, summary}。变更命令不走这里。
    task_budget 给定时自愈次数按任务累计扣减，不按单命令重置。
    """
    from .command_policy import run_readonly_with_fallback

    budget = heal_budget()
    if task_budget is not None:
        budget = min(budget, task_budget.heal_remaining())
        task_budget.readonly_commands += 1
    attempts = []
    cached = cache_get(device["id"], command)
    if cached:
        return {"output": cached["output"], "command_used": command,
                "attempts": [{"command": command, "strategy": "cache",
                              "status": "success",
                              "note": f"复用 {cached['age_sec']} 秒前缓存"}],
                "from_cache": True, "healed": False, "exhausted": False,
                "summary": "复用状态缓存，未重复查询设备"}
    experience = lookup_experience(device, command)
    queue = [(command, "original", "首次尝试")]
    if experience and experience["outcome"] == "failure":
        profile = get_profile(device)
        alts = [(c["command"], c["strategy"], "经验避坑：" + c["note"])
                for c in heal_candidates(
                    command, experience["category"] or "command_not_found",
                    device.get("vendor") or "", profile)
                if c["command"]]
        if alts:
            queue = alts + queue
    tried = set()
    last_output, last_category = "", ""
    while queue and len(attempts) <= budget:
        cmd, strategy, note = queue.pop(0)
        if cmd.strip().lower() in tried:
            continue
        tried.add(cmd.strip().lower())
        try:
            result = run_readonly_with_fallback(runner, cmd)
            output = result["output"]
            notes = result.get("notes") or []
        except Exception as exc:  # noqa: BLE001 - 传输错误进自愈分类
            text = str(exc)
            category = ("serial_occupied" if "占用" in text
                        else "transport_error")
            attempts.append({"command": cmd, "strategy": strategy,
                             "status": "failed", "category": category,
                             "note": note, "error": text[:300]})
            last_category = category
            if category == "serial_occupied":
                break
            for cand in heal_candidates(cmd, category,
                                        device.get("vendor") or "",
                                        get_profile(device)):
                if cand["command"]:
                    queue.append((cand["command"], cand["strategy"],
                                  cand["note"]))
                elif cand["strategy"] == "reconnect" and strategy != "reconnect":
                    queue.append((cmd, "reconnect", cand["note"]))
                    tried.discard(cmd.strip().lower())
            continue
        classification = classify_device_error(
            output, command=cmd, vendor=device.get("vendor") or "")
        category = classification["category"]
        if category == "none":
            attempts.append({"command": cmd, "strategy": strategy,
                             "status": "success", "category": "none",
                             "note": note, "filter_notes": notes})
            cache_put(device["id"], command, output)
            observe_output(device, cmd, output)
            if task_budget is not None and len(attempts) > 1:
                task_budget.heal_used += len(attempts) - 1
            # 经验只记有信息量的：常规 display 成功不逐条沉淀刷日志；
            # 自愈换写法成功才记已验证形态（capability）。
            if cmd != command:
                record_experience(
                    device, cmd, "capability",
                    detail=f"替代「{command}」的已验证写法（{strategy}）",
                    source="adaptive")
                record_experience(
                    device, command, "failure", category=last_category,
                    detail=f"原写法失败，已用「{cmd}」替代成功（{strategy}）",
                    source="adaptive")
            healed = len(attempts) > 1 or strategy != "original"
            if healed:
                platform_log.record(
                    "agent",
                    f"自愈成功（{device.get('name')}）：{command} → {cmd}"
                    f"（{strategy}，共 {len(attempts)} 次尝试）",
                    username=username, device_id=device["id"],
                    device_name=device.get("name") or "",
                    detail={"attempts": attempts})
            return {"output": output, "command_used": cmd,
                    "attempts": attempts, "from_cache": False,
                    "healed": healed, "exhausted": False,
                    "summary": (f"经自愈调整后成功（{strategy}：{cmd}）"
                                if healed else "直接成功")}
        last_output, last_category = output, category
        attempts.append({"command": cmd, "strategy": strategy,
                         "status": "failed", "category": category,
                         "note": note,
                         "error": " ".join(str(output).split())[:300]})
        if category in ("permission_denied", "feature_disabled"):
            break
        if category in ("command_not_found", "syntax_error") \
                and len(attempts) >= 2:
            break
        candidates = [c for c in heal_candidates(
            cmd, category, device.get("vendor") or "", get_profile(device))
            if c["command"]]
        if category in ("command_not_found", "syntax_error"):
            # 不存在的查看语法：记经验并只换路一次，不连环试同类写法
            # 烧满预算（v2.5 真机原案 display dot1x-access-profile name）
            candidates = candidates[:1]
        for cand in candidates:
            queue.append((cand["command"], cand["strategy"], cand["note"]))
    if task_budget is not None and len(attempts) > 1:
        task_budget.heal_used += len(attempts) - 1
    record_experience(device, command, "failure", category=last_category,
                      detail="自愈预算内未成功：" + "；".join(
                          f"{a['strategy']}:{a['command']}" for a in attempts),
                      source="adaptive")
    platform_log.record(
        "agent",
        f"自愈未成功（{device.get('name')}）：{command}，"
        f"已尝试 {len(attempts)} 条路径（预算 {budget}）",
        level="warn", username=username, device_id=device["id"],
        device_name=device.get("name") or "",
        detail={"attempts": attempts, "category": last_category})
    return {"output": last_output, "command_used": command,
            "attempts": attempts, "from_cache": False, "healed": False,
            "exhausted": True,
            "summary": ("已自动尝试 " + "、".join(
                f"{a['strategy']}（{a['command']}）" for a in attempts)
                + f"，仍未成功（{last_category or '未知错误'}），需要人工介入")}
