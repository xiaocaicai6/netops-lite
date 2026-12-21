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

def command_signature(command: str) -> str:
    """命令签名：数字归一（接口号/VLAN 号不区分），同类任务可复用。"""
    normalized = " ".join(str(command or "").lower().split())
    normalized = re.sub(r"\d+", "#", normalized)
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
    pattern = re.sub(r"\d+", "#", " ".join(str(command or "").split()))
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
    platform_log.record(
        "agent", f"经验命中（{device.get('name')}）：{row['command_pattern']}"
        f" 历史结论 {row['outcome']}",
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
    """从用户需求提炼可验证目标（确定性规则，不依赖模型猜测）。"""
    text = str(message or "")
    criteria = []
    vlan = re.search(r"(?i)vlan\s*(\d{1,4})", text)
    iface_range = re.search(
        r"([A-Za-z][\w\-]*\d+(?:/\d+){1,3}\s*(?:~|to|-)\s*"
        r"(?:[A-Za-z][\w\-]*)?\d*(?:/\d+){0,3})", text)
    target = parse_interface_target(iface_range.group(1)) if iface_range else None
    if vlan and target:
        criteria.append({
            "type": "vlan_interface_count", "vlan": int(vlan.group(1)),
            "expected_count": target["count"],
            "interfaces": target["interfaces"],
            "label": f"VLAN {vlan.group(1)} 生效接口数={target['count']}"})
    elif vlan and _CHANGE_RE.search(text):
        criteria.append({"type": "vlan_exists", "vlan": int(vlan.group(1)),
                         "label": f"VLAN {vlan.group(1)} 已存在/生效"})
    kind = "change" if _CHANGE_RE.search(text) else (
        "query" if _QUERY_RE.search(text) else "general")
    return {"kind": kind, "text": text[:300], "criteria": criteria,
            "device_id": (device or {}).get("id")}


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


def evaluate_goal(goal: dict, verification: list[dict],
                  execution_success: bool) -> dict:
    """目标达成判定：以校验回显证据为准，不以命令发完为准。"""
    criteria = (goal or {}).get("criteria") or []
    outputs = "\n".join(str(v.get("output") or "") for v in verification or [])
    checks = []
    for criterion in criteria:
        if criterion["type"] == "vlan_interface_count":
            vlan = criterion["vlan"]
            hits = [ln for ln in outputs.splitlines()
                    if re.search(rf"\b{vlan}\b", ln)]
            count_match = re.search(
                rf"(?i)(?:vlan\s*{vlan}[^\n]*?(\d+)\s*(?:个|ports?|interfaces?)"
                rf"|(\d+)\s*(?:个|ports?|interfaces?)[^\n]*?vlan\s*{vlan})",
                outputs)
            actual = None
            if count_match:
                actual = int(count_match.group(1) or count_match.group(2))
            elif hits:
                actual = len(hits)
            achieved = actual is not None and actual >= criterion["expected_count"]
            checks.append({**criterion, "actual_count": actual,
                           "achieved": achieved,
                           "evidence": f"校验输出 {len(hits)} 行提到 VLAN {vlan}"
                           + (f"，计数 {actual}" if actual is not None else "")})
        elif criterion["type"] == "vlan_exists":
            vlan = criterion["vlan"]
            achieved = bool(re.search(rf"\b{vlan}\b", outputs))
            checks.append({**criterion, "achieved": achieved,
                           "evidence": f"校验输出{'含' if achieved else '未含'}"
                                       f" VLAN {vlan}"})
    if checks:
        achieved_all = execution_success and all(c["achieved"] for c in checks)
    else:
        achieved_all = execution_success and all(
            v.get("status") == "passed" for v in verification or [])
    diagnosis = ""
    if not achieved_all:
        if not execution_success:
            diagnosis = "序列执行未全部成功，目标未达成；先看失败行分类再修正提案。"
        elif checks and not all(c["achieved"] for c in checks):
            failed = [c for c in checks if not c["achieved"]]
            diagnosis = ("命令已执行但目标证据不足：" + "；".join(
                f"{c['label']}（{c['evidence']}）" for c in failed)
                + "。可能 VLAN 未创建、接口未生效或校验命令未覆盖，"
                  "已生成修正提案走审批。")
        else:
            diagnosis = "校验命令未全部通过，目标未确认达成，请人工核对校验输出。"
    return {"achieved": achieved_all, "checks": checks,
            "diagnosis": diagnosis,
            "label": "目标已达成" if achieved_all else "目标未达成"}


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
                              username: str = "") -> dict:
    """只读自适应执行：缓存→经验避坑→执行→分类自愈（预算内）→沉淀。

    runner(command)->output 负责真实传输（可复用同一会话批量执行）；
    抛异常视为传输错误。返回 {output, command_used, attempts[],
    from_cache, healed, exhausted, summary}。变更命令不走这里。
    """
    from .command_policy import run_readonly_with_fallback

    budget = heal_budget()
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
            record_experience(device, cmd, "success", source="adaptive")
            if cmd != command:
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
        for cand in heal_candidates(cmd, category,
                                    device.get("vendor") or "",
                                    get_profile(device)):
            if cand["command"]:
                queue.append((cand["command"], cand["strategy"], cand["note"]))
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
