"""个人知识沉淀闭环（升级方案 4.2，v1.9.2）。

三条沉淀路径，统一落 kb_entries 结构化条目：
- 巡检异常 → 草稿：run_inspection 完成后自动生成（现象/设备/回显摘要/
  特征签名），同特征未处理草稿不重复生成；已入库/已忽略同特征也不再
  生成（入库的转为自动引用来源，忽略的是用户已明确决定）。
- 对话 → 排障笔记：一键保存当前轮问答/排查路径，关联设备/告警类型，
  保存即入库（用户主动保存），四字段可编辑补全。
- 手册文档仍在 kb_docs/kb_chunks（来源=手册），检索时与结构化条目
  合并排序，结构化条目优先（见 app/kb.py search）。

结构化四字段：feature 故障特征 / impact 影响范围 / resolution 处置
步骤 / verification 验证方法；另有 source 来源、category 告警类型、
device_id/device_name/device_type 关联设备与类型。老手册条目无这些
字段，检索结果以 source_type='manual' 兼容呈现。

隐私：phenomenon/evidence/question/answer 及四字段落库前统一经
platform_log.redact_text 脱敏（密码/Key/community 掩码沿用既有口径）。

特征签名：类别 + 归一化现象（剥数字/IP/MAC/接口名等易变量）的
SHA256 前 16 位。同类故障换设备/换接口/数值不同仍同签名，下次
巡检同特征异常可自动引用已入库条目（match_published）。
"""
from __future__ import annotations

import hashlib
import re

from . import db
from .platform_log import redact_text

SOURCES = ("inspection_draft", "chat_note", "manual")
SOURCE_LABELS = {"inspection_draft": "巡检草稿", "chat_note": "对话笔记",
                 "manual": "手工条目"}
STATUSES = ("draft", "published", "ignored")
_SKIP_CATEGORIES = {"解析"}
_TEXT_FIELDS = ("title", "category", "device_name", "device_type",
                "phenomenon", "feature", "impact", "resolution",
                "verification", "evidence", "question", "answer")
_FIELD_LIMITS = {"title": 200, "category": 60, "device_name": 120,
                 "device_type": 120, "phenomenon": 1000, "feature": 2000,
                 "impact": 2000, "resolution": 8000, "verification": 4000,
                 "evidence": 2000, "question": 2000, "answer": 8000}
_RAW_ITEM_BY_CATEGORY = {
    "CPU": "cpu", "内存": "memory", "接口错包": "interfaces",
    "接口状态": "interfaces", "光功率": "optical", "光功率劣化": "optical",
    "LLDP": "lldp", "路由": "routes", "日志": "log", "温度": "environment",
    "电源": "environment", "风扇": "environment", "基线": "cpu",
    "连通性": "version",
}
_IFACE_RE = re.compile(
    r"\b(?:GigabitEthernet|Ten-GigabitEthernet|XGigabitEthernet|FortyGigE|"
    r"GE|XGE|Ethernet|Vlanif|LoopBack|Meth|Gi|Te|Fa)[\w./-]*", re.IGNORECASE)


def _clean(field: str, value) -> str:
    text = redact_text(str(value or "")).strip()
    return text[:_FIELD_LIMITS.get(field, 2000)]


def normalize_phenomenon(text: str) -> str:
    """现象归一化：剥易变量，让同类故障跨设备/接口/数值同签名。"""
    out = str(text or "").lower()
    out = _IFACE_RE.sub("<iface>", out)
    out = re.sub(r"\b(?:[0-9a-f]{4}[-.]){2}[0-9a-f]{4}\b", "<mac>", out)
    out = re.sub(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", "<mac>", out)
    out = re.sub(r"\b\d+\.\d+\.\d+\.\d+(?:/\d+)?\b", "<ip>", out)
    out = re.sub(r"-?\d+(?:\.\d+)?", "<n>", out)
    out = re.sub(r"\s+", "", out)
    return out


def signature_for(category: str, phenomenon: str) -> str:
    """故障特征签名：类别 + 归一化现象。"""
    raw = f"{(category or '').strip()}|{normalize_phenomenon(phenomenon)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _row_to_entry(row):
    if not row:
        return None
    entry = dict(row)
    entry["source_label"] = SOURCE_LABELS.get(entry.get("source"),
                                              entry.get("source") or "")
    return entry


def _evidence_summary(result: dict, anomaly: dict) -> str:
    """回显摘要：对应采集项原始回显前段 + 结构化关键值，脱敏截断。"""
    raw = result.get("raw") or {}
    item = _RAW_ITEM_BY_CATEGORY.get(anomaly.get("category") or "", "")
    excerpt = str(raw.get(item) or "").strip() if item else ""
    data = result.get("data") or {}
    facts = []
    if data.get("cpu_percent") is not None:
        facts.append(f"CPU {data['cpu_percent']:.0f}%")
    if data.get("memory_percent") is not None:
        facts.append(f"内存 {data['memory_percent']:.0f}%")
    if data.get("channel"):
        facts.append(f"采集通道 {data['channel']}")
    head = "；".join(facts)
    text = (head + "\n" + excerpt).strip() if excerpt else head
    return _clean("evidence", text[:1200])


def create_drafts_from_inspection(inspection_id, results) -> dict:
    """巡检异常 → 知识草稿（去重）。返回 {created, deduped, matched}。

    同特征已有草稿/已入库/已忽略条目时不重复生成，只累计 occurrences
    与 last_seen_at；matched 为命中的已入库条目数（Agent 可自动引用）。
    """
    created = deduped = matched = 0
    now = db.now_iso()
    for result in results or []:
        device = result.get("device") or {}
        for anomaly in result.get("anomalies") or []:
            category = str(anomaly.get("category") or "").strip()
            message = str(anomaly.get("message") or "").strip()
            if not message or category in _SKIP_CATEGORIES:
                continue
            sig = signature_for(category, message)
            existing = db.query_one(
                "SELECT * FROM kb_entries WHERE signature=?"
                " ORDER BY CASE status WHEN 'published' THEN 0"
                " WHEN 'draft' THEN 1 ELSE 2 END, id LIMIT 1", (sig,))
            if existing:
                db.execute(
                    "UPDATE kb_entries SET occurrences=occurrences+1,"
                    " last_seen_at=?, updated_at=? WHERE id=?",
                    (now, now, existing["id"]))
                deduped += 1
                if existing.get("status") == "published":
                    matched += 1
                continue
            title = f"{category}：{message}" if category else message
            db.execute(
                "INSERT INTO kb_entries(title, source, status, signature,"
                " category, device_id, device_name, device_type,"
                " phenomenon, feature, evidence, inspection_id,"
                " occurrences, last_seen_at, created_at, updated_at)"
                " VALUES (?, 'inspection_draft', 'draft', ?, ?, ?, ?, ?,"
                " ?, ?, ?, ?, 1, ?, ?, ?)",
                (_clean("title", title), sig, _clean("category", category),
                 device.get("id"), _clean("device_name", device.get("name")),
                 _clean("device_type", " ".join(
                     str(x) for x in (device.get("vendor"),
                                      device.get("model")) if x)),
                 _clean("phenomenon", message),
                 _clean("feature", message),
                 _evidence_summary(result, anomaly),
                 inspection_id, now, now, now))
            created += 1
    if created:
        db.audit("", "知识草稿",
                 f"巡检 #{inspection_id} 异常自动生成知识草稿 {created} 条"
                 f"（同特征去重 {deduped} 条，命中已入库经验 {matched} 条）")
    return {"created": created, "deduped": deduped, "matched": matched}


def match_published(anomalies) -> list:
    """同特征已入库条目（Agent 自动引用来源，明示来源）。"""
    sigs = []
    for anomaly in anomalies or []:
        category = str((anomaly or {}).get("category") or "")
        message = str((anomaly or {}).get("message") or "")
        if message:
            sigs.append(signature_for(category, message))
    if not sigs:
        return []
    uniq = sorted(set(sigs))
    marks = ",".join("?" * len(uniq))
    rows = db.query(
        f"SELECT * FROM kb_entries WHERE status='published'"
        f" AND signature IN ({marks}) ORDER BY id", uniq)
    return [_row_to_entry(r) for r in rows]


def list_entries(status=None, source=None, limit: int = 200) -> list:
    sql = "SELECT * FROM kb_entries WHERE 1=1"
    params = []
    if status:
        if status not in STATUSES:
            raise ValueError(f"未知条目状态：{status}（可选 {'/'.join(STATUSES)}）")
        sql += " AND status=?"
        params.append(status)
    if source:
        sql += " AND source=?"
        params.append(source)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit or 200), 500)))
    return [_row_to_entry(r) for r in db.query(sql, params)]


def get_entry(entry_id) -> dict:
    row = db.query_one("SELECT * FROM kb_entries WHERE id=?", (entry_id,))
    if row is None:
        raise ValueError(f"知识条目不存在：id={entry_id}")
    return _row_to_entry(row)


def _device_fields(device_id) -> dict:
    if not device_id:
        return {"device_id": None, "device_name": "", "device_type": ""}
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if device is None:
        raise ValueError(f"关联设备不存在：id={device_id}")
    return {"device_id": device["id"], "device_name": device.get("name") or "",
            "device_type": " ".join(str(x) for x in
                                    (device.get("vendor"),
                                     device.get("model")) if x)}


def create_entry(payload: dict, username: str = "") -> dict:
    """新建条目：对话笔记保存即入库；手工条目默认入库。字段脱敏截断。"""
    payload = payload or {}
    source = str(payload.get("source") or "manual")
    if source not in SOURCES:
        raise ValueError(f"未知条目来源：{source}（可选 {'/'.join(SOURCES)}）")
    status = str(payload.get("status") or "published")
    if status not in STATUSES:
        raise ValueError(f"未知条目状态：{status}")
    fields = {f: _clean(f, payload.get(f)) for f in _TEXT_FIELDS}
    if not fields["title"]:
        base = fields["feature"] or fields["phenomenon"] or fields["question"]
        fields["title"] = _clean("title", base[:80]) or "未命名排障笔记"
    if not (fields["feature"] or fields["phenomenon"] or fields["question"]
            or fields["resolution"]):
        raise ValueError("条目内容为空：至少填写故障特征、现象、问题或处置步骤")
    device = _device_fields(payload.get("device_id"))
    if not fields["device_name"]:
        fields["device_name"] = _clean("device_name", device["device_name"])
    if not fields["device_type"]:
        fields["device_type"] = _clean("device_type", device["device_type"])
    sig = signature_for(fields["category"],
                        fields["feature"] or fields["phenomenon"]
                        or fields["question"])
    now = db.now_iso()
    entry_id = db.execute(
        "INSERT INTO kb_entries(title, source, status, signature, category,"
        " device_id, device_name, device_type, phenomenon, feature, impact,"
        " resolution, verification, evidence, question, answer,"
        " inspection_id, occurrences, last_seen_at, created_at, updated_at,"
        " published_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
        " ?, ?, ?, 1, ?, ?, ?, ?)",
        (fields["title"], source, status, sig, fields["category"],
         device["device_id"], fields["device_name"], fields["device_type"],
         fields["phenomenon"], fields["feature"], fields["impact"],
         fields["resolution"], fields["verification"], fields["evidence"],
         fields["question"], fields["answer"],
         payload.get("inspection_id"), now, now, now,
         now if status == "published" else ""))
    db.audit(username, "知识沉淀",
             f"{SOURCE_LABELS.get(source, source)}「{fields['title']}」"
             f"（#{entry_id}，{status}）")
    return get_entry(entry_id)


def update_entry(entry_id, payload: dict, username: str = "") -> dict:
    """编辑条目字段（草稿补处置方法、笔记补全、忽略后恢复等）。"""
    entry = get_entry(entry_id)
    payload = payload or {}
    updates = {}
    for field in _TEXT_FIELDS:
        if field in payload and payload[field] is not None:
            updates[field] = _clean(field, payload[field])
    if "device_id" in payload:
        device = _device_fields(payload.get("device_id"))
        updates["device_id"] = device["device_id"]
        if "device_name" not in updates:
            updates["device_name"] = _clean("device_name",
                                            device["device_name"])
        if "device_type" not in updates:
            updates["device_type"] = _clean("device_type",
                                            device["device_type"])
    if payload.get("status"):
        status = str(payload["status"])
        if status not in STATUSES:
            raise ValueError(f"未知条目状态：{status}")
        updates["status"] = status
        if status == "published" and not entry.get("published_at"):
            updates["published_at"] = db.now_iso()
    if not updates:
        return entry
    category = updates.get("category", entry.get("category") or "")
    feature = updates.get("feature", entry.get("feature") or "")
    phenomenon = updates.get("phenomenon", entry.get("phenomenon") or "")
    updates["signature"] = signature_for(category, feature or phenomenon)
    updates["updated_at"] = db.now_iso()
    assignments = ", ".join(f"{k}=?" for k in updates)
    db.execute(f"UPDATE kb_entries SET {assignments} WHERE id=?",
               (*updates.values(), entry_id))
    db.audit(username, "知识条目编辑",
             f"条目 #{entry_id}「{updates.get('title', entry.get('title'))}」")
    return get_entry(entry_id)


def publish_entry(entry_id, payload=None, username: str = "") -> dict:
    """草稿一键入库：可同时提交编辑字段；处置方法必填。"""
    if payload:
        update_entry(entry_id, payload, username=username)
    entry = get_entry(entry_id)
    if not (entry.get("resolution") or "").strip():
        raise ValueError("入库前请先补「处置方法」（处置步骤），"
                         "没有处置方法的草稿对下次排障没有复用价值")
    now = db.now_iso()
    db.execute("UPDATE kb_entries SET status='published', published_at=?,"
               " updated_at=? WHERE id=?", (now, now, entry_id))
    db.audit(username, "知识入库",
             f"条目 #{entry_id}「{entry.get('title')}」已入库")
    return get_entry(entry_id)


def ignore_entry(entry_id, username: str = "") -> dict:
    entry = get_entry(entry_id)
    db.execute("UPDATE kb_entries SET status='ignored', updated_at=?"
               " WHERE id=?", (db.now_iso(), entry_id))
    db.audit(username, "知识草稿忽略",
             f"条目 #{entry_id}「{entry.get('title')}」已忽略"
             "（同特征不再重复生成草稿）")
    return get_entry(entry_id)


def delete_entry(entry_id, username: str = "") -> dict:
    entry = get_entry(entry_id)
    db.execute("DELETE FROM kb_entries WHERE id=?", (entry_id,))
    db.audit(username, "知识条目删除",
             f"条目 #{entry_id}「{entry.get('title')}」已删除")
    return {"ok": True, "entry_id": entry_id, "title": entry.get("title")}


def render_entry_text(entry: dict) -> str:
    """结构化条目渲染为可引用文本（字段齐全、来源明示）。"""
    parts = [f"【{entry.get('source_label') or '知识条目'}】"
             f"{entry.get('title') or ''}"]
    if entry.get("category"):
        parts.append(f"告警类型：{entry['category']}")
    if entry.get("device_name") or entry.get("device_type"):
        parts.append("关联设备："
                     + " ".join(x for x in (entry.get("device_name"),
                                            entry.get("device_type")) if x))
    for label, field in (("故障特征", "feature"), ("现象", "phenomenon"),
                         ("影响范围", "impact"), ("处置步骤", "resolution"),
                         ("验证方法", "verification"),
                         ("回显摘要", "evidence")):
        if (entry.get(field) or "").strip():
            parts.append(f"{label}：{entry[field]}")
    return "\n".join(parts)


def search_entries(query: str, top_k: int = 5) -> list:
    """已入库结构化条目检索（BM25 分词与手册一致，分数归一 0~1）。

    草稿/已忽略不参与检索——未确认的经验不喂给 Agent。
    """
    query = (query or "").strip()
    if not query:
        return []
    rows = db.query(
        "SELECT * FROM kb_entries WHERE status='published' ORDER BY id")
    if not rows:
        return []
    from . import kb as _kb
    chunks = [{"content": render_entry_text(_row_to_entry(r))} for r in rows]
    scores = _kb._bm25_scores(_kb._tokenize(query), chunks)
    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    results = []
    for idx, score in ranked[:max(1, min(int(top_k or 5), 50))]:
        entry = _row_to_entry(rows[idx])
        results.append({
            "doc_id": None, "doc_name": entry.get("title") or "知识条目",
            "chunk_idx": 0, "content": chunks[idx]["content"],
            "score": round(score / (score + 3), 4),
            "source_type": "knowledge_entry",
            "source": entry.get("source"),
            "source_label": entry.get("source_label"),
            "entry_id": entry["id"], "title": entry.get("title"),
            "category": entry.get("category"),
            "device_name": entry.get("device_name"),
            "signature": entry.get("signature"),
        })
    return results


_COMMAND_STARTS = (
    "display", "show", "ping", "tracert", "traceroute",
    "system-view", "configure", "interface", "vlan", "ip", "undo", "no",
    "shutdown", "description", "lldp", "dhcp", "stp", "port", "switchport",
    "quit", "exit", "return", "end", "save", "write", "reboot", "reset",
    "acl", "ospf", "bgp", "route", "arp", "mac-address", "speed", "duplex",
    "negotiation", "storm-control", "loopback-detection", "bpdu",
)


def extract_command_candidates(entry: dict) -> list:
    """从处置步骤/验证方法提取命令候选（只读默认勾选，变更标提案步）。

    逐行剥编号/项目符号/反引号后按起始词识别；灾难级命令剔除；
    去重保序。分类沿用 command_policy。
    """
    from .command_policy import classify_command_detail
    vendor = ""
    device_type = (entry.get("device_type") or "").lower()
    for name in ("huawei", "h3c", "ruijie", "cisco"):
        if name in device_type:
            vendor = name
            break
    seen = set()
    candidates = []
    for field in ("resolution", "verification"):
        for raw_line in str(entry.get(field) or "").splitlines():
            line = raw_line.strip().strip("`").strip()
            line = re.sub(r"^(?:[-*•·]|\d+[.、)]|步骤\s*\d+\s*[:：])\s*",
                          "", line).strip().strip("`").strip()
            if not line or len(line) > 300:
                continue
            first = line.split(None, 1)[0].lower().rstrip(":：")
            if first not in _COMMAND_STARTS:
                continue
            command = line.rstrip("；;。")
            key = command.lower()
            if key in seen:
                continue
            detail = classify_command_detail(command, vendor or None)
            if detail["classification"] == "dangerous":
                continue
            seen.add(key)
            candidates.append({
                "command": command,
                "classification": detail["classification"],
                "kind": ("readonly" if detail["classification"] == "readonly"
                         else "proposal"),
                "risk_level": detail.get("risk_level") or "",
                "risk_label": detail.get("risk_label") or "",
                "selected": detail["classification"] == "readonly",
                "from_field": field,
            })
    return candidates


def playbook_preview(entry_id) -> dict:
    """条目升级剧本预览：候选命令 + 建议名称，用户勾选确认后才生成。"""
    entry = get_entry(entry_id)
    return {"entry_id": entry["id"], "title": entry.get("title"),
            "suggested_name": (entry.get("title") or "处置剧本")[:60],
            "description": (entry.get("feature") or entry.get("phenomenon")
                            or "")[:200],
            "candidates": extract_command_candidates(entry)}


def create_playbook_from_entry(entry_id, payload: dict,
                               username: str = "") -> dict:
    """成熟笔记一键转剧本模板（用户确认，不自动发布）。

    payload: {name, description, vendor, commands, confirm: true}。
    只读命令进只读检查序列；变更命令标提案步（运行不执行）；
    灾难级拒绝生成。
    """
    entry = get_entry(entry_id)
    payload = payload or {}
    if not payload.get("confirm"):
        raise ValueError("生成剧本需用户确认：请勾选命令后确认生成，"
                         "平台不会自动发布剧本")
    commands = payload.get("commands") or []
    if isinstance(commands, str):
        commands = [ln.strip() for ln in commands.splitlines() if ln.strip()]
    commands = [str(c).strip() for c in commands if str(c).strip()]
    if not commands:
        raise ValueError("未勾选任何命令：至少勾选一条只读检查命令")
    from . import playbooks
    steps = [{"title": f"步骤 {i + 1}", "command": cmd}
             for i, cmd in enumerate(commands)]
    result = playbooks.create_custom_playbook(
        name=str(payload.get("name") or entry.get("title") or "处置剧本"),
        description=str(payload.get("description")
                        or entry.get("feature") or ""),
        vendor=str(payload.get("vendor") or ""),
        steps=steps, source_entry_id=entry["id"], username=username)
    db.audit(username, "知识升级剧本",
             f"条目 #{entry['id']}「{entry.get('title')}」生成剧本"
             f"「{result.get('name')}」（{len(steps)} 步）")
    return result
