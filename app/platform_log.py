"""平台结构化日志（v1.7）：执行 / 审批 / 报错 / 登录 / 模型调用全量留痕。

与既有审计（audit_logs）的分工：审计是「谁做了什么」的人读流水，继续保留；
平台日志是面向后期调优的结构化事件表（类型/级别/设备/耗时/关联 ID/详情
JSON），字段稳定可导出。db.audit() 会自动把每条审计镜像进平台日志，
因此既有调用点无需逐个改造即可全量覆盖；需要结构化详情/耗时/关联 ID 的
关键路径（命令执行、审批、模型调用、异常）再显式调用 record() 补一条。

脱敏红线：密码、Key、community 等敏感值在落库前一律掩码，日志里永不
出现明文凭证；模型调用只记提供方/模型/耗时/成败，不记 Key 与完整提示词。
只读角色只能看与自己相关的日志（username=本人），管理员看全量。
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from . import db

CATEGORIES = ("command", "approval", "error", "auth", "llm", "config",
              "device", "inspection", "system", "agent", "other")
CATEGORY_LABELS = {
    "command": "命令执行", "approval": "审批", "error": "报错",
    "auth": "登录权限", "llm": "模型调用", "config": "配置变更",
    "device": "设备", "inspection": "巡检", "system": "系统",
    "agent": "Agent决策", "audit": "审计", "other": "其他",
}
LEVELS = ("info", "warn", "error")
MAX_DETAIL_CHARS = 8000

# ------------------------------------------------------------------ 脱敏

_SECRET_PATTERNS = [
    # password cipher/simple <值>、set authentication password <值>
    (re.compile(r"(?i)\b(password|passwd|pwd)\s+(cipher|simple)\s+\S+"),
     r"\1 \2 ***"),
    # v1.9.1：enable secret 5 <hash> / username <名> password 7 <值>
    # 必须排在通用 secret/password 规则前，否则等级数字会被当成值掩掉、
    # 真正的 hash 反而留下
    (re.compile(r"(?i)\b(enable\s+(?:secret|password))\s+(?:\d+\s+)?\S+"),
     r"\1 ***"),
    (re.compile(r"(?i)\b(username\s+\S+\s+(?:password|secret))\s+(?:\d+\s+)?\S+"),
     r"\1 ***"),
    # password=<值> / api_key: <值> / token <值> / secret=<值> / 密码：<值>
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[-_ ]?key|"
                r"access[-_ ]?key|private[-_ ]?key)\b(\s*[:=]?\s*)\S+"),
     r"\1\2***"),
    # 「密码错误/不正确」等状态词不是密钥值，不掩码（日志可读性）
    (re.compile(r"(密码|密钥|口令)(\s*[:：=]\s*|\s+)"
                r"(?!错误|不正确|失败|过期|为空|已|未|的|同时|请)\S+"),
     r"\1\2***"),
    # snmp community read/write <值>
    (re.compile(r"(?i)\b(community)\s+(read|write)\s+\S+"), r"\1 \2 ***"),
    (re.compile(r"(?i)\b(community)\s*[:=]\s*\S+"), r"\1=***"),
    # Authorization: Bearer <值> 与常见 Key 形态
    (re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._\-]{8,}"), r"\1 ***"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"), "sk-***"),
    # 华为 cipher 密文形态 $1a$... / $1c$...
    (re.compile(r"\$1[ac]\$\S+"), "***"),
    # v1.9.1 漂移 diff 掩码补齐：四厂商配置里的密钥行形态
    # snmp-server community <值> RO / snmp-agent community read <值>（上已覆盖后者）
    (re.compile(r"(?i)\b(snmp-server\s+community)\s+\S+"), r"\1 ***"),
    # local-user 视图下 password cipher/simple 已覆盖；裸 password <值> 兜底
    # shared-key / pre-shared-key / authentication-key / key-string 等
    (re.compile(r"(?i)\b(shared-key|pre-shared-key|authentication-key|"
                r"key-string|radius-server\s+key|tacacs-server\s+key)\b"
                r"(\s+(?:cipher|simple))?\s+\S+"), r"\1\2 ***"),
    # community <值>（无 read/write 的写法，如 snmp-agent community <值>）
    (re.compile(r"(?i)\b(community)\s+(?!read\b|write\b)\S+"), r"\1 ***"),
]


def redact_text(text) -> str:
    """掩码文本中的密码/Key/community 等敏感值，其余原样保留。"""
    out = str(text or "")
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_value(value):
    """递归脱敏 dict/list/str 详情。"""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if re.search(r"(?i)password|passwd|secret|token|api[-_ ]?key|"
                         r"credential|community|密钥|密码", str(key)):
                result[key] = "***" if item else item
            else:
                result[key] = redact_value(item)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


# ------------------------------------------------------------------ 记录

def infer_category(action: str) -> str:
    text = str(action or "")
    if any(k in text for k in ("审批", "提案", "批准", "拒绝", "回退提案")):
        return "approval"
    if any(k in text for k in ("命令", "终端", "Console", "剧本")):
        return "command"
    if any(k in text for k in ("登录", "用户", "主密码", "初始化", "权限")):
        return "auth"
    if any(k in text for k in ("LLM", "模型", "chat_images", "大模型")):
        return "llm"
    if any(k in text for k in ("配置", "下发", "备份", "合规", "草案")):
        return "config"
    if any(k in text for k in ("巡检", "探活", "监控", "告警", "报表")):
        return "inspection"
    if any(k in text for k in ("设备", "扫描", "导入", "演示")):
        return "device"
    if any(k in text for k in ("系统", "启动", "设置", "审计", "日志", "备份恢复")):
        return "system"
    return "other"


def infer_level(action: str, detail: str = "") -> str:
    text = f"{action} {detail}"
    if any(k in text for k in ("失败", "异常", "报错", "崩溃", "错误")):
        return "error"
    if any(k in text for k in ("拦截", "拒绝", "过期", "警告", "未通过")):
        return "warn"
    return "info"


def record(category: str, summary: str, level: str = "info", username: str = "",
           device_id=None, device_name: str = "", detail=None,
           ref_type: str = "", ref_id=None, duration_ms=None) -> int | None:
    """写一条结构化平台日志。失败不抛异常（日志不能拖垮业务）。"""
    try:
        if category not in CATEGORIES:
            category = "other"
        if level not in LEVELS:
            level = "info"
        if detail is None:
            detail_text = ""
        elif isinstance(detail, str):
            detail_text = redact_text(detail)
        else:
            detail_text = json.dumps(redact_value(detail), ensure_ascii=False)
        return db.execute(
            "INSERT INTO platform_logs(ts, level, category, username, device_id,"
            " device_name, summary, detail_json, ref_type, ref_id, duration_ms)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (db.now_iso(), level, category, username or "",
             int(device_id) if device_id not in (None, "") else None,
             device_name or "", redact_text(summary)[:500],
             detail_text[:MAX_DETAIL_CHARS], ref_type or "",
             int(ref_id) if ref_id not in (None, "") else None,
             int(duration_ms) if duration_ms is not None else None))
    except Exception:  # noqa: BLE001 - 日志写入失败绝不阻断业务
        return None


_EXPLICIT_ACTIONS = {"命令提案", "命令批准", "命令拒绝", "审批过期",
                     "命令批准拦截", "命令回退提案"}


def record_from_audit(username: str, action: str, detail: str = "") -> None:
    """db.audit() 的镜像入口：既有审计汇入平台日志。

    已有显式结构化记录的审批动作跳过镜像，避免日志页重复两条。
    """
    if action in _EXPLICIT_ACTIONS:
        return
    if action in ("命令执行", "命令执行失败") and (
            detail.startswith("审批单 #") or "执行只读命令" in detail
            or "只读命令" in detail):
        return
    record(infer_category(action), f"{action}" + (f"：{detail}" if detail else ""),
           level=infer_level(action, detail), username=username,
           detail={"action": action, "detail": detail} if detail else {"action": action})


def record_exception(username: str, where: str, exc: BaseException,
                     device_id=None, device_name: str = "") -> None:
    """异常堆栈落日志便于定位（脱敏后截断）。"""
    import traceback
    stack = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    record("error", f"{where} 异常：{exc}", level="error", username=username,
           device_id=device_id, device_name=device_name,
           detail={"where": where, "error": str(exc),
                   "traceback": stack[-4000:]})


# ------------------------------------------------------------------ 查询

def _where(category=None, level=None, device_id=None, keyword=None,
           date_from=None, date_to=None, username=None, role="readonly"):
    clauses, params = [], []
    if role != "admin":
        # 只读角色仅见与己相关（本人操作）的日志
        clauses.append("username=?")
        params.append(username or "")
    if category and category != "audit":
        if category not in CATEGORIES:
            raise ValueError(f"不支持的日志类型：{category}"
                             f"（可选 {'/'.join(CATEGORIES)}）")
        clauses.append("category=?")
        params.append(category)
    if level:
        if level not in LEVELS:
            raise ValueError(f"不支持的日志级别：{level}（可选 {'/'.join(LEVELS)}）")
        clauses.append("level=?")
        params.append(level)
    if device_id not in (None, ""):
        clauses.append("device_id=?")
        params.append(int(device_id))
    if keyword:
        clauses.append("(summary LIKE ? OR detail_json LIKE ? OR device_name LIKE ?)")
        like = f"%{keyword}%"
        params.extend([like, like, like])
    if date_from:
        clauses.append("ts >= ?")
        params.append(str(date_from)[:10] + " 00:00:00")
    if date_to:
        clauses.append("ts <= ?")
        params.append(str(date_to)[:10] + " 23:59:59")
    return ((" WHERE " + " AND ".join(clauses)) if clauses else ""), params


def _public(row: dict) -> dict:
    detail = row.get("detail_json") or ""
    try:
        parsed = json.loads(detail) if detail else ""
    except (ValueError, TypeError):
        parsed = detail
    return {
        "id": row["id"], "ts": row["ts"], "level": row["level"],
        "category": row["category"],
        "category_label": CATEGORY_LABELS.get(row["category"], row["category"]),
        "username": row.get("username") or "",
        "device_id": row.get("device_id"),
        "device_name": row.get("device_name") or "",
        "summary": row.get("summary") or "",
        "detail": parsed,
        "ref_type": row.get("ref_type") or "",
        "ref_id": row.get("ref_id"),
        "duration_ms": row.get("duration_ms"),
    }


def query_logs(category=None, level=None, device_id=None, keyword=None,
               date_from=None, date_to=None, page=1, page_size=50,
               username="", role="readonly") -> dict:
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    try:
        page_size = min(max(int(page_size), 1), 200)
    except (TypeError, ValueError):
        page_size = 50
    merged = _merged_items(category, level, device_id, keyword,
                           date_from, date_to, username, role)
    total = len(merged)
    return {"items": merged[(page - 1) * page_size: page * page_size],
            "total": total,
            "page": page, "page_size": page_size,
            "pages": max(1, (total + page_size - 1) // page_size),
            "categories": CATEGORY_LABELS}


def export_logs(category=None, level=None, device_id=None, keyword=None,
                date_from=None, date_to=None, username="", role="readonly",
                limit=20000) -> list[dict]:
    """导出用全量（上限保护），字段稳定供调优分析。"""
    merged = _merged_items(category, level, device_id, keyword,
                           date_from, date_to, username, role,
                           limit=min(max(int(limit), 1), 100000))
    return list(reversed(merged))



# ------------------------------------------------------------------ 统一视图
# v2.3 日志合并：平台日志与审计记录同一视图。审计原件（audit_logs）与
# 平台日志合并查询；db.audit() 镜像进 platform_logs 的行（detail 以
# {"action": 开头）在合并视图中排除，避免同一事件出现两次——审计原件
# 即代表它。按具体类别筛选时保持原口径（镜像行归其推断类别）。

def _audit_items(keyword=None, date_from=None, date_to=None,
                 username=None, role="readonly", limit=20000):
    clauses, params = [], []
    if role != "admin":
        clauses.append("username=?")
        params.append(username or "")
    if keyword:
        clauses.append("(action LIKE ? OR detail LIKE ? OR username LIKE ?)")
        like = f"%{keyword}%"
        params.extend([like, like, like])
    if date_from:
        clauses.append("ts >= ?")
        params.append(str(date_from)[:10] + " 00:00:00")
    if date_to:
        clauses.append("ts <= ?")
        params.append(str(date_to)[:10] + " 23:59:59")
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.query(
        f"SELECT * FROM audit_logs{where} ORDER BY id DESC LIMIT ?",
        (*params, limit))
    return [{
        "id": f"audit-{r['id']}", "ts": r["ts"],
        "level": infer_level(r["action"], r.get("detail") or ""),
        "category": "audit", "category_label": "审计",
        "username": r.get("username") or "", "device_id": None,
        "device_name": "",
        "summary": f"{r['action']}" + (f"：{r['detail']}" if r.get("detail") else ""),
        "detail": {"action": r["action"], "detail": r.get("detail") or ""},
        "ref_type": "audit", "ref_id": r["id"], "duration_ms": None,
    } for r in rows]


def _merged_items(category=None, level=None, device_id=None, keyword=None,
                  date_from=None, date_to=None, username="", role="readonly",
                  limit=20000):
    """全部/审计视图合并查询（去重镜像行），其余类别走原单表查询。"""
    if category not in (None, "", "audit"):
        where, params = _where(category, level, device_id, keyword,
                               date_from, date_to, username, role)
        rows = db.query(
            f"SELECT * FROM platform_logs{where} ORDER BY id DESC LIMIT ?",
            (*params, limit))
        return [_public(r) for r in rows]
    items = []
    if category != "audit":
        where, params = _where(None, level, device_id, keyword,
                               date_from, date_to, username, role)
        dedup = (" AND " if where else " WHERE ") + \
            "detail_json NOT LIKE '{\"action\":%'"
        rows = db.query(
            f"SELECT * FROM platform_logs{where}{dedup}"
            " ORDER BY id DESC LIMIT ?", (*params, limit))
        items.extend(_public(r) for r in rows)
    if device_id in (None, ""):  # 审计无设备维度，按设备筛选时不混入
        audit = _audit_items(keyword, date_from, date_to, username, role,
                             limit=limit)
        if level:
            audit = [a for a in audit if a["level"] == level]
        items.extend(audit)
    items.sort(key=lambda x: (x["ts"], str(x["id"])), reverse=True)
    return items[:limit]


# ------------------------------------------------------------------ 保留清理

def retention_settings() -> tuple[int, int]:
    settings = db.get_settings()
    try:
        days = int(float(settings.get("log_retention_days", "90")))
    except (TypeError, ValueError):
        days = 90
    try:
        max_rows = int(float(settings.get("log_max_rows", "50000")))
    except (TypeError, ValueError):
        max_rows = 50000
    return min(max(days, 1), 3650), min(max(max_rows, 100), 1000000)


def cleanup(retention_days=None, max_rows=None) -> dict:
    """按保留天数与条数上限清理最旧日志，返回删除计数。"""
    default_days, default_max = retention_settings()
    days = default_days if retention_days is None else int(retention_days)
    cap = default_max if max_rows is None else int(max_rows)
    cutoff = (datetime.now(timezone.utc).astimezone()
              - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    deleted_old = db.execute_rowcount(
        "DELETE FROM platform_logs WHERE ts < ?", (cutoff,))
    total_row = db.query_one("SELECT COUNT(*) AS c FROM platform_logs")
    total = total_row["c"] if total_row else 0
    deleted_excess = 0
    if total > cap:
        deleted_excess = db.execute_rowcount(
            "DELETE FROM platform_logs WHERE id IN"
            " (SELECT id FROM platform_logs ORDER BY id ASC LIMIT ?)",
            (total - cap,))
    return {"deleted_expired": deleted_old, "deleted_excess": deleted_excess,
            "retention_days": days, "max_rows": cap}
