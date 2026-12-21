"""命令分级与序列审批：智能运维工作台 / Agent 变更提案后端。

v1.5 起审批单位是完整命令序列，而不是单条裸命令：
- 只读命令（含 display/show 安全管道过滤）直接执行；
- 变更序列逐行标明视图与自动补全，管理员批准后在同一会话按序执行；
- 裸 ``ip address`` 等缺目标上下文的命令在建单前拦截，不等批准后报错；
- 任一行失败立即停止，逐行结果、已执行行与回退序列一并落库；
- 危险命令直接拦截、不建单。老审批单无 sequence_json 时兼容读取，
  批准前会重新做视图校验，缺上下文的老单不会被盲目执行。
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone

from . import db
from .command_policy import (
    classify_command as _policy_classify,
    classify_command_detail as _policy_detail,
    normalize_sequence,
    sequence_commands,
)
from .crypto import decrypt_text
from .devices.command_errors import classify_device_error
from .devices.transport import make_transport

CLASSIFICATIONS = ("readonly", "change", "dangerous")
STATUSES = ("pending", "approved", "rejected", "executed", "failed", "expired")
SOURCES = ("agent", "manual")
MAX_COMMAND_LEN = 500
OUTPUT_LIMIT = 16000


class ApprovalError(Exception):
    """带 HTTP 状态码的业务错误，main 层转 HTTPException。"""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def classify_command_detail(command, vendor=None) -> dict:
    return _policy_detail(command, vendor)


def classify_command(command, vendor=None) -> str:
    return _policy_classify(command, vendor)


# ------------------------------------------------------------------ 内部工具

def _expire_minutes() -> int:
    try:
        minutes = int(float(db.get_settings().get("approval_expire_minutes", "30")))
    except (TypeError, ValueError):
        minutes = 30
    return min(max(minutes, 1), 1440)


def _ts_after(minutes: int) -> str:
    return (datetime.now(timezone.utc).astimezone()
            + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def _device_or_404(device_id) -> dict:
    try:
        device = db.query_one("SELECT * FROM devices WHERE id=?",
                              (int(device_id),))
    except (TypeError, ValueError):
        device = None
    if not device:
        raise ApprovalError(404, f"设备不存在：id={device_id}")
    return device


def _make_transport(device: dict, fernet_key):
    password = ""
    if device.get("password_enc") and fernet_key:
        password = decrypt_text(fernet_key, device["password_enc"])
    return make_transport(device, password, fernet_key=fernet_key)


def _execute_on_device(device: dict, command: str, classification: str,
                       fernet_key) -> str:
    """兼容旧调用：执行一条命令。序列审批走 _execute_sequence_on_device。"""
    transport = _make_transport(device, fernet_key)
    try:
        if classification == "readonly":
            return transport.run_command(command)
        normalized = normalize_sequence([command], vendor=device.get("vendor"))
        if not normalized.get("ok"):
            raise ValueError(normalized.get("reason") or "命令序列不完整")
        result = transport.execute_sequence(normalized["items"])
        if not result.get("success"):
            stopped = next((line for line in result.get("lines", [])
                            if line.get("status") == "failed"), {})
            raise ValueError(stopped.get("error") or "命令序列执行失败")
        return _format_execution_output(result)
    finally:
        transport.close()


def _format_execution_output(execution: dict, verification=None) -> str:
    lines = execution.get("lines") or []
    if len(lines) == 1 and lines[0].get("classification") == "readonly" \
            and not verification:
        return str(lines[0].get("output") or "")
    chunks = []
    for item in lines:
        status = {"executed": "已执行", "failed": "失败", "skipped": "未执行",
                  "pending": "待执行", "running": "执行中"}.get(
                      item.get("status"), item.get("status") or "")
        auto = " · 自动补全" if item.get("auto_completed") else ""
        chunks.append(
            f"[{item.get('index')}/{len(lines)} · {item.get('view_label') or ''}"
            f"{auto} · {status}] $ {item.get('command') or ''}")
        output = str(item.get("output") or "").strip()
        if output:
            chunks.append(output)
        if item.get("error") and item.get("status") == "failed":
            chunks.append(f"[失败原因] {item['error']}")
    if execution.get("cleanup"):
        chunks.append(f"[会话恢复] {execution['cleanup']}")
    for check in verification or []:
        chunks.append(f"[校验 · {check.get('status')}] $ {check.get('command')}")
        if check.get("output"):
            chunks.append(str(check["output"]).strip())
        if check.get("error"):
            chunks.append(f"[校验提示] {check['error']}")
    return "\n".join(chunks)


def _execute_sequence_on_device(device: dict, normalized: dict, fernet_key) -> dict:
    """同一传输会话执行序列；成功后执行只读校验命令。"""
    transport = _make_transport(device, fernet_key)
    try:
        execution = transport.execute_sequence(deepcopy(normalized["items"]))
        verification = []
        if execution.get("success"):
            for command in normalized.get("verification_commands") or []:
                try:
                    output = transport.run_command(command)
                    classification = classify_device_error(
                        output, command=command, vendor=device.get("vendor") or "")
                    status = ("warning" if classification.get("category") not in
                              (None, "", "none") else "passed")
                    verification.append({
                        "command": command, "status": status,
                        "output": (output or "")[:8000],
                        "error": classification.get("suggested_action") or "",
                        "error_classification": classification,
                    })
                except Exception as exc:  # noqa: BLE001 - 校验失败不否定已执行变更
                    verification.append({
                        "command": command, "status": "warning", "output": "",
                        "error": f"校验命令执行失败：{exc}",
                        "error_classification": {
                            "category": "transport_error", "label": "校验失败",
                            "suggested_action": "变更已执行，请人工复核校验结果。"}})
        execution["verification"] = verification
        execution["rollback_sequence"] = normalized.get("rollback_sequence") or []
        execution["rollback_notes"] = normalized.get("rollback_notes") or []
        execution["executed_lines"] = [
            line.get("index") for line in execution.get("lines", [])
            if line.get("status") == "executed"]
        execution["skipped_lines"] = [
            line.get("index") for line in execution.get("lines", [])
            if line.get("status") == "skipped"]
        return execution
    finally:
        transport.close()


def expire_stale() -> int:
    """惰性过期：pending 且已过 expires_at 的单标 expired 并写审计。"""
    rows = db.query(
        "SELECT id, device_name, command, username FROM command_approvals"
        " WHERE status='pending' AND expires_at != '' AND expires_at < ?",
        (db.now_iso(),))
    for row in rows:
        changed = db.execute_rowcount(
            "UPDATE command_approvals SET status='expired'"
            " WHERE id=? AND status='pending'", (row["id"],))
        if changed:
            db.audit(row["username"], "审批过期",
                     f"审批单 #{row['id']}（{row['device_name']}：{row['command']}）"
                     "超时未审批，已自动过期")
    return len(rows)


def _sequence_payload(normalized: dict) -> dict:
    return {
        "version": 1,
        "vendor": normalized.get("vendor") or "unknown",
        "family": normalized.get("family") or "cn",
        "target_interface": normalized.get("target_interface") or "",
        "target_context": normalized.get("target_context") or "",
        "summary_command": normalized.get("summary_command") or "",
        "items": normalized.get("items") or [],
        "warnings": normalized.get("warnings") or [],
        "verification_commands": normalized.get("verification_commands") or [],
        "rollback_sequence": normalized.get("rollback_sequence") or [],
        "rollback_notes": normalized.get("rollback_notes") or [],
    }


def _public(row: dict) -> dict:
    """审批单对外字段；含完整序列/逐行结果/回退，不含任何凭证。"""
    sequence = db.loads(row.get("sequence_json") or "{}", {})
    if not isinstance(sequence, dict) or not sequence.get("items"):
        # 老单兼容：尝试按新规则补全；缺上下文时保留单行并标明校验问题。
        normalized = normalize_sequence([row["command"]])
        if normalized.get("ok"):
            sequence = _sequence_payload(normalized)
            sequence["legacy"] = True
        else:
            sequence = {
                "version": 0, "legacy": True, "items": [{
                    "index": 1, "command": row["command"],
                    "view_before": {"kind": "unknown", "target": "",
                                    "label": "未知视图", "prompt": ""},
                    "view_after": {"kind": "unknown", "target": "",
                                   "label": "未知视图", "prompt": ""},
                    "view_label": "未知视图",
                    "classification": row.get("classification") or "change",
                    "auto_completed": False, "is_navigation": False,
                    "status": row.get("status") or "pending", "output": "",
                    "error_classification": {}}],
                "warnings": [normalized.get("reason") or "老审批单缺少视图上下文"],
                "verification_commands": [],
                "rollback_sequence": [], "rollback_notes": [],
                "suggested_sequence": normalized.get("suggested_sequence") or [],
                "missing_field": normalized.get("missing_field") or "",
            }
    execution = db.loads(row.get("execution_json") or "{}", {})
    rollback = db.loads(row.get("rollback_json") or "{}", {})
    if isinstance(rollback, list):
        rollback = {"items": rollback, "notes": []}
    if not isinstance(rollback, dict) or not rollback.get("items"):
        rollback = {"items": sequence.get("rollback_sequence") or [],
                    "notes": sequence.get("rollback_notes") or []}
    # 执行后逐行状态覆盖提案时状态，审批卡可直接展示停在哪一行。
    items = deepcopy(sequence.get("items") or [])
    executed_by_index = {
        line.get("index"): line for line in (execution.get("lines") or [])
        if isinstance(line, dict)}
    for item in items:
        executed = executed_by_index.get(item.get("index"))
        if executed:
            item.update({key: executed.get(key) for key in (
                "status", "output", "error", "error_classification",
                "actual_view_before", "actual_view_after") if key in executed})
    sequence = {**sequence, "items": items}
    return {
        "id": row["id"],
        "device_id": row["device_id"],
        "device_name": row.get("device_name") or "",
        "command": row["command"],
        "command_sequence": items,
        "sequence": sequence,
        "execution": execution if isinstance(execution, dict) else {},
        "rollback_sequence": rollback.get("items") or [],
        "rollback_notes": rollback.get("notes") or [],
        "verification_commands": sequence.get("verification_commands") or [],
        "warnings": sequence.get("warnings") or [],
        "target_interface": sequence.get("target_interface") or "",
        "target_context": sequence.get("target_context") or "",
        "classification": row["classification"],
        "source": row["source"],
        "username": row.get("username") or "",
        "context": row.get("context") or "",
        "status": row["status"],
        "approver": row.get("approver") or "",
        "decided_at": row.get("decided_at") or "",
        "reject_reason": row.get("reject_reason") or "",
        "output": row.get("output") or "",
        "error": row.get("error") or "",
        "created_at": row["created_at"],
        "expires_at": row.get("expires_at") or "",
        "executed_at": row.get("executed_at") or "",
    }


def get_approval(approval_id) -> dict:
    expire_stale()
    try:
        row = db.query_one("SELECT * FROM command_approvals WHERE id=?",
                           (int(approval_id),))
    except (TypeError, ValueError):
        row = None
    if not row:
        raise ApprovalError(404, f"审批单不存在：id={approval_id}")
    return _public(row)


def list_approvals(status=None, device_id=None, limit=100) -> dict:
    expire_stale()
    if status and status not in STATUSES:
        raise ApprovalError(400, f"不支持的审批状态：{status}"
                                 f"（可选 {'/'.join(STATUSES)}）")
    clauses, params = [], []
    if status:
        clauses.append("status=?")
        params.append(status)
    if device_id is not None:
        try:
            clauses.append("device_id=?")
            params.append(int(device_id))
        except (TypeError, ValueError):
            raise ApprovalError(400, f"device_id 不合法：{device_id}") from None
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    try:
        limit = min(max(int(limit), 1), 500)
    except (TypeError, ValueError):
        limit = 100
    rows = db.query(
        f"SELECT * FROM command_approvals{where} ORDER BY id DESC LIMIT ?",
        (*params, limit))
    pending = db.query_one(
        "SELECT COUNT(*) AS c FROM command_approvals WHERE status='pending'")
    return {"items": [_public(r) for r in rows], "total": len(rows),
            "pending_count": pending["c"] if pending else 0}


# ------------------------------------------------------------------ 提案入口

def submit_command(device_id, command="", source="manual", context="",
                   username="", role="readonly", fernet_key=None,
                   command_sequence=None, target_interface="",
                   target_context="", verification_commands=None) -> dict:
    """统一命令/序列入口（手动工作台与 Agent 提案共用）。

    kind: executed（只读）/ pending（变更待批）/ blocked（危险拦截）/
    needs_input（缺目标接口或上下文，事前拦截未建单）/ failed（只读失败）。
    """
    if source not in SOURCES:
        raise ApprovalError(400, f"不支持的命令来源：{source}（可选 agent/manual）")
    if command_sequence:
        commands = command_sequence
    elif command and ("\n" in str(command) or "\r" in str(command)):
        commands = str(command).splitlines()
    elif command and str(command).strip():
        commands = [str(command).strip()]
    else:
        raise ApprovalError(400, "命令为空")
    device = _device_or_404(device_id)
    normalized = normalize_sequence(
        commands, vendor=device.get("vendor"),
        target_interface=target_interface, target_context=target_context,
        verification_commands=verification_commands)
    submitted = sequence_commands(
        [{"command": c.get("command") if isinstance(c, dict) else c}
         for c in (commands if isinstance(commands, list) else [commands])])
    summary = normalized.get("summary_command") or (submitted[0] if submitted else "")
    base = {
        "classification": normalized.get("classification") or "dangerous",
        "device_id": device["id"], "device_name": device["name"],
        "command": summary, "command_sequence": normalized.get("items") or [],
        "sequence": _sequence_payload(normalized) if normalized.get("ok") else {},
        "rollback_sequence": normalized.get("rollback_sequence") or [],
        "rollback_notes": normalized.get("rollback_notes") or [],
        "verification_commands": normalized.get("verification_commands") or [],
        "warnings": normalized.get("warnings") or [],
        "suggested_sequence": normalized.get("suggested_sequence") or [],
        "missing_field": normalized.get("missing_field") or "",
        "target_interface": target_interface or "",
        "target_context": target_context or "",
        "source": source,
    }
    if not normalized.get("ok"):
        kind = normalized.get("kind") or "blocked"
        action = "命令提案待补全" if kind == "needs_input" else "命令拦截"
        db.audit(username, action,
                 f"设备 {device['name']} 命令序列 {' → '.join(submitted)[:500]!r} "
                 f"未建单：{normalized.get('reason')}（来源 {source}）")
        return {**base, "kind": kind, "approval_id": None, "output": "",
                "reason": normalized.get("reason") or "命令序列未通过校验"}

    classification = normalized["classification"]
    if classification == "change":
        if role != "admin":
            db.audit(username, "命令提案拒绝",
                     f"只读账号尝试对 {device['name']} 提变更序列：{summary}")
            raise ApprovalError(
                403, "只读账号无权提交变更命令提案，请使用管理员账号"
                     "（只读命令可直接执行）")
        sequence_payload = _sequence_payload(normalized)
        rollback_payload = {"items": normalized.get("rollback_sequence") or [],
                            "notes": normalized.get("rollback_notes") or []}
        approval_id = db.execute(
            "INSERT INTO command_approvals(device_id, device_name, command,"
            " classification, source, username, context, status, created_at,"
            " expires_at, sequence_json, execution_json, rollback_json)"
            " VALUES (?, ?, ?, 'change', ?, ?, ?, 'pending', ?, ?, ?, '{}', ?)",
            (device["id"], device["name"], summary, source, username or "",
             (context or "")[:2000], db.now_iso(), _ts_after(_expire_minutes()),
             db.dumps(sequence_payload), db.dumps(rollback_payload)))
        sequence_text = " → ".join(sequence_commands(normalized["items"]))
        db.audit(username, "命令提案",
                 f"审批单 #{approval_id}：{device['name']} 变更序列 {sequence_text[:800]}"
                 f"（来源 {source}）"
                 + (f"；理由：{context[:200]}" if context else ""))
        approval = get_approval(approval_id)
        return {**base, "kind": "pending", "approval_id": approval_id,
                "approval": approval,
                "command_sequence": approval["command_sequence"],
                "sequence": approval["sequence"], "output": "",
                "reason": "变更序列已提交审批，等待管理员批准后按序执行"}

    # readonly：直接执行，不建审批单，但写审计；管道过滤已在策略层放行。
    try:
        execution = _execute_sequence_on_device(device, normalized, fernet_key)
    except Exception as exc:  # noqa: BLE001 - 传输失败如实返回 failed
        db.audit(username, "命令执行失败",
                 f"设备 {device['name']} 只读命令 {summary}：{exc}（来源 {source}）")
        return {**base, "kind": "failed", "approval_id": None, "output": "",
                "execution": {}, "reason": f"命令执行失败：{exc}"}
    output = _format_execution_output(execution, execution.get("verification"))
    if not execution.get("success"):
        stopped = next((line for line in execution.get("lines", [])
                        if line.get("status") == "failed"), {})
        reason = stopped.get("error") or "只读命令执行失败"
        db.audit(username, "命令执行失败",
                 f"设备 {device['name']} 只读命令 {summary}：{reason}（来源 {source}）")
        return {**base, "kind": "failed", "approval_id": None,
                "output": output[:OUTPUT_LIMIT], "execution": execution,
                "reason": reason}
    db.audit(username, "命令执行",
             f"设备 {device['name']} 执行只读命令：{summary}（来源 {source}）")
    return {**base, "kind": "executed", "approval_id": None,
            "output": output[:OUTPUT_LIMIT], "execution": execution,
            "reason": ""}


# ------------------------------------------------------------------ 审批动作

def approve(approval_id, username="", fernet_key=None) -> dict:
    """批准并同步按序列执行。失败停在具体行，不自动回退已执行行。"""
    expire_stale()
    current = get_approval(approval_id)
    if current["status"] != "pending":
        raise ApprovalError(
            409, f"审批单 #{current['id']} 当前状态为 {current['status']}，"
                 "不能批准（仅 pending 可批准，过期单需重新提案）")
    device = db.query_one("SELECT * FROM devices WHERE id=?",
                          (current["device_id"],))
    if not device:
        raise ApprovalError(404, "设备已从台账删除，无法执行该审批单")
    # 批准前复核完整序列；老单缺接口上下文时保持 pending 并明确提示补全，
    # 绝不重演“批准后裸 ip address 落入用户视图报错”。
    normalized = normalize_sequence(
        sequence_commands(current["command_sequence"]),
        vendor=device.get("vendor"),
        target_interface=current.get("target_interface") or "",
        target_context=current.get("target_context") or "",
        verification_commands=current.get("verification_commands") or [])
    if not normalized.get("ok"):
        db.audit(username, "命令批准拦截",
                 f"审批单 #{current['id']} 批准前复核未通过，未执行："
                 f"{normalized.get('reason')}")
        raise ApprovalError(
            400, f"批准前复核未通过，未执行：{normalized.get('reason')} "
                 f"建议序列：{' → '.join(normalized.get('suggested_sequence') or [])}")
    # 保留提案时自动补全标记与视图，只用复核结果确认安全性。
    normalized["items"] = deepcopy(current["command_sequence"])
    normalized["rollback_sequence"] = current.get("rollback_sequence") or []
    normalized["rollback_notes"] = current.get("rollback_notes") or []
    normalized["verification_commands"] = current.get("verification_commands") or []

    changed = db.execute_rowcount(
        "UPDATE command_approvals SET status='approved', approver=?,"
        " decided_at=? WHERE id=? AND status='pending'",
        (username or "", db.now_iso(), current["id"]))
    if not changed:
        raise ApprovalError(409, f"审批单 #{current['id']} 已被他人处理，"
                                 "请刷新待审批队列")
    sequence_text = " → ".join(sequence_commands(normalized["items"]))
    db.audit(username, "命令批准",
             f"审批单 #{current['id']}：{current['device_name']} 序列 "
             f"{sequence_text[:800]}（提案人 {current['username']}，"
             f"来源 {current['source']}）")
    execution, output, error = {}, "", ""
    try:
        execution = _execute_sequence_on_device(device, normalized, fernet_key)
        output = _format_execution_output(execution, execution.get("verification"))
        if not execution.get("success"):
            stopped = next((line for line in execution.get("lines", [])
                            if line.get("status") == "failed"), {})
            classification = stopped.get("error_classification") or {}
            error = (f"停在第 {execution.get('stopped_at')} 行"
                     f"「{stopped.get('command') or ''}」"
                     f"（{classification.get('label') or '执行失败'}）："
                     f"{stopped.get('error') or '未知错误'}；"
                     f"已执行行 {execution.get('executed_lines') or []}，"
                     f"未执行行 {execution.get('skipped_lines') or []}。"
                     "未自动回退，可用回退序列重新提案。")
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
        execution = {"success": False, "lines": normalized["items"],
                     "stopped_at": None, "verification": [],
                     "rollback_sequence": normalized.get("rollback_sequence") or [],
                     "rollback_notes": normalized.get("rollback_notes") or []}
    status = "failed" if error else "executed"
    rollback_payload = {"items": normalized.get("rollback_sequence") or [],
                        "notes": normalized.get("rollback_notes") or []}
    db.execute(
        "UPDATE command_approvals SET status=?, output=?, error=?,"
        " executed_at=?, execution_json=?, rollback_json=? WHERE id=?",
        (status, output[:OUTPUT_LIMIT], error[:2000], db.now_iso(),
         db.dumps(execution), db.dumps(rollback_payload), current["id"]))
    if error:
        db.audit(username, "命令执行失败",
                 f"审批单 #{current['id']}：{current['device_name']} "
                 f"{current['command']} 执行失败：{error[:500]}")
    else:
        db.audit(username, "命令执行",
                 f"审批单 #{current['id']}：{current['device_name']} "
                 f"执行变更序列 {sequence_text[:800]}（批准人 {username}）")
    approval = get_approval(current["id"])
    verification_warning = any(
        check.get("status") == "warning"
        for check in execution.get("verification") or [])
    reason = error or ("已批准并执行，校验有警告请复核" if verification_warning
                       else "已批准并按序列执行")
    return {"kind": "executed" if status == "executed" else "failed",
            "classification": approval["classification"],
            "approval_id": approval["id"], "approval": approval,
            "command_sequence": approval["command_sequence"],
            "execution": approval["execution"],
            "rollback_sequence": approval["rollback_sequence"],
            "rollback_notes": approval["rollback_notes"],
            "output": approval["output"], "reason": reason}


def reject(approval_id, username="", reason="") -> dict:
    """拒绝 pending 单。仅管理员（main 层兜底）；非 pending 抛 409。"""
    expire_stale()
    current = get_approval(approval_id)
    if current["status"] != "pending":
        raise ApprovalError(
            409, f"审批单 #{current['id']} 当前状态为 {current['status']}，"
                 "不能拒绝（仅 pending 可拒绝）")
    changed = db.execute_rowcount(
        "UPDATE command_approvals SET status='rejected', approver=?,"
        " decided_at=?, reject_reason=? WHERE id=? AND status='pending'",
        (username or "", db.now_iso(), (reason or "")[:1000], current["id"]))
    if not changed:
        raise ApprovalError(409, f"审批单 #{current['id']} 已被他人处理，"
                                 "请刷新待审批队列")
    db.audit(username, "命令拒绝",
             f"审批单 #{current['id']}：{current['device_name']} "
             f"{current['command']}（提案人 {current['username']}）"
             + (f"；理由：{reason[:200]}" if reason else ""))
    approval = get_approval(current["id"])
    return {"kind": "rejected", "classification": approval["classification"],
            "approval_id": approval["id"], "approval": approval,
            "output": "", "reason": (reason or "管理员已拒绝该变更序列")}


def propose_rollback(approval_id, username="", role="readonly",
                     fernet_key=None) -> dict:
    """把已执行/失败审批的回退序列生成新的 pending 审批，绝不直接执行。"""
    if role != "admin":
        raise ApprovalError(403, "只读账号无权提交回退提案")
    current = get_approval(approval_id)
    rollback = current.get("rollback_sequence") or []
    if not rollback:
        notes = "；".join(current.get("rollback_notes") or [])
        raise ApprovalError(
            400, "该审批单没有可自动生成的回退序列"
                 + (f"：{notes}" if notes else "，请人工确认原配置后提案。"))
    result = submit_command(
        current["device_id"], command=rollback[0].get("command") or "回退序列",
        source="manual", context=f"回退审批单 #{current['id']}：{current['command']}",
        username=username, role=role, fernet_key=fernet_key,
        command_sequence=sequence_commands(rollback))
    db.audit(username, "命令回退提案",
             f"审批单 #{current['id']} 的回退序列已生成新提案"
             f" #{result.get('approval_id')}")
    return result


# ------------------------------------------------------------------ 工作台状态

def device_status(device_id) -> dict:
    """工作台设备状态摘要：只用已有数据，没有的字段如实为 None/空。"""
    expire_stale()
    device = _device_or_404(device_id)
    latest = db.query_one(
        "SELECT r.*, i.started_at AS inspection_started_at"
        " FROM inspection_results r JOIN inspections i ON i.id=r.inspection_id"
        " WHERE r.device_id=? AND i.status='done'"
        " ORDER BY i.id DESC LIMIT 1", (device["id"],))
    latest_inspection = None
    cpu = memory = anomaly_count = None
    if latest:
        data = db.loads(latest["data_json"], {})
        anomalies = db.loads(latest["anomalies_json"], [])
        cpu = data.get("cpu_percent")
        memory = data.get("memory_percent")
        anomaly_count = len(anomalies)
        latest_inspection = {
            "inspection_id": latest["inspection_id"],
            "started_at": latest.get("inspection_started_at") or "",
            "status": latest["status"],
            "cpu_percent": cpu,
            "memory_percent": memory,
            "anomaly_count": anomaly_count,
            "anomalies": anomalies,
        }
    pending = db.query_one(
        "SELECT COUNT(*) AS c FROM command_approvals"
        " WHERE device_id=? AND status='pending'", (device["id"],))
    return {
        "device_id": device["id"],
        "name": device["name"],
        "device_name": device["name"],
        "vendor": device["vendor"],
        "model": device.get("model") or "",
        "ip": device.get("ip") or "",
        "connection_type": device.get("connection_type") or "ssh",
        "serial_port": device.get("serial_port") or "",
        "is_mock": bool(device.get("is_mock")),
        "online_status": device.get("status") or "unknown",
        "last_seen": device.get("last_seen") or "",
        "last_check": device.get("last_check") or "",
        "cpu_percent": cpu,
        "memory_percent": memory,
        "anomaly_count": anomaly_count,
        "latest_inspection": latest_inspection,
        "pending_approvals": pending["c"] if pending else 0,
    }
