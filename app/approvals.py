"""命令分级与审批：智能运维工作台 / Agent 变更提案的后端机制。

分级口径（单一事实源，不复制清单）：
- readonly：通过 agent.validate_readonly_command 白名单
  （仅 display/show/ping/tracert/traceroute 开头，拦截变更关键词与符号）；
- dangerous：命中 deploy.dangerous_command_label 的危险命令清单
  （reload/reboot/format/erase/delete/reset/write erase 等，与配置下发
  门禁共用同一份清单），或含多命令/管道/重定向符号——直接拦截，不建单；
- change：其余命令（system-view、vlan、interface、shutdown、save 等）
  ——建 pending 审批单，管理员批准后才经传输层执行。

执行路径复用既有传输抽象：只读走 transport.run_command，变更走
transport.send_config（与 deploy 下发同一通道；SSH 演示走 Mock、
Console 设备走串口通道、演示 Console 走 MockSerial）。
每次提案/批准/拒绝/执行/拦截/过期都写审计日志。
"""
from datetime import datetime, timedelta, timezone

from . import db
from .agent import validate_readonly_command
from .crypto import decrypt_text
from .deploy import dangerous_command_label
from .devices.transport import make_transport

CLASSIFICATIONS = ("readonly", "change", "dangerous")
STATUSES = ("pending", "approved", "rejected", "executed", "failed", "expired")
SOURCES = ("agent", "manual")
MAX_COMMAND_LEN = 500
OUTPUT_LIMIT = 8000
# 多命令/管道/重定向符号：单条命令审批不允许拼接，命中按危险拦截
_BLOCKED_CHARS = [";", "&", "|", ">", "<", "`", "$", "\n", "\r", "\\", "\x00"]


class ApprovalError(Exception):
    """带 HTTP 状态码的业务错误，main 层转 HTTPException。"""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def classify_command_detail(command) -> dict:
    """返回 {classification, reason}；reason 为中文说明（只读/变更可为空）。"""
    cmd = (command or "").strip()
    if not cmd:
        return {"classification": "dangerous", "reason": "命令为空"}
    if len(cmd) > MAX_COMMAND_LEN:
        return {"classification": "dangerous",
                "reason": f"命令过长（上限 {MAX_COMMAND_LEN} 字符）"}
    for ch in _BLOCKED_CHARS:
        if ch in cmd:
            return {"classification": "dangerous",
                    "reason": f"命令包含被拦截的符号：{ch!r}"
                              "（审批只接受单条命令，不允许拼接/管道/重定向）"}
    label = dangerous_command_label(cmd)
    if label:
        return {"classification": "dangerous",
                "reason": f"危险命令 {label}，已被安全策略拦截，不进入审批"}
    ok, _reason = validate_readonly_command(cmd)
    if ok:
        return {"classification": "readonly", "reason": ""}
    return {"classification": "change",
            "reason": "变更命令，需管理员审批后执行"}


def classify_command(command) -> str:
    """命令分级：readonly / change / dangerous。"""
    return classify_command_detail(command)["classification"]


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


def _execute_on_device(device: dict, command: str, classification: str,
                       fernet_key) -> str:
    """经传输层执行一条命令并返回回显；失败抛异常（调用方落状态/审计）。"""
    password = ""
    if device.get("password_enc") and fernet_key:
        password = decrypt_text(fernet_key, device["password_enc"])
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        if classification == "readonly":
            return transport.run_command(command)
        return transport.send_config([command])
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


def _public(row: dict) -> dict:
    """审批单对外字段（前端契约）；不含任何凭证。"""
    return {
        "id": row["id"],
        "device_id": row["device_id"],
        "device_name": row.get("device_name") or "",
        "command": row["command"],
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

def submit_command(device_id, command, source="manual", context="",
                   username="", role="readonly", fernet_key=None) -> dict:
    """统一命令入口（手动工作台与 Agent 提案共用）。

    返回结构（前端按 kind 渲染）：
    - {kind: "executed", classification: "readonly", output, approval_id: None, reason: ""}
    - {kind: "pending", classification: "change", approval_id, approval, output: "", reason}
    - {kind: "blocked", classification: "dangerous", approval_id: None, output: "", reason}
    - {kind: "failed", classification: "readonly", output: "", approval_id: None, reason}
      （只读命令传输执行失败；变更命令的执行失败发生在批准阶段）
    设备不存在抛 ApprovalError(404)；只读角色提变更提案抛 ApprovalError(403)；
    空命令/来源不合法抛 ApprovalError(400)。
    """
    cmd = (command or "").strip()
    if not cmd:
        raise ApprovalError(400, "命令为空")
    if source not in SOURCES:
        raise ApprovalError(400, f"不支持的命令来源：{source}（可选 agent/manual）")
    device = _device_or_404(device_id)
    detail = classify_command_detail(cmd)
    classification, reason = detail["classification"], detail["reason"]
    base = {"classification": classification, "device_id": device["id"],
            "device_name": device["name"], "command": cmd, "source": source}

    if classification == "dangerous":
        db.audit(username, "命令拦截",
                 f"设备 {device['name']} 命令 {cmd!r} 被拦截：{reason}"
                 f"（来源 {source}）")
        return {**base, "kind": "blocked", "approval_id": None,
                "output": "", "reason": reason}

    if classification == "change":
        if role != "admin":
            db.audit(username, "命令提案拒绝",
                     f"只读账号尝试对 {device['name']} 提变更提案：{cmd}")
            raise ApprovalError(
                403, "只读账号无权提交变更命令提案，请使用管理员账号"
                     "（只读命令可直接执行）")
        approval_id = db.execute(
            "INSERT INTO command_approvals(device_id, device_name, command,"
            " classification, source, username, context, status, created_at,"
            " expires_at) VALUES (?, ?, ?, 'change', ?, ?, ?, 'pending', ?, ?)",
            (device["id"], device["name"], cmd, source, username or "",
             (context or "")[:2000], db.now_iso(), _ts_after(_expire_minutes())))
        db.audit(username, "命令提案",
                 f"审批单 #{approval_id}：{device['name']} 变更命令 {cmd}"
                 f"（来源 {source}）"
                 + (f"；理由：{context[:200]}" if context else ""))
        approval = get_approval(approval_id)
        return {**base, "kind": "pending", "approval_id": approval_id,
                "approval": approval, "output": "",
                "reason": "变更命令已提交审批，等待管理员批准后执行"}

    # readonly：直接执行，不建审批单，但写审计
    try:
        output = _execute_on_device(device, cmd, "readonly", fernet_key)
    except Exception as e:  # noqa: BLE001 - 传输失败如实返回 failed
        db.audit(username, "命令执行失败",
                 f"设备 {device['name']} 只读命令 {cmd}：{e}（来源 {source}）")
        return {**base, "kind": "failed", "approval_id": None, "output": "",
                "reason": f"命令执行失败：{e}"}
    db.audit(username, "命令执行",
             f"设备 {device['name']} 执行只读命令：{cmd}（来源 {source}）")
    return {**base, "kind": "executed", "approval_id": None,
            "output": (output or "")[:OUTPUT_LIMIT], "reason": ""}


# ------------------------------------------------------------------ 审批动作

def approve(approval_id, username="", fernet_key=None) -> dict:
    """批准并同步执行。仅管理员（main 层 require_admin 兜底）。

    状态流转 pending -> approved（抢占，防重复批准）-> executed / failed。
    非 pending（已拒绝/已执行/已过期等）抛 ApprovalError(409)。
    执行失败不抛 HTTP 错误：单据落 failed + error，返回 kind=failed。
    """
    expire_stale()
    current = get_approval(approval_id)
    if current["status"] != "pending":
        raise ApprovalError(
            409, f"审批单 #{current['id']} 当前状态为 {current['status']}，"
                 "不能批准（仅 pending 可批准，过期单需重新提案）")
    changed = db.execute_rowcount(
        "UPDATE command_approvals SET status='approved', approver=?,"
        " decided_at=? WHERE id=? AND status='pending'",
        (username or "", db.now_iso(), current["id"]))
    if not changed:
        raise ApprovalError(409, f"审批单 #{current['id']} 已被他人处理，"
                                 "请刷新待审批队列")
    db.audit(username, "命令批准",
             f"审批单 #{current['id']}：{current['device_name']} "
             f"{current['command']}（提案人 {current['username']}，"
             f"来源 {current['source']}）")
    device = db.query_one("SELECT * FROM devices WHERE id=?",
                          (current["device_id"],))
    output, error = "", ""
    if not device:
        error = "设备已从台账删除，无法执行"
    else:
        # 批准时再分级复核：清单变更后变危险的命令不得执行
        recheck = classify_command_detail(current["command"])
        if recheck["classification"] == "dangerous":
            error = f"批准时复核未通过：{recheck['reason']}"
        else:
            try:
                output = _execute_on_device(
                    device, current["command"], recheck["classification"],
                    fernet_key) or ""
            except Exception as e:  # noqa: BLE001
                error = str(e)
    status = "failed" if error else "executed"
    db.execute(
        "UPDATE command_approvals SET status=?, output=?, error=?,"
        " executed_at=? WHERE id=?",
        (status, output[:OUTPUT_LIMIT], error[:2000], db.now_iso(),
         current["id"]))
    if error:
        db.audit(username, "命令执行失败",
                 f"审批单 #{current['id']}：{current['device_name']} "
                 f"{current['command']} 执行失败：{error}")
    else:
        db.audit(username, "命令执行",
                 f"审批单 #{current['id']}：{current['device_name']} "
                 f"执行变更命令 {current['command']}（批准人 {username}）")
    approval = get_approval(current["id"])
    return {"kind": "executed" if status == "executed" else "failed",
            "classification": approval["classification"],
            "approval_id": approval["id"], "approval": approval,
            "output": approval["output"],
            "reason": error or "已批准并执行"}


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
            "output": "", "reason": (reason or "管理员已拒绝该变更命令")}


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
