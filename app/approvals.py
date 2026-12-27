"""命令分级与序列审批：智能运维工作台 / Agent 变更提案后端。

v1.5 起审批单位是完整命令序列，而不是单条裸命令：
- 只读命令（含 display/show 安全管道过滤）直接执行；
- 变更序列逐行标明视图与自动补全，管理员批准后在同一会话按序执行；
- 裸 ``ip address`` 等缺目标上下文的命令在建单前拦截，不等批准后报错；
- 任一行失败立即停止，逐行结果、已执行行与回退序列一并落库；
- v1.7 风险分级：仅灾难级（格式化/恢复出厂/删启动配置）硬拦截且
  可见；重启等高风险走审批+批准二次确认；其余变更带风险标签走审批。
  整段配置粘贴自动解析（注释/提示符/行号/回显头剥离，存疑行标出
  不整段拒绝）。老审批单无 sequence_json 时兼容读取，
  批准前会重新做视图校验，缺上下文的老单不会被盲目执行。
"""
import hashlib
import json
import re
import threading
import time
from copy import deepcopy
from datetime import datetime, timedelta, timezone

from . import adaptive, change_window, db, platform_log
from .command_policy import (
    RISK_LABELS,
    apply_pipe_filters,
    is_pure_navigation,
    classify_command as _policy_classify,
    classify_command_detail as _policy_detail,
    max_risk,
    normalize_sequence,
    parse_config_text,
    run_readonly_with_fallback,
    sequence_commands,
    split_pipe_segments,
)
from .command_policy import scan_placeholders  # 与事务共用占位识别
from .crypto import decrypt_text
from .devices.command_errors import classify_device_error
from .devices.transport import make_transport

CLASSIFICATIONS = ("readonly", "change", "dangerous")
STATUSES = ("pending", "approved", "rejected", "executed",
            "failed", "expired", "cancelled")
SOURCES = ("agent", "manual")
MAX_COMMAND_LEN = 2000
OUTPUT_LIMIT = 16000

# v2.1 审批执行进度（进程内）：批准后同步执行期间，前端轮询
# GET /api/approvals/{id} 即可看到第 X/共 Y 行与当前命令，
# 不再「批准完不知道执行完没有」。
_progress_lock = threading.Lock()
_execution_progress: dict[int, dict] = {}
# 批准抢占锁：状态/窗口/快照校验与 CAS 置 approved 同临界区，
# 避免窗外批准、取消与批准竞态；执行本身在锁外。
_claim_lock = threading.Lock()
# 回退提案锁：查唯一性→建单串行，并发不得生成多张回退单
_rollback_lock = threading.Lock()
_cancel_requested_ids: set[int] = set()


class _ApprovalCancelled(Exception):
    """执行中取消：进度回调在行间抛出，停步并如实汇总已执行行。"""


def _set_progress(approval_id, **fields):
    with _progress_lock:
        current = _execution_progress.get(int(approval_id), {})
        current.update(fields)
        _execution_progress[int(approval_id)] = current


def _clear_progress(approval_id):
    with _progress_lock:
        _execution_progress.pop(int(approval_id), None)


def execution_progress(approval_id) -> dict:
    with _progress_lock:
        return dict(_execution_progress.get(int(approval_id), {}))


def build_execution_summary(approval_id, device_name, execution,
                            error="") -> dict:
    """人话完成汇总：成功行数/失败位置与原因/校验结果。"""
    lines = execution.get("lines") or []
    executed = [l for l in lines if l.get("status") == "executed"]
    failed = next((l for l in lines if l.get("status") == "failed"), None)
    skipped = [l for l in lines if l.get("status") == "skipped"]
    verification = execution.get("verification") or []
    checks = []
    for check in verification:
        checks.append({
            "command": check.get("command"),
            "status": check.get("status"),
            "note": check.get("summary_note") or check.get("error") or "",
        })
    if error or failed:
        stopped = execution.get("stopped_at")
        headline = (f"审批单 #{approval_id} 执行失败：成功 {len(executed)} 行"
                    + (f"，停在第 {stopped} 行「{failed.get('command') if failed else ''}」"
                       if stopped else "")
                    + (f"，{len(skipped)} 行未执行" if skipped else ""))
        detail = error or (failed.get("error") if failed else "")
    else:
        headline = (f"审批单 #{approval_id} 已执行完成：{device_name} "
                    f"成功 {len(executed)}/{len(lines)} 行")
        detail = ""
    for check in checks:
        if check["status"] == "passed":
            headline += f"；校验通过（{check['command']}"
            headline += f"，{check['note']}）" if check["note"] else "）"
        elif check["status"] == "unknown":
            headline += f"；校验无法判定（{check['command']}：{check['note'] or '证据不足'}）"
        else:
            headline += f"；校验需注意（{check['command']}：{check['note'] or '结果与预期不符，请人工核对'}）"
    return {"headline": headline, "detail": detail,
            "executed_count": len(executed), "total_count": len(lines),
            "failed_count": 1 if failed else 0,
            "skipped_count": len(skipped), "checks": checks,
            "success": not (error or failed)}


class ApprovalError(Exception):
    """带 HTTP 状态码的业务错误，main 层转 HTTPException。"""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ------------------------------------------------------------ 类型与快照
def _bad_type(field, want, value):
    raise ApprovalError(
        400, f"{field} 类型不合法：须为 {want}，收到 "
             f"{type(value).__name__}，拒绝建单")


def _require_int(value, field):
    if isinstance(value, bool) or not isinstance(value, int):
        _bad_type(field, "整数", value)
    return value


def _require_str(value, field):
    if not isinstance(value, str):
        _bad_type(field, "字符串", value)
    return value


def _require_str_list(value, field):
    if value is None:
        return []
    if not isinstance(value, list):
        _bad_type(field, "字符串数组", value)
    for pos, item in enumerate(value, start=1):
        if not isinstance(item, str):
            _bad_type(f"{field}[{pos}]", "字符串", item)
    return value


def _placeholder_names(found) -> list[str]:
    names = []
    for item in found or []:
        text = str(item)
        match = re.fullmatch(r"【待填[:：]([^】]*)】", text)
        names.append(match.group(1) if match and match.group(1) else text)
    return names


_RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3,
               "critical": 4, "catastrophic": 4}


def _max_risk_level(*levels) -> str:
    best = "low"
    for level in levels:
        if _RISK_ORDER.get(level or "", 0) > _RISK_ORDER.get(best, 0):
            best = level
    return best


def _device_snapshot(device: dict) -> dict:
    """建单时快照设备关键字段（vendor/ip/连接参数），不含明文凭证。

    批准前比对：设备被改指向别的 vendor/IP/串口时停步，绝不按
    旧风险分类下发到新目标（TOCTOU）。
    """
    def fp(value):
        return (hashlib.sha256(str(value).encode()).hexdigest()[:16]
                if value else "")
    snap = {
        "device_id": device.get("id"), "name": device.get("name") or "",
        "vendor": device.get("vendor"), "model": device.get("model") or "",
        "ip": device.get("ip") or "", "port": device.get("port"),
        "username": device.get("username") or "",
        "connection_type": device.get("connection_type") or "ssh",
        "serial_port": device.get("serial_port") or "",
        "baudrate": device.get("baudrate"),
        # Console 帧格式与强制改密新密码同为真实执行参数，
        # 批准后篡改须与快照不一致停步
        "data_bits": device.get("data_bits"),
        "parity": device.get("parity") or "",
        "stop_bits": device.get("stop_bits"),
        "is_mock": bool(device.get("is_mock")),
        "mock_key": device.get("mock_key") or "",
        "password_fp": fp(device.get("password_enc")),
        "enable_password_fp": fp(device.get("enable_password_enc")),
        "console_new_password_fp": fp(
            device.get("console_new_password_enc")),
    }
    core = {k: v for k, v in snap.items() if k != "name"}
    snap["fingerprint"] = hashlib.sha256(json.dumps(
        core, sort_keys=True, ensure_ascii=False,
        default=str).encode()).hexdigest()[:24]
    return snap


def _snapshot_diff(old: dict, new: dict) -> list[str]:
    keys = (set(old) | set(new)) - {"name", "fingerprint"}
    return sorted(k for k in keys if old.get(k) != new.get(k))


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
    _require_int(device_id, "device_id")
    device = db.query_one("SELECT * FROM devices WHERE id=?",
                          (device_id,))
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


def _is_transport_failure(execution: dict) -> bool:
    """序列失败是否为传输瞬断（断开/超时），而非命令/视图等确定性错误。"""
    stopped = next((line for line in execution.get("lines", [])
                    if line.get("status") == "failed"), {})
    category = (stopped.get("error_classification") or {}).get("category")
    return category == "transport_error"


def _is_disconnect_text(text: str) -> bool:
    low = str(text or "").lower()
    return any(token in low for token in (
        "断开", "closed", "disconnect", "eof", "socket", "串口",
        "connection reset", "broken pipe", "channel", "超时"))


def _reconcile_navigation_tail(execution: dict) -> dict:
    """变更行全成功、仅纯导航行失败/跳过时，整单按成功判定（v2.3.1）。

    传输层已豁免纯导航，这里是第二道防线（老单/其他传输路径）：
    配置已生效就报成功，不生成回退、不记 failure。
    """
    if execution.get("success"):
        return execution
    lines = execution.get("lines") or []
    failed = [l for l in lines if l.get("status") == "failed"]
    if not failed or not all(is_pure_navigation(l.get("command"))
                             for l in failed):
        return execution
    change_lines = [l for l in lines
                    if l.get("classification") == "change"
                    and not is_pure_navigation(l.get("command"))
                    and not l.get("is_navigation")]
    if change_lines and not all(l.get("status") == "executed"
                                for l in change_lines):
        return execution
    skipped = [l for l in lines if l.get("status") == "skipped"]
    if not all(is_pure_navigation(l.get("command")) for l in skipped):
        return execution
    warnings = list(execution.get("warnings") or [])
    for line in failed:
        line["status"] = "skipped"
        line["navigation_warning"] = line.get("error") or "导航未完成"
        line["error"] = ""
        line["error_classification"] = {}
        warnings.append(
            f"第 {line.get('index')} 行导航「{line.get('command')}」未完成，"
            "不影响已生效配置。")
    execution.update(success=True, stopped_at=None, warnings=warnings,
                     navigation_tail_warning=True)
    return execution


def _execute_sequence_on_device(device: dict, normalized: dict, fernet_key,
                                progress_callback=None) -> dict:
    """同一传输会话执行序列；成功后执行只读校验命令。

    v1.8 瞬断自愈补齐：整段序列全为只读/导航行且因传输瞬断失败时，
    用新传输整段重连重发一次；含任何变更行绝不重发（避免重复下发）。
    单条只读命令的会话内重连重发在 SSH/Console 传输层已有。
    """
    items = normalized["items"]
    all_readonly = bool(items) and all(
        item.get("classification") == "readonly" or item.get("is_navigation")
        for item in items)
    attempts = 2 if all_readonly else 1
    for attempt in range(attempts):
        transport = _make_transport(device, fernet_key)
        try:
            try:
                execution = transport.execute_sequence(
                    deepcopy(items), progress_callback=progress_callback)
            except TypeError:
                execution = transport.execute_sequence(deepcopy(items))
            execution = _reconcile_navigation_tail(execution)
            if not execution.get("success") and attempt + 1 < attempts \
                    and _is_transport_failure(execution):
                continue  # 只读序列瞬断：关旧传输，下一轮重连整段重发
            # v2.1 只读管道本地过滤兜底：设备端过滤报错时拉全量本地匹配
            if not execution.get("success") and all_readonly \
                    and len(items) == 1:
                command = str(items[0].get("command") or "")
                stopped = next((l for l in execution.get("lines", [])
                                if l.get("status") == "failed"), {})
                category = (stopped.get("error_classification") or {}).get(
                    "category")
                if len(split_pipe_segments(command)) > 1 and category in (
                        "syntax_error", "command_not_found", "unknown_error"):
                    try:
                        result = run_readonly_with_fallback(
                            transport.run_command, command)
                        if result["local_filtered"]:
                            line = dict(items[0])
                            line.update(status="executed",
                                        output=result["output"],
                                        error="", error_classification={})
                            execution = {
                                "success": True, "lines": [line],
                                "stopped_at": None,
                                "warnings": result["notes"],
                                "cleanup": "", "final_view": {},
                                "local_filtered": True,
                                "filter_notes": result["notes"]}
                    except Exception:  # noqa: BLE001 - 兜底失败保留原失败
                        pass
            verification = []
            if execution.get("success"):
                for command in normalized.get("verification_commands") or []:
                    try:
                        output = transport.run_command(command)
                        classification = classify_device_error(
                            output, command=command, vendor=device.get("vendor") or "")
                        status = ("warning" if classification.get("category") not in
                                  (None, "", "none") else "passed")
                        summary_note = ""
                        vlan_match = next(
                            (re.search(r"(?i)(?:port\s+default\s+vlan|"
                                       r"port\s+access\s+vlan|"
                                       r"switchport\s+access\s+vlan)\s+(\d+)",
                                       str(item.get("command") or ""))
                             for item in items
                             if re.search(r"(?i)(?:port\s+default\s+vlan|"
                                          r"port\s+access\s+vlan|"
                                          r"switchport\s+access\s+vlan)\s+\d+",
                                          str(item.get("command") or ""))),
                            None)
                        if vlan_match and status == "passed":
                            vlan_id = int(vlan_match.group(1))
                            parsed = adaptive.parse_vlan_membership(
                                [{"command": command, "output": output}],
                                vlan_id)
                            if parsed["not_exist"]:
                                status = "warning"
                                summary_note = (
                                    f"校验明确显示 VLAN {vlan_id} 不存在")
                            elif parsed["interfaces"]:
                                summary_note = (
                                    f"VLAN {vlan_id} 生效接口 "
                                    f"{len(parsed['interfaces'])} 个")
                            elif parsed["parseable"]:
                                status = "warning"
                                summary_note = (
                                    f"校验清单中 VLAN {vlan_id} 无成员接口")
                            else:
                                # 证据不足≠未生效：无法判定，不报警告失败
                                status = "unknown"
                                summary_note = (
                                    f"校验输出未能解析出 VLAN {vlan_id} "
                                    "成员清单，无法判定")
                        verification.append({
                            "command": command, "status": status,
                            "output": (output or "")[:8000],
                            "error": classification.get("suggested_action") or "",
                            "summary_note": summary_note,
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
            if attempt:
                execution["retried"] = True
                execution["retry_note"] = "只读序列传输瞬断，已重连整段重发一次"
            return execution
        except Exception as exc:  # noqa: BLE001
            if attempt + 1 < attempts and _is_disconnect_text(str(exc)):
                continue
            raise
        finally:
            transport.close()


def expire_stale() -> int:
    """惰性过期：pending 且已过 expires_at 的单标 expired 并写审计。

    v2.0 变更窗口单除外：挂窗口等夜间执行必然超过普通过期时长，
    窗口过期未执行也保留挂单提示改期，不自动执行、不自动删除/过期。
    """
    rows = db.query(
        "SELECT id, device_name, command, username FROM command_approvals"
        " WHERE status='pending' AND expires_at != '' AND expires_at < ?"
        " AND COALESCE(window_start, '') = ''",
        (db.now_iso(),))
    for row in rows:
        changed = db.execute_rowcount(
            "UPDATE command_approvals SET status='expired'"
            " WHERE id=? AND status='pending'", (row["id"],))
        if changed:
            db.audit(row["username"], "审批过期",
                     f"审批单 #{row['id']}（{row['device_name']}：{row['command']}）"
                     "超时未审批，已自动过期")
            platform_log.record(
                "approval", f"审批单 #{row['id']} 已过期：{row['command']}",
                level="warn", username=row["username"],
                device_name=row["device_name"],
                ref_type="approval", ref_id=row["id"])
    return len(rows)


def _sequence_payload(normalized: dict, goal=None,
                      device_snapshot=None, rollback_of=None) -> dict:
    rollback_risk = max_risk(normalized.get("rollback_sequence") or [])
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
        # 回退序列建单即计入整单风险：高风险回退不藏在低风险单里
        "risk_level": _max_risk_level(
            normalized.get("risk_level") or "medium", rollback_risk),
        "rollback_risk_level": rollback_risk,
        "device_snapshot": device_snapshot or {},
        "rollback_of": rollback_of,
        "risk_label": normalized.get("risk_label") or "",
        "config_mode": bool(normalized.get("config_mode")),
        "skipped_lines": normalized.get("skipped_lines") or [],
        "impact": normalized.get("impact") or {},
        "goal": goal or {},
    }


def _public(row: dict, now=None) -> dict:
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
    rollback_risk = sequence.get("rollback_risk_level") or \
        max_risk(rollback.get("items") or [])
    risk_level = _max_risk_level(
        sequence.get("risk_level") or max_risk(items), rollback_risk)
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
        "rollback_approval_id": (execution.get("rollback_approval_id")
                                 if isinstance(execution, dict) else None),
        "rollback_risk_level": rollback_risk,
        "rollback_of": sequence.get("rollback_of"),
        "device_snapshot": sequence.get("device_snapshot") or {},
        "cancel_requested": row["id"] in _cancel_requested_ids,
        "verification_commands": sequence.get("verification_commands") or [],
        "warnings": sequence.get("warnings") or [],
        "target_interface": sequence.get("target_interface") or "",
        "target_context": sequence.get("target_context") or "",
        "classification": row["classification"],
        "risk_level": risk_level,
        "risk_label": RISK_LABELS.get(risk_level, ""),
        "requires_high_risk_confirm": risk_level == "high",
        "skipped_lines": sequence.get("skipped_lines") or [],
        "impact": sequence.get("impact") or {},
        "goal": sequence.get("goal") or {},
        "progress": execution_progress(row["id"]),
        "execution_summary": (execution.get("summary")
                              if isinstance(execution, dict) else None),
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
        # v2.0 变更窗口（3.3）：本机本地时间，每日重复，可跨零点
        "change_window": change_window.window_state(
            row.get("window_start") or "", row.get("window_end") or "",
            row.get("window_set_at") or "", now=now),
    }


def get_approval(approval_id) -> dict:
    _require_int(approval_id, "approval_id")
    expire_stale()
    row = db.query_one("SELECT * FROM command_approvals WHERE id=?",
                       (approval_id,))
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
                   target_context="", verification_commands=None,
                   window_start="", window_end="", _now=None, goal=None,
                   _is_correction=False, _rollback_of=None) -> dict:
    """统一命令/序列入口（手动工作台与 Agent 提案共用）。

    kind: executed（只读）/ pending（变更待批，含高风险）/ blocked
    （仅灾难级硬拦截，原因可见）/ needs_input（缺目标上下文）/
    failed（只读失败）。整段配置粘贴自动解析为序列走审批。
    """
    # 入口严格类型校验：非法类型 400 不建单、不抛 500
    _require_int(device_id, "device_id")
    if command is None:
        command = ""
    _require_str(command, "command")
    command_sequence = _require_str_list(command_sequence,
                                         "command_sequence")
    verification_commands = _require_str_list(verification_commands,
                                              "verification_commands")
    for _field, _value in (("source", source), ("context", context),
                           ("target_interface", target_interface),
                           ("target_context", target_context),
                           ("window_start", window_start),
                           ("window_end", window_end)):
        if _value is not None:
            _require_str(_value, _field)
    context = context or ""
    target_interface = target_interface or ""
    target_context = target_context or ""
    # target_interface/context 会拼进导航命令，换行/控制字符/
    # 分号注入直接拒绝建单（不建灾难级死单、不拼第二条命令）
    for _field, _value in (("target_interface", target_interface),
                           ("target_context", target_context)):
        if _value and (any(ord(ch) < 0x20 or ch in ";`"
                           for ch in _value)
                       or (not scan_placeholders(_value)
                           and not re.fullmatch(
                               r"[A-Za-z0-9][A-Za-z0-9/._\-~, ]*",
                               _value.strip()))):
            raise ApprovalError(
                400, f"{_field} 含非法字符（换行/控制字符/分号等），"
                     f"拒绝建单：{_value!r}；请只填接口名/范围或"
                     "上下文（如 Vlanif1、acl 2000）")
    window_start = window_start or ""
    window_end = window_end or ""
    if goal is not None and not isinstance(goal, dict):
        _bad_type("goal", "对象", goal)
    if source not in SOURCES:
        raise ApprovalError(400, f"不支持的命令来源：{source}（可选 agent/manual）")
    try:
        window_start, window_end = change_window.validate_window(
            window_start, window_end)
    except ValueError as e:
        raise ApprovalError(400, str(e)) from e
    window_info = change_window.window_state(
        window_start, window_end, db.now_iso(), now=_now)
    started = time.monotonic()
    if command_sequence:
        commands = command_sequence
    elif command and str(command).strip():
        commands = [str(command).strip()] if "\n" not in str(command) \
            and "\r" not in str(command) else str(command).splitlines()
    else:
        raise ApprovalError(400, "命令为空")
    device = _device_or_404(device_id)
    device_snapshot = _device_snapshot(device)
    # 整段配置识别：多行文本先按配置解析（剥注释/提示符/行号/回显头，
    # 存疑行单独标出），解析为配置则走 config_mode 不整段拒绝。
    config_mode = False
    skipped_lines = []
    joined = "\n".join(
        str(c.get("command") if isinstance(c, dict) else c) for c in commands)
    # 显式 command_sequence 已是结构化序列，不再按整段配置文本重解析
    # （避免占位/模板行被当文本行吞掉）；只有 command 文本才走解析。
    if not command_sequence and (len(commands) >= 2
                                 or "\n" in str(command or "")):
        parsed = parse_config_text(joined, device.get("vendor"))
        if parsed["is_config"] and parsed["commands"]:
            commands = parsed["commands"]
            config_mode = True
            skipped_lines = parsed["skipped"]
            if not context:
                context = (f"整段配置下发（解析 {len(commands)} 行"
                           f"，跳过 {len(skipped_lines)} 行注释/说明）")
    normalized = normalize_sequence(
        commands, vendor=device.get("vendor"),
        target_interface=target_interface, target_context=target_context,
        verification_commands=verification_commands,
        config_mode=config_mode, skipped_lines=skipped_lines)
    submitted = sequence_commands(
        [{"command": c.get("command") if isinstance(c, dict) else c}
         for c in (commands if isinstance(commands, list) else [commands])])
    summary = normalized.get("summary_command") or (submitted[0] if submitted else "")
    base = {
        "classification": normalized.get("classification") or "dangerous",
        "device_id": device["id"], "device_name": device["name"],
        "command": summary, "command_sequence": normalized.get("items") or [],
        "sequence": (_sequence_payload(
            normalized, device_snapshot=device_snapshot,
            rollback_of=_rollback_of)
            if normalized.get("ok") else {}),
        "device_snapshot": device_snapshot,
        "rollback_sequence": normalized.get("rollback_sequence") or [],
        "rollback_notes": normalized.get("rollback_notes") or [],
        "verification_commands": normalized.get("verification_commands") or [],
        "warnings": normalized.get("warnings") or [],
        "suggested_sequence": normalized.get("suggested_sequence") or [],
        "missing_field": normalized.get("missing_field") or "",
        "target_interface": target_interface or "",
        "target_context": target_context or "",
        "source": source,
        "risk_level": _max_risk_level(
            normalized.get("risk_level") or "medium",
            max_risk(normalized.get("rollback_sequence") or [])),
        "rollback_risk_level": max_risk(
            normalized.get("rollback_sequence") or []),
        "risk_label": normalized.get("risk_label") or "",
        "can_approve": bool(normalized.get("can_approve")),
        "blocked_command": normalized.get("blocked_command") or "",
        "skipped_lines": skipped_lines,
        "impact": normalized.get("impact") or {},
        "config_mode": config_mode,
        "change_window": window_info,
        "goal": goal or {},
    }
    # 占位全字段扫描（命令/验证/目标上下文）：变更可建单、批准拦截，
    # 只读绝不字面直达执行（见下方 needs_input）。
    placeholders = sorted(set(_placeholder_names(scan_placeholders({
        "commands": commands,
        "verification_commands": verification_commands,
        "target_interface": target_interface,
        "target_context": target_context}))))
    base["risk_label"] = RISK_LABELS.get(base["risk_level"], "")
    base["placeholders"] = placeholders
    if not normalized.get("ok"):
        kind = normalized.get("kind") or "blocked"
        action = "命令提案待补全" if kind == "needs_input" else "命令拦截"
        db.audit(username, action,
                 f"设备 {device['name']} 命令序列 {' → '.join(submitted)[:500]!r} "
                 f"未建单：{normalized.get('reason')}（来源 {source}）")
        platform_log.record(
            "approval" if kind == "needs_input" else "error",
            f"{'提案待补全' if kind == 'needs_input' else '命令拦截'}"
            f"（{device['name']}）：{normalized.get('reason')}",
            level="warn", username=username, device_id=device["id"],
            device_name=device["name"],
            detail={"kind": kind, "commands": submitted[:50],
                    "reason": normalized.get("reason"),
                    "can_approve": base["can_approve"], "source": source},
            duration_ms=int((time.monotonic() - started) * 1000))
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
        scoped_goal = adaptive.scope_goal_to_sequence(
            goal, normalized.get("items") or [],
            target_interface=target_interface)
        sequence_payload = _sequence_payload(
            normalized, goal=scoped_goal,
            device_snapshot=device_snapshot, rollback_of=_rollback_of)
        sequence_payload["is_correction"] = bool(_is_correction)
        rollback_payload = {"items": normalized.get("rollback_sequence") or [],
                            "notes": normalized.get("rollback_notes") or []}
        # 窗口单 expires_at 仅作信息展示（下个窗口结束），不触发自动过期
        expires_at = (window_info["next_window_end"] if window_start
                      else _ts_after(_expire_minutes()))
        approval_id = db.execute(
            "INSERT INTO command_approvals(device_id, device_name, command,"
            " classification, source, username, context, status, created_at,"
            " expires_at, sequence_json, execution_json, rollback_json,"
            " window_start, window_end, window_set_at)"
            " VALUES (?, ?, ?, 'change', ?, ?, ?, 'pending', ?, ?, ?, '{}', ?,"
            " ?, ?, ?)",
            (device["id"], device["name"], summary, source, username or "",
             (context or "")[:2000], db.now_iso(), expires_at,
             db.dumps(sequence_payload), db.dumps(rollback_payload),
             window_start, window_end, db.now_iso() if window_start else ""))
        sequence_text = " → ".join(sequence_commands(normalized["items"]))
        db.audit(username, "命令提案",
                 f"审批单 #{approval_id}：{device['name']} 变更序列 {sequence_text[:800]}"
                 f"（来源 {source}）"
                 + (f"；{window_info['label']}" if window_start else "")
                 + (f"；理由：{context[:200]}" if context else ""))
        platform_log.record(
            "approval",
            f"审批提案 #{approval_id}（{device['name']}，"
            f"{base['risk_label']}，{len(normalized['items'])} 行）：{summary}",
            username=username, device_id=device["id"],
            device_name=device["name"],
            detail={"commands": sequence_commands(normalized["items"]),
                    "risk_level": base["risk_level"], "source": source,
                    "context": (context or "")[:500],
                    "skipped_lines": skipped_lines},
            ref_type="approval", ref_id=approval_id,
            duration_ms=int((time.monotonic() - started) * 1000))
        approval = get_approval(approval_id)
        reason = "变更序列已提交审批，等待管理员批准后按序执行"
        if window_start:
            reason += f"；{approval['change_window']['label']}，窗外批准将被拒绝"
        return {**base, "kind": "pending", "approval_id": approval_id,
                "approval": approval,
                "change_window": approval["change_window"],
                "command_sequence": approval["command_sequence"],
                "sequence": approval["sequence"], "output": "",
                "reason": reason}

    if placeholders:
        return {**base, "kind": "needs_input", "approval_id": None,
                "output": "",
                "reason": "命令含待填参数占位：" + "、".join(placeholders)
                          + "，补齐后重新提交；占位字面量不会下发到设备"}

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
    platform_log.record(
        "command", f"只读执行（{device['name']}）：{summary}",
        username=username, device_id=device["id"], device_name=device["name"],
        detail={"command": summary, "source": source,
                "output_chars": len(output)},
        duration_ms=int((time.monotonic() - started) * 1000))
    return {**base, "kind": "executed", "approval_id": None,
            "output": output[:OUTPUT_LIMIT], "execution": execution,
            "reason": ""}


# ------------------------------------------------------------------ 审批动作

def approve(approval_id, username="", fernet_key=None,
            confirm_high_risk=False, _now=None) -> dict:
    """批准并同步按序列执行。失败停在具体行，不自动回退已执行行。

    高风险单（重启/删文件等）必须 confirm_high_risk=True 二次确认，
    否则抛 428 要求前端弹窗确认后重发，审计与日志留痕。状态/窗口/
    快照/占位/复核与 CAS 置 approved 在同一临界区，避免窗外批准与
    取消竞态；执行在锁外。
    """
    started = time.monotonic()
    with _claim_lock:
        expire_stale()
        current = get_approval(approval_id)
        if current["status"] != "pending":
            raise ApprovalError(
                409, f"审批单 #{current['id']} 当前状态为 "
                     f"{current['status']}，不能批准"
                     "（仅 pending 可批准，过期单需重新提案）")
        device = db.query_one("SELECT * FROM devices WHERE id=?",
                              (current["device_id"],))
        if not device:
            raise ApprovalError(404, "设备已从台账删除，无法执行该审批单")
        # 占位全字段护栏：命令序列/验证命令/回退序列/目标上下文
        # 任一字符串含占位都拦截，绝不把字面量下发到设备。
        placeholders = sorted(set(_placeholder_names(scan_placeholders({
            "command": current.get("command") or "",
            "command_sequence": current.get("command_sequence") or [],
            "verification_commands":
                current.get("verification_commands") or [],
            "rollback_sequence": current.get("rollback_sequence") or [],
            "target_interface": current.get("target_interface") or "",
            "target_context": current.get("target_context") or "",
        }))))
        if placeholders:
            raise ApprovalError(
                409, "审批单含待填参数占位：" + "、".join(placeholders)
                + "。请在对话中把参数告诉 Agent 重新提案，或拒绝本单；"
                  "占位行不会被下发到设备。")
        # 变更窗口检查进临界区：与 CAS 同锁，窗外批准不可能抢占。
        win = change_window.window_state(
            (current.get("change_window") or {}).get("window_start") or "",
            (current.get("change_window") or {}).get("window_end") or "",
            (current.get("change_window") or {}).get("window_set_at") or "",
            now=_now) if _now else (current.get("change_window") or {})
        if win.get("has_window") and not win.get("in_window"):
            platform_log.record(
                "approval",
                f"审批单 #{current['id']} 窗外批准被拒绝：{win['label']}",
                level="warn", username=username,
                device_id=current["device_id"],
                device_name=current["device_name"],
                ref_type="approval", ref_id=current["id"])
            db.audit(username, "命令批准窗口拒绝",
                     f"审批单 #{current['id']}（{current['device_name']}）"
                     f"不在变更窗口内，批准被拒绝，挂单保留：{win['label']}")
            raise ApprovalError(
                409, f"当前不在变更窗口内，批准已拒绝（审批单保留待审批，"
                     f"未执行）：{win['label']}。请等窗口开启后批准，"
                     "或在审批卡上改期（改窗口时段/清除窗口）。")
        # 批准前按当前实际 vendor 复核完整序列；老单缺接口上下文时
        # 保持 pending 并明确提示补全，绝不盲目执行。
        normalized = normalize_sequence(
            sequence_commands(current["command_sequence"]),
            vendor=device.get("vendor"),
            target_interface=current.get("target_interface") or "",
            target_context=current.get("target_context") or "",
            verification_commands=current.get("verification_commands")
            or [])
        if not normalized.get("ok"):
            db.audit(username, "命令批准拦截",
                     f"审批单 #{current['id']} 批准前复核未通过，未执行："
                     f"{normalized.get('reason')}")
            raise ApprovalError(
                400, f"批准前复核未通过，未执行：{normalized.get('reason')} "
                     f"建议序列："
                     f"{' → '.join(normalized.get('suggested_sequence') or [])}")
        # 快照比对：批准前改 vendor/IP/连接参数不得按旧 risk 执行。
        stored_snapshot = current.get("device_snapshot") or {}
        current_snapshot = _device_snapshot(device)
        if stored_snapshot and stored_snapshot.get("fingerprint") != \
                current_snapshot["fingerprint"]:
            diff = _snapshot_diff(stored_snapshot, current_snapshot)
            raise ApprovalError(
                409, "设备关键字段已变化（" + "、".join(diff)
                + "），与审批时快照不一致，批准已拦截未执行；"
                  "请核查设备后重新提案")
        # 有效风险 = 复核分类 + 回退序列风险，不信存量旧 risk。
        effective_risk = _max_risk_level(
            normalized.get("risk_level") or "medium",
            max_risk(current.get("rollback_sequence") or []),
            current.get("risk_level") or "low")
        current["risk_level"] = effective_risk
        if effective_risk == "high" and not confirm_high_risk:
            high_lines = [
                item.get("command")
                for item in (current["command_sequence"]
                             + (current.get("rollback_sequence") or []))
                if item.get("risk_level") == "high"]
            platform_log.record(
                "approval",
                f"高风险审批 #{current['id']} 等待二次确认："
                f"{'；'.join(str(c) for c in high_lines)}",
                level="warn", username=username,
                device_id=current["device_id"],
                device_name=current["device_name"],
                ref_type="approval", ref_id=current["id"])
            raise ApprovalError(
                428, "高风险命令需二次确认后才能批准执行："
                     + "；".join(str(c) for c in high_lines)
                     + "。请确认已知风险（业务中断/文件删除等）后再次批准。")
        # 保留提案时自动补全标记与视图（审批所见即执行序列）；
        # 验证命令以复核过滤后的结果为执行内容，绝不换回存量原值
        # （存量里混入的非只读校验已被复核剔除）。
        normalized["items"] = deepcopy(current["command_sequence"])
        normalized["rollback_sequence"] = \
            current.get("rollback_sequence") or []
        normalized["rollback_notes"] = current.get("rollback_notes") or []
        # normalized["verification_commands"] 保持复核过滤结果
        row = db.query_one(
            "SELECT sequence_json FROM command_approvals WHERE id=?",
            (current["id"],))
        sequence_payload = db.loads((row or {}).get("sequence_json")
                                    or "{}", {})
        if isinstance(sequence_payload, dict):
            sequence_payload["verification_commands"] = \
                normalized.get("verification_commands") or []
            sequence_payload["risk_level"] = effective_risk
            if not stored_snapshot:
                sequence_payload["device_snapshot"] = current_snapshot
        _cancel_requested_ids.discard(current["id"])
        changed = db.execute_rowcount(
            "UPDATE command_approvals SET status='approved', approver=?,"
            " decided_at=?, sequence_json=? WHERE id=? AND status='pending'",
            (username or "", db.now_iso(), db.dumps(sequence_payload),
             current["id"]))
        if not changed:
            raise ApprovalError(
                409, f"审批单 #{current['id']} 已被他人处理，"
                     "请刷新待审批队列")
    sequence_text = " → ".join(sequence_commands(normalized["items"]))
    db.audit(username, "命令批准",
             f"审批单 #{current['id']}：{current['device_name']} 序列 "
             f"{sequence_text[:800]}（提案人 {current['username']}，"
             f"来源 {current['source']}"
             + ("，高风险已二次确认" if current.get("risk_level") == "high"
                else "") + "）")
    platform_log.record(
        "approval",
        f"审批批准 #{current['id']}（{current['device_name']}，"
        f"{current.get('risk_label') or ''}）：{current['command']}",
        username=username, device_id=current["device_id"],
        device_name=current["device_name"],
        detail={"commands": sequence_commands(normalized["items"]),
                "risk_level": current.get("risk_level"),
                "high_risk_confirmed": bool(
                    current.get("risk_level") == "high" and confirm_high_risk),
                "proposer": current["username"], "source": current["source"]},
        ref_type="approval", ref_id=current["id"])
    execution, output, error = {}, "", ""
    total_lines = len(normalized["items"])
    _set_progress(current["id"], phase="running", current=0,
                  total=total_lines, current_command="",
                  started_at=db.now_iso(),
                  label=f"执行中 0/{total_lines} 行")

    def _progress(current_no, total, command, status):
        _set_progress(
            current["id"], phase="running", current=current_no,
            total=total, current_command=command,
            label=f"执行中 {current_no}/{total} 行：{command}")

    try:
        execution = _execute_sequence_on_device(
            device, normalized, fernet_key, progress_callback=_progress)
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
                     "未自动执行回退。")
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
        execution = {"success": False, "lines": normalized["items"],
                     "stopped_at": None, "verification": [],
                     "rollback_sequence": normalized.get("rollback_sequence") or [],
                     "rollback_notes": normalized.get("rollback_notes") or []}
    # v1.8：序列执行失败后自动生成回退待审批单（绝不自动执行）。
    # 仅当确有变更行已执行、或传输失败导致执行状态未知时生成；
    # 首个变更行生效前就失败则不生成，避免回退误删既有配置。
    rollback_approval_id = None
    if error:
        rollback_items = normalized.get("rollback_sequence") or []
        stopped = next((line for line in execution.get("lines", [])
                        if line.get("status") == "failed"), {})
        executed_change = [
            line for line in execution.get("lines", [])
            if line.get("status") == "executed"
            and line.get("classification") == "change"
            and not line.get("is_navigation")]
        stopped_is_navigation = bool(stopped) and is_pure_navigation(
            stopped.get("command"))
        unknown_state = _is_transport_failure(execution) \
            or execution.get("stopped_at") is None
        if not rollback_items:
            notes = "；".join(normalized.get("rollback_notes") or [])
            execution["rollback_auto_note"] = (
                "无可自动生成的回退序列，未自动建单"
                + (f"：{notes}" if notes else "，请人工确认原配置后提案"))
        elif stopped_is_navigation:
            execution["rollback_auto_note"] = (
                "变更行已执行、仅尾部导航未完成，未自动生成回退单")
        elif not executed_change and not unknown_state:
            execution["rollback_auto_note"] = (
                "失败发生在首个变更行生效前，未自动生成回退单"
                "（避免回退误删既有配置）；如需回退可手动提案")
        else:
            try:
                result = submit_command(
                    current["device_id"],
                    command=rollback_items[0].get("command") or "回退序列",
                    source="manual",
                    context=(f"自动回退：审批单 #{current['id']} 执行失败"
                             f"（停在第 {execution.get('stopped_at')} 行"
                             f"「{stopped.get('command') or ''}」），"
                             "请核对已执行行后审批，勿直接照单执行"),
                    username=username, role="admin", fernet_key=fernet_key,
                    command_sequence=sequence_commands(rollback_items),
                    _rollback_of=current["id"])
                if result.get("kind") == "pending" \
                        and result.get("approval_id"):
                    rollback_approval_id = result["approval_id"]
                    execution["rollback_approval_id"] = rollback_approval_id
                    execution["rollback_auto_note"] = (
                        f"已自动生成回退待审批单 #{rollback_approval_id}"
                        "（未自动执行）")
                    db.audit(username, "命令回退提案",
                             f"审批单 #{current['id']} 执行失败，"
                             f"已自动生成回退待审批单 #{rollback_approval_id}"
                             f"（停在第 {execution.get('stopped_at')} 行）")
                else:
                    execution["rollback_auto_note"] = (
                        "自动回退单生成未成功"
                        f"（{result.get('kind')}）：{result.get('reason') or ''}")
            except Exception as exc:  # noqa: BLE001 - 建单失败不掩盖原失败
                execution["rollback_auto_note"] = \
                    f"自动回退单生成失败：{exc}，请手动提案回退"
        error = error + " " + execution.get("rollback_auto_note", "") + "。"
    summary = build_execution_summary(
        current["id"], current["device_name"], execution, error)
    # v2.2 目标达成判定：以校验证据为准，未达成自动诊断并生成修正
    # 提案（仍走审批、绝不自动重发变更；修正单本身不再连环生成）
    goal = adaptive.scope_goal_to_sequence(
        (current.get("sequence") or {}).get("goal") or {},
        normalized["items"],
        target_interface=current.get("target_interface") or "")
    goal_result = adaptive.evaluate_goal(
        goal, execution.get("verification") or [],
        bool(execution.get("success")) and not error)
    execution["goal_result"] = goal_result
    summary["goal"] = goal_result
    if goal.get("criteria"):
        summary["headline"] += f"；{goal_result['label']}"
        if goal_result["diagnosis"]:
            summary["detail"] = (summary.get("detail") or "") + goal_result["diagnosis"]
        platform_log.record(
            "agent",
            f"目标判定 #{current['id']}（{current['device_name']}）："
            f"{goal_result['label']}"
            + (f"；{goal_result['diagnosis']}" if goal_result["diagnosis"] else ""),
            level="warn" if goal_result.get("status") == "not_achieved"
            else "info",
            username=username, device_id=current["device_id"],
            device_name=current["device_name"],
            detail={"goal": goal, "goal_result": goal_result},
            ref_type="approval", ref_id=current["id"])
        if goal_result.get("status") == "not_achieved" \
                and execution.get("success") \
                and not (current.get("sequence") or {}).get("is_correction"):
            try:
                correction_commands = []
                for criterion in goal["criteria"]:
                    if criterion.get("type") in (
                            "vlan_interface_count", "vlan_exists"):
                        correction_commands += [
                            "system-view", f"vlan {criterion['vlan']}", "quit"]
                correction_commands += sequence_commands(normalized["items"])
                correction = submit_command(
                    current["device_id"], source="agent",
                    context=("目标未达成自动修正提案（原单 "
                             f"#{current['id']}）：{goal_result['diagnosis']}"),
                    username=username, role="admin", fernet_key=fernet_key,
                    command_sequence=correction_commands,
                    verification_commands=normalized.get(
                        "verification_commands") or [],
                    goal=goal, _is_correction=True)
                if correction.get("kind") == "pending":
                    execution["correction_approval_id"] = correction["approval_id"]
                    summary["headline"] += (
                        f"；已生成修正提案 #{correction['approval_id']} 待审批")
            except Exception as exc:  # noqa: BLE001 - 修正建单失败不掩盖原结果
                execution["correction_error"] = str(exc)
    # 经验沉淀 + 状态缓存失效：变更后旧只读缓存不可再用
    try:
        device_row = _device_or_404(current["device_id"])
        adaptive.invalidate_device(current["device_id"])
        adaptive.record_experience(
            device_row, current["command"],
            "success" if not error else "failure",
            category="" if not error else "change_execution",
            detail=summary["headline"][:300], source="approval")
    except Exception:  # noqa: BLE001
        pass
    cancel_requested = current["id"] in _cancel_requested_ids
    _cancel_requested_ids.discard(current["id"])
    if cancel_requested:
        executed_lines = execution.get("executed_lines") or [
            line.get("index") for line in execution.get("lines", [])
            if line.get("status") == "executed"]
        execution["cancel_requested"] = True
        execution["cancel_note"] = (
            f"执行中收到取消请求；已执行行 {executed_lines} 已生效，"
            + ("序列未完成，已停步标注，可生成回退提案"
               if error else
               "取消到达时序列已执行完成、未能停步，如需撤销"
               "可生成回退提案"))
        summary["headline"] += "；" + execution["cancel_note"]
        summary["cancel_requested"] = True
    execution["summary"] = summary
    status = ("cancelled" if error and cancel_requested
              else "failed" if error else "executed")
    # v1.9.1 配置漂移时序：确有变更行已执行（成功或部分成功）时，
    # 立即备份变更后配置并更新漂移基线，下次备份不误报平台外变更。
    # 备份失败不影响审批结果（72h 内审批记录兜底解释，见
    # config_drift._recent_platform_change）。
    # 注意 is_navigation 含 vlan/interface 等进视图的真实变更行，
    # 只能排除纯导航命令（进/出视图本身不改配置）
    _pure_nav = {"system-view", "sys", "configure terminal", "conf t",
                 "configure", "quit", "exit", "return", "end", "enable"}
    executed_change = [
        line for line in execution.get("lines", [])
        if line.get("status") == "executed"
        and line.get("classification") == "change"
        and str(line.get("command") or "").strip().lower() not in _pure_nav]
    if executed_change:
        try:
            from . import inspection as _inspection
            backup = _inspection.backup_one(
                current["device_id"], fernet_key, username,
                source="approval_after", platform_change=True)
            execution["baseline_backup_id"] = backup.get("backup_id")
        except Exception as exc:  # noqa: BLE001
            execution["baseline_backup_error"] = str(exc)
            platform_log.record(
                "config",
                f"审批执行后基线备份失败（{current['device_name']}）：{exc}",
                level="warn", username=username,
                device_id=current["device_id"],
                device_name=current["device_name"],
                ref_type="approval", ref_id=current["id"])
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
    platform_log.record(
        "error" if error else "command",
        f"审批执行{'失败' if error else '完成'} #{current['id']}"
        f"（{current['device_name']}）：{current['command']}"
        + (f"；{error[:300]}" if error else ""),
        level="error" if error else "info", username=username,
        device_id=current["device_id"], device_name=current["device_name"],
        detail={"commands": sequence_commands(normalized["items"]),
                "executed_lines": execution.get("executed_lines"),
                "skipped_lines": execution.get("skipped_lines"),
                "stopped_at": execution.get("stopped_at"),
                "error": error[:1000]},
        ref_type="approval", ref_id=current["id"],
        duration_ms=int((time.monotonic() - started) * 1000))
    _clear_progress(current["id"])
    approval = get_approval(current["id"])
    verification_warning = any(
        check.get("status") == "warning"
        for check in execution.get("verification") or [])
    reason = error or ("已批准并执行，校验有警告请复核" if verification_warning
                       else "已批准并按序列执行")
    return {"kind": status,
            "classification": approval["classification"],
            "risk_level": approval.get("risk_level"),
            "risk_label": approval.get("risk_label"),
            "approval_id": approval["id"], "approval": approval,
            "command_sequence": approval["command_sequence"],
            "execution": approval["execution"],
            "rollback_sequence": approval["rollback_sequence"],
            "rollback_notes": approval["rollback_notes"],
            "rollback_approval_id": approval.get("rollback_approval_id"),
            "output": approval["output"], "reason": reason,
            "execution_summary": summary}


def reject(approval_id, username="", reason="") -> dict:
    """拒绝 pending 单。仅管理员（main 层兜底）；非 pending 抛 409。"""
    with _claim_lock:
        expire_stale()
        current = get_approval(approval_id)
        if current["status"] != "pending":
            raise ApprovalError(
                409, f"审批单 #{current['id']} 当前状态为 "
                     f"{current['status']}，不能拒绝（仅 pending 可拒绝）")
        changed = db.execute_rowcount(
            "UPDATE command_approvals SET status='rejected', approver=?,"
            " decided_at=?, reject_reason=? WHERE id=? AND status='pending'",
            (username or "", db.now_iso(), (reason or "")[:1000],
             current["id"]))
        if not changed:
            raise ApprovalError(
                409, f"审批单 #{current['id']} 已被他人处理，"
                     "请刷新待审批队列")
    db.audit(username, "命令拒绝",
             f"审批单 #{current['id']}：{current['device_name']} "
             f"{current['command']}（提案人 {current['username']}）"
             + (f"；理由：{reason[:200]}" if reason else ""))
    platform_log.record(
        "approval",
        f"审批拒绝 #{current['id']}（{current['device_name']}）："
        f"{current['command']}" + (f"；{reason[:200]}" if reason else ""),
        level="warn", username=username, device_id=current["device_id"],
        device_name=current["device_name"],
        ref_type="approval", ref_id=current["id"])
    approval = get_approval(current["id"])
    return {"kind": "rejected", "classification": approval["classification"],
            "approval_id": approval["id"], "approval": approval,
            "output": "", "reason": (reason or "管理员已拒绝该变更序列")}


def cancel(approval_id, username="") -> dict:
    """取消状态机：pending 真取消后不可批准执行；approved（执行中）
    记录取消请求，序列结束后如实标注已生效行并可生成回退（传输层
    当前行不可中断，不假装已停）；终态取消明确 409 报错。"""
    with _claim_lock:
        expire_stale()
        current = get_approval(approval_id)
        status = current["status"]
        if status in ("executed", "failed", "rejected", "expired",
                      "cancelled"):
            raise ApprovalError(
                409, f"审批单 #{current['id']} 状态为 {status}（终态），"
                     "不可取消；如需撤销已生效变更请生成回退提案")
        if status == "approved":
            _cancel_requested_ids.add(current["id"])
            db.audit(username, "命令取消请求",
                     f"审批单 #{current['id']} 执行中收到取消请求")
            return {"ok": True, "kind": "cancel_requested",
                    "approval_id": current["id"], "status": "approved",
                    "cancel_requested": True,
                    "reason": "已记录取消请求：当前序列无法中途中断，"
                              "结束后将如实标注已生效行，"
                              "可生成回退提案"}
        if status != "pending":
            raise ApprovalError(
                409, f"审批单 #{current['id']} 状态为 {status}，不可取消")
        changed = db.execute_rowcount(
            "UPDATE command_approvals SET status='cancelled', approver=?,"
            " decided_at=? WHERE id=? AND status='pending'",
            (username or "", db.now_iso(), current["id"]))
        if not changed:
            raise ApprovalError(
                409, f"审批单 #{current['id']} 已被他人处理，"
                     "请刷新待审批队列")
    db.audit(username, "命令取消",
             f"审批单 #{current['id']}：{current['device_name']} "
             f"{current['command']}（未执行）")
    platform_log.record(
        "approval",
        f"审批取消 #{current['id']}（{current['device_name']}，未执行）："
        f"{current['command']}",
        level="warn", username=username, device_id=current["device_id"],
        device_name=current["device_name"],
        ref_type="approval", ref_id=current["id"])
    approval = get_approval(current["id"])
    return {"ok": True, "kind": "cancelled",
            "approval_id": approval["id"], "status": "cancelled",
            "approval": approval, "output": "",
            "reason": "已取消，未执行；不可再批准"}


def propose_rollback(approval_id, username="", role="readonly",
                     fernet_key=None) -> dict:
    """把已执行/失败/取消审批的回退序列生成新的 pending 审批，
    绝不直接执行。状态门禁：未终结/未执行原单不得生成；已回退
    （回退单已执行）不得再次生成；并发靠锁串行查唯一性→建单。"""
    if role != "admin":
        raise ApprovalError(403, "只读账号无权提交回退提案")
    with _rollback_lock:
        current = get_approval(approval_id)
        if current["status"] not in ("executed", "failed", "cancelled"):
            raise ApprovalError(
                409, f"审批单 #{current['id']} 状态为 "
                     f"{current['status']}，只有已执行/失败/取消的单"
                     "可生成回退提案（未终结/未执行不得回退）")
        rollback = current.get("rollback_sequence") or []
        if not rollback:
            notes = "；".join(current.get("rollback_notes") or [])
            raise ApprovalError(
                400, "该审批单没有可自动生成的回退序列"
                     + (f"：{notes}" if notes
                        else "，请人工确认原配置后提案。"))
        # 唯一性：自动回退单（execution.rollback_approval_id）与
        # 手动回退单（sequence.rollback_of / context 前缀）都查；
        # 已执行的回退单意味着原单已回退，拒绝再次生成。
        candidates = set()
        if current.get("rollback_approval_id"):
            candidates.add(current["rollback_approval_id"])
        for row in db.query(
                "SELECT id, context, sequence_json, status"
                " FROM command_approvals"):
            sequence = db.loads(row.get("sequence_json") or "{}", {})
            if isinstance(sequence, dict) and \
                    sequence.get("rollback_of") == current["id"]:
                candidates.add(row["id"])
            elif (row.get("context") or "").startswith(
                    (f"回退审批单 #{current['id']}：",
                     f"自动回退：审批单 #{current['id']} ")):
                candidates.add(row["id"])
        for candidate_id in sorted(candidates):
            row = db.query_one(
                "SELECT status FROM command_approvals WHERE id=?",
                (candidate_id,))
            if row and row["status"] == "executed":
                raise ApprovalError(
                    409, f"审批单 #{current['id']} 已由回退单 "
                         f"#{candidate_id} 回退完成，拒绝再次生成"
                         "回退提案（防误删既有配置）")
            if row and row["status"] in ("pending", "approved"):
                raise ApprovalError(
                    409, f"审批单 #{current['id']} 已有未终结回退单 "
                         f"#{candidate_id}（{row['status']}），"
                         "拒绝重复生成；请先处理已有回退单")
        result = submit_command(
            current["device_id"],
            command=rollback[0].get("command") or "回退序列",
            source="manual",
            context=f"回退审批单 #{current['id']}：{current['command']}",
            username=username, role=role, fernet_key=fernet_key,
            command_sequence=sequence_commands(rollback),
            _rollback_of=current["id"])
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
    channel = via = None
    baseline = None
    if latest:
        data = db.loads(latest["data_json"], {})
        anomalies = db.loads(latest["anomalies_json"], [])
        cpu = data.get("cpu_percent")
        memory = data.get("memory_percent")
        anomaly_count = len(anomalies)
        channel = data.get("channel")
        via = data.get("via")
        baseline = data.get("baseline")
        latest_inspection = {
            "inspection_id": latest["inspection_id"],
            "started_at": latest.get("inspection_started_at") or "",
            "status": latest["status"],
            "cpu_percent": cpu,
            "memory_percent": memory,
            "anomaly_count": anomaly_count,
            "anomalies": anomalies,
            "channel": channel,
            "via": via,
            "baseline": baseline,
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
        # v1.8：SNMP 配置状态、最近巡检通道、串口占用（工作台可见）
        "snmp": {
            "configured": (device.get("snmp_version") or "") in ("v2c", "v3"),
            "version": device.get("snmp_version") or "",
            "port": device.get("snmp_port") or 161,
        },
        "channel": channel,
        "via": via,
        "baseline": baseline,
        # v1.9.1：配置漂移标识（未处理漂移 + 最近事件 + 基线）
        "config_drift": _drift_status(device["id"]),
        # v1.9：最近拓扑变化事件（信息级，工作台可见）
        "topology_events": db.query(
            "SELECT id, ts, title, detail, status FROM alerts"
            " WHERE device_id=? AND source='topology'"
            " ORDER BY id DESC LIMIT 3", (device["id"],)),
        "serial_occupancy": _serial_occupancy(device),
    }


def _serial_occupancy(device: dict):
    if (device.get("connection_type") or "ssh") != "console" \
            and device.get("mock_key") != "mock_console_huawei":
        return None
    try:
        from . import console_service
        occupancy = console_service.port_occupancy(device)
        return {"occupied": occupancy["occupied"],
                "occupant": occupancy["occupant"]}
    except Exception:  # noqa: BLE001
        return {"occupied": False, "occupant": None}


def _drift_status(device_id):
    try:
        from . import config_drift
        return config_drift.drift_status(device_id)
    except Exception:  # noqa: BLE001 - 漂移状态失败不拖垮工作台状态
        return {"active": False, "alert_status": "", "last_event": None,
                "baseline": None}


# ------------------------------------------------------------------ dry-run 预演

def dry_run(approval_id, username="") -> dict:
    """审批单批准前预演（升级方案 3.2）：命令序列在同厂商 Mock
    transport（隔离状态，不碰演示设备与真机）上逐行跑，逐行返回
    预期结果与可疑语法标注。

    - 视图校验（顺序/上下文问题）与语法判定（mock_syntax）分开呈现；
    - 未知命令标「模拟未覆盖」，不假装通过；
    - 不改变审批单状态、不执行真机，结果写平台日志。
    仅 pending 单可预演（批准前），否则抛 409。
    """
    started = time.monotonic()
    expire_stale()
    current = get_approval(approval_id)
    if current["status"] != "pending":
        raise ApprovalError(
            409, f"审批单 #{current['id']} 当前状态为 {current['status']}，"
                 "预演仅用于批准前的 pending 单")
    device = db.query_one("SELECT * FROM devices WHERE id=?",
                          (current["device_id"],))
    if not device:
        raise ApprovalError(404, "设备已从台账删除，无法预演该审批单")
    vendor = device.get("vendor") or "unknown"
    from .devices.mock_data import MOCK_KEY_BY_VENDOR
    from .devices.mock_syntax import judge_command
    from .devices.templates import VENDORS
    from .devices.transport import MockTransport

    # 视图校验：复核完整序列（与批准前复核同一口径）
    normalized = normalize_sequence(
        sequence_commands(current["command_sequence"]), vendor=vendor,
        target_interface=current.get("target_interface") or "",
        target_context=current.get("target_context") or "",
        verification_commands=current.get("verification_commands") or [])
    view_issues = []
    if not normalized.get("ok"):
        view_issues.append(normalized.get("reason") or "序列视图校验未通过")
    view_warnings = list(current.get("warnings") or []) + \
        list(normalized.get("warnings") or [])

    # 同厂商 Mock transport（隔离状态副本，预演不改变演示设备配置）
    mock_key = MOCK_KEY_BY_VENDOR.get(vendor, "mock_huawei_core")
    mock_device = {"id": device["id"], "name": device["name"],
                   "vendor": vendor if vendor in MOCK_KEY_BY_VENDOR
                   else "huawei",
                   "mock_key": mock_key, "is_mock": 1,
                   "connection_type": "ssh"}
    transport = MockTransport(mock_device)
    transport.state = {"config": transport.data["configs"][0],
                       "config_calls": 0, "deployed": True}
    lines = []
    counts = {"ok": 0, "suspicious": 0, "unknown": 0}
    try:
        for item in current["command_sequence"]:
            command = str(item.get("command") or "")
            judgement = judge_command(vendor, command)
            counts[judgement["verdict"]] += 1
            expected = ""
            if judgement["verdict"] == "ok":
                try:
                    if item.get("classification") == "readonly":
                        output = transport.run_command(command)
                        expected = (output or "")[:500] or "模拟无回显"
                    elif item.get("is_navigation"):
                        expected = (f"模拟进入{item.get('view_label') or '目标视图'}"
                                    "，无报错回显")
                    else:
                        transport.send_config([command])
                        expected = "模拟接受该配置行，无报错回显"
                except Exception as exc:  # noqa: BLE001
                    expected = f"模拟执行异常：{exc}"
            elif judgement["verdict"] == "suspicious":
                expected = "预期真机报错（语法可疑），未在模拟上执行该行"
            else:
                expected = "模拟未覆盖，未执行该行，真机结果未知"
            lines.append({
                "index": item.get("index"),
                "command": command,
                "view_label": item.get("view_label") or "",
                "classification": item.get("classification") or "",
                "risk_level": item.get("risk_level") or "",
                "auto_completed": bool(item.get("auto_completed")),
                "verdict": judgement["verdict"],
                "verdict_label": judgement["label"],
                "reason": judgement["reason"],
                "expected_output": expected,
            })
    finally:
        transport.close()
    result = {
        "approval_id": current["id"],
        "device_id": device["id"],
        "device_name": device["name"],
        "vendor": vendor,
        "vendor_label": VENDORS.get(vendor, {}).get("label", vendor),
        "status": current["status"],
        "disclaimer": "预演基于模拟（同厂商 Mock），真机可能不同："
                      "模拟通过不保证真机通过，模拟未覆盖行请人工核对。",
        "summary": {"total": len(lines), **counts,
                    "view_issue_count": len(view_issues)},
        "view_validation": {"ok": not view_issues, "issues": view_issues,
                            "warnings": view_warnings},
        "lines": lines,
        "generated_at": db.now_iso(),
    }
    platform_log.record(
        "approval",
        f"审批预演 #{current['id']}（{device['name']}）：{len(lines)} 行，"
        f"模拟通过 {counts['ok']} / 可疑 {counts['suspicious']} / "
        f"未覆盖 {counts['unknown']}，视图问题 {len(view_issues)}",
        level="warn" if counts["suspicious"] or view_issues else "info",
        username=username, device_id=device["id"],
        device_name=device["name"],
        detail={"summary": result["summary"],
                "suspicious": [{"index": ln["index"],
                                "command": ln["command"],
                                "reason": ln["reason"]}
                               for ln in lines
                               if ln["verdict"] == "suspicious"],
                "unknown": [ln["command"] for ln in lines
                            if ln["verdict"] == "unknown"],
                "view_issues": view_issues},
        ref_type="approval", ref_id=current["id"],
        duration_ms=int((time.monotonic() - started) * 1000))
    return result


# ------------------------------------------------------------------ 变更窗口

def set_change_window(approval_id, window_start="", window_end="",
                      username="", clear=False) -> dict:
    """审批卡上设置/改期/清除变更窗口（仅 pending 单，管理员由 main 兜底）。

    改期重置 window_set_at 与提醒标记：错过判定与到点提醒按新窗口重算。
    清除窗口后恢复普通 pending 过期口径（expires_at 从现在起算）。
    """
    with _claim_lock:
        expire_stale()
        current = get_approval(approval_id)
        if current["status"] != "pending":
            raise ApprovalError(
                409, f"审批单 #{current['id']} 当前状态为 {current['status']}，"
                     "只能给待审批单设置变更窗口")
        if clear:
            window_start = window_end = ""
        try:
            window_start, window_end = change_window.validate_window(
                window_start, window_end)
        except ValueError as e:
            raise ApprovalError(400, str(e)) from e
        info = change_window.window_state(window_start, window_end, db.now_iso())
        expires_at = (info["next_window_end"] if window_start
                      else _ts_after(_expire_minutes()))
        changed = db.execute_rowcount(
            "UPDATE command_approvals SET window_start=?, window_end=?,"
            " window_set_at=?, window_reminded_for='', expires_at=?"
            " WHERE id=? AND status='pending'",
            (window_start, window_end, db.now_iso() if window_start else "",
             expires_at, current["id"]))
        if not changed:
            raise ApprovalError(409, f"审批单 #{current['id']} 已被他人处理，"
                                     "请刷新待审批队列")
    action = "清除变更窗口" if not window_start else "设置变更窗口"
    db.audit(username, action,
             f"审批单 #{current['id']}（{current['device_name']}）："
             f"{info['label']}")
    platform_log.record(
        "approval", f"{action} #{current['id']}"
        f"（{current['device_name']}）：{info['label']}",
        username=username, device_id=current["device_id"],
        device_name=current["device_name"],
        ref_type="approval", ref_id=current["id"])
    approval = get_approval(current["id"])
    return {"kind": "window_updated", "approval_id": approval["id"],
            "approval": approval, "change_window": approval["change_window"],
            "reason": info["label"]}


def check_window_reminders(now=None, fernet_key=None) -> dict:
    """窗口到点提醒（scheduler 每轮调用）：窗口开启时对挂单提醒一次。

    口径（不轰炸）：每单每窗只提醒一次（window_reminded_for 去重）；
    平台日志逐单留痕、工作台审批卡状态变「窗口已开启」；外部通知
    仅当告警通知已启用且未被最低级别/静默时段抑制时，按现有告警
    渠道发一条汇总（不逐单发）。窗口过期未执行（missed）同样每
    周期记一次日志，挂单保留提示改期，不自动执行、不自动删除。
    """
    now = now or datetime.now()
    rows = db.query(
        "SELECT * FROM command_approvals WHERE status='pending'"
        " AND COALESCE(window_start, '') != '' ORDER BY id")
    opened, missed = [], []
    for row in rows:
        info = change_window.window_state(
            row.get("window_start") or "", row.get("window_end") or "",
            row.get("window_set_at") or "", now=now)
        if info["state"] == "open":
            marker = info["current_window_start"]
            if row.get("window_reminded_for") == marker:
                continue
            db.execute(
                "UPDATE command_approvals SET window_reminded_for=?"
                " WHERE id=? AND status='pending'", (marker, row["id"]))
            platform_log.record(
                "approval",
                f"变更窗口已开启，审批单 #{row['id']}"
                f"（{row.get('device_name') or ''}）可批准执行："
                f"{info['label']}；命令：{row['command']}",
                level="warn", device_id=row["device_id"],
                device_name=row.get("device_name") or "",
                ref_type="approval", ref_id=row["id"])
            opened.append(row["id"])
        elif info["state"] == "missed":
            marker = f"missed:{info['next_window_start']}"
            if row.get("window_reminded_for") == marker:
                continue
            db.execute(
                "UPDATE command_approvals SET window_reminded_for=?"
                " WHERE id=? AND status='pending'", (marker, row["id"]))
            platform_log.record(
                "approval",
                f"审批单 #{row['id']}（{row.get('device_name') or ''}）"
                f"已错过变更窗口，保留挂单未自动执行：{info['label']}",
                level="warn", device_id=row["device_id"],
                device_name=row.get("device_name") or "",
                ref_type="approval", ref_id=row["id"])
            missed.append(row["id"])
    notified = False
    if opened:
        try:
            from . import alerts
            if not alerts._notify_suppress_reason("warn"):
                ids = "、".join(f"#{i}" for i in opened)
                results = alerts._notify(
                    "warn", "变更窗口", f"变更窗口已开启：{len(opened)} 单待批准",
                    f"审批单 {ids} 的变更窗口已开启，可在智能运维工作台"
                    "批准执行；窗口关闭后批准将被拒绝，挂单保留可改期。",
                    "", "system", fernet_key=fernet_key,
                    subject=f"【天枢变更窗口】{len(opened)} 单窗口已开启待批准",
                    text=(f"变更窗口已开启：审批单 {ids} 可批准执行。\n"
                          "请到智能运维工作台待审批队列处理；"
                          "本提醒每窗只发一次。"))
                notified = any(r.get("ok") for r in results)
        except Exception:  # noqa: BLE001 - 通知失败不影响提醒留痕
            notified = False
    return {"opened": opened, "missed": missed, "notified": notified}
