"""跨目标分阶段审批事务（v3.0）。

审批单位从单设备命令序列升级为多阶段事务：每阶段标明目标
（设备/主机/集群）、动作序列、预期结果、验证方式、风险等级。
支持整单批准与逐阶段批准；执行实时进度（阶段+行级）；阶段验证
不过即停、事实落库供模型重新提案；完成汇总如实判定；回退按阶段
生成新提案，绝不直接执行回退。

安全分级与单设备审批同一口径：
- 只读动作不进事务（直接执行通道）；
- 变更走审批；高风险（改 fabric 桥/MTU/PFC、重启/停服务、删模型/
  镜像、改 IP）批准时二次确认；
- 灾难级硬拦截且可见（返回 blocked 与原因，不建单）；
- 占位参数【待填:…】可建单，批准时拦截，字面量绝不下发。
"""
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from . import db, platform_log, targets
from .command_policy import classify_command_detail, normalize_sequence
from .crypto import decrypt_text
from .devices.transport import make_transport
from .host_transport import classify_host_command, run_host_command

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RISK_LABELS = {"low": "低风险", "medium": "中风险", "high": "高风险",
               "critical": "灾难级"}
ACTION_KINDS = ("device_sequence", "host_command", "file_transfer",
                "service_health", "service_benchmark", "http_check", "wait")
EXPIRE_MINUTES = 24 * 60

_progress_lock = threading.Lock()
_progress: dict[int, dict] = {}


class TransactionError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _set_progress(txn_id, **fields):
    with _progress_lock:
        current = _progress.get(int(txn_id), {})
        current.update(fields)
        _progress[int(txn_id)] = current
    try:
        db.execute("UPDATE approval_transactions SET progress_json=?"
                   " WHERE id=?", (db.dumps(current), txn_id))
    except Exception:  # noqa: BLE001
        pass


def get_progress(txn_id) -> dict:
    with _progress_lock:
        if int(txn_id) in _progress:
            return dict(_progress[int(txn_id)])
    row = db.query_one("SELECT progress_json FROM approval_transactions"
                       " WHERE id=?", (txn_id,))
    return db.loads(row["progress_json"], {}) if row else {}


def _expire_at() -> str:
    return (datetime.now(timezone.utc).astimezone()
            + timedelta(minutes=EXPIRE_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------ 阶段校验分级
def _classify_action(action: dict, stage_target_type: str,
                     stage_target_id) -> dict:
    """单个动作分级：返回 {classification, risk, reason, blocked}。"""
    kind = action.get("kind") or "host_command"
    if kind == "device_sequence":
        commands = action.get("commands") or (
            [action["command"]] if action.get("command") else [])
        worst = {"classification": "readonly", "risk": "low", "reason": ""}
        for command in commands:
            detail = classify_command_detail(command, action.get("vendor"))
            risk = detail.get("risk_level") or "medium"
            if detail.get("classification") == "dangerous":
                return {"classification": "dangerous", "risk": "critical",
                        "reason": detail.get("reason") or command,
                        "blocked": command}
            if detail.get("classification") == "change" and (
                    worst["classification"] != "change"
                    or RISK_ORDER[risk] > RISK_ORDER[worst["risk"]]):
                worst = {"classification": "change", "risk": risk,
                         "reason": detail.get("reason") or ""}
        return worst
    if kind == "host_command":
        result = classify_host_command(action.get("command") or "")
        return {"classification": result["classification"],
                "risk": result["risk"], "reason": result.get("reason", ""),
                "blocked": (action.get("command")
                            if result["classification"] == "dangerous"
                            else "")}
    if kind == "file_transfer":
        return {"classification": "change", "risk": "medium",
                "reason": "跨节点文件分发"}
    if kind in ("service_health", "service_benchmark", "http_check", "wait"):
        return {"classification": "readonly", "risk": "low",
                "reason": "只读检查"}
    return {"classification": "change", "risk": "medium",
            "reason": f"未知动作类型 {kind}，保守按变更"}


def _normalize_stages(stages: list[dict]) -> tuple[list[dict], dict]:
    """校验并分级阶段；返回 (stages, summary)。灾难级抛 TransactionError
    带 blocked 信息由调用方转成可见拦截结果。"""
    if not stages:
        raise TransactionError(400, "事务至少需要一个阶段")
    normalized = []
    overall_risk = "low"
    has_change = False
    placeholders = []
    for idx, stage in enumerate(stages, start=1):
        target_type = stage.get("target_type") or "host"
        target_id = stage.get("target_id")
        if target_type not in ("device", "host", "cluster"):
            raise TransactionError(400, f"阶段 {idx} 目标类型不支持："
                                        f"{target_type}")
        resolved = targets.resolve_target(target_type, target_id)
        actions = stage.get("actions") or []
        if not actions:
            raise TransactionError(400, f"阶段 {idx} 没有动作")
        stage_risk = "low"
        norm_actions = []
        for action in actions:
            action = dict(action)
            kind = action.get("kind") or (
                "device_sequence" if target_type == "device"
                else "host_command")
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(400, f"阶段 {idx} 动作类型不支持：{kind}")
            if kind == "device_sequence" and target_type == "device":
                action.setdefault("vendor",
                                  resolved["row"].get("vendor"))
            grading = _classify_action(action, target_type, target_id)
            if grading["classification"] == "dangerous":
                raise TransactionError(
                    422, f"灾难级动作已拦截（阶段 {idx}「{stage.get('title', '')}」"
                         f"）：{grading['reason']}。平台无审批通道，"
                         "请改走人工处理或调整方案。")
            if grading["classification"] == "change":
                has_change = True
            if RISK_ORDER[grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = grading["risk"]
            action["classification"] = grading["classification"]
            action["risk"] = grading["risk"]
            action["risk_reason"] = grading.get("reason", "")
            action.setdefault("status", "pending")
            text = " ".join(str(action.get(k) or "") for k in
                            ("command", "source_path", "dest_path"))
            commands_text = " ".join(action.get("commands") or [])
            for m in re.finditer(r"【待填:([^】]+)】", text + commands_text):
                placeholders.append(m.group(1))
            norm_actions.append(action)
        verification = stage.get("verification")
        if verification:
            verification = dict(verification)
            verification.setdefault("kind", "host_command"
                                    if target_type == "host"
                                    else "device_sequence")
            v_grading = _classify_action(
                {**verification,
                 "commands": verification.get("commands") or
                 ([verification["command"]]
                  if verification.get("command") else [])},
                target_type, target_id)
            if v_grading["classification"] != "readonly":
                raise TransactionError(
                    400, f"阶段 {idx} 验证动作必须是只读"
                         f"（{v_grading.get('reason', '')}）")
            verification["status"] = "pending"
        if RISK_ORDER[stage_risk] > RISK_ORDER[overall_risk]:
            overall_risk = stage_risk
        normalized.append({
            "index": idx,
            "title": str(stage.get("title") or f"阶段 {idx}"),
            "target_type": target_type, "target_id": target_id,
            "target_name": resolved["name"],
            "actions": norm_actions,
            "verification": verification,
            "risk": stage_risk, "risk_label": RISK_LABELS[stage_risk],
            "status": "pending", "output": "", "error": "",
            "rollback_actions": stage.get("rollback_actions") or [],
        })
    return normalized, {"risk_level": overall_risk,
                        "has_change": has_change,
                        "placeholders": placeholders}


def _public(row: dict) -> dict:
    stages = db.loads(row.get("stages_json") or "[]", [])
    progress = get_progress(row["id"]) or db.loads(
        row.get("progress_json") or "{}", {})
    return {
        "id": row["id"], "title": row.get("title") or "",
        "goal": row.get("goal") or "", "cluster_id": row.get("cluster_id"),
        "source": row.get("source") or "agent",
        "username": row.get("username") or "",
        "status": row.get("status") or "pending",
        "risk_level": row.get("risk_level") or "medium",
        "risk_label": RISK_LABELS.get(row.get("risk_level") or "medium", ""),
        "stages": stages, "progress": progress,
        "summary": db.loads(row.get("summary_json") or "{}", {}),
        "approver": row.get("approver") or "",
        "decided_at": row.get("decided_at") or "",
        "reject_reason": row.get("reject_reason") or "",
        "rollback_of": row.get("rollback_of"),
        "created_at": row.get("created_at") or "",
        "expires_at": row.get("expires_at") or "",
        "executed_at": row.get("executed_at") or "",
    }


def get_transaction(txn_id) -> dict:
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    _expire_if_stale(row)
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    return _public(row)


def list_transactions(status=None, cluster_id=None, limit=100) -> dict:
    sql = "SELECT * FROM approval_transactions WHERE 1=1"
    params: list = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if cluster_id:
        sql += " AND cluster_id=?"
        params.append(cluster_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    rows = db.query(sql, params)
    for row in rows:
        _expire_if_stale(row)
    return {"transactions": [_public(r) for r in rows]}


def _expire_if_stale(row: dict) -> None:
    if row.get("status") in ("pending", "partial") and row.get("expires_at"):
        if row["expires_at"] < db.now_iso():
            db.execute("UPDATE approval_transactions SET status='expired'"
                       " WHERE id=? AND status IN ('pending','partial')",
                       (row["id"],))
            row["status"] = "expired"


def create_transaction(payload: dict, username="", role="readonly",
                       source="agent", rollback_of=None) -> dict:
    """建跨目标事务单。灾难级返回 kind=blocked 可见拦截，不建单。"""
    title = str(payload.get("title") or "").strip() or "跨目标变更事务"
    try:
        stages, summary = _normalize_stages(payload.get("stages") or [])
    except TransactionError as e:
        if e.status == 422:
            platform_log.record("approval", f"事务拦截：{e.detail}",
                                level="warn", username=username,
                                detail={"title": title})
            return {"kind": "blocked", "ok": False, "transaction_id": None,
                    "reason": e.detail,
                    "message": f"已拦截，未提交审批：{e.detail}"}
        raise
    if summary["has_change"] and role != "admin":
        raise TransactionError(403, "只读账号无权提交变更事务提案，"
                                    "请使用管理员账号")
    txn_id = db.execute(
        "INSERT INTO approval_transactions(title, goal, cluster_id, source,"
        " username, status, risk_level, stages_json, progress_json,"
        " summary_json, rollback_of, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, '{}', '{}', ?, ?, ?)",
        (title, str(payload.get("goal") or ""),
         payload.get("cluster_id") or None, source, username,
         summary["risk_level"], db.dumps(stages), rollback_of,
         db.now_iso(), _expire_at()))
    db.audit(username, "提交跨目标事务",
             f"#{txn_id} {title}（{len(stages)} 阶段，"
             f"{RISK_LABELS[summary['risk_level']]}）")
    platform_log.record(
        "approval", f"跨目标事务待审批 #{txn_id}：{title}",
        username=username, ref_type="transaction", ref_id=txn_id,
        detail={"stages": len(stages), "risk": summary["risk_level"],
                "placeholders": summary["placeholders"]})
    txn = get_transaction(txn_id)
    return {"kind": "pending", "ok": True, "transaction_id": txn_id,
            "transaction": txn, "placeholders": summary["placeholders"],
            "message": (f"已提交跨目标审批事务 #{txn_id}（{len(stages)} 阶段，"
                        f"{RISK_LABELS[summary['risk_level']]}），"
                        "批准前不会执行。")}


# ------------------------------------------------------------ 动作执行
def _device_password(row: dict, fernet_key) -> str:
    if row.get("password_enc") and fernet_key:
        try:
            return decrypt_text(fernet_key, row["password_enc"]) or ""
        except Exception:  # noqa: BLE001
            return ""
    return ""


def _execute_device_sequence(device_row: dict, commands: list[str],
                             fernet_key, progress_callback=None) -> dict:
    normalized = normalize_sequence(commands,
                                    vendor=device_row.get("vendor"))
    if not normalized.get("ok"):
        return {"success": False,
                "error": normalized.get("reason") or "序列校验未通过",
                "output": ""}
    items = normalized.get("items") or []
    with make_transport(device_row,
                        _device_password(device_row, fernet_key)) as transport:
        execution = transport.execute_sequence(
            items, progress_callback=progress_callback)
    lines = execution.get("lines") or []
    failed = next((l for l in lines if l.get("status") == "failed"), None)
    # 成败以变更行为准：尾部导航失败不判失败（与单设备审批同一口径）
    change_failed = [l for l in lines if l.get("status") == "failed"
                     and not l.get("is_navigation")]
    output = "\n".join(
        f"$ {l.get('command')}\n{l.get('output') or l.get('error') or ''}"
        for l in lines)
    return {"success": not change_failed, "output": output[:16000],
            "error": (change_failed[0].get("error") if change_failed else ""),
            "lines": lines,
            "warnings": execution.get("warnings") or []}


def _execute_action(action: dict, stage: dict, fernet_key,
                    progress_callback=None, cancel_check=None) -> dict:
    kind = action.get("kind")
    target_type = action.get("target_type") or stage["target_type"]
    target_id = action.get("target_id") or stage["target_id"]
    if kind == "wait":
        seconds = min(float(action.get("seconds") or 5), 600)
        time.sleep(seconds)
        return {"success": True, "output": f"等待 {seconds} 秒完成"}
    if kind == "device_sequence":
        row = db.query_one("SELECT * FROM devices WHERE id=?", (target_id,))
        if not row:
            return {"success": False, "error": f"设备不存在：{target_id}"}
        commands = action.get("commands") or [action.get("command") or ""]
        return _execute_device_sequence(row, commands, fernet_key,
                                        progress_callback)
    if kind == "host_command":
        row = targets.get_host_row(target_id)
        timeout = float(action.get("timeout_sec") or
                        (3600 if action.get("long_task") else 300))
        result = run_host_command(
            row, action.get("command") or "",
            targets.host_password(row, fernet_key), timeout=timeout,
            progress_callback=progress_callback)
        if result["timeout"]:
            return {"success": False, "timeout": True,
                    "output": result["output"],
                    "error": f"命令超时（{timeout:.0f} 秒）未完成，"
                             "不判定为已失败执行，请核查目标状态后决定"}
        success = result["exit_code"] in (0, None)
        return {"success": success, "output": result["output"],
                "exit_code": result["exit_code"],
                "error": "" if success else
                f"退出码 {result['exit_code']}"}
    if kind == "file_transfer":
        src = targets.get_host_row(action.get("source_host_id"))
        dst = targets.get_host_row(action.get("dest_host_id"))
        if src.get("is_mock") and dst.get("is_mock"):
            # 演示：走 Mock rsync，进度回调可见
            result = run_host_command(
                src, f"rsync -avP {action.get('source_path')} "
                     f"{dst.get('username') or 'spark'}@"
                     f"{dst.get('ip')}:{action.get('dest_path')}",
                "", timeout=60, progress_callback=progress_callback)
            return {"success": result["exit_code"] in (0, None),
                    "output": result["output"]}
        command = (
            f"rsync -avP --timeout=120 -e 'ssh -o StrictHostKeyChecking="
            f"accept-new -p {dst.get('port') or 22}' "
            f"{action.get('source_path')} "
            f"{dst.get('username') or ''}@{dst.get('ip')}:"
            f"{action.get('dest_path')}")
        result = run_host_command(
            src, command, targets.host_password(src, fernet_key),
            timeout=float(action.get("timeout_sec") or 14400),
            progress_callback=progress_callback)
        return {"success": result["exit_code"] in (0, None)
                and not result["timeout"],
                "output": result["output"], "timeout": result["timeout"],
                "error": "" if result["exit_code"] in (0, None)
                else f"rsync 退出码 {result['exit_code']}"}
    if kind == "service_health":
        from . import cluster_ops
        health = cluster_ops.service_health(target_id, fernet_key=fernet_key)
        return {"success": bool(health["ok"]),
                "output": db.dumps(health),
                "error": "" if health["ok"] else health["detail"]}
    if kind == "service_benchmark":
        from . import cluster_ops
        bench = cluster_ops.service_benchmark(
            target_id, fernet_key=fernet_key,
            concurrency=int(action.get("concurrency") or 1))
        return {"success": bool(bench["ok"]), "output": db.dumps(bench),
                "error": "" if bench["ok"] else bench.get("detail", "")}
    if kind == "http_check":
        from .cluster_ops import _http_json
        try:
            resp = _http_json(action.get("url") or "",
                              timeout=float(action.get("timeout_sec") or 30))
            expect = action.get("expect_contains") or ""
            ok = resp["status"] < 400 and (not expect
                                           or expect in resp["body"])
            return {"success": ok, "output": resp["body"][:4000],
                    "error": "" if ok else f"HTTP {resp['status']} 或内容不符"}
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": f"HTTP 检查失败：{e}"}
    return {"success": False, "error": f"不支持的动作类型：{kind}"}


def _run_verification(stage: dict, fernet_key) -> dict:
    verification = stage.get("verification")
    if not verification:
        return {"status": "skipped", "detail": "无验证动作"}
    action = dict(verification)
    if action.get("kind") == "device_sequence" and not action.get("commands"):
        action["commands"] = [action.get("command") or ""]
    result = _execute_action(action, stage, fernet_key)
    output = result.get("output") or ""
    expect = verification.get("expect_contains") or ""
    expect_not = verification.get("expect_not_contains") or ""
    expect_regex = verification.get("expect_regex") or ""
    if not result["success"]:
        return {"status": "failed", "output": output[:4000],
                "detail": result.get("error") or "验证命令执行失败"}
    if expect and expect not in output:
        return {"status": "failed", "output": output[:4000],
                "detail": f"验证输出未包含期望内容「{expect}」"}
    if expect_not and expect_not in output:
        return {"status": "failed", "output": output[:4000],
                "detail": f"验证输出仍包含不应出现的内容「{expect_not}」"}
    if expect_regex and not re.search(expect_regex, output):
        return {"status": "failed", "output": output[:4000],
                "detail": f"验证输出未匹配期望模式「{expect_regex}」"}
    if not (expect or expect_not or expect_regex):
        return {"status": "unknown", "output": output[:4000],
                "detail": "验证命令已执行但未给期望判据，无法自动判定"}
    return {"status": "passed", "output": output[:4000],
            "detail": "验证通过"}


def _save_stages(txn_id, stages, status=None, summary=None):
    sql = "UPDATE approval_transactions SET stages_json=?"
    params: list = [db.dumps(stages)]
    if status:
        sql += ", status=?"
        params.append(status)
    if summary is not None:
        sql += ", summary_json=?"
        params.append(db.dumps(summary))
    sql += " WHERE id=?"
    params.append(txn_id)
    db.execute(sql, params)


def approve_transaction(txn_id, username="", fernet_key=None,
                        mode="all", stage_index=None,
                        confirm_high_risk=False) -> dict:
    """批准并执行：mode=all 整单 / stage 逐阶段（只执行指定阶段）。"""
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    _expire_if_stale(row)
    if row["status"] not in ("pending", "partial"):
        raise TransactionError(409, f"事务单状态为 {row['status']}，"
                                    "不可批准")
    stages = db.loads(row["stages_json"], [])
    # 占位拦截：字面量绝不下发
    placeholders = []
    for stage in stages:
        for action in stage["actions"]:
            text = " ".join(str(action.get(k) or "") for k in
                            ("command", "source_path", "dest_path"))
            text += " ".join(action.get("commands") or [])
            placeholders += re.findall(r"【待填:([^】]+)】", text)
    if placeholders:
        raise TransactionError(
            409, "事务含占位参数（" + "、".join(sorted(set(placeholders)))
            + "），补齐后重新提案，批准已拦截")
    if row["risk_level"] == "high" and not confirm_high_risk:
        raise TransactionError(
            409, "高风险事务（改 fabric/重启服务/删模型镜像/改 IP 等）"
                 "批准需二次确认：请勾选已知风险后重试")
    if mode == "stage":
        if not stage_index or not (1 <= int(stage_index) <= len(stages)):
            raise TransactionError(400, "逐阶段批准需给出有效 stage_index")
        todo = [stages[int(stage_index) - 1]]
        if todo[0]["status"] == "executed":
            raise TransactionError(409, f"阶段 {stage_index} 已执行，"
                                        "不可重复批准")
    else:
        todo = [s for s in stages if s["status"] != "executed"]
    total_actions = sum(len(s["actions"]) for s in stages)
    done_actions = sum(len(s["actions"]) for s in stages
                       if s["status"] == "executed")
    db.execute("UPDATE approval_transactions SET status='executing',"
               " approver=?, decided_at=?, cancel_requested=0 WHERE id=?",
               (username, db.now_iso(), txn_id))
    started = time.monotonic()
    stopped_stage = None
    failure_detail = ""
    for stage in todo:
        # 取消检查
        cancel = db.query_one(
            "SELECT cancel_requested FROM approval_transactions WHERE id=?",
            (txn_id,))
        if cancel and cancel["cancel_requested"]:
            stage["status"] = "cancelled"
            stopped_stage = stage["index"]
            failure_detail = "用户取消执行"
            break
        stage["status"] = "executing"
        _save_stages(txn_id, stages)
        stage_outputs = []
        stage_failed = False
        for action in stage["actions"]:
            done_actions += 1
            _set_progress(
                txn_id, stage=stage["index"], total_stages=len(stages),
                line=done_actions, total_lines=total_actions,
                percent=int(done_actions * 100 / max(total_actions, 1)),
                message=f"阶段 {stage['index']}/{len(stages)} "
                        f"{stage['title']}："
                        f"{action.get('command') or action.get('kind')}")

            def _progress(current, total, command, status,
                          _stage=stage, _action=action):
                pct = None
                if total:
                    pct = int(current * 100 / total)
                _set_progress(
                    txn_id, stage=_stage["index"],
                    total_stages=len(stages), line=done_actions,
                    total_lines=total_actions,
                    percent=pct if pct is not None else
                    int(done_actions * 100 / max(total_actions, 1)),
                    message=f"阶段 {_stage['index']} {_stage['title']}"
                            f"（{status}）")

            result = _execute_action(action, stage, fernet_key,
                                     progress_callback=_progress)
            action["status"] = "executed" if result["success"] else "failed"
            action["output"] = (result.get("output") or "")[:8000]
            action["error"] = result.get("error") or ""
            stage_outputs.append(
                f"[{action['kind']}] "
                f"{action.get('command') or ' '.join(action.get('commands') or [])}"
                f"\n{action['output']}")
            if not result["success"]:
                stage_failed = True
                failure_detail = (f"阶段 {stage['index']}「{stage['title']}」"
                                  f"动作失败：{action['error']}")
                break
        stage["output"] = "\n".join(stage_outputs)[:16000]
        if stage_failed:
            stage["status"] = "failed"
            stage["error"] = failure_detail
            stopped_stage = stage["index"]
            break
        verification = _run_verification(stage, fernet_key)
        stage["verification_result"] = verification
        if verification["status"] == "failed":
            stage["status"] = "failed"
            stage["error"] = (f"阶段验证未通过：{verification['detail']}")
            failure_detail = stage["error"]
            stopped_stage = stage["index"]
            break
        stage["status"] = "executed"
        stage["error"] = ""
        _save_stages(txn_id, stages)
        # 经验沉淀：阶段成功按目标记录
        try:
            first_cmd = (stage["actions"][0].get("command")
                         or " ".join(stage["actions"][0].get("commands")
                                     or []))
            targets.record_target_experience(
                stage["target_type"], stage["target_id"], first_cmd,
                "success", f"事务 #{txn_id} 阶段「{stage['title']}」执行成功",
                cluster_id=row.get("cluster_id"),
                target_name=stage["target_name"])
        except Exception:  # noqa: BLE001
            pass
    executed_stages = [s for s in stages if s["status"] == "executed"]
    if stopped_stage:
        status = "failed" if failure_detail != "用户取消执行" else "cancelled"
        for stage in stages:
            if stage["status"] in ("pending", "executing") and \
                    stage["index"] != stopped_stage:
                stage["status"] = "skipped"
    elif len(executed_stages) == len(stages):
        status = "executed"
    else:
        status = "partial"
    summary = {
        "success": status == "executed",
        "headline": (
            f"事务 #{txn_id} 已执行完成：{len(executed_stages)}/"
            f"{len(stages)} 阶段成功" if status == "executed" else
            f"事务 #{txn_id} "
            + (f"停在阶段 {stopped_stage}：{failure_detail}"
               if stopped_stage else
               f"已执行 {len(executed_stages)}/{len(stages)} 阶段，"
               "其余阶段待逐阶段批准")),
        "executed_stages": len(executed_stages),
        "total_stages": len(stages),
        "stopped_stage": stopped_stage,
        "failure_detail": failure_detail,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "feedback_for_model": (
            "" if status == "executed" else
            "已确认事实：" + "；".join(
                f"阶段{s['index']}「{s['title']}」{s['status']}"
                + (f"（{s['error']}）" if s.get("error") else "")
                for s in stages)
            + "。请基于以上事实重新提案或只问一个阻塞问题，"
              "不要重复已成功阶段。"),
    }
    _save_stages(txn_id, stages, status=status, summary=summary)
    db.execute("UPDATE approval_transactions SET executed_at=? WHERE id=?",
               (db.now_iso(), txn_id))
    _set_progress(txn_id, stage=stopped_stage or len(stages),
                  total_stages=len(stages), line=done_actions,
                  total_lines=total_actions,
                  percent=100 if status == "executed" else
                  int(done_actions * 100 / max(total_actions, 1)),
                  message=summary["headline"])
    db.audit(username, "批准跨目标事务",
             f"#{txn_id} {row['title']} → {status}")
    platform_log.record(
        "approval", summary["headline"],
        level="info" if status == "executed" else "warn",
        username=username, ref_type="transaction", ref_id=txn_id,
        detail={"status": status, "mode": mode},
        duration_ms=summary["duration_ms"])
    return get_transaction(txn_id)


def reject_transaction(txn_id, username="", reason="") -> dict:
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    if row["status"] not in ("pending", "partial"):
        raise TransactionError(409, f"事务单状态为 {row['status']}，不可拒绝")
    db.execute("UPDATE approval_transactions SET status='rejected',"
               " approver=?, decided_at=?, reject_reason=? WHERE id=?",
               (username, db.now_iso(), reason, txn_id))
    db.audit(username, "拒绝跨目标事务", f"#{txn_id} {reason}")
    return get_transaction(txn_id)


def cancel_transaction(txn_id, username="") -> dict:
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    db.execute("UPDATE approval_transactions SET cancel_requested=1"
               " WHERE id=?", (txn_id,))
    db.audit(username, "取消跨目标事务", f"#{txn_id}")
    return {"ok": True, "transaction_id": txn_id,
            "message": "已请求取消，当前动作结束后停步"}


def propose_rollback(txn_id, username="", role="readonly") -> dict:
    """按已执行阶段的 rollback_actions 逆序生成回退事务提案。"""
    txn = get_transaction(txn_id)
    stages = []
    for stage in reversed(txn["stages"]):
        if stage["status"] != "executed":
            continue
        rollback = stage.get("rollback_actions") or []
        if not rollback:
            continue
        stages.append({
            "title": f"回退：{stage['title']}",
            "target_type": stage["target_type"],
            "target_id": stage["target_id"],
            "actions": rollback, "verification": None,
            "rollback_actions": []})
    if not stages:
        raise TransactionError(
            400, "该事务已执行阶段未提供回退动作，无法自动生成回退提案；"
                 "请让 Agent 基于已确认事实重新提案回退方案")
    return create_transaction(
        {"title": f"回退事务 #{txn_id}：{txn['title']}",
         "goal": f"回退事务 #{txn_id} 已执行阶段",
         "cluster_id": txn.get("cluster_id"), "stages": stages},
        username=username, role=role, source="manual", rollback_of=txn_id)
