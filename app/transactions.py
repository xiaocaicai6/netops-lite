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
# 动作 kind 与阶段目标类型的合法组合（审批所见=实际执行）：
# 设备动作只能落在 device 阶段、主机命令/文件分发只能落在 host 阶段
# （file_transfer 在 source 主机上跑 rsync，阶段目标必须是 source，
# dest 是分发对象、单独明示校验）、服务健康/测速只能落在 cluster
# 阶段；http_check/wait 不绑定目标类型，任意阶段可用。
KIND_TARGET_TYPES = {
    "device_sequence": ("device",),
    "host_command": ("host",),
    "file_transfer": ("host",),
    "service_health": ("cluster",),
    "service_benchmark": ("cluster",),
    "http_check": ("device", "host", "cluster"),
    "wait": ("device", "host", "cluster"),
}
EXPIRE_MINUTES = 24 * 60
_PLACEHOLDER_RE = re.compile(r"【待填:([^】]+)】")

_progress_lock = threading.Lock()
_progress: dict[int, dict] = {}
# 批准抢占锁：只护住「读状态→校验→CAS 置 executing」临界区，
# 执行本身在锁外；跨进程靠 DB CAS（status + stages_json 双条件）。
_claim_lock = threading.Lock()


class TransactionError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _scan_placeholders(obj, _top=False) -> list[str]:
    """递归扫描全部字符串值（含键、url、expect、nested dict/list）。

    顶层 output/error 是执行回填字段、不是下发输入，排除以免已执行
    阶段的回显里出现占位字面量时误拦后续阶段批准；嵌套结构全扫。
    """
    found: list[str] = []
    if isinstance(obj, str):
        found.extend(_PLACEHOLDER_RE.findall(obj))
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if _top and key in ("output", "error"):
                continue
            found.extend(_scan_placeholders(key))
            found.extend(_scan_placeholders(value))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            found.extend(_scan_placeholders(item))
    return found


def _stage_placeholders(stages) -> list[str]:
    """建单与批准共用同一扫描口径：action/verification/rollback 全扫。"""
    found: list[str] = []
    for stage in stages or []:
        for action in stage.get("actions") or []:
            found.extend(_scan_placeholders(action, _top=True))
        if stage.get("verification"):
            found.extend(_scan_placeholders(stage["verification"],
                                            _top=True))
        for action in stage.get("rollback_actions") or []:
            found.extend(_scan_placeholders(action, _top=True))
    return found


def _same_id(a, b) -> bool:
    try:
        return int(a) == int(b)
    except (TypeError, ValueError):
        return str(a) == str(b)


def _actual_vendor(target_type, target_id):
    """分类 vendor 只认目标设备实际 vendor，绝不信提案 action.vendor。"""
    if target_type != "device" or target_id is None:
        return None
    row = db.query_one("SELECT vendor FROM devices WHERE id=?",
                       (target_id,))
    return row.get("vendor") if row else None


def _validate_kind_target(kind, target_type, idx, label="动作",
                          status=400) -> None:
    allowed = KIND_TARGET_TYPES.get(kind, ())
    if target_type not in allowed:
        raise TransactionError(
            status, f"阶段 {idx} {label}类型 {kind} 与目标类型 "
                    f"{target_type} 不匹配（{kind} 只能用于 "
                    f"{'/'.join(allowed)} 目标），拒绝建单/批准，"
                    "请按实际执行目标重新提案")


def _validate_action_target(action, target_type, target_id, idx,
                            label="动作", status=400) -> None:
    """action 自带 target_type/target_id 与阶段目标不一致直接拒绝。

    审批人看的是阶段目标，执行却跑去别的设备/主机，是最典型的
    「审批所见≠实际执行」，不做静默纠正、直接拒绝重新提案。
    file_transfer 例外形态：执行机是 source_host_id，必须等于阶段
    目标；dest_host_id 是分发对象、允许不同，但必须真实存在。
    """
    if action.get("target_type") not in (None, "") and \
            str(action["target_type"]) != str(target_type):
        raise TransactionError(
            status, f"阶段 {idx} {label} target_type="
                    f"{action['target_type']} 与阶段目标类型 "
                    f"{target_type} 不一致，拒绝建单/批准")
    if action.get("target_id") not in (None, "") and \
            not _same_id(action["target_id"], target_id):
        raise TransactionError(
            status, f"阶段 {idx} {label} target_id="
                    f"{action['target_id']} 与阶段目标 id={target_id} "
                    "不一致，拒绝建单/批准")
    if action.get("kind") == "file_transfer":
        source_id = action.get("source_host_id")
        dest_id = action.get("dest_host_id")
        if source_id in (None, "") or dest_id in (None, ""):
            raise TransactionError(
                status, f"阶段 {idx} {label} file_transfer 必须给出 "
                        "source_host_id 与 dest_host_id")
        if not _same_id(source_id, target_id):
            raise TransactionError(
                status, f"阶段 {idx} {label} file_transfer 的 "
                        f"source_host_id={source_id} 与阶段目标 "
                        f"id={target_id} 不一致（rsync 在 source 上执行，"
                        "阶段目标必须是执行机），拒绝建单/批准")
        for role, host_id in (("source", source_id), ("dest", dest_id)):
            try:
                row = targets.get_host_row(host_id)
            except Exception as e:  # noqa: BLE001
                raise TransactionError(
                    status, f"阶段 {idx} {label} file_transfer 的 "
                            f"{role}_host_id={host_id} 不存在：{e}") from e
            action[f"{role}_host_name"] = row.get("name") or ""


def _stamp_action(action, target_type, target_id, vendor=None) -> None:
    """把实际执行目标/vendor 写回 action，审批所见=执行。"""
    action["target_type"] = target_type
    action["target_id"] = target_id
    if action.get("kind") == "device_sequence" and \
            target_type == "device":
        action["vendor"] = vendor
    else:
        # 非设备动作不留 vendor，避免误导审批人以为按某厂商分类。
        action.pop("vendor", None)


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
        # vendor 只取目标设备实际值，忽略提案自带 action.vendor：
        # 否则把 MikroTik 设备谎报成 huawei 即可绕过 RouterOS
        # 灾难级/高风险分类。目标非 device 时 vendor 一律忽略（None）。
        vendor = _actual_vendor(stage_target_type, stage_target_id)
        for command in commands:
            detail = classify_command_detail(command, vendor)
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


def _default_kind(target_type, obj):
    if target_type == "device":
        return "device_sequence"
    if target_type == "host":
        return "host_command"
    return "http_check" if obj.get("url") else "service_health"


def _normalize_stages(stages: list[dict]) -> tuple[list[dict], dict]:
    """校验并分级阶段；返回 (stages, summary)。灾难级抛 TransactionError
    带 blocked 信息由调用方转成可见拦截结果。"""
    if not stages:
        raise TransactionError(400, "事务至少需要一个阶段")
    normalized = []
    overall_risk = "low"
    has_change = False
    for idx, stage in enumerate(stages, start=1):
        target_type = stage.get("target_type") or "host"
        target_id = stage.get("target_id")
        if target_type not in ("device", "host", "cluster"):
            raise TransactionError(400, f"阶段 {idx} 目标类型不支持："
                                        f"{target_type}")
        resolved = targets.resolve_target(target_type, target_id)
        # 阶段目标 id 以解析到的实际记录为准
        target_id = resolved["id"]
        vendor = (resolved["row"].get("vendor")
                  if target_type == "device" else None)
        actions = stage.get("actions") or []
        if not actions:
            raise TransactionError(400, f"阶段 {idx} 没有动作")
        stage_risk = "low"
        norm_actions = []
        for action in actions:
            action = dict(action)
            kind = action.get("kind") or _default_kind(target_type, action)
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(400, f"阶段 {idx} 动作类型不支持：{kind}")
            _validate_kind_target(kind, target_type, idx)
            _validate_action_target(action, target_type, target_id, idx)
            _stamp_action(action, target_type, target_id, vendor)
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
            norm_actions.append(action)
        # 回退动作同样校验目标/kind 并覆盖 vendor：审批人看到的回退
        # 必须就是日后回退提案真正会执行的那份，不能藏跨目标动作。
        norm_rollback = []
        for action in stage.get("rollback_actions") or []:
            action = dict(action)
            kind = action.get("kind") or _default_kind(target_type, action)
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(
                    400, f"阶段 {idx} 回退动作类型不支持：{kind}")
            _validate_kind_target(kind, target_type, idx, label="回退动作")
            _validate_action_target(action, target_type, target_id, idx,
                                    label="回退动作")
            _stamp_action(action, target_type, target_id, vendor)
            norm_rollback.append(action)
        verification = stage.get("verification")
        if verification:
            verification = dict(verification)
            # verification 允许跨目标（合法用法：权重同步阶段目标是
            # head、验证要到 member 上 du 核对），但必须建单时校验
            # 目标真实存在、kind 与其实际目标匹配、按其实际目标
            # 分类（device 取实际 vendor），并把目标 id/名称明示在
            # stage 数据里供审批人看见——不静默跑去未明示的目标。
            v_type = verification.get("target_type") or target_type
            v_id = verification.get("target_id")
            if v_id in (None, ""):
                v_id = target_id
            if v_type not in ("device", "host", "cluster"):
                raise TransactionError(
                    400, f"阶段 {idx} 验证目标类型不支持：{v_type}")
            try:
                v_resolved = targets.resolve_target(v_type, v_id)
            except Exception as e:  # noqa: BLE001
                raise TransactionError(
                    400, f"阶段 {idx} 验证目标不存在"
                         f"（{v_type} id={v_id}）：{e}") from e
            v_id = v_resolved["id"]
            v_vendor = (v_resolved["row"].get("vendor")
                        if v_type == "device" else None)
            verification.setdefault(
                "kind", _default_kind(v_type, verification))
            if verification["kind"] not in ACTION_KINDS:
                raise TransactionError(
                    400, f"阶段 {idx} 验证动作类型不支持："
                         f"{verification['kind']}")
            _validate_kind_target(verification["kind"], v_type, idx,
                                  label="验证动作")
            if verification["kind"] == "file_transfer":
                _validate_action_target(verification, v_type, v_id, idx,
                                        label="验证动作")
            _stamp_action(verification, v_type, v_id, v_vendor)
            verification["target_name"] = v_resolved["name"]
            v_grading = _classify_action(
                {**verification,
                 "commands": verification.get("commands") or
                 ([verification["command"]]
                  if verification.get("command") else [])},
                v_type, v_id)
            if v_grading["classification"] != "readonly":
                raise TransactionError(
                    400, f"阶段 {idx} 验证动作必须是只读"
                         f"（{v_grading.get('reason', '')}）")
            verification["classification"] = v_grading["classification"]
            verification["risk"] = v_grading["risk"]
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
            "rollback_actions": norm_rollback,
        })
    placeholders = _stage_placeholders(normalized)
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
    if not isinstance(execution, dict):
        return {"success": False, "output": "",
                "error": "设备执行器未返回结构化结果，无法判定是否成功；"
                         "请核查设备实际配置后决定，勿直接重复执行"}
    lines = execution.get("lines") or []
    # 成败以变更行为准：尾部导航失败不判失败（与单设备审批同一口径）
    change_failed = [l for l in lines if l.get("status") == "failed"
                     and not l.get("is_navigation")]
    output = "\n".join(
        f"$ {l.get('command')}\n{l.get('output') or l.get('error') or ''}"
        for l in lines)
    if change_failed:
        return {"success": False, "output": output[:16000],
                "error": change_failed[0].get("error") or "变更行执行失败",
                "lines": lines,
                "warnings": execution.get("warnings") or []}
    if execution.get("success") is False:
        # 执行器整体报失败却没有失败变更行（连接中断/超时/会话异常
        # 等）：绝不能因为「没找到失败行」就误报成功。
        detail = (execution.get("error") or execution.get("detail")
                  or execution.get("reason") or "")
        return {"success": False, "output": output[:16000],
                "error": "设备执行器报告失败（execution.success=False）"
                         + (f"：{detail}" if detail else
                            "，且未定位到失败变更行")
                         + "；无法判定变更是否已生效，请核查设备实际"
                           "配置后决定，勿直接重复执行",
                "lines": lines,
                "warnings": execution.get("warnings") or []}
    return {"success": True, "output": output[:16000], "error": "",
            "lines": lines,
            "warnings": execution.get("warnings") or []}


def _host_result(result: dict, timeout: float, label: str) -> dict:
    """主机类动作（host_command/file_transfer/service_logs 类）成败判定。

    exit_code=None 且非超时 = 拿不到退出状态（连接断开/通道异常），
    无法判定，绝不误报成功；超时同样无法判定。两者都给出恢复核查
    口径：先核查目标实际状态，勿直接重复执行（可能已生效/已传完）。
    """
    result = result or {}
    output = result.get("output") or ""
    exit_code = result.get("exit_code")
    if result.get("timeout"):
        return {"success": False, "timeout": True, "output": output,
                "exit_code": exit_code,
                "error": f"{label}超时（{timeout:.0f} 秒）未完成，"
                         "无法判定是否已生效/已传完，不判定为成功；"
                         "请核查目标状态（进程/文件完整性）后决定，"
                         "勿直接重复执行"}
    if exit_code is None:
        return {"success": False, "output": output, "exit_code": None,
                "error": f"{label}退出码为空（exit_code=None）且非超时，"
                         "无法判定是否成功，不判定为成功；请核查目标"
                         "实际状态后决定，勿直接重复执行"}
    if exit_code != 0:
        return {"success": False, "output": output,
                "exit_code": exit_code,
                "error": f"{label}退出码 {exit_code}"}
    return {"success": True, "output": output, "exit_code": 0, "error": ""}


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
        return _host_result(result, timeout, "命令")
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
            return _host_result(result, 60, "文件分发 rsync")
        command = (
            f"rsync -avP --timeout=120 -e 'ssh -o StrictHostKeyChecking="
            f"accept-new -p {dst.get('port') or 22}' "
            f"{action.get('source_path')} "
            f"{dst.get('username') or ''}@{dst.get('ip')}:"
            f"{action.get('dest_path')}")
        timeout = float(action.get("timeout_sec") or 14400)
        result = run_host_command(
            src, command, targets.host_password(src, fernet_key),
            timeout=timeout, progress_callback=progress_callback)
        return _host_result(result, timeout, "文件分发 rsync")
    if kind == "service_health":
        from . import cluster_ops
        health = cluster_ops.service_health(target_id, fernet_key=fernet_key)
        ok = bool((health or {}).get("ok"))
        return {"success": ok, "output": db.dumps(health or {}),
                "error": "" if ok else (health or {}).get(
                    "detail", "服务健康检查未通过/无法判定")}
    if kind == "service_benchmark":
        from . import cluster_ops
        bench = cluster_ops.service_benchmark(
            target_id, fernet_key=fernet_key,
            concurrency=int(action.get("concurrency") or 1))
        ok = bool((bench or {}).get("ok"))
        return {"success": ok, "output": db.dumps(bench or {}),
                "error": "" if ok else (bench or {}).get(
                    "detail", "服务测速未通过/无法判定")}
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
    if not result.get("success"):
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


def _revalidate_stages(stages) -> str:
    """批准前按当前实际目标复核存量单，返回有效风险等级。

    建单后设备 vendor 可能被改、或存量单是旧版本建的（action 自带
    vendor/跨目标）：批准时重新按实际 vendor 分类、校验 kind/目标
    一致性并覆盖 vendor/risk，灾难级在此硬拦，绝不按过期分类下发。
    """
    overall = "low"
    for stage in stages:
        idx = stage.get("index") or 0
        target_type = stage.get("target_type")
        target_id = stage.get("target_id")
        try:
            resolved = targets.resolve_target(target_type, target_id)
        except Exception as e:  # noqa: BLE001
            raise TransactionError(
                409, f"阶段 {idx} 目标已不存在"
                     f"（{target_type} id={target_id}）：{e}，批准已拦截"
                ) from e
        target_id = resolved["id"]
        stage["target_id"] = target_id
        stage["target_name"] = resolved["name"]
        vendor = (resolved["row"].get("vendor")
                  if target_type == "device" else None)
        stage_risk = "low"
        for action in stage.get("actions") or []:
            kind = action.get("kind") or _default_kind(target_type, action)
            action["kind"] = kind
            if kind not in ACTION_KINDS:
                raise TransactionError(
                    409, f"阶段 {idx} 动作类型不支持：{kind}，批准已拦截")
            _validate_kind_target(kind, target_type, idx, status=409)
            _validate_action_target(action, target_type, target_id, idx,
                                    status=409)
            _stamp_action(action, target_type, target_id, vendor)
            grading = _classify_action(action, target_type, target_id)
            if grading["classification"] == "dangerous":
                raise TransactionError(
                    422, f"灾难级动作已拦截（阶段 {idx}"
                         f"「{stage.get('title', '')}」，按目标实际 "
                         f"vendor={vendor} 复核）：{grading['reason']}。"
                         "平台无审批通道，请改走人工处理或调整方案。")
            action["classification"] = grading["classification"]
            action["risk"] = grading["risk"]
            action["risk_reason"] = grading.get("reason", "")
            if RISK_ORDER[grading["risk"]] > RISK_ORDER[stage_risk]:
                stage_risk = grading["risk"]
        for action in stage.get("rollback_actions") or []:
            kind = action.get("kind") or _default_kind(target_type, action)
            action["kind"] = kind
            if kind in ACTION_KINDS:
                _validate_kind_target(kind, target_type, idx,
                                      label="回退动作", status=409)
                _validate_action_target(action, target_type, target_id,
                                        idx, label="回退动作", status=409)
                _stamp_action(action, target_type, target_id, vendor)
        verification = stage.get("verification")
        if verification:
            v_type = verification.get("target_type") or target_type
            v_id = verification.get("target_id")
            if v_id in (None, ""):
                v_id = target_id
            try:
                v_resolved = targets.resolve_target(v_type, v_id)
            except Exception as e:  # noqa: BLE001
                raise TransactionError(
                    409, f"阶段 {idx} 验证目标已不存在"
                         f"（{v_type} id={v_id}）：{e}，批准已拦截") from e
            v_id = v_resolved["id"]
            v_vendor = (v_resolved["row"].get("vendor")
                        if v_type == "device" else None)
            verification.setdefault("kind",
                                    _default_kind(v_type, verification))
            if verification["kind"] not in ACTION_KINDS:
                raise TransactionError(
                    409, f"阶段 {idx} 验证动作类型不支持："
                         f"{verification['kind']}，批准已拦截")
            _validate_kind_target(verification["kind"], v_type, idx,
                                  label="验证动作", status=409)
            if verification["kind"] == "file_transfer":
                _validate_action_target(verification, v_type, v_id, idx,
                                        label="验证动作", status=409)
            _stamp_action(verification, v_type, v_id, v_vendor)
            verification["target_name"] = v_resolved["name"]
            v_grading = _classify_action(
                {**verification,
                 "commands": verification.get("commands") or
                 ([verification["command"]]
                  if verification.get("command") else [])},
                v_type, v_id)
            if v_grading["classification"] != "readonly":
                raise TransactionError(
                    409, f"阶段 {idx} 验证动作必须是只读"
                         f"（按验证目标实际 vendor={v_vendor} 复核："
                         f"{v_grading.get('reason', '')}），批准已拦截")
            verification["classification"] = v_grading["classification"]
            verification["risk"] = v_grading["risk"]
        stage["risk"] = stage_risk
        stage["risk_label"] = RISK_LABELS[stage_risk]
        if RISK_ORDER[stage_risk] > RISK_ORDER[overall]:
            overall = stage_risk
    return overall


def _cancel_requested(txn_id) -> bool:
    row = db.query_one(
        "SELECT cancel_requested FROM approval_transactions WHERE id=?",
        (txn_id,))
    return bool(row and row["cancel_requested"])


def approve_transaction(txn_id, username="", fernet_key=None,
                        mode="all", stage_index=None,
                        confirm_high_risk=False) -> dict:
    """批准并执行：mode=all 整单 / stage 逐阶段（只执行指定阶段）。

    并发口径：抢占临界区（进程内锁）内重读状态/阶段并校验，置
    executing 用 DB CAS（status IN pending/partial 且 stages_json
    与抢占时读到的一致）——同单并发批准只有一个能抢到；逐阶段
    并发批同一阶段时，落后一方要么看到 executing、要么阶段已
    executed、要么 stages_json 已变，都会被拒，绝不重复执行。
    执行全程异常兜底落 failed，绝不卡 executing。
    """
    if mode not in ("all", "stage"):
        raise TransactionError(
            400, f"批准 mode 不支持：{mode!r}（只允许 all 整单 / "
                 "stage 逐阶段），拒绝按整单默认执行")
    with _claim_lock:
        row = db.query_one(
            "SELECT * FROM approval_transactions WHERE id=?", (txn_id,))
        if not row:
            raise TransactionError(404, f"事务单不存在：{txn_id}")
        _expire_if_stale(row)
        if row["status"] not in ("pending", "partial"):
            raise TransactionError(409, f"事务单状态为 {row['status']}，"
                                        "不可批准（可能已被并发批准）")
        stages = db.loads(row["stages_json"], [])
        # 占位拦截：与建单同一递归扫描，字面量绝不下发
        placeholders = _stage_placeholders(stages)
        if placeholders:
            raise TransactionError(
                409, "事务含占位参数（"
                + "、".join(sorted(set(placeholders)))
                + "），补齐后重新提案，批准已拦截")
        effective_risk = _revalidate_stages(stages)
        if (row["risk_level"] == "high" or effective_risk == "high") \
                and not confirm_high_risk:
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
        claimed = db.execute_rowcount(
            "UPDATE approval_transactions SET status='executing',"
            " approver=?, decided_at=?, cancel_requested=0"
            " WHERE id=? AND status IN ('pending','partial')"
            " AND stages_json=?",
            (username, db.now_iso(), txn_id, row["stages_json"]))
        if claimed != 1:
            raise TransactionError(
                409, "事务单已被并发批准或状态已变化，本次批准未执行，"
                     "请刷新查看最新状态")
    total_actions = sum(len(s["actions"]) for s in stages)
    done_actions = sum(len(s["actions"]) for s in stages
                       if s["status"] == "executed")
    started = time.monotonic()
    stopped_stage = None
    failure_detail = ""
    cancelled = False
    unknown_stop = False
    current_stage = None
    current_action = None
    in_verification = False
    try:
        # 把复核覆盖后的 vendor/risk/目标落库（已抢占，状态 executing）
        _save_stages(txn_id, stages)
        for stage in todo:
            current_stage = stage
            current_action = None
            in_verification = False
            if _cancel_requested(txn_id):
                stage["status"] = "cancelled"
                for action in stage["actions"]:
                    if action.get("status") in ("pending", "executing", None):
                        action["status"] = "cancelled"
                stopped_stage = stage["index"]
                failure_detail = "用户取消执行"
                cancelled = True
                break
            stage["status"] = "executing"
            _save_stages(txn_id, stages)
            stage_outputs = []
            stage_failed = False
            for action in stage["actions"]:
                # 阶段内每个动作前都查取消，不只阶段之间
                if _cancel_requested(txn_id):
                    action["status"] = "cancelled"
                    for rest in stage["actions"]:
                        if rest.get("status") in ("pending", "executing",
                                                  None):
                            rest["status"] = "cancelled"
                    stage["status"] = "cancelled"
                    stopped_stage = stage["index"]
                    failure_detail = "用户取消执行"
                    cancelled = True
                    break
                current_action = action
                action["status"] = "executing"
                done_actions += 1
                _set_progress(
                    txn_id, stage=stage["index"], total_stages=len(stages),
                    line=done_actions, total_lines=total_actions,
                    percent=int(done_actions * 100 / max(total_actions, 1)),
                    message=f"阶段 {stage['index']}/{len(stages)} "
                            f"{stage['title']}："
                            f"{action.get('command') or action.get('kind')}")

                def _progress(current, total, command, status,
                              _stage=stage, _done=done_actions):
                    pct = int(current * 100 / total) if total else None
                    _set_progress(
                        txn_id, stage=_stage["index"],
                        total_stages=len(stages), line=_done,
                        total_lines=total_actions,
                        percent=pct if pct is not None else
                        int(_done * 100 / max(total_actions, 1)),
                        message=f"阶段 {_stage['index']} {_stage['title']}"
                                f"（{status}）")

                result = _execute_action(action, stage, fernet_key,
                                         progress_callback=_progress)
                result = result if isinstance(result, dict) else {
                    "success": False,
                    "error": "动作执行未返回结构化结果，无法判定是否成功；"
                             "请核查目标实际状态后决定，勿直接重复执行"}
                action["status"] = ("executed" if result.get("success")
                                    else "failed")
                action["output"] = (result.get("output") or "")[:8000]
                action["error"] = result.get("error") or ""
                stage_outputs.append(
                    f"[{action['kind']}] "
                    f"{action.get('command') or ' '.join(action.get('commands') or [])}"
                    f"\n{action['output']}")
                current_action = None
                if not result.get("success"):
                    stage_failed = True
                    failure_detail = (
                        f"阶段 {stage['index']}「{stage['title']}」"
                        f"动作失败：{action['error']}")
                    break
            stage["output"] = "\n".join(stage_outputs)[:16000]
            if cancelled:
                _save_stages(txn_id, stages)
                break
            if stage_failed:
                stage["status"] = "failed"
                stage["error"] = failure_detail
                stopped_stage = stage["index"]
                break
            if _cancel_requested(txn_id):
                stage["status"] = "cancelled"
                stopped_stage = stage["index"]
                failure_detail = "用户取消执行"
                cancelled = True
                _save_stages(txn_id, stages)
                break
            in_verification = True
            verification = _run_verification(stage, fernet_key)
            in_verification = False
            stage["verification_result"] = verification
            if verification["status"] == "failed":
                stage["status"] = "failed"
                stage["error"] = f"阶段验证未通过：{verification['detail']}"
                failure_detail = stage["error"]
                stopped_stage = stage["index"]
                break
            # 动作已真实执行：阶段记 executed（回退提案可覆盖它），
            # 但 verification unknown 时整单不得汇总 success（见下）。
            stage["status"] = "executed"
            if verification["status"] == "unknown":
                stage["error"] = (
                    "动作已执行，但验证无法判定"
                    f"（{verification['detail']}），待人工确认；"
                    "整单不判定为成功，后续阶段已停步")
                failure_detail = (
                    f"阶段 {stage['index']}「{stage['title']}」验证无法"
                    "判定，待人工确认")
                stopped_stage = stage["index"]
                unknown_stop = True
                _save_stages(txn_id, stages)
                break
            stage["error"] = ""
            _save_stages(txn_id, stages)
            try:
                first_cmd = (stage["actions"][0].get("command")
                             or " ".join(stage["actions"][0].get("commands")
                                         or []))
                targets.record_target_experience(
                    stage["target_type"], stage["target_id"], first_cmd,
                    "success",
                    f"事务 #{txn_id} 阶段「{stage['title']}」执行成功",
                    cluster_id=row.get("cluster_id"),
                    target_name=stage["target_name"])
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        # 执行/验证/保存任何异常都落 failed 并记原因，绝不卡 executing。
        failure_detail = (
            f"执行异常：{type(e).__name__}: {e}；已可能生效的动作请先"
            "核查目标实际状态后决定是否重新提案，勿直接重复执行")
        if current_action is not None and \
                current_action.get("status") == "executing":
            current_action["status"] = "failed"
            current_action["error"] = failure_detail
        if current_stage is not None:
            stopped_stage = current_stage["index"]
            if in_verification and \
                    not current_stage.get("verification_result"):
                current_stage["verification_result"] = {
                    "status": "failed", "output": "",
                    "detail": f"验证执行异常：{type(e).__name__}: {e}"}
            if current_stage.get("status") in ("executing", "pending"):
                current_stage["status"] = "failed"
                current_stage["error"] = failure_detail
                for action in current_stage["actions"]:
                    if action.get("status") in ("pending", "executing"):
                        action["status"] = "skipped"
    executed_stages = [s for s in stages if s["status"] == "executed"]
    unknown_stages = [s["index"] for s in stages
                      if (s.get("verification_result") or {}).get("status")
                      == "unknown"]
    if cancelled:
        status = "cancelled"
        for stage in stages:
            if stage["status"] in ("pending", "executing") and \
                    stage["index"] != stopped_stage:
                stage["status"] = "skipped"
    elif stopped_stage and not unknown_stop:
        status = "failed"
        for stage in stages:
            if stage["status"] in ("pending", "executing") and \
                    stage["index"] != stopped_stage:
                stage["status"] = "skipped"
    elif unknown_stages:
        # 验证无法判定：整单 partial（可恢复——人工确认后可继续批准
        # 其余阶段，已执行阶段不会重跑），但 success 恒为 False，
        # 全部阶段执行完也不得汇总为 executed/success。
        status = "partial"
        if not failure_detail:
            failure_detail = (
                "阶段 " + "、".join(str(i) for i in unknown_stages)
                + " 验证无法判定，待人工确认")
    elif len(executed_stages) == len(stages):
        status = "executed"
    else:
        status = "partial"
    if status == "executed":
        headline = (f"事务 #{txn_id} 已执行完成：{len(executed_stages)}/"
                    f"{len(stages)} 阶段成功")
    elif cancelled:
        headline = f"事务 #{txn_id} 已取消（停在阶段 {stopped_stage}）"
    elif unknown_stages and status == "partial":
        headline = (
            f"事务 #{txn_id} 已执行 {len(executed_stages)}/{len(stages)} "
            "阶段，但阶段 "
            + "、".join(str(i) for i in unknown_stages)
            + " 验证无法判定，待人工确认，整单不判定为成功")
    elif stopped_stage:
        headline = f"事务 #{txn_id} 停在阶段 {stopped_stage}：{failure_detail}"
    else:
        headline = (f"事务 #{txn_id} 已执行 {len(executed_stages)}/"
                    f"{len(stages)} 阶段，其余阶段待逐阶段批准")
    summary = {
        "success": status == "executed",
        "headline": headline,
        "executed_stages": len(executed_stages),
        "total_stages": len(stages),
        "stopped_stage": stopped_stage,
        "failure_detail": failure_detail,
        "verification_unknown_stages": unknown_stages,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "feedback_for_model": (
            "" if status == "executed" else
            "已确认事实：" + "；".join(
                f"阶段{s['index']}「{s['title']}」{s['status']}"
                + (f"（{s['error']}）" if s.get("error") else "")
                for s in stages)
            + "。请基于以上事实重新提案或只问一个阻塞问题，"
              "不要重复已成功阶段"
            + ("；验证无法判定的阶段先人工核查目标状态/补判据，"
               "不要重复执行其动作。" if unknown_stages else "。")),
    }
    try:
        _save_stages(txn_id, stages, status=status, summary=summary)
    except Exception as e:  # noqa: BLE001
        # 收尾保存异常也要落 failed（重试一次最小保存），不留 executing。
        summary = {**summary, "success": False,
                   "failure_detail": (
                       f"执行收尾保存异常：{type(e).__name__}: {e}；"
                       + (failure_detail or
                          "请核查目标实际状态后决定，勿直接重复执行")),
                   "headline": f"事务 #{txn_id} 执行异常，已落 failed：{e}"}
        _save_stages(txn_id, stages, status="failed", summary=summary)
        status = "failed"
    try:
        db.execute("UPDATE approval_transactions SET executed_at=?"
                   " WHERE id=?", (db.now_iso(), txn_id))
    except Exception:  # noqa: BLE001
        pass
    _set_progress(txn_id, stage=stopped_stage or len(stages),
                  total_stages=len(stages), line=done_actions,
                  total_lines=total_actions,
                  percent=100 if status == "executed" else
                  int(done_actions * 100 / max(total_actions, 1)),
                  message=summary["headline"])
    try:
        db.audit(username, "批准跨目标事务",
                 f"#{txn_id} {row['title']} → {status}")
        platform_log.record(
            "approval", summary["headline"],
            level="info" if status == "executed" else "warn",
            username=username, ref_type="transaction", ref_id=txn_id,
            detail={"status": status, "mode": mode},
            duration_ms=summary["duration_ms"])
    except Exception:  # noqa: BLE001
        pass
    return get_transaction(txn_id)


def reject_transaction(txn_id, username="", reason="") -> dict:
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    if row["status"] not in ("pending", "partial"):
        raise TransactionError(409, f"事务单状态为 {row['status']}，不可拒绝")
    # CAS：与并发批准抢占同一口径，执行中绝不被拒绝覆盖
    changed = db.execute_rowcount(
        "UPDATE approval_transactions SET status='rejected',"
        " approver=?, decided_at=?, reject_reason=?"
        " WHERE id=? AND status IN ('pending','partial')",
        (username, db.now_iso(), reason, txn_id))
    if changed != 1:
        raise TransactionError(409, "事务单状态已变化（可能已被并发批准），不可拒绝")
    db.audit(username, "拒绝跨目标事务", f"#{txn_id} {reason}")
    return get_transaction(txn_id)


def cancel_transaction(txn_id, username="") -> dict:
    row = db.query_one("SELECT * FROM approval_transactions WHERE id=?",
                       (txn_id,))
    if not row:
        raise TransactionError(404, f"事务单不存在：{txn_id}")
    # 与批准抢占互斥：取消要么在抢占前（随后批准会清标志，属批准人
    # 明确决定）、要么在抢占后（标志保留，执行在动作间检查生效）
    with _claim_lock:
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
