"""配置下发：校验 → 建任务 → 逐台下发校验 → 回滚；大模型只生成草案不下发。

约定（见 v1.0 契约「子任务B」）：
- validate_config 仅硬拦截灾难级命令（format/恢复出厂/删启动配置）；
  reload/删普通文件等高风险只警告标注，下发二次确认时由管理员决定（v1.7 分级）。
  空行与注释行（#/! 开头）不作为配置行下发。
- execute_job 逐台：pre-backup（复用 inspection.backup_one，source='deploy'）
  → send_config 下发 → 拉当前配置与回滚点做 diff 并逐行校验下发行是否出现
  → 状态落库；单台失败不中断其他台；全程 audit；大模型不参与下发。
- rollback_job 用 pre_backup 全文 send_config 回滚并校验，状态 rolled_back。
- draft_config 调 llm 生成配置草案（只生成不下发），无 LLM 时优雅降级
  返回 {ok: False, draft: '', message: 中文说明}。
"""
import difflib
import re

from . import db, llm
from .crypto import decrypt_text
from .devices.templates import VENDORS, vendor_commands
from .devices.transport import make_transport

from .command_policy import dangerous_command_label, risk_level  # noqa: E402,F401 统一分级

# 下发后不会出现在 running-config 里的导航/进出视图命令，校验时跳过
_NAV_LINES = {
    "system-view", "configure terminal", "config terminal", "configure",
    "quit", "exit", "return", "end", "commit", "save", "write memory",
    "write", "enable",
}


def validate_config(config_text) -> dict:
    """校验待下发配置，返回 {ok, errors, warnings, lines}。
    lines 为清洗后的可下发行（去空行/注释行、去首尾空白）。"""
    errors, warnings, lines = [], [], []
    seen = set()
    for lineno, raw in enumerate((config_text or "").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        if "\x00" in line:
            errors.append(f"第 {lineno} 行含非法控制字符，已拦截")
            continue
        lines.append(line)
        low = line.lower()
        label = dangerous_command_label(line)
        if label:
            errors.append(f"第 {lineno} 行含灾难级命令 {label}，已拦截：{line}")
        else:
            level, risk_reason = risk_level(line)
            if level == "high":
                warnings.append(
                    f"第 {lineno} 行为高风险命令（{risk_reason}），"
                    f"下发二次确认时请重点核对：{line}")
        if re.search(r"\bshutdown\b", low) and not low.startswith(("undo", "no ")):
            warnings.append(f"第 {lineno} 行含 shutdown，可能中断接口业务：{line}")
        if low.startswith(("undo ", "no ")):
            warnings.append(f"第 {lineno} 行为撤销配置，请确认影响范围：{line}")
        if low in ("save", "write memory", "write"):
            warnings.append(f"第 {lineno} 行为保存配置命令，下发时设备可能要求确认：{line}")
        if re.search(r"protocol\s+inbound\s+(all|telnet)\b", low) or \
                re.search(r"transport\s+input\s+(all|telnet)\b", low):
            warnings.append(f"第 {lineno} 行启用了 Telnet（明文），与合规基线冲突：{line}")
        if line in seen:
            warnings.append(f"第 {lineno} 行为重复配置行：{line}")
        seen.add(line)
    if not lines:
        errors.append("配置为空：没有可下发的配置行")
    return {"ok": not errors, "errors": errors, "warnings": warnings, "lines": lines}


def create_job(title, config_text, device_ids, username) -> dict:
    """创建下发任务（draft），返回 {job_id, validation}。
    校验不过或设备不存在/未选设备时抛 ValueError（中文）。"""
    validation = validate_config(config_text)
    if not validation["ok"]:
        raise ValueError("配置校验未通过：" + "；".join(validation["errors"]))
    device_ids = [int(d) for d in (device_ids or [])]
    if not device_ids:
        raise ValueError("请选择至少一台目标设备")
    devices = []
    for device_id in device_ids:
        device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        if not device:
            raise ValueError(f"设备不存在：id={device_id}")
        devices.append(device)
    title = (title or "").strip() or "未命名配置下发"
    job_id = db.execute(
        "INSERT INTO deploy_jobs(created_at, created_by, title, config_text, status)"
        " VALUES (?, ?, ?, ?, 'draft')",
        (db.now_iso(), username or "", title, config_text))
    for device in devices:
        db.execute(
            "INSERT INTO deploy_results(job_id, device_id, device_name, status)"
            " VALUES (?, ?, ?, 'pending')",
            (job_id, device["id"], device["name"]))
    db.audit(username, "创建下发任务",
             f"任务 #{job_id}「{title}」：{len(devices)} 台设备，"
             f"{len(validation['lines'])} 行配置")
    return {"job_id": job_id, "validation": validation}


def _backup_text(backup_id) -> str:
    row = db.query_one("SELECT * FROM config_backups WHERE id=?", (backup_id,))
    if not row:
        raise ValueError(f"回滚点备份不存在：id={backup_id}")
    path = db.CONFIG_DIR / str(row["device_id"]) / row["filename"]
    if not path.exists():
        raise ValueError(f"回滚点备份文件已丢失：{row['filename']}")
    return path.read_text(encoding="utf-8", errors="replace")


def _pull_config(device: dict, fernet_key) -> str:
    password = decrypt_text(fernet_key, device.get("password_enc", "")) \
        if fernet_key else ""
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        return transport.run_command(vendor_commands(device["vendor"])["config"])
    finally:
        transport.close()


def _send_config(device: dict, fernet_key, lines: list[str]) -> str:
    password = decrypt_text(fernet_key, device.get("password_enc", "")) \
        if fernet_key else ""
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        return transport.send_config(lines)
    finally:
        transport.close()


def _norm(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip().lower())


def _verify_diff(before_text: str, after_text: str, sent_lines: list[str],
                 header: str) -> tuple[str, list[str]]:
    """生成校验文本：逐行核对下发行是否出现在当前配置 + unified diff。
    返回 (verify_diff 文本, 未出现的下发行列表)。"""
    after_norm = {_norm(ln) for ln in after_text.splitlines() if ln.strip()}
    checkable = [ln for ln in sent_lines if _norm(ln) not in _NAV_LINES]
    missing = [ln for ln in checkable if _norm(ln) not in after_norm]
    present = len(checkable) - len(missing)
    parts = [header,
             f"下发行校验：{present}/{len(checkable)} 行已出现在当前配置中"]
    if missing:
        parts.append("未出现的配置行：")
        parts.extend(f"  - {ln}" for ln in missing)
    diff = list(difflib.unified_diff(
        before_text.splitlines(), after_text.splitlines(),
        fromfile="下发前（回滚点）", tofile="当前配置", lineterm=""))
    parts.append("配置 diff（下发前 → 当前）：")
    parts.extend(diff if diff else ["（无差异）"])
    return "\n".join(parts), missing


def execute_job(job_id, fernet_key, username) -> dict:
    """执行下发任务，返回 {job_id, status, results}。
    逐台 pre-backup → send_config → 拉配置 diff 校验 → 落库；
    单台失败不中断其他台；任务不存在/已完成/执行中抛 ValueError（中文）。"""
    job = db.query_one("SELECT * FROM deploy_jobs WHERE id=?", (job_id,))
    if not job:
        raise ValueError(f"下发任务不存在：id={job_id}")
    if job["status"] == "running":
        raise ValueError("该任务正在执行中，请勿重复下发")
    if job["status"] == "done":
        raise ValueError("该任务已执行完成，如需再次下发请新建任务")
    validation = validate_config(job["config_text"])
    if not validation["ok"]:
        raise ValueError("配置校验未通过，已拒绝下发：" + "；".join(validation["errors"]))
    lines = validation["lines"]

    # 延迟导入：inspection.backup_one 由子任务A提供，契约签名
    # backup_one(device_id, fernet_key, username, source='manual')
    #   -> {backup_id, filename, device_name}，失败抛 ValueError
    from .inspection import backup_one

    db.execute("UPDATE deploy_jobs SET status='running' WHERE id=?", (job_id,))
    db.audit(username, "执行下发任务",
             f"任务 #{job_id}「{job['title']}」开始下发：{len(lines)} 行配置")
    results = db.query(
        "SELECT * FROM deploy_results WHERE job_id=? ORDER BY id", (job_id,))
    success = failed = 0
    for result in results:
        device = db.query_one("SELECT * FROM devices WHERE id=?",
                              (result["device_id"],))
        if not device:
            db.execute(
                "UPDATE deploy_results SET status='failed', error=? WHERE id=?",
                ("设备已从台账删除", result["id"]))
            failed += 1
            continue
        output, verify_diff, pre_backup_id = "", "", None
        try:
            backup = backup_one(device["id"], fernet_key, username, source="deploy")
            pre_backup_id = backup["backup_id"]
            before_text = _backup_text(pre_backup_id)
            output = _send_config(device, fernet_key, lines)
            after_text = _pull_config(device, fernet_key)
            # v1.9.1：下发后立即以变更后配置更新漂移基线（校验失败
            # 也已实际变更，同样更新，避免下次备份误报漂移）
            try:
                from . import config_drift
                config_drift.record_platform_config(
                    device, after_text, source="deploy", username=username)
            except Exception:  # noqa: BLE001 - 基线更新失败有近期下发记录兜底
                pass
            verify_diff, missing = _verify_diff(
                before_text, after_text, lines,
                f"设备 {device['name']} 下发校验（回滚点备份 #{pre_backup_id}）")
            if missing:
                raise ValueError(
                    "校验未通过：以下配置行未出现在当前配置中（设备可能拒绝或改写了命令）："
                    + "；".join(missing))
            db.execute(
                "UPDATE deploy_results SET status='success', pre_backup_id=?,"
                " output=?, verify_diff=?, error='' WHERE id=?",
                (pre_backup_id, output[:8000], verify_diff, result["id"]))
            success += 1
            db.audit(username, "配置下发",
                     f"任务 #{job_id} → {device['name']} 成功（回滚点 #{pre_backup_id}）")
        except Exception as e:  # noqa: BLE001 - 单台失败不中断其他台
            failed += 1
            db.execute(
                "UPDATE deploy_results SET status='failed', pre_backup_id=?,"
                " output=?, verify_diff=?, error=? WHERE id=?",
                (pre_backup_id, output[:8000], verify_diff, str(e), result["id"]))
            db.audit(username, "配置下发失败",
                     f"任务 #{job_id} → {device['name']} 失败：{e}")

    status = "done" if failed == 0 else ("partial" if success else "failed")
    summary = {"total": len(results), "success": success, "failed": failed,
               "executed_at": db.now_iso(), "executed_by": username or ""}
    db.execute("UPDATE deploy_jobs SET status=?, summary_json=? WHERE id=?",
               (status, db.dumps(summary), job_id))
    db.audit(username, "下发任务完成",
             f"任务 #{job_id}「{job['title']}」状态 {status}："
             f"成功 {success} 台，失败 {failed} 台")
    return {"job_id": job_id, "status": status, "summary": summary,
            "results": db.query(
                "SELECT * FROM deploy_results WHERE job_id=? ORDER BY id", (job_id,))}


def rollback_job(job_id, fernet_key, username, device_id=None) -> dict:
    """用 pre_backup 全文回滚（device_id 为空回滚全部设备），返回
    {job_id, status, results}。任务不存在抛 ValueError（中文）；
    单台无回滚点/回滚失败记在该台结果里，不中断其他台。"""
    job = db.query_one("SELECT * FROM deploy_jobs WHERE id=?", (job_id,))
    if not job:
        raise ValueError(f"下发任务不存在：id={job_id}")
    results = db.query(
        "SELECT * FROM deploy_results WHERE job_id=? ORDER BY id", (job_id,))
    if device_id is not None:
        results = [r for r in results if r["device_id"] == int(device_id)]
        if not results:
            raise ValueError(f"设备 id={device_id} 不在该下发任务中")
    if not results:
        raise ValueError("该任务没有可回滚的设备记录")

    db.audit(username, "回滚下发任务",
             f"任务 #{job_id}「{job['title']}」开始回滚"
             + (f"（设备 id={device_id}）" if device_id is not None else "（全部设备）"))
    rolled = failed = 0
    for result in results:
        device = db.query_one("SELECT * FROM devices WHERE id=?",
                              (result["device_id"],))
        try:
            if not device:
                raise ValueError("设备已从台账删除")
            if not result["pre_backup_id"]:
                raise ValueError("该设备无回滚点（下发前备份未成功），无法回滚")
            backup_text = _backup_text(result["pre_backup_id"])
            # 全文下发：去空行与纯分隔行（# / !），保留其余原始配置行
            lines = [ln.strip() for ln in backup_text.splitlines()
                     if ln.strip() and ln.strip() not in ("#", "!")
                     and not ln.strip().startswith("!")]
            output = _send_config(device, fernet_key, lines)
            after_text = _pull_config(device, fernet_key)
            # v1.9.1：下发后立即以变更后配置更新漂移基线（校验失败
            # 也已实际变更，同样更新，避免下次备份误报漂移）
            try:
                from . import config_drift
                config_drift.record_platform_config(
                    device, after_text, source="deploy", username=username)
            except Exception:  # noqa: BLE001 - 基线更新失败有近期下发记录兜底
                pass
            verify_diff, missing = _verify_diff(
                backup_text, after_text, lines,
                f"设备 {device['name']} 回滚校验（回滚点备份 #{result['pre_backup_id']}）")
            if missing:
                raise ValueError(
                    "回滚校验未通过：回滚点中以下配置行未出现在当前配置中："
                    + "；".join(missing[:10]))
            db.execute(
                "UPDATE deploy_results SET status='rolled_back', output=?,"
                " verify_diff=?, error='' WHERE id=?",
                (((result["output"] or "") + "\n--- 回滚输出 ---\n" + output)[:8000],
                 ((result["verify_diff"] or "") + "\n--- 回滚校验 ---\n" + verify_diff),
                 result["id"]))
            rolled += 1
            db.audit(username, "配置回滚",
                     f"任务 #{job_id} → {device['name']} 回滚成功"
                     f"（回滚点 #{result['pre_backup_id']}）")
        except Exception as e:  # noqa: BLE001 - 单台失败不中断其他台
            failed += 1
            db.execute(
                "UPDATE deploy_results SET status='failed', error=? WHERE id=?",
                (f"回滚失败：{e}", result["id"]))
            db.audit(username, "配置回滚失败",
                     f"任务 #{job_id} → {result['device_name']} 回滚失败：{e}")

    all_results = db.query(
        "SELECT * FROM deploy_results WHERE job_id=? ORDER BY id", (job_id,))
    if all(r["status"] == "rolled_back" for r in all_results):
        status = "rolled_back"
    elif rolled and failed == 0:
        status = "partial"  # 只回滚了部分设备，其余仍处于已下发状态
    elif rolled:
        status = "partial"
    else:
        status = "failed"
    summary = db.loads(job["summary_json"], {})
    summary.update({"rolled_back": rolled, "rollback_failed": failed,
                    "rollback_at": db.now_iso(), "rollback_by": username or ""})
    db.execute("UPDATE deploy_jobs SET status=?, summary_json=? WHERE id=?",
               (status, db.dumps(summary), job_id))
    return {"job_id": job_id, "status": status, "summary": summary,
            "results": all_results}


def draft_config(requirement: str, vendor: str, fernet_key) -> dict:
    """调大模型生成配置草案（只生成不下发），返回 {ok, draft, message}。
    无可用 LLM 时 ok=False 并给出中文说明；草案生成后过一遍危险命令校验，
    含危险命令时 ok=False（草案仍返回供人工查看，但不应直接下发）。"""
    requirement = (requirement or "").strip()
    if not requirement:
        return {"ok": False, "draft": "", "message": "请先填写配置需求描述"}
    vendor_label = VENDORS.get(vendor, {}).get("label", vendor or "通用")
    try:
        config = llm.get_llm_config(fernet_key)
        available, reason = llm.check_available(config)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "draft": "",
                "message": f"大模型配置读取失败：{e}。请到「系统设置」检查大模型配置，"
                           "或手工编写配置后走下发流程。"}
    if not available:
        return {"ok": False, "draft": "",
                "message": f"大模型不可用（{reason}），无法生成配置草案。"
                           "请到「系统设置」配置大模型（Ollama 本地或云端 API），"
                           "或手工编写配置后走下发流程。"}
    messages = [
        {"role": "system", "content":
            f"你是网络设备配置专家，为{vendor_label}设备编写配置命令。"
            "只输出可直接下发的配置命令本身，不要解释文字；"
            "可以用 # 或 ! 开头的注释行标注每段用途。"
            "严禁出现 format、恢复出厂、删除启动配置等灾难级命令；reload 等高风险命令也不要主动生成。"
            "这是配置草案，将由管理员人工确认后再下发。"},
        {"role": "user", "content": f"厂商：{vendor_label}\n需求：{requirement}"},
    ]
    try:
        reply = llm.chat_completion(config, messages)
    except Exception as e:  # noqa: BLE001 - LLMError 等统一降级
        return {"ok": False, "draft": "",
                "message": f"大模型生成草案失败：{e}。可稍后重试，或手工编写配置。"}
    draft = (reply.get("content") or "").strip()
    # 去掉模型可能包裹的 markdown 代码围栏
    fence = re.match(r"^```[a-zA-Z]*\n(.*?)\n?```$", draft, re.DOTALL)
    if fence:
        draft = fence.group(1).strip()
    if not draft:
        return {"ok": False, "draft": "", "message": "本轮没有生成配置草案。可执行方案：1) 补齐设备型号/接口/VLAN 等关键参数后重试；2) 在工作台对话里把需求发给 Agent，它会生成命令序列提案走审批；3) 手工编写后粘贴整段配置，平台解析建单。"}
    validation = validate_config(draft)
    db.audit("", "生成配置草案", f"{vendor_label}：{requirement[:120]}")
    if not validation["ok"]:
        return {"ok": False, "draft": draft,
                "message": "草案含灾难级命令，已拦截不可直接下发："
                           + "；".join(validation["errors"])}
    message = "草案已生成（仅供确认，未下发到任何设备）"
    if validation["warnings"]:
        message += "；注意：" + "；".join(validation["warnings"])
    return {"ok": True, "draft": draft, "message": message}


def get_job(job_id) -> dict | None:
    """取下发任务（含 results 明细），不存在返回 None。"""
    job = db.query_one("SELECT * FROM deploy_jobs WHERE id=?", (job_id,))
    if not job:
        return None
    return {
        "id": job["id"],
        "created_at": job["created_at"],
        "created_by": job["created_by"],
        "title": job["title"],
        "config_text": job["config_text"],
        "status": job["status"],
        "summary": db.loads(job["summary_json"], {}),
        "validation": validate_config(job["config_text"]),
        "results": db.query(
            "SELECT * FROM deploy_results WHERE job_id=? ORDER BY id", (job_id,)),
    }
