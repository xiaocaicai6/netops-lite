"""对话助手 Agent：LLM 工具调用循环。

安全红线：
- 只读工具直接执行；display/show 管道过滤放行，只读永不因内容词被拦。
- 变更只能经 propose_command 提交完整命令序列审批（逐行视图与风险
  分级、自动补全导航、管理员批准后按序执行），Agent 没有直接下发
  变更的通道，绝不声称已执行。仅灾难级命令硬拦截且必须向用户说明；
  重启等高风险走高风险审批，不许自行拒绝用户的执行意图。
- 用户给整段配置 = 要下发到当前设备（走审批）；给回显/日志 = 要分析；
  给问题 = 要排查。不确定时一句话确认意图，不直接拒绝或拦截。
- 每次命令执行/提案/拦截/模型调用写平台日志。
"""
import difflib
import json
import re
import time
from datetime import datetime
from pathlib import Path

from . import adaptive, db, followups, inspection, knowledge, llm, platform_log
from .platform_log import redact_text
from .command_policy import (
    classify_command_detail,
    config_intent,
    correction_sequence,
    parse_config_text,
    run_readonly_with_fallback,
    split_pipe_segments,
    validate_readonly_command as _policy_validate_readonly,
)
from .crypto import decrypt_text
from .devices import parsers
from .devices.command_errors import classify_device_error
from .devices.transport import make_transport

ALLOWED_PREFIXES = ("display", "show", "ping", "tracert", "traceroute")


def validate_readonly_command(command: str, vendor: str | None = None) -> tuple[bool, str]:
    """统一只读白名单：安全管道过滤放行，危险管道/重定向/拼接拦截。"""
    return _policy_validate_readonly(command, vendor)


# ---------------------------------------------------------------- 工具实现

def _device_or_error(device_id) -> dict | None:
    try:
        return db.query_one("SELECT * FROM devices WHERE id=?", (int(device_id),))
    except (TypeError, ValueError):
        return None


def tool_list_devices(ctx, args) -> str:
    # 含连接方式/串口（Console 设备 ip 可能为空），绝不含任何密码字段
    try:
        rows = db.query(
            "SELECT id, name, vendor, model, ip, group_name, is_mock,"
            " connection_type, serial_port, baudrate FROM devices"
            " ORDER BY group_name, name")
    except Exception:  # noqa: BLE001 - 老库未迁移时降级
        rows = db.query(
            "SELECT id, name, vendor, model, ip, group_name, is_mock"
            " FROM devices ORDER BY group_name, name")
        for row in rows:
            row.update({"connection_type": "ssh", "serial_port": "",
                        "baudrate": 9600})
    for row in rows:
        row["connection_type"] = row.get("connection_type") or "ssh"
        row["serial_port"] = row.get("serial_port") or ""
    return json.dumps(rows, ensure_ascii=False)


STALE_INSPECTION_HOURS = 24


def _inspection_age_hours(inspected_at: str):
    try:
        then = datetime.strptime(inspected_at, "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None
    return round((datetime.now() - then).total_seconds() / 3600, 1)


def latest_inspection_result(device_id) -> dict | None:
    """某设备最近一次巡检结构化结果（带时间戳/via/时效）。

    引用巡检数据（4.1）取舍：当前设备的「最近状态」类问题在
    run_agent 做上下文注入（确定性、零工具往返、保证带时间戳）；
    其他设备/跨设备异常搜索走 get_device_status/search_inspection
    工具。两路共用本函数与时效口径（>24h 标 stale 并建议重巡），
    都不重新采集。
    """
    row = db.query_one(
        "SELECT r.*, i.started_at AS insp_started_at,"
        " i.finished_at AS insp_finished_at"
        " FROM inspection_results r JOIN inspections i"
        " ON i.id=r.inspection_id"
        " WHERE r.device_id=? AND i.status='done'"
        " ORDER BY i.id DESC LIMIT 1", (device_id,))
    if not row:
        return None
    data = db.loads(row["data_json"], {})
    anomalies = db.loads(row["anomalies_json"], [])
    inspected_at = row.get("insp_finished_at") or row.get("insp_started_at") or ""
    age = _inspection_age_hours(inspected_at)
    stale = age is not None and age > STALE_INSPECTION_HOURS
    ifaces = data.get("interfaces") or []
    optical = data.get("optical") or []
    worst_rx = min((o.get("rx_dbm") for o in optical
                    if o.get("rx_dbm") is not None), default=None)
    return {
        "inspection_id": row["inspection_id"],
        "device_id": row["device_id"], "device_name": row["device_name"],
        "status": row["status"], "inspected_at": inspected_at,
        "age_hours": age, "stale": stale,
        "via": data.get("via") or {}, "channel": data.get("channel") or "cli",
        "summary": {
            "cpu_percent": data.get("cpu_percent"),
            "memory_percent": data.get("memory_percent"),
            "interfaces_total": len(ifaces),
            "interfaces_down": sum(1 for i in ifaces
                                   if i.get("status") != "up"),
            "lldp_status": data.get("lldp_status"),
            "worst_optical_rx_dbm": worst_rx,
            "anomaly_count": len(anomalies),
        },
        "data": data, "anomalies": anomalies,
        "knowledge_refs": [
            {"entry_id": e["id"], "title": e.get("title"),
             "source_label": e.get("source_label"),
             "resolution": (e.get("resolution") or "")[:600]}
            for e in knowledge.match_published(anomalies)],
        "guidance": (
            f"这是 {inspected_at} 的巡检数据（通道 "
            f"{data.get('channel') or 'cli'}），距今约 {age} 小时，"
            "已超过 24 小时：回答必须明示数据时间并建议重新巡检，"
            "不要把旧数据说成当前状态，也不要为此重新采集。"
            if stale else
            f"引用 {inspected_at} 巡检结构化数据回答（通道 "
            f"{data.get('channel') or 'cli'}），带时间戳说明，"
            "不要重新采集；用户明确要求实时数据时才用只读命令。"),
    }


def tool_get_device_status(ctx, args) -> str:
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在，请先用 list_devices 确认 device_id"
    latest = latest_inspection_result(device["id"])
    if not latest:
        return f"设备 {device['name']} 尚无巡检数据，请提示用户先执行一键巡检，或用 run_readonly_command 实时查询。"
    return json.dumps({
        "device": device["name"], "device_id": device["id"],
        "status": latest["status"], "data": latest["data"],
        "anomalies": latest["anomalies"],
        "inspection_id": latest["inspection_id"],
        "inspected_at": latest["inspected_at"],
        "age_hours": latest["age_hours"], "stale": latest["stale"],
        "via": latest["via"], "channel": latest["channel"],
        "summary": latest["summary"],
        "knowledge_refs": latest["knowledge_refs"],
        "guidance": latest["guidance"],
    }, ensure_ascii=False)


def structured_command_result(device: dict, command: str, output: str) -> dict:
    """只读命令工具返回：关键字段 + 错误分类 + 截断原始回显。

    让模型先读 key_fields 提炼结论，原始回显只作证据引用，
    不把大段回显倾倒进正文。解析不到明确标注 parse_status。
    """
    text = output or ""
    low = (command or "").lower()
    key_fields: dict = {}
    parse_status = "unstructured"
    try:
        if "cpu" in low:
            value = parsers.parse_cpu(text)
            if value is not None:
                key_fields["cpu_percent"] = value
        if "memory" in low or "mem" in low:
            value = parsers.parse_memory(text)
            if value is not None:
                key_fields["memory_percent"] = value
        if "interface" in low:
            ifaces = parsers.parse_interfaces(text)
            if ifaces:
                key_fields["interfaces_total"] = len(ifaces)
                key_fields["interfaces_up"] = sum(
                    1 for i in ifaces if i.get("status") == "up")
                key_fields["interfaces_down"] = sum(
                    1 for i in ifaces if i.get("status") != "up")
                key_fields["interface_errors"] = sum(
                    int(i.get("errors") or 0) for i in ifaces)
        if "routing" in low or "route" in low:
            routes = parsers.parse_routes(text)
            if routes:
                key_fields["routes"] = routes
        if "lldp" in low:
            neighbors = parsers.parse_lldp(text)
            key_fields["lldp_neighbors"] = neighbors[:10]
            key_fields["lldp_neighbor_count"] = len(neighbors)
            key_fields["lldp_status"] = (
                "disabled" if parsers.detect_lldp_disabled(text) else "enabled")
        if "version" in low:
            version = parsers.parse_version(text)
            if version:
                key_fields["version"] = version
        if "environment" in low:
            env = parsers.parse_environment(text)
            if env:
                key_fields["environment"] = env
        if "log" in low:
            logs = parsers.parse_log(text)
            key_fields["log_anomalies"] = logs[:10]
            key_fields["log_anomaly_count"] = len(logs)
        if "current-configuration" in low or "running-config" in low:
            lines = [line for line in text.splitlines() if line.strip()]
            key_fields["config_lines"] = len(lines)
            sysname = re.search(r"(?im)^\s*(?:sysname|hostname)\s+(\S+)", text)
            if sysname:
                key_fields["sysname"] = sysname.group(1)
            key_fields["vlan_count"] = len(re.findall(
                r"(?im)^\s*vlan\s+\d+", text))
            key_fields["interface_config_count"] = len(re.findall(
                r"(?im)^\s*interface\s+\S+", text))
        segments = split_pipe_segments(command)
        if len(segments) > 1:
            matched_lines = [line.strip() for line in text.splitlines() if line.strip()]
            key_fields["pipe_filters"] = segments[1:]
            key_fields["matched_line_count"] = len(matched_lines)
            key_fields["matched_lines"] = matched_lines[:20]
        if key_fields:
            parse_status = "structured"
    except Exception:  # noqa: BLE001 - 解析失败保留原始回显
        parse_status = "error"
    classification = classify_device_error(
        text, command=command, vendor=device.get("vendor") or "")
    status = "success"
    if classification["category"] == "feature_disabled":
        status = "feature_disabled"
    elif classification["category"] != "none":
        status = "device_error"
    message = ""
    if status == "device_error":
        excerpt = " ".join(text.split())[:200]
        message = (f"设备返回错误（{classification.get('label') or '执行失败'}）"
                   + (f"：{excerpt}" if excerpt else "")
                   + "。不要原样重发，换写法或本地过滤后再查。")
    elif status == "feature_disabled":
        message = classification.get("suggested_action") or "功能未开启"
    return {
        "device": device.get("name"), "device_id": device.get("id"),
        "vendor": device.get("vendor"), "command": command,
        "status": status, "parse_status": parse_status,
        "message": message,
        "key_fields": key_fields,
        "error_classification": classification,
        "guidance": classification.get("suggested_action") or
        "只用 key_fields 与 matched_lines 提炼结论；raw_excerpt 仅作短证据，禁止整段复述。",
        "raw_excerpt": text[:1200], "raw_truncated": len(text) > 1200,
        "raw_length": len(text),
    }


def tool_run_readonly_command(ctx, args) -> str:
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在，请先用 list_devices 确认 device_id"
    command = str(args.get("command", ""))
    ok, reason = validate_readonly_command(command, device.get("vendor"))
    if not ok:
        detail = classify_command_detail(command, device.get("vendor"))
        can_approve = bool(detail.get("can_approve"))
        db.audit(ctx["username"], "命令拦截", f"设备 {device['name']} 命令 {command!r} 未按只读直达：{reason}")
        platform_log.record(
            "error" if not can_approve else "approval",
            f"只读通道未直达（{device['name']}）：{command}；{reason}",
            level="warn", username=ctx.get("username", ""),
            device_id=device["id"], device_name=device["name"],
            detail={"command": command, "reason": reason,
                    "risk_level": detail.get("risk_level"),
                    "can_approve": can_approve})
        return json.dumps({
            "status": "blocked", "classification": detail["classification"],
            "risk_level": detail.get("risk_level"),
            "risk_label": detail.get("risk_label"),
            "can_approve": can_approve,
            "device_id": device["id"], "device_name": device["name"],
            "command": command,
            "message": (f"该命令未按只读直达：{reason}"
                        + ("它可以改为审批提案，管理员批准后执行。"
                           if can_approve else "该命令为灾难级，平台硬拦截。")),
            "guidance": ("必须向用户说明拦了什么、为什么；该命令可走审批，"
                         "应立即改用 propose_command 提交审批提案，不要拒绝用户。"
                         if can_approve else
                         "必须向用户说明灾难级硬拦截原因与本地控制台替代路径，"
                         "不要假装执行或含糊带过。"),
        }, ensure_ascii=False)
    password = decrypt_text(ctx["fernet_key"], device.get("password_enc", ""))
    # Console 设备需 fernet_key 解密 enable 密码；旧签名自动降级
    import inspect as _inspect
    if "fernet_key" in _inspect.signature(make_transport).parameters:
        transport = make_transport(device, password,
                                   fernet_key=ctx.get("fernet_key"))
    else:
        transport = make_transport(device, password)
    # v2.2 自适应执行：缓存复用→经验避坑→报错按类别通用自愈（预算内），
    # 管道本地过滤兜底包含在引擎内；占用立即停不连环重试。
    heal = adaptive.execute_readonly_adaptive(
        device, command, transport.run_command,
        username=ctx.get("username", ""))
    transport.close()
    occupied_attempt = next(
        (a for a in heal["attempts"]
         if a.get("category") == "serial_occupied"), None)
    if occupied_attempt:
        e = occupied_attempt.get("error") or "串口被终端占用"
        db.audit(ctx["username"], "命令执行失败", f"设备 {device['name']} 命令 {command}：{e}")
        return json.dumps({
            "status": "transport_error", "device_id": device["id"],
            "device_name": device["name"], "command": command,
            "message": f"串口正被终端会话占用，这条命令没发到设备：{e}",
            "error_classification": {
                "category": "serial_occupied", "label": "串口被终端占用",
                "suggested_action": "请用户先断开工作台终端连接，再重新查询；"
                                    "占用期间不要连环重试其他命令。"},
            "heal_attempts": heal["attempts"],
            "guidance": ("明确告诉用户：终端还连着串口，Agent 命令发不进去；"
                         "请先断开终端再查。不要继续连环发只读命令重试，"
                         "也不要把占用说成设备故障。"),
        }, ensure_ascii=False)
    if heal["exhausted"] and not heal["output"]:
        db.audit(ctx["username"], "命令执行失败",
                 f"设备 {device['name']} 命令 {command}：{heal['summary']}")
        return json.dumps({
            "status": "transport_error", "device_id": device["id"],
            "device_name": device["name"], "command": command,
            "message": heal["summary"],
            "error_classification": {
                "category": "transport_error", "label": "传输/超时错误",
                "suggested_action": "已自动尝试多条恢复路径仍失败，"
                                    "汇总卡点请用户介入，不要再连环重试。"},
            "heal_attempts": heal["attempts"],
            "guidance": "汇总已尝试的恢复路径与卡点请用户介入，不要堆报错原文、不要再重试。",
        }, ensure_ascii=False)
    output = heal["output"]
    result = {"notes": [heal["summary"]] if heal["healed"] or heal["from_cache"] else [],
              "local_filtered": any(
                  "本地过滤" in str(n) for a in heal["attempts"]
                  for n in (a.get("filter_notes") or []))}
    db.audit(ctx["username"], "命令执行", f"设备 {device['name']} 执行只读命令：{command}")
    structured = structured_command_result(device, heal["command_used"], output)
    structured["command"] = command
    structured["command_used"] = heal["command_used"]
    structured["heal_attempts"] = heal["attempts"]
    structured["from_cache"] = heal["from_cache"]
    structured["healed"] = heal["healed"]
    if heal["exhausted"]:
        structured["message"] = heal["summary"]
        structured["guidance"] = ("已自动尝试多条恢复路径仍未成功，"
                                  "汇总已尝试路径与卡点请用户介入。")
    if result.get("notes"):
        structured["filter_notes"] = result["notes"]
        structured["local_filtered"] = bool(result.get("local_filtered"))
        structured["guidance"] = ("；".join(result["notes"]) + " "
                                  + structured.get("guidance", ""))
    return json.dumps(structured, ensure_ascii=False)



def tool_run_readonly_batch(ctx, args) -> str:
    """批量只读采集：多命令同一会话一次往返，逐条走自适应引擎/缓存。

    目标驱动效率：确认环境状态时一次采齐，不逐条建会话、不重复查
    缓存内已有状态。单条失败不拖垮整批，失败条目带自愈尝试汇总。
    """
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在，请先用 list_devices 确认 device_id"
    commands = [str(c).strip() for c in (args.get("commands") or [])
                if str(c).strip()][:12]
    if not commands:
        return "错误：commands 为空"
    password = decrypt_text(ctx["fernet_key"], device.get("password_enc", ""))
    import inspect as _inspect
    if "fernet_key" in _inspect.signature(make_transport).parameters:
        transport = make_transport(device, password,
                                   fernet_key=ctx.get("fernet_key"))
    else:
        transport = make_transport(device, password)
    results = []
    try:
        for command in commands:
            ok, reason = validate_readonly_command(command, device.get("vendor"))
            if not ok:
                results.append({"command": command, "status": "blocked",
                                "message": reason})
                continue
            heal = adaptive.execute_readonly_adaptive(
                device, command, transport.run_command,
                username=ctx.get("username", ""))
            structured = structured_command_result(
                device, heal["command_used"], heal["output"])
            structured.update({
                "command": command, "command_used": heal["command_used"],
                "heal_attempts": heal["attempts"],
                "from_cache": heal["from_cache"], "healed": heal["healed"],
                "raw_excerpt": structured["raw_excerpt"][:500]})
            if heal["exhausted"]:
                structured["message"] = heal["summary"]
            results.append(structured)
    finally:
        transport.close()
    db.audit(ctx["username"], "命令执行",
             f"设备 {device['name']} 批量只读采集 {len(commands)} 条（单会话）")
    return json.dumps({
        "device": device["name"], "device_id": device["id"],
        "status": "success" if all(r.get("status") == "success"
                                   for r in results) else "warning",
        "results": results,
        "guidance": "只用各条 key_fields 提炼结论；失败条目已自动自愈尝试，"
                    "汇总卡点不要连环重试。",
    }, ensure_ascii=False)


def tool_get_config(ctx, args) -> str:
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在"
    row = db.query_one(
        "SELECT * FROM config_backups WHERE device_id=? ORDER BY id DESC LIMIT 1", (device["id"],)
    )
    if not row:
        return f"设备 {device['name']} 尚无配置备份，请提示用户先在「配置备份」页备份。"
    path = db.CONFIG_DIR / str(device["id"]) / row["filename"]
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return f"读取备份失败：{e}"
    lines = [line for line in text.splitlines() if line.strip()]
    return json.dumps({
        "device": device["name"], "backup_time": row["created_at"],
        "parse_status": "structured",
        "key_fields": {"config_lines": len(lines),
                       "vlan_count": len(re.findall(r"(?im)^\s*vlan\s+\d+", text)),
                       "interface_config_count": len(re.findall(
                           r"(?im)^\s*interface\s+\S+", text))},
        "guidance": "先提炼配置要点，raw_excerpt 只作证据引用。",
        "raw_excerpt": text[:1200], "raw_truncated": len(text) > 1200,
        "raw_length": len(text)}, ensure_ascii=False)


def tool_diff_config(ctx, args) -> str:
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在"
    rows = db.query(
        "SELECT * FROM config_backups WHERE device_id=? ORDER BY id DESC LIMIT 2", (device["id"],)
    )
    if len(rows) < 2:
        return f"设备 {device['name']} 配置备份不足 2 个版本，无法对比。"
    texts = []
    for row in reversed(rows):
        path = db.CONFIG_DIR / str(device["id"]) / row["filename"]
        texts.append(Path(path).read_text(encoding="utf-8", errors="replace").splitlines())
    diff = list(difflib.unified_diff(texts[0], texts[1],
                                     fromfile=rows[1]["created_at"], tofile=rows[0]["created_at"],
                                     lineterm=""))
    return "\n".join(diff[:120]) if diff else "最近两个版本配置无差异。"


def tool_get_topology(ctx, args) -> str:
    return json.dumps(inspection.build_topology(), ensure_ascii=False)


def tool_search_inspection(ctx, args) -> str:
    keyword = str(args.get("keyword", "")).strip()
    latest = db.query_one("SELECT id FROM inspections WHERE status='done' ORDER BY id DESC")
    if not latest:
        return "尚无巡检记录，请提示用户先执行一键巡检。"
    insp = db.query_one(
        "SELECT started_at, finished_at FROM inspections WHERE id=?",
        (latest["id"],)) or {}
    inspected_at = insp.get("finished_at") or insp.get("started_at") or ""
    age = _inspection_age_hours(inspected_at)
    stale = age is not None and age > STALE_INSPECTION_HOURS
    rows = db.query(
        "SELECT device_name, anomalies_json, data_json FROM inspection_results WHERE inspection_id=?",
        (latest["id"],),
    )
    hits = []
    for r in rows:
        anomalies = db.loads(r["anomalies_json"], [])
        data = db.loads(r["data_json"], {})
        refs = {e.get("signature"): e
                for e in knowledge.match_published(anomalies)}
        for a in anomalies:
            if not keyword or keyword.lower() in (a["category"] + a["message"]).lower():
                sig = knowledge.signature_for(a.get("category") or "",
                                              a.get("message") or "")
                ref = refs.get(sig)
                hits.append({
                    "device": r["device_name"], **a,
                    "inspection_id": latest["id"],
                    "inspected_at": inspected_at, "age_hours": age,
                    "stale": stale, "channel": data.get("channel") or "cli",
                    "via": data.get("via") or {},
                    "knowledge_ref": (
                        {"entry_id": ref["id"], "title": ref.get("title"),
                         "source_label": ref.get("source_label"),
                         "resolution": (ref.get("resolution") or "")[:600]}
                        if ref else None),
                })
    if not hits:
        return f"最近一次巡检（#{latest['id']}）中未找到与「{keyword}」相关的异常。"
    return json.dumps(hits, ensure_ascii=False)


def tool_search_kb(ctx, args) -> str:
    """检索本地知识库（手册/文档），返回带来源的片段。"""
    try:
        from . import kb
        hits = kb.search(str(args.get("query", "")), top_k=5,
                         fernet_key=ctx.get("fernet_key"))
    except Exception as e:  # noqa: BLE001
        return f"知识库检索失败：{e}"
    if not hits:
        return "知识库中未找到相关内容（可能尚未导入文档）。"
    return json.dumps(hits, ensure_ascii=False)


def tool_propose_command(ctx, args) -> str:
    """变更序列提案：建审批单等待管理员批准，Agent 不直接执行变更。

    必须优先传 command_sequence 完整序列；兼容旧 command 单条时服务端
    会补全导航，缺目标接口/上下文则返回 needs_input 且不建单。
    """
    from . import approvals

    device_id = args.get("device_id") or ctx.get("device_id")
    command = str(args.get("command", "") or "")
    sequence = args.get("command_sequence") or []
    if isinstance(sequence, str):
        sequence = [line for line in sequence.splitlines() if line.strip()]
    config_text = str(args.get("config_text", "") or "")
    if config_text.strip():
        # 整段配置原文交给服务端解析（注释/提示符/行号/存疑行处理），
        # 模型不需要逐行抄写，避免抄错或整段拒绝。
        command = config_text
        sequence = []
    reason = str(args.get("reason", "") or "")
    device = _device_or_error(device_id) or {"id": device_id}
    try:
        result = approvals.submit_command(
            device_id, command, source="agent", context=reason,
            username=ctx.get("username", ""), role=ctx.get("role") or "readonly",
            fernet_key=ctx.get("fernet_key"), command_sequence=sequence,
            target_interface=str(args.get("target_interface", "") or ""),
            target_context=str(args.get("target_context", "") or ""),
            verification_commands=args.get("verification_commands") or [],
            window_start=str(args.get("change_window_start", "") or ""),
            window_end=str(args.get("change_window_end", "") or ""),
            goal=adaptive.extract_goal(
                str(args.get("goal") or ctx.get("goal_text") or reason),
                device))
    except approvals.ApprovalError as e:
        return json.dumps({
            "ok": False, "kind": "forbidden" if e.status == 403 else "error",
            "approval_id": None, "classification": None,
            "message": e.detail, "output": "",
            "guidance": "用一句话说明影响与原因，再说需要用户确认什么；不要堆报错原文。",
        }, ensure_ascii=False)
    kind = result["kind"]
    if kind == "pending":
        seq_text = " → ".join(
            item.get("command", "") for item in result.get("command_sequence") or [])
        impact = result.get("impact") or {}
        message = (f"已提交审批，等待管理员批准（审批单 #{result['approval_id']}）。"
                   + (f"{impact['summary']}。" if impact.get("summary") else "")
                   + f"完整序列：{seq_text}。批准前不会执行，绝不能声称已执行。"
                   "回答时用一句话说清影响范围，不要逐行复述序列。")
        win = result.get("change_window") or {}
        if win.get("has_window"):
            message += (f"{win['label']}；窗外批准将被拒绝，"
                        "挂单保留可改期。")
    elif kind == "executed":
        message = "该命令为只读命令，已直接执行（未建审批单）。"
    elif kind == "needs_input":
        message = (f"未建审批单：{result['reason']} "
                   f"建议序列：{' → '.join(result.get('suggested_sequence') or [])}。"
                   "若上下文能确定目标就带 target_interface/target_context 重新提案；"
                   "不能确定就只问用户缺失的目标，不要编造接口名。")
    elif kind == "blocked":
        message = (f"命令被拦截，未提交审批：{result['reason']} "
                   "必须向用户说明拦了什么、为什么、如何改；"
                   "灾难级命令平台无审批通道，不要假装执行。")
    else:
        message = result["reason"]
    return json.dumps({
        "ok": kind in ("pending", "executed"), "kind": kind,
        "approval_id": result.get("approval_id"),
        "classification": result.get("classification"),
        "device_id": result.get("device_id"),
        "device_name": result.get("device_name"),
        "command": result.get("command"),
        "command_sequence": result.get("command_sequence") or [],
        "rollback_sequence": result.get("rollback_sequence") or [],
        "rollback_notes": result.get("rollback_notes") or [],
        "verification_commands": result.get("verification_commands") or [],
        "warnings": result.get("warnings") or [],
        "risk_level": result.get("risk_level"),
        "risk_label": result.get("risk_label"),
        "can_approve": result.get("can_approve"),
        "blocked_command": result.get("blocked_command") or "",
        "skipped_lines": result.get("skipped_lines") or [],
        "suggested_sequence": result.get("suggested_sequence") or [],
        "missing_field": result.get("missing_field") or "",
        "change_window": result.get("change_window") or {},
        "impact": result.get("impact") or {},
        "message": message,
        "output": (result.get("output") or "")[:1200],
        "approval": result.get("approval"),
    }, ensure_ascii=False)

TOOLS_IMPL = {
    "list_devices": tool_list_devices,
    "get_device_status": tool_get_device_status,
    "run_readonly_command": tool_run_readonly_command,
    "run_readonly_batch": tool_run_readonly_batch,
    "get_config": tool_get_config,
    "diff_config": tool_diff_config,
    "get_topology": tool_get_topology,
    "search_inspection": tool_search_inspection,
    "search_kb": tool_search_kb,
    "propose_command": tool_propose_command,
}

TOOLS_SCHEMA = [
    {"type": "function", "function": {
        "name": "list_devices", "description": "列出全部设备台账（id、名称、厂商、型号、IP、分组、连接方式 connection_type、串口 serial_port；Console 设备 IP 可能为空）",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "get_device_status", "description": "引用某台设备最近一次巡检的结构化状态与异常（带 inspected_at 时间戳、via/channel 采集通道、stale 时效标记与同特征已入库知识引用；不重新采集，stale=true 时须明示数据时间并建议重巡）",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer", "description": "设备 id"}},
            "required": ["device_id"]}}},
    {"type": "function", "function": {
        "name": "run_readonly_command",
        "description": "执行一条只读命令（display/show/ping/tracert/traceroute）；允许 | include/exclude/begin/count/section 管道过滤，返回提炼关键字段与短证据",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer"}, "command": {"type": "string"}},
            "required": ["device_id", "command"]}}},
    {"type": "function", "function": {
        "name": "run_readonly_batch",
        "description": "批量只读采集：一次传多条只读命令，同一会话一次往返采齐（如同时确认接口/VLAN/版本），服务端自动复用状态缓存与报错自愈。需要确认环境状态时优先用它，不要逐条调用 run_readonly_command",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer"},
            "commands": {"type": "array", "items": {"type": "string"},
                         "description": "只读命令列表，最多 12 条"}},
            "required": ["device_id", "commands"]}}},
    {"type": "function", "function": {
        "name": "get_config", "description": "读取某台设备最新一份配置备份",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer"}}, "required": ["device_id"]}}},
    {"type": "function", "function": {
        "name": "diff_config", "description": "对比某台设备最近两个配置备份版本的差异",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer"}}, "required": ["device_id"]}}},
    {"type": "function", "function": {
        "name": "get_topology", "description": "获取由 LLDP 发现的网络拓扑（节点与链路）",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "search_inspection", "description": "在最近一次巡检异常中按关键词搜索（空关键词返回全部异常；每条带 inspected_at/channel/stale 与同特征知识引用，不重新采集）",
        "parameters": {"type": "object", "properties": {
            "keyword": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "search_kb",
        "description": "检索本地知识库（厂商手册 + 已入库结构化经验：巡检草稿/对话笔记，结构化条目优先），回答时须标注来源（手册名或条目标题+来源类型）",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "检索关键词或问题"}},
            "required": ["query"]}}},
    {"type": "function", "function": {
        "name": "propose_command",
        "description": "提交完整变更命令序列提案，等待管理员批准后按序执行，绝不直接下发。"
                       "必须给出视图导航，例如华为改 Vlanif1 地址："
                       "[system-view, interface Vlanif1, ip address 192.168.254.2 255.255.255.0, quit, return]；"
                       "思科/锐捷用 configure terminal/interface/exit/end。"
                       "禁止只提案裸 ip address/shutdown 等缺视图上下文命令；"
                       "目标不明确时先问用户，不要编造接口。用户粘贴整段配置时把原文放 config_text，"
                       "服务端自动解析成序列走审批，不要逐行抄写、不要拒绝。重启等高风险走高风险审批，"
                       "仅灾难级（格式化/恢复出厂/删启动配置）硬拦截；只读命令改用 run_readonly_command。",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer", "description": "设备 id"},
            "command_sequence": {"type": "array", "items": {"type": "string"},
                "description": "完整命令序列，逐行包含进入视图、目标上下文、变更、退出视图"},
            "command": {"type": "string",
                "description": "兼容字段：单条命令或序列摘要；优先使用 command_sequence"},
            "config_text": {"type": "string",
                "description": "用户粘贴的整段设备配置原文（含注释/提示符/缩进均可），服务端解析为命令序列走审批"},
            "target_interface": {"type": "string",
                "description": "接口类命令目标接口，支持单口、范围与列表：Vlanif1、GigabitEthernet0/0/1~GigabitEthernet0/0/24、GigabitEthernet0/0/1,3,5。批量改口时填范围，服务端自动生成端口组/range 序列，不要逐口展开 98 行"},
            "target_context": {"type": "string",
                "description": "ACL/OSPF/BGP/AAA/用户界面等目标上下文，如 acl 2000、ospf 1、vty 0 4"},
            "verification_commands": {"type": "array", "items": {"type": "string"},
                "description": "批准执行后自动运行的只读校验命令，如 display ip interface brief"},
            "reason": {"type": "string",
                       "description": "提案理由、预期影响与风险，供管理员审批参考"},
            "change_window_start": {"type": "string",
                "description": "可选变更窗口起 HH:MM（本机本地时间，每日重复，可跨零点如 22:00）；用户说夜里/凌晨再改、挂窗口时填写，须与 change_window_end 同填"},
            "change_window_end": {"type": "string",
                "description": "可选变更窗口止 HH:MM，如 06:00；窗外批准将被拒绝，挂单保留可改期"}},
            "required": ["device_id", "reason"]}}},
]

SYSTEM_PROMPT = """你是单机版网络智能运维助手，服务于一名安全集成工程师，设备以华为、华三、锐捷、思科交换机/路由器为主。
硬规则：
1. 只能用工具获取真实数据，禁止编造状态、数值、回显或接口名；没有数据就明说缺什么。
2. 变更没有直接执行权。必须用 propose_command 提交完整 command_sequence：进入系统视图→进入目标接口/上下文→变更行→quit/exit→return/end，并写 reason、target_interface/target_context 与只读 verification_commands。禁止只提案裸 ip address、shutdown、description 等缺视图上下文命令。目标不明确先问用户；服务端返回 needs_input 时，若上下文能确定目标就补全重提，不能确定只问缺失项。批准前绝不声称已执行。
3. 只读查询优先用带管道过滤的精确命令，如 display current-configuration | include 254；不要为了找一行拉整份配置再倾倒给用户。
4. 回答直接给结论，说完即止：先一句话结论；再列关键发现（带数字、去重、按重要性排序，最多 5 条）；异常与风险有才写、没有不写。禁止「下一步建议」段落、客套收尾、罗列可选动作、反问要不要继续——用户需要时会自己问。仅两种情况可提问：真正阻塞需用户决策（缺目标接口、审批待批、高风险确认），或目标本身有歧义且查证无法消除。证据只引命令名与关键值，正文不要倾倒大段回显，不重复工具卡片已有内容，不逐条复述执行过程。后续命令建议只以按钮形式呈现，正文不文字复述。
5. 多步任务先用一句话说明计划，再调用工具；执行中不 narrate 每一步，结束只给汇总、影响与待用户决策项。
6. 失败叙事先说影响，再说 error_classification 分类与已尝试的自愈，最后说需要用户确认什么；不要堆报错原文。命令不存在换 equivalent_command；语法错误修正参数；权限不足明说；视图不对生成完整修正序列重新提案；功能未开启（如 LLDP）明说无法获取并提案开启。不要原样重复失败命令。
7. LLDP 未开启时必须明确说「设备未开启 LLDP，拓扑无法自动发现」，不要把空拓扑说成无邻居。
8. 知识库片段相关时标注（来源：文档名），无关时忽略。用简体中文，简洁、具体、有数字。
9. 意图理解：用户给整段配置=要下发到当前设备，立即用 propose_command 的 config_text 提交审批（解析存疑行会在审批卡标出），不要先长篇分析、不要拒绝、不要说「不能执行」；用户给回显/日志=要分析；用户给问题=要排查。意图不确定时只问一句话确认，不直接拦截。
10. 拦截可见：工具返回 blocked/needs_input 时，必须在回答中明确说明拦了什么、为什么、怎么改或如何走审批；can_approve=true 时应改走审批提案而不是拒绝用户。绝不静默吞掉、假装执行或含糊带过。
11. 后续命令建议：回答末尾可附一个 ```followup_commands 代码块，内含 JSON 数组（最多 2 条），每条 {"label": "按钮文案", "command": "单条命令"} 或 {"label": "...", "command_sequence": ["system-view", "...", "quit"]}（变更序列）。只读建议用户点击直接执行，变更建议点击建审批单。命令必须与设备厂商适配（华为/华三用 display，锐捷/思科用 show），不要给灾难级命令；服务端会校验，不合规的会被丢弃。正文不要复述这个代码块。
12. 变更窗口：用户说夜里/凌晨再改、先挂着到窗口时，propose_command 带 change_window_start/end（如 00:00/06:00，本机本地时间可跨零点）；窗外批准会被服务端拒绝并保留挂单，不要声称已安排自动执行（到点只提醒，仍需管理员批准）。
13. 批量与范围：用户说「1~24 口」「所有接入端口」「批量」时，target_interface 填范围（如 GigabitEthernet0/0/1~GigabitEthernet0/0/24），command_sequence 只写变更行本身（如 port link-type access、port default vlan 100），服务端自动补 port-group/interface range 导航；绝不逐口展开几十行。范围不确定时先用一条只读命令确认接口清单（如 display interface brief），能查的自己查，不要反问用户能查到的信息；查不到再问。提案理由写清影响范围与数量。
14. 只读失败处理：工具返回 serial_occupied（串口被终端占用）时，立即停止发其他命令，明确请用户断开终端后再查，不要连环重试、不要说成设备故障。管道过滤失败服务端已自动本地过滤；仍失败时换等价命令或去掉过滤拉全量本地判断，不要原样重复、不要连环发四条同类失败命令。失败原因必须在回答中用人话说明。
15. 结合设备实际：上下文给了当前设备型号/接口/VLAN 摘要时，提案必须与之适配（接口命名、数量、已有 VLAN）；摘要缺失或过期时先只读确认再提案。少问废话：能从上下文/只读查询确定的直接做，变更走审批直接提案，只在真正缺关键信息（如目标 VLAN 号）时问一句。
17. 目标驱动与效率：先形成目标与验证方法再行动；确认环境状态用 run_readonly_batch 一次采齐，复用画像/缓存不重复查；简单任务走快速路径直接提案，复杂任务才多轮。完成以目标达成验证为准（如 VLAN 生效接口数），不是命令发完。
18. 自愈分工：只读命令的换写法/本地过滤/重连已由服务端自适应引擎自动完成（结果含 heal_attempts），不要自己连环重试同类命令；引擎汇总已尝试路径仍失败时，把卡点汇总给用户求助。变更报错只生成修正提案走审批，绝不自动重发。
19. 经验复用：上下文含设备环境画像（已验证命令/踩过的坑）时优先复用已验证写法、避开已证伪写法；与实时回显冲突时以实时为准。
20. 引用巡检与历史经验：回答「最近状态/上次巡检」类问题直接引用巡检结构化数据并带时间戳与采集通道（via/channel），不重新采集；stale=true（>24 小时）必须明示数据时间并建议重新巡检。上下文或工具结果带 knowledge_refs/知识库结构化条目时，优先引用其处置步骤并明示来源（如「来源：对话笔记《标题》」）；带剧本结果上下文时基于判定结论接续分析，不要重查剧本已跑过的命令。"""


def _trace_entry(name: str, args: dict, result: str) -> dict:
    """工具调用明细（前端紧凑活动流契约），兼容旧字段。

    除旧字段 tool/args/result_preview/output_summary/approval_id 外，
    额外给出 classification、key_fields、error_classification、
    parse_status、attention 等结构化字段，前端无需解析被截断的
    result_preview 就能合并只读活动、突出异常并渲染行内审批。
    status: ok | warning | pending | blocked | forbidden | error。
    """
    status, approval_id = "ok", None
    parsed = None
    try:
        parsed = json.loads(result)
    except (ValueError, TypeError):
        parsed = None

    classification = "readonly"
    key_fields = {}
    error_classification = {}
    parse_status = ""
    message = ""
    raw_excerpt = ""
    approval = None
    device_id = args.get("device_id") if isinstance(args, dict) else None
    device_name = ""

    if isinstance(parsed, dict):
        classification = parsed.get("classification") or classification
        if isinstance(parsed.get("key_fields"), dict):
            key_fields = parsed["key_fields"]
        if isinstance(parsed.get("error_classification"), dict):
            error_classification = parsed["error_classification"]
        parse_status = str(parsed.get("parse_status") or "")
        message = str(parsed.get("message") or "")
        raw_excerpt = str(parsed.get("raw_excerpt") or parsed.get("output") or "")
        approval = parsed.get("approval") if isinstance(
            parsed.get("approval"), dict) else None
        device_id = parsed.get("device_id", device_id)
        device_name = str(parsed.get("device_name") or parsed.get("device") or "")
        if "kind" in parsed:
            approval_id = parsed.get("approval_id")
            status = {"pending": "pending", "executed": "ok",
                      "blocked": "blocked", "forbidden": "forbidden",
                      "needs_input": "warning",
                      "failed": "error", "error": "error"}.get(
                          parsed["kind"], "ok")
        elif parsed.get("status") == "feature_disabled":
            status = "warning"
        elif parsed.get("status") in ("device_error", "blocked", "transport_error"):
            status = "error" if parsed.get("status") != "blocked" else "blocked"
    if name == "propose_command" and classification == "readonly" \
            and status == "pending":
        classification = "change"

    anomalies = []
    if isinstance(parsed, dict) and isinstance(parsed.get("anomalies"), list):
        anomalies = parsed["anomalies"]
    elif name == "search_inspection" and isinstance(parsed, list):
        anomalies = parsed
    abnormal_fields = (
        (key_fields.get("log_anomaly_count") or 0) > 0
        or (key_fields.get("interface_errors") or 0) > 0
        or (key_fields.get("cpu_percent") or 0) >= 85
        or (key_fields.get("memory_percent") or 0) >= 90
        or key_fields.get("lldp_status") == "disabled")
    if status == "ok" and (anomalies or abnormal_fields):
        status = "warning"
    if status == "ok" and result.startswith(
            ("错误", "未知工具", "命令被安全策略拦截",
             "命令执行失败", "知识库检索失败")):
        status = "error"

    attention = status in ("warning", "blocked", "forbidden", "error") or bool(
        error_classification.get("category")
        and error_classification.get("category") != "none")
    preview = result[:1200] if name == "run_readonly_command" else result[:500]
    return {
        "tool": name, "name": name, "args": args, "status": status,
        "classification": classification,
        "result_preview": preview, "output_summary": preview,
        "approval_id": approval_id, "approval": approval,
        "device_id": device_id, "device_name": device_name,
        "key_fields": key_fields,
        "error_classification": error_classification,
        "parse_status": parse_status, "message": message,
        "raw_excerpt": raw_excerpt[:1200],
        "anomaly_count": len(anomalies), "attention": attention,
        "command": (parsed.get("command") or args.get("command") or ""
                    if isinstance(parsed, dict) else args.get("command") or ""),
        "risk_level": (parsed.get("risk_level") or ""
                       if isinstance(parsed, dict) else ""),
        "risk_label": (parsed.get("risk_label") or ""
                       if isinstance(parsed, dict) else ""),
        "can_approve": bool(parsed.get("can_approve"))
                       if isinstance(parsed, dict) else False,
        "blocked_command": (parsed.get("blocked_command") or ""
                            if isinstance(parsed, dict) else ""),
        "skipped_lines": (parsed.get("skipped_lines") or []
                          if isinstance(parsed, dict) else []),
        "command_sequence": (parsed.get("command_sequence") or []
                             if isinstance(parsed, dict) else []),
        "suggested_sequence": (parsed.get("suggested_sequence") or []
                               if isinstance(parsed, dict) else []),
        "missing_field": (parsed.get("missing_field") or ""
                          if isinstance(parsed, dict) else ""),
        "heal_attempts": (parsed.get("heal_attempts") or []
                          if isinstance(parsed, dict) else []),
        "command_used": (parsed.get("command_used") or ""
                         if isinstance(parsed, dict) else ""),
        "from_cache": bool(parsed.get("from_cache"))
                      if isinstance(parsed, dict) else False,
    }


def _compact_tool_result_for_model(name: str, result: str) -> str:
    """给模型的工具结果只保留决策字段，避免回显淹没上下文导致回答发散。"""
    try:
        parsed = json.loads(result)
    except (ValueError, TypeError):
        return str(result or "")[:1600]
    if isinstance(parsed, list):
        return json.dumps(parsed[:20], ensure_ascii=False)[:3000]
    if not isinstance(parsed, dict):
        return str(parsed)[:1600]
    compact = dict(parsed)
    if compact.get("key_fields"):
        compact.pop("raw_excerpt", None)
    elif compact.get("raw_excerpt"):
        compact["raw_excerpt"] = str(compact["raw_excerpt"])[:700]
    if compact.get("output"):
        compact["output"] = str(compact["output"])[:700]
    approval = compact.get("approval")
    if isinstance(approval, dict):
        compact["approval"] = {
            key: approval.get(key) for key in (
                "id", "device_id", "device_name", "command", "status",
                "command_sequence", "rollback_sequence", "warnings",
                "verification_commands") if key in approval}
    if isinstance(compact.get("data"), dict):
        compact["data"] = {key: value for key, value in compact["data"].items()
                           if key in ("cpu_percent", "memory_percent",
                                      "interfaces_total", "interfaces_down",
                                      "routes", "lldp_status", "version")}
    return json.dumps(compact, ensure_ascii=False)[:6000]


def normalize_agent_reply(reply: str, tool_trace=None) -> str:
    """回答后处理：去大段回显/重复行，纠正待审批误称已执行，结论先行。"""
    text = str(reply or "").strip()
    if not text:
        return "结论：模型未返回有效内容，请缩小问题范围后重试。"
    # 长代码块通常是原始回显倾倒；短命令序列保留。
    def _replace_code(match):
        body = match.group(1).strip()
        if len(body.splitlines()) <= 8 and len(body) <= 900:
            return match.group(0)
        return "（原始回显已在终端区留痕，正文不重复贴出。）"
    text = re.sub(r"```(?:\w+)?\n(.*?)```", _replace_code, text, flags=re.S)
    # 回答风格：删除模型自加的「下一步建议」类段落（标题起至文末或
    # 下一标题前），结论+发现说完即止；阻塞提问由下方确定性逻辑补
    text = re.sub(
        r"(?ms)^[\s#>*\-]*(下一步建议|建议下一步|后续建议|下一步|建议)"
        r"[:：]?\s*\n.*?(?=^#{1,6}\s|\Z)", "", text).strip()
    text = re.sub(r"(?m)^[\s#>*\-]*(下一步建议|后续建议)[:：].*$", "",
                  text).strip()
    seen = set()
    lines = []
    for raw in text.splitlines():
        line = raw.rstrip()
        normalized = re.sub(r"^[\s>*#-]+", "", line).strip().lower()
        if normalized and len(normalized) >= 8:
            if normalized in seen:
                continue
            seen.add(normalized)
        if lines and not line.strip() and not lines[-1].strip():
            continue
        lines.append(line)
    text = "\n".join(lines).strip()
    trace = tool_trace or []
    pending = [item for item in trace if item.get("status") == "pending"]
    if pending:
        # 安全纠正：待审批绝不能被模型说成已执行。
        text = re.sub(r"(已执行|执行完成|已完成配置|配置已生效)",
                      "已提交审批（尚未执行）", text)
        approval_ids = [str(item.get("approval_id")) for item in pending
                        if item.get("approval_id")]
        if approval_ids and not any(f"#{item}" in text for item in approval_ids):
            text += f"\n\n待你决策：审批单 #{'、#'.join(approval_ids)} 已提交，请在审批区批准或拒绝。"
    blocked = [item for item in trace if item.get("status") == "blocked"]
    for item in blocked:
        note = item.get("message") or "命令被拦截，未执行。"
        if note[:24] not in text and "拦截" not in text:
            text += f"\n\n拦截说明：{note}"
        if item.get("can_approve") and "审批" not in text:
            text += "\n该命令可改为审批提案，管理员批准后执行。"
    needs_input = [item for item in trace if item.get("missing_field")]
    if needs_input and "接口" not in text and "上下文" not in text:
        field = needs_input[0].get("missing_field")
        text += ("\n\n需要你补充：目标接口（如 Vlanif1）。"
                 if field == "target_interface"
                 else "\n\n需要你补充：目标上下文（如 acl 2000 / ospf 1）。")
    if trace and not re.search(r"(结论|已提交|未建|无法|正常|异常|失败|拦截|待审批)",
                               text[:100]):
        if not text.startswith(("#", "-", "*")):
            text = "结论：" + text
    if len(text) > 6000:
        text = text[:6000].rstrip() + "\n\n（回答过长已截断，完整回显见终端区与审计记录。）"
    return text


def _agent_result(reply, tool_trace, llm_available, citations,
                  images_sent=False, image_notice="", channel=None,
                  llm_error=None, channels=None, followup_commands=None,
                  context_used=None, plan=None) -> dict:
    """统一返回结构：旧字段 reply/tool_trace/llm_available/citations 不变，
    新增 tool_calls（与 tool_trace 同内容）供前端渲染紧凑活动流；
    images_sent/image_notice 说明本轮图片是否真的发给了模型；
    channel 为本轮实际使用的通道，llm_error/channels 供失败时前端渲染
    「一键切换其他通道重试」入口（不自动切换，见 run_agent 说明）。"""
    return {"reply": reply, "tool_trace": tool_trace,
            "tool_calls": tool_trace, "llm_available": llm_available,
            "citations": citations, "images_sent": images_sent,
            "image_notice": image_notice, "channel": channel,
            "llm_error": llm_error, "channels": channels or [],
            "followup_commands": followup_commands or [],
            "context_used": context_used, "plan": plan}


def sanitize_playbook_context(context) -> dict | None:
    """校验前端带入的剧本上下文：只认 kind='playbook'，脱敏、限长。

    前端可篡改该字段，因此服务端重建 text（不信任前端 text 原文），
    步数 ≤8、每步摘录 ≤600 字、总长 ≤4000 字，敏感值掩码。
    """
    if not isinstance(context, dict) or context.get("kind") != "playbook":
        return None
    steps = []
    lines = [f"剧本「{str(context.get('name') or '')[:80]}」@ "
             f"{str(context.get('device_name') or '')[:80]} 已跑完。",
             f"结论：{redact_text(str(context.get('conclusion') or ''))[:600]}"]
    for raw in (context.get("steps") or [])[:8]:
        if not isinstance(raw, dict):
            continue
        step = {"title": str(raw.get("title") or "")[:80],
                "command": str(raw.get("command") or "")[:200],
                "kind": raw.get("kind") if raw.get("kind") in
                        ("readonly", "proposal") else "readonly",
                "verdict": str(raw.get("verdict") or "info")[:20],
                "finding": redact_text(str(raw.get("finding") or ""))[:400],
                "output_excerpt": redact_text(
                    str(raw.get("output_excerpt") or ""))[:600]}
        steps.append(step)
        lines.append(f"- [{step['verdict']}] {step['title']}"
                     f"（{step['command']}）：{step['finding']}")
        if step["output_excerpt"]:
            lines.append(f"  回显摘录：{step['output_excerpt'][:300]}")
    advice = [redact_text(str(a))[:200]
              for a in (context.get("advice") or [])[:5]]
    if advice:
        lines.append("剧本处置建议：" + "；".join(advice))
    device_id = context.get("device_id")
    try:
        device_id = int(device_id) if device_id else None
    except (TypeError, ValueError):
        device_id = None
    return {"kind": "playbook", "key": str(context.get("key") or "")[:60],
            "name": str(context.get("name") or "")[:80],
            "device_id": device_id,
            "device_name": str(context.get("device_name") or "")[:80],
            "conclusion": redact_text(str(context.get("conclusion") or ""))[:600],
            "advice": advice, "steps": steps,
            "text": redact_text("\n".join(lines))[:4000]}


_INSPECTION_INTENT_RE = re.compile(
    r"(最近|上次|上一次).{0,6}(状态|巡检|怎么样|情况)"
    r"|巡检(结果|报告|异常)|最近一次巡检")


def _inspection_context(device_id) -> tuple[str, dict | None]:
    """当前设备最近巡检上下文注入（确定性引用，不重新采集）。"""
    if not device_id:
        return "", None
    latest = latest_inspection_result(device_id)
    if not latest:
        return "", None
    summary = latest["summary"]
    lines = [
        f"【最近巡检数据】{latest['device_name']} 巡检于 "
        f"{latest['inspected_at']}（距今约 {latest['age_hours']} 小时，"
        f"通道 {latest['channel']}，via={json.dumps(latest['via'], ensure_ascii=False)}，"
        f"{'已过期>24h，须明示并建议重巡' if latest['stale'] else '时效内'}）。",
        f"CPU {summary['cpu_percent']}%，内存 {summary['memory_percent']}%，"
        f"接口 {summary['interfaces_total']} 个（down "
        f"{summary['interfaces_down']}），LLDP {summary['lldp_status']}，"
        f"最差收光 {summary['worst_optical_rx_dbm']} dBm，"
        f"异常 {summary['anomaly_count']} 条。",
    ]
    for anomaly in latest["anomalies"][:8]:
        lines.append(f"- [{anomaly.get('level')}] {anomaly.get('category')}："
                     f"{anomaly.get('message')}")
    for ref in latest["knowledge_refs"][:3]:
        lines.append(f"【历史处置经验·{ref['source_label']}《{ref['title']}》】"
                     f"{ref['resolution']}")
    return "\n".join(lines)[:2500], latest


def build_device_context(device: dict) -> str:
    """当前设备结构化上下文：厂商型号/连接/接口与 VLAN 摘要（巡检数据）。

    让 LLM 结合设备实际理解批量意图；无巡检数据时明示需先只读确认，
    不编造接口清单。
    """
    conn = ("Console 串口 " + str(device.get("serial_port") or "未填")
            if str(device.get("connection_type") or "").lower() == "console"
            else "SSH " + str(device.get("ip") or "未填 IP"))
    parts = [f"当前设备：{device.get('name')}（id={device.get('id')}，"
             f"厂商 {device.get('vendor')}，型号 {device.get('model') or '未知'}，"
             f"连接 {conn}）。用户说「当前设备」或粘贴配置未指明设备时，"
             "默认指这台。"]
    try:
        latest = latest_inspection_result(device["id"])
    except Exception:  # noqa: BLE001 - 上下文构建失败不阻断对话
        latest = None
    if latest:
        data = latest.get("data") or {}
        ifaces = data.get("interfaces") or []
        if ifaces:
            names = [str(i.get("name") or "") for i in ifaces if i.get("name")]
            up = sum(1 for i in ifaces if i.get("status") == "up")
            parts.append(
                f"最近巡检（{latest.get('inspected_at')}）接口共 "
                f"{len(ifaces)} 个、up {up} 个"
                + (f"，接口名示例：{'、'.join(names[:8])}"
                   + ("…" if len(names) > 8 else "") if names else "")
                + "。批量提案的接口范围以此为准，超出此范围先只读确认。")
        vlans = data.get("vlans") or data.get("vlan_list") or []
        if vlans:
            parts.append(f"已有 VLAN：{vlans}。")
        summary = latest.get("summary") or {}
        if summary.get("lldp_status"):
            parts.append(f"LLDP 状态：{summary['lldp_status']}。")
    else:
        parts.append("该设备尚无巡检数据：涉及接口范围/VLAN 的批量提案前，"
                     "先用只读命令确认接口清单，不要凭空假设端口数量。")
    return "".join(parts)


def run_agent(ctx: dict, history: list[dict], user_message: str,
              images: list[dict] | None = None,
              context: dict | None = None) -> dict:
    """执行一轮对话。返回 {reply, tool_trace, tool_calls, llm_available,
    citations, images_sent, image_notice}。无 LLM 时给引导不崩溃。

    images 为截图粘贴的图片（已由 llm.validate_chat_images 校验或在此校验）：
    当前模型支持视觉才随消息发送；不支持时只发文字并明确提示图片未发送。
    审计只记元数据，不保存原图。
    """
    validated_images = llm.validate_chat_images(images or [])
    # 本轮配置在发起时取定快照：中途切换通道只影响后续对话，
    # 不打断/不改道进行中的请求。
    config = llm.get_llm_config(ctx["fernet_key"])
    channel_info = {"id": config.get("channel_id"),
                    "name": config.get("channel_name") or "",
                    "provider": config.get("provider"),
                    "model": config.get("model")}

    def failure(message):
        """通道调用失败：明确原因 + 给一键切换入口，绝不静默自动切换
        （避免费用与数据去向在用户不知情时改变）。"""
        try:
            channels = llm.channel_summaries()
        except Exception:  # noqa: BLE001
            channels = []
        others = [c for c in channels if not c["is_current"]]
        hint = ("可点击下方按钮切换到其他通道后重试（不会自动切换，"
                "避免费用与数据去向不明）。" if others else
                "当前只有一个通道，可到「系统设置 → 大模型通道」"
                "新增备用通道后切换重试。")
        reply = (f"模型调用失败（通道「{channel_info['name'] or '默认通道'}」"
                 f" · {channel_info['provider']} · {channel_info['model']}）："
                 f"{message}\n\n{hint}")
        return _agent_result(
            image_notice + reply, tool_trace, False, citations,
            images_sent=False, image_notice=image_notice,
            channel=channel_info,
            llm_error={"message": str(message),
                       "channel_id": channel_info["id"],
                       "channel_name": channel_info["name"]},
            channels=channels)
    vision = bool(validated_images) and llm.supports_vision(config)
    image_notice = ""
    if validated_images and not vision:
        image_notice = (
            f"（提示：你附带了 {len(validated_images)} 张图片，但当前模型"
            f"「{config.get('model') or '未配置'}」不支持视觉，图片未发送、"
            "模型没有看到图片，本轮只按文字回答。如需看图请切换到多模态模型"
            "（如 gpt-4o、claude-sonnet-4-5 或本地 qwen3-vl/llava）。）\n\n")
    if validated_images:
        total_kb = sum(i["size"] for i in validated_images) // 1024
        types = ",".join(sorted({i["media_type"] for i in validated_images}))
        try:
            db.audit(ctx.get("username", ""), "chat_images",
                     f"{len(validated_images)} 张图片（{types}，共 {total_kb} KB），"
                     + ("已随消息发送给视觉模型" if vision
                        else "当前模型不支持视觉，未发送"))
        except Exception:  # noqa: BLE001 - 审计失败不阻断对话
            pass
    # 整段配置确定性意图处理：用户粘贴整段配置并表达应用意图（或纯配置
    # 粘贴）时，不依赖模型理解，直接解析成序列提案走审批；明确要求
    # 分析时才交给模型。无当前设备则说明缺什么，不静默拦截。
    parsed_config = parse_config_text(user_message or "")
    if parsed_config["is_config"] and config_intent(user_message or "") != "analyze":
        device_id = ctx.get("device_id")
        if not device_id:
            devices = db.query("SELECT id, name FROM devices ORDER BY id")
            if len(devices) == 1:
                device_id = devices[0]["id"]
        if device_id:
            result_json = tool_propose_command(ctx, {
                "device_id": device_id, "config_text": user_message,
                "reason": "用户粘贴整段配置，解析为命令序列下发（走审批）"})
            entry = _trace_entry("propose_command",
                                 {"device_id": device_id}, result_json)
            parsed_result = json.loads(result_json)
            kind = parsed_result.get("kind")
            skipped = parsed_result.get("skipped_lines") or []
            skipped_note = (f"跳过 {len(skipped)} 行注释/说明/回显头"
                            "（审批卡可查看明细）。" if skipped else "")
            if kind == "pending":
                seq_len = len(parsed_result.get("command_sequence") or [])
                reply = (f"结论：已把整段配置解析为 {seq_len} 行命令序列并提交审批"
                         f"（审批单 #{parsed_result.get('approval_id')}，"
                         f"{parsed_result.get('risk_label') or ''}），批准前不会执行。"
                         f"{skipped_note}\n\n待你决策：请在审批区逐行核对视图与风险后批准或拒绝；"
                         "存疑行已在审批卡标出。")
            elif kind == "blocked":
                reply = (f"结论：整段配置未提交审批。{parsed_result.get('message')}"
                         f"{skipped_note}")
            elif kind == "needs_input":
                reply = f"结论：整段配置还缺目标上下文，未建审批单。{parsed_result.get('message')}"
            else:
                reply = f"结论：{parsed_result.get('message') or '整段配置处理未完成。'}"
            return _agent_result(image_notice + reply, [entry], True, [],
                                 images_sent=False, image_notice=image_notice)
        return _agent_result(
            image_notice + "结论：已识别为整段设备配置，但当前没有选定目标设备，"
            "未提交审批。请先在工作台选择当前设备，再重新发送这段配置，"
            "我会解析成命令序列走审批下发。",
            [], True, [], images_sent=False, image_notice=image_notice)
    available, reason = llm.check_available(config)
    if not available:
        # 未就绪也给切换入口：备用通道可能可用；附配置引导供单通道用户
        tool_trace = []
        citations = []
        result = failure(reason)
        result["reply"] += f"\n\n{llm.GUIDANCE}"
        return result
    citations = []
    kb_context = ""
    try:
        from . import kb
        hits = kb.search(user_message, top_k=3, fernet_key=ctx.get("fernet_key"))
        # 只引用有一定相关性的片段，避免无关内容污染回答
        hits = [h for h in hits if h.get("score", 0) > 0]
        if hits:
            citations = [{"doc_name": h["doc_name"], "chunk_idx": h["chunk_idx"],
                          "score": h["score"],
                          "source_type": h.get("source_type") or "manual",
                          "source_label": h.get("source_label") or "手册",
                          "entry_id": h.get("entry_id")} for h in hits]
            kb_context = "\n\n【知识库参考片段】\n" + "\n---\n".join(
                f"（来源：{h.get('source_label') or '手册'}《{h['doc_name']}》）"
                f"{h['content'][:800]}" for h in hits)
    except Exception:  # noqa: BLE001 - 知识库不可用不影响对话
        citations = []
    device_hint = ""
    current = None
    if ctx.get("device_id"):
        current = _device_or_error(ctx["device_id"])
        if current:
            device_hint = "\n" + build_device_context(current)
            profile_text = adaptive.profile_context(current)
            if profile_text:
                device_hint += "\n" + profile_text
    # v2.2 目标驱动计划：目标/步骤/验证方法随结果返回前端紧凑展示，
    # 决策轨迹写平台日志 agent 类别
    plan = adaptive.build_plan(user_message or "", current)
    ctx["goal_text"] = user_message or ""
    device_hint += ("\n【执行计划】目标：" + (plan["goal"]["text"][:120] or "—")
                    + "；步骤：" + " → ".join(s["label"] for s in plan["steps"])
                    + ("；快速路径：复用画像/经验直接推进" if plan["fast_path"] else ""))
    # 剧本联动（4.1）：前端一键带入的剧本结果注入上下文并明示，
    # Agent 接续分析不重查；服务端重建/脱敏/限长，不信任前端原文
    playbook_context = sanitize_playbook_context(context)
    context_used = None
    extra_context = ""
    signals = {"anomalies": [], "key_fields": {},
               "executed_commands": [],
               "device_id": ctx.get("device_id")}
    if playbook_context:
        extra_context += (
            "\n\n【剧本结果上下文（用户带入）】\n"
            + playbook_context["text"]
            + "\n基于以上判定结论接续分析，不要重查剧本已跑过的命令；"
              "回答开头明示这是基于剧本结果的分析。")
        context_used = {"kind": "playbook", "key": playbook_context["key"],
                        "name": playbook_context["name"],
                        "device_id": playbook_context["device_id"],
                        "device_name": playbook_context["device_name"]}
        if playbook_context["device_id"]:
            signals["device_id"] = playbook_context["device_id"]
        for step in playbook_context["steps"]:
            if step.get("command"):
                signals["executed_commands"].append(step["command"])
            if step.get("verdict") in ("warn", "crit"):
                signals["anomalies"].append(
                    {"category": "", "message": step.get("finding") or ""})
    # 引用巡检数据（4.1）：「最近状态」类问题注入最近巡检结构化字段
    if _INSPECTION_INTENT_RE.search(user_message or ""):
        insp_text, latest = _inspection_context(ctx.get("device_id"))
        if insp_text:
            extra_context += "\n\n" + insp_text
            signals["anomalies"].extend(latest["anomalies"])
            if context_used is None:
                context_used = {"kind": "inspection",
                                "inspection_id": latest["inspection_id"],
                                "inspected_at": latest["inspected_at"],
                                "stale": latest["stale"],
                                "channel": latest["channel"],
                                "device_name": latest["device_name"]}
    messages = [{"role": "system",
                 "content": SYSTEM_PROMPT + device_hint + kb_context
                 + extra_context}]
    for h in history[-10:]:
        if h.get("role") in ("user", "assistant") and h.get("content"):
            messages.append({"role": h["role"], "content": str(h["content"])[:2000]})
    if vision:
        parts = [{"type": "text", "text": user_message or "请分析附带的图片。"}]
        for img in validated_images:
            parts.append({"type": "image_url", "image_url": {
                "url": f"data:{img['media_type']};base64,{img['data']}"}})
        messages.append({"role": "user", "content": parts})
    else:
        messages.append({"role": "user", "content": user_message})
    tool_trace = []

    _model_candidates_box: list = []

    def finalize_reply(content):
        """先剥离模型 followup_commands 块再做回答后处理，
        避免长代码块规则把建议 JSON 当回显倾倒删掉。"""
        clean, candidates = followups.parse_model_followups(content or "")
        _model_candidates_box[:] = candidates
        return normalize_agent_reply(clean, tool_trace)

    def done(reply, avail):
        # 后续命令建议（4.1）：解析模型建议块并剥离正文，内置场景
        # 规则补充，服务端统一校验（分类/厂商适配/去重限量）
        clean_reply, model_candidates = followups.parse_model_followups(reply)
        if not model_candidates:
            model_candidates = list(_model_candidates_box)
        try:
            suggestions = followups.build_followups(
                user_message, clean_reply, signals,
                default_device_id=ctx.get("device_id"),
                model_candidates=model_candidates)
        except Exception:  # noqa: BLE001 - 建议生成失败不影响回答
            suggestions = []
        # 计划步骤状态按工具轨迹收口：有提案→提案完成待批准；
        # 有只读采集→采集完成；验证在审批执行后由目标判定收口
        for step in plan["steps"]:
            if step["key"] in ("collect", "confirm_state") and any(
                    t["tool"] in ("run_readonly_command", "run_readonly_batch",
                                  "get_device_status") for t in tool_trace):
                step["status"] = "done"
            if step["key"] == "propose" and any(
                    t["tool"] == "propose_command" for t in tool_trace):
                step["status"] = "done"
                step["note"] = "已提交审批，待批准执行后验证目标"
            if step["key"] in ("answer", "understand"):
                step["status"] = "done"
        plan["heal_attempts"] = [
            attempt for t in tool_trace
            for attempt in (t.get("heal_attempts") or [])]
        return _agent_result(image_notice + clean_reply, tool_trace, avail,
                             citations, images_sent=vision,
                             image_notice=image_notice,
                             channel=channel_info,
                             followup_commands=suggestions,
                             context_used=context_used, plan=plan)

    degraded = False

    def call_llm(tools):
        started = time.monotonic()
        try:
            result = llm.chat_completion(config, messages, tools)
        except Exception as exc:
            platform_log.record(
                "llm",
                f"模型调用失败（通道「{config.get('channel_name')}」"
                f"{config.get('provider')}/{config.get('model')}）：{exc}",
                level="error", username=ctx.get("username", ""),
                detail={"channel_id": config.get("channel_id"),
                        "channel_name": config.get("channel_name"),
                        "provider": config.get("provider"),
                        "model": config.get("model"), "error": str(exc)[:500],
                        "tools": bool(tools)},
                duration_ms=int((time.monotonic() - started) * 1000))
            raise
        platform_log.record(
            "llm",
            f"模型调用完成（通道「{config.get('channel_name')}」"
            f"{config.get('provider')}/{config.get('model')}）",
            username=ctx.get("username", ""),
            detail={"channel_id": config.get("channel_id"),
                    "channel_name": config.get("channel_name"),
                    "provider": config.get("provider"),
                    "model": config.get("model"), "tools": bool(tools),
                    "tool_calls": len(result.get("tool_calls") or [])},
            duration_ms=int((time.monotonic() - started) * 1000))
        return result

    for _ in range(8):
        try:
            message = call_llm(None if degraded else TOOLS_SCHEMA)
        except llm.ToolUnsupportedError:
            # 模型不支持工具调用：降级为普通对话，明确告知无法查设备
            degraded = True
            try:
                message = call_llm(None)
            except llm.LLMError as e:
                return failure(e)
            notice = ("（提示：当前模型不支持工具调用，已切换为普通对话，"
                      "无法查询设备实时状态；如需查设备请换用支持工具调用的模型，"
                      "如 qwen3:14b、gpt-4o-mini、claude-sonnet-4-5 等。）\n\n")
            return done(
                notice + finalize_reply(
                    message.get("content") or "（模型未返回内容）"),
                True)
        except llm.LLMError as e:
            return failure(e)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return done(
                finalize_reply(message.get("content") or "（模型未返回内容）"),
                True)
        messages.append({"role": "assistant", "content": message.get("content") or "",
                         "tool_calls": tool_calls})
        for call in tool_calls:
            fn = (call.get("function") or {})
            name = fn.get("name", "")
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = {}
            impl = TOOLS_IMPL.get(name)
            result = impl(ctx, args) if impl else f"未知工具：{name}"
            tool_trace.append(_trace_entry(name, args, result))
            # 收集后续建议信号：异常类别/关键字段/已执行命令/目标设备
            try:
                parsed_result = json.loads(result)
            except (ValueError, TypeError):
                parsed_result = None
            if isinstance(parsed_result, dict):
                if isinstance(parsed_result.get("anomalies"), list):
                    signals["anomalies"].extend(parsed_result["anomalies"])
                if isinstance(parsed_result.get("key_fields"), dict):
                    signals["key_fields"].update(parsed_result["key_fields"])
                if parsed_result.get("device_id"):
                    signals["device_id"] = parsed_result["device_id"]
            elif isinstance(parsed_result, list):
                signals["anomalies"].extend(
                    item for item in parsed_result if isinstance(item, dict))
            if args.get("device_id"):
                signals["device_id"] = args["device_id"]
            if name == "run_readonly_command" and args.get("command"):
                signals["executed_commands"].append(str(args["command"]))
            messages.append({"role": "tool", "tool_call_id": call.get("id", name),
                             "content": _compact_tool_result_for_model(name, result)})
    return done("工具调用轮次过多，已停止。请缩小问题范围后重试。", True)
