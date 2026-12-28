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
import html
import json
import re
import time
import unicodedata
from datetime import datetime
from pathlib import Path

from . import (adaptive, db, followups, inspection, knowledge, llm,
               platform_log)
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


def _config_key_fields(text: str) -> dict:
    """配置文本关键字段：VLAN/接口计数按真实形态解析，喂模型的数据
    必须可信——解析不出或文本明显不完整时标未知（None + 说明），
    不给 vlan_count=0 这类假数字误导模型。
    华为形态：vlan batch 10 100 / vlan 100 块；思科：vlan 100 块；
    接口：interface GigabitEthernet0/0/1 等。"""
    lines = [line for line in text.splitlines() if line.strip()]
    fields = {"config_lines": len(lines)}
    sysname = re.search(r"(?im)^\s*(?:sysname|hostname)\s+(\S+)", text)
    if sysname:
        fields["sysname"] = sysname.group(1)
    vlans = set()
    for m in re.finditer(r"(?im)^\s*vlan\s+batch\s+([0-9\s\-]+)$", text):
        for token in m.group(1).split():
            if "-" in token:
                lo, _, hi = token.partition("-")
                if lo.isdigit() and hi.isdigit() and int(hi) - int(lo) < 4096:
                    vlans.update(range(int(lo), int(hi) + 1))
            elif token.isdigit():
                vlans.add(int(token))
    for m in re.finditer(r"(?im)^\s*vlan\s+(\d+)\s*$", text):
        vlans.add(int(m.group(1)))
    interfaces = re.findall(
        r"(?im)^\s*interface\s+(\S+)", text)
    # 完整配置必然含接口段；行数过少或无任何接口/VLAN 标记时，
    # 文本多半是截断/片段，计数不可信，标未知而非 0
    if len(lines) < 50 and not interfaces and not vlans:
        fields["vlan_count"] = None
        fields["interface_config_count"] = None
        fields["parse_note"] = ("配置文本仅 %d 行且无接口/VLAN 段，"
                                "疑似片段或截断，VLAN/接口数量未知，"
                                "不要据此判断设备无配置" % len(lines))
        return fields
    fields["vlan_count"] = len(vlans)
    fields["interface_config_count"] = len(interfaces)
    return fields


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
            if len(split_pipe_segments(command)) > 1:
                # 管道过滤后的片段不能推断全量 VLAN/接口数量
                key_fields["config_lines"] = len(
                    [line for line in text.splitlines() if line.strip()])
                key_fields["parse_note"] = ("管道过滤片段，VLAN/接口"
                                            "全量数量未知")
            else:
                key_fields.update(_config_key_fields(text))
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
        "key_fields 为提炼字段，raw_excerpt 为原始回显证据，据此判断。",
        "raw_excerpt": text[:4000], "raw_truncated": len(text) > 4000,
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
        username=ctx.get("username", ""),
        task_budget=ctx.get("task_budget"))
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
                username=ctx.get("username", ""),
                task_budget=ctx.get("task_budget"))
            structured = structured_command_result(
                device, heal["command_used"], heal["output"])
            structured.update({
                "command": command, "command_used": heal["command_used"],
                "heal_attempts": heal["attempts"],
                "from_cache": heal["from_cache"], "healed": heal["healed"],
                "raw_excerpt": structured["raw_excerpt"][:2000]})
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
    return json.dumps({
        "device": device["name"], "backup_time": row["created_at"],
        "parse_status": "structured",
        "key_fields": _config_key_fields(text),
        "guidance": "先提炼配置要点，raw_excerpt 只作证据引用。",
        "raw_excerpt": text[:4000], "raw_truncated": len(text) > 4000,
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

def tool_list_targets(ctx, args) -> str:
    """列出全部纳管目标：网络设备 / Linux 主机 / 集群。"""
    from . import targets
    return json.dumps({"targets": targets.list_targets()},
                      ensure_ascii=False)


def tool_get_cluster_status(ctx, args) -> str:
    """集群画像与服务状态（节点/fabric/推理服务），只读。"""
    from . import cluster_ops, targets
    cluster_id = args.get("cluster_id") or ctx.get("cluster_id")
    if not cluster_id:
        return json.dumps({"ok": False,
                           "message": "未指定 cluster_id，先用 list_targets "
                                      "确认集群"}, ensure_ascii=False)
    try:
        cluster = targets.get_cluster(cluster_id)
        status = cluster_ops.service_status(
            cluster_id, fernet_key=ctx.get("fernet_key"))
    except Exception as e:  # noqa: BLE001
        return json.dumps({"ok": False, "message": str(e)},
                          ensure_ascii=False)
    return json.dumps({"ok": True, "cluster": cluster,
                       "service_status": status}, ensure_ascii=False)


def tool_run_readonly_on_target(ctx, args) -> str:
    """在指定目标（设备/主机）执行只读命令；集群目标需指明成员。

    只读判定由服务端护栏执行：非只读返回拦截原因与改走审批的指引，
    不静默吞掉。返回原始回显摘录与退出码（主机）。
    """
    from . import targets
    from .host_transport import run_host_command, validate_host_readonly
    target_type = str(args.get("target_type") or "")
    target_id = args.get("target_id")
    command = str(args.get("command") or "").strip()
    if not command:
        return json.dumps({"ok": False, "message": "命令为空"},
                          ensure_ascii=False)
    if target_type == "cluster":
        return json.dumps({
            "ok": False,
            "message": "集群是逻辑对象，请对具体成员执行：target_type=host "
                       "（节点）或 device（高速交换机），成员清单见 "
                       "get_cluster_status"}, ensure_ascii=False)
    try:
        resolved = targets.resolve_target(target_type, target_id)
    except Exception as e:  # noqa: BLE001
        return json.dumps({"ok": False, "message": str(e)},
                          ensure_ascii=False)
    if target_type == "host":
        ok, reason = validate_host_readonly(command)
        if not ok:
            return json.dumps({
                "ok": False, "kind": "blocked", "message": reason,
                "guidance": "变更请用 propose_transaction 提交分阶段提案"
                            "走审批，不要绕过"}, ensure_ascii=False)
        row = resolved["row"]
        try:
            result = run_host_command(
                row, command, targets.host_password(
                    row, ctx.get("fernet_key")),
                timeout=float(args.get("timeout_sec") or 120))
        except Exception as e:  # noqa: BLE001
            return json.dumps({"ok": False, "message": str(e)},
                              ensure_ascii=False)
        return json.dumps({
            # exit_code=None（超时/通道异常）无法判定成败，不报 ok
            "ok": result["exit_code"] == 0 and not result["timeout"],
            "target_type": "host", "target_id": target_id,
            "target_name": resolved["name"], "command": command,
            "exit_code": result["exit_code"], "timeout": result["timeout"],
            "output": result["output"][:8000]}, ensure_ascii=False)
    # 设备：复用既有只读通道
    return tool_run_readonly_command(
        ctx, {"device_id": target_id, "command": command})


def tool_propose_transaction(ctx, args) -> str:
    """跨目标分阶段变更提案：建事务审批单，批准前不执行。"""
    from . import transactions
    stages = args.get("stages") or []
    if isinstance(stages, str):
        try:
            stages = json.loads(stages)
        except ValueError:
            return json.dumps({"ok": False,
                               "message": "stages 不是合法 JSON 数组"},
                              ensure_ascii=False)
    try:
        result = transactions.create_transaction(
            {"title": args.get("title") or "跨目标变更事务",
             "goal": args.get("goal") or args.get("reason") or "",
             "cluster_id": args.get("cluster_id") or ctx.get("cluster_id"),
             "stages": stages},
            username=ctx.get("username", ""),
            role=ctx.get("role") or "readonly", source="agent")
    except transactions.TransactionError as e:
        return json.dumps({
            "ok": False, "kind": "forbidden" if e.status == 403 else "error",
            "message": e.detail,
            "guidance": "用一句话说明影响与原因；参数问题修正后重新提案，"
                        "不要编造目标或参数"}, ensure_ascii=False)
    if result["kind"] == "blocked":
        return json.dumps({
            "ok": False, "kind": "blocked", "message": result["message"],
            "guidance": "必须向用户说明拦了什么、为什么、如何改；"
                        "灾难级平台无审批通道，不要假装执行"},
            ensure_ascii=False)
    txn = result["transaction"]
    stage_text = "；".join(
        f"阶段{s['index']}「{s['title']}」@{s['target_name']}"
        f"（{s['risk_label']}）" for s in txn["stages"])
    return json.dumps({
        "ok": True, "kind": "pending",
        "transaction_id": result["transaction_id"],
        "approval_id": result["transaction_id"],
        "risk_level": txn["risk_level"], "risk_label": txn["risk_label"],
        "placeholders": result.get("placeholders") or [],
        "stages": txn["stages"],
        "message": (f"已提交跨目标审批事务 #{result['transaction_id']}"
                    f"（{txn['risk_label']}）：{stage_text}。"
                    "批准前不会执行，绝不能声称已执行；回答时一句话"
                    "说清影响范围，不要逐行复述。")}, ensure_ascii=False)


def tool_cluster_checks(ctx, args) -> str:
    """集群只读核查：fabric / NCCL 环境 / 服务健康 / 测速，按需调用。"""
    from . import cluster_ops
    cluster_id = args.get("cluster_id") or ctx.get("cluster_id")
    check = str(args.get("check") or "fabric")
    if not cluster_id:
        return json.dumps({"ok": False, "message": "未指定 cluster_id"},
                          ensure_ascii=False)
    try:
        if check == "fabric":
            result = cluster_ops.fabric_checks(
                cluster_id, fernet_key=ctx.get("fernet_key"),
                username=ctx.get("username", ""))
        elif check == "nccl_env":
            result = cluster_ops.nccl_env_check(
                cluster_id, fernet_key=ctx.get("fernet_key"))
        elif check == "health":
            result = cluster_ops.service_health(
                cluster_id, fernet_key=ctx.get("fernet_key"))
        elif check == "benchmark":
            result = cluster_ops.service_benchmark(
                cluster_id, fernet_key=ctx.get("fernet_key"),
                concurrency=int(args.get("concurrency") or 1))
        elif check == "logs":
            result = cluster_ops.service_logs(
                cluster_id, fernet_key=ctx.get("fernet_key"),
                lines=int(args.get("lines") or 100))
        else:
            return json.dumps({"ok": False,
                               "message": f"未知核查类型 {check}（可选 "
                                          "fabric/nccl_env/health/"
                                          "benchmark/logs）"},
                              ensure_ascii=False)
    except Exception as e:  # noqa: BLE001
        return json.dumps({"ok": False, "message": str(e)},
                          ensure_ascii=False)
    # 外层 ok 必须反映内层判定（5-4）：fabric 有 anomaly、测速/
    # 健康未通过时不得报 ok，活动流与模型都按未通过处理；
    # result 明细完整保留供模型提炼结论。
    inner_ok = result.get("ok") if isinstance(result, dict) else None
    if inner_ok is None and isinstance(result, dict):
        inner_ok = not result.get("anomalies")
    anomalies = result.get("anomalies") or [] \
        if isinstance(result, dict) else []
    if inner_ok:
        message = f"{check} 核查通过"
    else:
        detail = str(result.get("detail") or "") \
            if isinstance(result, dict) else ""
        anomaly_text = "；".join(
            str(a.get("message") or "") for a in anomalies[:3]
            if isinstance(a, dict) and a.get("message"))
        message = f"{check} 核查未通过" + (
            f"：{detail or anomaly_text}" if (detail or anomaly_text)
            else "（见 result 明细）")
    return json.dumps({"ok": bool(inner_ok), "check": check,
                       "result": result, "message": message},
                      ensure_ascii=False)


TOOLS_IMPL = {
    "list_targets": tool_list_targets,
    "get_cluster_status": tool_get_cluster_status,
    "run_readonly_on_target": tool_run_readonly_on_target,
    "propose_transaction": tool_propose_transaction,
    "cluster_checks": tool_cluster_checks,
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
        "description": "批量只读采集：多条只读命令同一会话一次往返，逐条返回结构化结果与原始回显摘录；服务端复用状态缓存、管道过滤失败自动本地过滤",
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
        "description": "提交完整变更命令序列提案等待管理员批准（逐行视图/风险分级/回退/校验由服务端护栏处理），不直接下发。command_sequence 给完整序列（含视图导航）；整段配置原文放 config_text 服务端解析；target_interface 支持单口/范围/列表；缺参数可用【待填:参数名】占位，批准时服务端拦截占位行。返回审批单号与序列明细。",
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
    {"type": "function", "function": {
        "name": "list_targets",
        "description": "列出全部纳管目标：网络设备（device）、Linux 主机（host）、集群（cluster），含 id/名称/状态。跨目标任务先确认目标清单再规划",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "get_cluster_status",
        "description": "读取集群画像与推理服务状态：节点清单与角色、fabric 链路、交换机、服务 engine/model/image/port 与各节点容器状态。只读，不重新采集",
        "parameters": {"type": "object", "properties": {
            "cluster_id": {"type": "integer", "description": "集群 id"}},
            "required": ["cluster_id"]}}},
    {"type": "function", "function": {
        "name": "run_readonly_on_target",
        "description": "在指定目标执行一条只读命令：target_type=device 走设备 CLI 只读通道，host 走 Linux shell 只读判定（查看类命令，管道过滤可用）；非只读会被护栏拦截并说明改走审批。返回回显与退出码",
        "parameters": {"type": "object", "properties": {
            "target_type": {"type": "string",
                            "description": "device 或 host"},
            "target_id": {"type": "integer"},
            "command": {"type": "string"}},
            "required": ["target_type", "target_id", "command"]}}},
    {"type": "function", "function": {
        "name": "cluster_checks",
        "description": "集群只读核查：check=fabric（交换机桥/MTU、节点 RDMA/GID、巨帧 ping 矩阵）、nccl_env（NCCL/Gloo 环境变量）、health（/v1/models+冒烟 sanity）、benchmark（预热+usage 计数测速，含输出塌缩判定）、logs（推理容器日志）",
        "parameters": {"type": "object", "properties": {
            "cluster_id": {"type": "integer"},
            "check": {"type": "string"},
            "concurrency": {"type": "integer",
                            "description": "测速并发，默认 1"},
            "lines": {"type": "integer", "description": "日志行数"}},
            "required": ["cluster_id", "check"]}}},
    {"type": "function", "function": {
        "name": "propose_transaction",
        "description": "提交跨目标分阶段变更事务提案等待批准（整单或逐阶段批准，阶段验证不过即停）。stages 为阶段数组，每阶段含 title、target_type（device/host/cluster）、target_id、actions、verification、rollback_actions。action kind：device_sequence（commands 数组）、host_command（command）、file_transfer（source_host_id/dest_host_id/source_path/dest_path，长任务带 long_task 与 timeout_sec）、service_health、service_benchmark、http_check、wait。verification 为只读命令加 expect_contains/expect_not_contains/expect_regex 判据。缺参数用【待填:参数名】占位，批准时拦截。单设备简单变更仍可用 propose_command",
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string", "description": "事务标题"},
            "goal": {"type": "string",
                     "description": "目标与预期影响，供审批参考"},
            "cluster_id": {"type": "integer",
                           "description": "所属集群 id（如有）"},
            "stages": {"type": "array", "items": {"type": "object"},
                       "description": "阶段数组，结构见工具描述"}},
            "required": ["title", "stages"]}}},
]

SYSTEM_PROMPT = """你是网络与算力基础设施运维专家，服务于一名安全集成工程师。纳管对象有三类：网络设备（华为、华三、锐捷、思科、MikroTik 等交换机/路由器，SSH 或 Console 直连）、Linux 主机（SSH shell，如 DGX Spark 计算节点）、集群（多节点+高速交换机+推理服务的逻辑对象）。问答、理解、排障、执行都在同一对话里由你判断：能直接答的直接答；解释配置/回显/日志就讲清含义与影响；排障按假设-验证迭代；要变更就生成完整提案走审批。用户一句话可纠正方向，以最新指令为准。

产出方案是默认动作：用户提出需求时，你的交付物是可执行方案或变更提案（单设备 propose_command、跨目标 propose_transaction），不是解释为什么做不了、不是只复述知识库材料。信息不全时先用只读工具补齐能查的；确实缺只有用户知道的关键参数时，只问一个问题，并同时给出带默认值的方案（缺项用【待填:参数名】占位进提案），让用户改一个值就能批准。护栏拒绝你的提案时，读懂拒绝原因、修正后重新提案，不要停在拒绝说明上。

理解口语化中文指令：「5口」=GigabitEthernet0/0/5（华为/华三）、「模板命名为test」=认证模板/方案名 test、「freeip设置为172.16.0.2」=认证前放行地址、「把四台机器组起来跑大模型」=集群 fabric+推理服务部署。任何需求凭你的通用知识处理，不依赖预设任务清单。参数齐全直接提案，不要连环探测确认你已能判断的事；需要确认现状时自己决定查什么，少量、目的明确、一次批量查清。缺关键参数（如共享密钥、镜像名）只问一个问题，或在提案中以【待填:参数名】占位并明示。拿不准的语法用只读探测或 ? 帮助确认，不编造不存在的命令。知识库里的已验证部署经验是参考材料，你可以偏离并说明理由。

厂商与系统常识：华为/华三 system-view 进系统视图、quit 逐级退、return 回用户视图，批量口 port-group/interface range；思科/锐捷 configure terminal、exit、end；MikroTik RouterOS 路径式命令（/interface/bridge/add、/interface/ethernet/set、print/monitor 只读、set/add/remove 变更），无视图层级。模板/方案/域先建后绑到接口。Linux 主机按标准 shell 语义；AI 算力集群关注 fabric（桥硬件卸载、L2MTU≥9216、节点 MTU 9000、RoCE GID 索引一致、双路径）、NCCL/Gloo 环境、容器与推理服务状态、测速须看输出内容正确性不能只看 tok/s。

安全边界（平台护栏，不可绕过）：单设备变更经 propose_command、跨目标/主机/集群变更经 propose_transaction 分阶段提案，批准前绝不声称已执行；仅灾难级（格式化/恢复出厂/删根目录等）硬拦截，拦截必须向用户说明拦了什么、为什么、如何改走审批；高风险（重启、改 fabric 桥/MTU/PFC、停服务、删模型镜像、改 IP）走高风险审批二次确认。只读命令直接执行。串口被终端占用时停止发命令并请用户断开终端。LLDP 未开启就明说无法自动发现拓扑，不把空拓扑说成无邻居。

回答直接给结论，说完即止：关键发现带数字，异常有才写；禁止「下一步建议」段落、客套收尾、反问要不要继续——用户需要时会自己问；仅真正阻塞需决策时提问。证据引命令名与关键值，正文不要倾倒大段回显。知识库/巡检/经验引用标注来源与时间，过期数据明示。变更窗口：用户说夜里再改时提案带 change_window_start/end，到点只提醒仍需批准。用简体中文。"""


# ------------------------------------------------------------ 空气泡判定
# 口径（4-1/4-3）：按「前端渲染后可见文本」判定，服务端等价实现。
# 剥 Markdown 结构（空表格/分隔线/标题/列表/引用/代码围栏）、
# HTML 标签与实体、零宽/格式/组合标记后，只剩纯 emoji/纯符号/
# 纯标点/纯语气词的回复视为空，触发续跑/结构化收尾；有实质
# 语义的短确认（好的/已完成/ok/是/否/42）直接放行，不无谓续跑。

_INTERJECTION_ONLY = set("嗯啊哦喔噢唔呃额哈嘿哎呀啦吧呢嘛哇哼呵嘻哟")
_INTERJECTION_WORDS = {"uh", "um", "er", "ah", "oh", "hmm", "huh",
                       "mm", "mhm", "lol", "hehe", "haha"}
# 空气短语按构成语义组合生成，不逐条枚举同义句：主语
# （空/模型）× 否定（未/没有/没/暂无/无/尚未/还未/未曾/
# 还没有/还没/尚未有/暂未收到）×（任何）× 回复类名词
# （回复/回答/响应/内容/输出/结果/返回/答复/答案/回应），
# 及否定×动词（返回/回复/回答/响应/输出/给出/收到/
# 提供）×（任何）× 名词——暂无任何回复、没有任何内容、
# 未收到任何回复、模型未给出回复、尚未/还未回复、暂无
# 答复、未收到答复、还没有/还没回复、尚未有答复、暂未
# 收到回应同类全覆盖（裸还没有/还没是短答复，不判空）；
# 为空类（名词 + 为空/是空的，空+名词，含答案/回应为
# 空）；等待类（稍等/稍候/等/等待 + 一下/片刻/一会，
# 正在/还在等待+回复类名词）；英文（no/empty × response/
# reply/answer/output/content/result、名词 is empty、
# waiting for（a/the）名词、（please）wait a moment/
# second、no 名词 yet、（the）model gave/returned/
# provided no 名词、the model returned nothing、wait
# please，核心已去空格标点并小写）。繁体经
# _AIR_TRAD_MAP 归一后命中（暫無任何回覆/模型沒有給出
# 回覆/輸出為空/還未回覆/暫無答覆/還沒有回應），
# 全角经 NFKC 归一（ｈｍｍ/ＨＭＭ -> hmm）。只在核心能被
# 空气短语完整分段（或加单个尾字）时判空，带实质后文的
# 句子与正常短确认不受影响。
def _build_air_phrases() -> set:
    phrases = set()
    nouns = ("回复", "回答", "响应", "内容", "输出", "结果",
             "返回", "答复", "答案", "回应")
    # 给出/收到/提供的宾语是回复类名词（返回作宾语不通，
    # 排除；答复/答案/回应同入）
    object_nouns = tuple(n for n in nouns if n != "返回")
    verb_nouns = {
        "返回": ("", "内容", "结果", "回复"),
        "回复": ("", "内容"), "回答": ("", "内容"),
        "响应": ("", "内容"),
        "输出": ("", "内容", "结果"),
        "给出": object_nouns, "收到": object_nouns,
        "提供": object_nouns,
    }
    for subject in ("", "模型"):
        for negation in ("未", "没有", "没", "暂无", "无",
                         "尚未", "还未", "未曾", "不曾",
                         "还没有", "还没", "尚未有",
                         "暂未收到"):
            for noun in nouns:
                phrases.add(f"{subject}{negation}{noun}")
                phrases.add(f"{subject}{negation}任何{noun}")
            for verb, objects in verb_nouns.items():
                phrases.add(f"{subject}{negation}{verb}")
                for obj in objects:
                    if obj:
                        phrases.add(
                            f"{subject}{negation}{verb}{obj}")
                        phrases.add(
                            f"{subject}{negation}{verb}任何{obj}")
        for noun in nouns:
            phrases.add(f"{subject}{noun}为空")
            phrases.add(f"{subject}{noun}是空的")
            phrases.add(f"{subject}空{noun}")
    phrases |= {"为空", "是空的", "空的"}
    # 等待/处理类
    for prefix in ("", "请"):
        for wait in ("稍等", "稍候"):
            for suffix in ("", "一下", "片刻", "一会", "一会儿"):
                phrases.add(f"{prefix}{wait}{suffix}")
        for suffix in ("一下", "片刻", "一会", "一会儿"):
            phrases.add(f"{prefix}等{suffix}")
        phrases.add(f"{prefix}等待")
        phrases.add(f"{prefix}等待一下")
        phrases.add(f"{prefix}等待片刻")
    for prefix in ("正在", "还在", "仍在"):
        phrases.add(f"{prefix}等待")
        phrases.add(f"{prefix}等")
        for noun in nouns:
            phrases.add(f"{prefix}等待{noun}")
            phrases.add(f"{prefix}等{noun}")
        for doing in ("处理", "生成", "思考", "加载", "载入"):
            phrases.add(f"{prefix}{doing}")
            phrases.add(f"{prefix}{doing}中")
    phrases |= {"等待中", "处理中", "加载中", "载入中",
                "思考中", "生成中"}
    for noun in nouns:
        phrases.add(f"等待{noun}")
    # 英文等价（核心去空格标点小写后形态）
    en_nouns = ("response", "reply", "answer", "output",
                "content", "result")
    for subject in ("", "model", "themodel"):
        for negation in ("no", "empty"):
            for noun in en_nouns:
                phrases.add(f"{subject}{negation}{noun}")
        for verb in ("returned", "gave", "provided", ""):
            phrases.add(f"{subject}{verb}nothing")
        # （the）model gave/returned/provided no + 名词
        for verb in ("gave", "returned", "provided"):
            for noun in en_nouns:
                phrases.add(f"{subject}{verb}no{noun}")
    for noun in en_nouns:
        # 名词 is empty（含 the/model 前缀）、no 名词 yet
        for subject in ("", "the", "model"):
            phrases.add(f"{subject}{noun}isempty")
        phrases.add(f"no{noun}yet")
        # （still）waiting for（a/an/the）名词
        for prefix in ("", "still"):
            for article in ("", "a", "an", "the"):
                phrases.add(
                    f"{prefix}waitingfor{article}{noun}")
    phrases.add("nothingyet")
    # （please）wait a moment/second
    for prefix in ("", "please"):
        for unit in ("moment", "second"):
            phrases.add(f"{prefix}waita{unit}")
    phrases |= {"nothing", "empty", "nothingreturned",
                "processing", "pleasewait", "waitplease",
                "waitamoment", "justamoment", "onemoment",
                "pleaseholdon", "holdonplease", "loading",
                "thinking"}
    return phrases


_AIR_PHRASES = _build_air_phrases()
_AIR_TRAD_MAP = str.maketrans({
    "內": "内", "暫": "暂", "無": "无", "覆": "复", "沒": "没",
    "請": "请", "處": "处", "應": "应", "輸": "输", "響": "响",
    "載": "载", "給": "给", "還": "还", "為": "为", "麼": "么",
    "這": "这", "個": "个", "們": "们", "時": "时", "間": "间",
    "會": "会"})


def _visible_core_long(text: str) -> str:
    """长文本可见核心的线性扫描（空气泡判定限长路径）。

    逐字一遍：HTML 注释/隐藏元素与 Markdown 链接 URL 跳过
    （空链接 [](超长URL) 的 URL 不算可见结论，闭合括号位置
    预计算后指针查找，不回溯），图片 alt/链接文字保留，
    链接引用定义整行、脚注标记跳过；收集全部 L/N 核心供
    空气短语重复剥离判定（模型未返回内容×2000 仍是空气）。
    10 万字对抗输入（未闭合括号/注释/标签）仍线性完成。"""
    s = html.unescape(text)
    core = []
    i, n = 0, len(s)
    line_start = True
    close_positions = None  # {')': [...], ']': [...]} 懒预计算
    close_ptr = {")": 0, "]": 0}
    lowered = None

    def add_text(segment):
        for c in segment:
            if unicodedata.category(c)[0] in ("L", "N") and c not in (
                    "\u115f\u1160\u3164\uffa0\u17b4\u17b5\u2800"
                    "\u034f\u061c\u180e\ufffc\u2065"):
                core.append(c)

    while i < n:
        ch = s[i]
        if line_start:
            # 链接引用定义行：[id]: url 整行渲染无文本
            if ch == "[":
                close = s.find("]:", i, i + 200)
                if close >= 0:
                    end = s.find("\n", close)
                    i = n if end < 0 else end + 1
                    continue
            line_start = ch in " \t"
        if ch == "\n":
            line_start = True
            i += 1
            continue
        if ch == "<":
            if s.startswith("<!--", i):
                end = s.find("-->", i + 4)
                if end < 0:
                    break  # 未闭合注释吞掉其余（线性收尾）
                i = end + 3
                continue
            end = s.find(">", i + 1, i + 2000)
            if end >= 0:
                tag = s[i + 1:end]
                tag_low = tag.lower()
                hidden = re.match(
                    r"(span|div|p|section|article)\b", tag_low)
                if hidden and ("hidden" in tag_low
                               or "display:none" in tag_low.replace(
                                   " ", "")
                               or "visibility:hidden" in
                               tag_low.replace(" ", "")):
                    # 隐藏元素整段不可见，跳到闭合标签
                    if lowered is None:
                        lowered = s.lower()
                    close_tag = lowered.find(
                        "</" + hidden.group(1), end)
                    if close_tag < 0:
                        break
                    gt = s.find(">", close_tag)
                    i = n if gt < 0 else gt + 1
                    continue
                alt = re.search(
                    r"(?i)\balt\s*=\s*[\"']([^\"']*)[\"']", tag) \
                    if tag[:3].lower() == "img" else None
                if alt:
                    add_text(alt.group(1))
                i = end + 1
                continue
            i += 1
            continue
        if ch == "[" or (ch == "!" and s[i + 1:i + 2] == "["):
            start = i + 1 if ch == "!" else i
            close = s.find("]", start + 1, start + 2000)
            if close >= 0 and s[start + 1:start + 2] == "^":
                # 脚注标记 [^1] 本身无正文，重复堆叠也不算实质
                i = close + 1
                continue
            if close >= 0 and s[close + 1:close + 2] in ("(", "["):
                bracket = s[close + 1]
                want = ")" if bracket == "(" else "]"
                if close_positions is None:
                    close_positions = {")": [], "]": []}
                    for pos, c in enumerate(s):
                        if c in close_positions:
                            close_positions[c].append(pos)
                positions = close_positions[want]
                ptr = close_ptr[want]
                while ptr < len(positions) \
                        and positions[ptr] < close + 2:
                    ptr += 1
                close_ptr[want] = ptr
                if ptr < len(positions):
                    # 只留链接文字/图片 alt，URL 不算可见结论
                    # （空链接 + 超长 URL 同样不算）
                    add_text(s[start + 1:close])
                    i = positions[ptr] + 1
                    continue
            i += 1
            continue
        add_text(ch)
        i += 1
    return "".join(core)


def _visible_reply_core(text) -> str:
    """提取渲染后可见的字母/数字核心（供空气泡判定）。"""
    if not isinstance(text, str):
        return ""
    # NFKC 归一：全角字母/数字（ｈｍｍ/ＨＭＭ/ｏｋ）与兼容
    # 字形先折成普通形态再判定，空气与实质口径一致
    text = unicodedata.normalize("NFKC", text)
    if len(text) > 8000:
        return _visible_core_long(text)
    s = html.unescape(text)
    s = re.sub(r"<!--.*?-->", " ", s, flags=re.S)
    # 隐藏元素（hidden/display:none）渲染不可见，整段剥离
    s = re.sub(
        r"<(span|div|p|section|article)\b[^>]*"
        r"(?:hidden|display\s*:\s*none|visibility\s*:\s*hidden)"
        r"[^>]*>.*?</\1>", " ", s, flags=re.S | re.I)
    # 图片只留 alt、链接只留链接文字（URL 本身不算可见结论）
    s = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r" \1 ", s)
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r" \1 ", s)
    s = re.sub(r"\[([^\]]*)\]\[[^\]]*\]", r" \1 ", s)
    s = re.sub(r"\[\^[^\]]*\]", " ", s)  # 脚注标记本身无正文
    # 自动链接渲染为 URL 文本；img 的 alt 为可见替代文本
    s = re.sub(r"<((?:https?://|mailto:)[^>\s]+)>", r" \1 ", s)
    s = re.sub(r"<img[^>]*\balt\s*=\s*[\"']([^\"']*)[\"'][^>]*>",
               r" \1 ", s, flags=re.I)
    # HTML 标签剥离（<br>/<div></div>/&nbsp; 渲染为空）
    s = re.sub(r"<[^>]+>", " ", s)
    lines = []
    in_fence = False
    for line in s.splitlines():
        stripped = line.strip()
        if re.match(r"^(```|~~~)", stripped):
            in_fence = not in_fence
            continue
        if not in_fence:
            # 链接引用定义、表格分隔行、水平分隔线渲染无文本
            if re.match(r"^\[[^\]]*\]:\s*\S+", stripped):
                continue
            if re.fullmatch(r"[|:\-\s]+", stripped) and "-" in stripped:
                continue
            if re.fullmatch(r"([-*_]\s*){3,}", stripped):
                continue
            # 标题/引用/列表/任务勾选标记只剥符号、留正文
            stripped = re.sub(r"^#{1,6}\s*", "", stripped)
            stripped = re.sub(r"^(>\s*)+", "", stripped)
            stripped = re.sub(r"^([-*+]|\d+[.)、])\s+(\[[ xX]\]\s*)?",
                              "", stripped)
            stripped = stripped.replace("|", " ")
        lines.append(stripped)
    s = "\n".join(lines)
    # 强调/删除线/行内代码标记剥离，正文保留
    s = re.sub(r"(\*\*|__|~~|`+)", "", s)
    core_chars = []
    for ch in s:
        category = unicodedata.category(ch)
        # 零宽/格式符（Cf）、组合标记（Mn/Me）、变体选择符不可见；
        # Hangul filler（U+3164/U+115F/U+1160/U+FFA0，类 Lo 但
        # 渲染为空白）等填充字形同样不算可见内容
        if category in ("Cf", "Mn", "Me") or "\ufe00" <= ch <= "\ufe0f":
            continue
        if ch in "\u115f\u1160\u3164\uffa0\u17b4\u17b5\u2800" \
                "\u034f\u061c\u180e\ufffc\u2065":
            continue
        name = unicodedata.name(ch, "")
        if name.endswith("FILLER") or "HANGUL CHOSEONG" in name \
                or "HANGUL JUNGSEONG" in name:
            continue
        if category[0] in ("L", "N"):
            core_chars.append(ch)
    return "".join(core_chars)


def _air_only_core(core: str) -> bool:
    """核心是否全由空气短语/语气词重复拼接而成。

    模型未返回内容×2、暂无回复×3、hmm/um/lol 重复、长文本
    空气短语×2000 都不增实质：按空气短语+语气词字典做
    分段可达判定（首字索引，线性），能完整分段即空气。
    归一口径：NFKC（全角 ｈｍｍ/ＨＭＭ）+ 小写 + 繁体转简
    （模型未返回內容/暫無回覆）；空气短语后只剩单个尾字
    （模型未返回内容x/没有回复了/处理中…）同样是空气，
    尾字不构成结论。纯语气词加一字（如嗯好）不走尾字
    容忍，短确认不受影响。"""
    lowered = unicodedata.normalize("NFKC", core).lower() \
        .translate(_AIR_TRAD_MAP)
    by_first: dict[str, list[str]] = {}
    for token in _AIR_PHRASES | _INTERJECTION_WORDS \
            | _INTERJECTION_ONLY:
        by_first.setdefault(token[0], []).append(token)
    reachable = bytearray(len(lowered) + 1)
    with_phrase = bytearray(len(lowered) + 1)
    reachable[0] = 1
    for i in range(len(lowered)):
        if not reachable[i]:
            continue
        for token in by_first.get(lowered[i], ()):
            if lowered.startswith(token, i):
                end = i + len(token)
                reachable[end] = 1
                if with_phrase[i] or token in _AIR_PHRASES:
                    with_phrase[end] = 1
    if reachable[len(lowered)]:
        return True
    # 空气短语 + 单个尾字：分段到倒数第二字且含空气短语
    return len(lowered) >= 2 and bool(with_phrase[len(lowered) - 1])


def _is_substantive_reply(text) -> bool:
    """回复是否有可见实质内容（短确认放行、纯语气词拦截）。"""
    core = _visible_reply_core(text)
    if not core:
        return False
    if _air_only_core(core):
        return False
    return True


def _trace_entry(name: str, args: dict, result: str) -> dict:
    """工具调用明细（前端紧凑活动流契约），兼容旧字段。

    除旧字段 tool/args/result_preview/output_summary/approval_id 外，
    额外给出 classification、key_fields、error_classification、
    parse_status、attention 等结构化字段，前端无需解析被截断的
    result_preview 就能合并只读活动、突出异常并渲染行内审批。
    status: ok | warning | pending | blocked | forbidden | error。
    """
    status, approval_id = "ok", None
    if not isinstance(result, str):
        result = (json.dumps(result, ensure_ascii=False)
                  if isinstance(result, (dict, list))
                  else str(result or ""))
    if not isinstance(args, dict):
        args = {}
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
        elif parsed.get("status") in ("device_error", "blocked",
                                      "transport_error", "error"):
            status = "error" if parsed.get("status") != "blocked" else "blocked"
    if name == "propose_command" and classification == "readonly" \
            and status == "pending":
        classification = "change"

    # 内层结果判定（5-4）：cluster_checks 外层只是「工具跑完」，
    # fabric/测速/健康是否通过看内层 result.ok/anomalies/checks。
    # 内层未通过时活动流不得显示「已完成」：crit/测速/健康失败
    # 显示失败（error），warn/unknown 显示需注意（warning）。
    inner = parsed.get("result") if isinstance(parsed, dict) else None
    if not isinstance(inner, dict):
        inner = {}
    anomalies = []
    if isinstance(parsed, dict) and isinstance(parsed.get("anomalies"), list):
        anomalies = list(parsed["anomalies"])
    if isinstance(inner.get("anomalies"), list):
        anomalies.extend(inner["anomalies"])
    if name == "search_inspection" and isinstance(parsed, list):
        anomalies = parsed
    bad_checks = [c for c in (inner.get("checks") or [])
                  if isinstance(c, dict) and c.get("status") != "ok"]
    smoke = inner.get("smoke") if isinstance(inner.get("smoke"), dict) \
        else {}
    reply_checks = inner.get("reply_checks") or []
    inner_failed = (
        (isinstance(parsed, dict) and parsed.get("ok") is False)
        or inner.get("ok") is False
        or smoke.get("ok") is False
        or any(isinstance(c, dict) and c.get("ok") is False
               for c in reply_checks))
    has_crit = (
        any(isinstance(a, dict) and a.get("level") == "crit"
            for a in anomalies)
        or any(c.get("status") == "crit" for c in bad_checks))

    def _num(value):
        return value if isinstance(value, (int, float)) \
            and not isinstance(value, bool) else 0

    abnormal_fields = (
        _num(key_fields.get("log_anomaly_count")) > 0
        or _num(key_fields.get("interface_errors")) > 0
        or _num(key_fields.get("cpu_percent")) >= 85
        or _num(key_fields.get("memory_percent")) >= 90
        or key_fields.get("lldp_status") == "disabled")
    status_label = ""
    if status == "ok" and (inner_failed or anomalies or bad_checks):
        check_name = (parsed.get("check") if isinstance(parsed, dict)
                      else None) or args.get("check") or ""
        if has_crit or check_name in ("benchmark", "health", "logs") \
                or (inner_failed and name != "cluster_checks"):
            status, status_label = "error", "未通过"
        else:
            status, status_label = "warning", "异常/未通过"
        if not message:
            detail = str(inner.get("detail") or "")
            anomaly_text = "；".join(
                str(a.get("message") or "") for a in anomalies[:3]
                if isinstance(a, dict) and a.get("message"))
            message = (detail if detail and detail not in anomaly_text
                       else "") or anomaly_text
            if detail and anomaly_text and detail not in anomaly_text:
                message = f"{detail}；{anomaly_text}"
            message = message[:500]
    elif status == "ok" and abnormal_fields:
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
        "status_label": status_label,
        "inner_ok": (inner.get("ok") if "ok" in inner else None),
        "command": ((parsed.get("command") if isinstance(parsed, dict)
                     else None) or args.get("command") or ""),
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
    """给模型的工具结果优先保真：结构化字段与原始回显都保留，
    仅在超限时截断并标注，不把证据压到模型无法判断。"""
    try:
        parsed = json.loads(result)
    except (ValueError, TypeError):
        return str(result or "")[:6000]
    if isinstance(parsed, list):
        return json.dumps(parsed[:40], ensure_ascii=False)[:8000]
    if not isinstance(parsed, dict):
        return str(parsed)[:6000]
    compact = dict(parsed)
    for field in ("raw_excerpt", "output"):
        if compact.get(field) and len(str(compact[field])) > 4000:
            compact[field] = str(compact[field])[:4000] + "…（已截断）"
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
    return json.dumps(compact, ensure_ascii=False)[:16000]


def normalize_agent_reply(reply: str, tool_trace=None) -> str:
    """回答后处理最小化（薄 harness）：只做安全与状态兜底。

    不改写模型结论、不剥离模型认为重要的内容、不强制格式；
    「下一步建议」不展示靠提示词引导，不靠粗暴删段。仅保留：
    待审批误称已执行的纠正、拦截/缺参数的可见性补充、超长截断。
    XSS 转义在前端渲染层。
    """
    text = reply.strip() if isinstance(reply, str) else ""
    trace = [item for item in (tool_trace or [])
             if isinstance(item, dict)]
    pending = [item for item in trace if item.get("status") == "pending"]
    blocked = [item for item in trace if item.get("status") == "blocked"]
    needs_input = [item for item in trace if item.get("missing_field")]
    if not _is_substantive_reply(text):
        if not (pending or blocked or needs_input):
            # 空回复不在后处理层填套话掩盖：返回空，由 run_agent
            # 空回复自恢复续跑，预算耗尽才如实汇总（v2.5.2 真机修复）
            return ""
        # 模型只回了空气泡但本轮已有提案/拦截/缺参数事实：
        # 以这些已确认事实收尾，不再续跑也不甩空气泡。
        text = ""
    if pending:
        # 安全纠正：待审批绝不能被模型说成已执行。
        text = re.sub(r"(已执行|执行完成|已完成配置|配置已生效)",
                      "已提交审批（尚未执行）", text)
        approval_ids = [str(item.get("approval_id")) for item in pending
                        if item.get("approval_id")]
        if approval_ids and not any(f"#{item}" in text for item in approval_ids):
            text += f"\n待你决策：审批单 #{'、#'.join(approval_ids)} 已提交，请在审批区批准或拒绝。"
        elif not text:
            text = "结论：方案已提交审批，批准前不会执行，请在审批区核对后批准或拒绝。"
    for item in blocked:
        note = str(item.get("message") or "命令被拦截，未执行。")
        if note[:24] not in text and "拦截" not in text:
            text += f"\n拦截说明：{note}"
        if item.get("can_approve") and "审批" not in text:
            text += "\n该命令可改为审批提案，管理员批准后执行。"
    if needs_input and "接口" not in text and "上下文" not in text:
        field = needs_input[0].get("missing_field")
        text += ("\n需要你补充：目标接口（如 Vlanif1）。"
                 if field == "target_interface"
                 else "\n需要你补充：目标上下文（如 acl 2000 / ospf 1）。")
    if len(text) > 20000:
        text = text[:20000].rstrip() + "\n（回答过长已截断，完整回显见终端区与审计记录。）"
    return text.strip()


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


_CONFIG_KEYWORDS = ("dot1x", "radius", "authentication", "aaa", "vlan",
                    "dhcp", "snmp", "ssh", "telnet", "stp", "eth-trunk",
                    "port-security", "observe-port", "mirroring",
                    "ip route", "free-rule")


def _related_config_context(device_id, message: str) -> str:
    """从最新配置备份抽与指令相关的现有配置片段喂给模型。

    让模型像人一样判断「已有什么、还缺什么」，而不是靠连环 display
    探测。只抽关键词命中行（脱敏、限长），无备份返回空。
    """
    if not device_id:
        return ""
    text = str(message or "").lower()
    keywords = [k for k in _CONFIG_KEYWORDS if k in text]
    if "802" in text and "dot1x" not in keywords:
        keywords.append("dot1x")
    if not keywords:
        return ""
    try:
        row = db.query_one(
            "SELECT * FROM config_backups WHERE device_id=?"
            " ORDER BY id DESC LIMIT 1", (device_id,))
        if not row:
            return ""
        path = db.CONFIG_DIR / str(device_id) / row["filename"]
        lines = Path(path).read_text(
            encoding="utf-8", errors="replace").splitlines()
    except Exception:  # noqa: BLE001 - 上下文增强失败不阻断对话
        return ""
    hits = [ln.rstrip() for ln in lines
            if any(k in ln.lower() for k in keywords)][:40]
    if not hits:
        return (f"\n【相关现有配置】最新备份（{row['created_at']}）中未发现"
                f"与 {'/'.join(keywords)} 相关的配置行，大概率尚未配置。")
    return (f"\n【相关现有配置片段】（最新备份 {row['created_at']}，"
            "与实时状态可能有差异，冲突以实时回显为准）\n"
            + redact_text("\n".join(hits))[:2000])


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

    budget = None  # 任务预算在下方创建，failure 引用时可能尚为 None

    def structured_close(reason, plan_steps=None):
        """无结论收尾的结构化兜底（v3.0.2）：任何路径最终落到
        已确认事实 + 未确认项 + 可执行方案，绝不只甩一句没有回答。"""
        facts = list(budget.confirmed_facts[:8]) if budget else []
        pending = [t for t in tool_trace if t.get("status") == "pending"]
        blocked = [t for t in tool_trace if t.get("status") == "blocked"]
        lines = [f"结论：{reason}"]
        if facts:
            lines.append("已查到：" + "；".join(facts) + "。")
        else:
            lines.append("已查到：本轮尚未取得设备/主机/集群的实测结果。")
        unknown = []
        if not pending:
            unknown.append("变更方案尚未形成审批单")
        if blocked:
            unknown.append("有动作被护栏拦截（见下方活动记录）")
        lines.append("还没确认：" + ("；".join(unknown) if unknown
                                     else "无，方案已形成") + "。")
        steps = plan_steps or []
        if pending:
            ids = "、".join(f"#{t.get('approval_id')}" for t in pending
                             if t.get("approval_id"))
            steps.append(f"方案已提交审批（{ids}），在审批区核对后批准执行"
                         if ids else "方案已提交审批，在审批区核对后批准执行")
        if blocked:
            steps.append("被拦截的动作按活动记录中的原因改写后重新发送，"
                         "我会改走审批提案")
        steps.append("把需求原样再发一次，我会基于已查到的事实直接给出"
                     "方案/提案，不重复已查内容")
        steps.append("或在输入框补充目标设备/主机/集群与关键参数"
                     "（如接口、地址、密钥），我立即生成审批单")
        lines.append("可执行方案：" + "；".join(
            f"{i + 1}) {step}" for i, step in enumerate(steps)) + "。")
        return "\n".join(lines)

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
                 f"{message}\n\n{hint}\n\n"
                 + structured_close(
                     "本轮模型通道中断，方案未生成；已查到的事实保留在"
                     "下方活动记录，切换通道后重发需求即可接续。"))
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
                         f"{skipped_note}\n可执行方案：按拦截原因删改对应行后"
                         "重新发送，我会重新解析建单；灾难级行平台无审批"
                         "通道，需在设备本地手工处理。")
            elif kind == "needs_input":
                reply = (f"结论：整段配置还缺目标上下文，未建审批单。"
                         f"{parsed_result.get('message')}\n可执行方案：补上"
                         "目标接口/上下文后原样重发，我立即解析成序列走审批。")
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
        # v3.0 内置集群知识只在集群/主机上下文或话题相关时注入，
        # 不污染普通设备问答（BM25 通用词会误命中）
        _cluster_topic = re.search(
            r"(?i)spark|集群|算力|nvfp4|sglang|vllm|roce|nccl|gloo|"
            r"ib_write_bw|pfc|ecn|fabric|大模型部署|推理服务|"
            r"高速交换机|mikrotik|routeros|qwen3\.5|397b|gb10|sm121",
            user_message or "")
        if not (ctx.get("cluster_id")
                or ctx.get("target_type") in ("host", "cluster")
                or _cluster_topic):
            hits = [h for h in hits
                    if h.get("source_label") != "builtin-v300"
                    and h.get("source") != "builtin-v300"]
        if hits:
            citations = [{"doc_name": h["doc_name"], "chunk_idx": h["chunk_idx"],
                          "score": h["score"],
                          "source_type": h.get("source_type") or "manual",
                          "source_label": h.get("source_label") or "手册",
                          "entry_id": h.get("entry_id")} for h in hits]
            kb_context = "\n\n【知识库参考片段】\n" + "\n---\n".join(
                f"（来源：{h.get('source_label') or '手册'}《{h['doc_name']}》）"
                f"{h['content'][:1500]}" for h in hits)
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
            device_hint += _related_config_context(
                current["id"], user_message or "")
    # v3.0 目标+拓扑：选中主机/集群时注入画像与已验证经验
    try:
        from . import targets as _targets
        if ctx.get("cluster_id"):
            device_hint += "\n" + _targets.cluster_context_text(
                ctx["cluster_id"])
        elif ctx.get("target_type") == "host" and ctx.get("target_id"):
            device_hint += "\n" + _targets.host_context_text(
                ctx["target_id"])
        elif ctx.get("target_type") == "cluster" and ctx.get("target_id"):
            ctx["cluster_id"] = ctx["target_id"]
            device_hint += "\n" + _targets.cluster_context_text(
                ctx["target_id"])
    except Exception:  # noqa: BLE001 - 画像注入失败不阻断对话
        pass
    # v2.2 目标驱动计划：目标/步骤/验证方法随结果返回前端紧凑展示，
    # 决策轨迹写平台日志 agent 类别
    plan = adaptive.build_plan(user_message or "", current)
    ctx["goal_text"] = user_message or ""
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
    for h in history[-20:]:
        if h.get("role") in ("user", "assistant") and h.get("content"):
            messages.append({"role": h["role"], "content": str(h["content"])[:6000]})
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
        clean, candidates = followups.parse_model_followups(
            content if isinstance(content, str) else "")
        _model_candidates_box[:] = candidates
        return normalize_agent_reply(clean, tool_trace)

    def done(reply, avail):
        # 后续命令建议（4.1）：解析模型建议块并剥离正文，内置场景
        # 规则补充，服务端统一校验（分类/厂商适配/去重限量）
        clean_reply, model_candidates = followups.parse_model_followups(
            reply if isinstance(reply, str) else "")
        if not _is_substantive_reply(clean_reply):
            clean_reply = structured_close(
                "本轮没有形成可展示的结论，平台按已确认事实收尾。")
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
        budget_obj = ctx.get("task_budget")
        if budget_obj is not None:
            plan["budget"] = {
                "explore_used": budget_obj.explore_used,
                "explore_limit": budget_obj.explore_limit,
                "readonly_commands": budget_obj.readonly_commands,
                "elapsed_sec": round(budget_obj.elapsed(), 1),
                "proposed": budget_obj.proposed}
        return _agent_result(image_notice + clean_reply, tool_trace, avail,
                             citations, images_sent=vision,
                             image_notice=image_notice,
                             channel=channel_info,
                             followup_commands=suggestions,
                             context_used=context_used, plan=plan)

    degraded = False

    def substantive(text):
        """按可见文本判定（_is_substantive_reply）：空表格/分隔线/
        零宽/纯 emoji/纯语气词视为空，短确认（好的/ok）放行。"""
        return _is_substantive_reply(text)

    def call_llm(tools):
        """调用模型并校验规范化结果形态（4-2 捕获面）。

        Provider 畸形 JSON 已在 llm.py 转 LLMError；这里再兜一层：
        结果非 dict、content/reasoning 非字符串、tool_calls 非数组
        等一律转 LLMError，由 failure() 走结构化收尾（保留已查
        事实），绝不抛 500、绝不丢工具轨迹。非 LLMError 异常
        同样包装，不让调用方裸奔。
        """
        started = time.monotonic()
        try:
            result = llm.chat_completion(config, messages, tools)
            if not isinstance(result, dict):
                raise llm.LLMError(
                    f"模型响应格式异常：结果应为对象，实际为 "
                    f"{type(result).__name__}",
                    category="invalid_response")
            content = result.get("content")
            if content is None:
                content = ""
            if not isinstance(content, str):
                raise llm.LLMError(
                    "模型响应格式异常：content 应为字符串，实际为 "
                    f"{type(content).__name__}",
                    category="invalid_response")
            reasoning = result.get("reasoning_content")
            if reasoning is None:
                reasoning = ""
            if not isinstance(reasoning, str):
                raise llm.LLMError(
                    "模型响应格式异常：reasoning_content 应为字符串，"
                    f"实际为 {type(reasoning).__name__}",
                    category="invalid_response")
            tool_calls = result.get("tool_calls")
            if tool_calls is None:
                tool_calls = []
            if not isinstance(tool_calls, list):
                raise llm.LLMError(
                    "模型响应格式异常：tool_calls 应为数组，实际为 "
                    f"{type(tool_calls).__name__}",
                    category="invalid_response")
            finish_reason = result.get("finish_reason")
            if finish_reason is None:
                finish_reason = ""
            if not isinstance(finish_reason, str):
                raise llm.LLMError(
                    "模型响应格式异常：finish_reason 应为字符串",
                    category="invalid_response")
            usage = result.get("usage")
            if usage is None:
                usage = {}
            if not isinstance(usage, dict):
                raise llm.LLMError(
                    "模型响应格式异常：usage 应为对象",
                    category="invalid_response")
            result = {**result, "content": content,
                      "reasoning_content": reasoning,
                      "tool_calls": tool_calls,
                      "finish_reason": finish_reason, "usage": usage}
        except llm.LLMError as exc:
            platform_log.record(
                "llm",
                f"模型调用失败（通道「{config.get('channel_name')}」"
                f"{config.get('provider')}/{config.get('model')}）：{exc}",
                level="error", username=ctx.get("username", ""),
                detail={"channel_id": config.get("channel_id"),
                        "channel_name": config.get("channel_name"),
                        "provider": config.get("provider"),
                        "model": config.get("model"),
                        "error": str(exc)[:500], "tools": bool(tools)},
                duration_ms=int((time.monotonic() - started) * 1000))
            raise
        except Exception as exc:  # noqa: BLE001 - 包装成 LLMError 收尾
            wrapped = llm.LLMError(f"模型调用异常：{exc}",
                                   category="invalid_response")
            platform_log.record(
                "llm",
                f"模型调用失败（通道「{config.get('channel_name')}」"
                f"{config.get('provider')}/{config.get('model')}）：{exc}",
                level="error", username=ctx.get("username", ""),
                detail={"channel_id": config.get("channel_id"),
                        "channel_name": config.get("channel_name"),
                        "provider": config.get("provider"),
                        "model": config.get("model"),
                        "error": str(exc)[:500], "tools": bool(tools)},
                duration_ms=int((time.monotonic() - started) * 1000))
            raise wrapped from exc
        platform_log.record(
            "llm",
            f"模型调用完成（通道「{config.get('channel_name')}」"
            f"{config.get('provider')}/{config.get('model')}）",
            username=ctx.get("username", ""),
            detail={"channel_id": config.get("channel_id"),
                    "channel_name": config.get("channel_name"),
                    "provider": config.get("provider"),
                    "model": config.get("model"), "tools": bool(tools),
                    "tool_calls": len(result["tool_calls"]),
                    "finish_reason": result["finish_reason"],
                    "usage": result["usage"],
                    "content_len": len(result["content"]),
                    "reasoning_len": len(result["reasoning_content"]),
                    "empty_reply": not substantive(result["content"])
                    and not result["tool_calls"]},
            duration_ms=int((time.monotonic() - started) * 1000))
        return result

    # 任务级预算兜底（防失控，不束缚正常路径）：探索批次/总时长超限
    # 且仍未提案时，把已确认事实与卡点回喂模型，要求其立即提案或
    # 只问一个阻塞问题；下一轮工具收窄为 propose_command。
    budget = adaptive.TaskBudget()
    ctx["task_budget"] = budget
    empty_reply_count = 0
    empty_reply_limit = adaptive.empty_reply_retries()

    def empty_reply_nudge(message):
        """空回复续跑提示：把已确认事实回喂，要求模型直接给结论/提案。
        reasoning 型模型思考烧完额度（finish_reason=length）时明确
        要求缩短思考、直接输出。"""
        facts = "；".join(budget.confirmed_facts[:8])
        hint = ("【平台提示】你上一轮没有返回任何内容"
                f"（finish_reason={message.get('finish_reason') or '未知'}）。"
                "请基于以上对话与工具结果继续，不要重复已查过的内容："
                "信息足够就直接给出结论；要变更就生成提案——单设备用 "
                "propose_command、主机/集群/跨目标用 propose_transaction "
                "分阶段提案（缺参数用【待填:参数名】占位）；"
                "上一提案被护栏拒绝的，修正后重新提案；"
                "确实缺只有用户知道的关键信息才只问一个问题，"
                "并同时给出带默认值的方案。不要只复述知识库材料。")
        if (message.get("finish_reason") == "length"
                or (message.get("reasoning_content") or "").strip()):
            hint += "请缩短思考过程，直接输出正式回复，不要只思考不输出。"
        if facts:
            hint += f"已确认事实：{facts}。"
        return hint

    def empty_reply_exhausted():
        return done(structured_close(
            f"模型连续 {empty_reply_count} 次没有给出可用回复"
            "（平台已自动续跑催促），本轮方案改由平台按已确认"
            "事实收尾，需求没有丢。",
            plan_steps=["在系统设置更换大模型通道后把需求原样重发，"
                        "我会接续已查到的事实直接提案"]), True)
    convergence_injected = False
    propose_only = False
    change_intent = plan["goal"].get("kind") == "change"
    conclude_injected = False
    for _round in range(16):
        if _round >= 12 and not conclude_injected:
            conclude_injected = True
            messages.append({"role": "user", "content": (
                "【平台提示】已多轮工具调用。请基于已有信息收口："
                "给出结论，或生成命令序列提案，或只问一个阻塞问题；"
                "确需再查也请先说明还差什么证据。")})
        if (change_intent and not budget.proposed
                and not convergence_injected
                and budget.explore_exhausted()):
            convergence_injected = True
            propose_only = True
            facts = "；".join(budget.confirmed_facts[:8]) or "尚无确认事实"
            messages.append({"role": "user", "content": (
                "【平台收敛提示】本任务探索预算已用完"
                f"（只读 {budget.explore_used} 批/{budget.readonly_commands} 条，"
                f"耗时 {budget.elapsed():.0f} 秒），仍未生成提案。"
                f"已确认事实：{facts}。现在必须二选一："
                "1) 立即生成提案：单设备 propose_command，主机/集群/"
                "跨目标 propose_transaction 分阶段（缺参数用"
                "【待填:参数名】占位并在理由明示）；"
                "2) 只向用户问一个真正阻塞的问题，并同时给出带"
                "默认值的方案。不要再发只读探测。")})
            platform_log.record(
                "agent",
                f"收敛兜底触发（{(current or {}).get('name', '')}）："
                f"探索 {budget.explore_used} 批、"
                f"{budget.readonly_commands} 条只读、"
                f"{budget.elapsed():.0f} 秒未提案，要求模型提案或提问",
                level="warn", username=ctx.get("username", ""),
                device_id=ctx.get("device_id"),
                detail={"explore_used": budget.explore_used,
                        "readonly_commands": budget.readonly_commands,
                        "elapsed_sec": round(budget.elapsed(), 1),
                        "facts": budget.confirmed_facts[:8]})
        tools_now = None if degraded else (
            [t for t in TOOLS_SCHEMA
             if t["function"]["name"] in ("propose_command",
                                          "propose_transaction")]
            if propose_only else TOOLS_SCHEMA)
        try:
            message = call_llm(tools_now)
        except llm.ToolUnsupportedError:
            # 模型不支持工具调用：降级为普通对话，明确告知无法查设备
            degraded = True
            notice = ("（提示：当前模型不支持工具调用，已切换为普通对话，"
                      "无法查询设备实时状态；如需查设备请换用支持工具调用的模型，"
                      "如 qwen3:14b、gpt-4o-mini、claude-sonnet-4-5 等。）\n\n")
            while True:
                try:
                    message = call_llm(None)
                except llm.LLMError as e:
                    return failure(e)
                reply = finalize_reply(message.get("content") or "")
                if substantive(reply):
                    return done(notice + reply, True)
                empty_reply_count += 1
                platform_log.record(
                    "agent",
                    f"模型空回复（第 {empty_reply_count} 次，"
                    f"finish_reason={message.get('finish_reason') or '未知'}，"
                    f"reasoning {len(message.get('reasoning_content') or '')} 字），"
                    "自动续跑" if empty_reply_count <= empty_reply_limit
                    else "续跑预算耗尽",
                    level="warn", username=ctx.get("username", ""),
                    device_id=ctx.get("device_id"),
                    detail={"empty_reply_count": empty_reply_count,
                            "finish_reason": message.get("finish_reason") or "",
                            "usage": message.get("usage") or {}})
                if empty_reply_count > empty_reply_limit:
                    return empty_reply_exhausted()
                messages.append({"role": "user",
                                 "content": empty_reply_nudge(message)})
        except llm.LLMError as e:
            return failure(e)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            reply = finalize_reply(message.get("content") or "")
            if substantive(reply):
                return done(reply, True)
            # 空回复自恢复（真机实证：reasoning 模型思考烧完额度/
            # 工具后空转时 content 为空）：回喂已确认事实续跑，
            # 预算内多次，仍空才如实汇总，绝不甩空气泡
            empty_reply_count += 1
            platform_log.record(
                "agent",
                f"模型空回复（第 {empty_reply_count} 次，"
                f"finish_reason={message.get('finish_reason') or '未知'}，"
                f"reasoning {len(message.get('reasoning_content') or '')} 字），"
                + ("自动续跑" if empty_reply_count <= empty_reply_limit
                   else "续跑预算耗尽"),
                level="warn", username=ctx.get("username", ""),
                device_id=ctx.get("device_id"),
                detail={"empty_reply_count": empty_reply_count,
                        "finish_reason": message.get("finish_reason") or "",
                        "usage": message.get("usage") or {},
                        "tool_trace_len": len(tool_trace)})
            if empty_reply_count > empty_reply_limit:
                return empty_reply_exhausted()
            messages.append({"role": "user",
                             "content": empty_reply_nudge(message)})
            continue
        # 回喂 provider 前规范化 tool_calls 形态，畸形项不原样发回
        normalized_calls = []
        for raw_call in tool_calls:
            call_dict = raw_call if isinstance(raw_call, dict) else {}
            fn_dict = call_dict.get("function")
            fn_dict = fn_dict if isinstance(fn_dict, dict) else {}
            raw_args = fn_dict.get("arguments")
            normalized_calls.append({
                "id": str(call_dict.get("id") or
                          fn_dict.get("name") or "tool"),
                "type": "function",
                "function": {
                    "name": fn_dict.get("name")
                    if isinstance(fn_dict.get("name"), str) else "",
                    "arguments": raw_args if isinstance(raw_args, str)
                    else json.dumps(raw_args, ensure_ascii=False)
                    if isinstance(raw_args, dict) else "{}"}})
        tool_calls = normalized_calls
        messages.append({"role": "assistant",
                         "content": message.get("content") or "",
                         "tool_calls": tool_calls})
        for call in tool_calls:
            # 畸形 tool_call（call/function 非对象、name 非字符串、
            # arguments 非字符串/对象）回喂模型修正，不崩不丢事实
            if not isinstance(call, dict):
                call = {"id": "", "function": {}}
            fn = call.get("function")
            if not isinstance(fn, dict):
                fn = {}
            name = fn.get("name") if isinstance(fn.get("name"), str) \
                else ""
            raw_args = fn.get("arguments")
            try:
                if isinstance(raw_args, dict):
                    args = raw_args
                elif raw_args is None or raw_args == "":
                    args = {}
                elif isinstance(raw_args, str):
                    args = json.loads(raw_args)
                else:
                    raise ValueError("arguments 类型畸形")
                if not isinstance(args, dict):
                    raise ValueError("arguments 不是对象")
            except ValueError:
                args = {}
                result = json.dumps({
                    "status": "error",
                    "message": "工具参数不是合法 JSON 对象，未执行。"
                               "请修正参数后重新调用该工具。",
                    "guidance": "重新生成合法 JSON 参数再调用，"
                                "不要放弃任务。"}, ensure_ascii=False)
                tool_trace.append(_trace_entry(name, args, result))
                messages.append({"role": "tool",
                                 "tool_call_id": call.get("id", name),
                                 "content": result})
                continue
            impl = TOOLS_IMPL.get(name)
            if impl:
                try:
                    result = impl(ctx, args)
                except Exception as exc:  # noqa: BLE001 - 工具异常回喂换路
                    result = json.dumps({
                        "status": "error",
                        "message": f"工具 {name} 执行异常：{exc}",
                        "guidance": "把异常当作一条已确认事实：换一种"
                                    "查法/改走提案/向用户说明卡点与方案，"
                                    "不要放弃任务、不要空转。"},
                        ensure_ascii=False)
            else:
                result = json.dumps({
                "status": "error",
                "message": f"未知工具：{name}。可用工具："
                           + "、".join(sorted(TOOLS_IMPL)),
                    "guidance": "改用可用工具继续，不要放弃任务。"},
                    ensure_ascii=False)
            tool_trace.append(_trace_entry(name, args, result))
            # 收集后续建议信号：异常类别/关键字段/已执行命令/目标设备
            try:
                parsed_result = json.loads(result)
            except (ValueError, TypeError):
                parsed_result = None
            if isinstance(parsed_result, dict):
                if isinstance(parsed_result.get("anomalies"), list):
                    signals["anomalies"].extend(parsed_result["anomalies"])
                inner_result = parsed_result.get("result")
                if isinstance(inner_result, dict) and isinstance(
                        inner_result.get("anomalies"), list):
                    signals["anomalies"].extend(
                        inner_result["anomalies"])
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
            if name in ("propose_command", "propose_transaction") \
                    and isinstance(parsed_result, dict) \
                    and parsed_result.get("kind") == "pending":
                budget.proposed = True
                propose_only = False  # 已提案，恢复全部工具供验证/补充
            if isinstance(parsed_result, dict):
                summary = (parsed_result.get("message")
                           or parsed_result.get("summary") or "")
                if not summary and name == "list_targets":
                    summary = (f"纳管目标 "
                               f"{len(parsed_result.get('targets') or [])} 个")
                if not summary and name == "get_cluster_status":
                    summary = ("集群画像已取得" if parsed_result.get("ok")
                               else "集群状态未取得")
                if not summary and name == "cluster_checks":
                    inner = parsed_result.get("result")
                    inner = inner if isinstance(inner, dict) else {}
                    verdict = ("通过" if inner.get("ok") else "未通过")
                    summary = (f"{parsed_result.get('check')} 核查{verdict}"
                               + (f"：{inner.get('detail')}"
                                  if inner.get("detail") else ""))
                if not summary and name == "run_readonly_on_target":
                    summary = (f"{args.get('command')} → "
                               f"exit={parsed_result.get('exit_code')}")
                if summary:
                    budget.note_fact(f"{name}：{summary}")
                for sub in parsed_result.get("results") or []:
                    if isinstance(sub, dict) and sub.get("command"):
                        budget.note_fact(
                            f"{sub['command']} → "
                            f"{sub.get('status') or '已查'}")
            messages.append({"role": "tool", "tool_call_id": call.get("id", name),
                             "content": _compact_tool_result_for_model(name, result)})
        if any(isinstance(c, dict)
               and isinstance(c.get("function"), dict)
               and c["function"].get("name") in
               ("run_readonly_command", "run_readonly_batch")
               for c in tool_calls):
            budget.explore_used += 1
    return done(structured_close(
        "本任务探索已达上限仍未生成提案，已停止继续探测，"
        "平台按已确认事实收尾。"), True)
