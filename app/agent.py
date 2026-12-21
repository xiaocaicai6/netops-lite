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
from pathlib import Path

from . import db, inspection, llm, platform_log
from .command_policy import (
    classify_command_detail,
    config_intent,
    correction_sequence,
    parse_config_text,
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


def tool_get_device_status(ctx, args) -> str:
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在，请先用 list_devices 确认 device_id"
    latest = db.query_one(
        "SELECT r.* FROM inspection_results r JOIN inspections i ON i.id=r.inspection_id "
        "WHERE r.device_id=? AND i.status='done' ORDER BY i.id DESC LIMIT 1",
        (device["id"],),
    )
    if not latest:
        return f"设备 {device['name']} 尚无巡检数据，请提示用户先执行一键巡检，或用 run_readonly_command 实时查询。"
    return json.dumps({
        "device": device["name"], "status": latest["status"],
        "data": db.loads(latest["data_json"], {}),
        "anomalies": db.loads(latest["anomalies_json"], []),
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
    return {
        "device": device.get("name"), "device_id": device.get("id"),
        "vendor": device.get("vendor"), "command": command,
        "status": status, "parse_status": parse_status,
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
    try:
        output = transport.run_command(command)
    except Exception as e:  # noqa: BLE001
        db.audit(ctx["username"], "命令执行失败", f"设备 {device['name']} 命令 {command}：{e}")
        return json.dumps({
            "status": "transport_error", "device_id": device["id"],
            "device_name": device["name"], "command": command,
            "message": f"命令执行失败：{e}",
            "guidance": "先说明影响与失败分类，再给替代查法或需用户确认的点，不要堆报错原文。",
        }, ensure_ascii=False)
    finally:
        transport.close()
    db.audit(ctx["username"], "命令执行", f"设备 {device['name']} 执行只读命令：{command}")
    return json.dumps(structured_command_result(device, command, output),
                      ensure_ascii=False)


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
    rows = db.query(
        "SELECT device_name, anomalies_json, data_json FROM inspection_results WHERE inspection_id=?",
        (latest["id"],),
    )
    hits = []
    for r in rows:
        anomalies = db.loads(r["anomalies_json"], [])
        for a in anomalies:
            if not keyword or keyword.lower() in (a["category"] + a["message"]).lower():
                hits.append({"device": r["device_name"], **a})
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
    try:
        result = approvals.submit_command(
            device_id, command, source="agent", context=reason,
            username=ctx.get("username", ""), role=ctx.get("role") or "readonly",
            fernet_key=ctx.get("fernet_key"), command_sequence=sequence,
            target_interface=str(args.get("target_interface", "") or ""),
            target_context=str(args.get("target_context", "") or ""),
            verification_commands=args.get("verification_commands") or [])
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
        message = (f"已提交审批，等待管理员批准（审批单 #{result['approval_id']}）。"
                   f"完整序列：{seq_text}。批准前不会执行，绝不能声称已执行。")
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
        "message": message,
        "output": (result.get("output") or "")[:1200],
        "approval": result.get("approval"),
    }, ensure_ascii=False)

TOOLS_IMPL = {
    "list_devices": tool_list_devices,
    "get_device_status": tool_get_device_status,
    "run_readonly_command": tool_run_readonly_command,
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
        "name": "get_device_status", "description": "获取某台设备最近一次巡检的结构化状态与异常",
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
        "name": "search_inspection", "description": "在最近一次巡检异常中按关键词搜索（空关键词返回全部异常）",
        "parameters": {"type": "object", "properties": {
            "keyword": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "search_kb",
        "description": "检索本地知识库（用户导入的厂商手册/运维文档），回答时须标注来源文档名",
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
                "description": "接口类命令目标接口，如 Vlanif1、GigabitEthernet0/0/1"},
            "target_context": {"type": "string",
                "description": "ACL/OSPF/BGP/AAA/用户界面等目标上下文，如 acl 2000、ospf 1、vty 0 4"},
            "verification_commands": {"type": "array", "items": {"type": "string"},
                "description": "批准执行后自动运行的只读校验命令，如 display ip interface brief"},
            "reason": {"type": "string",
                       "description": "提案理由、预期影响与风险，供管理员审批参考"}},
            "required": ["device_id", "reason"]}}},
]

SYSTEM_PROMPT = """你是单机版网络智能运维助手，服务于一名安全集成工程师，设备以华为、华三、锐捷、思科交换机/路由器为主。
硬规则：
1. 只能用工具获取真实数据，禁止编造状态、数值、回显或接口名；没有数据就明说缺什么。
2. 变更没有直接执行权。必须用 propose_command 提交完整 command_sequence：进入系统视图→进入目标接口/上下文→变更行→quit/exit→return/end，并写 reason、target_interface/target_context 与只读 verification_commands。禁止只提案裸 ip address、shutdown、description 等缺视图上下文命令。目标不明确先问用户；服务端返回 needs_input 时，若上下文能确定目标就补全重提，不能确定只问缺失项。批准前绝不声称已执行。
3. 只读查询优先用带管道过滤的精确命令，如 display current-configuration | include 254；不要为了找一行拉整份配置再倾倒给用户。
4. 回答结构固定且克制：先给一句话结论；再列关键发现（带数字、去重、按重要性排序，最多 5 条）；再列异常与风险（没有就写无）；最后给下一步建议。简单问题可压缩为结论+1 条依据+下一步，不要强行套大标题。证据只引命令名与关键值，正文不要倾倒大段回显，不重复工具卡片已有内容，不逐条复述执行过程。
5. 多步任务先用一句话说明计划，再调用工具；执行中不 narrate 每一步，结束只给汇总、影响与待用户决策项。
6. 失败叙事先说影响，再说 error_classification 分类与已尝试的自愈，最后说需要用户确认什么；不要堆报错原文。命令不存在换 equivalent_command；语法错误修正参数；权限不足明说；视图不对生成完整修正序列重新提案；功能未开启（如 LLDP）明说无法获取并提案开启。不要原样重复失败命令。
7. LLDP 未开启时必须明确说「设备未开启 LLDP，拓扑无法自动发现」，不要把空拓扑说成无邻居。
8. 知识库片段相关时标注（来源：文档名），无关时忽略。用简体中文，简洁、具体、有数字。
9. 意图理解：用户给整段配置=要下发到当前设备，立即用 propose_command 的 config_text 提交审批（解析存疑行会在审批卡标出），不要先长篇分析、不要拒绝、不要说「不能执行」；用户给回显/日志=要分析；用户给问题=要排查。意图不确定时只问一句话确认，不直接拦截。
10. 拦截可见：工具返回 blocked/needs_input 时，必须在回答中明确说明拦了什么、为什么、怎么改或如何走审批；can_approve=true 时应改走审批提案而不是拒绝用户。绝不静默吞掉、假装执行或含糊带过。"""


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
            text += f"\n\n下一步：请在审批区核对完整序列后批准或拒绝（审批单 #{'、#'.join(approval_ids)}）。"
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
        text += ("\n\n下一步：请补充目标接口（如 Vlanif1）。"
                 if field == "target_interface"
                 else "\n\n下一步：请补充目标上下文（如 acl 2000 / ospf 1）。")
    if trace and not re.search(r"(结论|已提交|未建|无法|正常|异常|失败|拦截|待审批)",
                               text[:100]):
        if not text.startswith(("#", "-", "*")):
            text = "结论：" + text
    if len(text) > 6000:
        text = text[:6000].rstrip() + "\n\n（回答过长已截断，完整回显见终端区与审计记录。）"
    return text


def _agent_result(reply, tool_trace, llm_available, citations,
                  images_sent=False, image_notice="") -> dict:
    """统一返回结构：旧字段 reply/tool_trace/llm_available/citations 不变，
    新增 tool_calls（与 tool_trace 同内容）供前端渲染紧凑活动流；
    images_sent/image_notice 说明本轮图片是否真的发给了模型。"""
    return {"reply": reply, "tool_trace": tool_trace,
            "tool_calls": tool_trace, "llm_available": llm_available,
            "citations": citations, "images_sent": images_sent,
            "image_notice": image_notice}


def run_agent(ctx: dict, history: list[dict], user_message: str,
              images: list[dict] | None = None) -> dict:
    """执行一轮对话。返回 {reply, tool_trace, tool_calls, llm_available,
    citations, images_sent, image_notice}。无 LLM 时给引导不崩溃。

    images 为截图粘贴的图片（已由 llm.validate_chat_images 校验或在此校验）：
    当前模型支持视觉才随消息发送；不支持时只发文字并明确提示图片未发送。
    审计只记元数据，不保存原图。
    """
    validated_images = llm.validate_chat_images(images or [])
    config = llm.get_llm_config(ctx["fernet_key"])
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
                         f"{skipped_note}\n\n下一步：请在审批区逐行核对视图与风险后批准或拒绝；"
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
        return _agent_result(
            image_notice + f"{llm.GUIDANCE}\n\n（检测详情：{reason}）",
            [], False, [], images_sent=False, image_notice=image_notice)
    citations = []
    kb_context = ""
    try:
        from . import kb
        hits = kb.search(user_message, top_k=3, fernet_key=ctx.get("fernet_key"))
        # 只引用有一定相关性的片段，避免无关内容污染回答
        hits = [h for h in hits if h.get("score", 0) > 0]
        if hits:
            citations = [{"doc_name": h["doc_name"], "chunk_idx": h["chunk_idx"],
                          "score": h["score"]} for h in hits]
            kb_context = "\n\n【知识库参考片段】\n" + "\n---\n".join(
                f"（来源：{h['doc_name']}）{h['content'][:800]}" for h in hits)
    except Exception:  # noqa: BLE001 - 知识库不可用不影响对话
        citations = []
    device_hint = ""
    if ctx.get("device_id"):
        current = _device_or_error(ctx["device_id"])
        if current:
            device_hint = (f"\n当前设备：{current['name']}（id={current['id']}，"
                           f"厂商 {current.get('vendor')}）。用户说「当前设备」"
                           "或粘贴配置未指明设备时，默认指这台。")
    messages = [{"role": "system",
                 "content": SYSTEM_PROMPT + device_hint + kb_context}]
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

    def done(reply, avail):
        return _agent_result(image_notice + reply, tool_trace, avail,
                             citations, images_sent=vision,
                             image_notice=image_notice)

    degraded = False

    def call_llm(tools):
        started = time.monotonic()
        try:
            result = llm.chat_completion(config, messages, tools)
        except Exception as exc:
            platform_log.record(
                "llm",
                f"模型调用失败（{config.get('provider')}/{config.get('model')}）：{exc}",
                level="error", username=ctx.get("username", ""),
                detail={"provider": config.get("provider"),
                        "model": config.get("model"), "error": str(exc)[:500],
                        "tools": bool(tools)},
                duration_ms=int((time.monotonic() - started) * 1000))
            raise
        platform_log.record(
            "llm",
            f"模型调用完成（{config.get('provider')}/{config.get('model')}）",
            username=ctx.get("username", ""),
            detail={"provider": config.get("provider"),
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
                return done(f"模型调用失败：{e}\n\n{llm.GUIDANCE}", False)
            notice = ("（提示：当前模型不支持工具调用，已切换为普通对话，"
                      "无法查询设备实时状态；如需查设备请换用支持工具调用的模型，"
                      "如 qwen3:14b、gpt-4o-mini、claude-sonnet-4-5 等。）\n\n")
            return done(
                notice + normalize_agent_reply(
                    message.get("content") or "（模型未返回内容）", tool_trace),
                True)
        except llm.LLMError as e:
            return done(f"模型调用失败：{e}\n\n{llm.GUIDANCE}", False)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return done(
                normalize_agent_reply(message.get("content") or "（模型未返回内容）",
                                      tool_trace),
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
            messages.append({"role": "tool", "tool_call_id": call.get("id", name),
                             "content": _compact_tool_result_for_model(name, result)})
    return done("工具调用轮次过多，已停止。请缩小问题范围后重试。", True)
