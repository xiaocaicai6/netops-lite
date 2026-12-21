"""对话助手 Agent：LLM 工具调用循环。

安全红线：
- 只读工具直接执行；run_readonly_command 服务端白名单校验，
  只允许 display/show/ping/tracert/traceroute 开头，
  拦截变更关键词与管道/重定向/多命令符号。
- 变更命令只能经 propose_command 提交审批（app/approvals.py 分级：
  危险命令直接拦截、变更命令建 pending 单、管理员批准后才执行），
  Agent 本身没有直接下发变更的通道，绝不声称已执行。
- 每次命令执行/提案/拦截写审计日志。
"""
import difflib
import json
import re
from pathlib import Path

from . import db, inspection, llm
from .crypto import decrypt_text
from .devices import parsers
from .devices.command_errors import classify_device_error
from .devices.transport import make_transport

ALLOWED_PREFIXES = ("display", "show", "ping", "tracert", "traceroute")
BLOCKED_KEYWORDS = [
    "system-view", "configure", "undo", "reset", "delete", "save", "write",
    "erase", "reload", "reboot", "shutdown", "format", "copy", "ftp", "tftp",
    "telnet", "ssh", "debugging", "terminal", "sysname", "vlan batch",
]
BLOCKED_CHARS = [";", "&", "|", ">", "<", "`", "$", "\n", "\r", "\\"]


def validate_readonly_command(command: str) -> tuple[bool, str]:
    """白名单校验，返回 (允许?, 拒绝原因)。"""
    cmd = (command or "").strip()
    if not cmd:
        return False, "命令为空"
    if len(cmd) > 300:
        return False, "命令过长"
    for ch in BLOCKED_CHARS:
        if ch in cmd:
            return False, f"命令包含被拦截的符号：{repr(ch)}"
    low = cmd.lower()
    first = low.split()[0]
    if first not in ALLOWED_PREFIXES:
        return False, f"只允许 display/show/ping/tracert/traceroute 开头的只读命令，收到：{first}"
    for kw in BLOCKED_KEYWORDS:
        if re.search(r"(?<![\w-])" + re.escape(kw) + r"(?![\w-])", low):
            return False, f"命令包含被拦截的变更关键词：{kw}"
    if first in ("ping", "tracert", "traceroute"):
        args = cmd.split()[1:]
        if not args or not all(re.fullmatch(r"[\w.\-:]+", a) for a in args):
            return False, "ping/tracert 参数不合法"
    return True, ""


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
            key_fields["lldp_neighbors"] = neighbors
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
            key_fields["log_anomalies"] = logs[:20]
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
        "先用 key_fields 提炼结论，raw_excerpt 只作证据引用，不要整段复述。",
        "raw_excerpt": text[:4000], "raw_truncated": len(text) > 4000,
        "raw_length": len(text),
    }


def tool_run_readonly_command(ctx, args) -> str:
    device = _device_or_error(args.get("device_id"))
    if not device:
        return "错误：设备不存在，请先用 list_devices 确认 device_id"
    command = str(args.get("command", ""))
    ok, reason = validate_readonly_command(command)
    if not ok:
        db.audit(ctx["username"], "命令拦截", f"设备 {device['name']} 命令 {command!r} 被拦截：{reason}")
        return f"命令被安全策略拦截：{reason}。本助手只能执行只读命令。"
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
        return f"命令执行失败：{e}"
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
    return "\n".join(diff[:300]) if diff else "最近两个版本配置无差异。"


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
    """变更命令提案：建审批单等待管理员批准，Agent 不直接执行变更。

    返回 JSON 字符串（kind/approval_id/classification/message/output），
    供 run_agent 提取 approval_id 渲染行内审批、供模型如实转述。
    命令实为只读时直接按只读执行；危险命令直接拒绝并说明；
    只读角色提变更提案被拒（与工作台口径一致）。
    """
    # 延迟导入：approvals 复用本模块的 validate_readonly_command，避免循环
    from . import approvals

    device_id = args.get("device_id")
    command = str(args.get("command", ""))
    reason = str(args.get("reason", "") or "")
    try:
        result = approvals.submit_command(
            device_id, command, source="agent", context=reason,
            username=ctx.get("username", ""), role=ctx.get("role") or "readonly",
            fernet_key=ctx.get("fernet_key"))
    except approvals.ApprovalError as e:
        return json.dumps({
            "ok": False, "kind": "forbidden" if e.status == 403 else "error",
            "approval_id": None, "classification": None,
            "message": e.detail, "output": "",
        }, ensure_ascii=False)
    kind = result["kind"]
    if kind == "pending":
        message = (f"已提交审批，等待管理员批准（审批单 "
                   f"#{result['approval_id']}）。批准前命令不会执行，"
                   "批准后的执行结果由用户告知。")
    elif kind == "executed":
        message = "该命令为只读命令，已直接执行（未建审批单）。"
    elif kind == "blocked":
        message = f"命令被安全策略拦截，未提交审批：{result['reason']}"
    else:  # failed
        message = result["reason"]
    return json.dumps({
        "ok": kind in ("pending", "executed"), "kind": kind,
        "approval_id": result.get("approval_id"),
        "classification": result.get("classification"),
        "device_id": result.get("device_id"),
        "device_name": result.get("device_name"),
        "command": result.get("command"),
        "message": message,
        "output": (result.get("output") or "")[:4000],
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
        "description": "在设备上执行一条只读命令（仅 display/show/ping/tracert 开头），返回原始回显",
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
        "description": "提交一条变更命令提案（单条，如 vlan 100、interface GE0/0/1、"
                       "shutdown、undo vlan 10）：服务端分级后建审批单，等待管理员"
                       "批准才执行，绝不直接下发；危险命令（reload/format/delete 等）"
                       "会被直接拦截；只读命令请改用 run_readonly_command",
        "parameters": {"type": "object", "properties": {
            "device_id": {"type": "integer", "description": "设备 id"},
            "command": {"type": "string", "description": "单条变更命令原文"},
            "reason": {"type": "string",
                       "description": "提案理由/预期影响，供管理员审批参考"}},
            "required": ["device_id", "command", "reason"]}}},
]

SYSTEM_PROMPT = """你是单机版网络智能运维助手，服务于一名安全集成工程师，设备以华为、华三、锐捷、思科交换机/路由器为主。
规则：
1. 你只能通过工具获取真实数据，禁止编造设备状态、数值或回显；没有数据就明说，并建议用户先巡检或授权你跑只读命令。
2. 回答必须引用证据：关键结论后标注来源，如「（证据：核心交换机-华为 display cpu-usage 回显 CPU Usage: 87%）」。
3. 你没有直接变更配置的能力。用户要求改配置时，必须用 propose_command 逐条提交变更提案（写清理由与预期影响），并明确告知用户「已提交审批，等待管理员批准」及审批单号；批准前命令不会执行，绝不声称已执行或已批准，批准后的执行结果由用户告知。多行配置请拆成单条逐个提案，或建议用户走「配置下发」流程。危险命令（reload/format/delete 等）会被服务端拦截，不要绕过。
4. 排障时按剧本逐步查证：先 list_devices 确认设备，再查状态/跑只读命令，基于回显给根因假设与下一步建议。
5. 用简体中文回答，简洁、具体、有数字。
6. 若回显提示 LLDP 未开启（如 Global LLDP is not enabled），必须明确告诉用户「设备未开启 LLDP，拓扑无法自动发现」，不要把空拓扑说成无邻居；开启 LLDP 只能用 propose_command 提案并等待审批。
7. 若上下文附带知识库片段，优先依据片段回答并标注「（来源：文档名）」；片段与问题无关时忽略，不要硬凑。
8. 回答结构（必须遵守，不要只贴命令回显）：先给一句话结论；再列关键发现（带具体数字，按重要性排序，多条命令结果综合归纳、去重，不逐条复述）；异常明确指出；最后给下一步建议。证据引用命令与关键行即可，原始回显已在终端区留痕、活动详情只保留摘要，正文不要倾倒大段回显。工具返回的 key_fields 是已解析关键字段，优先据此提炼；parse_status 为 unstructured/error 时明说未结构化、只能依据原始回显关键行判断。
9. 命令报错先看工具返回的 error_classification：命令不存在就换 equivalent_command 等价只读命令重试；语法错误修正参数；权限不足明说需更高权限；视图不对换等价只读命令或走审批提案；功能未开启（如 LLDP）明说无法获取并提案开启。执行失败要说明原因与替代办法，不只贴报错原文。"""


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
                      "failed": "error", "error": "error"}.get(
                          parsed["kind"], "ok")
        elif parsed.get("status") == "feature_disabled":
            status = "warning"
        elif parsed.get("status") == "device_error":
            status = "error"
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
    preview = result[:2500] if name == "run_readonly_command" else result[:300]
    return {
        "tool": name, "name": name, "args": args, "status": status,
        "classification": classification,
        "result_preview": preview, "output_summary": preview,
        "approval_id": approval_id, "approval": approval,
        "device_id": device_id, "device_name": device_name,
        "key_fields": key_fields,
        "error_classification": error_classification,
        "parse_status": parse_status, "message": message,
        "raw_excerpt": raw_excerpt[:4000],
        "anomaly_count": len(anomalies), "attention": attention,
    }


def _agent_result(reply, tool_trace, llm_available, citations) -> dict:
    """统一返回结构：旧字段 reply/tool_trace/llm_available/citations 不变，
    新增 tool_calls（与 tool_trace 同内容）供前端渲染紧凑活动流。"""
    return {"reply": reply, "tool_trace": tool_trace,
            "tool_calls": tool_trace, "llm_available": llm_available,
            "citations": citations}


def run_agent(ctx: dict, history: list[dict], user_message: str) -> dict:
    """执行一轮对话。返回 {reply, tool_trace, tool_calls, llm_available,
    citations}。无 LLM 时给引导不崩溃。"""
    config = llm.get_llm_config(ctx["fernet_key"])
    available, reason = llm.check_available(config)
    if not available:
        return _agent_result(f"{llm.GUIDANCE}\n\n（检测详情：{reason}）",
                             [], False, [])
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
                f"（来源：{h['doc_name']}）{h['content'][:1200]}" for h in hits)
    except Exception:  # noqa: BLE001 - 知识库不可用不影响对话
        citations = []
    messages = [{"role": "system", "content": SYSTEM_PROMPT + kb_context}]
    for h in history[-10:]:
        if h.get("role") in ("user", "assistant") and h.get("content"):
            messages.append({"role": h["role"], "content": str(h["content"])[:4000]})
    messages.append({"role": "user", "content": user_message})
    tool_trace = []
    degraded = False
    for _ in range(8):
        try:
            message = llm.chat_completion(
                config, messages, None if degraded else TOOLS_SCHEMA)
        except llm.ToolUnsupportedError:
            # 模型不支持工具调用：降级为普通对话，明确告知无法查设备
            degraded = True
            try:
                message = llm.chat_completion(config, messages, None)
            except llm.LLMError as e:
                return _agent_result(f"模型调用失败：{e}\n\n{llm.GUIDANCE}",
                                     tool_trace, False, citations)
            notice = ("（提示：当前模型不支持工具调用，已切换为普通对话，"
                      "无法查询设备实时状态；如需查设备请换用支持工具调用的模型，"
                      "如 qwen3:14b、gpt-4o-mini、claude-sonnet-4-5 等。）\n\n")
            return _agent_result(
                notice + (message.get("content") or "（模型未返回内容）"),
                tool_trace, True, citations)
        except llm.LLMError as e:
            return _agent_result(f"模型调用失败：{e}\n\n{llm.GUIDANCE}",
                                 tool_trace, False, citations)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return _agent_result(message.get("content") or "（模型未返回内容）",
                                 tool_trace, True, citations)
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
                             "content": result})
    return _agent_result("工具调用轮次过多，已停止。请缩小问题范围后重试。",
                         tool_trace, True, citations)
