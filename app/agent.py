"""对话助手 Agent：LLM 工具调用循环，工具全部只读。

安全红线：
- 工具集里没有任意变更工具；run_readonly_command 服务端白名单校验。
- 只允许 display/show/ping/tracert/traceroute 开头；
  拦截变更关键词与管道/重定向/多命令符号。
- 每次命令执行写审计日志。
"""
import difflib
import json
import re
from pathlib import Path

from . import db, inspection, llm
from .crypto import decrypt_text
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
    return output[:8000]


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
    return f"备份时间 {row['created_at']}，内容如下：\n{text[:8000]}"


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


TOOLS_IMPL = {
    "list_devices": tool_list_devices,
    "get_device_status": tool_get_device_status,
    "run_readonly_command": tool_run_readonly_command,
    "get_config": tool_get_config,
    "diff_config": tool_diff_config,
    "get_topology": tool_get_topology,
    "search_inspection": tool_search_inspection,
    "search_kb": tool_search_kb,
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
]

SYSTEM_PROMPT = """你是单机版网络智能运维助手，服务于一名安全集成工程师，设备以华为、华三、锐捷、思科交换机/路由器为主。
规则：
1. 你只能通过工具获取真实数据，禁止编造设备状态、数值或回显；没有数据就明说，并建议用户先巡检或授权你跑只读命令。
2. 回答必须引用证据：关键结论后标注来源，如「（证据：核心交换机-华为 display cpu-usage 回显 CPU Usage: 87%）」。
3. 你没有任何变更配置的能力。用户要求改配置时，只给出建议命令清单并说明需人工确认后手动下发，绝不声称已执行。
4. 排障时按剧本逐步查证：先 list_devices 确认设备，再查状态/跑只读命令，基于回显给根因假设与下一步建议。
5. 用简体中文回答，简洁、具体、有数字。
6. 若上下文附带知识库片段，优先依据片段回答并标注「（来源：文档名）」；片段与问题无关时忽略，不要硬凑。"""


def run_agent(ctx: dict, history: list[dict], user_message: str) -> dict:
    """执行一轮对话。返回 {reply, tool_trace, llm_available}。无 LLM 时给引导不崩溃。"""
    config = llm.get_llm_config(ctx["fernet_key"])
    available, reason = llm.check_available(config)
    if not available:
        return {"reply": f"{llm.GUIDANCE}\n\n（检测详情：{reason}）",
                "tool_trace": [], "llm_available": False, "citations": []}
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
                return {"reply": f"模型调用失败：{e}\n\n{llm.GUIDANCE}",
                        "tool_trace": tool_trace, "llm_available": False, "citations": citations}
            notice = ("（提示：当前模型不支持工具调用，已切换为普通对话，"
                      "无法查询设备实时状态；如需查设备请换用支持工具调用的模型，"
                      "如 qwen3:14b、gpt-4o-mini、claude-sonnet-4-5 等。）\n\n")
            return {"reply": notice + (message.get("content") or "（模型未返回内容）"),
                    "tool_trace": tool_trace, "llm_available": True, "citations": citations}
        except llm.LLMError as e:
            return {"reply": f"模型调用失败：{e}\n\n{llm.GUIDANCE}",
                    "tool_trace": tool_trace, "llm_available": False, "citations": citations}
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return {"reply": message.get("content") or "（模型未返回内容）",
                    "tool_trace": tool_trace, "llm_available": True, "citations": citations}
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
            tool_trace.append({"tool": name, "args": args, "result_preview": result[:300]})
            messages.append({"role": "tool", "tool_call_id": call.get("id", name),
                             "content": result})
    return {"reply": "工具调用轮次过多，已停止。请缩小问题范围后重试。",
            "tool_trace": tool_trace, "llm_available": True, "citations": citations}
