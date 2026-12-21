"""故障排查剧本：把资深工程师的排查步骤固化为可执行剧本。

每步真实执行只读命令（厂商模板命令，或带白名单校验参数的 ping），
判定基于回显正则/解析器，不依赖大模型，结论可复现、可审计。
参数做白名单字符校验，杜绝命令注入；剧本全程只读，不下发任何配置。
错误处理约定：剧本不存在/设备不存在/参数非法抛 ValueError（中文），
单步采集失败降级为 verdict='info' 并在 finding 中注明，不中断剧本。
"""
import ipaddress
import re

from . import db
from .command_policy import classify_command_detail, validate_readonly_command
from .devices.command_errors import classify_device_error
from .platform_log import redact_text
from .crypto import decrypt_text
from .devices import parsers
from .devices.templates import vendor_commands
from .devices.transport import make_transport

_OUTPUT_LIMIT = 6000
# 参数白名单：接口名/MAC/IP 只允许这些字符，出现空格、分号、管道等一律拒绝
_PARAM_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,64}$")
_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._/-]{0,63}$")
_MAC_RE = re.compile(
    r"^(?:[0-9a-fA-F]{4}[-.]){2}[0-9a-fA-F]{4}$"
    r"|^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$"
)
_MAC_FIND_RE = re.compile(
    r"(?:[0-9a-fA-F]{4}[-.]){2}[0-9a-fA-F]{4}"
    r"|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}"
)
_IFACE_FIND_RE = re.compile(
    # \b 词边界防止把 Interface 中的 "te" 误匹配为 Te 接口前缀
    r"\b(?:GigabitEthernet|Ten-GigabitEthernet|XGigabitEthernet|FortyGigE|"
    r"GE|XGE|Ethernet|Vlanif|LoopBack|Meth|Gi|Te|Fa)[\w./-]*",
    re.IGNORECASE,
)
_LINK_CHANGE_RE = re.compile(
    r"(changed state to (?:up|down)|turned into (?:UP|DOWN) state|"
    r"LINK_STATE|LINK_UPDOWN|Line protocol on interface \S+ is (?:up|down)|"
    r"interface \S+ (?:has )?(?:turned|changed).{0,20}(?:up|down))",
    re.IGNORECASE,
)

PLAYBOOKS = [
    {
        "key": "iface_flap",
        "name": "接口频繁 up/down（链路抖动）",
        "description": "查日志中接口状态变化次数、当前接口状态与错包、光功率，"
                       "定位线缆/光模块/对端设备导致的链路抖动。",
        "params": [
            {"name": "interface", "label": "关注接口（可选）", "required": False,
             "placeholder": "如 GigabitEthernet1/0/9，留空查全部接口", "type": "text"},
        ],
    },
    {
        "key": "loop",
        "name": "疑似环路（广播风暴）",
        "description": "查 STP 拓扑变化次数、MAC 地址漂移、日志环路告警与接口错包，"
                       "判断是否存在二层环路。",
        "params": [],
    },
    {
        "key": "dhcp_fail",
        "name": "DHCP 获取不到地址",
        "description": "查 DHCP 服务/中继是否启用、Discover 与 Offer 计数、地址池使用率、"
                       "接口状态与 ARP，定位终端拿不到 IP 的原因。",
        "params": [
            {"name": "client_mac", "label": "终端 MAC（可选）", "required": False,
             "placeholder": "如 00e0-4c68-9a10，留空不查", "type": "text"},
        ],
    },
    {
        "key": "route_fail",
        "name": "路由不通",
        "description": "查默认路由/目标网段路由、下一跳 ARP、出接口状态，并 ping 下一跳或目标地址验证连通性。",
        "params": [
            {"name": "target_ip", "label": "目标 IP（可选）", "required": False,
             "placeholder": "如 10.0.0.254，留空 ping 默认路由下一跳", "type": "text"},
        ],
    },
    {
        "key": "optical_low",
        "name": "光衰过高（收光过低）",
        "description": "查各光口收/发光功率并与阈值对比，结合接口状态与日志，"
                       "定位光纤衰减、尾纤/法兰盘/光模块问题。",
        "params": [
            {"name": "interface", "label": "关注接口（可选）", "required": False,
             "placeholder": "如 GE0/0/3，留空查全部光口", "type": "text"},
        ],
    },
    {
        "key": "cpu_high",
        "name": "CPU 使用率过高",
        "description": "查 CPU/内存使用率、日志中的 CPU 告警与接口利用率，"
                       "判断是流量冲击、环路、攻击还是设备性能瓶颈。",
        "params": [],
    },
]

_VERDICT_RANK = {"ok": 0, "info": 1, "warn": 2, "crit": 3}


def list_playbooks() -> list[dict]:
    """全部剧本：内置 6 个 + 自定义剧本（知识条目升级生成/手工新建）。

    内置项 source='builtin'；自定义项 source='custom'、key='custom-<id>'，
    带 steps 明细供前端编辑。老库无 custom_playbooks 表时只返回内置。
    """
    import copy

    items = copy.deepcopy(PLAYBOOKS)
    for item in items:
        item.setdefault("source", "builtin")
        item.setdefault("editable", False)
    try:
        rows = db.query(
            "SELECT * FROM custom_playbooks WHERE enabled=1 ORDER BY id")
    except Exception:  # noqa: BLE001 - 老库未迁移时降级
        rows = []
    for row in rows:
        items.append(_custom_to_meta(row))
    return items


def _custom_to_meta(row: dict) -> dict:
    steps = db.loads(row.get("steps_json") or "[]", [])
    return {
        "key": f"custom-{row['id']}", "id": row["id"],
        "name": row.get("name") or "", "description": row.get("description") or "",
        "params": [], "source": "custom", "editable": True,
        "vendor": row.get("vendor") or "",
        "source_entry_id": row.get("source_entry_id"),
        "steps": steps,
        "created_at": row.get("created_at") or "",
        "updated_at": row.get("updated_at") or "",
    }


_CUSTOM_VENDORS = ("", "huawei", "h3c", "ruijie", "cisco")
_MAX_CUSTOM_STEPS = 20


def _validate_custom_steps(steps, vendor: str = "") -> list[dict]:
    """自定义剧本步骤校验：只读步直达、变更步标提案、灾难级拒绝。

    每步 {title, command, kind}；kind 由服务端分类决定，不信任前端
    传值。提案步运行只展示不执行（需另建审批单），保证剧本引擎
    全程不直接下发变更。
    """
    clean = []
    for raw in steps or []:
        if isinstance(raw, str):
            raw = {"command": raw}
        command = str((raw or {}).get("command") or "").strip()
        if not command:
            continue
        if "\n" in command or len(command) > 300:
            raise ValueError(f"剧本步骤命令不合法（单行且 ≤300 字符）：{command[:60]}")
        detail = classify_command_detail(command, vendor or None)
        if detail["classification"] == "dangerous":
            raise ValueError(
                f"灾难级命令不能进剧本：{command}（{detail.get('reason') or ''}）")
        kind = ("readonly" if detail["classification"] == "readonly"
                else "proposal")
        clean.append({
            "title": str((raw or {}).get("title")
                         or f"步骤 {len(clean) + 1}")[:80],
            "command": command, "kind": kind,
            "risk_level": detail.get("risk_level") or "",
            "risk_label": detail.get("risk_label") or "",
            "note": str((raw or {}).get("note") or "")[:200],
        })
        if len(clean) > _MAX_CUSTOM_STEPS:
            raise ValueError(f"剧本步骤过多（上限 {_MAX_CUSTOM_STEPS} 步）")
    if not clean:
        raise ValueError("剧本至少需要一条命令步骤")
    return clean


def create_custom_playbook(name: str, description: str = "",
                           vendor: str = "", steps=None,
                           source_entry_id=None,
                           username: str = "") -> dict:
    """新建自定义剧本（知识条目升级生成或手工新建，调用方已确认）。"""
    name = str(name or "").strip()[:80]
    if not name:
        raise ValueError("剧本名称不能为空")
    vendor = str(vendor or "").strip().lower()
    if vendor not in _CUSTOM_VENDORS:
        raise ValueError(f"未知厂商：{vendor}（可选 huawei/h3c/ruijie/cisco 或留空通用）")
    clean_steps = _validate_custom_steps(steps, vendor)
    now = db.now_iso()
    playbook_id = db.execute(
        "INSERT INTO custom_playbooks(name, description, vendor, steps_json,"
        " source_entry_id, enabled, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
        (name, str(description or "")[:500], vendor, db.dumps(clean_steps),
         source_entry_id, now, now))
    db.audit(username, "自定义剧本",
             f"新建剧本「{name}」（#{playbook_id}，{len(clean_steps)} 步，"
             f"提案步 {sum(1 for s in clean_steps if s['kind'] == 'proposal')}）")
    return _custom_to_meta(db.query_one(
        "SELECT * FROM custom_playbooks WHERE id=?", (playbook_id,)))


def update_custom_playbook(playbook_id, payload: dict,
                           username: str = "") -> dict:
    row = db.query_one("SELECT * FROM custom_playbooks WHERE id=?",
                       (playbook_id,))
    if row is None:
        raise ValueError(f"自定义剧本不存在：id={playbook_id}")
    payload = payload or {}
    name = str(payload.get("name", row.get("name")) or "").strip()[:80]
    if not name:
        raise ValueError("剧本名称不能为空")
    vendor = str(payload.get("vendor", row.get("vendor")) or "").strip().lower()
    if vendor not in _CUSTOM_VENDORS:
        raise ValueError(f"未知厂商：{vendor}")
    steps = payload.get("steps")
    clean_steps = (_validate_custom_steps(steps, vendor) if steps is not None
                   else db.loads(row.get("steps_json") or "[]", []))
    db.execute(
        "UPDATE custom_playbooks SET name=?, description=?, vendor=?,"
        " steps_json=?, updated_at=? WHERE id=?",
        (name, str(payload.get("description",
                               row.get("description")) or "")[:500],
         vendor, db.dumps(clean_steps), db.now_iso(), playbook_id))
    db.audit(username, "自定义剧本", f"编辑剧本「{name}」（#{playbook_id}）")
    return _custom_to_meta(db.query_one(
        "SELECT * FROM custom_playbooks WHERE id=?", (playbook_id,)))


def delete_custom_playbook(playbook_id, username: str = "") -> dict:
    row = db.query_one("SELECT * FROM custom_playbooks WHERE id=?",
                       (playbook_id,))
    if row is None:
        raise ValueError(f"自定义剧本不存在：id={playbook_id}")
    db.execute("DELETE FROM custom_playbooks WHERE id=?", (playbook_id,))
    db.audit(username, "自定义剧本",
             f"删除剧本「{row.get('name')}」（#{playbook_id}）")
    return {"ok": True, "id": playbook_id, "name": row.get("name")}


def _run_custom_steps(transport, meta: dict, device: dict):
    """自定义剧本运行：只读步真实执行并判定，提案步只展示不执行。"""
    steps = []
    for raw in meta.get("steps") or []:
        command = raw.get("command") or ""
        title = raw.get("title") or command
        if raw.get("kind") == "proposal":
            steps.append({
                "title": title, "command": command, "kind": "proposal",
                "output": "", "verdict": "info",
                "finding": "提案步：变更命令未在剧本中执行，"
                           "如需下发请点「建审批单」走审批流程"})
            continue

        def judge(output, _command=command):
            cls = classify_device_error(
                output, command=_command, vendor=device.get("vendor") or "")
            if cls.get("category") == "feature_disabled":
                return "warn", cls.get("suggested_action") or "功能未开启"
            if cls.get("category") not in ("", "none", None):
                return "warn", (f"回显含设备错误（{cls.get('label') or ''}）："
                                f"{cls.get('suggested_action') or '请人工查看回显'}")
            first = next((ln.strip() for ln in output.splitlines()
                          if ln.strip()), "")
            return "ok", f"命令执行正常{('，首行：' + first[:120]) if first else '（无回显）'}"

        step = _step(transport, title, command, judge)
        step["kind"] = "readonly"
        steps.append(step)
    worst = _worst([s for s in steps if s.get("kind") == "readonly"]
                   or steps)
    proposal_count = sum(1 for s in steps if s.get("kind") == "proposal")
    conclusion = {
        "crit": "自定义剧本检查发现严重异常，见上方步骤判定。",
        "warn": "自定义剧本检查发现警告项，见上方步骤判定与回显。",
        "info": "自定义剧本已跑完只读检查（部分步骤未能判定）。",
        "ok": "自定义剧本只读检查全部正常。",
    }[worst]
    if proposal_count:
        conclusion += (f"另有 {proposal_count} 个提案步未执行，"
                       "需走审批后下发。")
    advice = ["把本剧本结果「带入对话分析」，让 Agent 接续判断下一步",
              "提案步确认无误后建审批单，批准前不会下发到设备"]
    return steps, conclusion, advice


_CONTEXT_TEXT_LIMIT = 4000
_CONTEXT_EXCERPT_LIMIT = 600


def build_playbook_context(result: dict) -> dict:
    """剧本结果 → 对话上下文（判定结论+关键回显，脱敏、大小上限）。

    前端一键「带入对话分析」时随下一条消息发送，Agent 接续分析
    不重查已跑过的命令。text 为注入模型的紧凑渲染，总长 ≤4000 字，
    每步回显摘录 ≤600 字且脱敏。
    """
    steps = []
    lines = [f"剧本「{result.get('name') or ''}」@ "
             f"{result.get('device_name') or ''} 已跑完。",
             f"结论：{result.get('conclusion') or ''}"]
    for step in (result.get("steps") or [])[:8]:
        excerpt = redact_text(str(step.get("output") or ""))[
            :_CONTEXT_EXCERPT_LIMIT]
        item = {"title": step.get("title") or "",
                "command": step.get("command") or "",
                "kind": step.get("kind") or "readonly",
                "verdict": step.get("verdict") or "info",
                "finding": redact_text(str(step.get("finding") or ""))[:400],
                "output_excerpt": excerpt}
        steps.append(item)
        lines.append(
            f"- [{item['verdict']}] {item['title']}（{item['command']}）："
            f"{item['finding']}")
        if excerpt:
            lines.append(f"  回显摘录：{excerpt[:300]}")
    advice = [redact_text(str(a))[:200]
              for a in (result.get("advice") or [])[:5]]
    if advice:
        lines.append("剧本处置建议：" + "；".join(advice))
    text = redact_text("\n".join(lines))[:_CONTEXT_TEXT_LIMIT]
    return {"kind": "playbook", "key": result.get("key") or "",
            "name": result.get("name") or "",
            "device_id": result.get("device_id"),
            "device_name": result.get("device_name") or "",
            "conclusion": redact_text(str(result.get("conclusion") or ""))[:600],
            "advice": advice, "steps": steps, "text": text,
            "generated_at": db.now_iso()}


# ---------------------------------------------------------------- 通用辅助

def _validate_params(params: dict | None) -> dict:
    """参数白名单校验：防命令注入。返回清洗后的参数 dict。"""
    clean = {}
    for name, value in (params or {}).items():
        if value is None or value == "":
            continue
        value = str(value).strip()
        if not _PARAM_RE.match(value):
            raise ValueError(
                f"参数 {name} 含非法字符：只允许字母、数字及 . _ : / -，"
                "不允许空格与 ; | & > 等符号"
            )
        if name == "interface" and not _IFACE_RE.match(value):
            raise ValueError(f"接口名格式不正确：{value}（示例：GE0/0/3、GigabitEthernet1/0/9）")
        if name == "target_ip":
            try:
                ipaddress.ip_address(value)
            except ValueError:
                raise ValueError(f"目标 IP 格式不正确：{value}") from None
        if name == "client_mac" and not _MAC_RE.match(value):
            raise ValueError(f"MAC 地址格式不正确：{value}（示例：00e0-4c68-9a10）")
        clean[name] = value
    return clean


def _thresholds() -> dict:
    s = db.get_settings()

    def f(key, default):
        try:
            return float(s.get(key, default))
        except (TypeError, ValueError):
            return float(default)

    return {
        "cpu_warn": f("cpu_warn", 80), "cpu_crit": f("cpu_crit", 90),
        "mem_warn": f("mem_warn", 85), "mem_crit": f("mem_crit", 95),
        "err_warn": f("err_warn", 100), "err_crit": f("err_crit", 1000),
        "opt_rx_warn": f("opt_rx_warn", -24), "opt_rx_crit": f("opt_rx_crit", -28),
    }


def _truncate(output: str) -> str:
    if len(output) > _OUTPUT_LIMIT:
        return output[:_OUTPUT_LIMIT] + f"\n……（回显过长，已截断，共 {len(output)} 字符）"
    return output


def _step(transport, title: str, command: str, judge) -> dict:
    """执行一条只读命令并判定；采集失败降级为 info，不中断剧本。"""
    ok, reason = validate_readonly_command(command)
    if not ok:
        return {"title": title, "command": command,
                "output": f"[已拦截] {reason}", "verdict": "info",
                "finding": "剧本命令未通过统一只读校验，未发送到设备"}
    try:
        output = transport.run_command(command) or ""
    except Exception as e:  # noqa: BLE001 - 单步失败降级
        return {"title": title, "command": command,
                "output": f"[采集失败] {e}", "verdict": "info",
                "finding": f"本步采集失败（{e}），无法判定，请确认设备连通性与命令支持情况"}
    verdict, finding = judge(output)
    return {"title": title, "command": command, "output": _truncate(output),
            "verdict": verdict, "finding": finding}


def _worst(steps: list[dict]) -> str:
    return max((s["verdict"] for s in steps), key=lambda v: _VERDICT_RANK[v], default="ok")


def _iface_matches(name: str, wanted: str) -> bool:
    """接口名匹配：全名相等，或数字后缀相等（GE1/0/9 ≈ GigabitEthernet1/0/9）。"""
    if name.lower() == wanted.lower():
        return True
    suffix = re.search(r"(\d+(?:/\d+)*)$", wanted)
    return bool(suffix) and name.endswith(suffix.group(1))


def _optical_level(rx_dbm, th: dict) -> str:
    if rx_dbm is None:
        return "info"
    if rx_dbm < th["opt_rx_crit"]:
        return "crit"
    if rx_dbm < th["opt_rx_warn"]:
        return "warn"
    return "ok"


# ---------------------------------------------------------------- 各剧本

def _pb_iface_flap(transport, cmds, params, th):
    wanted = params.get("interface", "")

    def judge_log(output):
        changes = []
        for line in output.splitlines():
            if _LINK_CHANGE_RE.search(line):
                m = _IFACE_FIND_RE.search(line)
                changes.append((m.group(0) if m else "未知接口", line.strip()))
        if wanted:
            changes = [c for c in changes if _iface_matches(c[0], wanted)]
        counts = {}
        for iface, _ in changes:
            counts[iface] = counts.get(iface, 0) + 1
        if not changes:
            scope = f"接口 {wanted} " if wanted else ""
            return "ok", f"日志中未发现{scope}链路状态变化记录，未见抖动迹象"
        detail = "、".join(f"{k} 变化 {v} 次" for k, v in sorted(counts.items()))
        worst = max(counts.values())
        if worst >= 4 or len(changes) >= 6:
            return "crit", f"链路频繁抖动：{detail}，疑似线缆接触不良、光衰临界或对端设备反复重启"
        if worst >= 2:
            return "warn", f"发现链路抖动迹象：{detail}（down 后又 up），请结合发生时间确认是否仍在反复"
        return "info", f"日志中仅 1 次链路状态变化（{detail}），未构成频繁抖动"

    def judge_ifaces(output):
        ifaces = parsers.parse_interfaces(output)
        if not ifaces:
            return "info", "未能解析接口状态表，无法判定"
        if wanted:
            hit = [i for i in ifaces if _iface_matches(i["name"], wanted)]
            if not hit:
                return "info", f"接口表中未找到 {wanted}，请确认接口名"
            i = hit[0]
            err = i["in_errors"] + i["out_errors"]
            if i["status"] == "down":
                return "crit", f"接口 {i['name']} 当前处于 down 状态"
            if err >= th["err_crit"]:
                return "crit", f"接口 {i['name']} 当前 up，但错包严重（入 {i['in_errors']} / 出 {i['out_errors']}），物理层质量差易引发抖动"
            if err >= th["err_warn"]:
                return "warn", f"接口 {i['name']} 当前 up，但错包偏多（入 {i['in_errors']} / 出 {i['out_errors']}）"
            return "ok", f"接口 {i['name']} 当前 up，错包入 {i['in_errors']} / 出 {i['out_errors']}"
        down = [i["name"] for i in ifaces if i["status"] == "down"]
        err_bad = [i for i in ifaces
                   if i["in_errors"] + i["out_errors"] >= th["err_warn"]]
        if err_bad:
            names = "、".join(
                f"{i['name']}（入 {i['in_errors']} / 出 {i['out_errors']}）" for i in err_bad)
            level = "crit" if any(
                i["in_errors"] + i["out_errors"] >= th["err_crit"] for i in err_bad) else "warn"
            extra = f"；另有接口 down：{'、'.join(down)}" if down else ""
            return level, f"接口错包异常：{names}，物理层质量差易引发抖动{extra}"
        if down:
            return "warn", f"接口处于 down 状态：{'、'.join(down)}（请确认是否为预期未接线）"
        return "ok", f"共 {len(ifaces)} 个接口全部 up，错包在正常范围"

    def judge_optical(output):
        items = parsers.parse_optical(output)
        if wanted:
            items = [i for i in items if _iface_matches(i["name"], wanted)]
        if not items:
            return "info", "未采集到光功率数据（电口或设备不支持光模块诊断命令时可忽略本步）"
        bad = [(i, _optical_level(i["rx_dbm"], th)) for i in items]
        bad = [(i, lv) for i, lv in bad if lv in ("warn", "crit")]
        if bad:
            names = "、".join(f"{i['name']} 收光 {i['rx_dbm']:.1f} dBm" for i, _ in bad)
            level = "crit" if any(lv == "crit" for _, lv in bad) else "warn"
            return level, f"收光过低可能导致链路临界抖动：{names}（警告阈值 {th['opt_rx_warn']:.0f} dBm）"
        return "ok", "各光口收光功率正常，光衰不是抖动原因"

    steps = [
        _step(transport, "查日志中的链路状态变化", cmds["log"], judge_log),
        _step(transport, "查接口当前状态与错包", cmds["interfaces"], judge_ifaces),
        _step(transport, "查光功率（排除光衰临界）", cmds["optical"], judge_optical),
    ]
    worst = _worst(steps)
    conclusion = {
        "crit": "确认存在链路抖动/物理层异常：日志状态变化频繁或接口 down、错包严重，需优先处理物理层。",
        "warn": "发现链路抖动迹象：日志中有接口 down 后恢复的记录，建议观察是否反复并检查线缆与光模块。",
        "info": "未发现明确抖动证据（部分步骤未能判定），建议在故障发生时段再跑一次并保留日志。",
        "ok": "未发现链路抖动：日志无状态变化、接口状态与光功率正常。",
    }[worst]
    advice = [
        "检查抖动接口的网线/尾纤、法兰盘与光模块，重新插拔或更换备件后观察日志",
        "核对两端速率/双工配置，避免自协商不一致引发反复 up/down",
        "查看对端设备是否在重启或升级，确认抖动时间点是否与对端操作吻合",
        "若为光口且收光临界，按「光衰过高」剧本继续排查光路",
    ]
    return steps, conclusion, advice


def _pb_loop(transport, cmds, params, th):
    def judge_stp(output):
        low = output.lower()
        if re.search(r"(spanning[- ]tree|stp)[^\n]*(disabled|disable|off)", low) or \
                "stp is disabled" in low:
            return "crit", "生成树（STP）处于禁用状态，环路无任何防环保护，一旦成环将直接广播风暴"
        m = re.search(r"topology changes?\s*[:=]?\s*(\d+)", output, re.IGNORECASE)
        changes = int(m.group(1)) if m else None
        bpdu_edge = bool(re.search(r"edge port[^\n]*bpdu|bpdu[^\n]*edge", low))
        if changes is not None and changes >= 50:
            extra = "，且边缘端口收到 BPDU（疑似私接交换机/环路）" if bpdu_edge else ""
            return "crit", f"STP 拓扑变化高达 {changes} 次，网络拓扑在反复震荡，高度疑似环路{extra}"
        if changes is not None and changes >= 20:
            return "warn", f"STP 拓扑变化 {changes} 次，偏多，需排查是否有环路或链路抖动在触发拓扑重算"
        if bpdu_edge:
            return "warn", "边缘端口收到 BPDU，疑似私接交换机，可能形成环路"
        if changes is not None:
            return "ok", f"STP 拓扑变化 {changes} 次，处于正常范围"
        if output.strip():
            return "info", "回显中未解析到拓扑变化次数，请人工查看 STP 状态"
        return "info", "未采集到 STP 回显，无法判定"

    def judge_mac(output):
        ports_by_mac = {}
        for line in output.splitlines():
            m = _MAC_FIND_RE.search(line)
            if not m:
                continue
            mac = m.group(0).lower()
            rest = line[m.end():]
            pm = _IFACE_FIND_RE.search(rest)
            port = pm.group(0) if pm else rest.strip().split()[-1] if rest.strip() else "?"
            ports_by_mac.setdefault(mac, set()).add(port)
        drift = {mac: ports for mac, ports in ports_by_mac.items() if len(ports) >= 2}
        if drift:
            detail = "；".join(
                f"MAC {mac} 同时出现在 {'、'.join(sorted(ports))}"
                for mac, ports in sorted(drift.items()))
            return "crit", f"发现 MAC 地址漂移：{detail}，是环路（或双活/网卡绑定异常）的典型特征"
        if ports_by_mac:
            return "ok", f"MAC 表共 {len(ports_by_mac)} 条，未发现同一 MAC 在多个端口漂移"
        return "info", "未能解析 MAC 地址表，无法判定"

    def judge_log(output):
        hits = [ln.strip() for ln in output.splitlines()
                if re.search(r"(loop|mac.{0,10}flap|flapping|topology change|"
                             r"bpdu guard|环路|广播风暴)", ln, re.IGNORECASE)]
        if hits:
            return "warn", f"日志中发现 {len(hits)} 条环路相关记录，最新一条：{hits[-1][:160]}"
        return "ok", "日志中未发现环路/MAC 漂移相关告警"

    def judge_ifaces(output):
        ifaces = parsers.parse_interfaces(output)
        bad = [i for i in ifaces if i["in_errors"] + i["out_errors"] >= th["err_warn"]]
        if bad:
            names = "、".join(
                f"{i['name']}（入 {i['in_errors']} / 出 {i['out_errors']}）" for i in bad)
            level = "crit" if any(
                i["in_errors"] + i["out_errors"] >= th["err_crit"] for i in bad) else "warn"
            return level, f"接口错包异常：{names}，环路广播风暴常伴随错包与利用率飙升"
        if ifaces:
            return "ok", "各接口错包在正常范围"
        return "info", "未能解析接口状态表，无法判定"

    steps = [
        _step(transport, "查 STP 拓扑变化次数", cmds["stp"], judge_stp),
        _step(transport, "查 MAC 地址漂移", cmds["mac"], judge_mac),
        _step(transport, "查日志环路告警", cmds["log"], judge_log),
        _step(transport, "查接口错包", cmds["interfaces"], judge_ifaces),
    ]
    worst = _worst(steps)
    conclusion = {
        "crit": "高度疑似二层环路：STP 拓扑反复震荡和/或 MAC 地址漂移，请立即定位成环端口并断开环路。",
        "warn": "存在环路嫌疑：拓扑变化偏多或日志有相关告警，建议逐段排查私接交换机与双线互联。",
        "info": "证据不足（部分步骤未能判定），建议结合故障时段的流量与 CPU 表现再判断。",
        "ok": "未发现环路证据：STP 稳定、MAC 无漂移、日志无环路告警。",
    }[worst]
    advice = [
        "优先断开最近新增/私接的交换机或双线互联端口，观察 STP 拓扑变化是否停止增长",
        "在接入端口开启 BPDU Guard / 环路检测（如 loopback-detection），成环时自动关端口",
        "核查 MAC 漂移涉及的两个端口下联的设备，确认是否为同一终端双网卡绑定",
        "确认全网 STP 已启用且根桥位置合理，避免拓扑震荡放大环路影响",
    ]
    return steps, conclusion, advice


def _pb_dhcp_fail(transport, cmds, params, th):
    client_mac = params.get("client_mac", "")

    def _count(output, keyword):
        m = re.search(keyword + r"[^\d\n]*(\d+)", output, re.IGNORECASE)
        return int(m.group(1)) if m else None

    def judge_dhcp(output):
        low = output.lower()
        discover = _count(output, r"discover")
        offer = _count(output, r"offer")
        ack = _count(output, r"ack")
        pool = None
        m = re.search(r"(?:pool usage|地址池)[^\d\n]*(\d+(?:\.\d+)?)\s*%", output, re.IGNORECASE)
        if m:
            pool = float(m.group(1))
        disabled = bool(re.search(
            r"dhcp server is disabled|dhcp[^\n]*(disabled|not enabled|未启用)", low))
        relay_missing = bool(re.search(
            r"relay is not configured|no relay|未配置.{0,6}中继|中继未配置", low))
        if disabled:
            extra = "，且未配置 DHCP 中继（relay）" if relay_missing else ""
            extra += (f"；已收到 {discover} 个 Discover 却发出 0 个 Offer"
                      if discover and offer == 0 else "")
            return "crit", f"DHCP 服务未启用{extra}，终端发出的地址请求无人应答，这是拿不到地址的直接原因"
        if pool is not None and pool >= 95:
            return "crit", f"地址池使用率 {pool:.0f}%，地址已耗尽，新终端无法获得地址"
        if discover and offer == 0:
            return "crit", f"收到 {discover} 个 Discover 但 Offer 为 0，DHCP 服务未应答（检查地址池、VLAN 接口与服务状态）"
        if discover and offer is not None and offer < discover * 0.5:
            return "warn", f"Discover {discover} 个、Offer 仅 {offer} 个，应答率偏低，疑似地址池不足或服务异常"
        if pool is not None and pool >= 80:
            return "warn", f"地址池使用率 {pool:.0f}%，接近耗尽，建议扩容地址池或缩短租期"
        if relay_missing:
            return "warn", "本机未配置 DHCP 中继：若 DHCP 服务器不在同一网段，跨网段请求无法到达服务器"
        if discover is not None:
            detail = f"Discover {discover}、Offer {offer}、Ack {ack}"
            if pool is not None:
                detail += f"，地址池使用率 {pool:.0f}%"
            return "ok", f"DHCP 服务应答正常（{detail}）"
        if output.strip():
            return "info", "回显中未解析到 DHCP 计数，请人工确认服务状态"
        return "info", "未采集到 DHCP 回显，无法判定"

    def judge_ifaces(output):
        ifaces = parsers.parse_interfaces(output)
        down = [i["name"] for i in ifaces if i["status"] == "down"]
        if down:
            return "warn", f"接口处于 down 状态：{'、'.join(down)}，终端若接在这些端口将无法通信"
        if ifaces:
            return "ok", f"共 {len(ifaces)} 个接口全部 up，链路层正常"
        return "info", "未能解析接口状态表，无法判定"

    def judge_arp(output):
        macs = _MAC_FIND_RE.findall(output)
        if client_mac:
            norm = re.sub(r"[-.:]", "", client_mac.lower())
            found = any(re.sub(r"[-.:]", "", m.lower()) == norm for m in macs)
            if found:
                return "ok", f"ARP 表中存在终端 MAC {client_mac}，说明该终端已获得地址并与网关通信过"
            return "warn", f"ARP 表中未找到终端 MAC {client_mac}，该终端尚未成功获得地址或未与网关通信"
        if macs:
            return "ok", f"ARP 表共 {len(macs)} 条，三层邻居学习正常"
        return "warn", "ARP 表为空，设备未学到任何终端邻居，检查 VLAN 与接口配置"

    def judge_log(output):
        hits = [ln.strip() for ln in output.splitlines()
                if re.search(r"dhcp", ln, re.IGNORECASE)
                and re.search(r"(error|fail|exhaust|no address|conflict|异常|耗尽)", ln, re.IGNORECASE)]
        if hits:
            return "warn", f"日志中发现 {len(hits)} 条 DHCP 异常记录，最新一条：{hits[-1][:160]}"
        return "ok", "日志中未发现 DHCP 异常记录"

    steps = [
        _step(transport, "查 DHCP 服务/中继与应答计数", cmds["dhcp"], judge_dhcp),
        _step(transport, "查接口状态", cmds["interfaces"], judge_ifaces),
        _step(transport, "查 ARP 表", cmds["arp"], judge_arp),
        _step(transport, "查日志 DHCP 异常", cmds["log"], judge_log),
    ]
    worst = _worst(steps)
    conclusion = {
        "crit": "已定位 DHCP 故障：服务未启用/未应答或地址池耗尽，终端无法获得 IP 地址。",
        "warn": "DHCP 存在隐患：应答率低、地址池紧张或中继缺失，部分终端可能拿不到地址。",
        "info": "证据不足（部分步骤未能判定），请结合终端抓包确认 Discover 是否到达本设备。",
        "ok": "DHCP 服务正常：应答计数与地址池均无异常，问题可能在终端或接入端口 VLAN。",
    }[worst]
    advice = [
        "若本机应做 DHCP 服务器：启用 DHCP 服务并配置地址池、网关与 DNS；若服务器在其他网段：在网关 VLAN 接口配置 DHCP 中继（relay）指向服务器",
        "核对终端所在 VLAN 与地址池网段是否一致，接入端口 VLAN 划分是否正确",
        "地址池紧张时扩容网段或缩短租约，并清理长期占用不释放的地址",
        "排查私接路由器/小交换机发出的非法 DHCP 应答（可开启 DHCP Snooping）",
    ]
    return steps, conclusion, advice


def _pb_route_fail(transport, cmds, params, th):
    target_ip = params.get("target_ip", "")
    context = {}

    def judge_routes(output):
        routes = parsers.parse_routes(output)
        default_line = ""
        for line in output.splitlines():
            if "0.0.0.0/0" in line:
                default_line = line.strip()
                break
        nexthop = None
        egress = None
        if default_line:
            ips = re.findall(r"\d+\.\d+\.\d+\.\d+", default_line)
            # 行内第一个 IP 是 0.0.0.0，第二个通常是下一跳
            nexthop = ips[1] if len(ips) > 1 else None
            m = _IFACE_FIND_RE.search(default_line)
            egress = m.group(0) if m else None
        context.update(nexthop=nexthop, egress=egress)
        total = routes.get("total")
        total_txt = f"路由表共 {total} 条" if total is not None else "路由表条数未知"
        if target_ip:
            target = ipaddress.ip_address(target_ip)
            covering = []
            for line in output.splitlines():
                for cidr in re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", line):
                    try:
                        net = ipaddress.ip_network(cidr, strict=False)
                    except ValueError:
                        continue
                    if target in net:
                        covering.append((net.prefixlen, cidr))
            covering.sort(reverse=True)
            if covering and covering[0][1] != "0.0.0.0/0":
                return "ok", f"{total_txt}，目标 {target_ip} 命中路由 {covering[0][1]}"
            if routes.get("has_default"):
                return "info", (f"{total_txt}，目标 {target_ip} 无明细路由，靠默认路由"
                                f"经下一跳 {nexthop or '未知'} 转发，请确认上行设备有去往该网段的路由")
            return "crit", f"{total_txt}，目标 {target_ip} 无任何匹配路由且无默认路由，报文将被丢弃"
        if routes.get("has_default"):
            return "ok", f"{total_txt}，默认路由存在（下一跳 {nexthop or '未知'}"
            + (f"，出接口 {egress}" if egress else "") + "）"
        if total:
            return "crit", f"{total_txt}，但未发现默认路由 0.0.0.0/0，非直连网段将无法到达"
        return "info", "未能解析路由表，无法判定"

    def judge_arp(output):
        nexthop = context.get("nexthop")
        if not nexthop:
            return "info", "未解析到默认路由下一跳，跳过 ARP 检查"
        if nexthop in output:
            return "ok", f"下一跳 {nexthop} 的 ARP 已解析，二层可达"
        return "warn", f"ARP 表中未找到下一跳 {nexthop}，可能下一跳设备不在线或二层不通"

    def judge_ifaces(output):
        egress = context.get("egress")
        if not egress:
            return "info", "未解析到默认路由出接口，跳过接口检查"
        ifaces = parsers.parse_interfaces(output)
        hit = [i for i in ifaces if _iface_matches(i["name"], egress)]
        if not hit:
            return "info", f"接口表中未找到出接口 {egress}（逻辑接口可能不在简表中）"
        i = hit[0]
        if i["status"] == "down":
            return "crit", f"默认路由出接口 {i['name']} 处于 down 状态，路由实际不可用"
        return "ok", f"默认路由出接口 {i['name']} 处于 up 状态"

    steps = [
        _step(transport, "查路由表（默认路由/目标路由）", cmds["routes"], judge_routes),
        _step(transport, "查下一跳 ARP", cmds["arp"], judge_arp),
        _step(transport, "查出接口状态", cmds["interfaces"], judge_ifaces),
    ]

    ping_target = target_ip or context.get("nexthop")
    if ping_target:
        # ping_target 已通过白名单/IP 校验（参数）或来自设备回显的 IP 正则提取
        try:
            ipaddress.ip_address(ping_target)
        except ValueError:
            ping_target = None
    if ping_target:
        def judge_ping(output):
            m = re.search(r"(\d+(?:\.\d+)?)\s*%\s*(?:packet\s*)?loss", output, re.IGNORECASE)
            replies = len(re.findall(r"reply from", output, re.IGNORECASE))
            if m:
                loss = float(m.group(1))
                if loss >= 100:
                    return "crit", f"ping {ping_target} 全部丢包（丢包率 100%），目标不可达"
                if loss > 0:
                    return "warn", f"ping {ping_target} 丢包率 {loss:.0f}%，链路质量差或存在拥塞"
                return "ok", f"ping {ping_target} 全部应答（丢包率 0%），连通性正常"
            if replies:
                return "ok", f"ping {ping_target} 收到 {replies} 个应答，连通性正常"
            return "warn", f"ping {ping_target} 未收到应答，请确认目标是否禁 ping 或确实不可达"

        steps.append(_step(transport, f"ping 验证（{ping_target}）",
                           f"ping {ping_target}", judge_ping))

    worst = _worst(steps)
    conclusion = {
        "crit": "路由不通已定位：缺失默认/目标路由、出接口 down 或目标 ping 不通，见上方判定步骤。",
        "warn": "路由存在隐患：下一跳 ARP 未解析或 ping 丢包，建议尽快处理以免中断。",
        "info": "本机路由基本正常（靠默认路由转发或部分步骤未能判定），问题可能在上行设备或对端回程路由。",
        "ok": "路由正常：默认路由存在、下一跳可达、出接口 up 且 ping 应答正常。",
    }[worst]
    advice = [
        "核对默认路由下一跳是否为正确的上行网关，并确认对端有回程路由",
        "若出接口 down，先按物理层排查（线缆/光模块/对端端口）",
        "跨网段不通时逐跳 tracert，定位报文在哪一跳中断",
        "检查 ACL/防火墙策略是否拦截了目标网段流量",
    ]
    return steps, conclusion, advice


def _pb_optical_low(transport, cmds, params, th):
    wanted = params.get("interface", "")
    context = {}

    def judge_optical(output):
        items = parsers.parse_optical(output)
        if wanted:
            items = [i for i in items if _iface_matches(i["name"], wanted)]
        context["items"] = items
        if not items:
            scope = f"接口 {wanted} " if wanted else ""
            return "info", (f"未采集到{scope}光功率数据：可能为电口、未插光模块，"
                            "或设备不支持光模块诊断命令")
        graded = [(i, _optical_level(i["rx_dbm"], th)) for i in items]
        bad = [(i, lv) for i, lv in graded if lv in ("warn", "crit")]
        listing = "、".join(
            f"{i['name']} 收光 {i['rx_dbm']:.1f} dBm / 发光 {i['tx_dbm']:.1f} dBm"
            if i["tx_dbm"] is not None else f"{i['name']} 收光 {i['rx_dbm']:.1f} dBm"
            for i in items)
        if bad:
            names = "、".join(f"{i['name']} 收光 {i['rx_dbm']:.1f} dBm" for i, _ in bad)
            level = "crit" if any(lv == "crit" for _, lv in bad) else "warn"
            return level, (f"收光过低：{names}（警告阈值 {th['opt_rx_warn']:.0f} dBm、"
                           f"严重阈值 {th['opt_rx_crit']:.0f} dBm）。全部光口：{listing}")
        return "ok", f"各光口收光正常：{listing}"

    def judge_ifaces(output):
        ifaces = {i["name"]: i for i in parsers.parse_interfaces(output)}
        bad_items = [i for i in context.get("items", [])
                     if _optical_level(i["rx_dbm"], th) in ("warn", "crit")]
        if not bad_items:
            return "ok", "无收光异常的光口，接口状态无需重点核查"
        notes = []
        level = "ok"
        for item in bad_items:
            hit = next((v for k, v in ifaces.items() if _iface_matches(k, item["name"])), None)
            if hit is None:
                notes.append(f"{item['name']} 未在接口表中找到")
                level = max(level, "info", key=lambda v: _VERDICT_RANK[v])
            elif hit["status"] == "down":
                notes.append(f"{item['name']} 已 down（光衰可能已导致链路中断）")
                level = "crit"
            elif hit["in_errors"] + hit["out_errors"] >= th["err_warn"]:
                notes.append(f"{item['name']} 仍 up 但错包偏多"
                             f"（入 {hit['in_errors']} / 出 {hit['out_errors']}）")
                level = max(level, "warn", key=lambda v: _VERDICT_RANK[v])
            else:
                notes.append(f"{item['name']} 仍 up 且错包正常（临界状态，随时可能抖动/中断）")
                level = max(level, "warn", key=lambda v: _VERDICT_RANK[v])
        return level, "；".join(notes)

    def judge_log(output):
        hits = [ln.strip() for ln in output.splitlines()
                if re.search(r"(optical|transceiver|rx power|光功率|光模块)", ln, re.IGNORECASE)]
        if hits:
            return "warn", f"日志中发现 {len(hits)} 条光模块相关记录，最新一条：{hits[-1][:160]}"
        return "ok", "日志中未发现光模块告警记录"

    steps = [
        _step(transport, "查光模块收/发功率", cmds["optical"], judge_optical),
        _step(transport, "查异常光口的接口状态与错包", cmds["interfaces"], judge_ifaces),
        _step(transport, "查日志光模块告警", cmds["log"], judge_log),
    ]
    worst = _worst(steps)
    conclusion = {
        "crit": "确认光衰严重：收光低于严重阈值，链路已中断或随时中断，需立即处理光路。",
        "warn": "确认光衰过高：收光低于警告阈值，链路处于临界状态，易抖动/错包，建议尽快处理光路。",
        "info": "未能采集到光功率数据，无法判定（电口或设备不支持光模块诊断）。",
        "ok": "各光口收光功率正常，未发现光衰问题。",
    }[worst]
    advice = [
        "清洁尾纤端面与法兰盘，重新插拔后复测收光；仍低则逐段更换尾纤定位衰减点",
        "核对两端光模块类型/波长/速率是否匹配（单模/多模混插会造成大衰减）",
        "检查光纤弯折半径与熔接点，必要时用光功率计/OTDR 测全程衰减",
        "发光也异常时更换光模块；收光低但对端发光正常时重点查本端接收侧光路",
    ]
    return steps, conclusion, advice


def _pb_cpu_high(transport, cmds, params, th):
    def judge_cpu(output):
        cpu = parsers.parse_cpu(output)
        if cpu is None:
            return "info", "未能解析 CPU 使用率，无法判定"
        trend = ""
        m = re.search(r"five minutes:\s*(\d+(?:\.\d+)?)\s*%", output, re.IGNORECASE)
        if m:
            trend = f"，5 分钟均值 {float(m.group(1)):.0f}%"
        if cpu >= th["cpu_crit"]:
            return "crit", f"CPU 使用率 {cpu:.0f}%{trend}，超过严重阈值 {th['cpu_crit']:.0f}%，设备可能响应迟缓甚至丢包"
        if cpu >= th["cpu_warn"]:
            return "warn", f"CPU 使用率 {cpu:.0f}%{trend}，超过警告阈值 {th['cpu_warn']:.0f}%"
        return "ok", f"CPU 使用率 {cpu:.0f}%{trend}，处于正常范围"

    def judge_memory(output):
        mem = parsers.parse_memory(output)
        if mem is None:
            return "info", "未能解析内存使用率，无法判定"
        if mem >= th["mem_crit"]:
            return "crit", f"内存使用率 {mem:.0f}%，超过严重阈值 {th['mem_crit']:.0f}%，可能与 CPU 高同源（如路由/MAC 表异常膨胀）"
        if mem >= th["mem_warn"]:
            return "warn", f"内存使用率 {mem:.0f}%，超过警告阈值 {th['mem_warn']:.0f}%"
        return "ok", f"内存使用率 {mem:.0f}%，处于正常范围"

    def judge_log(output):
        hits = [ln.strip() for ln in output.splitlines()
                if re.search(r"cpu", ln, re.IGNORECASE)
                and re.search(r"(high|exceeded|threshold|usage|告警|过高)", ln, re.IGNORECASE)]
        if hits:
            return "warn", f"日志中发现 {len(hits)} 条 CPU 告警记录，最新一条：{hits[-1][:160]}"
        return "ok", "日志中未发现 CPU 告警记录"

    def judge_ifaces(output):
        utils = []
        for line in output.splitlines():
            m = _IFACE_FIND_RE.match(line.strip())
            pcts = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)\s*%", line)]
            if m and pcts:
                utils.append((m.group(0), max(pcts)))
        if not utils:
            return "info", "未能解析接口利用率，无法判断是否为流量冲击"
        name, util = max(utils, key=lambda x: x[1])
        if util >= 90:
            return "warn", f"接口 {name} 利用率高达 {util:.0f}%，流量打满可能拉高 CPU（软转发/广播风暴）"
        return "ok", f"接口最高利用率 {util:.0f}%（{name}），未见流量打满"

    steps = [
        _step(transport, "查 CPU 使用率", cmds["cpu"], judge_cpu),
        _step(transport, "查内存使用率", cmds["memory"], judge_memory),
        _step(transport, "查日志 CPU 告警", cmds["log"], judge_log),
        _step(transport, "查接口利用率（排除流量冲击）", cmds["interfaces"], judge_ifaces),
    ]
    worst = _worst(steps)
    conclusion = {
        "crit": "CPU 严重过高：已超过严重阈值，需立即定位占用来源（环路广播、攻击流量、路由震荡或进程异常）。",
        "warn": "CPU 偏高：已超过警告阈值，建议结合日志时间点确认是持续高位还是短时峰值，并持续观察。",
        "info": "证据不足（部分步骤未能判定），建议在 CPU 高的时段再跑一次。",
        "ok": "CPU 与内存均正常，未发现过高问题。",
    }[worst]
    advice = [
        "先跑「疑似环路」剧本排除广播风暴，这是接入/汇聚层 CPU 高的最常见原因",
        "查看日志中 CPU 告警的时间分布，确认与业务高峰、备份任务或攻击流量是否吻合",
        "检查是否有大量 ARP/ICMP 等上送 CPU 的报文，必要时做限速（CPCAR/风暴抑制）",
        "长期高位且业务增长所致时，规划设备升级或流量分担",
    ]
    return steps, conclusion, advice


_RUNNERS = {
    "iface_flap": _pb_iface_flap,
    "loop": _pb_loop,
    "dhcp_fail": _pb_dhcp_fail,
    "route_fail": _pb_route_fail,
    "optical_low": _pb_optical_low,
    "cpu_high": _pb_cpu_high,
}


def run_playbook(key: str, device_id: int, fernet_key, username: str,
                 params: dict | None = None) -> dict:
    """在指定设备上执行剧本，返回步骤判定、结论、建议与对话上下文。

    内置剧本全程只读；自定义剧本只读步直达执行、提案步只展示不
    执行。返回新增 context（判定结论+关键回显，脱敏限长），前端
    一键「带入对话分析」随下一条消息注入 Agent，不重查。
    剧本/设备不存在或参数非法抛 ValueError（中文）。
    """
    meta = next((p for p in PLAYBOOKS if p["key"] == key), None)
    custom_meta = None
    if meta is None and str(key or "").startswith("custom-"):
        try:
            custom_id = int(str(key).split("-", 1)[1])
        except ValueError:
            custom_id = None
        row = (db.query_one("SELECT * FROM custom_playbooks WHERE id=?"
                            " AND enabled=1", (custom_id,))
               if custom_id else None)
        if row is not None:
            custom_meta = _custom_to_meta(row)
            meta = custom_meta
    if meta is None:
        raise ValueError(f"未知剧本：{key}（可选：{'、'.join(p['key'] for p in PLAYBOOKS)} 或 custom-<id>）")
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if device is None:
        raise ValueError(f"设备不存在：id={device_id}")
    clean_params = _validate_params(params)
    password = decrypt_text(fernet_key, device.get("password_enc", "")) if fernet_key else ""
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        if custom_meta is not None:
            steps, conclusion, advice = _run_custom_steps(
                transport, custom_meta, device)
        else:
            steps, conclusion, advice = _RUNNERS[key](
                transport, vendor_commands(device["vendor"]),
                clean_params, _thresholds())
    finally:
        transport.close()
    readonly_steps = [s for s in steps if s.get("kind") != "proposal"]
    if readonly_steps and all(
            s["output"].startswith("[采集失败]") for s in readonly_steps):
        conclusion = "设备不可达：全部步骤采集失败，请检查 IP、SSH 端口与账号密码后再排查。"
    db.audit(username, "故障剧本",
             f"{meta['name']} @ {device['name']}：{conclusion}")
    result = {
        "key": key,
        "name": meta["name"],
        "source": "custom" if custom_meta is not None else "builtin",
        "device_id": device["id"],
        "device_name": device["name"],
        "steps": steps,
        "conclusion": conclusion,
        "advice": advice,
    }
    result["context"] = build_playbook_context(result)
    return result
