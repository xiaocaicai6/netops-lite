"""设备命令报错分类与自愈建议。

把华为 / 华三 / 锐捷 / 思科（及未知厂商）的原始报错归一成结构化分类，
供 Agent 自我纠正：换等价命令、进正确视图、功能未开启走审批提案，
而不是把原始报错直接甩给用户。纯文本规则，无设备交互。
"""
import re

from ..command_policy import VIEW_LABELS, required_views
from .parsers import detect_lldp_disabled, lldp_enable_command

# 等价只读命令（跨厂商）：命令不存在时给 Agent 可直接改用的只读命令
_EQUIVALENTS = {
    "display current-configuration": {"cisco": "show running-config",
                                      "ruijie": "show running-config"},
    "show running-config": {"huawei": "display current-configuration",
                            "h3c": "display current-configuration"},
    "display version": {"cisco": "show version", "ruijie": "show version"},
    "show version": {"huawei": "display version", "h3c": "display version"},
    "display interface brief": {"cisco": "show interfaces",
                                "ruijie": "show interfaces status"},
    "show interfaces": {"huawei": "display interface brief",
                        "h3c": "display interface brief"},
    "display cpu-usage": {"cisco": "show processes cpu",
                          "ruijie": "show cpu", "h3c": "display cpu-usage"},
    "show processes cpu": {"huawei": "display cpu-usage",
                           "h3c": "display cpu-usage"},
    "display memory-usage": {"cisco": "show memory statistics",
                             "ruijie": "show memory", "h3c": "display memory"},
    "display lldp neighbor brief": {
        "cisco": "show lldp neighbors", "ruijie": "show lldp neighbors",
        "h3c": "display lldp neighbor-information list"},
    "show lldp neighbors": {
        "huawei": "display lldp neighbor brief",
        "h3c": "display lldp neighbor-information list"},
}

_RULES = [
    # 只认明确的全局未开启表述；参数转储里的子功能 "is Disabled"
    # （如 display dot1x 的 Mc-trigger ... is Disabled）是状态信息，
    # 不是失败——v2.5 真机原案曾因此误判 feature_disabled。
    ("feature_disabled", "功能未开启", re.compile(
        r"(?i)(is not enabled|not enabled globally|disabled globally|"
        r"未开启|未使能|lldp is not|cdp is not|功能未开启)")),
    ("permission_denied", "权限不足", re.compile(
        r"(?i)(permission denied|access denied|not authorized|"
        r"insufficient privilege|privilege level|权限不足|无权|"
        r"authorization failed|operation not permitted)")),
    ("wrong_mode", "视图/模式不对", re.compile(
        r"(?i)(in (the )?(user|system|privileged|configuration) view|"
        r"only (available|valid) in|please enter.*view|"
        r"not in.*mode|invalid in this mode|请.*进入.*视图|"
        r"当前视图.*不支持|must be in.*mode)")),
    ("command_not_found", "命令不存在", re.compile(
        r"(?i)(unrecognized command|unknown command|command not found|"
        r"invalid input detected|no such command|命令不存在|无法识别的命令)")),
    ("syntax_error", "语法/参数错误", re.compile(
        r"(?i)(incomplete command|ambiguous command|invalid parameter|"
        r"wrong parameter|parameter.*error|syntax error|"
        r"too many parameters|missing parameter|参数错误|语法错误|"
        r"error:.*position|found at '\^' position)")),
]

_GENERIC_ERROR_RE = re.compile(
    r"(?im)^\s*(error|err|%|失败|错误)[:\s].*|"
    r"\b(failed|failure|invalid|not supported|unsupported)\b")


def equivalent_command(command: str, vendor: str) -> str:
    key = " ".join((command or "").strip().lower().split())
    return _EQUIVALENTS.get(key, {}).get(vendor or "", "")


def classify_device_error(output: str, command: str = "",
                          vendor: str = "", mode: str = "") -> dict:
    """分类设备回显。无错误返回 category='none'。

    返回 {category,label,suggested_action,equivalent_command,
          approval_required,enable_command}。approval_required=True 表示
    修复动作属于变更（如开启 LLDP），必须走审批提案、绝不自动执行。
    """
    text = output or ""
    required, _rule_label = required_views(command, vendor) if command else (None, "")
    result = {"category": "none", "label": "无错误", "suggested_action": "",
              "equivalent_command": "", "approval_required": False,
              "enable_command": "",
              "required_views": sorted(required or []),
              "required_view_labels": [VIEW_LABELS[k] for k in sorted(required or [])]}
    if detect_lldp_disabled(text):
        enable = lldp_enable_command(vendor)
        result.update({
            "category": "feature_disabled", "label": "功能未开启（LLDP）",
            "suggested_action": (
                "设备未开启 LLDP，拓扑无法自动发现；用 propose_command 提案"
                f"开启命令「{enable or 'lldp enable'}」（需管理员审批，"
                "绝不自动执行），并明确告知用户当前无法自动发现拓扑。"),
            "approval_required": True, "enable_command": enable})
        return result
    # ip address 等命令在错误视图时，设备常只报 Unrecognized；结合命令
    # 视图规则可准确归类为视图不对，而不是误判命令不存在。
    if required and re.search(
            r"(?i)(unrecognized command|unknown command|invalid input|"
            r"found at '\^' position|error:.*position)", text):
        labels = "、".join(result["required_view_labels"])
        result.update({
            "category": "wrong_mode", "label": "视图/模式不对",
            "suggested_action": (
                f"「{command}」必须在{labels}执行，当前视图不对。"
                "不要原样重发；请生成带 system-view/configure terminal、"
                "目标上下文、原命令、quit/exit、return/end 的完整序列重新提案，"
                "缺目标接口/上下文时先向用户确认。"),
            "approval_required": True})
        return result
    # display/show 返回实质输出即成功：参数转储里子功能 Disabled、
    # Not configed 等是状态信息不是失败（v2.5 真机 display dot1x 原案）。
    # 仅当输出短且明确全局未开启时才判 feature_disabled（LLDP 已在上方处理）。
    substantive = len([ln for ln in text.splitlines() if ln.strip()]) >= 4
    has_error_marker = bool(re.search(
        r"(?i)(error:|unrecognized|invalid input|found at '\^')", text))
    for category, label, pattern in _RULES:
        if not pattern.search(text):
            continue
        if category == "feature_disabled" and substantive \
                and not has_error_marker:
            continue
        result["category"] = category
        result["label"] = label
        if category == "command_not_found":
            equiv = equivalent_command(command, vendor)
            result["equivalent_command"] = equiv
            result["suggested_action"] = (
                f"该命令在此厂商不存在，改用等价只读命令「{equiv}」重试。"
                if equiv else
                "该命令在此厂商/型号不存在，换该厂商等价只读命令重试，"
                "不要原样重复发送。")
        elif category == "syntax_error":
            result["suggested_action"] = (
                "参数或语法不对：核对该厂商命令格式（可先用 ? 或 help "
                "类只读方式确认），修正后再发，不要原样重试。")
        elif category == "permission_denied":
            result["suggested_action"] = (
                "当前账号权限不足：告知用户需更高权限账号，"
                "不要反复重试同一命令。")
        elif category == "wrong_mode":
            view = ("system-view" if vendor in ("huawei", "h3c")
                    else "configure terminal" if vendor in ("cisco", "ruijie")
                    else "正确的视图/模式")
            labels = "、".join(result["required_view_labels"]) or "正确视图"
            result["suggested_action"] = (
                f"当前视图不对（当前模式 {mode or '未知'}），该命令应在{labels}执行。"
                f"只读命令换到对应视图的等价命令；变更命令请用 propose_command "
                f"提交包含 {view} 与目标上下文的完整序列并等待审批，不要只提案裸命令。")
            result["approval_required"] = True
        elif category == "feature_disabled":
            result["suggested_action"] = (
                "相关功能未开启：明确告知用户，并用 propose_command "
                "提案开启命令（需审批），不要假装已获取到数据。")
            result["approval_required"] = True
        return result
    if _GENERIC_ERROR_RE.search(text):
        result.update({
            "category": "unknown_error", "label": "设备报错（未分类）",
            "suggested_action": "设备返回错误但无法自动分类：向用户说明"
                                "关键报错行与可能的替代查法，不要只贴原文。"})
    return result
