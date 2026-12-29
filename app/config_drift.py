"""配置漂移检测（升级方案 2.2，v1.9.1）。

问题：绕过平台的配置变更（Console 直连手动改、别的工具改）平台无感知，
事后想不起来改过什么。本模块在每次配置被拉取入库时做判定：

- 归一化 + SHA256：剥离易变行（见 VOLATILE 规则）后算哈希，存
  config_backups.config_hash，并维护 config_baselines（一台一行，
  当前认可的基线备份 + 哈希）。
- 哈希与基线不一致且近期无平台内变更记录（审批执行/配置下发/回滚/
  Console 开局，见 _recent_platform_change）→ 漂移告警（warn，
  category=配置漂移，含 diff 摘要：新增/删除行数、关键变更行，
  敏感行掩码），事件落 config_drift_events，漂移后配置自动成为
  新基线。同设备 24 小时内只告警一次（事件仍逐条留痕）。
- 平台内变更的时序：审批执行/下发/回滚完成后，调用方立即以变更后
  配置备份更新基线（record_platform_config / backup_one 的
  platform_change=True），下一次备份哈希与新基线一致，不误报；
  若变更后备份失败（设备不可达等），72 小时内的平台变更记录作为
  兜底解释，同样不告警、并以本次备份更新基线。
- 首次见到设备（无基线）：以本次备份建基线不告警；老库已有备份但
  无基线时，以最近一份旧备份文件补算哈希作基线再比较，升级后
  第一次备份即可检出与旧备份的差异。

挂载点（所有配置拉取入库路径）：inspection.backup_one（手动/定时
备份、下发前回滚点、演示预置）、deploy 下发/回滚后、approvals 审批
执行后、console 开局向导后、compliance 实时拉取（无备份行时漂移
才自动备份为新基线）。巡检模板本身不含 config 采集项（既有设计，
避免 Console 设备巡检期间独占串口），故巡检不直接拉配置；定时
备份计划是漂移检测的常规触发器，建议至少每日一次。

归一化易变行规则（四厂商 running/current 配置实测形态）：
- 通用：空行、行尾空白、CRLF 差异不计；注释行中的时间戳
  （!/# 开头且含日期时间）、uptime 行、last change/updated 类行。
- 华为 VRP / 华三 Comware：display current-configuration 头部
  版本行保留（升级是真实变更）；个别版本带的时间注释行剥离；
  `snmp-agent local-engineid` 保留（重启不变，变了是真实变更）。
- 思科 IOS / 锐捷 RGOS：show running-config 头部
  `Building configuration...`、`Current configuration : N bytes`、
  `! Last configuration change at ...`、`! NVRAM config last
  updated ...`、`!Time:` 类行剥离（每次保存/拉取都变）。
- 不剥离：clock/datetime 配置行、证书与密钥行（只在 diff 呈现时
  掩码）、接口计数器（不在配置里）。
"""
import difflib
import hashlib
import re
import time
from datetime import datetime, timedelta

from . import db
from .platform_log import redact_text

# 平台变更记录兜底窗口（小时）：基线更新失败时，窗口内的审批/下发
# 记录可解释哈希变化；超窗仍变化则按漂移告警（宁可多一条记录，
# 不漏掉平台外变更）。
PLATFORM_CHANGE_WINDOW_HOURS = 72
# 同设备漂移告警去重窗口（小时）
DRIFT_DEDUP_HOURS = 24

_VOLATILE_PATTERNS = [
    # 思科/锐捷 running-config 头部（每次拉取/保存都变）
    re.compile(r"(?i)^building configuration"),
    re.compile(r"(?i)^current configuration\s*:"),
    re.compile(r"(?i)^!\s*last configuration change"),
    re.compile(r"(?i)^!\s*nvram config last updated"),
    re.compile(r"(?i)^!\s*time\s*:"),
    re.compile(r"(?i)^!\s*configuration last updated"),
    # 通用时间戳注释行（!/# 开头且含日期时间或 generated/last change）
    re.compile(r"(?i)^[!#].*\b(last (change|updated|modified)|generated|"
               r"saved at|created at)\b"),
    re.compile(r"(?i)^[!#].*\d{4}[-/]\d{1,2}[-/]\d{1,2}[ t]\d{1,2}:\d{2}"),
    re.compile(r"(?i)^[!#].*\d{1,2}:\d{2}:\d{2}.*\b(19|20)\d{2}\b"),
    # uptime 类（个别厂商把 uptime 混进配置回显头部）
    re.compile(r"(?i)\buptime is\b"),
    re.compile(r"(?i)^system uptime"),
    # 华三/华为个别版本的时间注释
    re.compile(r"(?i)^#\s*(last|current) (time|date)"),
]


def is_volatile_line(line: str) -> bool:
    text = (line or "").strip()
    if not text:
        return True
    return any(p.search(text) for p in _VOLATILE_PATTERNS)


def normalize_config(config_text: str) -> list[str]:
    """归一化配置行：去空行/行尾空白/易变行，保留缩进结构与顺序。"""
    lines = []
    for raw in str(config_text or "").replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        if not line.strip() or is_volatile_line(line):
            continue
        lines.append(line)
    return lines


def config_hash(config_text: str) -> str:
    """归一化后配置的 SHA256（十六进制）。"""
    normalized = "\n".join(normalize_config(config_text))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def mask_line(line: str) -> str:
    return redact_text(line or "")


_KEY_LINE_RE = re.compile(
    r"(?i)\b(ip address|vlan|route|shutdown|sysname|hostname|interface|"
    r"user|aaa|snmp|acl|ospf|bgp|isis|dhcp|description|port|switchport|"
    r"stp|spanning|lldp|ntp|radius|tacacs|ssh|stelnet|telnet|gateway|"
    r"network|neighbor|permit|deny|trunk|access|undo|no )\b")


def diff_summary(old_text: str, new_text: str, max_key_lines: int = 10,
                 max_diff_lines: int = 200) -> dict:
    """diff 摘要：新增/删除行数、关键变更行（掩码）、掩码 unified diff。

    基于归一化行比较，易变行差异不计入。关键行优先取含
    ip/vlan/route/interface/user/snmp 等关键词的变更行，不足时
    以普通变更行补齐，每侧最多 max_key_lines 行。
    """
    old_lines = normalize_config(old_text)
    new_lines = normalize_config(new_text)
    diff = list(difflib.unified_diff(old_lines, new_lines,
                                     fromfile="基线配置", tofile="当前配置",
                                     lineterm="", n=1))
    added = [ln[1:] for ln in diff
             if ln.startswith("+") and not ln.startswith("+++")]
    removed = [ln[1:] for ln in diff
               if ln.startswith("-") and not ln.startswith("---")]

    def key_lines(lines):
        key = [ln for ln in lines if _KEY_LINE_RE.search(ln)]
        rest = [ln for ln in lines if ln not in key]
        picked = (key + rest)[:max_key_lines]
        return [mask_line(ln.strip()) for ln in picked]

    masked_diff = [mask_line(ln) for ln in diff[:max_diff_lines]]
    return {
        "added_count": len(added),
        "removed_count": len(removed),
        "key_added": key_lines(added),
        "key_removed": key_lines(removed),
        "diff_lines": masked_diff,
        "diff_truncated": len(diff) > max_diff_lines,
    }


# ------------------------------------------------------------------ 基线

def get_baseline(device_id: int):
    return db.query_one(
        "SELECT * FROM config_baselines WHERE device_id=?", (device_id,))


def _set_baseline(device_id, device_name, backup_id, hash_value, source):
    db.execute(
        "INSERT INTO config_baselines(device_id, device_name, backup_id,"
        " config_hash, source, updated_at) VALUES (?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(device_id) DO UPDATE SET device_name=excluded.device_name,"
        " backup_id=excluded.backup_id, config_hash=excluded.config_hash,"
        " source=excluded.source, updated_at=excluded.updated_at",
        (device_id, device_name or "", backup_id, hash_value,
         source or "", db.now_iso()))


def _backup_text(backup_id):
    if not backup_id:
        return ""
    row = db.query_one("SELECT * FROM config_backups WHERE id=?", (backup_id,))
    if not row:
        return ""
    path = db.CONFIG_DIR / str(row["device_id"]) / row["filename"]
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _save_backup_row(device: dict, config_text: str, source: str,
                     hash_value: str) -> int:
    """把配置文本落文件 + config_backups 行（漂移自动备份/平台变更
    后备份共用，命名与 inspection.backup_one 一致）。"""
    folder = db.CONFIG_DIR / str(device["id"])
    folder.mkdir(parents=True, exist_ok=True)
    filename = time.strftime("%Y%m%d-%H%M%S") + ".txt"
    counter = 1
    while (folder / filename).exists():
        counter += 1
        filename = time.strftime("%Y%m%d-%H%M%S") + f"-{counter}.txt"
    (folder / filename).write_text(config_text, encoding="utf-8", newline="\n")
    return db.execute(
        "INSERT INTO config_backups(device_id, device_name, filename,"
        " created_at, size, source, config_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (device["id"], device["name"], filename, db.now_iso(),
         len(config_text.encode()), source, hash_value))


def _parse_ts(text):
    try:
        return datetime.strptime(str(text or ""), "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


def _recent_platform_change(device_id: int, baseline_updated_at: str,
                            now: datetime) -> str:
    """近期平台内变更记录（审批执行/下发/回滚），返回说明或空串。

    只认基线更新之后、且在 PLATFORM_CHANGE_WINDOW_HOURS 内的记录：
    基线之前的平台变更已被基线吸收，不应再解释新的哈希变化。
    """
    window_start = now - timedelta(hours=PLATFORM_CHANGE_WINDOW_HOURS)
    baseline_ts = _parse_ts(baseline_updated_at)
    floor = max(window_start, baseline_ts) if baseline_ts else window_start
    floor_text = floor.strftime("%Y-%m-%d %H:%M:%S")
    row = db.query_one(
        "SELECT id, executed_at FROM command_approvals WHERE device_id=?"
        " AND status IN ('executed','failed') AND executed_at>=?"
        " ORDER BY executed_at DESC LIMIT 1", (device_id, floor_text))
    if row:
        return f"审批单 #{row['id']} 于 {row['executed_at']} 执行"
    # 下发/回滚：deploy_results 无时间列，取任务 summary 的执行/回滚时间
    rows = db.query(
        "SELECT j.id, j.summary_json FROM deploy_results r"
        " JOIN deploy_jobs j ON j.id=r.job_id WHERE r.device_id=?"
        " AND r.status IN ('success','rolled_back','failed')"
        " ORDER BY j.id DESC LIMIT 20", (device_id,))
    for job in rows:
        summary = db.loads(job["summary_json"], {})
        for key in ("executed_at", "rollback_at"):
            ts = _parse_ts(summary.get(key))
            if ts and ts >= floor:
                return f"下发任务 #{job['id']} 于 {summary[key]} 执行/回滚"
    return ""


# ------------------------------------------------------------------ 检测

def check_config(device: dict, config_text: str, backup_id=None,
                 source: str = "manual", username: str = "",
                 fernet_key=None, platform_change: bool = False,
                 now: datetime | None = None) -> dict:
    """对一份刚拉取的配置做漂移判定，返回结果 dict。

    backup_id 为已入库的备份行（backup_one 路径）；为空时（合规实时
    拉取）仅在漂移/平台变更需更新基线时自动备份入库。platform_change
    为 True 表示调用方明确知道这是平台内变更后的配置（审批/下发/
    回滚/开局完成时），直接更新基线不告警。任何异常由调用方隔离，
    本函数不吞错（便于测试），生产挂载点均已 try 隔离。
    """
    now = now or datetime.now()
    device_id = device["id"]
    device_name = device.get("name") or ""
    hash_value = config_hash(config_text)
    result = {"config_hash": hash_value, "changed": False, "drift": False,
              "suppressed": "", "event_id": None, "alert_id": None,
              "backup_id": backup_id, "added_count": 0, "removed_count": 0,
              "baseline_hash": ""}
    baseline = get_baseline(device_id)
    if baseline is None:
        # 老库无基线：以最近一份旧备份（非本次）补算基线再比较
        prev = db.query_one(
            "SELECT * FROM config_backups WHERE device_id=? AND id IS NOT ?"
            " ORDER BY id DESC LIMIT 1", (device_id, backup_id or -1))
        if prev:
            prev_text = _backup_text(prev["id"])
            if prev_text:
                prev_hash = prev.get("config_hash") or config_hash(prev_text)
                if not prev.get("config_hash"):
                    db.execute(
                        "UPDATE config_backups SET config_hash=? WHERE id=?",
                        (prev_hash, prev["id"]))
                _set_baseline(device_id, device_name, prev["id"], prev_hash,
                              "legacy_backup")
                baseline = get_baseline(device_id)
        if baseline is None:
            # 首次见到：建基线不告警（无备份行时先自动备份留底）
            if backup_id is None:
                backup_id = _save_backup_row(device, config_text,
                                             "drift_baseline", hash_value)
                result["backup_id"] = backup_id
            _set_baseline(device_id, device_name, backup_id, hash_value,
                          source)
            result["baseline_hash"] = hash_value
            result["suppressed"] = "first_baseline"
            return result

    result["baseline_hash"] = baseline["config_hash"]
    if hash_value == baseline["config_hash"]:
        # 与基线一致：刷新基线指向最新备份（哈希不变）
        if backup_id and backup_id != baseline.get("backup_id"):
            _set_baseline(device_id, device_name, backup_id, hash_value,
                          source)
        return result

    result["changed"] = True
    prev_backup_id = baseline.get("backup_id")
    old_text = _backup_text(prev_backup_id)
    summary = diff_summary(old_text, config_text)
    result["added_count"] = summary["added_count"]
    result["removed_count"] = summary["removed_count"]

    # 平台内变更：显式标记或近期平台记录可解释 → 更新基线不告警
    platform_note = ""
    if platform_change:
        platform_note = f"平台内变更（来源 {source}）"
    else:
        platform_note = _recent_platform_change(
            device_id, baseline.get("updated_at") or "", now)
    if platform_note:
        if backup_id is None:
            backup_id = _save_backup_row(device, config_text,
                                         f"{source}_after", hash_value)
            result["backup_id"] = backup_id
        _set_baseline(device_id, device_name, backup_id, hash_value, source)
        result["suppressed"] = "platform_change"
        result["platform_note"] = platform_note
        db.audit(username, "配置基线更新",
                 f"{device_name} 配置变化由{platform_note}解释，"
                 f"已更新基线（新增 {summary['added_count']} 行 / "
                 f"删除 {summary['removed_count']} 行）")
        return result

    # 漂移：自动备份漂移后配置为新基线（已有备份行则直接用它）
    if backup_id is None:
        backup_id = _save_backup_row(device, config_text, "drift_auto",
                                     hash_value)
        result["backup_id"] = backup_id
    # 24h 去重：窗口内已有漂移事件则只留痕不重复告警
    dedup_floor = (now - timedelta(hours=DRIFT_DEDUP_HOURS)).strftime(
        "%Y-%m-%d %H:%M:%S")
    recent = db.query_one(
        "SELECT id FROM config_drift_events WHERE device_id=?"
        " AND detected_at>=? AND suppressed='' ORDER BY id DESC LIMIT 1",
        (device_id, dedup_floor))
    suppressed = "dedup_24h" if recent else ""
    event_id = db.execute(
        "INSERT INTO config_drift_events(device_id, device_name, detected_at,"
        " prev_backup_id, new_backup_id, prev_hash, new_hash, added_count,"
        " removed_count, summary_json, suppressed)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (device_id, device_name, db.now_iso(), prev_backup_id, backup_id,
         baseline["config_hash"], hash_value, summary["added_count"],
         summary["removed_count"], db.dumps(summary), suppressed))
    result["event_id"] = event_id
    result["drift"] = True
    result["suppressed"] = suppressed
    _set_baseline(device_id, device_name, backup_id, hash_value, "drift_auto")

    if not suppressed:
        from . import alerts
        key_bits = []
        if summary["key_added"]:
            key_bits.append("新增：" + "；".join(summary["key_added"][:5]))
        if summary["key_removed"]:
            key_bits.append("删除：" + "；".join(summary["key_removed"][:5]))
        detail = (f"配置哈希与基线不一致，且近 {PLATFORM_CHANGE_WINDOW_HOURS}"
                  f" 小时无平台审批/下发记录，疑似平台外变更。"
                  f"新增 {summary['added_count']} 行 / 删除 "
                  f"{summary['removed_count']} 行。"
                  + (" ".join(key_bits) + "。" if key_bits else "")
                  + f"漂移后配置已自动备份为新基线（备份 #{backup_id}），"
                    f"diff 详情见告警中心漂移事件 #{event_id}。")
        alert_id = alerts.raise_alert(
            "warn", "配置漂移", f"{device_name} 配置漂移（平台外变更）",
            detail, device_id=device_id, device_name=device_name,
            source="config_drift",
            dedup_key=f"drift:{device_id}:{event_id}",
            fernet_key=fernet_key,
            ref_type="config_drift", ref_id=event_id)
        db.execute("UPDATE config_drift_events SET alert_id=? WHERE id=?",
                   (alert_id, event_id))
        result["alert_id"] = alert_id
    db.audit(username, "配置漂移",
             f"{device_name} 检出平台外配置变更（事件 #{event_id}，"
             f"新增 {summary['added_count']} 行 / 删除 "
             f"{summary['removed_count']} 行"
             + ("，24h 内已告警过，本次只留痕" if suppressed else "")
             + "），漂移后配置已备份为新基线")
    try:
        from . import platform_log
        platform_log.record(
            "config", f"配置漂移（{device_name}）：新增 "
                      f"{summary['added_count']} 行 / 删除 "
                      f"{summary['removed_count']} 行",
            level="warn", username=username, device_id=device_id,
            device_name=device_name,
            detail={"event_id": event_id, "backup_id": backup_id,
                    "added_count": summary["added_count"],
                    "removed_count": summary["removed_count"],
                    "key_added": summary["key_added"],
                    "key_removed": summary["key_removed"],
                    "suppressed": suppressed},
            ref_type="config_drift", ref_id=event_id)
    except Exception:  # noqa: BLE001 - 日志失败不影响检测
        pass
    return result


def record_platform_config(device: dict, config_text: str, source: str,
                           username: str = "") -> dict:
    """平台内变更完成后以变更后配置更新基线（下发/回滚/开局路径，
    配置文本已在手边，不再重复拉取设备）。"""
    return check_config(device, config_text, backup_id=None, source=source,
                        username=username, platform_change=True)


# ------------------------------------------------------------------ 查询

def drift_status(device_id: int) -> dict:
    """工作台设备状态用：是否有未处理漂移 + 最近事件摘要。"""
    event = db.query_one(
        "SELECT * FROM config_drift_events WHERE device_id=?"
        " ORDER BY id DESC LIMIT 1", (device_id,))
    baseline = get_baseline(device_id)
    active = False
    alert_status = ""
    if event and event.get("alert_id"):
        alert = db.query_one("SELECT status FROM alerts WHERE id=?",
                             (event["alert_id"],))
        alert_status = alert["status"] if alert else ""
        active = alert_status in ("unread", "acked")
    return {
        "active": active,
        "alert_status": alert_status,
        "last_event": ({k: event[k] for k in (
            "id", "detected_at", "added_count", "removed_count",
            "alert_id", "suppressed")} if event else None),
        "baseline": ({k: baseline[k] for k in (
            "backup_id", "config_hash", "source", "updated_at")}
            if baseline else None),
    }


def get_event(event_id: int):
    row = db.query_one("SELECT * FROM config_drift_events WHERE id=?",
                       (event_id,))
    if not row:
        return None
    row["summary"] = db.loads(row.pop("summary_json"), {})
    return row


def list_events(device_id=None, limit=50) -> list[dict]:
    if device_id is not None:
        rows = db.query(
            "SELECT * FROM config_drift_events WHERE device_id=?"
            " ORDER BY id DESC LIMIT ?", (int(device_id), int(limit)))
    else:
        rows = db.query(
            "SELECT * FROM config_drift_events ORDER BY id DESC LIMIT ?",
            (int(limit),))
    for row in rows:
        row["summary"] = db.loads(row.pop("summary_json"), {})
    return rows
