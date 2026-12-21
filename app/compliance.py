"""配置合规基线检查：内置规则 + 逐设备判定 + 加权得分。

约定（见 v1.0 契约「子任务B」）：
- seed_rules 内置至少 8 条基线规则入库，已存在的 rule_key 不覆盖用户修改。
- run_compliance(device_ids, fernet_key, username, source='live')：
  source=live 实时拉当前配置，source=backup 用最近一次配置备份；
  逐设备逐启用规则判定，evidence 摘录命中行或说明未找到；
  score = 通过权重/总权重*100（逐设备算后全设备平均）；
  high 级不合规项触发告警（source='compliance'，去重）。
- 判定细节：patterns 为正则列表，任一命中即视为「出现」；
  require 必须出现才通过，forbid 出现即不通过。
  否定行（undo/no 开头）、注释行（#/! 开头）、description 描述行不参与匹配，
  避免「undo telnet server enable」这类关闭写法被误判为启用。
"""
import re

from . import db
from .crypto import decrypt_text
from .devices.templates import vendor_commands
from .devices.transport import make_transport

# 内置基线规则：patterns 覆盖华为/华三/锐捷/思科常见写法（正则，大小写不敏感）
BUILTIN_RULES = [
    {
        "rule_key": "no_telnet",
        "name": "禁用 Telnet",
        "description": "Telnet 明文传输口令，应禁用并改用 SSH。华为/华三看 protocol inbound，"
                       "锐捷/思科看 transport input，另查 telnet server enable。",
        "severity": "high",
        "check_type": "forbid",
        "weight": 20,
        "patterns": [
            r"protocol\s+inbound\s+(all|telnet)\b",
            r"transport\s+input\s+(all|telnet)\b",
            r"telnet\s+server\s+enable\b",
            r"service\s+telnet\b",
        ],
    },
    {
        "rule_key": "ssh_enabled",
        "name": "启用 SSH",
        "description": "应启用 SSH 作为远程管理通道。华为 stelnet/protocol inbound ssh，"
                       "华三 ssh server enable，锐捷/思科 transport input ssh 或 ip ssh。",
        "severity": "high",
        "check_type": "require",
        "weight": 20,
        "patterns": [
            r"protocol\s+inbound\s+(all|ssh)\b",
            r"transport\s+input\s+(all|ssh)\b",
            r"ssh\s+server\s+enable\b",
            r"stelnet\s+server\s+enable\b",
            r"ip\s+ssh\b",
        ],
    },
    {
        "rule_key": "ntp_configured",
        "name": "配置 NTP 时间同步",
        "description": "应配置 NTP 服务器保证日志与审计时间可信。华为/华三 ntp-service "
                       "unicast-server，锐捷/思科 ntp server。",
        "severity": "medium",
        "check_type": "require",
        "weight": 10,
        "patterns": [
            r"ntp-service\s+(unicast-server|unicast-peer|refclock-master)\b",
            r"ntp\s+server\s+\S+",
        ],
    },
    {
        "rule_key": "log_server",
        "name": "配置日志服务器",
        "description": "应把日志发送到外部日志服务器留存。华为/华三 info-center loghost，"
                       "锐捷/思科 logging host 或 logging <IP>。",
        "severity": "medium",
        "check_type": "require",
        "weight": 10,
        "patterns": [
            r"info-center\s+loghost\b",
            r"logging\s+(host|server)\s+\S+",
            r"logging\s+\d{1,3}(\.\d{1,3}){3}\b",
        ],
    },
    {
        "rule_key": "no_default_snmp",
        "name": "禁用默认 SNMP 团体字",
        "description": "不得使用 public/private 等默认团体字。华为/华三 snmp-agent community，"
                       "锐捷/思科 snmp-server community。",
        "severity": "high",
        "check_type": "forbid",
        "weight": 20,
        "patterns": [
            r"snmp(-agent|-server)?\s+community\s+(read\s+|write\s+|ro\s+|rw\s+)?(public|private)\b",
            r"snmp.*community.*\b(public|private)\b",
        ],
    },
    {
        "rule_key": "aaa_enabled",
        "name": "启用 AAA 认证",
        "description": "远程登录应走 AAA/统一认证。华为 authentication-mode aaa，"
                       "华三 authentication-mode scheme，锐捷/思科 aaa new-model / aaa authentication。",
        "severity": "medium",
        "check_type": "require",
        "weight": 10,
        "patterns": [
            r"authentication-mode\s+(aaa|scheme)\b",
            r"aaa\s+new-model\b",
            r"aaa\s+authentication\b",
            r"^\s*aaa\b",
        ],
    },
    {
        "rule_key": "no_http",
        "name": "关闭 HTTP 服务",
        "description": "明文 HTTP 管理界面应关闭（HTTPS 不受影响）。华为/华三 http server enable，"
                       "锐捷/思科 ip http server。",
        "severity": "medium",
        "check_type": "forbid",
        "weight": 10,
        "patterns": [
            r"\bhttp\s+server\s+enable\b",
            r"ip\s+http\s+server\b",
        ],
    },
    {
        "rule_key": "login_timeout",
        "name": "配置登录超时/横幅",
        "description": "VTY 应配置空闲超时（华为/华三 idle-timeout，锐捷/思科 exec-timeout），"
                       "或配置登录横幅（banner/header login）。",
        "severity": "low",
        "check_type": "require",
        "weight": 5,
        "patterns": [
            r"idle-timeout\s+\d+",
            r"exec-timeout\s+\d+",
            r"banner\s+(motd|login|exec)\b",
            r"header\s+(login|shell)\b",
        ],
    },
]


def seed_rules() -> None:
    """内置基线规则入库；已存在的 rule_key 不覆盖（保留用户修改）。"""
    for rule in BUILTIN_RULES:
        db.execute(
            "INSERT OR IGNORE INTO compliance_rules"
            "(rule_key, name, description, severity, check_type, patterns_json, enabled, weight)"
            " VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
            (rule["rule_key"], rule["name"], rule["description"], rule["severity"],
             rule["check_type"], db.dumps(rule["patterns"]), rule["weight"]))


def list_rules() -> list[dict]:
    seed_rules()
    rules = db.query("SELECT * FROM compliance_rules ORDER BY id")
    for rule in rules:
        rule["patterns"] = db.loads(rule.pop("patterns_json"), [])
    return rules


def _candidate_lines(config_text: str) -> list[str]:
    """参与匹配的配置行：剔除否定行（undo/no）、注释/分隔行（#/!）、描述行。"""
    lines = []
    for raw in (config_text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith(("#", "!", "description ", "description\t")):
            continue
        if low.startswith(("undo ", "no ")):
            continue
        lines.append(line)
    return lines


def _match_rule(rule: dict, config_text: str) -> tuple[bool, str]:
    """判定一条规则，返回 (passed, evidence)。"""
    patterns = db.loads(rule.get("patterns_json"), []) \
        if "patterns_json" in rule else rule.get("patterns", [])
    hit_line = ""
    for line in _candidate_lines(config_text):
        for pattern in patterns:
            try:
                if re.search(pattern, line, re.IGNORECASE):
                    hit_line = line
                    break
            except re.error:
                continue  # 用户改坏的正则跳过，不拖垮整轮检查
        if hit_line:
            break
    if rule["check_type"] == "forbid":
        if hit_line:
            return False, f"发现禁用配置：{hit_line}"
        return True, "未发现禁用配置"
    # require
    if hit_line:
        return True, f"命中配置：{hit_line}"
    return False, f"未找到匹配配置（期望出现「{rule['name']}」相关配置）"


def _fetch_config(device: dict, fernet_key, source: str) -> str:
    """取设备配置文本，失败抛 ValueError（中文）。"""
    if source == "backup":
        row = db.query_one(
            "SELECT * FROM config_backups WHERE device_id=? ORDER BY id DESC LIMIT 1",
            (device["id"],))
        if not row:
            raise ValueError("无可用配置备份，请先备份或改用实时拉取")
        path = db.CONFIG_DIR / str(device["id"]) / row["filename"]
        if not path.exists():
            raise ValueError(f"备份文件已丢失：{row['filename']}")
        return path.read_text(encoding="utf-8", errors="replace")
    password = decrypt_text(fernet_key, device.get("password_enc", "")) \
        if fernet_key else ""
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        return transport.run_command(vendor_commands(device["vendor"])["config"])
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"拉取配置失败：{e}") from e
    finally:
        transport.close()


def run_compliance(device_ids, fernet_key, username, source="live") -> dict:
    """执行一轮合规检查并落库，返回 {run_id, score, summary}。

    device_ids 为空表示全部设备；没有可检查设备时抛 ValueError（中文）。
    单台拉配置失败时该台全部规则记不通过、evidence 写明原因，不中断其他台。
    high 级不合规项逐条触发告警（source='compliance'）。"""
    seed_rules()
    source = "backup" if source == "backup" else "live"
    if device_ids:
        marks = ",".join("?" * len(device_ids))
        devices = db.query(
            f"SELECT * FROM devices WHERE id IN ({marks}) ORDER BY name", list(device_ids))
    else:
        devices = db.query("SELECT * FROM devices ORDER BY group_name, name")
    if not devices:
        raise ValueError("没有可检查的设备，请先添加设备或载入演示设备")
    rules = db.query("SELECT * FROM compliance_rules WHERE enabled=1 ORDER BY id")
    if not rules:
        raise ValueError("没有启用的合规规则，请先在合规规则中启用至少一条")

    run_id = db.execute(
        "INSERT INTO compliance_runs(started_at, trigger) VALUES (?, 'manual')",
        (db.now_iso(),))
    total_weight = sum(int(r["weight"] or 0) for r in rules) or 1
    device_summaries = []
    passed_total = failed_total = high_failed = 0

    for device in devices:
        try:
            config_text = _fetch_config(device, fernet_key, source)
            fetch_error = ""
        except ValueError as e:
            config_text, fetch_error = "", str(e)
        # v1.9.1：实时拉取的配置顺带做漂移判定（漂移才自动备份
        # 为新基线，合规检查本身不产生常规备份）
        if source == "live" and config_text and not fetch_error:
            try:
                from . import config_drift
                config_drift.check_config(
                    device, config_text, backup_id=None, source="compliance",
                    username=username, fernet_key=fernet_key)
            except Exception:  # noqa: BLE001 - 漂移判定不中断合规
                pass
        passed_weight = passed = failed = 0
        for rule in rules:
            if fetch_error:
                ok, evidence = False, f"{fetch_error}，无法判定"
            else:
                ok, evidence = _match_rule(rule, config_text)
            db.execute(
                "INSERT INTO compliance_results"
                "(run_id, device_id, device_name, rule_key, rule_name, severity, passed, evidence)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, device["id"], device["name"], rule["rule_key"],
                 rule["name"], rule["severity"], 1 if ok else 0, evidence))
            if ok:
                passed += 1
                passed_weight += int(rule["weight"] or 0)
                # v1.9.1 恢复闭环：规则转通过则恢复对应合规告警
                # （拉取失败时 ok=False 不会走到这里，不误报恢复）
                try:
                    from . import alerts as _alerts
                    _alerts.recover_alerts(
                        device["id"], category="合规", source="compliance",
                        dedup_key=f"compliance:{device['id']}:{rule['rule_key']}",
                        fernet_key=fernet_key)
                except Exception:  # noqa: BLE001
                    pass
            else:
                failed += 1
                if rule["severity"] == "high":
                    high_failed += 1
                    try:
                        from . import alerts  # 延迟导入，避免模块间耦合
                        alerts.raise_alert(
                            "crit", "合规",
                            f"{device['name']} 合规不通过：{rule['name']}",
                            evidence, device_id=device["id"],
                            device_name=device["name"], source="compliance",
                            dedup_key=f"compliance:{device['id']}:{rule['rule_key']}",
                            fernet_key=fernet_key)
                    except Exception:  # noqa: BLE001 - 告警失败不中断合规检查
                        pass
        passed_total += passed
        failed_total += failed
        device_summaries.append({
            "device_id": device["id"],
            "device_name": device["name"],
            "score": round(passed_weight / total_weight * 100, 1),
            "passed": passed,
            "failed": failed,
            "error": fetch_error,
        })

    score = round(
        sum(d["score"] for d in device_summaries) / len(device_summaries), 1)
    summary = {
        "source": source,
        "device_count": len(devices),
        "rule_count": len(rules),
        "passed": passed_total,
        "failed": failed_total,
        "high_failed": high_failed,
        "devices": device_summaries,
    }
    db.execute(
        "UPDATE compliance_runs SET finished_at=?, score=?, summary_json=? WHERE id=?",
        (db.now_iso(), score, db.dumps(summary), run_id))
    db.audit(username, "合规检查",
             f"合规检查 #{run_id}（{'备份' if source == 'backup' else '实时'}）："
             f"{len(devices)} 台设备，得分 {score}，不通过 {failed_total} 项"
             f"（high {high_failed} 项）")
    return {"run_id": run_id, "score": score, "summary": summary}


def get_run(run_id) -> dict | None:
    """取一轮合规检查（含 results 明细），不存在返回 None。"""
    run = db.query_one("SELECT * FROM compliance_runs WHERE id=?", (run_id,))
    if not run:
        return None
    results = db.query(
        "SELECT * FROM compliance_results WHERE run_id=? ORDER BY device_name, id",
        (run_id,))
    return {
        "id": run["id"],
        "started_at": run["started_at"],
        "finished_at": run["finished_at"],
        "score": run["score"],
        "trigger": run["trigger"],
        "summary": db.loads(run["summary_json"], {}),
        "results": results,
    }


def list_runs(limit=50) -> list[dict]:
    rows = db.query(
        "SELECT * FROM compliance_runs ORDER BY id DESC LIMIT ?", (int(limit),))
    for row in rows:
        row["summary"] = db.loads(row.pop("summary_json"), {})
    return rows
