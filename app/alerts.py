"""告警中心：产生/去重/确认/恢复 + 邮件与 Webhook 通知。

约定（见 v1.0 契约「子任务B」）：
- raise_alert 同 dedup_key 且已有 unread/acked 告警时只更新 ts/detail，不新建、
  不重复通知；dedup_key 为空不去重。
- 新建告警后按设置发通知：alert_notify_enabled=1、级别达到
  alert_notify_min_level、且不在静默时段（alert_silence_start/end）才发送。
- 通知渠道：邮件 SMTP（smtplib，SSL 按 alert_smtp_ssl，密码在 settings 的
  alert_smtp_password_enc 中加密存放，用调用方传入的 fernet_key 解密，
  无 key 时跳过邮件并写审计日志）+ Webhook（wecom 企业微信 markdown /
  generic 通用 JSON / dingtalk 钉钉 text / feishu 飞书 text 四种格式）。
- 通知失败绝不抛异常，只写 audit，避免拖垮巡检/合规等主流程。

v1.9.1 收敛与恢复闭环（升级方案 2.3）：
- 事件关联：同设备 5 分钟窗口（以窗口内首条事件为锚，不滑动延长）
  多事件合并呈现，主事件取最严重（同级取最早），子事件折叠；
  list_alerts 逐行带 group 字段，group_alerts 给出分组结构。
- 通知收敛：窗口内已有同设备已通知且级别不低于新事件的告警时，
  新事件只入库呈现、不重复轰炸渠道（notify_suppressed 记录原因）；
  新事件更严重时突破收敛照常通知（升级不能被吞）。
- 恢复通知：告警恢复时同渠道发 [已恢复] 消息（含持续时长），
  仅当产生时确有渠道发送成功（notified=1）才发，避免孤儿恢复
  消息；恢复时不再复核静默/最低级别（已通知事件的闭环），但
  尊重通知总开关。同批多条恢复合并为一条消息逐条列时长。
- 恢复判定：探活 offline->online（既有）、巡检 ok 且对应采集项
  已评估无异常、光功率采集恢复正常、合规规则转通过；未评估的
  类别绝不误报恢复。
- 历史趋势：alert_trends 给每类告警周/月计数与重复高发点名，
  供告警中心小趋势与后续报表（4.3）接入。
"""
import ipaddress
import smtplib
from datetime import datetime, time as dtime, timedelta
from email.message import EmailMessage
from urllib.parse import urlparse

import httpx

from . import db
from .crypto import decrypt_text

# info 为信息级事件（v1.9 拓扑变化）：进告警中心可见，但通知最低
# 级别只有 warn/crit 两档，信息级默认不发邮件/Webhook 防刷屏
LEVELS = {"info": 0, "warn": 1, "crit": 2}
LEVEL_LABELS = {"info": "信息", "warn": "警告", "crit": "严重"}
# 同设备事件关联/通知收敛窗口（分钟）
CONVERGE_WINDOW_MINUTES = 5


# ------------------------------------------------------------------ 静默时段

def _parse_hhmm(text: str) -> dtime | None:
    text = (text or "").strip()
    if not text:
        return None
    try:
        parts = text.split(":")
        return dtime(int(parts[0]), int(parts[1]))
    except (ValueError, IndexError):
        return None


def _coerce_time(now) -> dtime:
    if now is None:
        return datetime.now().time()
    if isinstance(now, datetime):
        return now.time()
    if isinstance(now, dtime):
        return now
    parsed = _parse_hhmm(str(now))
    return parsed if parsed is not None else datetime.now().time()


def in_silence(now=None) -> bool:
    """当前是否处于告警静默时段。start/end 为空或非法时不静默；
    支持跨午夜（如 23:00-07:00）；start 含、end 不含；start==end 视为不静默。"""
    s = db.get_settings()
    start = _parse_hhmm(s.get("alert_silence_start", ""))
    end = _parse_hhmm(s.get("alert_silence_end", ""))
    if start is None or end is None or start == end:
        return False
    t = _coerce_time(now)
    if start < end:
        return start <= t < end
    return t >= start or t < end


# ------------------------------------------------------------------ 通知构造

def _alert_text(level: str, category: str, title: str, detail: str,
                device_name: str, source: str) -> str:
    lines = [
        f"【NetOps 告警 · {LEVEL_LABELS.get(level, level)}】{title}",
        f"时间：{db.now_iso()}",
        f"级别：{LEVEL_LABELS.get(level, level)}（{level}）",
    ]
    if category:
        lines.append(f"类别：{category}")
    if device_name:
        lines.append(f"设备：{device_name}")
    if detail:
        lines.append(f"详情：{detail}")
    if source:
        lines.append(f"来源：{source}")
    return "\n".join(lines)


def build_webhook_payload(webhook_type: str, title: str, text: str,
                          level: str = "warn", category: str = "",
                          device_name: str = "", detail: str = "",
                          source: str = "") -> dict:
    """按渠道构造 Webhook 请求体（纯函数，便于单元测试核对格式）。"""
    wtype = (webhook_type or "generic").strip().lower()
    if wtype == "wecom":
        # 企业微信机器人 markdown 格式：标题 + 引用块正文
        body_lines = text.splitlines()[1:] if "\n" in text else []
        content = f"### 【NetOps告警·{LEVEL_LABELS.get(level, level)}】{title}"
        if body_lines:
            content += "\n" + "\n".join(f"> {ln}" for ln in body_lines)
        return {"msgtype": "markdown", "markdown": {"content": content}}
    if wtype == "dingtalk":
        return {"msgtype": "text", "text": {"content": text}}
    if wtype == "feishu":
        return {"msg_type": "text", "content": {"text": text}}
    # generic 通用 JSON
    return {
        "title": title,
        "level": level,
        "category": category,
        "device_name": device_name,
        "detail": detail,
        "source": source,
        "text": text,
        "ts": db.now_iso(),
    }


def _is_local_url(url: str) -> bool:
    """本地/内网地址直连不走系统代理（与 app/llm.py 的 _http 处理一致，
    避免代理环境变量干扰内网 Webhook）。"""
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def _send_webhook(settings: dict, title: str, text: str, level: str = "warn",
                  category: str = "", device_name: str = "", detail: str = "",
                  source: str = "") -> None:
    """发送 Webhook，失败抛异常由调用方捕获记审计。"""
    url = (settings.get("alert_webhook_url") or "").strip()
    if not url:
        raise ValueError("未配置 Webhook 地址")
    payload = build_webhook_payload(
        settings.get("alert_webhook_type", "wecom"), title, text,
        level=level, category=category, device_name=device_name,
        detail=detail, source=source)
    with httpx.Client(trust_env=not _is_local_url(url), timeout=10) as client:
        resp = client.post(url, json=payload,
                           headers={"Content-Type": "application/json"})
    if resp.status_code >= 400:
        raise RuntimeError(f"Webhook 返回 HTTP {resp.status_code}：{resp.text[:200]}")
    # 企业微信/钉钉/飞书即使 HTTP 200 也可能在 body 里报错码
    try:
        body = resp.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        errcode = body.get("errcode", body.get("code", 0))
        if errcode not in (0, "0", None):
            raise RuntimeError(f"Webhook 业务报错（errcode={errcode}）：{str(body)[:200]}")


def _send_email(settings: dict, fernet_key, subject: str, body: str) -> None:
    """发送邮件，失败抛异常由调用方捕获记审计。
    SMTP 密码加密存在 alert_smtp_password_enc，需 fernet_key 解密；
    已设密码但无 key 时抛错说明跳过原因（调用方记审计）。"""
    host = (settings.get("alert_smtp_host") or "").strip()
    to_addr = (settings.get("alert_smtp_to") or "").strip()
    if not host:
        raise ValueError("未配置 SMTP 服务器")
    if not to_addr:
        raise ValueError("未配置告警邮件收件人")
    try:
        port = int(settings.get("alert_smtp_port") or 465)
    except ValueError:
        port = 465
    user = (settings.get("alert_smtp_user") or "").strip()
    from_addr = (settings.get("alert_smtp_from") or "").strip() or user
    password_enc = settings.get("alert_smtp_password_enc") or ""
    password = ""
    if password_enc:
        if not fernet_key:
            raise ValueError("无可用密钥（管理员未登录），无法解密 SMTP 密码，跳过邮件通知")
        password = decrypt_text(fernet_key, password_enc)
        if not password:
            raise ValueError("SMTP 密码解密失败，跳过邮件通知")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)
    recipients = [a.strip() for a in to_addr.replace(";", ",").split(",") if a.strip()]

    use_ssl = (settings.get("alert_smtp_ssl") or "1").strip() == "1"
    if use_ssl:
        server = smtplib.SMTP_SSL(host, port, timeout=15)
    else:
        server = smtplib.SMTP(host, port, timeout=15)
    try:
        if not use_ssl:
            try:
                if server.has_extn("starttls"):
                    server.starttls()
            except Exception:  # noqa: BLE001 - 不支持 STARTTLS 的内网服务器继续明文
                pass
        if user and password:
            server.login(user, password)
        server.send_message(msg, from_addr=from_addr, to_addrs=recipients)
    finally:
        try:
            server.quit()
        except Exception:  # noqa: BLE001
            pass


def _notify(level: str, category: str, title: str, detail: str,
            device_name: str, source: str, fernet_key=None,
            subject: str = "", text: str = "") -> list[dict]:
    """按设置向已配置渠道发送通知，逐渠道捕获失败并写审计。
    返回 [{channel, ok, message}]；未配置的渠道不出现在结果中。
    subject/text 可覆盖（恢复通知用），渠道与格式与告警通知一致。"""
    settings = db.get_settings()
    if not text:
        text = _alert_text(level, category, title, detail, device_name, source)
    if not subject:
        subject = f"【NetOps告警·{LEVEL_LABELS.get(level, level)}】{title}"
    results = []

    if (settings.get("alert_smtp_host") or "").strip() and \
            (settings.get("alert_smtp_to") or "").strip():
        try:
            _send_email(settings, fernet_key, subject, text)
            results.append({"channel": "邮件", "ok": True, "message": "邮件发送成功"})
            db.audit("", "告警通知", f"邮件已发送：{title}")
        except Exception as e:  # noqa: BLE001 - 通知失败不抛异常
            results.append({"channel": "邮件", "ok": False, "message": f"邮件发送失败：{e}"})
            db.audit("", "告警通知失败", f"邮件：{title}；原因：{e}")

    if (settings.get("alert_webhook_url") or "").strip():
        try:
            _send_webhook(settings, title, text, level=level, category=category,
                          device_name=device_name, detail=detail, source=source)
            results.append({"channel": "Webhook", "ok": True, "message": "Webhook 发送成功"})
            db.audit("", "告警通知", f"Webhook 已发送：{title}")
        except Exception as e:  # noqa: BLE001 - 通知失败不抛异常
            results.append({"channel": "Webhook", "ok": False,
                            "message": f"Webhook 发送失败：{e}"})
            db.audit("", "告警通知失败", f"Webhook：{title}；原因：{e}")
    return results


def _notify_suppress_reason(level: str) -> str:
    """不通知原因（空串=应通知）：disabled/below_min_level/silence。"""
    settings = db.get_settings()
    if (settings.get("alert_notify_enabled") or "0").strip() != "1":
        return "disabled"
    min_level = (settings.get("alert_notify_min_level") or "crit").strip().lower()
    if LEVELS.get(level, 1) < LEVELS.get(min_level, 2):
        return "below_min_level"
    if in_silence():
        return "silence"
    return ""


def _should_notify(level: str) -> bool:
    return not _notify_suppress_reason(level)


def _parse_ts(text):
    try:
        return datetime.strptime(str(text or ""), "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


def format_duration(seconds) -> str:
    """持续时长人读格式：45 秒 / 12 分钟 / 3 小时 5 分钟 / 2 天 3 小时。"""
    try:
        total = max(0, int(seconds))
    except (TypeError, ValueError):
        return "未知"
    if total < 60:
        return f"{total} 秒"
    minutes, sec = divmod(total, 60)
    if minutes < 60:
        return f"{minutes} 分钟" + (f" {sec} 秒" if sec else "")
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} 小时" + (f" {minutes} 分钟" if minutes else "")
    days, hours = divmod(hours, 24)
    return f"{days} 天" + (f" {hours} 小时" if hours else "")


def _converge_suppress(device_id, level: str, now: datetime) -> str:
    """通知收敛判定：窗口内同设备已有已通知且级别不低于本条的
    未恢复告警时返回抑制原因；更严重的新事件不抑制。"""
    if not device_id:
        return ""
    floor = (now - timedelta(minutes=CONVERGE_WINDOW_MINUTES)).strftime(
        "%Y-%m-%d %H:%M:%S")
    rows = db.query(
        "SELECT id, level FROM alerts WHERE device_id=? AND notified=1"
        " AND status IN ('unread','acked') AND created_at>=?"
        " ORDER BY id DESC", (device_id, floor))
    for row in rows:
        if LEVELS.get(row["level"], 1) >= LEVELS.get(level, 1):
            return f"converged:{row['id']}"
    return ""


# ------------------------------------------------------------------ 告警增删查

def raise_alert(level, category, title, detail="", device_id=None, device_name="",
                source="system", dedup_key="", fernet_key=None,
                ref_type="", ref_id=None) -> int:
    """产生一条告警并返回 alert_id。

    去重：dedup_key 非空且已有同 key 的 unread/acked 告警时，只更新其
    ts/detail 并返回原 id（不新建、不重复通知）。新建后按通知设置发送
    邮件/Webhook，通知失败不抛异常、只写审计。v1.9.1：同设备 5 分钟
    窗口内已有同级或更严重的已通知告警时收敛抑制（只入库不轰炸
    渠道）；确有渠道发送成功才置 notified=1（恢复通知的依据）。
    ref_type/ref_id 关联详情对象（如 config_drift 漂移事件）。
    """
    level = (level or "warn").strip().lower()
    if level not in LEVELS:
        level = "warn"
    if dedup_key:
        existing = db.query_one(
            "SELECT id FROM alerts WHERE dedup_key=? AND status IN ('unread','acked')"
            " ORDER BY id DESC LIMIT 1", (dedup_key,))
        if existing:
            db.execute("UPDATE alerts SET ts=?, detail=? WHERE id=?",
                       (db.now_iso(), detail or "", existing["id"]))
            return existing["id"]
    now_text = db.now_iso()
    alert_id = db.execute(
        "INSERT INTO alerts(ts, level, category, device_id, device_name, title,"
        " detail, status, source, dedup_key, created_at, ref_type, ref_id)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 'unread', ?, ?, ?, ?, ?)",
        (now_text, level, category or "", device_id, device_name or "",
         title, detail or "", source or "system", dedup_key or "", now_text,
         ref_type or "", ref_id))
    reason = _notify_suppress_reason(level)
    if not reason:
        reason = _converge_suppress(device_id, level, datetime.now())
        # 收敛查询会命中刚插入的本条（notified 尚为 0，不会误判）
    if reason:
        db.execute("UPDATE alerts SET notify_suppressed=? WHERE id=?",
                   (reason, alert_id))
    else:
        results = _notify(level, category or "", title, detail or "",
                          device_name or "", source or "system",
                          fernet_key=fernet_key)
        if any(r["ok"] for r in results):
            db.execute("UPDATE alerts SET notified=1 WHERE id=?", (alert_id,))
        elif results:
            db.execute(
                "UPDATE alerts SET notify_suppressed='send_failed' WHERE id=?",
                (alert_id,))
        else:
            db.execute(
                "UPDATE alerts SET notify_suppressed='no_channel' WHERE id=?",
                (alert_id,))
    return alert_id


# 巡检异常类别 -> 对应采集项（恢复判定用：只有本轮确实评估过的
# 类别才允许恢复，未采集/未结构化的类别不误报恢复）
_INSPECTION_CATEGORY_ITEMS = {
    "CPU": "cpu", "内存": "memory", "接口错包": "interfaces",
    "接口状态": "interfaces", "光功率": "optical", "光功率劣化": "optical",
    "LLDP": "lldp", "路由": "routes", "日志": "log",
    "温度": "environment", "电源": "environment", "风扇": "environment",
    "基线": "cpu",
}


def _recover_from_inspection(row, anomalies, fernet_key) -> int:
    """巡检 ok 时的恢复判定：连通性恢复 + 已评估且本轮无异常的
    类别恢复。返回恢复条数。"""
    device_id = row["device_id"]
    recovered = recover_alerts(device_id, category="连通性",
                               fernet_key=fernet_key)
    data = db.loads(row["data_json"], {}) if row.get("data_json") else {}
    parse_status = data.get("parse_status") or {}
    present = {a.get("category") for a in anomalies}
    # 本轮评估过的类别：采集项 structured（SNMP 覆盖亦标 structured）
    evaluated = set()
    for category, item in _INSPECTION_CATEGORY_ITEMS.items():
        if parse_status.get(item) == "structured":
            evaluated.add(category)
    if data.get("cpu_percent") is not None or \
            data.get("memory_percent") is not None:
        evaluated.add("基线")
    for category in sorted(evaluated - present):
        recovered += recover_alerts(
            device_id, category=category, source="inspection",
            fernet_key=fernet_key)
    return recovered


def raise_from_inspection(inspection_id, fernet_key=None) -> int:
    """按一轮巡检的异常逐条产生告警，返回处理条数（新建+去重更新）。
    设备不可达单独产生 crit 连通性告警。巡检不存在返回 0。
    v1.9.1：设备巡检 ok 时做恢复判定（连通性 + 已评估无异常类别），
    恢复走 recover_alerts（含 [已恢复] 通知）。"""
    rows = db.query(
        "SELECT * FROM inspection_results WHERE inspection_id=? ORDER BY device_name",
        (inspection_id,))
    count = 0
    for row in rows:
        device_id, device_name = row["device_id"], row["device_name"]
        anomalies = db.loads(row["anomalies_json"], [])
        if row["status"] != "ok":
            detail = next((a.get("message", "") for a in anomalies
                           if a.get("category") == "连通性"),
                          "设备不可达或登录失败，请检查 IP、SSH 端口与账号密码")
            raise_alert(
                "crit", "连通性", f"{device_name} 不可达", detail,
                device_id=device_id, device_name=device_name, source="inspection",
                dedup_key=f"insp:{device_id}:连通性:{detail[:40]}",
                fernet_key=fernet_key)
            count += 1
            anomalies = [a for a in anomalies if a.get("category") != "连通性"]
        for anomaly in anomalies:
            category = anomaly.get("category", "巡检异常")
            message = anomaly.get("message", "")
            raise_alert(
                anomaly.get("level", "warn"), category,
                f"{device_name}：{category}异常", message,
                device_id=device_id, device_name=device_name, source="inspection",
                # 基线等异常自带稳定 dedup_key（消息含数值会变），优先用它
                dedup_key=anomaly.get("dedup_key")
                or f"insp:{device_id}:{category}:{message[:40]}",
                fernet_key=fernet_key)
            count += 1
        if row["status"] == "ok":
            try:
                _recover_from_inspection(row, anomalies, fernet_key)
            except Exception:  # noqa: BLE001 - 恢复判定失败不影响告警产生
                pass
    return count


def _send_recovery_notifications(rows, recovered_at: str, fernet_key) -> None:
    """同渠道发 [已恢复] 消息：仅 notified=1 的告警；同批同设备多条
    合并为一条逐条列持续时长。尊重通知总开关，不复核静默/级别。"""
    targets = [r for r in rows if r.get("notified")]
    if not targets:
        return
    settings = db.get_settings()
    if (settings.get("alert_notify_enabled") or "0").strip() != "1":
        return
    recovered_dt = _parse_ts(recovered_at) or datetime.now()
    by_device: dict = {}
    for row in targets:
        by_device.setdefault(row.get("device_id"), []).append(row)
    for device_rows in by_device.values():
        lines = []
        for row in device_rows:
            started = _parse_ts(row.get("created_at") or row.get("ts"))
            duration = format_duration(
                (recovered_dt - started).total_seconds()) if started else "未知"
            lines.append(
                f"[已恢复] {row['title']}（{LEVEL_LABELS.get(row['level'], row['level'])}"
                f"，持续 {duration}，产生于 {row.get('created_at') or row.get('ts')}）")
        device_name = device_rows[0].get("device_name") or ""
        if len(device_rows) == 1:
            row = device_rows[0]
            title = f"[已恢复] {row['title']}"
            detail = lines[0]
            category, level, source = row["category"], row["level"], row["source"]
        else:
            title = f"[已恢复] {device_name} {len(device_rows)} 条告警已恢复"
            detail = "\n".join(lines)
            category = "恢复汇总"
            level = max(device_rows,
                        key=lambda r: LEVELS.get(r["level"], 1))["level"]
            source = "system"
        text = "\n".join([
            f"【NetOps 告警 · 已恢复】{title}",
            f"时间：{recovered_at}",
            f"设备：{device_name}" if device_name else "",
            detail,
        ]).strip()
        _notify(level, category, title, detail, device_name, source,
                fernet_key=fernet_key,
                subject=f"【NetOps告警·已恢复】{title}", text=text)


def recover_alerts(device_id, category=None, fernet_key=None, source=None,
                   dedup_key=None, notify: bool = True) -> int:
    """把某设备未恢复的告警标记为已恢复（可按类别/来源/dedup_key
    过滤），返回条数。v1.9.1：恢复后同渠道发 [已恢复] 通知
    （仅产生时已通知的告警，含持续时长）；notify=False 为人工
    标记处理，不发恢复消息。"""
    where = "device_id=? AND status IN ('unread','acked')"
    params = [device_id]
    if category:
        where += " AND category=?"
        params.append(category)
    if source:
        where += " AND source=?"
        params.append(source)
    if dedup_key:
        where += " AND dedup_key=?"
        params.append(dedup_key)
    rows = db.query(f"SELECT * FROM alerts WHERE {where}", params)
    if not rows:
        return 0
    recovered_at = db.now_iso()
    db.execute(
        f"UPDATE alerts SET status='recovered', recovered_at=? WHERE {where}",
        [recovered_at] + params)
    if notify:
        try:
            _send_recovery_notifications(rows, recovered_at, fernet_key)
        except Exception:  # noqa: BLE001 - 恢复通知失败不影响恢复本身
            pass
    return len(rows)


def recover_alert(alert_id, username="", notify: bool = False) -> bool:
    """人工标记单条告警已处理/恢复（告警中心操作）。默认不发
    [已恢复] 消息（人工确认不等于判定恢复）。"""
    row = db.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not row or row["status"] not in ("unread", "acked"):
        return False
    recovered_at = db.now_iso()
    db.execute(
        "UPDATE alerts SET status='recovered', recovered_at=? WHERE id=?",
        (recovered_at, alert_id))
    db.audit(username, "标记告警已处理", f"告警 #{alert_id}：{row['title']}")
    if notify:
        try:
            _send_recovery_notifications([row], recovered_at, None)
        except Exception:  # noqa: BLE001
            pass
    return True


def ack_alert(alert_id, username) -> bool:
    """确认一条未读告警，返回是否实际发生了确认。"""
    row = db.query_one("SELECT status FROM alerts WHERE id=?", (alert_id,))
    if not row or row["status"] != "unread":
        return False
    db.execute("UPDATE alerts SET status='acked', acked_by=?, acked_at=? WHERE id=?",
               (username or "", db.now_iso(), alert_id))
    db.audit(username, "确认告警", f"告警 #{alert_id}")
    return True


def ack_all(username) -> int:
    """确认全部未读告警，返回条数。"""
    count = unread_count()
    if count:
        db.execute("UPDATE alerts SET status='acked', acked_by=?, acked_at=?"
                   " WHERE status='unread'", (username or "", db.now_iso()))
        db.audit(username, "确认全部告警", f"共 {count} 条")
    return count


def group_alerts(rows: list[dict]) -> list[dict]:
    """同设备 5 分钟窗口事件关联分组（锚定窗口：以组内首条时间为
    起点，超窗另起一组，不滑动延长）。主事件取最严重（同级取
    最早），其余为子事件。无 device_id 的告警各自成组。
    返回按组内最新事件倒序的组列表，每组含 main/children/count/
    max_level/started_at/ended_at。"""
    ordered = sorted(rows, key=lambda r: (r.get("created_at") or r.get("ts")
                                          or "", r["id"]))
    groups: list[dict] = []
    open_group: dict = {}  # device_id -> 当前未超窗的组
    for row in ordered:
        device_id = row.get("device_id")
        ts = _parse_ts(row.get("created_at") or row.get("ts"))
        group = open_group.get(device_id) if device_id else None
        if group is not None and ts is not None and group["_anchor"] is not None \
                and (ts - group["_anchor"]).total_seconds() \
                > CONVERGE_WINDOW_MINUTES * 60:
            group = None
        if group is None:
            group = {"device_id": device_id,
                     "device_name": row.get("device_name") or "",
                     "events": [], "_anchor": ts}
            groups.append(group)
            if device_id:
                open_group[device_id] = group
        group["events"].append(row)
    result = []
    for group in groups:
        events = group["events"]
        main = max(events, key=lambda r: (LEVELS.get(r["level"], 1),
                                          -(r["id"])))
        children = [r for r in events if r["id"] != main["id"]]
        result.append({
            "group_key": f"{group['device_id'] or 0}:{main['id']}",
            "device_id": group["device_id"],
            "device_name": group["device_name"],
            "main": main,
            "children": children,
            "count": len(events),
            "max_level": main["level"],
            "started_at": events[0].get("created_at") or events[0].get("ts"),
            "ended_at": events[-1].get("created_at") or events[-1].get("ts"),
        })
    result.sort(key=lambda g: (g["ended_at"] or "", g["main"]["id"]),
                reverse=True)
    return result


def list_alerts(status=None, level=None, limit=200) -> list[dict]:
    """告警列表（倒序），逐行附 group_key/group_count/is_group_main/
    group_main_id 收敛呈现字段；原有字段不变。"""
    sql = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if level:
        sql += " AND level=?"
        params.append(level)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    rows = db.query(sql, params)
    for group in group_alerts(rows):
        for event in [group["main"]] + group["children"]:
            event["group_key"] = group["group_key"]
            event["group_count"] = group["count"]
            event["is_group_main"] = event["id"] == group["main"]["id"]
            event["group_main_id"] = group["main"]["id"]
    return rows


def list_alert_groups(status=None, level=None, limit=200) -> list[dict]:
    """分组呈现：主事件 + 折叠子事件（告警中心 UI 用）。"""
    return group_alerts(list_alerts(status=status, level=level, limit=limit))


def alert_trends(now: datetime | None = None) -> dict:
    """告警历史趋势数据层：每类告警周（近 7 天）/月（近 30 天）计数、
    近 30 天逐日总数、重复高发点名。报表 4.3 后续直接消费本结构。

    重复高发口径：类别近 7 天 >=5 条或近 30 天 >=10 条点名；
    同设备同类别近 7 天 >=3 条单独点名到设备。
    """
    now = now or datetime.now()
    week_start = (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    month_start = (now - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")

    def by_category(since):
        rows = db.query(
            "SELECT category, level, COUNT(*) AS n FROM alerts"
            " WHERE COALESCE(NULLIF(created_at,''), ts)>=?"
            " GROUP BY category, level", (since,))
        out: dict = {}
        for row in rows:
            entry = out.setdefault(row["category"] or "未分类",
                                   {"category": row["category"] or "未分类",
                                    "total": 0, "info": 0, "warn": 0,
                                    "crit": 0})
            entry["total"] += row["n"]
            if row["level"] in entry:
                entry[row["level"]] += row["n"]
        return sorted(out.values(), key=lambda e: -e["total"])

    week = by_category(week_start)
    month = by_category(month_start)
    daily_rows = db.query(
        "SELECT substr(COALESCE(NULLIF(created_at,''), ts), 1, 10) AS day,"
        " COUNT(*) AS n FROM alerts"
        " WHERE COALESCE(NULLIF(created_at,''), ts)>=?"
        " GROUP BY day ORDER BY day", (month_start,))
    daily = {row["day"]: row["n"] for row in daily_rows}
    daily_series = []
    for offset in range(29, -1, -1):
        day = (now - timedelta(days=offset)).strftime("%Y-%m-%d")
        daily_series.append({"date": day, "count": daily.get(day, 0)})

    month_map = {e["category"]: e["total"] for e in month}
    offenders = []
    for entry in week:
        month_total = month_map.get(entry["category"], 0)
        if entry["total"] >= 5 or month_total >= 10:
            offenders.append({
                "kind": "category", "category": entry["category"],
                "device_id": None, "device_name": "",
                "week_count": entry["total"], "month_count": month_total,
                "note": f"「{entry['category']}」近 7 天 {entry['total']} 条、"
                        f"近 30 天 {month_total} 条，重复高发，"
                        "建议排查根因或调整阈值/静默策略"})
    device_rows = db.query(
        "SELECT device_id, device_name, category, COUNT(*) AS n FROM alerts"
        " WHERE device_id IS NOT NULL"
        " AND COALESCE(NULLIF(created_at,''), ts)>=?"
        " GROUP BY device_id, device_name, category HAVING n>=3"
        " ORDER BY n DESC", (week_start,))
    for row in device_rows:
        offenders.append({
            "kind": "device_category", "category": row["category"],
            "device_id": row["device_id"],
            "device_name": row["device_name"] or "",
            "week_count": row["n"],
            "month_count": month_map.get(row["category"], 0),
            "note": f"{row['device_name']}「{row['category']}」近 7 天 "
                    f"{row['n']} 条，同设备重复高发"})
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "week": {"start": week_start, "days": 7,
                 "total": sum(e["total"] for e in week),
                 "by_category": week},
        "month": {"start": month_start, "days": 30,
                  "total": sum(e["total"] for e in month),
                  "by_category": month},
        "daily_series": daily_series,
        "repeat_offenders": offenders,
    }


def unread_count() -> int:
    return db.query_one(
        "SELECT COUNT(*) AS c FROM alerts WHERE status='unread'")["c"]


def send_test_notification(fernet_key=None) -> dict:
    """按当前设置向各已配置渠道发送测试消息（不受通知开关/静默时段限制，
    便于在设置页验证渠道是否可用）。返回 {ok, message}。"""
    settings = db.get_settings()
    has_email = bool((settings.get("alert_smtp_host") or "").strip()
                     and (settings.get("alert_smtp_to") or "").strip())
    has_webhook = bool((settings.get("alert_webhook_url") or "").strip())
    if not has_email and not has_webhook:
        return {"ok": False,
                "message": "尚未配置任何通知渠道：请先填写 SMTP 邮件或 Webhook 地址再测试"}
    results = _notify("warn", "测试", "NetOps 通知渠道测试",
                      "这是一条测试消息，收到说明该渠道配置可用。",
                      "", "system", fernet_key=fernet_key)
    ok = bool(results) and all(r["ok"] for r in results)
    message = "；".join(r["message"] for r in results)
    db.audit("", "测试通知", message)
    return {"ok": ok, "message": message}
