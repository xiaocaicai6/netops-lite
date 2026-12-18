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
"""
import ipaddress
import smtplib
from datetime import datetime, time as dtime
from email.message import EmailMessage
from urllib.parse import urlparse

import httpx

from . import db
from .crypto import decrypt_text

LEVELS = {"warn": 1, "crit": 2}
LEVEL_LABELS = {"warn": "警告", "crit": "严重"}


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
            device_name: str, source: str, fernet_key=None) -> list[dict]:
    """按设置向已配置渠道发送通知，逐渠道捕获失败并写审计。
    返回 [{channel, ok, message}]；未配置的渠道不出现在结果中。"""
    settings = db.get_settings()
    text = _alert_text(level, category, title, detail, device_name, source)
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


def _should_notify(level: str) -> bool:
    settings = db.get_settings()
    if (settings.get("alert_notify_enabled") or "0").strip() != "1":
        return False
    min_level = (settings.get("alert_notify_min_level") or "crit").strip().lower()
    if LEVELS.get(level, 1) < LEVELS.get(min_level, 2):
        return False
    if in_silence():
        return False
    return True


# ------------------------------------------------------------------ 告警增删查

def raise_alert(level, category, title, detail="", device_id=None, device_name="",
                source="system", dedup_key="", fernet_key=None) -> int:
    """产生一条告警并返回 alert_id。

    去重：dedup_key 非空且已有同 key 的 unread/acked 告警时，只更新其
    ts/detail 并返回原 id（不新建、不重复通知）。新建后按通知设置发送
    邮件/Webhook，通知失败不抛异常、只写审计。"""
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
    alert_id = db.execute(
        "INSERT INTO alerts(ts, level, category, device_id, device_name, title,"
        " detail, status, source, dedup_key) VALUES (?, ?, ?, ?, ?, ?, ?, 'unread', ?, ?)",
        (db.now_iso(), level, category or "", device_id, device_name or "",
         title, detail or "", source or "system", dedup_key or ""))
    if _should_notify(level):
        _notify(level, category or "", title, detail or "", device_name or "",
                source or "system", fernet_key=fernet_key)
    return alert_id


def raise_from_inspection(inspection_id, fernet_key=None) -> int:
    """按一轮巡检的异常逐条产生告警，返回处理条数（新建+去重更新）。
    设备不可达单独产生 crit 连通性告警。巡检不存在返回 0。"""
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
                dedup_key=f"insp:{device_id}:{category}:{message[:40]}",
                fernet_key=fernet_key)
            count += 1
    return count


def recover_alerts(device_id, category=None) -> int:
    """把某设备未恢复的告警标记为已恢复（可按类别过滤），返回条数。"""
    where = "device_id=? AND status IN ('unread','acked')"
    params = [device_id]
    if category:
        where += " AND category=?"
        params.append(category)
    count = db.query_one(f"SELECT COUNT(*) AS c FROM alerts WHERE {where}", params)["c"]
    if count:
        db.execute(
            f"UPDATE alerts SET status='recovered', recovered_at=? WHERE {where}",
            [db.now_iso()] + params)
    return count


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


def list_alerts(status=None, level=None, limit=200) -> list[dict]:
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
    return db.query(sql, params)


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
