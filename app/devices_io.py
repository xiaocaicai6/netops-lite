"""设备批量导入（CSV）与定时探活。

import_csv：中文/英文厂商名、容错缺列、同 IP 去重、错误清单逐行返回。
probe_health：mock 设备恒在线，真设备 TCP 连 SSH 端口；更新
status/last_check/last_seen，离线/恢复时延迟导入 alerts 触发/恢复告警。
"""
import csv
import io
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db
from .crypto import encrypt_text
from .devices.templates import VENDORS

# 厂商别名 -> 内部 key（支持中文名与英文 key）
VENDOR_ALIASES = {
    "huawei": "huawei", "华为": "huawei",
    "h3c": "h3c", "华三": "h3c", "新华三": "h3c", "华三 h3c": "h3c",
    "ruijie": "ruijie", "锐捷": "ruijie",
    "cisco": "cisco", "思科": "cisco", "思科 cisco": "cisco",
}

CSV_COLUMNS = ["name", "vendor", "model", "ip", "port", "username",
               "password", "group_name", "tags", "remark"]

# 表头别名（英文列名为主，容忍中文表头）
_HEADER_ALIASES = {
    "name": "name", "名称": "name", "设备名称": "name",
    "vendor": "vendor", "厂商": "vendor",
    "model": "model", "型号": "model",
    "ip": "ip", "ip地址": "ip", "管理ip": "ip",
    "port": "port", "端口": "port", "ssh端口": "port",
    "username": "username", "用户名": "username", "账号": "username",
    "password": "password", "密码": "password",
    "group_name": "group_name", "分组": "group_name", "组": "group_name",
    "tags": "tags", "标签": "tags",
    "remark": "remark", "备注": "remark",
}


def csv_template() -> str:
    """CSV 导入模板（首行表头 + 两行示例，导入前请改/删示例行）。"""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    writer.writerow(["核心交换机", "华为", "S5735", "192.168.1.1", "22",
                     "admin", "请填写密码", "核心层", "核心,机房A",
                     "示例行，导入前请修改或删除"])
    writer.writerow(["接入交换机", "h3c", "S5130", "192.168.1.2", "22",
                     "admin", "请填写密码", "接入层", "接入",
                     "厂商可填中文名（华为/华三/锐捷/思科）或英文 key"])
    return buf.getvalue()


def import_csv(csv_text: str, fernet_key: bytes, username: str) -> dict:
    """批量导入设备，返回 {created, skipped, errors:[逐行原因]}。

    列：name,vendor,model,ip,port,username,password,group_name,tags,remark
    （首行表头，缺可选列用默认值）。同 IP 已存在（台账或文件内重复）
    跳过并记 errors；密码用 fernet_key 加密后落库，绝不存明文。
    """
    text = (csv_text or "").lstrip("\ufeff")
    if not text.strip():
        return {"created": 0, "skipped": 0, "errors": ["CSV 内容为空，未导入任何设备"]}
    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return {"created": 0, "skipped": 0, "errors": ["CSV 内容为空，未导入任何设备"]}
    header = []
    for cell in rows[0]:
        key = cell.strip().lower()
        header.append(_HEADER_ALIASES.get(key, key))
    missing = [c for c in ("name", "vendor", "ip") if c not in header]
    if missing:
        return {"created": 0, "skipped": 0,
                "errors": [f"CSV 缺少必需列：{', '.join(missing)}"
                           f"（必需列 name/vendor/ip，可下载模板对照）"]}
    created = skipped = 0
    errors: list[str] = []
    seen_ips: set[str] = set()
    for line_no, row in enumerate(rows[1:], start=2):
        if not row or all(not (c or "").strip() for c in row):
            continue  # 空行忽略
        record = {}
        for idx, column in enumerate(header):
            if column in CSV_COLUMNS:
                record[column] = (row[idx].strip() if idx < len(row) and row[idx] else "")
        name = record.get("name", "")
        ip = record.get("ip", "")
        vendor_raw = record.get("vendor", "")
        vendor = VENDOR_ALIASES.get(vendor_raw.strip().lower())
        if not name:
            skipped += 1
            errors.append(f"第{line_no}行：设备名称为空，已跳过")
            continue
        if vendor is None:
            skipped += 1
            errors.append(f"第{line_no}行：不支持的厂商「{vendor_raw}」"
                          "（可选华为/华三/锐捷/思科或 huawei/h3c/ruijie/cisco），已跳过")
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            skipped += 1
            errors.append(f"第{line_no}行：IP 地址格式不正确「{ip}」，已跳过")
            continue
        port_text = record.get("port", "") or "22"
        try:
            port = int(port_text)
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            skipped += 1
            errors.append(f"第{line_no}行：端口不正确「{port_text}」，已跳过")
            continue
        if ip in seen_ips or db.query_one("SELECT id FROM devices WHERE ip=?", (ip,)):
            skipped += 1
            errors.append(f"第{line_no}行：IP {ip} 已存在，已跳过")
            continue
        password = record.get("password", "")
        if password and not fernet_key:
            skipped += 1
            errors.append(f"第{line_no}行：无加密密钥（未登录），无法安全保存密码，已跳过")
            continue
        db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username, password_enc,"
            " group_name, is_mock, tags, status, remark, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'unknown', ?, ?)",
            (name, vendor, record.get("model", ""), ip, port,
             record.get("username", ""),
             encrypt_text(fernet_key, password) if password else "",
             record.get("group_name", "") or "默认分组",
             record.get("tags", ""), record.get("remark", ""), db.now_iso()),
        )
        seen_ips.add(ip)
        created += 1
    db.audit(username, "批量导入设备",
             f"CSV 导入：成功 {created} 台，跳过 {skipped} 行")
    return {"created": created, "skipped": skipped, "errors": errors}


def _probe_one(device: dict) -> bool:
    """单台探活：mock 恒在线；真设备 TCP 连管理端口（超时 2 秒）。"""
    if device.get("is_mock"):
        return True
    try:
        with socket.create_connection(
                (device["ip"], int(device.get("port") or 22)), timeout=2):
            return True
    except (OSError, ValueError):
        return False


def probe_health(fernet_key: bytes | None = None) -> dict:
    """探活全部设备，返回 {checked, online, offline, changed}。

    更新 devices.status/last_check，在线时更新 last_seen。
    状态 online/unknown -> offline 时调 alerts.raise_alert（延迟导入，
    模块缺失/失败不影响探活）；offline -> online 时调
    alerts.recover_alerts(device_id, category='连通性')。
    fernet_key 仅用于告警邮件解密，探活本身不需要。
    """
    devices = db.query("SELECT * FROM devices ORDER BY group_name, name")
    results: dict[int, bool] = {}
    if devices:
        with ThreadPoolExecutor(max_workers=min(32, len(devices))) as pool:
            futures = {pool.submit(_probe_one, d): d for d in devices}
            for fut in as_completed(futures):
                device = futures[fut]
                try:
                    results[device["id"]] = bool(fut.result())
                except Exception:  # noqa: BLE001
                    results[device["id"]] = False
    now = db.now_iso()
    online = offline = 0
    changed = []
    for device in devices:
        is_online = results.get(device["id"], False)
        new_status = "online" if is_online else "offline"
        old_status = device.get("status") or "unknown"
        if is_online:
            online += 1
            db.execute(
                "UPDATE devices SET status='online', last_check=?, last_seen=? WHERE id=?",
                (now, now, device["id"]))
        else:
            offline += 1
            db.execute(
                "UPDATE devices SET status='offline', last_check=? WHERE id=?",
                (now, device["id"]))
        if old_status != new_status:
            changed.append({"device_id": device["id"],
                            "device_name": device["name"],
                            "from": old_status, "to": new_status})
            _notify_transition(device, old_status, new_status, fernet_key)
    return {"checked": len(devices), "online": online,
            "offline": offline, "changed": changed}


def _notify_transition(device: dict, old_status: str, new_status: str,
                       fernet_key) -> None:
    """状态流转告警/恢复（延迟导入 alerts，失败不中断探活）。"""
    try:
        from . import alerts
    except Exception:  # noqa: BLE001 - 告警模块未就绪时静默
        return
    try:
        if new_status == "offline" and old_status in ("online", "unknown", ""):
            kwargs = dict(
                level="crit", category="连通性",
                title=f"设备离线：{device['name']}",
                detail=(f"探活失败：无法连接 {device['ip']}:"
                        f"{int(device.get('port') or 22)}，请检查设备与网络"),
                device_id=device["id"], device_name=device["name"],
                source="health", dedup_key=f"health:{device['id']}:offline")
            try:
                alerts.raise_alert(**kwargs, fernet_key=fernet_key)
            except TypeError:
                alerts.raise_alert(**kwargs)
        elif old_status == "offline" and new_status == "online":
            alerts.recover_alerts(device["id"], category="连通性")
    except Exception:  # noqa: BLE001
        pass
