"""设备批量导入（CSV）与定时探活。

import_csv：中文/英文厂商名、容错缺列、同 IP 去重、错误清单逐行返回；
可加 connection_type/serial_port/baudrate 列导入 Console 设备（兼容旧 CSV）。
probe_health：mock 设备恒在线；配了 SNMP 且有管理 IP 的真设备优先
SNMP sysUpTime 探活，失败回退原通道；SSH 真设备 TCP 连管理端口；
Console 真设备不打开串口登录，按串口枚举存在性判断 online/offline。更新
status/last_check/last_seen，离线/恢复时延迟导入 alerts 触发/恢复告警。
"""
import csv
import io
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db, snmp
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
               "password", "group_name", "tags", "remark",
               "connection_type", "serial_port", "baudrate"]

CONNECTION_ALIASES = {
    "ssh": "ssh", "": "ssh",
    "console": "console", "串口": "console", "console口": "console",
    "console 口": "console",
}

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
    "connection_type": "connection_type", "连接方式": "connection_type",
    "接入方式": "connection_type",
    "serial_port": "serial_port", "串口": "serial_port", "com口": "serial_port",
    "baudrate": "baudrate", "波特率": "baudrate",
}


def csv_template() -> str:
    """CSV 导入模板（首行表头 + 两行示例，导入前请改/删示例行）。"""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    # 模板表头保持经典十列（兼容既有使用习惯）；Console 列为可选附加列，
    # 见示例行备注，导入时可自行在表头后加 connection_type,serial_port,baudrate
    writer.writerow(CSV_COLUMNS[:10])
    writer.writerow(["核心交换机", "华为", "S5735", "192.168.1.1", "22",
                     "admin", "请填写密码", "核心层", "核心,机房A",
                     "示例行，导入前请修改或删除"])
    writer.writerow(["接入交换机", "h3c", "S5130", "192.168.1.2", "22",
                     "admin", "请填写密码", "接入层", "接入",
                     "厂商可填中文名（华为/华三/锐捷/思科）或英文 key；"
                     "Console 设备可在表头后加 connection_type,serial_port,baudrate 三列"
                     "（如 console,COM4,9600，此时 ip 可留空）"])
    return buf.getvalue()


def import_csv(csv_text: str, fernet_key: bytes, username: str) -> dict:
    """批量导入设备，返回 {created, skipped, errors:[逐行原因]}。

    列：name,vendor,model,ip,port,username,password,group_name,tags,remark
    （首行表头，缺可选列用默认值）；可加 connection_type/serial_port/baudrate
    三列导入 Console 设备（connection_type=console 时 ip 可留空、串口必填、
    按串口去重）。同 IP 已存在（台账或文件内重复）跳过并记 errors；
    密码用 fernet_key 加密后落库，绝不存明文。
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
    missing = [c for c in ("name", "vendor") if c not in header]
    if missing:
        return {"created": 0, "skipped": 0,
                "errors": [f"CSV 缺少必需列：{', '.join(missing)}"
                           f"（必需列 name/vendor，SSH 设备还需 ip 列，"
                           f"可下载模板对照）"]}
    created = skipped = 0
    errors: list[str] = []
    seen_ips: set[str] = set()
    seen_serial_ports: set[str] = set()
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
        connection_raw = (record.get("connection_type", "") or "").strip().lower()
        connection_type = CONNECTION_ALIASES.get(connection_raw)
        if connection_type is None:
            skipped += 1
            errors.append(f"第{line_no}行：连接方式不正确「{connection_raw}」"
                          "（可选 ssh/console），已跳过")
            continue
        serial_port = (record.get("serial_port", "") or "").strip()
        baudrate_text = (record.get("baudrate", "") or "").strip() or "9600"
        try:
            baudrate = int(baudrate_text)
            if baudrate <= 0:
                raise ValueError
        except ValueError:
            skipped += 1
            errors.append(f"第{line_no}行：波特率不正确「{baudrate_text}」，已跳过")
            continue
        if connection_type == "console" and not serial_port:
            skipped += 1
            errors.append(f"第{line_no}行：Console 设备必须填写串口"
                          "（serial_port，如 COM4），已跳过")
            continue
        if connection_type == "ssh" and not ip:
            skipped += 1
            errors.append(f"第{line_no}行：SSH 设备必须填写 IP 地址，已跳过")
            continue
        if ip:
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
        if connection_type == "console":
            port_key = serial_port.upper()
            if port_key in seen_serial_ports or db.query_one(
                    "SELECT id FROM devices WHERE UPPER(serial_port)=?"
                    " AND connection_type='console' AND is_mock=0", (port_key,)):
                skipped += 1
                errors.append(f"第{line_no}行：串口 {serial_port} 已有 Console "
                              "设备占用，已跳过")
                continue
        elif ip in seen_ips or db.query_one(
                "SELECT id FROM devices WHERE ip=?", (ip,)):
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
            " group_name, is_mock, tags, status, remark, created_at,"
            " connection_type, serial_port, baudrate)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'unknown', ?, ?, ?, ?, ?)",
            (name, vendor, record.get("model", ""), ip, port,
             record.get("username", ""),
             encrypt_text(fernet_key, password) if password else "",
             record.get("group_name", "") or "默认分组",
             record.get("tags", ""), record.get("remark", ""), db.now_iso(),
             connection_type, serial_port, baudrate),
        )
        if connection_type == "console":
            seen_serial_ports.add(serial_port.upper())
        else:
            seen_ips.add(ip)
        created += 1
    db.audit(username, "批量导入设备",
             f"CSV 导入：成功 {created} 台，跳过 {skipped} 行")
    return {"created": created, "skipped": skipped, "errors": errors}


def _enumerated_serial_ports() -> set[str] | None:
    """枚举本机串口名集合（COM 口大写归一）；串口层不可用返回 None。
    不按描述/厂商过滤，COM4 等端口原样计入。"""
    try:
        from .devices.serial_transport import list_serial_ports
        ports = list_serial_ports() or []
    except Exception:  # noqa: BLE001
        return None
    names = set()
    for port in ports:
        name = str((port or {}).get("device") or "").strip()
        if name:
            names.add(name)
            names.add(name.upper())
    return names


def _is_console(device: dict) -> bool:
    return ((device.get("connection_type") or "ssh") == "console"
            or device.get("mock_key") == "mock_console_huawei")


def _probe_one(device: dict, serial_ports: set[str] | None = None,
               fernet_key=None) -> tuple[bool, str, str]:
    """单台探活，返回 (是否在线, 通道 via, SNMP 失败原因)。

    mock 恒在线；配了 SNMP 且有管理 IP 的真设备先探 sysUpTime
    （总时长上限 5 秒），成功 via=snmp，失败回退原通道并带原因；
    Console 真设备不打开串口登录，按串口枚举存在性判断（via=serial）；
    SSH 真设备 TCP 连管理端口（超时 2 秒，via=tcp）。
    """
    if device.get("is_mock"):
        return True, "mock", ""
    snmp_error = ""
    if snmp.snmp_configured(device) and str(device.get("ip") or "").strip():
        try:
            snmp.probe(device, fernet_key)
            return True, "snmp", ""
        except Exception as e:  # noqa: BLE001 - 回退 TCP/串口探活
            snmp_error = str(e)
    if _is_console(device):
        serial_port = str(device.get("serial_port") or "").strip()
        if not serial_port:
            return False, "serial", snmp_error
        ports = serial_ports if serial_ports is not None \
            else _enumerated_serial_ports()
        if ports is None:
            return False, "serial", snmp_error
        return (serial_port in ports or serial_port.upper() in ports), \
            "serial", snmp_error
    try:
        with socket.create_connection(
                (device["ip"], int(device.get("port") or 22)), timeout=2):
            return True, "tcp", snmp_error
    except (OSError, ValueError):
        return False, "tcp", snmp_error


def probe_health(fernet_key: bytes | None = None) -> dict:
    """探活全部设备，返回 {checked, online, offline, changed}。

    新增 channels（{device_id: via}）与 via_counts 通道统计，changed
    每项新增 via；原字段不变。更新 devices.status/last_check，在线时
    更新 last_seen。状态 online/unknown -> offline 时调
    alerts.raise_alert（延迟导入，模块缺失/失败不影响探活）；
    offline -> online 时调 alerts.recover_alerts(device_id,
    category='连通性')。fernet_key 用于解密 SNMP 凭证与告警邮件；
    未解锁（None）时 SNMP 探活自动回退 TCP/串口。
    """
    devices = db.query("SELECT * FROM devices ORDER BY group_name, name")
    # Console 真设备共用一次串口枚举结果，避免逐台重复枚举
    serial_ports = None
    if any(_is_console(d) and not d.get("is_mock") for d in devices):
        serial_ports = _enumerated_serial_ports()
    results: dict[int, tuple[bool, str, str]] = {}
    if devices:
        with ThreadPoolExecutor(max_workers=min(32, len(devices))) as pool:
            futures = {pool.submit(_probe_one, d, serial_ports, fernet_key): d
                       for d in devices}
            for fut in as_completed(futures):
                device = futures[fut]
                try:
                    results[device["id"]] = fut.result()
                except Exception:  # noqa: BLE001
                    results[device["id"]] = (False, "tcp", "")
    now = db.now_iso()
    online = offline = 0
    changed = []
    channels: dict[int, str] = {}
    via_counts: dict[str, int] = {}
    for device in devices:
        is_online, via, snmp_error = results.get(device["id"], (False, "tcp", ""))
        channels[device["id"]] = via
        via_counts[via] = via_counts.get(via, 0) + 1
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
                            "from": old_status, "to": new_status,
                            "via": via})
            _notify_transition(device, old_status, new_status, fernet_key,
                               snmp_error=snmp_error)
    return {"checked": len(devices), "online": online,
            "offline": offline, "changed": changed,
            "channels": channels, "via_counts": via_counts}


def _notify_transition(device: dict, old_status: str, new_status: str,
                       fernet_key, snmp_error: str = "") -> None:
    """状态流转告警/恢复（延迟导入 alerts，失败不中断探活）。"""
    try:
        from . import alerts
    except Exception:  # noqa: BLE001 - 告警模块未就绪时静默
        return
    try:
        if new_status == "offline" and old_status in ("online", "unknown", ""):
            if _is_console(device):
                detail = (f"Console 探活失败：串口 {device.get('serial_port') or '（未配置）'} "
                          "未在系统中枚举到（USB 转串口线可能被拔出、驱动异常，"
                          "或 COM 号已变化；探活未打开串口登录），"
                          "请检查线缆与设备管理器中的 COM 口")
            else:
                detail = (f"探活失败：无法连接 {device['ip']}:"
                          f"{int(device.get('port') or 22)}，请检查设备与网络"
                          + (f"；SNMP 探活亦失败：{snmp_error}"
                             if snmp_error else ""))
            kwargs = dict(
                level="crit", category="连通性",
                title=f"设备离线：{device['name']}",
                detail=detail,
                device_id=device["id"], device_name=device["name"],
                source="health", dedup_key=f"health:{device['id']}:offline")
            try:
                alerts.raise_alert(**kwargs, fernet_key=fernet_key)
            except TypeError:
                alerts.raise_alert(**kwargs)
        elif old_status == "offline" and new_status == "online":
            # v1.9.1：恢复通知同渠道发送（需 fernet 解密 SMTP 密码）
            try:
                alerts.recover_alerts(device["id"], category="连通性",
                                      fernet_key=fernet_key)
            except TypeError:
                alerts.recover_alerts(device["id"], category="连通性")
    except Exception:  # noqa: BLE001
        pass
