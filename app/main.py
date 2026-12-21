"""单机版网络智能运维助手 —— FastAPI 入口（v1.0 完整版）。

默认只监听 127.0.0.1（见 run.py）。双角色：管理员 / 只读。
安全红线：只读角色不能改配置与下发（后端 403 兜底）；
配置变更只能经下发流程（备份回滚点 + 二次确认 + 校验 + 审计）。
"""
import base64
import csv
import difflib
import io
import os
import secrets
import shutil
import threading
import time
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import (FastAPI, File, Form, HTTPException, Request, Response,
                     UploadFile, WebSocket)
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from . import (__version__, agent, approvals, console_service, crypto, db,
               inspection, llm, platform_log)
from .devices import mock_data as mock_data_module
from .devices.mock_data import MOCK_DEVICES
from .devices.templates import ITEM_LABELS, VENDORS, vendor_commands
from .devices.transport import make_transport

app = FastAPI(title="单机版网络智能运维助手", version=__version__,
              docs_url=None, redoc_url=None)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSIONS: dict[str, dict] = {}   # token -> {username, role, fernet_key, expires}
# 管理员登录后驻留内存的设备凭证密钥：供定时巡检/备份/探活在无人操作时使用。
# 进程重启即失效，管理员重新登录后恢复（调度计划会记录跳过原因）。
ADMIN_KEY: dict[str, bytes | None] = {"key": None}
_DUMMY_KEY = base64.urlsafe_b64encode(b"0" * 32)  # 无密钥时占位，解密结果为空
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 10


def _session_ttl() -> int:
    try:
        minutes = int(db.get_settings().get("session_timeout_min", "720"))
    except ValueError:
        minutes = 720
    return max(5, minutes) * 60


@app.on_event("startup")
def _startup():
    db.init_db()
    platform_log.record("system", f"平台启动（v{__version__}）")
    try:
        platform_log.cleanup()
    except Exception:  # noqa: BLE001 - 清理失败不阻断启动
        pass
    # 内置种子：默认巡检模板 + 合规基线规则（模块延迟导入，失败不阻断启动）
    try:
        inspection.seed_default_template()
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import compliance
        compliance.seed_rules()
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import scheduler
        scheduler.start_scheduler(lambda: ADMIN_KEY["key"])
    except Exception:  # noqa: BLE001
        pass
    try:
        console_service.recover_stale()
    except Exception:  # noqa: BLE001
        pass
    threading.Thread(target=_health_loop, daemon=True, name="health-probe").start()


@app.exception_handler(Exception)
async def _unhandled_exception(request: Request, exc: Exception):
    """未处理异常落平台日志（含堆栈，脱敏），前端只见通用提示。"""
    from fastapi.responses import JSONResponse as _JSONResponse
    platform_log.record_exception("", f"{request.method} {request.url.path}", exc)
    return _JSONResponse(status_code=500,
                         content={"detail": "平台内部错误，已记录日志，请到「日志」页查看详情"})


def _health_loop():
    """定时探活线程：间隔由设置 health_interval_min 控制。"""
    while True:
        try:
            interval = max(1, int(db.get_settings().get("health_interval_min", "5")))
        except ValueError:
            interval = 5
        time.sleep(interval * 60)
        try:
            if db.query_one("SELECT id FROM devices LIMIT 1"):
                from . import devices_io
                devices_io.probe_health(ADMIN_KEY["key"])
        except Exception:  # noqa: BLE001 - 探活失败不影响主服务
            pass


# ------------------------------------------------------------------ 鉴权与用户

def current_session(request: Request) -> dict:
    token = request.cookies.get("netops_session", "")
    sess = SESSIONS.get(token)
    if not sess or sess["expires"] < time.time():
        raise HTTPException(status_code=401, detail="未登录或会话已过期")
    return sess


def require_admin(request: Request) -> dict:
    sess = current_session(request)
    if sess.get("role") != "admin":
        raise HTTPException(status_code=403, detail="只读账号无权执行此操作，请使用管理员账号")
    return sess


def _create_session(response: Response, username: str, role: str,
                    fernet_key: bytes | None):
    token = secrets.token_urlsafe(32)
    ttl = _session_ttl()
    SESSIONS[token] = {"username": username, "role": role,
                       "fernet_key": fernet_key, "expires": time.time() + ttl}
    response.set_cookie("netops_session", token, httponly=True,
                        samesite="lax", max_age=ttl)
    if role == "admin" and fernet_key:
        ADMIN_KEY["key"] = fernet_key


def _wrap_key(user_password: str, kdf_salt: str, device_key: bytes) -> str:
    """把设备凭证密钥用该用户密码派生密钥加密包装，供多管理员共享。"""
    return crypto.encrypt_text(
        crypto.derive_fernet_key(user_password, kdf_salt),
        base64.b64encode(device_key).decode())


def _unwrap_key(user: dict, password: str) -> bytes | None:
    wrapped = user.get("wrapped_key") or ""
    if wrapped:
        plain = crypto.decrypt_text(
            crypto.derive_fernet_key(password, user["kdf_salt"]), wrapped)
        if plain:
            try:
                return base64.b64decode(plain)
            except ValueError:
                return None
    # 首位管理员（无包装副本）：本人密码直接派生即设备密钥
    return crypto.derive_fernet_key(password, user["kdf_salt"])


def _is_locked(username: str) -> int:
    """返回剩余锁定分钟数（0 表示未锁定）：10 分钟内失败 5 次锁定 10 分钟。"""
    since = (datetime.now() - timedelta(minutes=LOCKOUT_MINUTES)).strftime(
        "%Y-%m-%d %H:%M:%S")
    rows = db.query(
        "SELECT ts, success FROM login_attempts WHERE username=? AND ts>=? ORDER BY id",
        (username, since))
    fails = 0
    last_fail = None
    for r in rows:
        if r["success"]:
            fails = 0
        else:
            fails += 1
            last_fail = r["ts"]
    if fails >= LOCKOUT_THRESHOLD and last_fail:
        unlock = datetime.strptime(last_fail, "%Y-%m-%d %H:%M:%S") + timedelta(
            minutes=LOCKOUT_MINUTES)
        remain = (unlock - datetime.now()).total_seconds()
        if remain > 0:
            return max(1, int(remain // 60) + 1)
    return 0


class AuthBody(BaseModel):
    username: str = "admin"
    password: str


@app.get("/api/auth/status")
def auth_status(request: Request):
    user = db.query_one("SELECT id FROM users LIMIT 1")
    logged_in, username, role = False, None, None
    sess = SESSIONS.get(request.cookies.get("netops_session", ""))
    if sess and sess["expires"] >= time.time():
        logged_in, username, role = True, sess["username"], sess.get("role")
    return {"initialized": user is not None, "logged_in": logged_in,
            "username": username, "role": role, "version": __version__}


@app.post("/api/auth/setup")
def auth_setup(body: AuthBody, response: Response):
    if db.query_one("SELECT id FROM users LIMIT 1"):
        raise HTTPException(400, "已初始化，请直接登录")
    if len(body.password) < 8:
        raise HTTPException(400, "主密码至少 8 位（它同时用于加密设备凭证，请妥善保管，忘记无法找回）")
    username = (body.username or "admin").strip() or "admin"
    pw_salt, kdf_salt = crypto.new_salt(), crypto.new_salt()
    db.execute(
        "INSERT INTO users(username, pw_salt, pw_hash, kdf_salt, role, created_at)"
        " VALUES (?, ?, ?, ?, 'admin', ?)",
        (username, pw_salt, crypto.hash_password(body.password, pw_salt),
         kdf_salt, db.now_iso()))
    _create_session(response, username, "admin",
                    crypto.derive_fernet_key(body.password, kdf_salt))
    db.audit(username, "初始化", "首次运行设置主密码（管理员）")
    return {"ok": True, "username": username, "role": "admin"}


@app.post("/api/auth/login")
def auth_login(body: AuthBody, request: Request, response: Response):
    username = body.username.strip()
    locked = _is_locked(username)
    if locked:
        raise HTTPException(429, f"登录失败次数过多，账号已锁定，请约 {locked} 分钟后再试")
    user = db.query_one("SELECT * FROM users WHERE username=?", (username,))
    ok = bool(user) and crypto.verify_password(
        body.password, user["pw_salt"], user["pw_hash"])
    db.execute(
        "INSERT INTO login_attempts(username, ts, success, ip) VALUES (?, ?, ?, ?)",
        (username, db.now_iso(), 1 if ok else 0,
         request.client.host if request.client else ""))
    if not ok:
        db.audit(username, "登录失败", "用户名或密码错误")
        raise HTTPException(401, "用户名或密码错误")
    role = user.get("role") or "admin"
    if role == "admin":
        fernet_key = _unwrap_key(user, body.password)
    else:
        # 只读账号不持有设备密钥；借用驻留的管理员密钥仅供只读查询/对话，
        # 写操作由 require_admin 拦截。管理员未登录过则为 None。
        fernet_key = ADMIN_KEY["key"]
    _create_session(response, user["username"], role, fernet_key)
    db.audit(user["username"], "登录", f"登录成功（{role}）")
    return {"ok": True, "username": user["username"], "role": role}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response):
    SESSIONS.pop(request.cookies.get("netops_session", ""), None)
    response.delete_cookie("netops_session")
    return {"ok": True}


class UserBody(BaseModel):
    username: str
    password: str
    role: str = "readonly"


class UserUpdateBody(BaseModel):
    role: str | None = None
    password: str | None = None


@app.get("/api/users")
def list_users(request: Request):
    require_admin(request)
    return db.query(
        "SELECT id, username, role, created_at FROM users ORDER BY id")


@app.post("/api/users")
def create_user(body: UserBody, request: Request):
    sess = require_admin(request)
    if body.role not in ("admin", "readonly"):
        raise HTTPException(400, "角色只能是 admin（管理员）或 readonly（只读）")
    if len(body.password) < 8:
        raise HTTPException(400, "密码至少 8 位")
    username = body.username.strip()
    if not username or db.query_one("SELECT id FROM users WHERE username=?", (username,)):
        raise HTTPException(400, "用户名为空或已存在")
    pw_salt, kdf_salt = crypto.new_salt(), crypto.new_salt()
    wrapped = ""
    if body.role == "admin" and sess.get("fernet_key"):
        wrapped = _wrap_key(body.password, kdf_salt, sess["fernet_key"])
    user_id = db.execute(
        "INSERT INTO users(username, pw_salt, pw_hash, kdf_salt, role, wrapped_key,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (username, pw_salt, crypto.hash_password(body.password, pw_salt),
         kdf_salt, body.role, wrapped, db.now_iso()))
    db.audit(sess["username"], "创建用户", f"{username}（{body.role}）")
    return {"ok": True, "id": user_id}


@app.put("/api/users/{user_id}")
def update_user(user_id: int, body: UserUpdateBody, request: Request):
    sess = require_admin(request)
    user = db.query_one("SELECT * FROM users WHERE id=?", (user_id,))
    if not user:
        raise HTTPException(404, "用户不存在")
    role = body.role or user.get("role") or "admin"
    if role not in ("admin", "readonly"):
        raise HTTPException(400, "角色只能是 admin 或 readonly")
    if user["username"] == sess["username"] and role != "admin":
        raise HTTPException(400, "不能把自己降为只读")
    if (user.get("role") == "admin" and role == "readonly"
            and db.query_one("SELECT COUNT(*) AS c FROM users WHERE role='admin'")["c"] <= 1):
        raise HTTPException(400, "不能降级最后一个管理员")
    if body.password:
        if len(body.password) < 8:
            raise HTTPException(400, "密码至少 8 位")
        pw_salt, kdf_salt = crypto.new_salt(), crypto.new_salt()
        wrapped = ""
        if role == "admin" and sess.get("fernet_key"):
            wrapped = _wrap_key(body.password, kdf_salt, sess["fernet_key"])
        db.execute(
            "UPDATE users SET role=?, pw_salt=?, pw_hash=?, kdf_salt=?, wrapped_key=?"
            " WHERE id=?",
            (role, pw_salt, crypto.hash_password(body.password, pw_salt),
             kdf_salt, wrapped, user_id))
    else:
        # 仅改角色：升为管理员但无包装密钥时，该用户需由管理员重置密码后才能解密设备凭证
        db.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
    db.audit(sess["username"], "修改用户",
             f"{user['username']} 角色={role}" + ("，已重置密码" if body.password else ""))
    return {"ok": True}


@app.delete("/api/users/{user_id}")
def delete_user(user_id: int, request: Request):
    sess = require_admin(request)
    user = db.query_one("SELECT * FROM users WHERE id=?", (user_id,))
    if not user:
        raise HTTPException(404, "用户不存在")
    if user["username"] == sess["username"]:
        raise HTTPException(400, "不能删除自己")
    if (user.get("role") == "admin"
            and db.query_one("SELECT COUNT(*) AS c FROM users WHERE role='admin'")["c"] <= 1):
        raise HTTPException(400, "不能删除最后一个管理员")
    db.execute("DELETE FROM users WHERE id=?", (user_id,))
    db.audit(sess["username"], "删除用户", user["username"])
    return {"ok": True}


# ------------------------------------------------------------------ 设备纳管

class DeviceBody(BaseModel):
    name: str
    vendor: str = "huawei"
    model: str = ""
    ip: str = ""                      # SSH 必填；Console 可为空（开局前无管理 IP）
    port: int = 22
    username: str = ""
    password: str = ""                # 明文入、加密存、永不回显；更新时留空不改
    group_name: str = "默认分组"
    tags: str = ""
    remark: str = ""
    # Console（串口）接入字段
    connection_type: str = "ssh"      # ssh | console
    serial_port: str = ""             # 如 COM4 / /dev/ttyUSB0
    baudrate: int = 9600
    data_bits: int = 8
    parity: str = "N"                 # N | E | O | M | S
    stop_bits: int = 1
    enable_password: str = ""         # enable/super 密码，明文入、加密存、永不回显
    console_new_password: str = ""    # 首次登录强制改密的新密码，加密存、永不回显


def _validate_device_body(body: DeviceBody) -> dict:
    """校验并归一化设备字段；不合法抛 HTTPException(400) 中文说明。"""
    if body.vendor not in VENDORS:
        raise HTTPException(400, f"不支持的厂商：{body.vendor}")
    if not body.name.strip():
        raise HTTPException(400, "设备名称不能为空")
    connection_type = (body.connection_type or "ssh").strip().lower()
    if connection_type not in ("ssh", "console"):
        raise HTTPException(400, "连接方式只能是 ssh 或 console")
    ip = (body.ip or "").strip()
    if connection_type == "ssh" and not ip:
        raise HTTPException(400, "SSH 设备必须填写 IP 地址（Console 设备可留空）")
    serial_port = (body.serial_port or "").strip()
    if connection_type == "console":
        if not serial_port:
            raise HTTPException(
                400, "Console 设备必须填写串口（如 COM4 或 /dev/ttyUSB0），"
                     "可在串口列表中查看本机可用串口")
        if len(serial_port) > 64 or any(
                ch.isspace() or ord(ch) < 0x20 for ch in serial_port):
            raise HTTPException(400, f"串口名称不合法：{serial_port}")
    try:
        baudrate = 9600 if body.baudrate is None else int(body.baudrate)
    except (TypeError, ValueError):
        raise HTTPException(400, f"波特率不合法：{body.baudrate}") from None
    if baudrate <= 0 or baudrate > 10000000:
        raise HTTPException(
            400, "波特率必须是正整数（常用 9600/19200/38400/57600/115200）")
    if body.data_bits not in (5, 6, 7, 8):
        raise HTTPException(400, "数据位必须是 5/6/7/8")
    parity = (body.parity or "N").strip().upper()
    if parity not in ("N", "E", "O", "M", "S"):
        raise HTTPException(400, "校验位必须是 N/E/O/M/S 之一")
    if body.stop_bits not in (1, 2):
        raise HTTPException(400, "停止位必须是 1 或 2")
    if not 1 <= int(body.port or 22) <= 65535:
        raise HTTPException(400, "SSH 端口应在 1-65535 之间")
    return {"connection_type": connection_type, "ip": ip,
            "serial_port": serial_port, "baudrate": baudrate,
            "data_bits": body.data_bits, "parity": parity,
            "stop_bits": body.stop_bits}


def _public_device(d: dict) -> dict:
    """台账回显：含连接字段与密码是否已设置，绝不返回任何密码/密文。"""
    public = {k: d.get(k) for k in (
        "id", "name", "vendor", "model", "ip", "port", "username", "group_name",
        "tags", "status", "last_seen", "last_check", "is_mock", "remark", "created_at")}
    public.update({
        "connection_type": d.get("connection_type") or "ssh",
        "serial_port": d.get("serial_port") or "",
        "baudrate": d.get("baudrate") or 9600,
        "data_bits": d.get("data_bits") or 8,
        "parity": d.get("parity") or "N",
        "stop_bits": d.get("stop_bits") or 1,
        "has_password": bool(d.get("password_enc")),
        "has_enable_password": bool(d.get("enable_password_enc")),
        "has_console_new_password": bool(d.get("console_new_password_enc")),
    })
    return public


@app.get("/api/devices")
def list_devices(request: Request):
    current_session(request)
    return [_public_device(d) for d in
            db.query("SELECT * FROM devices ORDER BY group_name, name")]


@app.post("/api/devices")
def create_device(body: DeviceBody, request: Request):
    sess = require_admin(request)
    fields = _validate_device_body(body)
    device_id = db.execute(
        "INSERT INTO devices(name, vendor, model, ip, port, username, password_enc,"
        " group_name, tags, is_mock, remark, created_at, connection_type,"
        " serial_port, baudrate, data_bits, parity, stop_bits, enable_password_enc,"
        " console_new_password_enc)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (body.name.strip(), body.vendor, body.model, fields["ip"], body.port,
         body.username, crypto.encrypt_text(sess["fernet_key"], body.password),
         body.group_name or "默认分组", body.tags, body.remark, db.now_iso(),
         fields["connection_type"], fields["serial_port"], fields["baudrate"],
         fields["data_bits"], fields["parity"], fields["stop_bits"],
         crypto.encrypt_text(sess["fernet_key"], body.enable_password),
         crypto.encrypt_text(sess["fernet_key"], body.console_new_password)))
    target = fields["ip"] or fields["serial_port"]
    db.audit(sess["username"], "添加设备",
             f"{body.name}（{fields['connection_type']} {target}）")
    return {"ok": True, "id": device_id}


@app.put("/api/devices/{device_id}")
def update_device(device_id: int, body: DeviceBody, request: Request):
    sess = require_admin(request)
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not device:
        raise HTTPException(404, "设备不存在")
    fields = _validate_device_body(body)
    password_enc = device["password_enc"]
    if body.password:
        password_enc = crypto.encrypt_text(sess["fernet_key"], body.password)
    enable_password_enc = device.get("enable_password_enc") or ""
    if body.enable_password:
        enable_password_enc = crypto.encrypt_text(sess["fernet_key"],
                                                  body.enable_password)
    console_new_password_enc = device.get("console_new_password_enc") or ""
    if body.console_new_password:
        console_new_password_enc = crypto.encrypt_text(
            sess["fernet_key"], body.console_new_password)
    db.execute(
        "UPDATE devices SET name=?, vendor=?, model=?, ip=?, port=?, username=?,"
        " password_enc=?, group_name=?, tags=?, remark=?, connection_type=?,"
        " serial_port=?, baudrate=?, data_bits=?, parity=?, stop_bits=?,"
        " enable_password_enc=?, console_new_password_enc=? WHERE id=?",
        (body.name.strip(), body.vendor, body.model, fields["ip"], body.port,
         body.username, password_enc, body.group_name or "默认分组", body.tags,
         body.remark, fields["connection_type"], fields["serial_port"],
         fields["baudrate"], fields["data_bits"], fields["parity"],
         fields["stop_bits"], enable_password_enc, console_new_password_enc, device_id))
    target = fields["ip"] or fields["serial_port"]
    db.audit(sess["username"], "修改设备",
             f"{body.name}（{fields['connection_type']} {target}）")
    return {"ok": True}


@app.delete("/api/devices/{device_id}")
def delete_device(device_id: int, request: Request):
    sess = require_admin(request)
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not device:
        raise HTTPException(404, "设备不存在")
    if console_service.port_occupancy(device)["occupied"]:
        raise HTTPException(
            409, "该设备串口正被终端/捕获等会话占用，请先结束会话再删除")
    db.execute("DELETE FROM devices WHERE id=?", (device_id,))
    db.audit(sess["username"], "删除设备", f"{device['name']}（{device['ip']}）")
    return {"ok": True}


@app.post("/api/devices/{device_id}/test")
def test_device(device_id: int, request: Request):
    sess = require_admin(request)
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not device:
        raise HTTPException(404, "设备不存在")
    password = crypto.decrypt_text(sess["fernet_key"], device["password_enc"])
    transport = console_service.make_transport_compat(
        device, password, sess["fernet_key"])
    try:
        output = transport.test_connection(device["vendor"])
        db.execute("UPDATE devices SET status='online', last_seen=?, last_check=?"
                   " WHERE id=?", (db.now_iso(), db.now_iso(), device_id))
        db.audit(sess["username"], "连通性测试", f"{device['name']} 成功")
        result = {"ok": True, "output": output[:2000],
                  "connection_type": device.get("connection_type") or "ssh"}
        console_info = {}
        for attr in ("banner", "detected_vendor", "detected_model", "prompt"):
            value = getattr(transport, attr, "")
            if value:
                console_info[attr] = str(value)[:2000]
        if console_info or result["connection_type"] == "console":
            result["console"] = console_info
            result.update({k: console_info.get(k, "") for k in
                           ("banner", "detected_vendor", "detected_model", "prompt")})
        return result
    except Exception as e:  # noqa: BLE001
        db.execute("UPDATE devices SET status='offline', last_check=? WHERE id=?",
                   (db.now_iso(), device_id))
        db.audit(sess["username"], "连通性测试", f"{device['name']} 失败：{e}")
        return {"ok": False, "error": str(e)}
    finally:
        transport.close()


class ImportBody(BaseModel):
    csv_text: str


@app.get("/api/devices/import/template")
def import_template(request: Request):
    current_session(request)
    from . import devices_io
    return PlainTextResponse(
        devices_io.csv_template(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=devices-template.csv"})


@app.post("/api/devices/import")
def import_devices(body: ImportBody, request: Request):
    sess = require_admin(request)
    from . import devices_io
    try:
        return devices_io.import_csv(body.csv_text, sess["fernet_key"], sess["username"])
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


class ScanBody(BaseModel):
    subnet: str


@app.post("/api/discovery/scan")
def discovery_scan(body: ScanBody, request: Request):
    sess = require_admin(request)
    from . import discovery
    try:
        result = discovery.scan_subnet(body.subnet.strip())
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    db.audit(sess["username"], "网段扫描",
             f"{body.subnet}：发现候选 {len(result.get('candidates', []))} 台")
    return result


class DiscoveryAddBody(BaseModel):
    candidates: list[dict]
    group_name: str = "默认分组"
    username: str = ""
    password: str = ""


@app.post("/api/discovery/add")
def discovery_add(body: DiscoveryAddBody, request: Request):
    sess = require_admin(request)
    created = skipped = 0
    for cand in body.candidates:
        ip = str(cand.get("ip", "")).strip()
        if not ip or db.query_one("SELECT id FROM devices WHERE ip=?", (ip,)):
            skipped += 1
            continue
        vendor = cand.get("vendor_guess") or "huawei"
        if vendor not in VENDORS:
            vendor = "huawei"
        db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username, password_enc,"
            " group_name, tags, is_mock, remark, created_at)"
            " VALUES (?, ?, '', ?, 22, ?, ?, ?, '扫描发现', 0, '网段扫描发现', ?)",
            (str(cand.get("name") or f"设备-{ip}"), vendor, ip, body.username,
             crypto.encrypt_text(sess["fernet_key"], body.password),
             body.group_name or "默认分组", db.now_iso()))
        created += 1
    db.audit(sess["username"], "扫描加入台账", f"新增 {created} 台，跳过 {skipped} 台")
    return {"ok": True, "created": created, "skipped": skipped}


@app.post("/api/devices/health-check")
def health_check(request: Request):
    sess = require_admin(request)
    from . import devices_io
    result = devices_io.probe_health(sess["fernet_key"])
    db.audit(sess["username"], "手动探活",
             f"检查 {result.get('checked')} 台，在线 {result.get('online')}，"
             f"离线 {result.get('offline')}")
    return result


@app.post("/api/demo/load")
def load_demo(request: Request):
    """一键载入演示设备（3 台 SSH + 1 台 Console 演示设备），
    并为每台预置一份配置备份（便于体验 diff）。"""
    sess = require_admin(request)
    mocks = list(MOCK_DEVICES)
    console_mock = getattr(mock_data_module, "MOCK_CONSOLE_DEVICE", None)
    if isinstance(console_mock, dict) and console_mock.get("mock_key"):
        mocks.append(console_mock)
    created = []
    for mock in mocks:
        existing = db.query_one("SELECT * FROM devices WHERE mock_key=?",
                                (mock["mock_key"],))
        if existing:
            # 旧版本已载入的演示设备回填 Console 连接字段
            if mock.get("connection_type") == "console" and \
                    (existing.get("connection_type") or "ssh") != "console":
                db.execute(
                    "UPDATE devices SET connection_type='console', serial_port=?,"
                    " baudrate=?, data_bits=?, parity=?, stop_bits=? WHERE id=?",
                    (mock.get("serial_port") or "",
                     int(mock.get("baudrate") or 9600),
                     int(mock.get("data_bits") or 8), mock.get("parity") or "N",
                     int(mock.get("stop_bits") or 1), existing["id"]))
            continue
        connection_type = mock.get("connection_type") or (
            "console" if mock["mock_key"] == "mock_console_huawei" else "ssh")
        device_id = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username, password_enc,"
            " group_name, tags, status, last_seen, is_mock, mock_key, remark,"
            " created_at, connection_type, serial_port, baudrate, data_bits,"
            " parity, stop_bits, enable_password_enc)"
            " VALUES (?, ?, ?, ?, 22, ?, '', ?, '演示', 'online', ?, 1, ?,"
            " '演示设备（模拟数据）', ?, ?, ?, ?, ?, ?, ?, '')",
            (mock.get("name") or mock["mock_key"], mock.get("vendor") or "huawei",
             mock.get("model") or "", mock.get("ip") or "",
             mock.get("username") or "demo",
             mock.get("group_name") or "演示环境", db.now_iso(), mock["mock_key"],
             db.now_iso(), connection_type, mock.get("serial_port") or "",
             int(mock.get("baudrate") or 9600), int(mock.get("data_bits") or 8),
             mock.get("parity") or "N", int(mock.get("stop_bits") or 1)))
        created.append(device_id)
        try:
            inspection.backup_one(device_id, sess["fernet_key"], sess["username"],
                                  source="demo")
        except Exception:  # noqa: BLE001 - 预置备份失败不阻断载入
            pass
    db.audit(sess["username"], "载入演示设备", f"新增 {len(created)} 台")
    return {"ok": True, "created": len(created)}


# ------------------------------------------------------------------ 巡检中心

class InspectionBody(BaseModel):
    device_ids: list[int] | None = None
    template_id: int | None = None


@app.post("/api/inspections/run")
def run_inspection(body: InspectionBody, request: Request):
    sess = require_admin(request)
    if not db.query_one("SELECT id FROM devices LIMIT 1"):
        raise HTTPException(400, "台账为空，请先添加设备或载入演示设备")
    return inspection.run_inspection(body.device_ids, sess["fernet_key"],
                                     sess["username"], template_id=body.template_id)


@app.get("/api/inspections")
def list_inspections(request: Request, limit: int = 50):
    current_session(request)
    rows = db.query("SELECT * FROM inspections ORDER BY id DESC LIMIT ?",
                    (min(limit, 200),))
    return [{"id": r["id"], "started_at": r["started_at"],
             "finished_at": r["finished_at"], "status": r["status"],
             "trigger": r.get("trigger") or "manual",
             "template_id": r.get("template_id"),
             "summary": db.loads(r["summary_json"], {})} for r in rows]


@app.get("/api/inspections/{inspection_id}")
def get_inspection(inspection_id: int, request: Request):
    current_session(request)
    report = inspection.get_report(inspection_id)
    if not report:
        raise HTTPException(404, "巡检记录不存在")
    return report


@app.get("/api/inspections/{inspection_id}/export")
def export_inspection(inspection_id: int, request: Request, format: str = "md"):
    current_session(request)
    if format not in ("md", "html"):
        raise HTTPException(400, "format 只能是 md 或 html")
    try:
        content = inspection.export_report(inspection_id, format)
    except ValueError as e:
        raise HTTPException(404, str(e)) from e
    media = "text/markdown; charset=utf-8" if format == "md" else "text/html; charset=utf-8"
    return PlainTextResponse(
        content, media_type=media,
        headers={"Content-Disposition":
                 f"attachment; filename=inspection-{inspection_id}.{format}"})


@app.get("/api/trends")
def get_trends(request: Request, device_id: int, metric: str = "cpu", days: int = 30):
    current_session(request)
    if metric not in ("cpu", "memory", "errors"):
        raise HTTPException(400, "metric 只能是 cpu/memory/errors")
    return inspection.trend(device_id, metric, days)


class TemplateBody(BaseModel):
    name: str
    items: list[str]
    thresholds: dict = {}


def _public_template(r: dict) -> dict:
    return {"id": r["id"], "name": r["name"], "items": db.loads(r["items_json"], []),
            "thresholds": db.loads(r["thresholds_json"], {}),
            "is_default": bool(r["is_default"]), "created_at": r["created_at"],
            "item_labels": ITEM_LABELS}


@app.get("/api/inspection-templates")
def list_templates(request: Request):
    current_session(request)
    return [_public_template(r) for r in
            db.query("SELECT * FROM inspection_templates ORDER BY id")]


@app.post("/api/inspection-templates")
def create_template(body: TemplateBody, request: Request):
    sess = require_admin(request)
    items = [i for i in body.items if i in ITEM_LABELS]
    if not body.name.strip() or not items:
        raise HTTPException(400, "模板名称不能为空，且至少勾选一个采集项")
    tid = db.execute(
        "INSERT INTO inspection_templates(name, items_json, thresholds_json, is_default,"
        " created_at) VALUES (?, ?, ?, 0, ?)",
        (body.name.strip(), db.dumps(items), db.dumps(body.thresholds), db.now_iso()))
    db.audit(sess["username"], "创建巡检模板", body.name)
    return {"ok": True, "id": tid}


@app.put("/api/inspection-templates/{template_id}")
def update_template(template_id: int, body: TemplateBody, request: Request):
    sess = require_admin(request)
    if not db.query_one("SELECT id FROM inspection_templates WHERE id=?", (template_id,)):
        raise HTTPException(404, "模板不存在")
    items = [i for i in body.items if i in ITEM_LABELS]
    if not items:
        raise HTTPException(400, "至少勾选一个采集项")
    db.execute(
        "UPDATE inspection_templates SET name=?, items_json=?, thresholds_json=? WHERE id=?",
        (body.name.strip(), db.dumps(items), db.dumps(body.thresholds), template_id))
    db.audit(sess["username"], "修改巡检模板", body.name)
    return {"ok": True}


@app.delete("/api/inspection-templates/{template_id}")
def delete_template(template_id: int, request: Request):
    sess = require_admin(request)
    row = db.query_one("SELECT * FROM inspection_templates WHERE id=?", (template_id,))
    if not row:
        raise HTTPException(404, "模板不存在")
    if row["is_default"]:
        raise HTTPException(400, "默认模板不可删除")
    db.execute("DELETE FROM inspection_templates WHERE id=?", (template_id,))
    db.audit(sess["username"], "删除巡检模板", row["name"])
    return {"ok": True}


# ------------------------------------------------------------------ 定时计划

class ScheduleBody(BaseModel):
    name: str
    kind: str = "inspection"
    device_ids: list[int] = []
    template_id: int | None = None
    schedule_type: str = "daily"
    time_of_day: str = "08:00"
    weekday: int = 1
    interval_hours: float = 24
    enabled: bool = True


def _public_schedule(r: dict) -> dict:
    return {**r, "device_ids": db.loads(r.get("device_ids_json") or "[]", []),
            "enabled": bool(r["enabled"])}


def _validate_schedule(body: ScheduleBody):
    if body.kind not in ("inspection", "backup", "report_weekly", "report_monthly"):
        raise HTTPException(400, "计划类型不合法")
    if body.schedule_type not in ("daily", "weekly", "interval"):
        raise HTTPException(400, "调度方式只能是 daily/weekly/interval")
    if body.schedule_type in ("daily", "weekly"):
        try:
            hh, mm = body.time_of_day.split(":")
            assert 0 <= int(hh) <= 23 and 0 <= int(mm) <= 59
        except (ValueError, AssertionError):
            raise HTTPException(400, "执行时间格式应为 HH:MM") from None
    if body.schedule_type == "weekly" and not 1 <= body.weekday <= 7:
        raise HTTPException(400, "星期应为 1（周一）到 7（周日）")
    if body.schedule_type == "interval" and body.interval_hours <= 0:
        raise HTTPException(400, "间隔小时数必须大于 0")


@app.get("/api/schedules")
def list_schedules(request: Request):
    current_session(request)
    return [_public_schedule(r) for r in
            db.query("SELECT * FROM schedules ORDER BY id")]


@app.post("/api/schedules")
def create_schedule(body: ScheduleBody, request: Request):
    sess = require_admin(request)
    _validate_schedule(body)
    from . import scheduler
    sid = db.execute(
        "INSERT INTO schedules(name, kind, device_ids_json, template_id, schedule_type,"
        " time_of_day, weekday, interval_hours, enabled, created_by, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (body.name.strip(), body.kind, db.dumps(body.device_ids), body.template_id,
         body.schedule_type, body.time_of_day, body.weekday, body.interval_hours,
         1 if body.enabled else 0, sess["username"], db.now_iso()))
    row = db.query_one("SELECT * FROM schedules WHERE id=?", (sid,))
    db.execute("UPDATE schedules SET next_run_at=? WHERE id=?",
               (scheduler.compute_next_run(row), sid))
    db.audit(sess["username"], "创建定时计划", f"{body.name}（{body.kind}）")
    return {"ok": True, "id": sid}


@app.put("/api/schedules/{schedule_id}")
def update_schedule(schedule_id: int, body: ScheduleBody, request: Request):
    sess = require_admin(request)
    if not db.query_one("SELECT id FROM schedules WHERE id=?", (schedule_id,)):
        raise HTTPException(404, "计划不存在")
    _validate_schedule(body)
    from . import scheduler
    db.execute(
        "UPDATE schedules SET name=?, kind=?, device_ids_json=?, template_id=?,"
        " schedule_type=?, time_of_day=?, weekday=?, interval_hours=?, enabled=?"
        " WHERE id=?",
        (body.name.strip(), body.kind, db.dumps(body.device_ids), body.template_id,
         body.schedule_type, body.time_of_day, body.weekday, body.interval_hours,
         1 if body.enabled else 0, schedule_id))
    row = db.query_one("SELECT * FROM schedules WHERE id=?", (schedule_id,))
    db.execute("UPDATE schedules SET next_run_at=? WHERE id=?",
               (scheduler.compute_next_run(row), schedule_id))
    db.audit(sess["username"], "修改定时计划", body.name)
    return {"ok": True}


@app.delete("/api/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, request: Request):
    sess = require_admin(request)
    row = db.query_one("SELECT * FROM schedules WHERE id=?", (schedule_id,))
    if not row:
        raise HTTPException(404, "计划不存在")
    db.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
    db.audit(sess["username"], "删除定时计划", row["name"])
    return {"ok": True}


@app.post("/api/schedules/{schedule_id}/run")
def run_schedule(schedule_id: int, request: Request):
    sess = require_admin(request)
    from . import scheduler
    try:
        return scheduler.run_schedule_now(schedule_id, sess["fernet_key"],
                                          sess["username"])
    except ValueError as e:
        raise HTTPException(404, str(e)) from e


# ------------------------------------------------------------------ 拓扑

@app.get("/api/topology")
def get_topology(request: Request):
    current_session(request)
    return inspection.build_topology()


class OverrideBody(BaseModel):
    kind: str
    source: str = ""
    target: str = ""
    source_interface: str = ""
    target_interface: str = ""


@app.get("/api/topology/overrides")
def list_overrides(request: Request):
    current_session(request)
    return db.query("SELECT * FROM topology_overrides ORDER BY id DESC")


@app.post("/api/topology/overrides")
def create_override(body: OverrideBody, request: Request):
    sess = require_admin(request)
    if body.kind not in ("add_link", "remove_link", "hide_node"):
        raise HTTPException(400, "修正类型不合法")
    oid = db.execute(
        "INSERT INTO topology_overrides(kind, source, target, source_interface,"
        " target_interface, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (body.kind, body.source, body.target, body.source_interface,
         body.target_interface, db.now_iso()))
    db.audit(sess["username"], "拓扑手动修正",
             f"{body.kind} {body.source}->{body.target}")
    return {"ok": True, "id": oid}


@app.delete("/api/topology/overrides/{override_id}")
def delete_override(override_id: int, request: Request):
    sess = require_admin(request)
    db.execute("DELETE FROM topology_overrides WHERE id=?", (override_id,))
    db.audit(sess["username"], "删除拓扑修正", f"#{override_id}")
    return {"ok": True}


# ------------------------------------------------------------------ 配置管理

@app.post("/api/devices/{device_id}/backup")
def backup_config(device_id: int, request: Request):
    sess = require_admin(request)
    try:
        result = inspection.backup_one(device_id, sess["fernet_key"],
                                       sess["username"], source="manual")
    except ValueError as e:
        raise HTTPException(502, str(e)) from e
    return {"ok": True, **result}


class BackupAllBody(BaseModel):
    device_ids: list[int] | None = None


@app.post("/api/backups/run")
def backup_all(body: BackupAllBody, request: Request):
    sess = require_admin(request)
    return inspection.backup_devices(body.device_ids, sess["fernet_key"],
                                     sess["username"], source="manual")


@app.get("/api/backups")
def list_backups(request: Request, device_id: int | None = None):
    current_session(request)
    if device_id:
        return db.query("SELECT * FROM config_backups WHERE device_id=? ORDER BY id DESC",
                        (device_id,))
    return db.query("SELECT * FROM config_backups ORDER BY id DESC LIMIT 200")


@app.get("/api/backups/diff")
def backup_diff(request: Request, a: int, b: int):
    current_session(request)
    texts = []
    for backup_id in (a, b):
        row = db.query_one("SELECT * FROM config_backups WHERE id=?", (backup_id,))
        if not row:
            raise HTTPException(404, f"备份 {backup_id} 不存在")
        path = db.CONFIG_DIR / str(row["device_id"]) / row["filename"]
        if not path.exists():
            raise HTTPException(404, "备份文件已丢失")
        texts.append((row, path.read_text(encoding="utf-8", errors="replace").splitlines()))
    diff = list(difflib.unified_diff(
        texts[0][1], texts[1][1],
        fromfile=f"{texts[0][0]['device_name']} {texts[0][0]['created_at']}",
        tofile=f"{texts[1][0]['device_name']} {texts[1][0]['created_at']}", lineterm=""))
    lines = []
    for line in diff:
        kind = "ctx"
        if line.startswith("+") and not line.startswith("+++"):
            kind = "add"
        elif line.startswith("-") and not line.startswith("---"):
            kind = "del"
        elif line.startswith("@@"):
            kind = "hunk"
        lines.append({"kind": kind, "text": line})
    return {"lines": lines, "changed": any(l["kind"] in ("add", "del") for l in lines)}


@app.get("/api/backups/{backup_id}/content")
def backup_content(backup_id: int, request: Request):
    current_session(request)
    row = db.query_one("SELECT * FROM config_backups WHERE id=?", (backup_id,))
    if not row:
        raise HTTPException(404, "备份不存在")
    path = db.CONFIG_DIR / str(row["device_id"]) / row["filename"]
    if not path.exists():
        raise HTTPException(404, "备份文件已丢失")
    return {"filename": row["filename"], "created_at": row["created_at"],
            "content": path.read_text(encoding="utf-8", errors="replace")}


# 合规检查
@app.get("/api/compliance/rules")
def compliance_rules(request: Request):
    current_session(request)
    rows = db.query("SELECT * FROM compliance_rules ORDER BY id")
    for r in rows:
        r["patterns"] = db.loads(r.pop("patterns_json"), [])
        r["enabled"] = bool(r["enabled"])
    return rows


class RuleBody(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: str | None = None
    patterns: list[str] | None = None
    enabled: bool | None = None
    weight: int | None = None


@app.put("/api/compliance/rules/{rule_id}")
def update_rule(rule_id: int, body: RuleBody, request: Request):
    sess = require_admin(request)
    row = db.query_one("SELECT * FROM compliance_rules WHERE id=?", (rule_id,))
    if not row:
        raise HTTPException(404, "规则不存在")
    data = body.model_dump(exclude_none=True)
    if "patterns" in data:
        import re as _re
        for pat in data["patterns"]:
            try:
                _re.compile(pat)
            except _re.error as e:
                raise HTTPException(400, f"正则不合法：{pat}（{e}）") from e
        data["patterns_json"] = db.dumps(data.pop("patterns"))
    if "enabled" in data:
        data["enabled"] = 1 if data["enabled"] else 0
    if data:
        sets = ", ".join(f"{k}=?" for k in data)
        db.execute(f"UPDATE compliance_rules SET {sets} WHERE id=?",
                   (*data.values(), rule_id))
    db.audit(sess["username"], "修改合规规则", row["name"])
    return {"ok": True}


class ComplianceRunBody(BaseModel):
    device_ids: list[int] | None = None
    source: str = "live"


@app.post("/api/compliance/run")
def compliance_run(body: ComplianceRunBody, request: Request):
    sess = require_admin(request)
    from . import compliance
    try:
        return compliance.run_compliance(body.device_ids, sess["fernet_key"],
                                         sess["username"], source=body.source)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/api/compliance/runs")
def compliance_runs(request: Request):
    current_session(request)
    rows = db.query("SELECT * FROM compliance_runs ORDER BY id DESC LIMIT 50")
    return [{**r, "summary": db.loads(r["summary_json"], {})} for r in rows]


@app.get("/api/compliance/runs/{run_id}")
def compliance_run_detail(run_id: int, request: Request):
    current_session(request)
    from . import compliance
    run = compliance.get_run(run_id)
    if not run:
        raise HTTPException(404, "合规检查记录不存在")
    return run


# 配置下发（门禁流程）
class DeployJobBody(BaseModel):
    title: str
    config_text: str
    device_ids: list[int]


@app.post("/api/deploy/jobs")
def deploy_create(body: DeployJobBody, request: Request):
    sess = require_admin(request)
    from . import deploy
    try:
        return deploy.create_job(body.title, body.config_text, body.device_ids,
                                 sess["username"])
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/api/deploy/jobs")
def deploy_list(request: Request):
    current_session(request)
    rows = db.query("SELECT id, created_at, created_by, title, status, summary_json"
                    " FROM deploy_jobs ORDER BY id DESC LIMIT 50")
    return [{**r, "summary": db.loads(r.pop("summary_json"), {})} for r in rows]


@app.get("/api/deploy/jobs/{job_id}")
def deploy_detail(job_id: int, request: Request):
    current_session(request)
    from . import deploy
    job = deploy.get_job(job_id)
    if not job:
        raise HTTPException(404, "下发任务不存在")
    return job


class DeployExecuteBody(BaseModel):
    confirm_text: str


@app.post("/api/deploy/jobs/{job_id}/execute")
def deploy_execute(job_id: int, body: DeployExecuteBody, request: Request):
    sess = require_admin(request)
    if body.confirm_text.strip() != "确认下发":
        raise HTTPException(400, "二次确认未通过：请输入「确认下发」后再执行")
    from . import deploy
    try:
        return deploy.execute_job(job_id, sess["fernet_key"], sess["username"])
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


class DeployRollbackBody(BaseModel):
    device_id: int | None = None


@app.post("/api/deploy/jobs/{job_id}/rollback")
def deploy_rollback(job_id: int, body: DeployRollbackBody, request: Request):
    sess = require_admin(request)
    from . import deploy
    try:
        return deploy.rollback_job(job_id, sess["fernet_key"], sess["username"],
                                   device_id=body.device_id)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


class DraftBody(BaseModel):
    requirement: str
    vendor: str = "huawei"


@app.post("/api/deploy/draft")
def deploy_draft(body: DraftBody, request: Request):
    sess = require_admin(request)
    from . import deploy
    return deploy.draft_config(body.requirement, body.vendor, sess["fernet_key"])


# ------------------------------------------------------------------ 告警中心

@app.get("/api/alerts")
def list_alerts(request: Request, status: str | None = None,
                level: str | None = None, limit: int = 200):
    current_session(request)
    from . import alerts
    return alerts.list_alerts(status=status, level=level, limit=min(limit, 500))


@app.get("/api/alerts/unread-count")
def alerts_unread(request: Request):
    current_session(request)
    from . import alerts
    return {"count": alerts.unread_count()}


@app.post("/api/alerts/{alert_id}/ack")
def alert_ack(alert_id: int, request: Request):
    sess = current_session(request)
    from . import alerts
    alerts.ack_alert(alert_id, sess["username"])
    return {"ok": True}


@app.post("/api/alerts/ack-all")
def alert_ack_all(request: Request):
    sess = current_session(request)
    from . import alerts
    return {"ok": True, "acked": alerts.ack_all(sess["username"])}


@app.post("/api/alerts/test-notify")
def alert_test_notify(request: Request):
    sess = require_admin(request)
    from . import alerts
    result = alerts.send_test_notification(sess["fernet_key"])
    db.audit(sess["username"], "告警测试通知", result.get("message", "")[:200])
    return result


# ------------------------------------------------------------------ 性能监控

class TrafficBody(BaseModel):
    device_ids: list[int] | None = None
    interval_sec: float = 5


@app.post("/api/monitor/traffic")
def monitor_traffic(body: TrafficBody, request: Request):
    sess = require_admin(request)
    from . import monitor
    try:
        return monitor.collect_traffic(body.device_ids, sess["fernet_key"],
                                       sess["username"],
                                       interval_sec=body.interval_sec)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/api/monitor/traffic/top")
def monitor_traffic_top(request: Request, hours: int = 24):
    current_session(request)
    from . import monitor
    return monitor.traffic_top(hours=hours)


@app.get("/api/monitor/optical")
def monitor_optical(request: Request, device_id: int):
    sess = require_admin(request)
    from . import monitor
    try:
        return monitor.collect_optical(device_id, sess["fernet_key"], sess["username"])
    except ValueError as e:
        raise HTTPException(404, str(e)) from e


# ------------------------------------------------------------------ 故障剧本

@app.get("/api/playbooks")
def list_playbooks(request: Request):
    current_session(request)
    from . import playbooks
    return playbooks.list_playbooks()


class PlaybookRunBody(BaseModel):
    device_id: int
    params: dict = {}


@app.post("/api/playbooks/{key}/run")
def run_playbook(key: str, body: PlaybookRunBody, request: Request):
    sess = require_admin(request)
    from . import playbooks
    try:
        return playbooks.run_playbook(key, body.device_id, sess["fernet_key"],
                                      sess["username"], params=body.params)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


# ------------------------------------------------------------------ 知识库

@app.get("/api/kb/docs")
def kb_docs(request: Request):
    current_session(request)
    from . import kb
    return kb.list_docs()


@app.post("/api/kb/docs")
async def kb_upload(request: Request, file: UploadFile = File(...)):
    sess = require_admin(request)
    from . import kb
    data = await file.read()
    if len(data) > 50 * 1024 * 1024:
        raise HTTPException(400, "文件超过 50MB 上限")
    try:
        result = kb.ingest(file.filename or "未命名文档", data, sess["fernet_key"])
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    db.audit(sess["username"], "知识库导入",
             f"{file.filename}：{result.get('chunk_count')} 块（{result.get('embed_status')}）")
    return result


@app.delete("/api/kb/docs/{doc_id}")
def kb_delete(doc_id: int, request: Request):
    sess = require_admin(request)
    from . import kb
    kb.delete_doc(doc_id)
    db.audit(sess["username"], "知识库删除", f"文档 #{doc_id}")
    return {"ok": True}


class KBSearchBody(BaseModel):
    query: str
    top_k: int = 5


@app.post("/api/kb/search")
def kb_search(body: KBSearchBody, request: Request):
    sess = current_session(request)
    from . import kb
    return {"results": kb.search(body.query, top_k=body.top_k,
                                 fernet_key=sess.get("fernet_key"))}


# ------------------------------------------------------------------ 报表中心

class ReportBody(BaseModel):
    kind: str = "weekly"


@app.post("/api/reports/generate")
def report_generate(body: ReportBody, request: Request):
    sess = require_admin(request)
    if body.kind not in ("weekly", "monthly"):
        raise HTTPException(400, "报表类型只能是 weekly 或 monthly")
    from . import reports
    return reports.generate_report(body.kind, sess["username"])


@app.get("/api/reports")
def report_list(request: Request):
    current_session(request)
    from . import reports
    return reports.list_reports()


@app.get("/api/reports/{report_id}")
def report_detail(report_id: int, request: Request):
    current_session(request)
    from . import reports
    report = reports.get_report(report_id)
    if not report:
        raise HTTPException(404, "报表不存在")
    return report


@app.get("/api/reports/{report_id}/export")
def report_export(report_id: int, request: Request, format: str = "md"):
    current_session(request)
    if format not in ("md", "html"):
        raise HTTPException(400, "format 只能是 md 或 html")
    from . import reports
    try:
        content = reports.export_report(report_id, format)
    except ValueError as e:
        raise HTTPException(404, str(e)) from e
    media = "text/markdown; charset=utf-8" if format == "md" else "text/html; charset=utf-8"
    return PlainTextResponse(
        content, media_type=media,
        headers={"Content-Disposition":
                 f"attachment; filename=report-{report_id}.{format}"})


# ------------------------------------------------------------------ 对话助手与 LLM

class ChatImageBody(BaseModel):
    media_type: str = ""
    data: str = ""          # base64（可带 data URL 前缀），服务端校验格式/大小/魔数
    name: str = ""


class ChatBody(BaseModel):
    message: str
    history: list[dict] = []
    images: list[ChatImageBody] = []   # 截图粘贴，最多 4 张 png/jpg/webp
    device_id: int | None = None       # 工作台当前设备（整段配置默认下发目标）


@app.post("/api/chat")
def chat(body: ChatBody, request: Request):
    sess = current_session(request)
    ctx = {"username": sess["username"], "fernet_key": sess.get("fernet_key"),
           "role": sess.get("role"), "device_id": body.device_id}
    try:
        return agent.run_agent(ctx, body.history, body.message,
                               images=[i.model_dump() for i in body.images])
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


# ------------------------------------------------------------------ 命令审批与工作台
# 分级口径见 app/approvals.py：只读直达执行、变更建 pending 单待管理员批准、
# 危险直接拦截。只读角色可执行只读命令与查看队列，变更提案/批准/拒绝需管理员。

class ApprovalSubmitBody(BaseModel):
    device_id: int
    command: str = ""
    command_sequence: list[str] = []  # 完整变更序列，逐行含视图导航
    target_interface: str = ""        # 裸接口命令的目标接口，如 Vlanif1
    target_context: str = ""          # ACL/OSPF/BGP/用户界面等目标上下文
    verification_commands: list[str] = []  # 执行后只读校验命令
    source: str = "manual"          # agent | manual
    context: str = ""               # Agent 理由 / 手动备注


class ApprovalRejectBody(BaseModel):
    reason: str = ""


def _approval_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except approvals.ApprovalError as e:
        raise HTTPException(e.status, e.detail) from e


def _submit_command(body: ApprovalSubmitBody, request: Request):
    sess = current_session(request)
    return _approval_call(
        approvals.submit_command, body.device_id, body.command,
        command_sequence=body.command_sequence,
        target_interface=body.target_interface,
        target_context=body.target_context,
        verification_commands=body.verification_commands,
        source=body.source, context=body.context,
        username=sess["username"], role=sess.get("role") or "readonly",
        fernet_key=sess.get("fernet_key"))


@app.post("/api/approvals")
def create_approval(body: ApprovalSubmitBody, request: Request):
    """命令/序列统一入口：只读直达、变更序列建 pending、危险拦截、
    缺目标上下文事前返回 needs_input（不建单）。"""
    return _submit_command(body, request)


@app.post("/api/workbench/exec")
def workbench_exec(body: ApprovalSubmitBody, request: Request):
    """工作台手动命令入口，与 POST /api/approvals 同一分级逻辑与返回结构。"""
    return _submit_command(body, request)


@app.get("/api/approvals")
def list_approvals(request: Request, status: str | None = None,
                   device_id: int | None = None, limit: int = 100):
    current_session(request)
    return _approval_call(approvals.list_approvals, status=status,
                          device_id=device_id, limit=limit)


@app.get("/api/approvals/{approval_id}")
def get_approval(approval_id: int, request: Request):
    current_session(request)
    return _approval_call(approvals.get_approval, approval_id)


class ApprovalApproveBody(BaseModel):
    confirm_high_risk: bool = False   # 高风险单二次确认（已知风险）


@app.post("/api/approvals/{approval_id}/approve")
def approve_approval(approval_id: int, request: Request,
                     body: ApprovalApproveBody | None = None):
    sess = require_admin(request)
    return _approval_call(approvals.approve, approval_id,
                          username=sess["username"],
                          fernet_key=sess.get("fernet_key"),
                          confirm_high_risk=bool(body and body.confirm_high_risk))


@app.post("/api/approvals/{approval_id}/reject")
def reject_approval(approval_id: int, request: Request,
                    body: ApprovalRejectBody | None = None):
    sess = require_admin(request)
    return _approval_call(approvals.reject, approval_id,
                          username=sess["username"],
                          reason=(body.reason if body else ""))


@app.post("/api/approvals/{approval_id}/rollback-proposal")
def rollback_proposal(approval_id: int, request: Request):
    """把回退序列生成新的待审批单，绝不直接执行回退。"""
    sess = require_admin(request)
    return _approval_call(
        approvals.propose_rollback, approval_id,
        username=sess["username"], role=sess.get("role") or "readonly",
        fernet_key=sess.get("fernet_key"))


@app.get("/api/workbench/device-status/{device_id}")
def workbench_device_status(device_id: int, request: Request):
    current_session(request)
    return _approval_call(approvals.device_status, device_id)


@app.get("/api/llm/status")
def llm_status(request: Request):
    sess = current_session(request)
    config = llm.get_llm_config(sess.get("fernet_key") or _DUMMY_KEY)
    available, reason = llm.check_available(config)
    return {"available": available, "reason": reason, "provider": config["provider"],
            "base_url": config["base_url"], "model": config["model"]}


class LLMTestBody(BaseModel):
    provider: str
    base_url: str = ""
    model: str = ""
    api_key: str = ""


@app.post("/api/llm/test")
def llm_test(body: LLMTestBody, request: Request):
    sess = require_admin(request)
    if body.provider not in llm.PROVIDERS:
        raise HTTPException(400, f"不支持的提供方：{body.provider}")
    saved = llm.get_llm_config(sess["fernet_key"], body.provider)
    config = {
        "provider": body.provider,
        "protocol": llm.PROVIDERS[body.provider]["protocol"],
        "base_url": (body.base_url or saved["base_url"]).rstrip("/"),
        "model": body.model or saved["model"],
        "api_key": body.api_key or saved["api_key"],
    }
    result = llm.test_connection(config)
    db.audit(sess["username"], "LLM测试连接",
             f"{body.provider} {config['model']}：{'成功' if result['ok'] else '失败'}")
    return result


class LLMModelsBody(BaseModel):
    provider: str
    base_url: str = ""
    api_key: str = ""


@app.post("/api/llm/models")
def llm_models(body: LLMModelsBody, request: Request):
    """用当前填写的 BaseURL + Key 实时获取模型列表。

    管理员专用：Key 留空时后端使用已保存 Key，但绝不回传前端明文；
    失败返回 ok=false + 中文原因，前端仍可手动填写模型名。
    """
    sess = require_admin(request)
    if body.provider not in llm.PROVIDERS:
        raise HTTPException(400, f"不支持的提供方：{body.provider}")
    saved = llm.get_llm_config(sess["fernet_key"], body.provider)
    config = {
        "provider": body.provider,
        "protocol": llm.PROVIDERS[body.provider]["protocol"],
        # BaseURL 以页面当前填写为准（自定义提供方清空时明确报错，不偷用旧地址）；
        # Key 留空才用已保存 Key，与设置页“留空不修改”口径一致。
        "base_url": (body.base_url or "").strip(),
        "model": saved["model"],
        "api_key": body.api_key or saved["api_key"],
    }
    try:
        models = llm.list_models(config)
    except llm.LLMError as e:
        db.audit(sess["username"], "获取LLM模型列表",
                 f"{body.provider} {config['base_url'] or '（默认地址）'}：失败（{e.category}）")
        return {"ok": False, "models": [], "message": str(e),
                "category": e.category, "status": e.status}
    db.audit(sess["username"], "获取LLM模型列表",
             f"{body.provider} {config['base_url'] or '（默认地址）'}：成功 {len(models)} 个")
    message = f"已获取 {len(models)} 个模型，搜索或点选后自动填入模型名。"
    if not models:
        message = ("接口返回为空：当前还没有可用模型。"
                   + ("可在下方下载 Ollama 模型，或手动填写模型名。"
                      if body.provider == "ollama"
                      else "请确认账号权限，或直接手动填写模型名。"))
    return {"ok": True, "models": models, "message": message}


@app.get("/api/llm/ollama-models")
def ollama_models(request: Request, base_url: str = "http://localhost:11434"):
    """兼容旧入口；与新模型列表接口一样只允许管理员调用。"""
    require_admin(request)
    try:
        models = llm.list_models({"provider": "ollama", "base_url": base_url,
                                  "api_key": ""})
        return {"ok": True, "models": [m["id"] for m in models],
                "model_details": models}
    except llm.LLMError as e:
        return {"ok": False, "models": [], "message": str(e),
                "category": e.category, "status": e.status}


class OllamaPullBody(BaseModel):
    base_url: str = ""
    model: str = ""


@app.post("/api/llm/ollama/pull")
def ollama_pull_start(body: OllamaPullBody, request: Request):
    """启动 Ollama 下载后台任务；页面轮询进度，不被长任务阻塞。"""
    sess = require_admin(request)
    try:
        job = llm.start_ollama_pull(body.base_url, body.model,
                                    username=sess["username"])
    except llm.LLMError as e:
        status = 409 if e.category == "busy" else 400
        return JSONResponse(
            {"ok": False, "message": str(e), "category": e.category},
            status_code=status)
    return {"ok": True, "job": job,
            "message": "该模型已在下载中，继续显示当前进度。"
                       if job.get("already_running") else "下载已开始。"}


@app.get("/api/llm/ollama/pull/active")
def ollama_pull_active(request: Request):
    require_admin(request)
    return {"ok": True, "job": llm.get_active_ollama_pull()}


@app.get("/api/llm/ollama/pull/{job_id}")
def ollama_pull_status(job_id: str, request: Request):
    require_admin(request)
    job = llm.get_ollama_pull(job_id)
    if not job:
        raise HTTPException(404, "下载任务不存在或已过期，请重新发起下载")
    return {"ok": True, "job": job}


@app.post("/api/llm/ollama/pull/{job_id}/cancel")
def ollama_pull_cancel(job_id: str, request: Request):
    require_admin(request)
    job = llm.cancel_ollama_pull(job_id)
    if not job:
        raise HTTPException(404, "下载任务不存在或已过期，请重新发起下载")
    return {"ok": True, "job": job, "message": "已请求取消下载。"}


# ------------------------------------------------------------------ 设置

class SettingsBody(BaseModel):
    cpu_warn: float | None = None
    cpu_crit: float | None = None
    mem_warn: float | None = None
    mem_crit: float | None = None
    err_warn: float | None = None
    err_crit: float | None = None
    llm_provider: str | None = None
    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: str | None = None
    # 告警通知
    alert_notify_enabled: bool | None = None
    alert_notify_min_level: str | None = None
    alert_silence_start: str | None = None
    alert_silence_end: str | None = None
    alert_smtp_host: str | None = None
    alert_smtp_port: int | None = None
    alert_smtp_user: str | None = None
    alert_smtp_password: str | None = None   # 留空不改
    alert_smtp_from: str | None = None
    alert_smtp_to: str | None = None
    alert_smtp_ssl: bool | None = None
    alert_webhook_type: str | None = None
    alert_webhook_url: str | None = None
    # 系统
    health_interval_min: int | None = None
    session_timeout_min: int | None = None
    opt_rx_warn: float | None = None
    opt_rx_crit: float | None = None
    kb_embedding_model: str | None = None
    console_idle_timeout_min: int | None = None
    approval_expire_minutes: int | None = None
    log_retention_days: int | None = None
    log_max_rows: int | None = None


def _console_idle_setting(settings: dict) -> int:
    try:
        return int(float(settings.get("console_idle_timeout_min") or 15))
    except (TypeError, ValueError):
        return 15


@app.get("/api/settings")
def get_settings(request: Request):
    sess = current_session(request)
    s = db.get_settings()
    thresholds = {k: s.get(k) for k in
                  ("cpu_warn", "cpu_crit", "mem_warn", "mem_crit", "err_warn", "err_crit")}
    return {
        "thresholds": thresholds,
        "llm": llm.settings_for_ui(sess.get("fernet_key") or _DUMMY_KEY),
        "alerts": {
            "notify_enabled": s.get("alert_notify_enabled") == "1",
            "min_level": s.get("alert_notify_min_level", "crit"),
            "silence_start": s.get("alert_silence_start", ""),
            "silence_end": s.get("alert_silence_end", ""),
            "smtp": {
                "host": s.get("alert_smtp_host", ""),
                "port": int(s.get("alert_smtp_port") or 465),
                "user": s.get("alert_smtp_user", ""),
                "from": s.get("alert_smtp_from", ""),
                "to": s.get("alert_smtp_to", ""),
                "ssl": s.get("alert_smtp_ssl", "1") == "1",
                "password_set": bool(s.get("alert_smtp_password_enc")),
            },
            "webhook": {
                "type": s.get("alert_webhook_type", "wecom"),
                "url": s.get("alert_webhook_url", ""),
            },
        },
        "system": {
            "health_interval_min": int(s.get("health_interval_min") or 5),
            "session_timeout_min": int(s.get("session_timeout_min") or 720),
            "opt_rx_warn": float(s.get("opt_rx_warn") or -24),
            "opt_rx_crit": float(s.get("opt_rx_crit") or -28),
            "kb_embedding_model": s.get("kb_embedding_model", "nomic-embed-text"),
            "console_idle_timeout_min": _console_idle_setting(s),
            "approval_expire_minutes": int(
                float(s.get("approval_expire_minutes") or 30)),
            "log_retention_days": int(float(s.get("log_retention_days") or 90)),
            "log_max_rows": int(float(s.get("log_max_rows") or 50000)),
        },
    }


@app.put("/api/settings")
def update_settings(body: SettingsBody, request: Request):
    sess = require_admin(request)
    data = body.model_dump(exclude_none=True)
    provider = data.pop("llm_provider", None)
    base_url = data.pop("llm_base_url", None)
    model = data.pop("llm_model", None)
    api_key = data.pop("llm_api_key", None)
    smtp_password = data.pop("alert_smtp_password", None)
    for key, value in data.items():
        if isinstance(value, bool):
            value = "1" if value else "0"
        db.set_setting(key, str(value))
    if smtp_password:
        db.set_setting("alert_smtp_password_enc",
                       crypto.encrypt_text(sess["fernet_key"], smtp_password))
    if provider:
        try:
            llm.save_llm_settings(sess["fernet_key"], provider,
                                  base_url or "", model or "", api_key)
        except llm.LLMError as e:
            raise HTTPException(400, str(e)) from e
        db.audit(sess["username"], "修改LLM设置",
                 f"提供方 {provider}，模型 {model}，地址 {base_url}"
                 + ("，已更新 API Key" if api_key else ""))
    if data or smtp_password:
        db.audit(sess["username"], "修改设置",
                 ", ".join(list(data.keys()) + (["alert_smtp_password"]
                                                 if smtp_password else [])))
    return {"ok": True}


# ------------------------------------------------------------------ 平台日志
# 结构化事件：命令执行/审批/报错/登录/模型调用/配置变更/系统。
# 管理员看全量；只读角色仅见与己相关（本人操作）。导出字段稳定供调优。

@app.get("/api/logs")
def list_platform_logs(request: Request, category: str | None = None,
                       level: str | None = None, device_id: int | None = None,
                       keyword: str | None = None, date_from: str | None = None,
                       date_to: str | None = None, page: int = 1,
                       page_size: int = 50):
    sess = current_session(request)
    try:
        return platform_log.query_logs(
            category=category, level=level, device_id=device_id,
            keyword=keyword, date_from=date_from, date_to=date_to,
            page=page, page_size=page_size,
            username=sess["username"], role=sess.get("role") or "readonly")
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@app.get("/api/logs/export")
def export_platform_logs(request: Request, format: str = "json",
                         category: str | None = None, level: str | None = None,
                         device_id: int | None = None,
                         keyword: str | None = None,
                         date_from: str | None = None,
                         date_to: str | None = None):
    sess = current_session(request)
    if format not in ("json", "csv"):
        raise HTTPException(400, "format 只能是 json 或 csv")
    try:
        rows = platform_log.export_logs(
            category=category, level=level, device_id=device_id,
            keyword=keyword, date_from=date_from, date_to=date_to,
            username=sess["username"], role=sess.get("role") or "readonly")
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    db.audit(sess["username"], "平台日志导出", f"导出 {len(rows)} 条（{format}）")
    if format == "json":
        import json as _json
        return PlainTextResponse(
            _json.dumps({"exported_at": db.now_iso(), "count": len(rows),
                         "logs": rows}, ensure_ascii=False, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition":
                     "attachment; filename=platform-logs.json"})
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "时间", "级别", "类型", "操作者", "设备ID", "设备",
                     "摘要", "关联类型", "关联ID", "耗时ms", "详情"])
    for r in rows:
        detail = r["detail"]
        writer.writerow([r["id"], r["ts"], r["level"], r["category_label"],
                         r["username"], r["device_id"] or "", r["device_name"],
                         r["summary"], r["ref_type"], r["ref_id"] or "",
                         r["duration_ms"] if r["duration_ms"] is not None else "",
                         detail if isinstance(detail, str)
                         else __import__("json").dumps(detail, ensure_ascii=False)])
    return PlainTextResponse(
        "\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition":
                 "attachment; filename=platform-logs.csv"})


@app.post("/api/logs/cleanup")
def cleanup_platform_logs(request: Request):
    sess = require_admin(request)
    result = platform_log.cleanup()
    db.audit(sess["username"], "平台日志清理",
             f"过期删除 {result['deleted_expired']} 条，"
             f"超上限删除 {result['deleted_excess']} 条"
             f"（保留 {result['retention_days']} 天 / {result['max_rows']} 条）")
    return {"ok": True, **result}


# ------------------------------------------------------------------ 审计与总览

def _audit_where(username, action, date_from, date_to):
    clauses, params = [], []
    if username:
        clauses.append("username LIKE ?")
        params.append(f"%{username}%")
    if action:
        clauses.append("action LIKE ?")
        params.append(f"%{action}%")
    if date_from:
        clauses.append("ts >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("ts <= ?")
        params.append(date_to + " 23:59:59" if len(date_to) == 10 else date_to)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


@app.get("/api/audit")
def list_audit(request: Request, limit: int = 200, username: str | None = None,
               action: str | None = None, date_from: str | None = None,
               date_to: str | None = None):
    current_session(request)
    where, params = _audit_where(username, action, date_from, date_to)
    return db.query(f"SELECT * FROM audit_logs{where} ORDER BY id DESC LIMIT ?",
                    (*params, min(limit, 1000)))


@app.get("/api/audit/export")
def export_audit(request: Request, username: str | None = None,
                 action: str | None = None, date_from: str | None = None,
                 date_to: str | None = None):
    sess = current_session(request)
    where, params = _audit_where(username, action, date_from, date_to)
    rows = db.query(f"SELECT * FROM audit_logs{where} ORDER BY id DESC LIMIT 10000",
                    params)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["时间", "用户", "动作", "详情"])
    for r in rows:
        writer.writerow([r["ts"], r["username"], r["action"], r["detail"]])
    db.audit(sess["username"], "审计导出", f"导出 {len(rows)} 条")
    return PlainTextResponse(
        "﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=audit.csv"})


@app.get("/api/dashboard")
def dashboard(request: Request):
    current_session(request)
    devices = db.query("SELECT COUNT(*) AS c FROM devices")[0]["c"]
    online = db.query(
        "SELECT COUNT(*) AS c FROM devices WHERE status='online'")[0]["c"]
    offline = db.query(
        "SELECT COUNT(*) AS c FROM devices WHERE status='offline'")[0]["c"]
    latest = db.query_one(
        "SELECT * FROM inspections WHERE status='done' ORDER BY id DESC")
    backups = db.query("SELECT COUNT(*) AS c FROM config_backups")[0]["c"]
    try:
        from . import alerts
        unread = alerts.unread_count()
    except Exception:  # noqa: BLE001
        unread = 0
    compliance_row = db.query_one(
        "SELECT score, started_at FROM compliance_runs WHERE score IS NOT NULL"
        " ORDER BY id DESC")
    schedules_enabled = db.query(
        "SELECT COUNT(*) AS c FROM schedules WHERE enabled=1")[0]["c"]
    return {
        "device_count": devices,
        "online_count": online,
        "offline_count": offline,
        "backup_count": backups,
        "unread_alerts": unread,
        "schedules_enabled": schedules_enabled,
        "latest_compliance": compliance_row,
        "latest_inspection": None if not latest else {
            "id": latest["id"], "started_at": latest["started_at"],
            "summary": db.loads(latest["summary_json"], {}),
        },
    }


# ------------------------------------------------------------------ 整站备份/恢复

@app.post("/api/system/backup")
def system_backup(request: Request):
    sess = require_admin(request)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(db.DATA_DIR.rglob("*")):
            if path.is_file() and path.suffix not in ("-wal", "-shm") \
                    and not path.name.endswith(("-wal", "-shm")):
                zf.write(path, path.relative_to(db.DATA_DIR))
    db.audit(sess["username"], "整站数据备份", f"{buf.tell()} 字节")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return Response(
        content=buf.getvalue(), media_type="application/zip",
        headers={"Content-Disposition":
                 f"attachment; filename=netops-backup-{stamp}.zip"})


@app.post("/api/system/restore")
async def system_restore(request: Request, file: UploadFile = File(...),
                         confirm_text: str = Form("")):
    sess = require_admin(request)
    if confirm_text.strip() != "确认恢复":
        raise HTTPException(400, "二次确认未通过：请输入「确认恢复」后再执行")
    data = await file.read()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise HTTPException(400, "上传的不是有效的 zip 备份包") from e
    names = zf.namelist()
    if "netops.db" not in names:
        raise HTTPException(400, "备份包内没有 netops.db，不是本系统的数据备份")
    # 先解压到临时目录校验，再整体替换（防路径穿越）
    tmp_dir = db.DATA_DIR.parent / f".restore-tmp-{int(time.time())}"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        for name in names:
            target = (tmp_dir / name).resolve()
            if not str(target).startswith(str(tmp_dir.resolve())):
                raise HTTPException(400, f"备份包包含非法路径：{name}")
            if name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(name))
        # 替换数据目录（保留旧目录备份一份以防万一）
        old_backup = db.DATA_DIR.parent / f"data-before-restore-{int(time.time())}"
        if db.DATA_DIR.exists():
            shutil.move(str(db.DATA_DIR), str(old_backup))
        shutil.move(str(tmp_dir), str(db.DATA_DIR))
    except HTTPException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    except Exception as e:  # noqa: BLE001
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise HTTPException(500, f"恢复失败：{e}") from e
    db.init_db()
    # 恢复后旧会话全部失效，强制重新登录（主密码以备份内账号为准）
    SESSIONS.clear()
    ADMIN_KEY["key"] = None
    db.audit(sess["username"], "整站数据恢复",
             f"已从 {file.filename} 恢复，旧数据保留在 {old_backup.name}")
    return {"ok": True, "message": "恢复完成，请重新登录（账号密码以备份时为准）",
            "old_data_dir": old_backup.name}



# ------------------------------------------------------------------ Console（串口）
# 权限：全部管理员；仅会话/捕获列表与详情只读可看。终端/捕获/向导/恢复/
# 识别/波特率探测仅管理员（后端 403 兜底）。

def _console_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except console_service.ConsoleError as e:
        raise HTTPException(e.status, e.detail) from e


@app.get("/api/console/ports")
def console_ports(request: Request):
    require_admin(request)
    return console_service.list_ports()


class ConsoleDeviceBody(BaseModel):
    device_id: int


@app.post("/api/console/identify")
def console_identify(body: ConsoleDeviceBody, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.identify_device, body.device_id,
                         sess["fernet_key"], sess["username"])


class BaudDetectBody(BaseModel):
    device_id: int | None = None
    serial_port: str = ""


@app.post("/api/console/baud-detect")
def console_baud_detect(body: BaudDetectBody, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.baud_detect, body.device_id,
                         body.serial_port, sess["fernet_key"], sess["username"])


@app.get("/api/console/status")
def console_status(request: Request, device_id: int):
    require_admin(request)
    return _console_call(console_service.console_status, device_id)


@app.post("/api/console/captures/start")
def console_capture_start(body: ConsoleDeviceBody, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.start_capture, body.device_id,
                         sess["fernet_key"], sess["username"])


@app.post("/api/console/captures/{capture_id}/stop")
def console_capture_stop(capture_id: int, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.stop_capture, capture_id, sess["username"])


@app.get("/api/console/captures")
def console_captures(request: Request, limit: int = 50):
    current_session(request)   # 只读可看捕获列表
    return console_service.list_captures(limit)


@app.get("/api/console/captures/{capture_id}")
def console_capture_detail(capture_id: int, request: Request):
    sess = current_session(request)   # 只读可看捕获详情
    return _console_call(console_service.get_capture, capture_id,
                         sess.get("fernet_key"))


@app.post("/api/console/captures/{capture_id}/analyze")
def console_capture_analyze(capture_id: int, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.analyze_capture, capture_id,
                         sess["fernet_key"], sess["username"])


class WizardBody(BaseModel):
    device_id: int
    hostname: str = ""
    mgmt_ip: str = ""
    netmask_or_prefix: str = ""
    gateway: str = ""
    username: str = ""
    password: str = ""
    enable_ssh: bool = True
    save_config: bool = True
    confirm_text: str = ""


@app.post("/api/console/wizard/preview")
def console_wizard_preview(body: WizardBody, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.wizard_preview, body.device_id,
                         body.model_dump(), sess["username"])


@app.post("/api/console/wizard/execute")
def console_wizard_execute(body: WizardBody, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.wizard_execute, body.device_id,
                         body.model_dump(), body.confirm_text,
                         sess["fernet_key"], sess["username"])


@app.get("/api/console/password-recovery/{vendor}")
def console_password_recovery_guide(vendor: str, request: Request):
    require_admin(request)
    return _console_call(console_service.password_recovery_guide, vendor)


class RecoveryStepBody(BaseModel):
    device_id: int
    step_id: str
    confirm: bool = False


@app.post("/api/console/password-recovery/step")
def console_password_recovery_step(body: RecoveryStepBody, request: Request):
    sess = require_admin(request)
    return _console_call(console_service.password_recovery_step, body.device_id,
                         body.step_id, body.confirm, sess["fernet_key"],
                         sess["username"])


@app.get("/api/console/sessions")
def console_sessions(request: Request, limit: int = 50,
                     device_id: int | None = None):
    current_session(request)   # 只读可看会话记录
    return console_service.list_sessions(limit, device_id)


@app.get("/api/console/sessions/{session_id}")
def console_session_detail(session_id: int, request: Request):
    sess = current_session(request)   # 只读可看会话详情（transcript 已脱敏）
    return _console_call(console_service.get_session, session_id,
                         sess.get("fernet_key"))


@app.websocket("/ws/console/{device_id}")
async def console_terminal_ws(websocket: WebSocket, device_id: int):
    """Web 终端：cookie 会话鉴权且仅管理员；只读拒绝并关闭、写审计。
    协议：双向二进制帧原样转发字节（兼容旧文本帧），控制键不转义。"""
    await websocket.accept()
    token = websocket.cookies.get("netops_session", "")
    sess = SESSIONS.get(token)
    if not sess or sess["expires"] < time.time():
        await websocket.send_text("\r\n[拒绝] 未登录或会话已过期，请重新登录。\r\n")
        await websocket.close(code=4401)
        return
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    device_name = device["name"] if device else f"#{device_id}"
    if sess.get("role") != "admin":
        db.audit(sess["username"], "Console终端拒绝",
                 f"只读账号尝试打开 {device_name} 的 Console 终端，已拒绝")
        await websocket.send_text(
            "\r\n[拒绝] 只读账号无权使用 Console 终端，请使用管理员账号。\r\n")
        await websocket.close(code=4403)
        return
    if not device:
        await websocket.send_text("\r\n[错误] 设备不存在。\r\n")
        await websocket.close(code=4404)
        return
    if not console_service.is_console_device(device):
        db.audit(sess["username"], "Console终端拒绝",
                 f"{device_name} 是 SSH 设备，不能打开 Console 终端")
        await websocket.send_text(
            "\r\n[拒绝] 该设备是 SSH 接入，Console 终端仅适用于串口设备。\r\n")
        await websocket.close(code=4400)
        return
    await console_service.run_terminal_websocket(
        websocket, device, sess["username"], sess.get("fernet_key"))


# ------------------------------------------------------------------ 前端

@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.exception_handler(HTTPException)
def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
