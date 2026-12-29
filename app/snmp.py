"""SNMP 采集通道（v1.8）：v2c / v3 authPriv，失败抛中文 SnmpError 供上层回退 CLI。

选型：pysnmp 7.1 为 py3-none-any 纯 Python wheel，仅依赖 pyasn1（纯
Python），Windows ARM64 可直接安装；SNMPv3 USM 的 DES/AES 加密复用已有
依赖 cryptography（>=47，decrepit 密码模块），无需 pysnmpcrypto。

桥接方式：pysnmp 7 是 asyncio API，现有调用方（巡检线程池/monitor/探活）
均为同步代码。每次采集在专用工作线程里新建 event loop 与 SnmpEngine
执行，绝不阻塞 FastAPI 事件循环，也不与现有调度共用 loop；单台一次
采集有总时长上限（settings.snmp_total_timeout_sec，默认 15 秒），
超限即放弃并由上层回退 CLI，不阻塞巡检主流程。

凭证：设备表 snmp_*_enc 列 Fernet 加密存储（复用 app.crypto），
解密需要管理员登录后驻留内存的密钥；未解锁时明确报错并回退 CLI。
"""
import asyncio
import threading
from dataclasses import dataclass

from . import db
from .crypto import decrypt_text
from .devices import snmp_oids as oids

# 测试注入点：假 Agent 内存/管道传输工厂，签名 (config, loop) -> transport。
# 生产为 None，走真实 UDP。仅 tests 使用，勿在业务代码设置。
_transport_factory = None

_MAX_WALK_ROWS = 5000


class SnmpError(Exception):
    """SNMP 采集失败（中文原因）；上层捕获后回退 CLI 通道。"""


@dataclass
class SnmpConfig:
    host: str
    port: int = 161
    version: str = "v2c"               # v2c | v3
    community: str = ""
    username: str = ""
    auth_protocol: str = "sha"         # md5 | sha
    auth_key: str = ""
    priv_protocol: str = "aes"         # des | aes
    priv_key: str = ""
    timeout: float = 2.0               # 单请求超时（秒）
    retries: int = 1
    deadline: float = 15.0             # 单台一次采集总时长上限（秒）


def snmp_settings() -> dict:
    """全局 SNMP 超时/重试设置（钳制到合理范围，非法值用默认）。"""
    try:
        settings = db.get_settings()
    except Exception:  # noqa: BLE001 - 库未初始化时用默认值
        settings = {}

    def _num(key, default, low, high):
        try:
            value = float(settings.get(key, default))
        except (TypeError, ValueError):
            value = default
        return min(max(value, low), high)

    return {
        "timeout": _num("snmp_timeout_sec", 2, 0.5, 10),
        "retries": int(_num("snmp_retries", 1, 0, 3)),
        "deadline": _num("snmp_total_timeout_sec", 15, 3, 60),
    }


def snmp_configured(device: dict) -> bool:
    """设备是否启用了 SNMP（不解密、不判完整性，供状态展示）。"""
    return (device.get("snmp_version") or "").strip().lower() in ("v2c", "v3")


def config_from_device(device: dict, fernet_key,
                       deadline_cap: float | None = None) -> SnmpConfig | None:
    """从设备行解析 SNMP 配置。

    未启用/演示设备返回 None（上层直接走 CLI）；已启用但配置不完整、
    无管理 IP、凭证未解锁时抛 SnmpError（上层回退 CLI 并注明原因）。
    """
    version = (device.get("snmp_version") or "").strip().lower()
    if version not in ("v2c", "v3") or device.get("is_mock"):
        return None
    host = str(device.get("ip") or "").strip()
    if not host:
        raise SnmpError("已启用 SNMP 但设备未填写管理 IP，无法采集"
                        "（Console 设备请先补填管理 IP）")
    try:
        port = int(device.get("snmp_port") or 161)
    except (TypeError, ValueError):
        port = 161
    if not 1 <= port <= 65535:
        raise SnmpError(f"SNMP 端口不合法：{device.get('snmp_port')}")
    settings = snmp_settings()
    deadline = settings["deadline"]
    if deadline_cap:
        deadline = min(deadline, deadline_cap)

    def _decrypt(column: str, label: str) -> str:
        token = device.get(column) or ""
        if not token:
            return ""
        if not fernet_key:
            raise SnmpError(
                f"SNMP {label}已加密保存但当前未解锁（需管理员登录一次），"
                "本次回退 CLI")
        value = decrypt_text(fernet_key, token)
        if not value:
            raise SnmpError(f"SNMP {label}解密失败（密钥不匹配或数据损坏），"
                            "请在设备编辑中重新填写")
        return value

    if version == "v2c":
        community = _decrypt("snmp_community_enc", "community")
        if not community:
            raise SnmpError("已启用 SNMP v2c 但未填写 community，"
                            "请在设备编辑中补填")
        return SnmpConfig(host=host, port=port, version="v2c",
                          community=community, timeout=settings["timeout"],
                          retries=settings["retries"], deadline=deadline)
    username = str(device.get("snmp_v3_username") or "").strip()
    auth_protocol = (device.get("snmp_v3_auth_protocol") or "sha").lower()
    priv_protocol = (device.get("snmp_v3_priv_protocol") or "aes").lower()
    if auth_protocol not in ("md5", "sha"):
        raise SnmpError(f"SNMPv3 认证协议不支持：{auth_protocol}（可选 md5/sha）")
    if priv_protocol not in ("des", "aes"):
        raise SnmpError(f"SNMPv3 加密协议不支持：{priv_protocol}（可选 des/aes）")
    auth_key = _decrypt("snmp_v3_auth_key_enc", "v3 认证口令")
    priv_key = _decrypt("snmp_v3_priv_key_enc", "v3 加密口令")
    if not username or not auth_key or not priv_key:
        raise SnmpError("已启用 SNMP v3 authPriv 但用户名/认证口令/加密口令"
                        "不完整，请在设备编辑中补填（口令至少 8 位）")
    return SnmpConfig(host=host, port=port, version="v3", username=username,
                      auth_protocol=auth_protocol, auth_key=auth_key,
                      priv_protocol=priv_protocol, priv_key=priv_key,
                      timeout=settings["timeout"], retries=settings["retries"],
                      deadline=deadline)


# ------------------------------------------------------------------ 底层会话

def _friendly_error(config: SnmpConfig, error_indication) -> SnmpError:
    text = str(error_indication or "")
    low = text.lower()
    target = f"{config.host}:{config.port}"
    if "timeout" in low or "no snmp response" in low:
        hint = ("请检查设备是否开启 SNMP、UDP 161 是否放行、"
                + ("community 是否正确" if config.version == "v2c"
                   else "v3 用户名与 auth/priv 口令及协议是否正确"))
        return SnmpError(f"SNMP 无响应（{target}，{config.version}）：{hint}")
    if "unknown user" in low or "unknownengineid" in low.replace(" ", "") \
            or "unknown engine" in low:
        return SnmpError(f"SNMPv3 用户或引擎 ID 不被设备接受（{target}）："
                         "请核对 v3 用户名、认证/加密协议与口令")
    if "authentication" in low or "digest" in low or "decryption" in low:
        return SnmpError(f"SNMPv3 认证/解密失败（{target}）："
                         "请核对 auth/priv 协议与口令")
    if "crypto" in low:
        return SnmpError("SNMPv3 加密组件不可用：请升级 cryptography 至 47 "
                         "或更高版本（pip install -r requirements.txt）后重试")
    return SnmpError(f"SNMP 请求失败（{target}）：{text}")


_mib_utf8_patched = False


def _ensure_mib_utf8() -> None:
    """中文 Windows（默认编码 GBK）下 pysnmp MIB 加载必挂的修复。

    pysnmp.smi.builder.DirMibSource._get_data 用 open(p, mode) 无
    encoding 读 MIB 源文件，多个内置 MIB 含 UTF-8 非 ASCII 字符
    （如 ©），GBK 解码抛 UnicodeDecodeError 且不在其 OSError 捕获
    范围内，SnmpEngine 一建就炸，SNMP 功能完全不可用。把该方法
    换成显式 UTF-8 读取（errors=replace 容错），幂等、只装一次；
    start.bat 另设 PYTHONUTF8=1 兜底整进程。"""
    global _mib_utf8_patched
    if _mib_utf8_patched:
        return
    _mib_utf8_patched = True
    try:
        import os
        from errno import ENOENT

        from pysnmp.smi import builder as _builder

        def _get_data_utf8(self, f, mode="r"):
            p = os.path.join(self._srcName, "*")
            try:
                if f in os.listdir(self._srcName):
                    p = os.path.join(self._srcName, f)
                    if "b" in (mode or "r"):
                        with open(p, mode) as fp:
                            data = fp.read()
                    else:
                        with open(p, mode, encoding="utf-8",
                                  errors="replace") as fp:
                            data = fp.read()
                    _root, extension = os.path.splitext(p)
                    return data, extension
            except OSError:
                msg = f"File or directory {p} access error"
                raise OSError(ENOENT, msg)
            raise OSError(ENOENT,
                          f"No such file or directory: {p}")

        _builder.DirMibSource._get_data = _get_data_utf8
    except Exception:  # noqa: BLE001 - 打补丁失败不挡主流程，靠 PYTHONUTF8
        pass


def _convert_value(value):
    """pysnmp 值 -> int/str/None（NoSuchInstance 等异常值转 None）。"""
    from pysnmp.proto import rfc1905
    if isinstance(value, (rfc1905.NoSuchInstance, rfc1905.NoSuchObject,
                          rfc1905.EndOfMibView)):
        return None
    # Integer/Counter/TimeTicks/Gauge 等数值型
    if isinstance(value, int):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        pass
    text = value.prettyPrint() if hasattr(value, "prettyPrint") else str(value)
    return str(text).strip("\x00").strip()


class _Client:
    """asyncio 上下文内的 GET/WALK 封装，返回 {oid: 值}。"""

    def __init__(self, engine, auth, target, config: SnmpConfig):
        self._engine = engine
        self._auth = auth
        self._target = target
        self._config = config

    async def get(self, oid_list) -> dict:
        from pysnmp.hlapi.v3arch.asyncio import (ContextData, ObjectIdentity,
                                                ObjectType, get_cmd)
        var_binds = [ObjectType(ObjectIdentity(oid)) for oid in oid_list]
        error_indication, error_status, error_index, result = await get_cmd(
            self._engine, self._auth, self._target, ContextData(), *var_binds)
        if error_indication:
            raise _friendly_error(self._config, error_indication)
        if error_status:
            raise SnmpError(
                f"SNMP 设备返回错误（{self._config.host}）："
                f"{error_status.prettyPrint() if hasattr(error_status, 'prettyPrint') else error_status}"
                f"（第 {error_index} 个 OID）")
        return {str(oid): _convert_value(value) for oid, value in result}

    async def get_one(self, oid: str):
        rows = await self.get([oid])
        return rows.get(oid)

    async def walk(self, base_oid: str) -> dict:
        from pysnmp.hlapi.v3arch.asyncio import (ContextData, ObjectIdentity,
                                                ObjectType, bulk_walk_cmd)
        rows: dict = {}
        base = tuple(int(x) for x in base_oid.split("."))
        walk_gen = bulk_walk_cmd(
            self._engine, self._auth, self._target, ContextData(),
            0, 25, ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False)
        try:
            async for (error_indication, error_status, error_index,
                       var_binds) in walk_gen:
                if error_indication:
                    raise _friendly_error(self._config, error_indication)
                if error_status:
                    raise SnmpError(
                        f"SNMP 设备返回错误（{self._config.host}）："
                        f"{error_status.prettyPrint() if hasattr(error_status, 'prettyPrint') else error_status}")
                for oid, value in var_binds:
                    oid_text = str(oid)
                    parts = tuple(int(x) for x in oid_text.split("."))
                    if parts[:len(base)] != base:
                        continue
                    converted = _convert_value(value)
                    if converted is not None:
                        rows[oid_text] = converted
                if len(rows) >= _MAX_WALK_ROWS:
                    break
        finally:
            await walk_gen.aclose()
        return rows


def _check_v3_crypto(config: SnmpConfig) -> None:
    """authPriv 依赖 cryptography 的 decrepit 密码模块，缺失时给中文指引。"""
    if config.version != "v3":
        return
    try:
        if config.priv_protocol == "aes":
            from cryptography.hazmat.decrepit.ciphers.modes import CFB  # noqa: F401
        else:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        raise SnmpError(
            "SNMPv3 authPriv 加密组件不可用：当前 cryptography 版本过低，"
            "请升级至 47 或更高版本（pip install -r requirements.txt）"
            f"后重试（{exc}）") from exc


async def _session_coro(config: SnmpConfig, coro_factory):
    try:
        from pysnmp.hlapi.v3arch.asyncio import (CommunityData, SnmpEngine,
                                                UdpTransportTarget,
                                                USM_AUTH_HMAC96_MD5,
                                                USM_AUTH_HMAC96_SHA,
                                                USM_PRIV_CBC56_DES,
                                                USM_PRIV_CFB128_AES,
                                                UsmUserData)
    except ImportError as exc:
        raise SnmpError(
            "未安装 pysnmp，SNMP 通道不可用：请执行 "
            "pip install -r requirements.txt 后重启（纯 Python 包，"
            "Windows ARM64 可装）") from exc
    _check_v3_crypto(config)
    _ensure_mib_utf8()
    engine = SnmpEngine()
    try:
        if _transport_factory is not None:
            from pysnmp.carrier.asyncio.dgram import udp as udp_module
            from pysnmp.entity import config as entity_config
            transport = _transport_factory(config, asyncio.get_running_loop())
            entity_config.add_transport(engine, udp_module.DOMAIN_NAME, transport)
        if config.version == "v2c":
            auth = CommunityData(config.community, mpModel=1)
        else:
            auth = UsmUserData(
                config.username, authKey=config.auth_key,
                privKey=config.priv_key,
                authProtocol=(USM_AUTH_HMAC96_MD5
                              if config.auth_protocol == "md5"
                              else USM_AUTH_HMAC96_SHA),
                privProtocol=(USM_PRIV_CBC56_DES
                              if config.priv_protocol == "des"
                              else USM_PRIV_CFB128_AES))
        target = await UdpTransportTarget.create(
            (config.host, config.port), timeout=config.timeout,
            retries=config.retries)
        client = _Client(engine, auth, target, config)
        return await coro_factory(client)
    finally:
        try:
            engine.close_dispatcher()
        except Exception:  # noqa: BLE001
            pass


def run_session(config: SnmpConfig, coro_factory):
    """同步桥接：在专用线程的独立 event loop 里跑一次 SNMP 会话。

    coro_factory(client) 为 async 函数；总时长超 config.deadline 抛
    SnmpError。调用线程只等待结果，不阻塞 FastAPI 事件循环。
    """
    box: dict = {}

    def _worker():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            box["result"] = loop.run_until_complete(asyncio.wait_for(
                _session_coro(config, coro_factory), timeout=config.deadline))
        except (asyncio.TimeoutError, TimeoutError):
            box["error"] = SnmpError(
                f"SNMP 采集超时（{config.host}:{config.port}，"
                f"总时长上限 {config.deadline:g} 秒），已回退 CLI")
        except SnmpError as exc:
            box["error"] = exc
        except Exception as exc:  # noqa: BLE001 - 统一转中文 SnmpError 供回退
            box["error"] = _friendly_error(config, exc)
        finally:
            try:
                loop.close()
            except Exception:  # noqa: BLE001
                pass

    thread = threading.Thread(target=_worker, daemon=True,
                              name=f"snmp-{config.host}")
    thread.start()
    thread.join(config.deadline + 5)
    if thread.is_alive():
        raise SnmpError(f"SNMP 采集超时（{config.host}:{config.port}），已回退 CLI")
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _config_or_raise(device: dict, fernet_key,
                     deadline_cap: float | None = None) -> SnmpConfig:
    config = config_from_device(device, fernet_key, deadline_cap=deadline_cap)
    if config is None:
        raise SnmpError("设备未启用 SNMP")
    return config


# ------------------------------------------------------------------ 高层采集

def probe(device: dict, fernet_key) -> dict:
    """探活：GET sysUpTime + sysName。成功返回 {uptime_ticks, sys_name}。"""
    config = _config_or_raise(device, fernet_key, deadline_cap=5)

    async def _collect(client):
        rows = await client.get([oids.SYS_UPTIME, oids.SYS_NAME])
        if rows.get(oids.SYS_UPTIME) is None:
            raise SnmpError(f"SNMP 无响应（{config.host} 未返回 sysUpTime）")
        return {"uptime_ticks": rows.get(oids.SYS_UPTIME),
                "sys_name": rows.get(oids.SYS_NAME) or ""}

    return run_session(config, _collect)


async def _cpu_memory(client, vendor: str) -> dict:
    """CPU/内存：厂商私有 OID 优先，采不到回退 HOST-RESOURCES-MIB。"""
    notes = []
    cpu = memory = None
    for base in oids.VENDOR_CPU_OIDS.get(vendor, []):
        if base.endswith(".0"):  # 标量（锐捷）
            value = await client.get_one(base)
            cpu = oids.aggregate_percent([value])
        else:
            rows = await client.walk(base)
            cpu = oids.aggregate_percent(rows.values())
        if cpu is not None:
            break
    if vendor == "cisco":
        used = await client.walk(oids.CISCO_MEM_USED)
        free = await client.walk(oids.CISCO_MEM_FREE)
        memory = oids.cisco_memory_percent(used, free)
    else:
        for base in oids.VENDOR_MEM_OIDS.get(vendor, []):
            rows = await client.walk(base)
            memory = oids.aggregate_percent(rows.values())
            if memory is not None:
                break
    if cpu is None:
        rows = await client.walk(oids.HR_PROCESSOR_LOAD)
        cpu = oids.aggregate_percent(rows.values())
        if cpu is not None:
            notes.append("CPU 由 HOST-RESOURCES-MIB 回退采集")
    if memory is None:
        types = await client.walk(oids.HR_STORAGE_TYPE)
        if types:
            sizes = await client.walk(oids.HR_STORAGE_SIZE)
            used = await client.walk(oids.HR_STORAGE_USED)
            memory = oids.hr_memory_percent(types, sizes, used)
            if memory is not None:
                notes.append("内存由 HOST-RESOURCES-MIB 回退采集"
                             + ("（锐捷内存私有 OID 待真机核实）"
                                if vendor == "ruijie" else ""))
    return {"cpu_percent": cpu, "memory_percent": memory, "notes": notes}


def collect_cpu_memory(device: dict, fernet_key) -> dict:
    """采集 CPU/内存百分比；两者都采不到抛 SnmpError 供回退 CLI。"""
    config = _config_or_raise(device, fernet_key)
    vendor = (device.get("vendor") or "unknown").lower()
    result = run_session(config, lambda client: _cpu_memory(client, vendor))
    if result["cpu_percent"] is None and result["memory_percent"] is None:
        raise SnmpError(f"SNMP 未采到 CPU/内存数据（{config.host}，"
                        "厂商私有 OID 与 HOST-RESOURCES-MIB 均无数据）")
    return result


async def _interfaces(client) -> list[dict]:
    names = await client.walk(oids.IF_NAME)
    descrs = await client.walk(oids.IF_DESCR)
    oper = await client.walk(oids.IF_OPER_STATUS)
    in_err = await client.walk(oids.IF_IN_ERRORS)
    out_err = await client.walk(oids.IF_OUT_ERRORS)
    hc_in = await client.walk(oids.IF_HC_IN_OCTETS)
    hc_out = await client.walk(oids.IF_HC_OUT_OCTETS)
    if hc_in or hc_out:
        return oids.merge_interfaces(names, descrs, oper, in_err, out_err,
                                     hc_in, hc_out)
    # 设备不支持 64 位计数器时回退 32 位（高速接口注意回绕）
    in32 = await client.walk(oids.IF_IN_OCTETS_32)
    out32 = await client.walk(oids.IF_OUT_OCTETS_32)
    return oids.merge_interfaces(names, descrs, oper, in_err, out_err,
                                 in32, out32,
                                 in_base=oids.IF_IN_OCTETS_32,
                                 out_base=oids.IF_OUT_OCTETS_32)


def collect_interfaces(device: dict, fernet_key) -> list[dict]:
    """接口状态/错包/计数器清单；为空抛 SnmpError 供回退 CLI。"""
    config = _config_or_raise(device, fernet_key)
    interfaces = run_session(config, _interfaces)
    if not interfaces:
        raise SnmpError(f"SNMP 未采到接口数据（{config.host}，IF-MIB 无数据）")
    return interfaces


def collect_traffic_counters(device: dict, fernet_key) -> list[dict]:
    """流量计数器（与 CLI parse_traffic_counters 同构）。"""
    return [{"name": item["name"], "in_octets": item["in_octets"],
             "out_octets": item["out_octets"],
             "in_errors": item["in_errors"],
             "out_errors": item["out_errors"]}
            for item in collect_interfaces(device, fernet_key)]


async def _optical(client, vendor: str) -> list[dict]:
    spec = oids.VENDOR_OPTICAL_OIDS.get(vendor)
    if spec is None:
        raise SnmpError("锐捷光功率私有 OID 待真机核实，SNMP 通道暂不支持，"
                        "走 CLI 回退")
    if spec["index"] == "entity_sensor":
        names = await client.walk(oids.ENT_PHYSICAL_NAME)
        types = await client.walk(oids.ENT_SENSOR_TYPE)
        scales = await client.walk(oids.ENT_SENSOR_SCALE)
        precisions = await client.walk(oids.ENT_SENSOR_PRECISION)
        values = await client.walk(oids.ENT_SENSOR_VALUE)
        return oids.sensor_optical_items(names, types, scales, precisions,
                                         values)
    rx_rows = await client.walk(spec["rx"])
    tx_rows = await client.walk(spec["tx"])
    if spec["index"] == "entity":
        name_rows = await client.walk(oids.ENT_PHYSICAL_NAME)
        name_by_index = oids.index_rows(name_rows, oids.ENT_PHYSICAL_NAME)
        convert = oids.huawei_optical_dbm
    else:  # ifindex（华三）
        name_rows = await client.walk(oids.IF_NAME)
        name_by_index = oids.index_rows(name_rows, oids.IF_NAME)
        if not name_by_index:
            descr_rows = await client.walk(oids.IF_DESCR)
            name_by_index = oids.index_rows(descr_rows, oids.IF_DESCR)
        convert = oids.centi_dbm
    return oids.optical_items(rx_rows, tx_rows, spec["rx"], spec["tx"],
                              name_by_index, convert)


def collect_optical(device: dict, fernet_key) -> list[dict]:
    """光功率清单 [{name, rx_dbm, tx_dbm, temperature_c}]；为空抛 SnmpError。"""
    config = _config_or_raise(device, fernet_key)
    vendor = (device.get("vendor") or "unknown").lower()
    if vendor not in oids.VENDOR_OPTICAL_OIDS:
        vendor = "cisco"  # 未知厂商按标准 ENTITY-SENSOR-MIB 尝试
    items = run_session(config, lambda client: _optical(client, vendor))
    if not items:
        raise SnmpError(f"SNMP 未采到光功率数据（{config.host}，"
                        "可能为电口/未插光模块或厂商 OID 不匹配）")
    return items


async def _lldp(client) -> list[dict]:
    loc_desc = await client.walk(oids.LLDP_LOC_PORT_DESC)
    loc_id = await client.walk(oids.LLDP_LOC_PORT_ID)
    chassis = await client.walk(oids.LLDP_REM_CHASSIS_ID)
    rem_port = await client.walk(oids.LLDP_REM_PORT_ID)
    rem_port_desc = await client.walk(oids.LLDP_REM_PORT_DESC)
    rem_sys_name = await client.walk(oids.LLDP_REM_SYS_NAME)
    try:
        man_addr = await client.walk(oids.LLDP_REM_MAN_ADDR_IF_ID)
    except Exception:  # noqa: BLE001 - 管理地址表不可用不拖垮邻居采集
        man_addr = {}
    return oids.parse_lldp_rows(loc_desc, loc_id, chassis, rem_port,
                                rem_port_desc, rem_sys_name, man_addr)


def collect_lldp(device: dict, fernet_key) -> list[dict]:
    """LLDP 邻居（含管理地址，拓扑自动化用）；无邻居返回空列表不抛错。"""
    config = _config_or_raise(device, fernet_key)
    return run_session(config, _lldp)


# 巡检可由 SNMP 覆盖的采集项
INSPECTION_SNMP_ITEMS = ("version", "cpu", "memory", "interfaces",
                         "lldp", "optical", "traffic")


def collect_inspection_data(device: dict, fernet_key, items) -> dict:
    """一次会话采集巡检项子集，返回 {fields, covered, errors, notes}。

    fields 与 inspection.parse_device_data 同构（version/cpu_percent/
    memory_percent/interfaces/lldp_neighbors/optical/traffic）；
    covered 为已由 SNMP 覆盖的采集项；单项失败记 errors 不中断整台，
    会话级失败（超时/认证）抛 SnmpError 供整台回退 CLI。
    """
    config = _config_or_raise(device, fernet_key)
    vendor = (device.get("vendor") or "unknown").lower()
    wanted = [item for item in (items or []) if item in INSPECTION_SNMP_ITEMS]

    async def _collect(client):
        fields: dict = {}
        covered: list[str] = []
        errors: dict = {}
        notes: list[str] = []
        interfaces_cache = None

        async def _get_interfaces():
            nonlocal interfaces_cache
            if interfaces_cache is None:
                interfaces_cache = await _interfaces(client)
            return interfaces_cache

        for item in wanted:
            try:
                if item == "version":
                    rows = await client.get([oids.SYS_DESCR, oids.SYS_NAME,
                                             oids.SYS_UPTIME])
                    if rows.get(oids.SYS_DESCR) is None \
                            and rows.get(oids.SYS_NAME) is None:
                        raise SnmpError("SNMP 未返回 sysDescr/sysName")
                    fields["version"] = {
                        "model": device.get("model") or None,
                        "version": str(rows.get(oids.SYS_DESCR) or "")[:300]
                        or None,
                        "uptime": oids.format_uptime(rows.get(oids.SYS_UPTIME))
                        or None,
                        "sys_name": rows.get(oids.SYS_NAME) or "",
                    }
                    covered.append(item)
                elif item in ("cpu", "memory"):
                    if "cpu_percent" not in fields \
                            and "memory_percent" not in fields:
                        result = await _cpu_memory(client, vendor)
                        fields["cpu_percent"] = result["cpu_percent"]
                        fields["memory_percent"] = result["memory_percent"]
                        notes.extend(result["notes"])
                    field = "cpu_percent" if item == "cpu" else "memory_percent"
                    if fields.get(field) is not None:
                        covered.append(item)
                    else:
                        errors[item] = "SNMP 未采到该项数据"
                elif item == "interfaces":
                    interfaces = await _get_interfaces()
                    if not interfaces:
                        raise SnmpError("SNMP 未采到接口数据（IF-MIB 无数据）")
                    fields["interfaces"] = [
                        {"name": i["name"], "status": i["status"],
                         "in_errors": i["in_errors"],
                         "out_errors": i["out_errors"]} for i in interfaces]
                    covered.append(item)
                elif item == "traffic":
                    interfaces = await _get_interfaces()
                    if not interfaces:
                        raise SnmpError("SNMP 未采到接口计数器")
                    fields["traffic"] = [
                        {"name": i["name"], "in_octets": i["in_octets"],
                         "out_octets": i["out_octets"],
                         "in_errors": i["in_errors"],
                         "out_errors": i["out_errors"]} for i in interfaces]
                    covered.append(item)
                elif item == "lldp":
                    fields["lldp_neighbors"] = await _lldp(client)
                    covered.append(item)
                elif item == "optical":
                    optical_vendor = vendor if vendor in \
                        oids.VENDOR_OPTICAL_OIDS else "cisco"
                    items_optical = await _optical(client, optical_vendor)
                    if not items_optical:
                        raise SnmpError("SNMP 未采到光功率数据")
                    fields["optical"] = items_optical
                    covered.append(item)
            except SnmpError as exc:
                # 会话级错误（无响应/超时/认证）整台回退；单项无数据只记 errors
                text = str(exc)
                if any(token in text for token in
                       ("无响应", "超时", "认证/解密失败", "不被设备接受",
                        "加密组件不可用", "未安装 pysnmp")):
                    raise
                errors[item] = text
        return {"fields": fields, "covered": covered,
                "errors": errors, "notes": notes}

    return run_session(config, _collect)
