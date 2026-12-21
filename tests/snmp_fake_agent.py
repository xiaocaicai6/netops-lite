"""假 SNMP Agent（测试替身）：子进程运行，stdin/stdout 长度前缀帧收发。

本机沙箱禁止 UDP sendto（含回环），且 pysnmp Agent 与 Manager 同进程
会互相干扰 USM 发现，故假 Agent 独立子进程、经管道传输 SNMP 报文；
编解码、v2c/v3 authPriv、OID 映射走的都是 pysnmp 真实协议栈。
数据覆盖四厂商 CPU/内存/光功率、IF-MIB 接口与计数器（随时间增长）、
LLDP-MIB、ENTITY-SENSOR-MIB。凭据：community=public；
user1=SHA/AES、user2=MD5/DES，口令均为 authpass123/privpass123。
"""
import asyncio
import struct
import sys
import time

from pysnmp.carrier.asyncio.dispatch import AsyncioDispatcher
from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.carrier.base import AbstractTransport, AbstractTransportAddress
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.proto import rfc1902, rfc1905
from pysnmp.smi import instrum

_START = time.monotonic()


def _counter(base, rate):
    return lambda: rfc1902.Counter64(int(base + (time.monotonic() - _START) * rate))


# OID -> 值或 callable（计数器随时间增长，流量差值可测）
DATA = {
    # 系统组
    (1, 3, 6, 1, 2, 1, 1, 1, 0): rfc1902.OctetString(
        "Huawei Versatile Routing Platform Software V200R019C10"),
    (1, 3, 6, 1, 2, 1, 1, 3, 0): lambda: rfc1902.TimeTicks(
        int((time.monotonic() - _START) * 100) + 12345600),
    (1, 3, 6, 1, 2, 1, 1, 5, 0): rfc1902.OctetString("SW-CORE-1"),
    # IF-MIB 接口 1/2/3
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, 1): rfc1902.OctetString("GigabitEthernet0/0/1"),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, 2): rfc1902.OctetString("GigabitEthernet0/0/2"),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, 3): rfc1902.OctetString("Vlanif1"),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1): rfc1902.OctetString("GigabitEthernet0/0/1"),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2): rfc1902.OctetString("GigabitEthernet0/0/2"),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 3): rfc1902.OctetString("Vlanif1"),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1): rfc1902.Integer32(1),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2): rfc1902.Integer32(2),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 3): rfc1902.Integer32(1),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 1): rfc1902.Counter32(3),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 2): rfc1902.Counter32(0),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 3): rfc1902.Counter32(0),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 1): rfc1902.Counter32(1),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 2): rfc1902.Counter32(0),
    (1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 3): rfc1902.Counter32(0),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 1): _counter(10**12, 125000),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 2): _counter(5 * 10**11, 0),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 3): _counter(10**10, 1000),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, 1): _counter(2 * 10**12, 250000),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, 2): _counter(6 * 10**11, 0),
    (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, 3): _counter(2 * 10**10, 2000),
    # 华为 CPU/内存（多实体取最大值：CPU 55、内存 62）
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 5, 1): rfc1902.Integer32(37),
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 5, 2): rfc1902.Integer32(55),
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 7, 1): rfc1902.Integer32(62),
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 7, 2): rfc1902.Integer32(48),
    # 华为光功率：实体 10 uW 形态（141uW≈-8.5dBm），实体 11 百分之一 dBm
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 3, 1, 8, 10): rfc1902.Integer32(141),
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 3, 1, 9, 10): rfc1902.Integer32(501),
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 3, 1, 8, 11): rfc1902.Integer32(-2600),
    (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 3, 1, 9, 11): rfc1902.Integer32(-350),
    (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7, 10): rfc1902.OctetString("GigabitEthernet0/0/1"),
    (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7, 11): rfc1902.OctetString("GigabitEthernet0/0/2"),
    # 华三 CPU/内存/光功率（百分之一 dBm，接口 2 为不支持哨兵）
    (1, 3, 6, 1, 4, 1, 25506, 2, 6, 1, 1, 1, 1, 6, 1): rfc1902.Integer32(44),
    (1, 3, 6, 1, 4, 1, 25506, 2, 6, 1, 1, 1, 1, 8, 1): rfc1902.Integer32(51),
    (1, 3, 6, 1, 4, 1, 25506, 2, 70, 1, 1, 1, 12, 1): rfc1902.Integer32(-850),
    (1, 3, 6, 1, 4, 1, 25506, 2, 70, 1, 1, 1, 9, 1): rfc1902.Integer32(-300),
    (1, 3, 6, 1, 4, 1, 25506, 2, 70, 1, 1, 1, 12, 2): rfc1902.Integer32(2147483647),
    (1, 3, 6, 1, 4, 1, 25506, 2, 70, 1, 1, 1, 9, 2): rfc1902.Integer32(2147483647),
    # 锐捷 CPU 标量
    (1, 3, 6, 1, 4, 1, 4881, 1, 1, 10, 2, 36, 1, 1, 1, 0): rfc1902.Integer32(28),
    # 思科 CPU/内存池（used 600 free 400 -> 60%）
    (1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 8, 1): rfc1902.Integer32(33),
    (1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 5, 1): rfc1902.Gauge32(600),
    (1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, 6, 1): rfc1902.Gauge32(400),
    # ENTITY-SENSOR 光功率（思科）：dBm 类型、precision 1
    (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7, 20): rfc1902.OctetString("GigabitEthernet0/1 Rx Power"),
    (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7, 21): rfc1902.OctetString("GigabitEthernet0/1 Tx Power"),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 1, 20): rfc1902.Integer32(14),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 1, 21): rfc1902.Integer32(14),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 2, 20): rfc1902.Integer32(9),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 2, 21): rfc1902.Integer32(9),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 3, 20): rfc1902.Integer32(1),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 3, 21): rfc1902.Integer32(1),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 4, 20): rfc1902.Integer32(-85),
    (1, 3, 6, 1, 2, 1, 99, 1, 1, 1, 4, 21): rfc1902.Integer32(-30),
    # HOST-RESOURCES 回退（锐捷内存：RAM used 700/size 1000 -> 70%）
    (1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1): rfc1902.Integer32(41),
    (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 2, 1): rfc1902.ObjectIdentifier("1.3.6.1.2.1.25.2.1.2"),
    (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3, 1): rfc1902.OctetString("Physical memory"),
    (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, 1): rfc1902.Integer32(1000),
    (1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 1): rfc1902.Integer32(700),
    # LLDP-MIB：本端口 1 -> 邻居 SW-ACCESS-2 GE0/0/9
    (1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3, 1): rfc1902.OctetString("1"),
    (1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 4, 1): rfc1902.OctetString("GigabitEthernet0/0/1"),
    (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 5, 0, 1, 1): rfc1902.OctetString("001122334455"),
    (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7, 0, 1, 1): rfc1902.OctetString("GE0/0/9"),
    (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 8, 0, 1, 1): rfc1902.OctetString("GigabitEthernet0/0/9"),
    (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9, 0, 1, 1): rfc1902.OctetString("SW-ACCESS-2"),
}


def _value(oid_tuple):
    raw = DATA.get(oid_tuple)
    if raw is None:
        return None
    return raw() if callable(raw) else raw


class _Instrum(instrum.AbstractMibInstrumController):
    def read_variables(self, *var_binds, **kwargs):
        out = []
        for oid, _ in var_binds:
            value = _value(tuple(oid))
            out.append((oid, value if value is not None
                        else rfc1905.NoSuchInstance()))
        return out

    def read_next_variables(self, *var_binds, **kwargs):
        keys = sorted(DATA)
        out = []
        for oid, _ in var_binds:
            nxt = [k for k in keys if k > tuple(oid)]
            if nxt:
                out.append((rfc1902.ObjectIdentifier(nxt[0]), _value(nxt[0])))
            else:
                out.append((oid, rfc1905.EndOfMibView()))
        return out


class _MemAddr(tuple, AbstractTransportAddress):
    pass


class _PipeTransport(AbstractTransport):
    PROTO_TRANSPORT_DISPATCHER = AsyncioDispatcher
    ADDRESS_TYPE = _MemAddr

    def send_message(self, msg, addr):
        sys.stdout.buffer.write(struct.pack(">I", len(msg)) + msg)
        sys.stdout.buffer.flush()


async def _reader(transport):
    loop = asyncio.get_running_loop()
    while True:
        header = await loop.run_in_executor(None, sys.stdin.buffer.read, 4)
        if len(header) < 4:
            return
        size = struct.unpack(">I", header)[0]
        data = b""
        while len(data) < size:
            chunk = await loop.run_in_executor(
                None, sys.stdin.buffer.read, size - len(data))
            if not chunk:
                return
            data += chunk
        if transport._callback_function:
            transport._callback_function(
                transport, _MemAddr(("127.0.0.1", 50000)), data)


async def _main():
    eng = engine.SnmpEngine(snmpEngineID=bytes.fromhex("800000000102030405"))
    transport = _PipeTransport()
    config.add_transport(eng, udp.DOMAIN_NAME, transport)
    config.add_v1_system(eng, "idx", "public")
    config.add_vacm_user(eng, 2, "idx", "noAuthNoPriv", (1, 3, 6), (1, 3, 6))
    config.add_v3_user(eng, "user1", config.USM_AUTH_HMAC96_SHA,
                       "authpass123", config.USM_PRIV_CFB128_AES,
                       "privpass123")
    config.add_vacm_user(eng, 3, "user1", "authPriv", (1, 3, 6), (1, 3, 6))
    config.add_v3_user(eng, "user2", config.USM_AUTH_HMAC96_MD5,
                       "authpass123", config.USM_PRIV_CBC56_DES,
                       "privpass123")
    config.add_vacm_user(eng, 3, "user2", "authPriv", (1, 3, 6), (1, 3, 6))
    ctx = context.SnmpContext(eng)
    ctx.unregister_context_name(b"")
    ctx.register_context_name(b"", _Instrum())
    cmdrsp.GetCommandResponder(eng, ctx)
    cmdrsp.NextCommandResponder(eng, ctx)
    cmdrsp.BulkCommandResponder(eng, ctx)
    sys.stderr.write("ready\n")
    sys.stderr.flush()
    await _reader(transport)


if __name__ == "__main__":
    asyncio.run(_main())
