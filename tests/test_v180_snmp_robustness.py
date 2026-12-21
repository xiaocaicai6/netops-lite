"""v1.8.0 测试：SNMP 采集通道（1.1）+ 命令健壮性/服务化（3.1）。

SNMP 验收替身：tests/snmp_fake_agent.py 子进程假 Agent + 管道传输
（本机沙箱禁止 UDP sendto，且 pysnmp Agent/Manager 同进程干扰 USM
发现）；编解码、v2c/v3 authPriv（SHA/AES、MD5/DES）、OID 映射、
失败回退 CLI、via 标注均走真实 pysnmp 协议栈验证。
未真机验证项（两通道偏差、厂商私有 OID 单位、Windows 服务注册）
在文档与报告中如实标注，不在本测试冒充。
运行：python -m unittest tests.test_v180_snmp_robustness -v
"""
import asyncio
import json
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v180-test-"))

from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import (approvals, console_service, db, devices_io, inspection,  # noqa: E402
                 monitor, snmp)
from app.command_policy import command_timeout  # noqa: E402
from app.crypto import encrypt_text  # noqa: E402
from app.devices import snmp_oids as oids  # noqa: E402
from app.devices.serial_transport import (TransportError,  # noqa: E402
                                          acquire_serial_port,
                                          force_release_serial_port,
                                          release_serial_port,
                                          serial_port_occupancy)
from app.main import app  # noqa: E402

KEY = Fernet.generate_key()
ADMIN_PW = "AdminPass#2026"
ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------- 假 Agent

_agent_proc = None
_agent_current = {}
_agent_write_lock = threading.Lock()


def _agent_reader():
    proc = _agent_proc
    while True:
        header = proc.stdout.read(4)
        if len(header) < 4:
            return
        size = struct.unpack(">I", header)[0]
        data = b""
        while len(data) < size:
            chunk = proc.stdout.read(size - len(data))
            if not chunk:
                return
            data += chunk
        transport = _agent_current.get("transport")
        if transport is not None:
            def deliver(transport=transport, data=data):
                if transport._callback_function:
                    transport._callback_function(
                        transport, transport.ADDRESS_TYPE(("127.0.0.1", 161)),
                        data)
            transport.loop.call_soon_threadsafe(deliver)


def setUpModule():
    global _agent_proc
    from pysnmp.carrier.asyncio.dispatch import AsyncioDispatcher
    from pysnmp.carrier.base import AbstractTransport, AbstractTransportAddress

    class MemAddr(tuple, AbstractTransportAddress):
        pass

    class PipeTransport(AbstractTransport):
        PROTO_TRANSPORT_DISPATCHER = AsyncioDispatcher
        ADDRESS_TYPE = MemAddr

        def __init__(self, loop):
            self.loop = loop
            _agent_current["transport"] = self

        def send_message(self, msg, addr):
            with _agent_write_lock:
                _agent_proc.stdin.write(struct.pack(">I", len(msg)) + msg)
                _agent_proc.stdin.flush()

    _agent_proc = subprocess.Popen(
        [sys.executable, str(ROOT / "tests" / "snmp_fake_agent.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE)
    ready = _agent_proc.stderr.readline().decode().strip()
    assert ready == "ready", f"假 Agent 启动失败：{ready}"
    threading.Thread(target=_agent_reader, daemon=True).start()
    snmp._transport_factory = lambda config, loop: PipeTransport(loop)
    db.init_db()
    # 测试加速：单请求 1 秒、不重试（v3 引擎发现重发不受 retries 影响）
    db.set_setting("snmp_timeout_sec", "1")
    db.set_setting("snmp_retries", "0")
    db.set_setting("snmp_total_timeout_sec", "15")


def tearDownModule():
    snmp._transport_factory = None
    db.set_setting("snmp_timeout_sec", "2")
    db.set_setting("snmp_retries", "1")
    db.set_setting("snmp_total_timeout_sec", "15")
    if _agent_proc is not None:
        _agent_proc.terminate()
        _agent_proc.wait(timeout=10)


def clean_tables():
    db.init_db()
    for table in ("command_approvals", "traffic_samples", "inspection_results",
                  "inspections", "devices", "audit_logs", "alerts",
                  "console_sessions", "console_captures", "platform_logs"):
        try:
            db.execute(f"DELETE FROM {table}")
        except Exception:  # noqa: BLE001
            pass


def add_snmp_device(vendor="huawei", version="v2c", community="public",
                    user="user1", auth="sha", auth_key="authpass123",
                    priv="aes", priv_key="privpass123", ip="127.0.0.1",
                    port=22, name="SNMP测试交换机"):
    device_id = db.execute(
        "INSERT INTO devices(name, vendor, model, ip, port, username,"
        " password_enc, group_name, is_mock, status, remark, created_at,"
        " connection_type, snmp_version, snmp_port, snmp_community_enc,"
        " snmp_v3_username, snmp_v3_auth_protocol, snmp_v3_auth_key_enc,"
        " snmp_v3_priv_protocol, snmp_v3_priv_key_enc)"
        " VALUES (?, ?, 'S5700', ?, ?, 'admin', '', '默认分组', 0, 'unknown',"
        " '', ?, 'ssh', ?, 161, ?, ?, ?, ?, ?, ?)",
        (name, vendor, ip, port, db.now_iso(), version,
         encrypt_text(KEY, community), user, auth,
         encrypt_text(KEY, auth_key), priv, encrypt_text(KEY, priv_key)))
    return db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))


# ---------------------------------------------------------------- OID 解析

class TestSnmpOids(unittest.TestCase):
    def test_aggregate_percent_filters_and_takes_max(self):
        self.assertEqual(oids.aggregate_percent([37, 55, -1, 101, "x", None]), 55)
        self.assertIsNone(oids.aggregate_percent([-5, 200, None]))

    def test_cisco_and_hr_memory(self):
        used = {oids.CISCO_MEM_USED + ".1": 600, oids.CISCO_MEM_USED + ".2": 10}
        free = {oids.CISCO_MEM_FREE + ".1": 400, oids.CISCO_MEM_FREE + ".2": 90}
        self.assertEqual(oids.cisco_memory_percent(used, free), 60)
        types = {oids.HR_STORAGE_TYPE + ".1": oids.HR_STORAGE_RAM_TYPE,
                 oids.HR_STORAGE_TYPE + ".2": "1.3.6.1.2.1.25.2.1.4"}
        sizes = {oids.HR_STORAGE_SIZE + ".1": 1000,
                 oids.HR_STORAGE_SIZE + ".2": 100}
        used_hr = {oids.HR_STORAGE_USED + ".1": 700,
                   oids.HR_STORAGE_USED + ".2": 99}
        self.assertEqual(oids.hr_memory_percent(types, sizes, used_hr), 70)

    def test_optical_conversions_and_sentinel(self):
        # 华为 uW 形态与百分之一 dBm 形态（单位待真机核实，启发式）
        self.assertAlmostEqual(oids.huawei_optical_dbm(141), -8.51, places=1)
        self.assertEqual(oids.huawei_optical_dbm(-2600), -26.0)
        self.assertIsNone(oids.huawei_optical_dbm(2147483647))
        self.assertEqual(oids.centi_dbm(-850), -8.5)
        self.assertIsNone(oids.centi_dbm(2147483647))

    def test_sensor_optical_dbm_and_watts(self):
        names = {oids.ENT_PHYSICAL_NAME + ".20": "GE0/1 Rx Power",
                 oids.ENT_PHYSICAL_NAME + ".21": "GE0/1 Tx Power"}
        types = {oids.ENT_SENSOR_TYPE + ".20": 14,
                 oids.ENT_SENSOR_TYPE + ".21": 6}
        scales = {oids.ENT_SENSOR_SCALE + ".20": 9,
                  oids.ENT_SENSOR_SCALE + ".21": 8}  # milli-watts
        precisions = {oids.ENT_SENSOR_PRECISION + ".20": 1,
                      oids.ENT_SENSOR_PRECISION + ".21": 0}
        values = {oids.ENT_SENSOR_VALUE + ".20": -85,
                  oids.ENT_SENSOR_VALUE + ".21": 1}  # 1mW = 0dBm
        items = oids.sensor_optical_items(names, types, scales, precisions,
                                          values)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["rx_dbm"], -8.5)
        self.assertEqual(items[0]["tx_dbm"], 0.0)

    def test_lldp_rows_and_oper_status(self):
        neighbors = oids.parse_lldp_rows(
            {oids.LLDP_LOC_PORT_DESC + ".1": "GigabitEthernet0/0/1"}, {},
            {oids.LLDP_REM_CHASSIS_ID + ".0.1.1": "001122334455"},
            {oids.LLDP_REM_PORT_ID + ".0.1.1": "GE0/0/9"},
            {oids.LLDP_REM_PORT_DESC + ".0.1.1": "GigabitEthernet0/0/9"},
            {oids.LLDP_REM_SYS_NAME + ".0.1.1": "SW-ACCESS-2"})
        self.assertEqual(neighbors, [{
            "local_interface": "GigabitEthernet0/0/1",
            "neighbor": "SW-ACCESS-2",
            "neighbor_interface": "GigabitEthernet0/0/9",
            "neighbor_mgmt_ip": ""}])  # v1.9 新增管理地址字段
        self.assertEqual(oids.oper_status_label(1), "up")
        self.assertEqual(oids.oper_status_label(2), "down")
        self.assertEqual(oids.oper_status_label(5), "unknown")


# ---------------------------------------------------------------- 假 Agent

class TestSnmpAgent(unittest.TestCase):
    def setUp(self):
        clean_tables()

    def test_v2c_probe_cpu_memory_interfaces_optical_lldp(self):
        device = add_snmp_device()
        probe = snmp.probe(device, KEY)
        self.assertEqual(probe["sys_name"], "SW-CORE-1")
        self.assertGreater(probe["uptime_ticks"], 0)
        cpu_mem = snmp.collect_cpu_memory(device, KEY)
        self.assertEqual(cpu_mem["cpu_percent"], 55)   # 多实体取最大值
        self.assertEqual(cpu_mem["memory_percent"], 62)
        interfaces = snmp.collect_interfaces(device, KEY)
        self.assertEqual(len(interfaces), 3)
        first = interfaces[0]
        self.assertEqual((first["name"], first["status"], first["in_errors"]),
                         ("GigabitEthernet0/0/1", "up", 3))
        self.assertGreater(first["in_octets"], 10**12)
        optical = snmp.collect_optical(device, KEY)
        self.assertEqual(len(optical), 2)
        self.assertAlmostEqual(optical[0]["rx_dbm"], -8.51, places=1)
        self.assertEqual(optical[1]["rx_dbm"], -26.0)
        neighbors = snmp.collect_lldp(device, KEY)
        self.assertEqual(neighbors[0]["neighbor"], "SW-ACCESS-2")

    def test_vendor_cpu_memory_optical(self):
        h3c = add_snmp_device(vendor="h3c", name="华三")
        self.assertEqual(snmp.collect_cpu_memory(h3c, KEY)["cpu_percent"], 44)
        optical = snmp.collect_optical(h3c, KEY)
        self.assertEqual(len(optical), 1)  # 哨兵接口被过滤
        self.assertEqual(optical[0]["rx_dbm"], -8.5)
        ruijie = add_snmp_device(vendor="ruijie", name="锐捷")
        result = snmp.collect_cpu_memory(ruijie, KEY)
        self.assertEqual(result["cpu_percent"], 28)
        self.assertEqual(result["memory_percent"], 70)  # HOST-RESOURCES 回退
        with self.assertRaises(snmp.SnmpError) as ctx:
            snmp.collect_optical(ruijie, KEY)
        self.assertIn("待真机核实", str(ctx.exception))
        cisco = add_snmp_device(vendor="cisco", name="思科")
        result = snmp.collect_cpu_memory(cisco, KEY)
        self.assertEqual((result["cpu_percent"], result["memory_percent"]),
                         (33, 60))
        self.assertEqual(snmp.collect_optical(cisco, KEY)[0]["rx_dbm"], -8.5)

    def test_v3_authpriv_sha_aes_and_md5_des(self):
        sha_aes = add_snmp_device(version="v3")
        self.assertEqual(snmp.probe(sha_aes, KEY)["sys_name"], "SW-CORE-1")
        md5_des = add_snmp_device(version="v3", user="user2", auth="md5",
                                  priv="des", name="v3-md5-des")
        self.assertEqual(snmp.probe(md5_des, KEY)["sys_name"], "SW-CORE-1")
        self.assertEqual(
            snmp.collect_cpu_memory(md5_des, KEY)["cpu_percent"], 55)

    def test_v3_wrong_key_and_wrong_community_fail(self):
        wrong = add_snmp_device(version="v3", auth_key="wrongpass123")
        with self.assertRaises(snmp.SnmpError):
            snmp.probe(wrong, KEY)
        wrong_community = add_snmp_device(community="private-wrong",
                                          name="错团体名")
        with self.assertRaises(snmp.SnmpError) as ctx:
            snmp.probe(wrong_community, KEY)
        self.assertIn("无响应", str(ctx.exception))

    def test_config_from_device_guards(self):
        device = add_snmp_device()
        self.assertIsNotNone(snmp.config_from_device(device, KEY))
        # 未解锁：凭证已加密但无密钥 -> 明确报错供回退
        with self.assertRaises(snmp.SnmpError) as ctx:
            snmp.config_from_device(device, None)
        self.assertIn("未解锁", str(ctx.exception))
        # 未启用 / 演示设备 -> None（直接 CLI）
        plain = dict(device, snmp_version="")
        self.assertIsNone(snmp.config_from_device(plain, KEY))
        mock_device = dict(device, is_mock=1)
        self.assertIsNone(snmp.config_from_device(mock_device, KEY))
        # 无管理 IP -> 报错
        no_ip = dict(device, ip="")
        with self.assertRaises(snmp.SnmpError):
            snmp.config_from_device(no_ip, KEY)


# ---------------------------------------------------------------- 双通道

class _FakeCliTransport:
    """CLI 假传输：collect 按项返回预置回显，记录被请求的采集项。"""

    def __init__(self, outputs):
        self.outputs = outputs
        self.requested = None
        self.closed = False

    def collect(self, vendor, items):
        self.requested = list(items)
        return {item: self.outputs.get(item, "") for item in items}

    def run_command(self, command):
        return self.outputs.get("optical", "")

    def close(self):
        self.closed = True


class TestDualChannel(unittest.TestCase):
    def setUp(self):
        clean_tables()

    def test_monitor_traffic_snmp_via_and_top(self):
        device = add_snmp_device()
        result = monitor.collect_traffic([device["id"]], KEY, "tester",
                                         interval_sec=2)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["channels"][0]["via"], "snmp")
        ge1 = next(s for s in result["samples"]
                   if s["interface"] == "GigabitEthernet0/0/1")
        self.assertEqual(ge1["via"], "snmp")
        # 假 Agent 入速率 125000 B/s = 1 Mbps，容忍采样时序误差
        self.assertGreater(ge1["in_bps"], 500_000)
        self.assertIn("SNMP 1 台", result["note"])
        top = monitor.traffic_top(hours=1, limit=5)
        self.assertTrue(top and top[0]["via"] == "snmp")

    def test_monitor_optical_snmp_via_and_warn(self):
        device = add_snmp_device()
        result = monitor.collect_optical(device["id"], KEY, "tester")
        self.assertTrue(result["supported"])
        self.assertEqual(result["via"], "snmp")
        levels = {i["name"]: i["level"] for i in result["items"]}
        self.assertEqual(levels["GigabitEthernet0/0/2"], "warn")  # -26 dBm

    def test_monitor_optical_fallback_cli(self):
        device = add_snmp_device(community="wrong-community")
        fake = _FakeCliTransport(
            {"optical": "GigabitEthernet0/0/1 -8.5 -3.0 35"})
        with mock.patch.object(monitor, "_open_transport",
                               return_value=fake):
            result = monitor.collect_optical(device["id"], KEY, "tester")
        self.assertTrue(result["supported"])
        self.assertEqual(result["via"], "cli")
        self.assertIn("无响应", result["snmp_error"])
        self.assertIn("回退 CLI", result["message"])

    def test_inspection_all_snmp_skips_cli(self):
        device = add_snmp_device()
        with mock.patch.object(
                inspection, "make_transport",
                side_effect=AssertionError("全 SNMP 覆盖不应打开 CLI")):
            result = inspection.inspect_one(
                device, KEY, inspection.get_thresholds(),
                items=["cpu", "memory", "interfaces"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["data"]["channel"], "snmp")
        self.assertEqual(result["data"]["cpu_percent"], 55)
        self.assertEqual(set(result["data"]["via"].values()), {"snmp"})

    def test_inspection_mixed_default_items(self):
        device = add_snmp_device()
        fake = _FakeCliTransport({
            "routes": "Total routes: 12\n0.0.0.0/0 via 10.0.0.254",
            "log": "normal log line",
            "environment": "Temperature: 41 C\nPower Normal\nFan Normal",
        })
        with mock.patch.object(inspection, "make_transport",
                               return_value=fake):
            result = inspection.inspect_one(
                device, KEY, inspection.get_thresholds())
        # 默认项中 routes/log/environment 无 SNMP 覆盖，只对剩余项走 CLI
        self.assertEqual(fake.requested, ["routes", "log", "environment"])
        self.assertEqual(result["data"]["channel"], "mixed")
        self.assertEqual(result["data"]["via"]["cpu"], "snmp")
        self.assertEqual(result["data"]["via"]["routes"], "cli")
        self.assertEqual(result["data"]["routes"]["total"], 12)
        self.assertIn("[SNMP 采集]", result["raw"]["cpu"])

    def test_inspection_snmp_failure_falls_back_cli(self):
        device = add_snmp_device(community="wrong-community")
        fake = _FakeCliTransport({
            "cpu": "CPU Usage: 42%", "memory": "Memory usage: 55%"})
        with mock.patch.object(inspection, "make_transport",
                               return_value=fake):
            result = inspection.inspect_one(
                device, KEY, inspection.get_thresholds(),
                items=["cpu", "memory"])
        self.assertEqual(result["data"]["channel"], "cli")
        self.assertEqual(result["data"]["cpu_percent"], 42)
        self.assertIn("无响应", result["data"]["snmp_error"])

    def test_probe_health_snmp_first_then_tcp_fallback(self):
        snmp_device = add_snmp_device(port=1, name="SNMP探活")  # TCP 不通
        result = devices_io.probe_health(KEY)
        self.assertEqual(result["channels"][snmp_device["id"]], "snmp")
        row = db.query_one("SELECT status FROM devices WHERE id=?",
                           (snmp_device["id"],))
        self.assertEqual(row["status"], "online")
        # SNMP 失败回退 TCP：本地监听端口冒充 SSH 管理口
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        tcp_device = add_snmp_device(community="wrong-community",
                                     port=listener.getsockname()[1],
                                     name="TCP回退")
        # 假 Agent 管道为单通道，并发探两台会串扰（真机各走各的 UDP 无此
        # 问题）；删掉首台后单独验证 TCP 回退
        db.execute("DELETE FROM devices WHERE id=?", (snmp_device["id"],))
        result = devices_io.probe_health(KEY)
        self.assertEqual(result["channels"][tcp_device["id"]], "tcp")
        self.assertEqual(result["via_counts"].get("tcp"), 1)
        row = db.query_one("SELECT status FROM devices WHERE id=?",
                           (tcp_device["id"],))
        self.assertEqual(row["status"], "online")


# ---------------------------------------------------------------- 设备 CRUD

class TestDeviceCrudSnmp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        cls.client = TestClient(app)
        cls.client.__enter__()
        resp = cls.client.post("/api/auth/setup",
                               json={"username": "admin",
                                     "password": ADMIN_PW})
        if resp.status_code != 200:
            resp = cls.client.post("/api/auth/login",
                                   json={"username": "admin",
                                         "password": ADMIN_PW})
        assert resp.status_code == 200, resp.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def setUp(self):
        clean_tables()

    def test_create_v3_masked_and_update_leave_blank(self):
        resp = self.client.post("/api/devices", json={
            "name": "核心交换机SNMP", "vendor": "huawei", "ip": "10.0.0.1",
            "username": "admin", "password": "DeviceSecret#1",
            "snmp_version": "v3", "snmp_port": 161,
            "snmp_v3_username": "netops", "snmp_v3_auth_protocol": "sha",
            "snmp_v3_auth_key": "AuthSecret#123",
            "snmp_v3_priv_protocol": "aes",
            "snmp_v3_priv_key": "PrivSecret#123"})
        self.assertEqual(resp.status_code, 200, resp.text)
        device_id = resp.json()["id"]
        devices = self.client.get("/api/devices").json()
        created = next(d for d in devices if d["id"] == device_id)
        self.assertTrue(created["snmp_configured"])
        self.assertEqual(created["snmp_version"], "v3")
        self.assertTrue(created["has_snmp_v3_auth_key"])
        self.assertTrue(created["has_snmp_v3_priv_key"])
        dumped = json.dumps(devices)
        self.assertNotIn("AuthSecret#123", dumped)
        self.assertNotIn("PrivSecret#123", dumped)
        self.assertNotIn("snmp_v3_auth_key_enc", created)
        row = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        self.assertNotIn("AuthSecret#123", row["snmp_v3_auth_key_enc"])
        auth_enc_before = row["snmp_v3_auth_key_enc"]
        # 编辑留空不覆盖
        resp = self.client.put(f"/api/devices/{device_id}", json={
            "name": "核心交换机SNMP", "vendor": "huawei", "ip": "10.0.0.1",
            "username": "admin", "snmp_version": "v3",
            "snmp_v3_username": "netops"})
        self.assertEqual(resp.status_code, 200, resp.text)
        row = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        self.assertEqual(row["snmp_v3_auth_key_enc"], auth_enc_before)
        # 清除凭证 + 停用
        resp = self.client.put(f"/api/devices/{device_id}", json={
            "name": "核心交换机SNMP", "vendor": "huawei", "ip": "10.0.0.1",
            "username": "admin", "snmp_version": "",
            "snmp_clear_credentials": True})
        self.assertEqual(resp.status_code, 200, resp.text)
        row = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        self.assertEqual(row["snmp_v3_auth_key_enc"], "")
        self.assertEqual(row["snmp_version"], "")

    def test_snmp_validation(self):
        base = {"name": "校验设备", "vendor": "huawei", "ip": "10.0.0.2"}
        resp = self.client.post("/api/devices", json={
            **base, "snmp_version": "v2c"})  # 缺 community
        self.assertEqual(resp.status_code, 400)
        self.assertIn("community", resp.json()["detail"])
        resp = self.client.post("/api/devices", json={
            **base, "snmp_version": "v3", "snmp_v3_username": "u",
            "snmp_v3_auth_key": "short", "snmp_v3_priv_key": "longenough1"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("至少 8 位", resp.json()["detail"])
        resp = self.client.post("/api/devices", json={
            "name": "Console无IP", "vendor": "huawei", "ip": "",
            "connection_type": "console", "serial_port": "COM4",
            "snmp_version": "v2c", "snmp_community": "public"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("管理 IP", resp.json()["detail"])

    def test_settings_snmp_fields(self):
        resp = self.client.put("/api/settings", json={
            "snmp_timeout_sec": 3, "snmp_retries": 2,
            "snmp_total_timeout_sec": 20})
        self.assertEqual(resp.status_code, 200, resp.text)
        system = self.client.get("/api/settings").json()["system"]
        self.assertEqual(system["snmp_timeout_sec"], 3)
        self.assertEqual(system["snmp_retries"], 2)
        self.assertEqual(system["snmp_total_timeout_sec"], 20)
        # 恢复测试加速值，避免影响其他用例
        db.set_setting("snmp_timeout_sec", "1")
        db.set_setting("snmp_retries", "0")
        db.set_setting("snmp_total_timeout_sec", "15")

    def test_migration_old_db_columns(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY,"
                     " name TEXT, vendor TEXT, ip TEXT)")
        conn.execute("CREATE TABLE traffic_samples (id INTEGER PRIMARY KEY,"
                     " ts TEXT, device_id INTEGER, interface TEXT)")
        db._ensure_columns(conn)
        device_cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)")}
        self.assertTrue({"snmp_version", "snmp_community_enc",
                         "snmp_v3_auth_key_enc", "snmp_v3_priv_key_enc"}
                        <= device_cols)
        traffic_cols = {r[1] for r in
                        conn.execute("PRAGMA table_info(traffic_samples)")}
        self.assertIn("via", traffic_cols)
        conn.close()
        # 新库 SCHEMA 直接含 SNMP 列
        conn = sqlite3.connect(":memory:")
        conn.executescript(db.SCHEMA)
        device_cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)")}
        self.assertIn("snmp_version", device_cols)
        conn.close()


# ---------------------------------------------------------------- 超时分级

class TestCommandTimeout(unittest.TestCase):
    def test_tiers(self):
        cases = [
            ("display current-configuration", 180),
            ("show running-config", 180),
            ("display interface", 120),
            ("display interface brief", 60),
            ("display ip routing-table", 120),
            ("display mac-address", 120),
            ("display arp all", 120),
            ("display transceiver diagnosis interface", 120),
            ("display logbuffer", 90),
            ("show logging", 90),
            ("ping 10.0.0.1", 45),
            ("ping -c 20 10.0.0.1", 75),
            ("ping -c 100 10.0.0.1", 300),
            ("tracert 10.0.0.1", 90),
            ("save", 120),
            ("copy running-config startup-config", 120),
            ("display cpu-usage", 60),
            ("logging synchronous", 60),
        ]
        for command, expected in cases:
            self.assertEqual(command_timeout(command), expected, command)
        # base 只放大不缩小（ping 除外）
        self.assertEqual(command_timeout("display cpu-usage", base=90), 90)
        self.assertEqual(command_timeout("ping 10.0.0.1", base=90), 45)

    def test_ssh_and_console_use_tiers(self):
        from app.devices.console_protocol import ConsoleSession
        from app.devices.transport import SSHTransport

        class FakeConn:
            def __init__(self):
                self.timeouts = []

            def send_command(self, command, read_timeout=60):
                self.timeouts.append(read_timeout)
                return "ok"

        transport = SSHTransport({"vendor": "huawei", "ip": "127.0.0.1"},
                                 "pw")
        fake = FakeConn()
        transport._conn = fake
        with mock.patch.object(SSHTransport, "_connect", return_value=fake):
            transport.run_command("display logbuffer")
            transport.run_command("ping 10.0.0.1")
        self.assertEqual(fake.timeouts, [90, 45])

        session = ConsoleSession.__new__(ConsoleSession)
        session.timeout = 60.0
        self.assertEqual(
            session._effective_command_timeout("display interface", None), 120)
        self.assertEqual(
            session._effective_command_timeout("display logbuffer", None), 90)


# ---------------------------------------------------------------- 审批健壮性

class _FakeSequenceTransport:
    """审批序列假传输：按 fail_at 行号失败（transport_error 或命令错误）。"""

    def __init__(self, fail_at=None, category="command_error"):
        self.fail_at = fail_at
        self.category = category
        self.closed = False

    def execute_sequence(self, items):
        lines = []
        stopped_at = None
        for item in items:
            line = dict(item)
            if stopped_at is not None:
                line["status"] = "skipped"
            elif self.fail_at is not None and item.get("index") == self.fail_at:
                line["status"] = "failed"
                line["error"] = "模拟失败"
                line["error_classification"] = {
                    "category": self.category, "label": "模拟",
                    "suggested_action": ""}
                stopped_at = item.get("index")
            else:
                line["status"] = "executed"
                line["output"] = "ok"
            lines.append(line)
        return {"success": stopped_at is None, "lines": lines,
                "stopped_at": stopped_at, "warnings": [], "cleanup": "",
                "final_view": {}}

    def run_command(self, command):
        return "ok"

    def close(self):
        self.closed = True


class TestApprovalRobustness(unittest.TestCase):
    def setUp(self):
        clean_tables()
        self.device = add_snmp_device(version="", name="审批设备")

    def _submit_change(self):
        result = approvals.submit_command(
            self.device["id"], source="manual", username="admin",
            role="admin", fernet_key=KEY,
            command_sequence=[
                "system-view", "interface GigabitEthernet0/0/1",
                "ip address 10.0.0.1 255.255.255.0", "description uplink"])
        self.assertEqual(result["kind"], "pending", result)
        return result["approval_id"]

    def test_readonly_sequence_transport_retry_once(self):
        normalized = {"items": [
            {"index": 1, "command": "display cpu-usage",
             "classification": "readonly", "is_navigation": False},
            {"index": 2, "command": "display memory-usage",
             "classification": "readonly", "is_navigation": False}],
            "verification_commands": [], "rollback_sequence": [],
            "rollback_notes": []}
        transports = [_FakeSequenceTransport(fail_at=1,
                                             category="transport_error"),
                      _FakeSequenceTransport()]
        with mock.patch.object(approvals, "_make_transport",
                               side_effect=lambda d, k: transports.pop(0)):
            execution = approvals._execute_sequence_on_device(
                self.device, normalized, KEY)
        self.assertTrue(execution["success"])
        self.assertTrue(execution.get("retried"))

    def test_change_sequence_never_retried(self):
        normalized = {"items": [
            {"index": 1, "command": "system-view",
             "classification": "change", "is_navigation": True},
            {"index": 2, "command": "sysname SW-NEW",
             "classification": "change", "is_navigation": False}],
            "verification_commands": [], "rollback_sequence": [],
            "rollback_notes": []}
        calls = []

        def make(device, key):
            calls.append(1)
            return _FakeSequenceTransport(fail_at=2,
                                          category="transport_error")

        with mock.patch.object(approvals, "_make_transport", side_effect=make):
            execution = approvals._execute_sequence_on_device(
                self.device, normalized, KEY)
        self.assertFalse(execution["success"])
        self.assertEqual(len(calls), 1)  # 含变更行绝不重发

    def test_failure_auto_creates_rollback_pending(self):
        approval_id = self._submit_change()
        # 序列行：1 system-view 2 interface 3 ip address 4 description
        # 5 quit 6 return；第 4 行失败（ip 已生效）
        fake = _FakeSequenceTransport(fail_at=4)
        with mock.patch.object(approvals, "_make_transport",
                               return_value=fake):
            result = approvals.approve(approval_id, username="admin",
                                       fernet_key=KEY)
        self.assertEqual(result["kind"], "failed")
        rollback_id = result["rollback_approval_id"]
        self.assertIsNotNone(rollback_id)
        rollback = approvals.get_approval(rollback_id)
        self.assertEqual(rollback["status"], "pending")  # 只建单不执行
        self.assertIn(f"审批单 #{approval_id}", rollback["context"])
        self.assertIn("第 4 行", rollback["context"])
        commands = [i["command"] for i in rollback["command_sequence"]]
        self.assertTrue(any("undo ip address" in c for c in commands))
        self.assertIn("回退待审批单", result["reason"])

    def test_first_change_failure_no_rollback(self):
        approval_id = self._submit_change()
        fake = _FakeSequenceTransport(fail_at=3)  # ip 行即失败，未生效
        with mock.patch.object(approvals, "_make_transport",
                               return_value=fake):
            result = approvals.approve(approval_id, username="admin",
                                       fernet_key=KEY)
        self.assertEqual(result["kind"], "failed")
        self.assertIsNone(result["rollback_approval_id"])
        self.assertIn("未自动生成回退单", result["reason"])
        pending = db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals"
            " WHERE status='pending'")
        self.assertEqual(pending["c"], 0)


# ---------------------------------------------------------------- 串口占用

class TestSerialOccupancy(unittest.TestCase):
    def setUp(self):
        clean_tables()

    def test_lock_label_error_and_force_release_closer(self):
        closed = []
        owner = acquire_serial_port("COM9", label="核心交换机 Console 会话",
                                    closer=lambda: closed.append(True))
        try:
            occupancy = serial_port_occupancy("com9")
            self.assertEqual(occupancy["label"], "核心交换机 Console 会话")
            self.assertTrue(occupancy["started_at"])
            with self.assertRaises(TransportError) as ctx:
                acquire_serial_port("COM9")
            self.assertIn("核心交换机 Console 会话", str(ctx.exception))
            self.assertIn("始于", str(ctx.exception))
            info = force_release_serial_port("COM9")
            self.assertTrue(info["closer_called"])
            self.assertEqual(closed, [True])
            self.assertIsNone(serial_port_occupancy("COM9"))
        finally:
            release_serial_port("COM9", owner)

    def _add_console_device(self):
        device_id = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, mock_key, status, remark,"
            " created_at, connection_type, serial_port, baudrate)"
            " VALUES ('演示Console', 'huawei', 'S5700', '', 22, 'admin', '',"
            " '默认分组', 1, 'mock_console_huawei', 'online', '', ?,"
            " 'console', 'COM3', 9600)", (db.now_iso(),))
        return db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))

    def test_acquire_port_detailed_error_and_force_release_capture(self):
        device = self._add_console_device()
        capture = console_service.start_capture(device["id"], KEY, "admin")
        try:
            occupancy = console_service.port_occupancy(device)
            self.assertTrue(occupancy["occupied"])
            self.assertEqual(occupancy["occupant"]["kind"], "开机日志捕获")
            with self.assertRaises(console_service.ConsoleError) as ctx:
                console_service.acquire_port(device, "Web终端", "other")
            self.assertIn("开机日志捕获", ctx.exception.detail)
            self.assertIn("始于", ctx.exception.detail)
            result = console_service.force_release_port(device["id"], "admin")
            self.assertTrue(result["released"])
            self.assertTrue(any("捕获" in a for a in result["actions"]))
            self.assertFalse(console_service.port_occupancy(device)["occupied"])
            row = db.query_one("SELECT status FROM console_captures"
                               " WHERE id=?", (capture["id"],))
            self.assertEqual(row["status"], "stopped")
            audits = db.query("SELECT * FROM audit_logs"
                              " WHERE action='串口强制释放'")
            self.assertTrue(audits)
            logs = db.query("SELECT * FROM platform_logs"
                            " WHERE summary LIKE '%串口强制释放%'")
            self.assertTrue(logs)
        finally:
            try:
                console_service.stop_capture(capture["id"], "admin")
            except Exception:  # noqa: BLE001
                pass

    def test_force_release_terminal_session(self):
        device = self._add_console_device()

        class FakeWebSocket:
            def __init__(self):
                self.sent = []
                self.closed = False

            async def send_bytes(self, data):
                self.sent.append(data.decode("utf-8", "replace"))

            async def receive(self):
                await asyncio.sleep(3600)
                return {"type": "websocket.disconnect"}

            async def close(self, code=1000):
                self.closed = True

        ws = FakeWebSocket()
        thread = threading.Thread(
            target=lambda: asyncio.run(
                console_service.run_terminal_websocket(
                    ws, device, "admin", KEY)),
            daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if console_service.port_occupancy(device)["occupied"] and ws.sent:
                break
            time.sleep(0.1)
        self.assertTrue(console_service.port_occupancy(device)["occupied"])
        result = console_service.force_release_port(device["id"], "admin")
        self.assertTrue(result["released"])
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertTrue(any("强制释放" in text for text in ws.sent))
        self.assertFalse(console_service.port_occupancy(device)["occupied"])
        sessions = db.query("SELECT * FROM console_sessions"
                            " WHERE kind='terminal'")
        self.assertTrue(sessions)
        self.assertEqual(sessions[-1]["status"], "stopped")


# ---------------------------------------------------------------- NSSM/版本

class TestServiceScripts(unittest.TestCase):
    def test_nssm_scripts_exist_with_key_params(self):
        install = (ROOT / "scripts" / "install-service.bat").read_text(
            encoding="utf-8")
        for token in ("NetOpsLite", "nssm", "SERVICE_AUTO_START",
                      "AppExit Default Restart", "AppRestartDelay",
                      "NETOPS_NO_BROWSER=1", "AppStdout", "AppStderr",
                      "AppRotateFiles", "net session", "管理员"):
            self.assertIn(token, install)
        uninstall = (ROOT / "scripts" / "uninstall-service.bat").read_text(
            encoding="utf-8")
        for token in ("NetOpsLite", "stop", "remove", "管理员"):
            self.assertIn(token, uninstall)

    def test_version_and_requirements(self):
        import app
        self.assertEqual(app.__version__, "2.0.0")
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("pysnmp>=7.1,<8", requirements)
        self.assertIn("纯 Python", requirements)
        self.assertIn("cryptography>=47", requirements)


if __name__ == "__main__":
    unittest.main()
