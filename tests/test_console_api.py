"""Console（串口）后端 API 测试：临时 NETOPS_DATA_DIR + TestClient。

覆盖：建 Console 设备（密码加密不回显）、串口枚举（不过滤/自然排序）、
演示 Console 设备巡检/备份、identify、波特率探测、开机日志捕获
start/stop/analyze、开局向导 preview/execute 门禁、密码恢复确认、
只读用户终端 WebSocket 被拒与写接口 403、会话记录可查、CSV 导入与
Console 探活、老库平滑迁移。
运行：python -m unittest tests.test_console_api -v
"""
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-console-test-"))

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from app import agent, console_service, db, devices_io  # noqa: E402
from app.devices.transport import reset_mock_state  # noqa: E402
from app.main import app  # noqa: E402

ADMIN_PW = "AdminPass#2026"
VIEWER_PW = "ViewerPass#2026"
DEVICE_PW = "DeviceSecret#1"
ENABLE_PW = "EnableSecret#1"
WIZARD_PW = "Wizard#Pass123"


class ConsoleApiTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        for table in ("console_sessions", "console_captures", "config_backups",
                      "inspection_results", "inspections", "devices",
                      "audit_logs", "users", "alerts"):
            try:
                db.execute(f"DELETE FROM {table}")
            except Exception:
                pass
        reset_mock_state()
        cls.client = TestClient(app)
        cls.client.__enter__()
        resp = cls.client.post("/api/auth/setup",
                               json={"username": "admin", "password": ADMIN_PW})
        if resp.status_code != 200:  # 已初始化时直接登录
            resp = cls.client.post(
                "/api/auth/login",
                json={"username": "admin", "password": ADMIN_PW})
        assert resp.status_code == 200, resp.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def ensure_demo_console(self) -> dict:
        resp = self.client.post("/api/demo/load")
        self.assertEqual(resp.status_code, 200, resp.text)
        devices = self.client.get("/api/devices").json()
        console = [d for d in devices if d["connection_type"] == "console"]
        self.assertTrue(console, f"演示 Console 设备未载入：{devices}")
        return console[0]

    def ensure_viewer_client(self) -> TestClient:
        self.client.post("/api/users", json={
            "username": "viewer", "password": VIEWER_PW, "role": "readonly"})
        viewer = TestClient(app)
        viewer.__enter__()
        self.addCleanup(viewer.__exit__, None, None, None)
        resp = viewer.post("/api/auth/login",
                           json={"username": "viewer", "password": VIEWER_PW})
        self.assertEqual(resp.status_code, 200, resp.text)
        return viewer


class TestDeviceCrud(ConsoleApiTestBase):
    def test_create_console_device_password_encrypted_not_echoed(self):
        resp = self.client.post("/api/devices", json={
            "name": "开局交换机-COM4", "vendor": "huawei", "model": "S5735",
            "ip": "", "username": "admin", "password": DEVICE_PW,
            "connection_type": "console", "serial_port": "COM4",
            "baudrate": 9600, "data_bits": 8, "parity": "N", "stop_bits": 1,
            "enable_password": ENABLE_PW, "group_name": "开局"})
        self.assertEqual(resp.status_code, 200, resp.text)
        device_id = resp.json()["id"]
        devices = self.client.get("/api/devices").json()
        created = next(d for d in devices if d["id"] == device_id)
        self.assertEqual(created["connection_type"], "console")
        self.assertEqual(created["serial_port"], "COM4")
        self.assertEqual(created["baudrate"], 9600)
        self.assertEqual(created["ip"], "")
        self.assertTrue(created["has_password"])
        self.assertTrue(created["has_enable_password"])
        self.assertNotIn("password", created)
        self.assertNotIn("password_enc", created)
        self.assertNotIn("enable_password_enc", created)
        self.assertNotIn(DEVICE_PW, json.dumps(devices))
        self.assertNotIn(ENABLE_PW, json.dumps(devices))
        row = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        self.assertNotIn(DEVICE_PW, row["password_enc"])
        self.assertNotIn(ENABLE_PW, row["enable_password_enc"])
        self.assertTrue(row["password_enc"] and row["enable_password_enc"])

    def test_device_validation(self):
        # SSH 必须填 IP
        resp = self.client.post("/api/devices", json={
            "name": "无IP的SSH", "vendor": "huawei", "ip": "",
            "connection_type": "ssh"})
        self.assertEqual(resp.status_code, 400)
        # Console 必须填串口
        resp = self.client.post("/api/devices", json={
            "name": "无串口的Console", "vendor": "huawei", "ip": "",
            "connection_type": "console", "serial_port": ""})
        self.assertEqual(resp.status_code, 400)
        # 波特率/校验位校验
        for patch in ({"baudrate": 0}, {"baudrate": -9600}, {"parity": "X"},
                      {"data_bits": 9}, {"stop_bits": 3},
                      {"connection_type": "telnet"}):
            body = {"name": "坏参数", "vendor": "huawei", "ip": "",
                    "connection_type": "console", "serial_port": "COM5",
                    "baudrate": 9600}
            body.update(patch)
            resp = self.client.post("/api/devices", json=body)
            self.assertEqual(resp.status_code, 400, f"{patch} 应被拒绝")


class TestPortsAndStatus(ConsoleApiTestBase):
    def test_ports_no_filter_natural_sort(self):
        fake_status = {"available": True, "hint": "", "ports": [
            {"device": "COM10", "description": "USB Serial Port",
             "hwid": "USB VID:PID=0403:6001", "manufacturer": "FTDI"},
            {"device": "COM2", "description": "通信端口", "hwid": "", "manufacturer": ""},
            {"device": "COM4", "description": "USB Serial Port (COM4)",
             "hwid": "USB VID:PID=0403:6001", "manufacturer": "FTDI"},
            {"device": "/dev/ttyUSB0", "description": "奇怪的描述也不过滤",
             "hwid": "", "manufacturer": ""},
        ]}
        with mock.patch("app.devices.serial_transport.serial_ports_status",
                        return_value=fake_status):
            resp = self.client.get("/api/console/ports")
        self.assertEqual(resp.status_code, 200, resp.text)
        ports = resp.json()["ports"]
        self.assertEqual([p["device"] for p in ports],
                         ["COM2", "COM4", "COM10", "/dev/ttyUSB0"])
        self.assertIn("hint", resp.json())

    def test_ports_real_endpoint_shape(self):
        resp = self.client.get("/api/console/ports")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertIsInstance(body["ports"], list)
        self.assertIn("hint", body)
        if not body["ports"]:
            self.assertTrue(body["hint"])  # 无串口时必须有排查提示

    def test_status_and_baud_detect_mock(self):
        console = self.ensure_demo_console()
        resp = self.client.get(f"/api/console/status?device_id={console['id']}")
        self.assertEqual(resp.status_code, 200, resp.text)
        status = resp.json()
        self.assertEqual(status["connection_type"], "console")
        self.assertEqual(status["serial_port"], console["serial_port"])
        self.assertIn("occupied", status)
        resp = self.client.post("/api/console/baud-detect",
                                json={"device_id": console["id"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["ok"])
        self.assertEqual(resp.json()["baudrate"], console["baudrate"])


    def test_baud_detect_by_serial_port_factory(self):
        seen = {}

        def fake_detect(factory, candidates):
            stream = factory(9600)
            seen["stream"] = stream
            seen["candidates"] = candidates
            return {"baudrate": 9600, "banner": "Huawei", "vendor": "huawei",
                    "model": "S5735", "confidence": 0.9, "attempts": []}

        with mock.patch("app.devices.console_protocol.detect_baudrate",
                        new=fake_detect), \
                mock.patch("app.devices.serial_transport._open_serial_stream",
                           return_value=object()) as opener:
            resp = self.client.post("/api/console/baud-detect",
                                    json={"serial_port": "COM4"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["baudrate"], 9600)
        self.assertIn(115200, seen["candidates"])
        self.assertEqual(opener.call_args[0][0]["serial_port"], "COM4")
        from app.devices.serial_transport import serial_port_in_use
        self.assertFalse(serial_port_in_use("COM4"))  # 探测后释放独占锁


class TestDemoConsoleOps(ConsoleApiTestBase):
    def test_demo_load_includes_console_and_ssh(self):
        self.client.post("/api/demo/load")
        devices = self.client.get("/api/devices").json()
        console = [d for d in devices if d["connection_type"] == "console"]
        ssh = [d for d in devices if d["connection_type"] == "ssh"]
        self.assertEqual(len(console), 1)
        self.assertGreaterEqual(len(ssh), 3)
        self.assertTrue(console[0]["serial_port"])

    def test_inspection_and_backup_console_demo(self):
        console = self.ensure_demo_console()
        resp = self.client.post("/api/inspections/run",
                                json={"device_ids": [console["id"]]})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["summary"]["ok_count"], 1)
        resp = self.client.post(f"/api/devices/{console['id']}/backup")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["ok"])
        self.assertGreater(resp.json()["size"], 0)

    def test_test_device_returns_console_identify_info(self):
        console = self.ensure_demo_console()
        resp = self.client.post(f"/api/devices/{console['id']}/test")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["connection_type"], "console")
        self.assertEqual(body["detected_vendor"], "huawei")
        self.assertTrue(body["banner"] or body["prompt"])

    def test_identify_suggests_without_changing_ledger(self):
        console = self.ensure_demo_console()
        before = db.query_one("SELECT vendor, model FROM devices WHERE id=?",
                              (console["id"],))
        resp = self.client.post("/api/console/identify",
                                json={"device_id": console["id"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["vendor"], "huawei")
        self.assertTrue(body["model"])
        self.assertEqual(body["suggested"]["vendor"], "huawei")
        self.assertTrue(body["login_ok"])
        after = db.query_one("SELECT vendor, model FROM devices WHERE id=?",
                             (console["id"],))
        self.assertEqual(before, after)  # 不自动改台账

    def test_agent_list_devices_has_connection_fields_no_password(self):
        self.ensure_demo_console()
        rows = json.loads(agent.tool_list_devices({}, {}))
        console = [r for r in rows if r["connection_type"] == "console"]
        self.assertTrue(console)
        self.assertIn("serial_port", console[0])
        for row in rows:
            self.assertNotIn("password_enc", row)
            self.assertNotIn("enable_password_enc", row)


class TestCapture(ConsoleApiTestBase):
    def test_capture_start_stop_analyze(self):
        console = self.ensure_demo_console()
        resp = self.client.post("/api/console/captures/start",
                                json={"device_id": console["id"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        capture_id = resp.json()["id"]
        self.assertEqual(resp.json()["status"], "running")
        # 重复启动应冲突；status 应显示占用与进行中的捕获
        resp2 = self.client.post("/api/console/captures/start",
                                 json={"device_id": console["id"]})
        self.assertEqual(resp2.status_code, 409)
        status = self.client.get(
            f"/api/console/status?device_id={console['id']}").json()
        self.assertTrue(status["occupied"])
        self.assertEqual(status["active_capture_id"], capture_id)
        time.sleep(0.8)
        resp = self.client.post(f"/api/console/captures/{capture_id}/stop")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["status"], "stopped")
        self.assertGreater(resp.json()["size"], 0)
        self.assertIn("BIOS", resp.json()["text_tail"])  # Mock 开机日志
        # 列表/详情含文本尾部
        listing = self.client.get("/api/console/captures").json()
        self.assertTrue(any(c["id"] == capture_id for c in listing))
        detail = self.client.get(f"/api/console/captures/{capture_id}").json()
        self.assertIn("Fan", detail["text_tail"])
        # 分析：无 LLM 时降级规则版并注明
        with mock.patch.object(console_service.llm, "check_available",
                               return_value=(False, "测试环境无大模型")):
            resp = self.client.post(f"/api/console/captures/{capture_id}/analyze")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertTrue(body["ok"])
        self.assertIsNone(body["llm_analysis"])
        self.assertIn("降级", body["llm_note"])
        findings = body["rule_analysis"].get("findings", [])
        self.assertTrue(any(f["category"] == "fan" for f in findings),
                        f"应检出风扇告警：{body['rule_analysis']}")
        # 分析结果落库
        detail = self.client.get(f"/api/console/captures/{capture_id}").json()
        self.assertTrue(detail["analysis"]["rule_analysis"])
        # 有 LLM 时走大模型分析（mock 模型层）
        with mock.patch.object(console_service.llm, "get_llm_config",
                               return_value={"provider": "ollama"}), \
                mock.patch.object(console_service.llm, "check_available",
                                  return_value=(True, "可用")), \
                mock.patch.object(console_service.llm, "chat_completion",
                                  return_value={"content": "风扇告警，需检查风扇模块。"}):
            resp = self.client.post(f"/api/console/captures/{capture_id}/analyze")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("风扇", resp.json()["llm_analysis"])


class TestWizard(ConsoleApiTestBase):
    WIZARD = {"hostname": "NEW-SW-01", "mgmt_ip": "192.168.10.5",
              "netmask_or_prefix": "24", "gateway": "192.168.10.1",
              "username": "netadmin", "password": WIZARD_PW,
              "enable_ssh": True, "save_config": True}

    def test_wizard_preview_masked_and_execute_gate(self):
        console = self.ensure_demo_console()
        body = {"device_id": console["id"], **self.WIZARD}
        resp = self.client.post("/api/console/wizard/preview", json=body)
        self.assertEqual(resp.status_code, 200, resp.text)
        commands = resp.json()["commands"]
        self.assertTrue(any("NEW-SW-01" in c for c in commands))
        self.assertNotIn(WIZARD_PW, json.dumps(resp.json()))
        self.assertTrue(any("******" in c for c in commands))
        # 未确认拒绝
        resp = self.client.post("/api/console/wizard/execute",
                                json={**body, "confirm_text": "确认"})
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post("/api/console/wizard/execute", json=body)
        self.assertEqual(resp.status_code, 400)
        # 确认成功：有回滚点、校验关键行、密码不进审计
        resp = self.client.post("/api/console/wizard/execute",
                                json={**body, "confirm_text": "确认下发"})
        self.assertEqual(resp.status_code, 200, resp.text)
        result = resp.json()
        self.assertTrue(result["ok"])
        self.assertTrue(result["backup_id"])
        self.assertTrue(result["verify"]["ok"], result["verify"])
        self.assertNotIn(WIZARD_PW, json.dumps(result))
        audit_text = json.dumps(db.query("SELECT detail FROM audit_logs"))
        self.assertNotIn(WIZARD_PW, audit_text)

    def test_wizard_only_console_device(self):
        self.ensure_demo_console()
        ssh = next(d for d in self.client.get("/api/devices").json()
                   if d["connection_type"] == "ssh")
        resp = self.client.post("/api/console/wizard/preview",
                                json={"device_id": ssh["id"], **self.WIZARD})
        self.assertEqual(resp.status_code, 400)


class TestPasswordRecovery(ConsoleApiTestBase):
    def test_guide_and_step_confirmation(self):
        console = self.ensure_demo_console()
        resp = self.client.get("/api/console/password-recovery/huawei")
        self.assertEqual(resp.status_code, 200, resp.text)
        guide = resp.json()
        self.assertIn("risk_warning", guide)
        self.assertTrue(guide["steps"])
        step_ids = [s["step_id"] for s in guide["steps"]]
        # 未确认拒绝
        resp = self.client.post("/api/console/password-recovery/step", json={
            "device_id": console["id"], "step_id": step_ids[0], "confirm": False})
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post("/api/console/password-recovery/step", json={
            "device_id": console["id"], "step_id": step_ids[0]})
        self.assertEqual(resp.status_code, 400)
        # 逐步确认执行全部步骤（发送按键的步骤 sent=True）
        sent_any = False
        for step_id in step_ids:
            resp = self.client.post("/api/console/password-recovery/step", json={
                "device_id": console["id"], "step_id": step_id, "confirm": True})
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertIn("risk_warning", resp.json())
            sent_any = sent_any or resp.json()["sent"]
        self.assertTrue(sent_any)
        self.assertTrue(resp.json()["is_last_step"])


class TestTerminalAndSessions(ConsoleApiTestBase):
    def test_admin_terminal_and_transcript_masked(self):
        console = self.ensure_demo_console()
        # 给演示设备设置已知密码，验证 transcript 输入脱敏
        resp = self.client.put(f"/api/devices/{console['id']}", json={
            "name": console["name"], "vendor": console["vendor"],
            "model": console["model"], "ip": console["ip"],
            "username": "admin", "password": DEVICE_PW,
            "connection_type": "console",
            "serial_port": console["serial_port"],
            "baudrate": console["baudrate"],
            "enable_password": ENABLE_PW})
        self.assertEqual(resp.status_code, 200, resp.text)
        with self.client.websocket_connect(f"/ws/console/{console['id']}") as ws:
            first = ws.receive_bytes().decode("utf-8", "replace")
            self.assertIn("Console 已连接", first)
            ws.send_text("admin\r")
            time.sleep(0.5)
            ws.send_text(DEVICE_PW + "\r")
            time.sleep(0.5)
        sessions = self.client.get("/api/console/sessions").json()
        terminal = [s for s in sessions if s["kind"] == "terminal"]
        self.assertTrue(terminal)
        detail = self.client.get(
            f"/api/console/sessions/{terminal[0]['id']}").json()
        self.assertIn("transcript", detail)
        self.assertNotIn(DEVICE_PW, detail["transcript"])
        self.assertNotIn(ENABLE_PW, detail["transcript"])

    def test_sessions_list_and_detail(self):
        console = self.ensure_demo_console()
        self.client.post("/api/console/identify",
                         json={"device_id": console["id"]})
        sessions = self.client.get("/api/console/sessions").json()
        self.assertTrue(sessions)
        detail = self.client.get(f"/api/console/sessions/{sessions[0]['id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("transcript", detail.json())


class TestReadonlyPermissions(ConsoleApiTestBase):
    def test_readonly_write_endpoints_403_but_can_view(self):
        console = self.ensure_demo_console()
        viewer = self.ensure_viewer_client()
        for method, url, payload in (
                ("GET", "/api/console/ports", None),
                ("GET", f"/api/console/status?device_id={console['id']}", None),
                ("POST", "/api/console/identify", {"device_id": console["id"]}),
                ("POST", "/api/console/baud-detect", {"device_id": console["id"]}),
                ("POST", "/api/console/captures/start",
                 {"device_id": console["id"]}),
                ("POST", "/api/console/wizard/preview",
                 {"device_id": console["id"], "hostname": "X-1",
                  "mgmt_ip": "192.168.1.5"}),
                ("GET", "/api/console/password-recovery/huawei", None),
                ("POST", "/api/console/password-recovery/step",
                 {"device_id": console["id"], "step_id": "prepare",
                  "confirm": True})):
            resp = viewer.request(method, url, json=payload)
            self.assertEqual(resp.status_code, 403, f"{method} {url}")
        # 只读可看会话/捕获列表与详情
        self.assertEqual(viewer.get("/api/console/sessions").status_code, 200)
        self.assertEqual(viewer.get("/api/console/captures").status_code, 200)
        sessions = viewer.get("/api/console/sessions").json()
        if sessions:
            self.assertEqual(
                viewer.get(f"/api/console/sessions/{sessions[0]['id']}"
                           ).status_code, 200)

    def test_readonly_terminal_websocket_rejected_and_audited(self):
        console = self.ensure_demo_console()
        viewer = self.ensure_viewer_client()
        with viewer.websocket_connect(f"/ws/console/{console['id']}") as ws:
            message = ws.receive_text()
            self.assertIn("只读", message)
            with self.assertRaises(WebSocketDisconnect) as ctx:
                ws.receive_text()
            self.assertEqual(ctx.exception.code, 4403)
        audits = db.query(
            "SELECT * FROM audit_logs WHERE action='Console终端拒绝'")
        self.assertTrue(audits)


class TestCsvAndProbe(ConsoleApiTestBase):
    def test_csv_import_console_columns_and_old_csv(self):
        csv_text = (
            "name,vendor,model,ip,port,username,password,group_name,tags,remark,"
            "connection_type,serial_port,baudrate\n"
            "串口开局机,华为,S5735,,22,admin,secret9,开局,,,console,COM9,115200\n"
            "串口重复,华为,,,,admin,x,,,,console,COM9,9600\n")
        resp = self.client.post("/api/devices/import",
                                json={"csv_text": csv_text})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["created"], 1)
        self.assertEqual(resp.json()["skipped"], 1)
        row = db.query_one("SELECT * FROM devices WHERE serial_port='COM9'")
        self.assertEqual(row["connection_type"], "console")
        self.assertEqual(row["baudrate"], 115200)
        self.assertEqual(row["ip"], "")
        # 旧 CSV（无 Console 列）仍可导入
        resp = self.client.post("/api/devices/import", json={
            "csv_text": "name,vendor,ip\n旧格式设备,ruijie,192.168.77.7\n"})
        self.assertEqual(resp.json()["created"], 1)

    def test_probe_console_by_port_enumeration(self):
        # COM4 设备（TestDeviceCrud 建）枚举存在 -> online；COM9 不存在 -> offline
        self.client.post("/api/devices", json={
            "name": "探活串口机", "vendor": "huawei", "ip": "",
            "connection_type": "console", "serial_port": "COM4",
            "baudrate": 9600})
        db.execute("UPDATE devices SET status='unknown'"
                   " WHERE serial_port IN ('COM4', 'COM9')")
        with mock.patch.object(devices_io, "_enumerated_serial_ports",
                               return_value={"COM4"}):
            devices_io.probe_health(None)
        com4 = db.query_one(
            "SELECT status FROM devices WHERE serial_port='COM4'"
            " AND connection_type='console' ORDER BY id DESC")
        self.assertEqual(com4["status"], "online")
        com9 = db.query_one(
            "SELECT status FROM devices WHERE serial_port='COM9'")
        if com9:  # CSV 测试先行时存在
            self.assertEqual(com9["status"], "offline")
            alerts = db.query(
                "SELECT detail FROM alerts WHERE detail LIKE '%Console%'")
            self.assertTrue(alerts, "Console 离线告警文案应区分串口原因")


class TestMigrationAndSettings(unittest.TestCase):
    def test_old_db_smooth_migration(self):
        tmp = tempfile.mkdtemp(prefix="netops-old-db-")
        old_path = os.path.join(tmp, "netops.db")
        conn = sqlite3.connect(old_path)
        conn.execute(
            "CREATE TABLE devices (id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " name TEXT NOT NULL, vendor TEXT NOT NULL, model TEXT DEFAULT '',"
            " ip TEXT NOT NULL, port INTEGER DEFAULT 22, username TEXT DEFAULT '',"
            " password_enc TEXT DEFAULT '', group_name TEXT DEFAULT '默认分组',"
            " is_mock INTEGER DEFAULT 0, mock_key TEXT DEFAULT '',"
            " remark TEXT DEFAULT '', created_at TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO devices(name, vendor, ip, created_at)"
            " VALUES ('老设备', 'huawei', '10.9.9.9', '2026-01-01 00:00:00')")
        conn.commit()
        conn.close()
        old_data_dir, old_db_path = db.DATA_DIR, db.DB_PATH
        try:
            from pathlib import Path
            db.DATA_DIR, db.DB_PATH = Path(tmp), Path(old_path)
            db.init_db()
            row = db.query_one("SELECT * FROM devices WHERE name='老设备'")
            self.assertEqual(row["connection_type"], "ssh")
            self.assertEqual(row["serial_port"], "")
            self.assertEqual(row["baudrate"], 9600)
            self.assertEqual(row["data_bits"], 8)
            self.assertEqual(row["parity"], "N")
            self.assertEqual(row["stop_bits"], 1)
            self.assertEqual(row["enable_password_enc"], "")
            tables = {r["name"] for r in db.query(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("console_sessions", tables)
            self.assertIn("console_captures", tables)
            self.assertEqual(
                db.get_settings().get("console_idle_timeout_min"), "15")
        finally:
            db.DATA_DIR, db.DB_PATH = old_data_dir, old_db_path
            db.init_db()


if __name__ == "__main__":
    unittest.main()
