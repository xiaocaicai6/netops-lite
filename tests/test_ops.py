"""子任务 A 单元测试：调度 / 网段扫描 / CSV 导入 / 探活 / 模板巡检 /
趋势 / 报告导出 / 拓扑人工修正。演示设备路径全部测到。
运行：python -m unittest discover -s tests -v
"""
import os
import socket
import sys
import tempfile
import threading
import types
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-"))

from cryptography.fernet import Fernet  # noqa: E402

from app import db, devices_io, discovery, inspection, scheduler  # noqa: E402
from app.crypto import decrypt_text  # noqa: E402
from app.devices.mock_data import MOCK_DEVICES  # noqa: E402
from app.devices.transport import reset_mock_state  # noqa: E402

KEY = Fernet.generate_key()
TABLES = ("inspection_results", "inspections", "config_backups", "schedules",
          "inspection_templates", "topology_overrides", "devices", "audit_logs")


def clean_db():
    db.init_db()
    for table in TABLES:
        db.execute(f"DELETE FROM {table}")
    # 告警表由子任务 B 使用，这里只清数据防串扰（表由 db 地基建好）
    try:
        db.execute("DELETE FROM alerts")
    except Exception:
        pass
    reset_mock_state()


def add_mock_devices(status="unknown"):
    ids = {}
    for m in MOCK_DEVICES:
        ids[m["mock_key"]] = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, mock_key, status, remark, created_at)"
            " VALUES (?, ?, ?, ?, 22, 'demo', '', ?, 1, ?, ?, '演示设备', ?)",
            (m["name"], m["vendor"], m["model"], m["ip"], m["group_name"],
             m["mock_key"], status, db.now_iso()))
    return ids


def add_device(name="真设备", ip="127.0.0.1", port=22, vendor="huawei",
               status="unknown"):
    return db.execute(
        "INSERT INTO devices(name, vendor, model, ip, port, username,"
        " password_enc, group_name, is_mock, status, remark, created_at)"
        " VALUES (?, ?, '', ?, ?, 'admin', '', '默认分组', 0, ?, '', ?)",
        (name, vendor, ip, port, status, db.now_iso()))


def add_schedule(kind="inspection", next_run_at="", enabled=1, **kw):
    return db.execute(
        "INSERT INTO schedules(name, kind, device_ids_json, template_id,"
        " schedule_type, time_of_day, weekday, interval_hours, enabled,"
        " next_run_at, created_by, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'tester', ?)",
        (kw.get("name", "测试计划"), kind, kw.get("device_ids_json", "[]"),
         kw.get("template_id"), kw.get("schedule_type", "daily"),
         kw.get("time_of_day", "08:00"), kw.get("weekday", 1),
         kw.get("interval_hours", 24), enabled, next_run_at, db.now_iso()))


class FakeAlerts(types.ModuleType):
    """注入假 alerts 模块，验证延迟导入钩子调用（不依赖子任务 B 进度）。"""

    def __init__(self):
        super().__init__("app.alerts")
        self.raised = []
        self.recovered = []
        self.from_inspection = []

    def raise_alert(self, **kwargs):
        self.raised.append(kwargs)
        return len(self.raised)

    def recover_alerts(self, device_id, category=None):
        self.recovered.append((device_id, category))
        return 1

    def raise_from_inspection(self, inspection_id, fernet_key=None):
        self.from_inspection.append(inspection_id)
        return 0


def use_fake_alerts(testcase):
    fake = FakeAlerts()
    old = sys.modules.get("app.alerts")
    sys.modules["app.alerts"] = fake
    import app as app_pkg
    old_attr = getattr(app_pkg, "alerts", None)
    app_pkg.alerts = fake

    def restore():
        if old is None:
            sys.modules.pop("app.alerts", None)
        else:
            sys.modules["app.alerts"] = old
        if old_attr is None:
            if hasattr(app_pkg, "alerts"):
                delattr(app_pkg, "alerts")
        else:
            app_pkg.alerts = old_attr

    testcase.addCleanup(restore)
    return fake


class TestComputeNextRun(unittest.TestCase):
    def test_daily(self):
        sched = {"schedule_type": "daily", "time_of_day": "08:00"}
        self.assertEqual(
            scheduler.compute_next_run(sched, datetime(2026, 12, 18, 7, 59, 0)),
            "2026-12-18 08:00:00")
        self.assertEqual(
            scheduler.compute_next_run(sched, datetime(2026, 12, 18, 8, 0, 1)),
            "2026-12-19 08:00:00")
        # 恰好相等也推到明天，避免刚跑完又触发
        self.assertEqual(
            scheduler.compute_next_run(sched, datetime(2026, 12, 18, 8, 0, 0)),
            "2026-12-19 08:00:00")

    def test_weekly(self):
        # 2026-12-18 是周五（isoweekday=5）
        friday = datetime(2026, 12, 18, 7, 0, 0)
        self.assertEqual(friday.isoweekday(), 5)
        sched = {"schedule_type": "weekly", "time_of_day": "09:30", "weekday": 5}
        self.assertEqual(scheduler.compute_next_run(sched, friday),
                         "2026-12-18 09:30:00")
        self.assertEqual(
            scheduler.compute_next_run(sched, datetime(2026, 12, 18, 10, 0, 0)),
            "2026-12-25 09:30:00")
        monday = {"schedule_type": "weekly", "time_of_day": "08:00", "weekday": 1}
        self.assertEqual(scheduler.compute_next_run(monday, friday),
                         "2026-12-21 08:00:00")

    def test_interval(self):
        sched = {"schedule_type": "interval", "interval_hours": 6}
        self.assertEqual(
            scheduler.compute_next_run(sched, datetime(2026, 12, 18, 20, 0, 0)),
            "2026-12-19 02:00:00")
        half = {"schedule_type": "interval", "interval_hours": 0.5}
        self.assertEqual(
            scheduler.compute_next_run(half, datetime(2026, 12, 18, 20, 0, 0)),
            "2026-12-18 20:30:00")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            scheduler.compute_next_run({"schedule_type": "monthly"})
        with self.assertRaises(ValueError):
            scheduler.compute_next_run(
                {"schedule_type": "daily", "time_of_day": "25:00"})
        with self.assertRaises(ValueError):
            scheduler.compute_next_run(
                {"schedule_type": "weekly", "weekday": 8})
        with self.assertRaises(ValueError):
            scheduler.compute_next_run(
                {"schedule_type": "interval", "interval_hours": 0})


class TestSchedulerExecution(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.ids = add_mock_devices()
        use_fake_alerts(self)

    def test_run_now_inspection(self):
        sid = add_schedule(kind="inspection")
        result = scheduler.run_schedule_now(sid, KEY, "tester")
        self.assertTrue(result["ok"], result)
        self.assertIn("巡检完成", result["message"])
        row = db.query_one("SELECT * FROM schedules WHERE id=?", (sid,))
        self.assertTrue(row["last_run_at"])
        self.assertEqual(row["last_result"], result["message"])
        self.assertTrue(row["next_run_at"] > row["last_run_at"])
        insp = db.query_one("SELECT * FROM inspections ORDER BY id DESC")
        self.assertEqual(insp["trigger"], "schedule")
        self.assertEqual(insp["status"], "done")

    def test_run_now_backup(self):
        sid = add_schedule(kind="backup")
        result = scheduler.run_schedule_now(sid, KEY, "tester")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["detail"]["ok"], 3)
        rows = db.query("SELECT source FROM config_backups")
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["source"] == "schedule" for r in rows))

    def test_run_now_no_key_skips(self):
        sid = add_schedule(kind="inspection")
        result = scheduler.run_schedule_now(sid, None, "tester")
        self.assertFalse(result["ok"])
        self.assertEqual(result["message"],
                         "跳过：管理员未登录，无法解密设备凭证")
        row = db.query_one("SELECT * FROM schedules WHERE id=?", (sid,))
        self.assertEqual(row["last_result"], result["message"])
        self.assertIsNone(db.query_one("SELECT id FROM inspections LIMIT 1"))

    def test_run_now_missing_schedule(self):
        result = scheduler.run_schedule_now(99999, KEY, "tester")
        self.assertFalse(result["ok"])
        self.assertIn("不存在", result["message"])

    def test_run_now_report_delayed_import(self):
        fake_reports = types.ModuleType("app.reports")
        fake_reports.generate_report = lambda kind, username: {
            "report_id": 42, "kind": kind}
        with mock.patch.dict(sys.modules, {"app.reports": fake_reports}):
            import app as app_pkg
            with mock.patch.object(app_pkg, "reports", fake_reports, create=True):
                sid = add_schedule(kind="report_weekly")
                result = scheduler.run_schedule_now(sid, KEY, "tester")
        self.assertTrue(result["ok"], result)
        self.assertIn("周报已生成", result["message"])
        self.assertEqual(result["detail"]["report_id"], 42)

    def test_check_due_no_duplicate(self):
        past = "2000-01-01 00:00:00"
        due = add_schedule(kind="inspection", next_run_at=past)
        future = add_schedule(kind="inspection", name="未来计划",
                              next_run_at="2999-01-01 00:00:00")
        blank = add_schedule(kind="inspection", name="未排期计划", next_run_at="")
        self.assertEqual(scheduler.check_due_schedules(lambda: KEY), 1)
        # next_run_at 已推进，再查不会重复执行
        self.assertEqual(scheduler.check_due_schedules(lambda: KEY), 0)
        self.assertEqual(len(db.query("SELECT id FROM inspections")), 1)
        row = db.query_one("SELECT * FROM schedules WHERE id=?", (due,))
        self.assertTrue(row["next_run_at"] > db.now_iso()[:10])
        self.assertIn("巡检完成", row["last_result"])
        # 未来计划未动；未排期计划只补算时间不执行
        self.assertEqual(db.query_one(
            "SELECT last_run_at FROM schedules WHERE id=?", (future,))["last_run_at"], "")
        blank_row = db.query_one("SELECT * FROM schedules WHERE id=?", (blank,))
        self.assertTrue(blank_row["next_run_at"])
        self.assertEqual(blank_row["last_run_at"], "")

    def test_check_due_no_key_records_skip(self):
        sid = add_schedule(kind="backup", next_run_at="2000-01-01 00:00:00")
        self.assertEqual(scheduler.check_due_schedules(lambda: None), 1)
        row = db.query_one("SELECT * FROM schedules WHERE id=?", (sid,))
        self.assertEqual(row["last_result"],
                         "跳过：管理员未登录，无法解密设备凭证")
        self.assertEqual(db.query("SELECT id FROM config_backups"), [])

    def test_start_stop_idempotent(self):
        db.execute("DELETE FROM schedules")
        scheduler.start_scheduler(lambda: None)
        scheduler.start_scheduler(lambda: None)  # 重复启动无副作用
        scheduler.stop_scheduler()


class TestDiscovery(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.ids = add_mock_devices()

    def test_demo_subnet(self):
        result = discovery.scan_subnet("10.0.0.0/29", timeout=0.2)
        self.assertEqual(result["subnet"], "10.0.0.0/29")
        self.assertEqual(result["scanned"], 6)
        demo = [c for c in result["candidates"] if c["is_demo"]]
        self.assertEqual(len(demo), 3)
        by_ip = {c["ip"]: c for c in demo}
        self.assertEqual(by_ip["10.0.0.1"]["vendor_guess"], "huawei")
        self.assertEqual(by_ip["10.0.0.2"]["vendor_guess"], "ruijie")
        self.assertEqual(by_ip["10.0.0.3"]["vendor_guess"], "h3c")
        self.assertIn("演示", by_ip["10.0.0.1"]["banner"])
        self.assertIn("演示设备 3 台", result["message"])

    def test_oversize_and_invalid(self):
        with self.assertRaises(ValueError) as ctx:
            discovery.scan_subnet("10.0.0.0/21")
        self.assertIn("1024", str(ctx.exception))
        with self.assertRaises(ValueError):
            discovery.scan_subnet("不是网段")
        with self.assertRaises(ValueError):
            discovery.scan_subnet("")

    def test_real_tcp_banner_vendor(self):
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]

        def serve():
            try:
                while True:
                    conn, _ = server.accept()
                    conn.sendall(b"SSH-2.0-Huawei_VRP\r\n")
                    conn.close()
            except OSError:
                pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with mock.patch.object(discovery, "PROBE_PORTS", (port,)):
                # _probe_host 按模块常量探测；端口非 22 时不抓 banner，
                # 故直接验证 banner 识别 + 端口开放两条路径
                result = discovery.scan_subnet("127.0.0.1/32", timeout=1)
            self.assertEqual(len(result["candidates"]), 1)
            cand = result["candidates"][0]
            self.assertEqual(cand["open_ports"], [port])
            self.assertFalse(cand["is_demo"])
        finally:
            server.close()
        self.assertEqual(discovery._guess_vendor("SSH-2.0-Huawei"), "huawei")
        self.assertEqual(discovery._guess_vendor("Comware Software"), "h3c")
        self.assertEqual(discovery._guess_vendor("SSH-2.0-Ruijie"), "ruijie")
        self.assertEqual(discovery._guess_vendor("SSH-2.0-Cisco-1.25"), "cisco")
        self.assertEqual(discovery._guess_vendor("SSH-2.0-OpenSSH"), "unknown")


class TestDevicesIo(unittest.TestCase):
    def setUp(self):
        clean_db()

    def test_import_csv_chinese_vendor_and_dedup(self):
        add_device(name="已有设备", ip="192.168.1.1")
        csv_text = (
            "name,vendor,model,ip,port,username,password,group_name,tags,remark\n"
            "核心交换机,华为,S5735,192.168.1.10,22,admin,secret1,核心层,核心,备注\n"
            "接入交换机,华三,S5130,192.168.1.11,2222,admin,secret2,接入层,,\n"
            "重复IP,锐捷,,192.168.1.10,22,admin,x,,,\n"
            "与台账重复,思科,,192.168.1.1,22,admin,x,,,\n"
            "坏厂商,未知厂商,,192.168.1.12,22,admin,x,,,\n"
            "坏IP,华为,,999.1.1.1,22,admin,x,,,\n"
            "坏端口,华为,,192.168.1.13,abc,admin,x,,,\n"
            "\n"
        )
        result = devices_io.import_csv(csv_text, KEY, "tester")
        self.assertEqual(result["created"], 2)
        self.assertEqual(result["skipped"], 5)
        self.assertEqual(len(result["errors"]), 5)
        self.assertTrue(any("已存在" in e for e in result["errors"]))
        core = db.query_one("SELECT * FROM devices WHERE ip='192.168.1.10'")
        self.assertEqual(core["vendor"], "huawei")
        self.assertEqual(core["group_name"], "核心层")
        self.assertEqual(core["tags"], "核心")
        self.assertNotIn("secret1", core["password_enc"])
        self.assertEqual(decrypt_text(KEY, core["password_enc"]), "secret1")
        acc = db.query_one("SELECT * FROM devices WHERE ip='192.168.1.11'")
        self.assertEqual(acc["vendor"], "h3c")
        self.assertEqual(acc["port"], 2222)

    def test_import_csv_missing_optional_columns(self):
        result = devices_io.import_csv(
            "name,vendor,ip\n只有三列,ruijie,192.168.2.1\n", KEY, "tester")
        self.assertEqual(result["created"], 1)
        row = db.query_one("SELECT * FROM devices WHERE ip='192.168.2.1'")
        self.assertEqual(row["port"], 22)
        self.assertEqual(row["group_name"], "默认分组")
        self.assertEqual(row["status"], "unknown")

    def test_import_csv_bad_header_and_empty(self):
        result = devices_io.import_csv("a,b,c\n1,2,3\n", KEY, "tester")
        self.assertEqual(result["created"], 0)
        self.assertIn("必需列", result["errors"][0])
        result = devices_io.import_csv("", KEY, "tester")
        self.assertEqual(result["created"], 0)
        self.assertTrue(result["errors"])

    def test_csv_template(self):
        template = devices_io.csv_template()
        lines = template.strip().splitlines()
        self.assertEqual(lines[0],
                         "name,vendor,model,ip,port,username,password,group_name,tags,remark")
        self.assertGreaterEqual(len(lines), 3)


class TestProbeHealth(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.fake_alerts = use_fake_alerts(self)

    def test_mock_online_and_real_offline_then_recover(self):
        add_mock_devices()
        # 找一个空闲端口后关闭，确保探活连不上
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        real_id = add_device(name="真设备", ip="127.0.0.1", port=port)

        result = devices_io.probe_health(KEY)
        self.assertEqual(result["checked"], 4)
        self.assertEqual(result["online"], 3)   # 3 台演示设备恒在线
        self.assertEqual(result["offline"], 1)
        row = db.query_one("SELECT * FROM devices WHERE id=?", (real_id,))
        self.assertEqual(row["status"], "offline")
        self.assertTrue(row["last_check"])
        self.assertEqual(row["last_seen"], "")
        mock_row = db.query_one("SELECT * FROM devices WHERE is_mock=1 LIMIT 1")
        self.assertEqual(mock_row["status"], "online")
        self.assertTrue(mock_row["last_seen"])
        # unknown -> offline 触发离线告警
        self.assertEqual(len(self.fake_alerts.raised), 1)
        self.assertEqual(self.fake_alerts.raised[0]["category"], "连通性")
        self.assertEqual(self.fake_alerts.raised[0]["device_id"], real_id)

        # 在该端口起服务后恢复在线
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", port))
        server.listen(5)
        try:
            result = devices_io.probe_health(KEY)
        finally:
            server.close()
        self.assertEqual(result["online"], 4)
        self.assertEqual(result["offline"], 0)
        row = db.query_one("SELECT * FROM devices WHERE id=?", (real_id,))
        self.assertEqual(row["status"], "online")
        self.assertTrue(row["last_seen"])
        self.assertEqual(self.fake_alerts.recovered, [(real_id, "连通性")])


class TestTemplateInspection(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.ids = add_mock_devices()
        self.fake_alerts = use_fake_alerts(self)

    def test_seed_default_template_idempotent(self):
        inspection.seed_default_template()
        inspection.seed_default_template()
        rows = db.query("SELECT * FROM inspection_templates")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["is_default"], 1)
        items = db.loads(rows[0]["items_json"], [])
        self.assertIn("cpu", items)
        thresholds = db.loads(rows[0]["thresholds_json"], {})
        self.assertIn("opt_rx_warn", thresholds)

    def test_template_items_and_threshold_override(self):
        # 只采 cpu+optical；cpu_warn 抬到 95 使华为 CPU 87% 不再告警，
        # 证明模板阈值覆盖全局；GE0/0/3 收光 -27.9 应触发光功率警告
        template_id = db.execute(
            "INSERT INTO inspection_templates(name, items_json, thresholds_json,"
            " is_default, created_at) VALUES (?, ?, ?, 0, ?)",
            ("光功率专项", db.dumps(["cpu", "optical"]),
             db.dumps({"cpu_warn": 95}), db.now_iso()))
        result = inspection.run_inspection(
            [self.ids["mock_huawei_core"]], KEY, "tester",
            template_id=template_id, trigger="manual")
        report = inspection.get_report(result["inspection_id"])
        self.assertEqual(report["template_id"], template_id)
        self.assertEqual(report["trigger"], "manual")
        dev = report["devices"][0]
        self.assertIn("optical", dev["data"])
        self.assertNotIn("traffic", dev["data"])
        cats = {(a["level"], a["category"]) for a in dev["anomalies"]}
        self.assertIn(("warn", "光功率"), cats)
        self.assertNotIn(("warn", "CPU"), cats)
        # 告警钩子被调用
        self.assertEqual(self.fake_alerts.from_inspection,
                         [result["inspection_id"]])

    def test_optical_crit_and_custom_thresholds(self):
        data = {"optical": [{"name": "GE1/0/48", "rx_dbm": -29.5,
                             "tx_dbm": -7.3, "temperature_c": 43}]}
        anomalies = inspection.evaluate_rules(data, inspection.get_thresholds())
        self.assertEqual([(a["level"], a["category"]) for a in anomalies],
                         [("crit", "光功率")])
        # 放宽阈值后不再告警
        relaxed = inspection.evaluate_rules(
            data, inspection.get_thresholds(),
            optical_thresholds={"opt_rx_warn": -32, "opt_rx_crit": -35})
        self.assertEqual(relaxed, [])

    def test_missing_template_raises(self):
        with self.assertRaises(ValueError):
            inspection.run_inspection(None, KEY, "tester", template_id=99999)

    def test_old_signature_still_works(self):
        result = inspection.run_inspection(None, KEY, "tester")
        self.assertEqual(result["summary"]["device_count"], 3)
        report = inspection.get_report(result["inspection_id"])
        self.assertEqual(report["trigger"], "manual")
        self.assertIsNone(report["template_id"])


class TestBackupTrendExport(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.ids = add_mock_devices()
        use_fake_alerts(self)

    def test_backup_one_and_devices(self):
        one = inspection.backup_one(self.ids["mock_huawei_core"], KEY,
                                    "tester", source="manual")
        self.assertTrue(one["backup_id"])
        self.assertEqual(one["device_name"], "核心交换机-华为")
        path = db.CONFIG_DIR / str(self.ids["mock_huawei_core"]) / one["filename"]
        self.assertTrue(path.exists())
        self.assertIn("sysname", path.read_text(encoding="utf-8"))

        batch = inspection.backup_devices(None, KEY, "tester", source="schedule")
        self.assertEqual(batch["ok"], 3)
        self.assertEqual(batch["failed"], 0)
        sources = [r["source"] for r in db.query(
            "SELECT source FROM config_backups ORDER BY id")]
        self.assertEqual(sources, ["manual", "schedule", "schedule", "schedule"])

        mixed = inspection.backup_devices(
            [self.ids["mock_h3c_acc"], 99999], KEY, "tester")
        self.assertEqual(mixed["ok"], 1)
        self.assertEqual(mixed["failed"], 1)
        self.assertIn("不存在", mixed["details"][1]["error"])
        with self.assertRaises(ValueError):
            inspection.backup_one(99999, KEY, "tester")

    def test_trend_and_export(self):
        inspection.run_inspection(None, KEY, "tester")
        second = inspection.run_inspection(None, KEY, "tester")
        core_id = self.ids["mock_huawei_core"]
        cpu = inspection.trend(core_id, "cpu", days=30)
        self.assertEqual(cpu["metric"], "cpu")
        self.assertEqual(len(cpu["points"]), 2)
        self.assertTrue(all(p["value"] == 87.0 for p in cpu["points"]))
        errors = inspection.trend(self.ids["mock_h3c_acc"], "errors")
        self.assertTrue(all(p["value"] >= 15234 for p in errors["points"]))
        with self.assertRaises(ValueError):
            inspection.trend(core_id, "temperature")

        md = inspection.export_report(second["inspection_id"], "md")
        self.assertIn("# 巡检报告", md)
        self.assertIn("核心交换机-华为", md)
        self.assertIn("异常清单", md)
        html_text = inspection.export_report(second["inspection_id"], "html")
        self.assertIn("<html", html_text)
        self.assertIn("核心交换机-华为", html_text)
        with self.assertRaises(ValueError):
            inspection.export_report(second["inspection_id"], "pdf")
        with self.assertRaises(ValueError):
            inspection.export_report(99999, "md")


class TestTopology(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.ids = add_mock_devices(status="online")
        use_fake_alerts(self)
        inspection.run_inspection(None, KEY, "tester")

    def test_nodes_links_state(self):
        topo = inspection.build_topology()
        self.assertEqual(len(topo["nodes"]), 3)
        for node in topo["nodes"]:
            self.assertEqual(node["status"], "online")
            self.assertEqual(node["group_name"], "演示环境")
        self.assertTrue(topo["links"])
        for link in topo["links"]:
            self.assertFalse(link["manual"])
            # 两端 online 且接口 up
            self.assertEqual(link["state"], "up")

    def test_overrides_remove_add_hide(self):
        topo = inspection.build_topology()
        first = topo["links"][0]
        # remove_link 删除该链路
        db.execute(
            "INSERT INTO topology_overrides(kind, source, target,"
            " source_interface, target_interface, created_at)"
            " VALUES ('remove_link', ?, ?, ?, ?, ?)",
            (first["source"], first["target"], first["source_interface"],
             first["target_interface"], db.now_iso()))
        topo2 = inspection.build_topology()
        self.assertEqual(len(topo2["links"]), len(topo["links"]) - 1)

        # add_link 追加人工链路（无接口、两端 online -> up）
        core = str(self.ids["mock_huawei_core"])
        acc = str(self.ids["mock_h3c_acc"])
        db.execute(
            "INSERT INTO topology_overrides(kind, source, target,"
            " source_interface, target_interface, created_at)"
            " VALUES ('add_link', ?, ?, '', '', ?)",
            (core, acc, db.now_iso()))
        topo3 = inspection.build_topology()
        manual = [ln for ln in topo3["links"] if ln["manual"]]
        self.assertEqual(len(manual), 1)
        self.assertEqual({manual[0]["source"], manual[0]["target"]}, {core, acc})
        self.assertEqual(manual[0]["state"], "up")

        # hide_node 隐藏节点及其全部链路
        db.execute(
            "INSERT INTO topology_overrides(kind, source, target,"
            " source_interface, target_interface, created_at)"
            " VALUES ('hide_node', ?, '', '', '', ?)",
            (acc, db.now_iso()))
        topo4 = inspection.build_topology()
        self.assertNotIn(acc, {n["id"] for n in topo4["nodes"]})
        self.assertTrue(all(acc not in (ln["source"], ln["target"])
                            for ln in topo4["links"]))


if __name__ == "__main__":
    unittest.main()
