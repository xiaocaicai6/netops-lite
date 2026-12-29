"""v2.0 第五阶段（收官）测试：3.3 变更窗口 + 4.3 报表增强 +
5.1 数据快照与升级回滚 + 5.2 健康自检。

覆盖：窗口纯逻辑（跨零点/下个窗口/错过判定/非法校验）、窗外批准
拒绝保留挂单/窗内批准/高风险二次确认不变/改期清除/窗口单不过期/
到点提醒去重与错过留痕/Agent 提案带窗口/API 权限；报表变更统计/
漂移/拓扑/基线清单/知识草稿入库/告警趋势高发/环比与上期无数据；
快照创建轮转/每日调度/恢复前自动快照/下载/失败留痕；健康分项/
未登录分级/不泄凭证；升级脚本快照恢复/冒烟/回滚决策；前端钩子。
运行：python -m unittest tests.test_v200_window_reports_snapshot_health -v
"""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v200-"))

from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import (agent, approvals, change_window, db, health, reports,  # noqa: E402
                 snapshots)
from app.devices.transport import reset_mock_state  # noqa: E402
from app.main import app  # noqa: E402

KEY = Fernet.generate_key()
ROOT = Path(__file__).parent.parent
TABLES = ("kb_entries", "config_drift_events", "command_approvals",
          "inspection_results", "inspections", "alerts", "reports",
          "deploy_jobs", "config_backups", "devices", "audit_logs",
          "platform_logs", "llm_channels", "users")
CHANGE_SEQ = ["system-view", "interface Vlanif1",
              "description v200-test", "quit", "return"]


def clean_db():
    db.init_db()
    for table in TABLES:
        db.execute(f"DELETE FROM {table}")
    reset_mock_state()
    shutil.rmtree(snapshots.snapshot_root(), ignore_errors=True)
    for key, value in (("snapshot_enabled", "1"),
                       ("snapshot_daily_time", "03:30"),
                       ("snapshot_keep_daily", "7"),
                       ("snapshot_last_at", ""), ("snapshot_last_error", ""),
                       ("alert_notify_enabled", "0")):
        db.set_setting(key, value)


def add_device(name="核心交换机-华为", vendor="huawei",
               mock_key="mock_huawei_core", ip="10.0.0.1"):
    return db.execute(
        "INSERT INTO devices(name, vendor, model, ip, port, username,"
        " password_enc, group_name, is_mock, mock_key, status, created_at)"
        " VALUES (?, ?, 'S5700', ?, 22, 'demo', '', '演示', 1, ?, 'online', ?)",
        (name, vendor, ip, mock_key, db.now_iso()))


def propose(device_id, window_start="", window_end="", seq=None,
            source="manual"):
    return approvals.submit_command(
        device_id, command_sequence=seq or CHANGE_SEQ, source=source,
        username="admin", role="admin", fernet_key=KEY,
        window_start=window_start, window_end=window_end)


class V200Base(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.device_id = add_device()


class TestChangeWindowLogic(unittest.TestCase):
    def test_cross_midnight_open_and_waiting(self):
        night = datetime(2026, 12, 21, 23, 30)
        info = change_window.window_state("22:00", "06:00", now=night)
        self.assertTrue(info["in_window"])
        self.assertTrue(info["crosses_midnight"])
        self.assertEqual(info["current_window_end"], "2026-12-22 06:00:00")
        early = datetime(2026, 12, 22, 5, 0)
        self.assertTrue(change_window.window_state(
            "22:00", "06:00", now=early)["in_window"])
        noon = datetime(2026, 12, 22, 12, 0)
        info = change_window.window_state("22:00", "06:00", now=noon)
        self.assertFalse(info["in_window"])
        self.assertEqual(info["next_window_start"], "2026-12-22 22:00:00")

    def test_normal_window_next(self):
        info = change_window.window_state(
            "00:00", "06:00", now=datetime(2026, 12, 21, 17, 0))
        self.assertEqual(info["state"], "waiting")
        self.assertEqual(info["next_window_start"], "2026-12-22 00:00:00")
        self.assertIn("本机本地时间", info["label"])

    def test_missed_after_full_window_passed(self):
        # 12-21 17:00 设定 00:00-06:00，12-22 07:00 已错过一整窗
        info = change_window.window_state(
            "00:00", "06:00", "2026-12-21 17:00:00",
            now=datetime(2026, 12, 22, 7, 0))
        self.assertEqual(info["state"], "missed")
        self.assertIn("保留挂单", info["label"])
        # 设定后窗口未到：waiting 不误报 missed
        info = change_window.window_state(
            "00:00", "06:00", "2026-12-21 17:00:00",
            now=datetime(2026, 12, 21, 23, 0))
        self.assertEqual(info["state"], "waiting")

    def test_validate_rejects_bad_windows(self):
        for start, end in (("00:00", ""), ("", "06:00"), ("06:00", "06:00"),
                           ("25:00", "06:00"), ("aa", "06:00")):
            with self.assertRaises(ValueError):
                change_window.validate_window(start, end)
        self.assertEqual(change_window.validate_window("", ""), ("", ""))
        self.assertEqual(change_window.validate_window("0:00", "6:00"),
                         ("00:00", "06:00"))


class TestChangeWindowApprovals(V200Base):
    def test_outside_window_approve_rejected_keeps_pending(self):
        result = propose(self.device_id, "00:00", "06:00")
        self.assertEqual(result["kind"], "pending")
        with self.assertRaises(approvals.ApprovalError) as ctx:
            approvals.approve(result["approval_id"], username="admin",
                              fernet_key=KEY,
                              _now=datetime(2026, 12, 21, 17, 0))
        self.assertEqual(ctx.exception.status, 409)
        self.assertIn("下个窗口", ctx.exception.detail)
        self.assertIn("保留", ctx.exception.detail)
        self.assertEqual(
            approvals.get_approval(result["approval_id"])["status"],
            "pending")

    def test_inside_window_approve_executes(self):
        result = propose(self.device_id, "00:00", "06:00")
        done = approvals.approve(result["approval_id"], username="admin",
                                 fernet_key=KEY,
                                 _now=datetime(2026, 12, 22, 1, 0))
        self.assertEqual(done["kind"], "executed")

    def test_high_risk_confirm_unchanged_inside_window(self):
        result = propose(self.device_id, "00:00", "06:00",
                         seq=["reboot"])
        self.assertEqual(result["risk_level"], "high")
        # 窗外先报窗口（409），不弹二次确认
        with self.assertRaises(approvals.ApprovalError) as ctx:
            approvals.approve(result["approval_id"], username="admin",
                              fernet_key=KEY,
                              _now=datetime(2026, 12, 21, 17, 0))
        self.assertEqual(ctx.exception.status, 409)
        # 窗内仍须二次确认（428）
        with self.assertRaises(approvals.ApprovalError) as ctx:
            approvals.approve(result["approval_id"], username="admin",
                              fernet_key=KEY,
                              _now=datetime(2026, 12, 22, 1, 0))
        self.assertEqual(ctx.exception.status, 428)

    def test_set_and_clear_window_on_card(self):
        result = propose(self.device_id)
        updated = approvals.set_change_window(
            result["approval_id"], "22:00", "06:00", username="admin")
        self.assertTrue(updated["change_window"]["has_window"])
        self.assertTrue(updated["change_window"]["crosses_midnight"])
        cleared = approvals.set_change_window(
            result["approval_id"], username="admin", clear=True)
        self.assertFalse(cleared["change_window"]["has_window"])
        with self.assertRaises(approvals.ApprovalError):
            approvals.set_change_window(result["approval_id"],
                                        "06:00", "06:00", username="admin")

    def test_window_order_never_auto_expires(self):
        result = propose(self.device_id, "00:00", "06:00")
        plain = propose(self.device_id)
        past = (datetime.now() - timedelta(hours=2)).strftime(
            "%Y-%m-%d %H:%M:%S")
        db.execute("UPDATE command_approvals SET expires_at=?", (past,))
        approvals.expire_stale()
        self.assertEqual(
            approvals.get_approval(result["approval_id"])["status"],
            "pending")
        row = db.query_one("SELECT status FROM command_approvals WHERE id=?",
                           (plain["approval_id"],))
        self.assertEqual(row["status"], "expired")

    def test_window_open_reminder_once_and_missed_log(self):
        result = propose(self.device_id, "00:00", "06:00")
        db.execute("UPDATE command_approvals SET window_set_at=?"
                   " WHERE id=?", ("2026-12-21 17:00:00",
                                   result["approval_id"]))
        opened = approvals.check_window_reminders(
            now=datetime(2026, 12, 22, 0, 5))
        self.assertEqual(opened["opened"], [result["approval_id"]])
        again = approvals.check_window_reminders(
            now=datetime(2026, 12, 22, 1, 0))
        self.assertEqual(again["opened"], [])  # 每窗只提醒一次
        missed = approvals.check_window_reminders(
            now=datetime(2026, 12, 22, 7, 0))
        self.assertEqual(missed["missed"], [result["approval_id"]])
        self.assertEqual(
            approvals.get_approval(result["approval_id"])["status"],
            "pending")  # 错过不自动执行/删除
        logs = db.query("SELECT summary FROM platform_logs"
                        " WHERE summary LIKE '%变更窗口已开启%'")
        self.assertEqual(len(logs), 1)

    def test_agent_propose_with_window(self):
        ctx = {"username": "admin", "role": "admin", "fernet_key": KEY,
               "device_id": self.device_id}
        payload = json.loads(agent.tool_propose_command(ctx, {
            "device_id": self.device_id, "command_sequence": CHANGE_SEQ,
            "reason": "夜里改", "change_window_start": "00:00",
            "change_window_end": "06:00"}))
        self.assertEqual(payload["kind"], "pending")
        self.assertTrue(payload["change_window"]["has_window"])
        self.assertIn("变更窗口", payload["message"])

    def test_invalid_window_propose_rejected(self):
        with self.assertRaises(approvals.ApprovalError) as ctx:
            propose(self.device_id, "06:00", "06:00")
        self.assertEqual(ctx.exception.status, 400)


class TestReportsV200(V200Base):
    def _seed_period_data(self, days_ago=1):
        ts = (datetime.now() - timedelta(days=days_ago)).strftime(
            "%Y-%m-%d %H:%M:%S")
        # 审批：执行成功/失败/回退提案
        for status, context in (("executed", ""), ("failed", ""),
                                ("pending", "自动回退：审批单 #1 执行失败")):
            db.execute(
                "INSERT INTO command_approvals(device_id, device_name,"
                " command, classification, source, username, context,"
                " status, created_at, decided_at, executed_at)"
                " VALUES (?, '核心交换机-华为', 'description x', 'change',"
                " 'agent', 'admin', ?, ?, ?, ?, ?)",
                (self.device_id, context, status, ts, ts, ts))
        # 漂移：真实 1 + 平台解释 1
        for suppressed in ("", "platform_change"):
            db.execute(
                "INSERT INTO config_drift_events(device_id, device_name,"
                " detected_at, added_count, removed_count, suppressed)"
                " VALUES (?, '核心交换机-华为', ?, 3, 1, ?)",
                (self.device_id, ts, suppressed))
        # 拓扑变化 + 高发告警
        db.execute(
            "INSERT INTO alerts(ts, created_at, level, category, device_id,"
            " device_name, title, source) VALUES (?, ?, 'info', '拓扑变化',"
            " ?, '核心交换机-华为', '新邻居出现', 'topology')",
            (ts, ts, self.device_id))
        for _ in range(6):
            db.execute(
                "INSERT INTO alerts(ts, created_at, level, category,"
                " device_id, device_name, title, source) VALUES"
                " (?, ?, 'warn', 'CPU', ?, '核心交换机-华为', 'CPU 高',"
                " 'inspection')", (ts, ts, self.device_id))
        # 基线偏离巡检
        insp = db.execute(
            "INSERT INTO inspections(started_at, status) VALUES (?, 'done')",
            (ts,))
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id,"
            " device_name, status, anomalies_json) VALUES (?, ?,"
            " '核心交换机-华为', 'ok', ?)",
            (insp, self.device_id, db.dumps([
                {"level": "warn", "category": "基线",
                 "message": "CPU 偏离基线：当前 65%"},
                {"level": "warn", "category": "光功率劣化",
                 "message": "接口 GE0/0/1 光功率持续劣化"}])))
        # 知识：草稿 1 + 入库 1
        db.execute(
            "INSERT INTO kb_entries(title, source, status, created_at,"
            " updated_at) VALUES ('草稿条目', 'inspection_draft', 'draft',"
            " ?, ?)", (ts, ts))
        db.execute(
            "INSERT INTO kb_entries(title, source, status, created_at,"
            " updated_at, published_at) VALUES ('入库条目', 'chat_note',"
            " 'published', ?, ?, ?)", (ts, ts, ts))

    def test_weekly_report_new_sections(self):
        self._seed_period_data()
        result = reports.generate_report("weekly", "admin")
        md = reports.get_report(result["report_id"])["content_md"]
        for needle in ("## 变更统计", "提案 3 单", "执行成功 1 单",
                       "执行失败 1 单", "回退提案 1 单",
                       "## 配置漂移", "真实漂移", "平台内变更解释",
                       "## 拓扑变化", "新邻居出现",
                       "## 基线偏离设备清单", "核心交换机-华为",
                       "## 知识库新增", "草稿 1 条", "入库 1 条",
                       "重复高发点名", "## 本期 vs 上期环比"):
            self.assertIn(needle, md)
        summary = result["summary"]
        self.assertEqual(summary["approval_proposals"], 3)
        self.assertEqual(summary["drift_real"], 1)
        self.assertEqual(summary["topology_count"], 1)
        self.assertEqual(summary["baseline_device_count"], 1)
        self.assertEqual(summary["kb_published"], 1)
        html = reports.export_report(result["report_id"], "html")
        self.assertIn("变更统计", html)

    def test_comparison_prev_no_data_not_fabricated(self):
        self._seed_period_data(days_ago=1)
        result = reports.generate_report("weekly", "admin")
        md = reports.get_report(result["report_id"])["content_md"]
        self.assertIn("上期无数据", md)
        self.assertIn("不编造百分比", md)

    def test_comparison_with_prev_period(self):
        self._seed_period_data(days_ago=10)  # 上期（7-14 天前）
        self._seed_period_data(days_ago=1)   # 本期
        result = reports.generate_report("weekly", "admin")
        md = reports.get_report(result["report_id"])["content_md"]
        self.assertIn("持平", md)  # 两期同量
        self.assertEqual(result["summary"]["prev"]["alert_count"], 7)


class TestSnapshots(V200Base):
    def test_create_list_and_configs_packed(self):
        config_dir = Path(db.CONFIG_DIR)
        config_dir.mkdir(parents=True, exist_ok=True)
        (config_dir / "core.cfg").write_text("sysname core", encoding="utf-8", newline="\n")
        manifest = snapshots.create_snapshot("manual", username="admin")
        self.assertEqual(manifest["reason_label"], "手动")
        self.assertGreater(manifest["db_size"], 0)
        self.assertGreaterEqual(manifest["configs_files"], 1)
        items = snapshots.list_snapshots()
        self.assertEqual(items[0]["id"], manifest["id"])
        data = snapshots.snapshot_zip_bytes(manifest["id"])
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
        self.assertTrue(any(n.endswith("netops.db") for n in names))
        self.assertTrue(any(n.endswith("configs.zip") for n in names))

    def test_daily_rotation_keeps_manual(self):
        db.set_setting("snapshot_keep_daily", "3")
        manual = snapshots.create_snapshot(
            "manual", now=datetime(2026, 12, 1, 10, 0))
        for day in range(2, 7):
            snapshots.create_snapshot(
                "daily", now=datetime(2026, 12, day, 3, 30))
        items = snapshots.list_snapshots()
        daily = [m for m in items if m["reason"] == "daily"]
        self.assertEqual(len(daily), 3)
        self.assertIn(manual["id"], [m["id"] for m in items])

    def test_maybe_daily_snapshot_timing(self):
        self.assertIsNone(snapshots.maybe_daily_snapshot(
            now=datetime(2026, 12, 21, 2, 0)))  # 未到 03:30
        made = snapshots.maybe_daily_snapshot(
            now=datetime(2026, 12, 21, 8, 0))  # 错过补跑
        self.assertIsNotNone(made)
        self.assertEqual(made["reason"], "daily")
        self.assertIsNone(snapshots.maybe_daily_snapshot(
            now=datetime(2026, 12, 21, 9, 0)))  # 同日不重复
        db.set_setting("snapshot_enabled", "0")
        self.assertIsNone(snapshots.maybe_daily_snapshot(
            now=datetime(2026, 12, 22, 8, 0)))

    def test_restore_with_pre_restore_snapshot(self):
        manifest = snapshots.create_snapshot("manual", username="admin")
        add_device("恢复后应消失", ip="10.0.0.99")
        result = snapshots.restore_snapshot(manifest["id"],
                                            username="admin")
        self.assertTrue(result["ok"])
        self.assertTrue(result["pre_restore_snapshot_id"])
        names = [d["name"] for d in db.query("SELECT name FROM devices")]
        self.assertNotIn("恢复后应消失", names)
        reasons = [m["reason"] for m in snapshots.list_snapshots()]
        self.assertIn("pre_restore", reasons)

    def test_snapshot_failure_logged(self):
        import sqlite3 as _sqlite3
        real_connect = _sqlite3.connect

        calls = {"n": 0}

        def failing_connect(path, *a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:  # 快照源连接失败，留痕写库放行
                raise OSError("磁盘满")
            return real_connect(path, *a, **kw)

        with mock.patch("app.snapshots.sqlite3.connect",
                        side_effect=failing_connect):
            with self.assertRaises(snapshots.SnapshotError):
                snapshots.create_snapshot("manual")
        self.assertIn("磁盘满",
                      db.get_settings().get("snapshot_last_error", ""))
        logs = db.query("SELECT summary FROM platform_logs"
                        " WHERE summary LIKE '%快照失败%'")
        self.assertTrue(logs)

    def test_restore_bad_id_rejected(self):
        with self.assertRaises(snapshots.SnapshotError):
            snapshots.restore_snapshot("../etc", username="admin")


class TestHealth(V200Base):
    def test_health_report_structure(self):
        report = health.health_report()
        keys = {c["key"] for c in report["checks"]}
        self.assertEqual(keys, {"database", "disk", "scheduler", "serial",
                                "llm", "snapshot"})
        for check in report["checks"]:
            self.assertIn(check["status"], ("ok", "warn", "error"))
            if check["status"] != "ok":
                self.assertTrue(check["advice"])
        db_check = next(c for c in report["checks"]
                        if c["key"] == "database")
        self.assertEqual(db_check["status"], "ok")
        snap_check = next(c for c in report["checks"]
                          if c["key"] == "snapshot")
        self.assertEqual(snap_check["status"], "warn")  # 尚无快照
        snapshots.create_snapshot("manual")
        report = health.health_report()
        snap_check = next(c for c in report["checks"]
                          if c["key"] == "snapshot")
        self.assertEqual(snap_check["status"], "ok")

    def test_health_no_secret_leak(self):
        db.execute(
            "INSERT INTO llm_channels(name, provider, base_url, model,"
            " api_key_enc, is_current, created_at, updated_at) VALUES"
            " ('云端', 'openai', 'https://example.invalid', 'gpt-x',"
            " 'SECRET-ENC-VALUE', 1, ?, ?)", (db.now_iso(), db.now_iso()))
        text = json.dumps(health.health_report(), ensure_ascii=False)
        self.assertNotIn("SECRET-ENC-VALUE", text)
        self.assertNotIn("example.invalid", text)

    def test_basic_status_minimal(self):
        basic = health.basic_status()
        self.assertEqual(set(basic), {"status", "version"})
        self.assertEqual(basic["status"], "ok")


class TestUpgradeScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "scripts"))
        import upgrade
        cls.upgrade = upgrade

    def test_decide_rollback(self):
        self.assertFalse(self.upgrade.decide_rollback(True, True))
        self.assertTrue(self.upgrade.decide_rollback(False, True))
        self.assertTrue(self.upgrade.decide_rollback(True, False))

    def test_parse_version(self):
        self.assertRegex(self.upgrade.parse_version(ROOT), r"^\d+\.\d+\.\d+$")

    def test_snapshot_and_restore_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            (root / "app" / "__init__.py").write_text(
                '__version__ = "1.9.2"\n', encoding="utf-8", newline="\n")
            data = root / "data"
            (data / "configs").mkdir(parents=True)
            (data / "configs" / "a.cfg").write_text("old", encoding="utf-8", newline="\n")
            import sqlite3
            conn = sqlite3.connect(str(data / "netops.db"))
            conn.execute("CREATE TABLE t (v TEXT)")
            conn.execute("INSERT INTO t VALUES ('before')")
            conn.commit()
            conn.close()
            with mock.patch.dict(os.environ, {"NETOPS_DATA_DIR": str(data)}):
                manifest = self.upgrade.make_snapshot(root)
                self.assertEqual(manifest["version"], "1.9.2")
                conn = sqlite3.connect(str(data / "netops.db"))
                conn.execute("UPDATE t SET v='after'")
                conn.commit()
                conn.close()
                (data / "configs" / "a.cfg").write_text("new",
                                                        encoding="utf-8", newline="\n")
                result = self.upgrade.restore_snapshot_dir(
                    data / "snapshots" / manifest["id"], root)
            self.assertEqual(result["configs_restored"], 1)
            conn = sqlite3.connect(str(data / "netops.db"))
            self.assertEqual(
                conn.execute("SELECT v FROM t").fetchone()[0], "before")
            conn.close()
            self.assertEqual(
                (data / "configs" / "a.cfg").read_text(encoding="utf-8"),
                "old")

    def test_smoke_import_ok_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            (root / "app" / "__init__.py").write_text(
                '__version__ = "2.0.0"\n', encoding="utf-8", newline="\n")
            (root / "app" / "main.py").write_text("", encoding="utf-8", newline="\n")
            ok, msg = self.upgrade.smoke_import(sys.executable, root)
            self.assertTrue(ok, msg)
            (root / "app" / "main.py").write_text(
                "raise RuntimeError('boom')\n", encoding="utf-8", newline="\n")
            ok, msg = self.upgrade.smoke_import(sys.executable, root)
            self.assertFalse(ok)
            self.assertIn("boom", msg)

    def test_check_only(self):
        self.assertEqual(self.upgrade.main(["--check-only"]), 0)


class TestApiAndFrontend(V200Base):
    @classmethod
    def setUpClass(cls):
        clean_db()
        cls.client = TestClient(app)
        cls.client.__enter__()
        resp = cls.client.post("/api/auth/setup", json={
            "username": "admin", "password": "AdminPass#2026"})
        if resp.status_code != 200:
            resp = cls.client.post("/api/auth/login", json={
                "username": "admin", "password": "AdminPass#2026"})
        assert resp.status_code == 200, resp.text
        resp = cls.client.post("/api/demo/load")
        assert resp.status_code == 200, resp.text
        devices = cls.client.get("/api/devices").json()
        cls.device = next(d for d in devices
                          if d["connection_type"] == "ssh")

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def setUp(self):
        db.execute("DELETE FROM command_approvals")
        shutil.rmtree(snapshots.snapshot_root(), ignore_errors=True)
        reset_mock_state()

    def test_health_unauthenticated_basic_only(self):
        anon = TestClient(app)
        resp = anon.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(set(resp.json()), {"status", "version"})
        resp = self.client.get("/api/health")
        self.assertIn(resp.status_code, (200, 503))
        self.assertIn("checks", resp.json())

    def test_window_propose_and_reschedule_api(self):
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.device["id"], "command": "",
            "command_sequence": CHANGE_SEQ, "source": "manual",
            "window_start": "00:00", "window_end": "06:00"})
        self.assertEqual(resp.status_code, 200, resp.text)
        approval_id = resp.json()["approval_id"]
        self.assertTrue(resp.json()["change_window"]["has_window"])
        resp = self.client.post(
            f"/api/approvals/{approval_id}/change-window",
            json={"window_start": "22:00", "window_end": "06:00"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["change_window"]["crosses_midnight"])
        resp = self.client.post(
            f"/api/approvals/{approval_id}/change-window",
            json={"window_start": "06:00", "window_end": "06:00"})
        self.assertEqual(resp.status_code, 400)

    def test_snapshot_api_lifecycle(self):
        resp = self.client.post("/api/system/snapshots")
        self.assertEqual(resp.status_code, 200, resp.text)
        snapshot_id = resp.json()["id"]
        resp = self.client.get("/api/system/snapshots")
        self.assertEqual(resp.json()["items"][0]["id"], snapshot_id)
        resp = self.client.get(
            f"/api/system/snapshots/{snapshot_id}/download")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.content.startswith(b"PK"))
        # 强确认未通过不恢复
        resp = self.client.post(
            f"/api/system/snapshots/{snapshot_id}/restore",
            json={"confirm_text": "恢复"})
        self.assertEqual(resp.status_code, 400)

    def test_settings_snapshot_fields(self):
        resp = self.client.put("/api/settings", json={
            "snapshot_daily_time": "04:15", "snapshot_keep_daily": 10,
            "snapshot_enabled": True})
        self.assertEqual(resp.status_code, 200, resp.text)
        system = self.client.get("/api/settings").json()["system"]
        self.assertEqual(system["snapshot_daily_time"], "04:15")
        self.assertEqual(system["snapshot_keep_daily"], 10)
        resp = self.client.put("/api/settings",
                               json={"snapshot_daily_time": "99:99"})
        self.assertEqual(resp.status_code, 400)
        # 还原默认，避免影响其它测试
        self.client.put("/api/settings", json={
            "snapshot_daily_time": "03:30", "snapshot_keep_daily": 7})

    def test_frontend_hooks(self):
        html = (ROOT / "app" / "static" / "index.html").read_text(
            encoding="utf-8")
        for needle in ("wb-window-start", "wb-window-end",
                       "editApprovalWindow", "changeWindowHtml",
                       "health-panel", "loadHealthPanel",
                       "snapshot-list", "loadSnapshots",
                       "createSnapshotNow", "restoreSnapshot",
                       "set-snapshot-time", "本机本地时间"):
            self.assertIn(needle, html)
        start_bat = (ROOT / "start.bat").read_text(encoding="utf-8")
        self.assertIn("import app.main", start_bat)
        self.assertIn("upgrade.bat", start_bat)
        self.assertTrue((ROOT / "scripts" / "upgrade.bat").is_file())
        self.assertTrue((ROOT / "scripts" / "upgrade.py").is_file())


if __name__ == "__main__":
    unittest.main()
