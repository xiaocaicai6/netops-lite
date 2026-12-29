"""v1.9.1 第三阶段测试：2.2 配置漂移 + 2.3 告警收敛/恢复 + 3.2 dry-run。

覆盖：归一化易变行不假报、哈希入库、漂移触发与 diff 掩码、24h
去重、平台变更（审批/下发/近期记录兜底）不误报、老库基线补算；
同设备 5 分钟收敛呈现与通知抑制/升级突破、恢复通知同渠道含时长、
未通知不发孤儿恢复、巡检/光功率/合规恢复判定、趋势与高发点名；
dry-run 四厂商语法判定、可疑/未覆盖标注、视图与语法分开、不改
审批状态、不碰演示设备、平台日志留痕；API 与只读权限。
运行：python -m unittest tests.test_v191_drift_alerts_dryrun -v
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v191-"))

from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import (alerts, approvals, compliance, config_drift, db,  # noqa: E402
                 deploy, inspection, monitor)
from app.devices.mock_data import MOCK_DEVICES  # noqa: E402
from app.devices.mock_syntax import judge_command  # noqa: E402
from app.devices.transport import reset_mock_state  # noqa: E402
from app.main import app  # noqa: E402

KEY = Fernet.generate_key()
ROOT = Path(__file__).parent.parent
TABLES = ("config_drift_events", "config_baselines", "config_backups",
          "command_approvals", "deploy_results", "deploy_jobs",
          "compliance_results", "compliance_runs", "compliance_rules",
          "inspection_results", "inspections", "alerts", "devices",
          "audit_logs", "platform_logs", "users")


def clean_db():
    db.init_db()
    for table in TABLES:
        db.execute(f"DELETE FROM {table}")
    for key, value in {
            "alert_notify_enabled": "0", "alert_notify_min_level": "crit",
            "alert_silence_start": "", "alert_silence_end": "",
            "alert_smtp_host": "", "alert_smtp_to": "",
            "alert_webhook_type": "wecom", "alert_webhook_url": ""}.items():
        db.set_setting(key, value)
    reset_mock_state()


def add_mock_devices():
    ids = {}
    for m in MOCK_DEVICES:
        ids[m["mock_key"]] = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, mock_key, status, created_at)"
            " VALUES (?, ?, ?, ?, 22, 'demo', '', ?, 1, ?, 'online', ?)",
            (m["name"], m["vendor"], m["model"], m["ip"], m["group_name"],
             m["mock_key"], db.now_iso()))
    return ids


def device_row(device_id):
    return db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))


def enable_webhook():
    db.set_setting("alert_notify_enabled", "1")
    db.set_setting("alert_notify_min_level", "warn")
    db.set_setting("alert_webhook_url", "https://example.invalid/hook")
    db.set_setting("alert_webhook_type", "generic")


class V191Base(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.ids = add_mock_devices()
        self.hw = self.ids["mock_huawei_core"]
        self.rj = self.ids["mock_ruijie_agg"]
        self.h3c = self.ids["mock_h3c_acc"]

    def tearDown(self):
        clean_db()


# ------------------------------------------------------------------ 2.2 漂移

class TestNormalizeAndDiff(V191Base):
    def test_volatile_lines_do_not_change_hash(self):
        cisco_a = ("Building configuration...\n"
                   "Current configuration : 1234 bytes\n"
                   "! Last configuration change at 10:00:00 CST Mon Dec 21 2026\n"
                   "hostname SW1\nvlan 10\n")
        cisco_b = ("Building configuration...\n"
                   "Current configuration : 5678 bytes\n"
                   "! Last configuration change at 11:30:00 CST Mon Dec 21 2026\n"
                   "! NVRAM config last updated at 11:30:01 CST Mon Dec 21 2026\n"
                   "hostname SW1\nvlan 10\n")
        self.assertEqual(config_drift.config_hash(cisco_a),
                         config_drift.config_hash(cisco_b))
        hw_a = ("!Software Version V200R019\nsysname CORE\n#\nvlan batch 10\n"
                "# 2026-12-21 10:00:00\nreturn\n")
        hw_b = ("!Software Version V200R019\nsysname CORE\n#\nvlan batch 10\n"
                "# 2026-12-22 09:00:00\n\nreturn  \n")
        self.assertEqual(config_drift.config_hash(hw_a),
                         config_drift.config_hash(hw_b))
        uptime_a = "sysname CORE\nHUAWEI S5700 uptime is 3 days, 2 hours\n"
        uptime_b = "sysname CORE\nHUAWEI S5700 uptime is 4 days, 2 hours\n"
        self.assertEqual(config_drift.config_hash(uptime_a),
                         config_drift.config_hash(uptime_b))

    def test_real_change_changes_hash_and_diff_masks_secrets(self):
        old = ("sysname CORE\nsnmp-agent community read OldSecret123\n"
               "local-user admin password cipher $1a$oldcipher\n"
               "vlan batch 10\n")
        new = ("sysname CORE\nsnmp-agent community read NewSecret456\n"
               "local-user admin password cipher $1a$newcipher\n"
               "vlan batch 10 20\ninterface Vlanif20\n"
               " ip address 10.0.20.1 255.255.255.0\n")
        self.assertNotEqual(config_drift.config_hash(old),
                            config_drift.config_hash(new))
        summary = config_drift.diff_summary(old, new)
        self.assertGreaterEqual(summary["added_count"], 3)
        self.assertGreaterEqual(summary["removed_count"], 2)
        blob = "\n".join(summary["diff_lines"] + summary["key_added"]
                         + summary["key_removed"])
        for secret in ("OldSecret123", "NewSecret456", "oldcipher",
                       "newcipher"):
            self.assertNotIn(secret, blob)
        self.assertIn("***", blob)


class TestDriftDetection(V191Base):
    def test_first_backup_baseline_second_mock_change_drifts(self):
        first = inspection.backup_one(self.hw, KEY, "tester")
        self.assertEqual(first["drift"]["suppressed"], "first_baseline")
        self.assertTrue(first["config_hash"])
        row = db.query_one("SELECT * FROM config_backups WHERE id=?",
                           (first["backup_id"],))
        self.assertEqual(row["config_hash"], first["config_hash"])
        self.assertEqual(alerts.list_alerts(), [])

        second = inspection.backup_one(self.hw, KEY, "tester")
        self.assertTrue(second["drift"]["drift"])
        self.assertGreater(second["drift"]["added_count"], 0)
        drift_alerts = [a for a in alerts.list_alerts()
                        if a["category"] == "配置漂移"]
        self.assertEqual(len(drift_alerts), 1)
        self.assertEqual(drift_alerts[0]["ref_type"], "config_drift")
        self.assertIn("新增", drift_alerts[0]["detail"])
        status = approvals.device_status(self.hw)["config_drift"]
        self.assertTrue(status["active"])
        self.assertEqual(status["baseline"]["backup_id"],
                         second["backup_id"])

        third = inspection.backup_one(self.hw, KEY, "tester")
        self.assertFalse(third["drift"]["changed"])
        self.assertEqual(len([a for a in alerts.list_alerts()
                              if a["category"] == "配置漂移"]), 1)

    def test_drift_dedup_24h_then_alerts_again(self):
        inspection.backup_one(self.hw, KEY, "tester")
        inspection.backup_one(self.hw, KEY, "tester")  # 漂移 1
        device = device_row(self.hw)
        changed = "sysname CORE-HW\nvlan batch 10 20 30 40 50\nreturn\n"
        result = config_drift.check_config(device, changed, source="manual",
                                           username="tester")
        self.assertTrue(result["drift"])
        self.assertEqual(result["suppressed"], "dedup_24h")
        self.assertIsNone(result["alert_id"])
        self.assertEqual(len([a for a in alerts.list_alerts()
                              if a["category"] == "配置漂移"]), 1)
        self.assertEqual(len(config_drift.list_events(self.hw)), 2)
        # 25 小时后再变：重新告警
        changed2 = "sysname CORE-HW\nvlan batch 10 20 30 40 50 60\nreturn\n"
        result2 = config_drift.check_config(
            device, changed2, source="manual", username="tester",
            now=datetime.now() + timedelta(hours=25))
        self.assertTrue(result2["drift"])
        self.assertEqual(result2["suppressed"], "")
        self.assertIsNotNone(result2["alert_id"])
        self.assertEqual(len([a for a in alerts.list_alerts()
                              if a["category"] == "配置漂移"]), 2)

    def test_platform_approval_change_no_false_drift(self):
        inspection.backup_one(self.hw, KEY, "tester")
        inspection.backup_one(self.hw, KEY, "tester")  # 漂移后基线=v2
        alerts.ack_all("tester")
        result = approvals.submit_command(
            self.hw, command_sequence=["system-view", "vlan 99", "quit"],
            username="tester", role="admin", fernet_key=KEY)
        approved = approvals.approve(result["approval_id"],
                                     username="tester", fernet_key=KEY)
        self.assertEqual(approved["kind"], "executed")
        self.assertTrue(approved["execution"].get("baseline_backup_id"))
        after = inspection.backup_one(self.hw, KEY, "tester")
        self.assertFalse(after["drift"]["drift"])
        self.assertEqual(len([a for a in alerts.list_alerts()
                              if a["category"] == "配置漂移"]), 1)

    def test_platform_deploy_change_no_false_drift(self):
        inspection.backup_one(self.rj, KEY, "tester")
        inspection.backup_one(self.rj, KEY, "tester")  # 基线 settle 到 v2
        job = deploy.create_job("加描述", "interface Vlan 10\n"
                                " description MGMT-NEW", [self.rj], "tester")
        executed = deploy.execute_job(job["job_id"], KEY, "tester")
        self.assertEqual(executed["status"], "done")
        after = inspection.backup_one(self.rj, KEY, "tester")
        self.assertFalse(after["drift"]["drift"])

    def test_recent_platform_record_fallback(self):
        inspection.backup_one(self.hw, KEY, "tester")
        # 模拟审批执行后基线备份失败：只有审批记录
        db.execute(
            "INSERT INTO command_approvals(device_id, device_name, command,"
            " classification, source, username, status, created_at,"
            " expires_at, executed_at) VALUES (?, '核心', 'vlan 88',"
            " 'change', 'manual', 'tester', 'executed', ?, ?, ?)",
            (self.hw, db.now_iso(), db.now_iso(), db.now_iso()))
        # 基线时间拨到审批之前
        db.execute("UPDATE config_baselines SET updated_at=? WHERE device_id=?",
                   ((datetime.now() - timedelta(hours=1)).strftime(
                       "%Y-%m-%d %H:%M:%S"), self.hw))
        result = config_drift.check_config(
            device_row(self.hw), "sysname CORE-HW\nvlan batch 88\nreturn\n",
            source="manual", username="tester")
        self.assertEqual(result["suppressed"], "platform_change")
        self.assertFalse(result["drift"])
        self.assertEqual(alerts.list_alerts(), [])

    def test_legacy_backup_without_baseline_is_compared(self):
        # 老库形态：有备份文件+行，无基线、无哈希
        folder = db.CONFIG_DIR / str(self.hw)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "legacy.txt").write_text(
            "sysname CORE-HW\nvlan batch 10\nreturn\n", encoding="utf-8", newline="\n")
        db.execute(
            "INSERT INTO config_backups(device_id, device_name, filename,"
            " created_at, size, source) VALUES (?, '核心', 'legacy.txt',"
            " ?, 30, 'manual')", (self.hw, db.now_iso()))
        result = config_drift.check_config(
            device_row(self.hw),
            "sysname CORE-HW\nvlan batch 10 20\nreturn\n",
            source="manual", username="tester")
        self.assertTrue(result["drift"])
        self.assertIsNotNone(result["backup_id"])  # 自动备份为新基线

    def test_compliance_live_fetch_detects_drift(self):
        inspection.backup_one(self.hw, KEY, "tester")
        compliance.run_compliance([self.hw], KEY, "tester", source="live")
        events = config_drift.list_events(self.hw)
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0]["new_backup_id"])


# ------------------------------------------------------------------ 2.3 收敛

class TestAlertConvergence(V191Base):
    def test_notify_converged_within_5min_escalation_breaks(self):
        enable_webhook()
        sent = []
        with mock.patch.object(alerts, "_send_webhook",
                               side_effect=lambda *a, **k: sent.append(a)):
            first = alerts.raise_alert(
                "warn", "CPU", "CPU 高", device_id=self.hw,
                device_name="核心", dedup_key="t1")
            second = alerts.raise_alert(
                "warn", "内存", "内存高", device_id=self.hw,
                device_name="核心", dedup_key="t2")
            self.assertEqual(len(sent), 1)  # 第二条收敛不轰炸
            rows = {a["id"]: a for a in alerts.list_alerts()}
            self.assertEqual(rows[first]["notified"], 1)
            self.assertTrue(rows[second]["notify_suppressed"]
                            .startswith("converged"))
            # 更严重的新事件突破收敛
            third = alerts.raise_alert(
                "crit", "连通性", "不可达", device_id=self.hw,
                device_name="核心", dedup_key="t3")
            self.assertEqual(len(sent), 2)
            rows = {a["id"]: a for a in alerts.list_alerts()}
            self.assertEqual(rows[third]["notified"], 1)
            # 另一台设备不受收敛影响
            alerts.raise_alert("warn", "CPU", "CPU 高", device_id=self.rj,
                               device_name="汇聚", dedup_key="t4")
            self.assertEqual(len(sent), 3)

    def test_grouping_anchored_window_main_is_most_severe(self):
        base = datetime.now() - timedelta(hours=1)
        ids = []
        for offset, level, category in ((0, "warn", "CPU"),
                                        (120, "crit", "连通性"),
                                        (240, "warn", "内存"),
                                        (600, "warn", "日志")):
            alert_id = alerts.raise_alert(
                level, category, f"{category}异常", device_id=self.hw,
                device_name="核心", dedup_key=f"g{offset}")
            stamp = (base + timedelta(seconds=offset)).strftime(
                "%Y-%m-%d %H:%M:%S")
            db.execute("UPDATE alerts SET created_at=?, ts=? WHERE id=?",
                       (stamp, stamp, alert_id))
            ids.append(alert_id)
        groups = alerts.list_alert_groups()
        self.assertEqual(len(groups), 2)
        big = [g for g in groups if g["count"] == 3][0]
        self.assertEqual(big["main"]["id"], ids[1])  # crit 为主事件
        self.assertEqual(len(big["children"]), 2)
        rows = alerts.list_alerts()
        main_row = [a for a in rows if a["id"] == ids[1]][0]
        self.assertTrue(main_row["is_group_main"])
        self.assertEqual(main_row["group_count"], 3)


class TestRecoveryNotification(V191Base):
    def test_recovery_sends_same_channel_with_duration(self):
        enable_webhook()
        sent = []
        with mock.patch.object(
                alerts, "_send_webhook",
                side_effect=lambda s, title, text, **k:
                sent.append((title, text))):
            alert_id = alerts.raise_alert(
                "crit", "连通性", "设备离线：核心", device_id=self.hw,
                device_name="核心", source="health",
                dedup_key="health:1:offline")
            stamp = (datetime.now() - timedelta(hours=2, minutes=5)).strftime(
                "%Y-%m-%d %H:%M:%S")
            db.execute("UPDATE alerts SET created_at=? WHERE id=?",
                       (stamp, alert_id))
            self.assertEqual(
                alerts.recover_alerts(self.hw, category="连通性"), 1)
        self.assertEqual(len(sent), 2)
        self.assertIn("[已恢复]", sent[1][0])
        self.assertIn("持续 2 小时 5 分钟", sent[1][1])
        row = db.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
        self.assertEqual(row["status"], "recovered")
        self.assertTrue(row["recovered_at"])

    def test_no_orphan_recovery_when_not_notified(self):
        enable_webhook()
        db.set_setting("alert_notify_min_level", "crit")
        sent = []
        with mock.patch.object(alerts, "_send_webhook",
                               side_effect=lambda *a, **k: sent.append(a)):
            alerts.raise_alert("warn", "CPU", "CPU 高", device_id=self.hw,
                               device_name="核心", dedup_key="low1")
            self.assertEqual(sent, [])
            alerts.recover_alerts(self.hw, category="CPU")
        self.assertEqual(sent, [])  # 产生时没通知，恢复不发孤儿消息

    def test_batch_recovery_merged_one_message(self):
        enable_webhook()
        sent = []
        with mock.patch.object(
                alerts, "_send_webhook",
                side_effect=lambda s, title, text, **k:
                sent.append((title, text))):
            first = alerts.raise_alert(
                "crit", "CPU", "CPU 严重", device_id=self.hw,
                device_name="核心", dedup_key="b1")
            stamp = (datetime.now() - timedelta(minutes=10)).strftime(
                "%Y-%m-%d %H:%M:%S")
            db.execute("UPDATE alerts SET created_at=? WHERE id=?",
                       (stamp, first))
            alerts.raise_alert("warn", "内存", "内存高", device_id=self.hw,
                               device_name="核心", dedup_key="b2")
            self.assertEqual(len(sent), 2)
            self.assertEqual(alerts.recover_alerts(self.hw), 2)
        self.assertEqual(len(sent), 3)  # 恢复合并为一条
        self.assertIn("2 条告警已恢复", sent[2][0])

    def test_email_recovery_channel(self):
        db.set_setting("alert_notify_enabled", "1")
        db.set_setting("alert_notify_min_level", "warn")
        db.set_setting("alert_smtp_host", "smtp.example.invalid")
        db.set_setting("alert_smtp_to", "ops@example.invalid")
        mails = []
        with mock.patch.object(
                alerts, "_send_email",
                side_effect=lambda s, k, subject, body:
                mails.append((subject, body))):
            alerts.raise_alert("crit", "连通性", "设备离线：核心",
                               device_id=self.hw, device_name="核心",
                               dedup_key="m1")
            alerts.recover_alerts(self.hw, category="连通性")
        self.assertEqual(len(mails), 2)
        self.assertIn("[已恢复]", mails[1][0])


class TestRecoveryJudgement(V191Base):
    def _inspection(self, device_id, status, data, anomalies):
        inspection_id = db.execute(
            "INSERT INTO inspections(started_at, finished_at, status,"
            " summary_json) VALUES (?, ?, 'done', '{}')",
            (db.now_iso(), db.now_iso()))
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id,"
            " device_name, status, data_json, raw_json, anomalies_json)"
            " VALUES (?, ?, '核心', ?, ?, '{}', ?)",
            (inspection_id, device_id, status, db.dumps(data),
             db.dumps(anomalies)))
        return inspection_id

    def test_inspection_ok_recovers_evaluated_only(self):
        alerts.raise_alert("warn", "CPU", "CPU 异常", device_id=self.hw,
                           device_name="核心", source="inspection",
                           dedup_key="insp:cpu")
        alerts.raise_alert("warn", "光功率", "光功率异常", device_id=self.hw,
                           device_name="核心", source="inspection",
                           dedup_key="insp:opt")
        alerts.raise_alert("crit", "连通性", "不可达", device_id=self.hw,
                           device_name="核心", source="inspection",
                           dedup_key="insp:down")
        inspection_id = self._inspection(
            self.hw, "ok",
            {"cpu_percent": 30, "parse_status": {"cpu": "structured",
                                                 "optical": "missing"}},
            [])
        alerts.raise_from_inspection(inspection_id)
        rows = {a["category"]: a["status"] for a in alerts.list_alerts()}
        self.assertEqual(rows["CPU"], "recovered")
        self.assertEqual(rows["连通性"], "recovered")
        self.assertEqual(rows["光功率"], "unread")  # 未评估不误报恢复

    def test_optical_collect_ok_recovers(self):
        alerts.raise_alert(
            "crit", "光功率", "收光过低", device_id=self.hw,
            device_name="核心", source="optical",
            dedup_key=f"optical:{self.hw}:GE0/0/3")
        device = device_row(self.hw)
        monitor._finalize_optical(
            device, [{"name": "GE0/0/3", "rx_dbm": -8.0, "tx_dbm": -6.0,
                      "temperature_c": 38}], "cli", "tester")
        row = alerts.list_alerts()[0]
        self.assertEqual(row["status"], "recovered")

    def test_compliance_pass_recovers(self):
        inspection.backup_one(self.hw, KEY, "tester")
        compliance.seed_rules()
        # 只保留一条必过的规则（sysname 存在），其余禁用
        db.execute("UPDATE compliance_rules SET enabled=0")
        db.execute(
            "INSERT OR REPLACE INTO compliance_rules(rule_key, name,"
            " description, severity, check_type, patterns_json, enabled,"
            " weight) VALUES ('has_sysname', '有主机名', '', 'high',"
            " 'require', ?, 1, 10)", (db.dumps([r"sysname\s+\S+"]),))
        alerts.raise_alert(
            "crit", "合规", "合规不通过：有主机名", device_id=self.hw,
            device_name="核心", source="compliance",
            dedup_key=f"compliance:{self.hw}:has_sysname")
        compliance.run_compliance([self.hw], KEY, "tester", source="backup")
        row = [a for a in alerts.list_alerts()
               if a["category"] == "合规"][0]
        self.assertEqual(row["status"], "recovered")


class TestAlertTrends(V191Base):
    def test_trends_counts_and_offenders(self):
        for i in range(6):
            alerts.raise_alert("warn", "CPU", f"CPU 异常{i}",
                               device_id=self.hw, device_name="核心",
                               dedup_key=f"trend-cpu-{i}")
        for i in range(2):
            alerts.raise_alert("crit", "连通性", f"离线{i}",
                               device_id=self.rj, device_name="汇聚",
                               dedup_key=f"trend-down-{i}")
        # 一条 20 天前的（只进月计数）
        old_id = alerts.raise_alert("warn", "CPU", "旧 CPU",
                                    device_id=self.hw, device_name="核心",
                                    dedup_key="trend-old")
        stamp = (datetime.now() - timedelta(days=20)).strftime(
            "%Y-%m-%d %H:%M:%S")
        db.execute("UPDATE alerts SET created_at=?, ts=? WHERE id=?",
                   (stamp, stamp, old_id))
        trends = alerts.alert_trends()
        week = {e["category"]: e["total"]
                for e in trends["week"]["by_category"]}
        month = {e["category"]: e["total"]
                 for e in trends["month"]["by_category"]}
        self.assertEqual(week["CPU"], 6)
        self.assertEqual(month["CPU"], 7)
        self.assertEqual(len(trends["daily_series"]), 30)
        offenders = trends["repeat_offenders"]
        self.assertTrue(any(o["category"] == "CPU" for o in offenders))
        self.assertTrue(any(o["kind"] == "device_category"
                            and o["device_id"] == self.hw
                            for o in offenders))


# ------------------------------------------------------------------ 3.2 dry-run

class TestMockSyntax(unittest.TestCase):
    def test_four_vendor_common_commands_ok(self):
        ok_cases = [
            ("huawei", "system-view"), ("huawei", "vlan batch 10 20"),
            ("huawei", "interface GigabitEthernet0/0/1"),
            ("huawei", "port link-type trunk"),
            ("huawei", "port trunk allow-pass vlan 10 20"),
            ("huawei", "stelnet server enable"),
            ("huawei", "ntp-service unicast-server 10.0.0.254"),
            ("h3c", "port link-mode bridge"), ("h3c", "port access vlan 10"),
            ("h3c", "ssh server enable"),
            ("h3c", "interface Vlan-interface10"),
            ("ruijie", "configure terminal"), ("ruijie", "switchport mode trunk"),
            ("ruijie", "enable service ssh-server"),
            ("cisco", "configure terminal"), ("cisco", "hostname SW1"),
            ("cisco", "switchport access vlan 10"),
            ("cisco", "ip route 0.0.0.0 0.0.0.0 10.0.0.1"),
            ("cisco", "no shutdown"),
        ]
        for vendor, command in ok_cases:
            self.assertEqual(judge_command(vendor, command)["verdict"], "ok",
                             f"{vendor}: {command}")

    def test_suspicious_and_unknown(self):
        bad_cases = [
            ("huawei", "configure terminal"), ("cisco", "system-view"),
            ("h3c", "port link-type trunk"), ("huawei", "port link-mode bridge"),
            ("huawei", "ip address 999.1.1.1 255.255.255.0"),
            ("cisco", "ip address 10.0.0.1/24"),
            ("huawei", "vlan 5000"), ("huawei", "sysname <name>"),
            ("cisco", "enable service ssh-server"),
            ("huawei", "no shutdown"), ("cisco", "undo shutdown"),
        ]
        for vendor, command in bad_cases:
            self.assertEqual(
                judge_command(vendor, command)["verdict"], "suspicious",
                f"{vendor}: {command}")
        self.assertEqual(
            judge_command("huawei", "frobnicate widget")["verdict"],
            "unknown")


class TestDryRun(V191Base):
    def _propose(self, device_id, sequence):
        result = approvals.submit_command(
            device_id, command_sequence=sequence, username="tester",
            role="admin", fernet_key=KEY)
        self.assertEqual(result["kind"], "pending", result)
        return result["approval_id"]

    def test_dry_run_lines_disclaimer_and_status_unchanged(self):
        approval_id = self._propose(self.hw, [
            "system-view", "vlan 99", "interface Vlanif99",
            "ip address 10.0.99.1 255.255.255.0",
            "frobnicate widget", "quit"])
        result = approvals.dry_run(approval_id, username="tester")
        self.assertIn("预演基于模拟", result["disclaimer"])
        self.assertEqual(result["status"], "pending")
        verdicts = {ln["command"]: ln["verdict"] for ln in result["lines"]}
        self.assertEqual(verdicts["vlan 99"], "ok")
        self.assertEqual(verdicts["frobnicate widget"], "unknown")
        self.assertEqual(result["summary"]["unknown"], 1)
        self.assertTrue(result["view_validation"]["ok"])
        # 不改审批状态、平台日志留痕
        self.assertEqual(approvals.get_approval(approval_id)["status"],
                         "pending")
        logs = db.query("SELECT * FROM platform_logs"
                        " WHERE summary LIKE '%审批预演%'")
        self.assertEqual(len(logs), 1)

    def test_dry_run_suspicious_syntax_separate_from_view(self):
        approval_id = self._propose(self.hw, [
            "system-view", "interface GigabitEthernet0/0/1",
            "ip address 999.0.0.1 255.255.255.0", "quit"])
        result = approvals.dry_run(approval_id, username="tester")
        self.assertEqual(result["summary"]["suspicious"], 1)
        bad = [ln for ln in result["lines"]
               if ln["verdict"] == "suspicious"][0]
        self.assertIn("IP", bad["reason"])
        # 视图顺序本身没问题，与语法问题分开呈现
        self.assertTrue(result["view_validation"]["ok"])

    def test_dry_run_does_not_mutate_demo_device(self):
        inspection.backup_one(self.hw, KEY, "tester")
        inspection.backup_one(self.hw, KEY, "tester")
        baseline = config_drift.get_baseline(self.hw)
        approval_id = self._propose(self.hw, [
            "system-view", "vlan 123", "quit"])
        approvals.dry_run(approval_id, username="tester")
        after = inspection.backup_one(self.hw, KEY, "tester")
        self.assertFalse(after["drift"]["changed"])
        self.assertEqual(config_drift.get_baseline(self.hw)["config_hash"],
                         baseline["config_hash"])

    def test_dry_run_non_pending_rejected(self):
        approval_id = self._propose(self.hw, ["system-view", "vlan 98",
                                              "quit"])
        approvals.reject(approval_id, username="tester", reason="不用了")
        with self.assertRaises(approvals.ApprovalError) as ctx:
            approvals.dry_run(approval_id, username="tester")
        self.assertEqual(ctx.exception.status, 409)


# ------------------------------------------------------------------ API

class TestApi(V191Base):
    def setUp(self):
        super().setUp()
        self.client = TestClient(app)
        resp = self.client.post("/api/auth/setup", json={
            "username": "admin", "password": "Admin#2026x"})
        if resp.status_code != 200:
            resp = self.client.post("/api/auth/login", json={
                "username": "admin", "password": "Admin#2026x"})
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_alerts_grouped_trends_drift_and_dry_run_api(self):
        inspection.backup_one(self.hw, KEY, "tester")
        inspection.backup_one(self.hw, KEY, "tester")
        grouped = self.client.get("/api/alerts?grouped=1")
        self.assertEqual(grouped.status_code, 200)
        self.assertTrue(grouped.json())
        self.assertIn("main", grouped.json()[0])
        trends = self.client.get("/api/alerts/trends")
        self.assertEqual(trends.status_code, 200)
        self.assertIn("repeat_offenders", trends.json())
        events = self.client.get("/api/config-drift/events")
        self.assertEqual(events.status_code, 200)
        self.assertEqual(len(events.json()), 1)
        event_id = events.json()[0]["id"]
        detail = self.client.get(f"/api/config-drift/events/{event_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("diff_lines", detail.json()["summary"])
        # dry-run API
        result = approvals.submit_command(
            self.hw, command_sequence=["system-view", "vlan 97", "quit"],
            username="admin", role="admin", fernet_key=KEY)
        dry = self.client.post(
            f"/api/approvals/{result['approval_id']}/dry-run", json={})
        self.assertEqual(dry.status_code, 200, dry.text)
        self.assertEqual(dry.json()["summary"]["total"],
                         len(dry.json()["lines"]))
        # 人工标记已处理
        alert_id = alerts.list_alerts()[0]["id"]
        recovered = self.client.post(f"/api/alerts/{alert_id}/recover",
                                     json={})
        self.assertEqual(recovered.status_code, 200)
        status = approvals.device_status(self.hw)["config_drift"]
        self.assertFalse(status["active"])

    def test_ui_hooks_present(self):
        html = (ROOT / "app" / "static" / "index.html").read_text(
            encoding="utf-8")
        for marker in ("dryRunApproval", "预演基于模拟", "配置漂移",
                       "alert-trends", "toggleDriftDiff", "grouped",
                       "标记已处理"):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
