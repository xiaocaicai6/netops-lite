"""子任务B单元测试：告警 / 合规 / 配置下发。
运行：NETOPS_DATA_DIR=$(mktemp -d) python -m unittest tests.test_alerts_compliance_deploy -v
通知发送全部 mock httpx/smtplib，不真发；下发走演示设备 Mock 通道。
"""
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-b-"))

from app import alerts, compliance, crypto, db, deploy, inspection  # noqa: E402
from app.devices.mock_data import MOCK_DEVICES  # noqa: E402
from app.devices.templates import vendor_commands  # noqa: E402
from app.devices.transport import make_transport, reset_mock_state  # noqa: E402

FERNET_KEY = crypto.derive_fernet_key("TestMaster#2026", crypto.new_salt())


def _ensure_backup_one():
    """inspection.backup_one 由子任务A并行开发；若联调时尚未就绪，
    在测试内按契约签名补一个忠实实现（拉配置→落文件→落库→返回 dict），
    仅供本测试文件使用，生产代码始终按契约调用 inspection.backup_one。"""
    if hasattr(inspection, "backup_one"):
        return

    def backup_one(device_id, fernet_key, username, source="manual"):
        device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        if not device:
            raise ValueError(f"设备不存在：id={device_id}")
        password = crypto.decrypt_text(fernet_key, device.get("password_enc", "")) \
            if fernet_key else ""
        transport = make_transport(device, password)
        try:
            config_text = transport.run_command(vendor_commands(device["vendor"])["config"])
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"拉取配置失败：{e}") from e
        finally:
            transport.close()
        folder = db.CONFIG_DIR / str(device_id)
        folder.mkdir(parents=True, exist_ok=True)
        filename = time.strftime("%Y%m%d-%H%M%S") + ".txt"
        counter = 1
        while (folder / filename).exists():
            counter += 1
            filename = time.strftime("%Y%m%d-%H%M%S") + f"-{counter}.txt"
        (folder / filename).write_text(config_text, encoding="utf-8", newline="\n")
        backup_id = db.execute(
            "INSERT INTO config_backups(device_id, device_name, filename, created_at, size, source)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (device_id, device["name"], filename, db.now_iso(),
             len(config_text.encode()), source))
        db.audit(username, "配置备份", f"{device['name']} -> {filename}（{source}）")
        return {"backup_id": backup_id, "filename": filename,
                "device_name": device["name"]}

    inspection.backup_one = backup_one


_ensure_backup_one()

ALERT_DEFAULTS = {
    "alert_notify_enabled": "0",
    "alert_notify_min_level": "crit",
    "alert_silence_start": "",
    "alert_silence_end": "",
    "alert_smtp_host": "",
    "alert_smtp_port": "465",
    "alert_smtp_user": "",
    "alert_smtp_password_enc": "",
    "alert_smtp_from": "",
    "alert_smtp_to": "",
    "alert_smtp_ssl": "1",
    "alert_webhook_type": "wecom",
    "alert_webhook_url": "",
}


class BaseTestCase(unittest.TestCase):
    def setUp(self):
        db.init_db()
        for table in ("compliance_results", "compliance_runs", "compliance_rules",
                      "deploy_results", "deploy_jobs", "alerts",
                      "inspection_results", "inspections", "config_backups",
                      "devices", "audit_logs"):
            db.execute(f"DELETE FROM {table}")
        for key, value in ALERT_DEFAULTS.items():
            db.set_setting(key, value)
        reset_mock_state()
        self.device_ids = {}
        for mock_dev in MOCK_DEVICES:
            device_id = db.execute(
                "INSERT INTO devices(name, vendor, model, ip, port, username,"
                " password_enc, group_name, is_mock, mock_key, remark, created_at)"
                " VALUES (?, ?, ?, ?, 22, 'demo', '', ?, 1, ?, '演示设备', ?)",
                (mock_dev["name"], mock_dev["vendor"], mock_dev["model"],
                 mock_dev["ip"], mock_dev["group_name"], mock_dev["mock_key"],
                 db.now_iso()))
            self.device_ids[mock_dev["mock_key"]] = device_id
        self.huawei = self.device_ids["mock_huawei_core"]
        self.ruijie = self.device_ids["mock_ruijie_agg"]
        self.h3c = self.device_ids["mock_h3c_acc"]

    def pull_config(self, device_id):
        device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
        transport = make_transport(device, "")
        try:
            return transport.run_command(vendor_commands(device["vendor"])["config"])
        finally:
            transport.close()


class FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body if body is not None else {"errcode": 0}
        self.text = str(self._body)

    def json(self):
        return self._body


def fake_httpx_client(captured, exc=None, response=None):
    class FakeClient:
        def __init__(self, trust_env=True, timeout=None):
            captured["trust_env"] = trust_env
            captured["timeout"] = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            if exc:
                raise exc
            return response or FakeResponse()

    return FakeClient


class TestAlerts(BaseTestCase):
    def test_dedup_updates_instead_of_new(self):
        first = alerts.raise_alert("warn", "CPU", "核心 CPU 高", "87%",
                                   device_id=self.huawei, device_name="核心交换机-华为",
                                   source="inspection", dedup_key="k1")
        second = alerts.raise_alert("warn", "CPU", "核心 CPU 高", "89%",
                                    device_id=self.huawei, device_name="核心交换机-华为",
                                    source="inspection", dedup_key="k1")
        self.assertEqual(first, second)
        rows = alerts.list_alerts()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["detail"], "89%")
        # 空 dedup_key 不去重
        alerts.raise_alert("warn", "CPU", "另一条", dedup_key="")
        alerts.raise_alert("warn", "CPU", "另一条", dedup_key="")
        self.assertEqual(len(alerts.list_alerts()), 3)
        # 已恢复后同 key 重新产生新告警
        alerts.recover_alerts(self.huawei, category="CPU")
        third = alerts.raise_alert("warn", "CPU", "核心 CPU 高", "91%",
                                   device_id=self.huawei, dedup_key="k1")
        self.assertNotEqual(third, first)

    def test_ack_ack_all_recover_list_unread(self):
        a1 = alerts.raise_alert("crit", "连通性", "设备不可达", device_id=self.huawei)
        a2 = alerts.raise_alert("warn", "CPU", "CPU 高", device_id=self.huawei)
        alerts.raise_alert("warn", "内存", "内存高", device_id=self.ruijie)
        self.assertEqual(alerts.unread_count(), 3)
        self.assertTrue(alerts.ack_alert(a1, "admin"))
        self.assertFalse(alerts.ack_alert(a1, "admin"))  # 重复确认无变化
        self.assertEqual(alerts.unread_count(), 2)
        self.assertEqual(len(alerts.list_alerts(status="acked")), 1)
        self.assertEqual(len(alerts.list_alerts(level="warn")), 2)
        self.assertEqual(alerts.recover_alerts(self.huawei, category="CPU"), 1)
        self.assertEqual(alerts.list_alerts(status="recovered")[0]["id"], a2)
        self.assertEqual(alerts.ack_all("admin"), 1)
        self.assertEqual(alerts.unread_count(), 0)

    def test_in_silence_cross_midnight_and_normal(self):
        db.set_setting("alert_silence_start", "23:00")
        db.set_setting("alert_silence_end", "07:00")
        self.assertTrue(alerts.in_silence(datetime(2026, 12, 18, 23, 30)))
        self.assertTrue(alerts.in_silence(datetime(2026, 12, 18, 6, 59)))
        self.assertTrue(alerts.in_silence(datetime(2026, 12, 18, 23, 0)))
        self.assertFalse(alerts.in_silence(datetime(2026, 12, 18, 7, 0)))
        self.assertFalse(alerts.in_silence(datetime(2026, 12, 18, 12, 0)))
        db.set_setting("alert_silence_start", "12:00")
        db.set_setting("alert_silence_end", "13:00")
        self.assertTrue(alerts.in_silence("12:30"))
        self.assertFalse(alerts.in_silence("13:00"))
        db.set_setting("alert_silence_start", "")
        db.set_setting("alert_silence_end", "")
        self.assertFalse(alerts.in_silence(datetime(2026, 12, 18, 12, 30)))

    def test_raise_from_inspection_with_unreachable(self):
        inspection_id = db.execute(
            "INSERT INTO inspections(started_at, finished_at, status, summary_json)"
            " VALUES (?, ?, 'done', '{}')", (db.now_iso(), db.now_iso()))
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id, device_name,"
            " status, anomalies_json) VALUES (?, ?, '核心交换机-华为', 'ok', ?)",
            (inspection_id, self.huawei, db.dumps([
                {"level": "warn", "category": "CPU", "message": "CPU 使用率 87%"},
                {"level": "crit", "category": "接口错包", "message": "GE0/0/1 错包严重"},
            ])))
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id, device_name,"
            " status, anomalies_json) VALUES (?, ?, '接入交换机-华三', 'unreachable', ?)",
            (inspection_id, self.h3c, db.dumps([
                {"level": "crit", "category": "连通性", "message": "设备不可达或登录失败"},
            ])))
        self.assertEqual(alerts.raise_from_inspection(inspection_id), 3)
        rows = alerts.list_alerts()
        self.assertEqual(len(rows), 3)
        unreachable = [r for r in rows if r["category"] == "连通性"]
        self.assertEqual(len(unreachable), 1)
        self.assertEqual(unreachable[0]["level"], "crit")
        self.assertIn("不可达", unreachable[0]["title"])
        # 重复处理同一巡检靠 dedup_key 不产生新告警
        self.assertEqual(alerts.raise_from_inspection(inspection_id), 3)
        self.assertEqual(len(alerts.list_alerts()), 3)
        self.assertEqual(alerts.raise_from_inspection(99999), 0)


class TestNotifications(BaseTestCase):
    def test_webhook_payload_formats(self):
        text = "【NetOps 告警 · 严重】核心不可达\n时间：2026-12-18 10:00:00\n详情：ping 不通"
        wecom = alerts.build_webhook_payload("wecom", "核心不可达", text, level="crit")
        self.assertEqual(wecom["msgtype"], "markdown")
        self.assertIn("### ", wecom["markdown"]["content"])
        self.assertIn("核心不可达", wecom["markdown"]["content"])
        self.assertIn("> 详情：ping 不通", wecom["markdown"]["content"])

        ding = alerts.build_webhook_payload("dingtalk", "核心不可达", text)
        self.assertEqual(ding, {"msgtype": "text", "text": {"content": text}})

        feishu = alerts.build_webhook_payload("feishu", "核心不可达", text)
        self.assertEqual(feishu, {"msg_type": "text", "content": {"text": text}})

        generic = alerts.build_webhook_payload(
            "generic", "核心不可达", text, level="crit", category="连通性",
            device_name="核心交换机-华为", detail="ping 不通", source="inspection")
        self.assertEqual(generic["title"], "核心不可达")
        self.assertEqual(generic["level"], "crit")
        self.assertEqual(generic["device_name"], "核心交换机-华为")
        self.assertEqual(generic["text"], text)

    def _enable_webhook(self, wtype="dingtalk", url="https://example.com/hook",
                        min_level="warn"):
        db.set_setting("alert_notify_enabled", "1")
        db.set_setting("alert_notify_min_level", min_level)
        db.set_setting("alert_webhook_type", wtype)
        db.set_setting("alert_webhook_url", url)

    def test_webhook_sent_on_alert_and_local_no_proxy(self):
        self._enable_webhook()
        captured = {}
        with mock.patch.object(alerts.httpx, "Client", fake_httpx_client(captured)):
            alerts.raise_alert("crit", "连通性", "核心不可达", "ping 不通",
                               device_name="核心交换机-华为", dedup_key="n1")
        self.assertEqual(captured["url"], "https://example.com/hook")
        self.assertTrue(captured["trust_env"])  # 公网地址走系统代理设置
        self.assertEqual(captured["json"]["msgtype"], "text")
        self.assertIn("核心不可达", captured["json"]["text"]["content"])

        # 内网 Webhook 地址不走代理
        self._enable_webhook(url="http://10.0.0.5:8080/hook")
        captured2 = {}
        with mock.patch.object(alerts.httpx, "Client", fake_httpx_client(captured2)):
            alerts.raise_alert("crit", "连通性", "汇聚不可达", dedup_key="n2")
        self.assertFalse(captured2["trust_env"])

    def test_notify_suppressed_by_min_level_and_silence(self):
        self._enable_webhook(min_level="crit")
        captured = {}
        with mock.patch.object(alerts.httpx, "Client", fake_httpx_client(captured)):
            alerts.raise_alert("warn", "CPU", "CPU 高", dedup_key="s1")
        self.assertNotIn("url", captured)  # warn 未达 crit 门槛不通知

        now = datetime.now()
        db.set_setting("alert_silence_start", (now - timedelta(hours=2)).strftime("%H:%M"))
        db.set_setting("alert_silence_end", (now + timedelta(hours=2)).strftime("%H:%M"))
        captured2 = {}
        with mock.patch.object(alerts.httpx, "Client", fake_httpx_client(captured2)):
            alerts.raise_alert("crit", "连通性", "核心不可达", dedup_key="s2")
        self.assertNotIn("url", captured2)  # 静默时段不通知
        self.assertEqual(alerts.unread_count(), 2)  # 告警本身照常落库

    def test_webhook_failure_does_not_raise_and_audits(self):
        self._enable_webhook()
        captured = {}
        with mock.patch.object(alerts.httpx, "Client",
                               fake_httpx_client(captured, exc=RuntimeError("连接被拒"))):
            alert_id = alerts.raise_alert("crit", "连通性", "核心不可达", dedup_key="f1")
        self.assertGreater(alert_id, 0)
        audits = db.query("SELECT * FROM audit_logs WHERE action='告警通知失败'")
        self.assertEqual(len(audits), 1)
        self.assertIn("连接被拒", audits[0]["detail"])

    def _enable_email(self):
        db.set_setting("alert_notify_enabled", "1")
        db.set_setting("alert_notify_min_level", "crit")
        db.set_setting("alert_smtp_host", "smtp.example.com")
        db.set_setting("alert_smtp_port", "465")
        db.set_setting("alert_smtp_user", "netops@example.com")
        db.set_setting("alert_smtp_password_enc",
                       crypto.encrypt_text(FERNET_KEY, "smtp-secret"))
        db.set_setting("alert_smtp_from", "netops@example.com")
        db.set_setting("alert_smtp_to", "admin@example.com")
        db.set_setting("alert_smtp_ssl", "1")

    def test_email_sent_with_decrypted_password(self):
        self._enable_email()
        with mock.patch.object(alerts.smtplib, "SMTP_SSL") as smtp_ssl:
            alerts.raise_alert("crit", "连通性", "核心不可达", "ping 不通",
                               dedup_key="e1", fernet_key=FERNET_KEY)
        smtp_ssl.assert_called_once_with("smtp.example.com", 465, timeout=15)
        server = smtp_ssl.return_value
        server.login.assert_called_once_with("netops@example.com", "smtp-secret")
        server.send_message.assert_called_once()
        msg = server.send_message.call_args[0][0]
        self.assertIn("核心不可达", msg["Subject"])
        self.assertEqual(msg["To"], "admin@example.com")

    def test_email_skipped_without_fernet_key(self):
        self._enable_email()
        with mock.patch.object(alerts.smtplib, "SMTP_SSL") as smtp_ssl:
            alert_id = alerts.raise_alert("crit", "连通性", "核心不可达",
                                          dedup_key="e2")  # 无 fernet_key
        self.assertGreater(alert_id, 0)
        smtp_ssl.assert_not_called()
        audits = db.query("SELECT * FROM audit_logs WHERE action='告警通知失败'")
        self.assertTrue(any("无可用密钥" in a["detail"] for a in audits))

    def test_send_test_notification(self):
        result = alerts.send_test_notification(FERNET_KEY)
        self.assertFalse(result["ok"])
        self.assertIn("尚未配置", result["message"])

        self._enable_webhook(wtype="wecom", url="https://qyapi.weixin.qq.com/hook")
        self._enable_email()
        captured = {}
        with mock.patch.object(alerts.httpx, "Client", fake_httpx_client(captured)), \
                mock.patch.object(alerts.smtplib, "SMTP_SSL"):
            result = alerts.send_test_notification(FERNET_KEY)
        self.assertTrue(result["ok"], result)
        self.assertIn("邮件发送成功", result["message"])
        self.assertIn("Webhook 发送成功", result["message"])
        self.assertEqual(captured["json"]["msgtype"], "markdown")


class TestCompliance(BaseTestCase):
    def test_seed_rules_idempotent_and_preserves_user_edit(self):
        compliance.seed_rules()
        rules = compliance.list_rules()
        self.assertGreaterEqual(len(rules), 8)
        keys = {r["rule_key"] for r in rules}
        self.assertTrue({"no_telnet", "ssh_enabled", "ntp_configured", "log_server",
                         "no_default_snmp", "aaa_enabled", "no_http",
                         "login_timeout"} <= keys)
        db.execute("UPDATE compliance_rules SET name='用户改过的名字'"
                   " WHERE rule_key='no_telnet'")
        compliance.seed_rules()
        rules = compliance.list_rules()
        self.assertEqual(len(rules), 8)
        renamed = [r for r in rules if r["rule_key"] == "no_telnet"][0]
        self.assertEqual(renamed["name"], "用户改过的名字")

    def test_demo_device_noncompliant_detected(self):
        result = compliance.run_compliance([self.huawei], FERNET_KEY, "admin")
        self.assertLess(result["score"], 100)  # 演示配置预置不合规，非满分
        run = compliance.get_run(result["run_id"])
        self.assertIsNotNone(run)
        by_key = {r["rule_key"]: r for r in run["results"]}
        self.assertEqual(len(by_key), 8)
        # 预置不合规：无 NTP、无日志服务器、无登录超时
        for key in ("ntp_configured", "log_server", "login_timeout"):
            self.assertEqual(by_key[key]["passed"], 0, key)
            self.assertIn("未找到", by_key[key]["evidence"])
        # 已合规：禁 Telnet、启用 SSH、AAA、无默认团体字、关 HTTP
        for key in ("no_telnet", "ssh_enabled", "aaa_enabled",
                    "no_default_snmp", "no_http"):
            self.assertEqual(by_key[key]["passed"], 1, key)
            self.assertTrue(by_key[key]["evidence"])

    def test_all_demo_devices_score_below_full(self):
        result = compliance.run_compliance(None, FERNET_KEY, "admin")
        self.assertEqual(result["summary"]["device_count"], 3)
        self.assertLess(result["score"], 100)
        self.assertGreater(result["summary"]["failed"], 0)
        for dev in result["summary"]["devices"]:
            self.assertLess(dev["score"], 100, dev)

    def _write_backup(self, device_id, device_name, text):
        folder = db.CONFIG_DIR / str(device_id)
        folder.mkdir(parents=True, exist_ok=True)
        filename = f"test-{int(time.time() * 1000)}.txt"
        (folder / filename).write_text(text, encoding="utf-8", newline="\n")
        return db.execute(
            "INSERT INTO config_backups(device_id, device_name, filename,"
            " created_at, size, source) VALUES (?, ?, ?, ?, ?, 'manual')",
            (device_id, device_name, filename, db.now_iso(), len(text.encode())))

    def test_backup_source_high_violations_raise_alerts(self):
        bad = ("sysname BAD-HW\n#\nuser-interface vty 0 4\n"
               " protocol inbound telnet\n#\n"
               "snmp-agent community read public\n"
               "http server enable\n#\nreturn\n")
        self._write_backup(self.huawei, "核心交换机-华为", bad)
        result = compliance.run_compliance([self.huawei], FERNET_KEY, "admin",
                                           source="backup")
        self.assertLess(result["score"], 100)
        self.assertGreaterEqual(result["summary"]["high_failed"], 3)
        comp_alerts = [a for a in alerts.list_alerts() if a["source"] == "compliance"]
        self.assertGreaterEqual(len(comp_alerts), 3)
        self.assertTrue(all(a["level"] == "crit" for a in comp_alerts))

    def test_fully_compliant_backup_scores_100(self):
        good = ("sysname GOOD-HW\n#\n"
                "ntp-service unicast-server 10.0.0.254\n"
                "info-center loghost 10.0.0.100\n#\n"
                "user-interface vty 0 4\n"
                " authentication-mode aaa\n"
                " protocol inbound ssh\n"
                " idle-timeout 5 0\n#\nreturn\n")
        self._write_backup(self.huawei, "核心交换机-华为", good)
        result = compliance.run_compliance([self.huawei], FERNET_KEY, "admin",
                                           source="backup")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["summary"]["failed"], 0)

    def test_negated_lines_not_misjudged(self):
        # undo 关闭写法不应被判为启用 Telnet/HTTP
        text = ("sysname X\nundo telnet server enable\nundo http server enable\n"
                "ssh server enable\nreturn\n")
        self._write_backup(self.h3c, "接入交换机-华三", text)
        result = compliance.run_compliance([self.h3c], FERNET_KEY, "admin",
                                           source="backup")
        by_key = {r["rule_key"]: r
                  for r in compliance.get_run(result["run_id"])["results"]}
        self.assertEqual(by_key["no_telnet"]["passed"], 1)
        self.assertEqual(by_key["no_http"]["passed"], 1)
        self.assertEqual(by_key["ssh_enabled"]["passed"], 1)

    def test_get_run_missing_and_no_device(self):
        self.assertIsNone(compliance.get_run(99999))
        with self.assertRaises(ValueError):
            compliance.run_compliance([99999], FERNET_KEY, "admin")


class TestDeployValidate(BaseTestCase):
    def test_dangerous_commands_blocked(self):
        # v1.7：仅灾难级硬拦截；reload 等高风险只警告、下发确认时决定
        for cmd in ("format flash:", "erase startup-config",
                    "delete startup-config", "delete flash:/vrpcfg.zip",
                    "reset saved-configuration", "write erase",
                    "factory-reset"):
            result = deploy.validate_config(cmd)
            self.assertFalse(result["ok"], cmd)
            self.assertTrue(result["errors"], cmd)
        for cmd in ("reload", "reboot", "vlan 10\nreload",
                    "ntp server 1.1.1.1; reboot"):
            result = deploy.validate_config(cmd)
            self.assertTrue(result["ok"], cmd)
            self.assertTrue(any("高风险" in w for w in result["warnings"]), cmd)

    def test_normal_config_ok_and_lines_cleaned(self):
        result = deploy.validate_config(
            "# 配置 NTP\n\nntp-service unicast-server 10.0.0.254\n"
            "! 注释行\ninfo-center loghost 10.0.0.100\n")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["lines"],
                         ["ntp-service unicast-server 10.0.0.254",
                          "info-center loghost 10.0.0.100"])

    def test_empty_and_warnings(self):
        self.assertFalse(deploy.validate_config("")["ok"])
        self.assertFalse(deploy.validate_config("# 只有注释\n\n")["ok"])
        result = deploy.validate_config(
            "interface GigabitEthernet0/0/1\n shutdown\n")
        self.assertTrue(result["ok"])
        self.assertTrue(any("shutdown" in w for w in result["warnings"]))
        # description 描述文字含危险词不拦截
        self.assertTrue(deploy.validate_config(
            "interface GigabitEthernet0/0/1\n description TO-RELOAD-LINK\n")["ok"])

    def test_create_job_validation(self):
        with self.assertRaises(ValueError):
            deploy.create_job("危险任务", "format flash:", [self.huawei], "admin")
        with self.assertRaises(ValueError):
            deploy.create_job("无设备", "ntp-service unicast-server 10.0.0.254",
                              [], "admin")
        with self.assertRaises(ValueError):
            deploy.create_job("设备不存在", "ntp-service unicast-server 10.0.0.254",
                              [99999], "admin")
        created = deploy.create_job("配 NTP", "ntp-service unicast-server 10.0.0.254",
                                    [self.huawei], "admin")
        self.assertGreater(created["job_id"], 0)
        self.assertTrue(created["validation"]["ok"])
        job = deploy.get_job(created["job_id"])
        self.assertEqual(job["status"], "draft")
        self.assertEqual(len(job["results"]), 1)
        self.assertIsNone(deploy.get_job(99999))


class TestDeployFlow(BaseTestCase):
    def test_deploy_verify_rollback_demo_device(self):
        config = "# 配置 NTP 时间同步\nntp-service unicast-server 10.0.0.254\n"
        created = deploy.create_job("核心配 NTP", config, [self.huawei], "admin")
        job_id = created["job_id"]

        executed = deploy.execute_job(job_id, FERNET_KEY, "admin")
        self.assertEqual(executed["status"], "done", executed)
        result = executed["results"][0]
        self.assertEqual(result["status"], "success")
        self.assertIsNotNone(result["pre_backup_id"])
        # 校验 diff 含新增行
        self.assertIn("+ntp-service unicast-server 10.0.0.254",
                      result["verify_diff"])
        self.assertIn("1/1", result["verify_diff"])
        # 设备当前配置确实多了 NTP 行
        self.assertIn("ntp-service unicast-server 10.0.0.254",
                      self.pull_config(self.huawei))
        # pre-backup 来源为 deploy
        backup = db.query_one("SELECT * FROM config_backups WHERE id=?",
                              (result["pre_backup_id"],))
        self.assertEqual(backup["source"], "deploy")
        # 已完成任务不可重复下发
        with self.assertRaises(ValueError):
            deploy.execute_job(job_id, FERNET_KEY, "admin")

        rolled = deploy.rollback_job(job_id, FERNET_KEY, "admin")
        self.assertEqual(rolled["status"], "rolled_back", rolled)
        self.assertEqual(rolled["results"][0]["status"], "rolled_back")
        self.assertIn("回滚校验", rolled["results"][0]["verify_diff"])
        # 回滚后配置恢复：NTP 行消失
        self.assertNotIn("ntp-service unicast-server 10.0.0.254",
                         self.pull_config(self.huawei))
        self.assertEqual(deploy.get_job(job_id)["status"], "rolled_back")

    def test_single_device_failure_does_not_interrupt_others(self):
        created = deploy.create_job(
            "两台配 NTP", "ntp-service unicast-server 10.0.0.254",
            [self.huawei, self.ruijie], "admin")
        original = inspection.backup_one

        def flaky_backup(device_id, fernet_key, username, source="manual"):
            if device_id == self.ruijie:
                raise ValueError("模拟备份失败：设备无响应")
            return original(device_id, fernet_key, username, source=source)

        with mock.patch.object(inspection, "backup_one", flaky_backup):
            executed = deploy.execute_job(created["job_id"], FERNET_KEY, "admin")
        self.assertEqual(executed["status"], "partial", executed)
        by_device = {r["device_id"]: r for r in executed["results"]}
        self.assertEqual(by_device[self.huawei]["status"], "success")
        self.assertEqual(by_device[self.ruijie]["status"], "failed")
        self.assertIn("模拟备份失败", by_device[self.ruijie]["error"])

    def test_rollback_without_backup_point_fails_gracefully(self):
        created = deploy.create_job(
            "未执行任务", "ntp-service unicast-server 10.0.0.254",
            [self.huawei], "admin")
        rolled = deploy.rollback_job(created["job_id"], FERNET_KEY, "admin")
        self.assertEqual(rolled["status"], "failed")
        self.assertIn("无回滚点", rolled["results"][0]["error"])
        with self.assertRaises(ValueError):
            deploy.rollback_job(99999, FERNET_KEY, "admin")
        with self.assertRaises(ValueError):
            deploy.execute_job(99999, FERNET_KEY, "admin")


class TestDraftConfig(BaseTestCase):
    def test_no_llm_graceful_degrade(self):
        with mock.patch.object(deploy.llm, "check_available",
                               return_value=(False, "Ollama 未启动")):
            result = deploy.draft_config("给核心交换机配 NTP", "huawei", FERNET_KEY)
        self.assertFalse(result["ok"])
        self.assertEqual(result["draft"], "")
        self.assertIn("大模型不可用", result["message"])

    def test_draft_generated_not_deployed(self):
        reply = {"content": "```\nntp-service unicast-server 10.0.0.254\n```",
                 "tool_calls": []}
        with mock.patch.object(deploy.llm, "check_available",
                               return_value=(True, "可用")), \
                mock.patch.object(deploy.llm, "chat_completion", return_value=reply):
            result = deploy.draft_config("配 NTP", "huawei", FERNET_KEY)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["draft"], "ntp-service unicast-server 10.0.0.254")
        self.assertIn("未下发", result["message"])
        # 只生成草案：不建任务、不动设备配置
        self.assertEqual(db.query("SELECT * FROM deploy_jobs"), [])
        self.assertNotIn("ntp-service", self.pull_config(self.huawei))

    def test_dangerous_draft_blocked(self):
        reply = {"content": "format flash:\nntp-service unicast-server 10.0.0.254",
                 "tool_calls": []}
        with mock.patch.object(deploy.llm, "check_available",
                               return_value=(True, "可用")), \
                mock.patch.object(deploy.llm, "chat_completion", return_value=reply):
            result = deploy.draft_config("配 NTP 并重启", "huawei", FERNET_KEY)
        self.assertFalse(result["ok"])
        self.assertIn("灾难级", result["message"])

    def test_empty_requirement(self):
        result = deploy.draft_config("  ", "huawei", FERNET_KEY)
        self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
