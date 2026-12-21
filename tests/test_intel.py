"""单元测试：故障剧本 / 知识库 / 报表 / 性能监控（子任务 C）。

演示设备预置故障必须被对应剧本检出：
- 华三 DHCP 未启用、MAC 漂移、GE1/0/48 收光 -29.5 dBm
- 锐捷 STP 拓扑变化 128 次、日志接口 flap
- 华为 GE0/0/3 收光 -27.9 dBm、CPU 87%、默认路由存在（ok）
运行：python -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-"))

from app import crypto, db, kb, monitor, playbooks, reports  # noqa: E402
from app.devices.mock_data import MOCK_DEVICES  # noqa: E402
from app.devices.transport import reset_mock_state  # noqa: E402

FERNET_KEY = crypto.derive_fernet_key("test-master-password", crypto.new_salt())
DEVICE_IDS = {}
_CLEANUP = {"report_ids": [], "traffic_after_id": 0, "alert_after_id": 0}


def setUpModule():
    db.init_db()
    reset_mock_state()
    for mock in MOCK_DEVICES:
        row = db.query_one("SELECT id FROM devices WHERE mock_key=?", (mock["mock_key"],))
        if row is None:
            device_id = db.execute(
                "INSERT INTO devices(name, vendor, model, ip, port, username,"
                " password_enc, group_name, is_mock, mock_key, remark, created_at)"
                " VALUES (?, ?, ?, ?, 22, 'demo', '', ?, 1, ?, '演示设备（模拟数据）', ?)",
                (mock["name"], mock["vendor"], mock["model"], mock["ip"],
                 mock["group_name"], mock["mock_key"], db.now_iso()),
            )
        else:
            device_id = row["id"]
        DEVICE_IDS[mock["mock_key"]] = device_id
    row = db.query_one("SELECT COALESCE(MAX(id), 0) AS n FROM traffic_samples")
    _CLEANUP["traffic_after_id"] = row["n"]
    row = db.query_one("SELECT COALESCE(MAX(id), 0) AS n FROM alerts")
    _CLEANUP["alert_after_id"] = row["n"]


def tearDownModule():
    # 清理本文件产生的报表/流量样本/光功率告警，避免污染其他测试文件
    for report_id in _CLEANUP["report_ids"]:
        db.execute("DELETE FROM reports WHERE id=?", (report_id,))
    db.execute("DELETE FROM traffic_samples WHERE id>?",
               (_CLEANUP["traffic_after_id"],))
    db.execute("DELETE FROM alerts WHERE id>? AND source='optical'",
               (_CLEANUP["alert_after_id"],))


def _verdicts(result):
    return [s["verdict"] for s in result["steps"]]


class TestPlaybooks(unittest.TestCase):
    def test_list_playbooks(self):
        items = playbooks.list_playbooks()
        keys = {p["key"] for p in items}
        self.assertTrue(
            {"iface_flap", "loop", "dhcp_fail", "route_fail",
             "optical_low", "cpu_high"} <= keys)
        for item in items:
            self.assertTrue(item["name"])
            self.assertTrue(item["description"])
            for param in item["params"]:
                self.assertIn("name", param)
                self.assertIn("label", param)
                self.assertIn("required", param)
                self.assertIn("placeholder", param)

    def test_iface_flap_ruijie_log(self):
        result = playbooks.run_playbook(
            "iface_flap", DEVICE_IDS["mock_ruijie_agg"], FERNET_KEY, "tester")
        self.assertEqual(result["device_name"], "汇聚交换机-锐捷")
        self.assertIn(result["steps"][0]["verdict"], ("warn", "crit"))
        self.assertIn("GigabitEthernet1/0/9", result["steps"][0]["finding"])
        self.assertTrue(result["conclusion"])
        self.assertTrue(result["advice"])
        for step in result["steps"]:
            self.assertTrue(step["command"])
            self.assertTrue(step["output"])
            self.assertIn(step["verdict"], ("ok", "warn", "crit", "info"))

    def test_loop_ruijie_stp_and_h3c_mac_drift(self):
        result = playbooks.run_playbook(
            "loop", DEVICE_IDS["mock_ruijie_agg"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][0]["verdict"], "crit")
        self.assertIn("128", result["steps"][0]["finding"])

        result = playbooks.run_playbook(
            "loop", DEVICE_IDS["mock_h3c_acc"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][1]["verdict"], "crit")
        self.assertIn("00e0-4c68-9a10", result["steps"][1]["finding"])
        self.assertIn("环路", result["conclusion"])

    def test_dhcp_fail_h3c_disabled(self):
        result = playbooks.run_playbook(
            "dhcp_fail", DEVICE_IDS["mock_h3c_acc"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][0]["verdict"], "crit")
        self.assertIn("未启用", result["steps"][0]["finding"])

        healthy = playbooks.run_playbook(
            "dhcp_fail", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester")
        self.assertEqual(healthy["steps"][0]["verdict"], "ok")
        self.assertNotIn("crit", _verdicts(healthy))

    def test_route_fail_huawei_default_route_ok(self):
        result = playbooks.run_playbook(
            "route_fail", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][0]["verdict"], "ok")
        self.assertIn("默认路由存在", result["steps"][0]["finding"])
        self.assertNotIn("crit", _verdicts(result))
        self.assertNotIn("warn", _verdicts(result))
        # ping 步骤应真实执行且判定正常
        ping_steps = [s for s in result["steps"] if s["command"].startswith("ping ")]
        self.assertEqual(len(ping_steps), 1)
        self.assertEqual(ping_steps[0]["verdict"], "ok")

        with_target = playbooks.run_playbook(
            "route_fail", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester",
            params={"target_ip": "10.1.0.5"})
        self.assertEqual(with_target["steps"][0]["verdict"], "ok")
        self.assertIn("10.1.0.0/16", with_target["steps"][0]["finding"])

    def test_optical_low_huawei_warn_h3c_crit(self):
        result = playbooks.run_playbook(
            "optical_low", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][0]["verdict"], "warn")
        self.assertIn("GE0/0/3", result["steps"][0]["finding"])
        self.assertIn("-27.9", result["steps"][0]["finding"])

        result = playbooks.run_playbook(
            "optical_low", DEVICE_IDS["mock_h3c_acc"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][0]["verdict"], "crit")
        self.assertIn("GE1/0/48", result["steps"][0]["finding"])
        self.assertIn("-29.5", result["steps"][0]["finding"])

        healthy = playbooks.run_playbook(
            "optical_low", DEVICE_IDS["mock_ruijie_agg"], FERNET_KEY, "tester")
        self.assertEqual(healthy["steps"][0]["verdict"], "ok")

    def test_cpu_high_huawei_warn(self):
        result = playbooks.run_playbook(
            "cpu_high", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester")
        self.assertEqual(result["steps"][0]["verdict"], "warn")
        self.assertIn("87", result["steps"][0]["finding"])

        healthy = playbooks.run_playbook(
            "cpu_high", DEVICE_IDS["mock_ruijie_agg"], FERNET_KEY, "tester")
        self.assertEqual(healthy["steps"][0]["verdict"], "ok")

    def test_param_injection_blocked(self):
        with self.assertRaises(ValueError):
            playbooks.run_playbook(
                "route_fail", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester",
                params={"target_ip": "10.0.0.1; reboot"})
        with self.assertRaises(ValueError):
            playbooks.run_playbook(
                "iface_flap", DEVICE_IDS["mock_ruijie_agg"], FERNET_KEY, "tester",
                params={"interface": "GE1/0/9 | redirect tftp://1.2.3.4/x"})
        with self.assertRaises(ValueError):
            playbooks.run_playbook(
                "route_fail", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester",
                params={"target_ip": "not-an-ip"})

    def test_unknown_playbook_and_device(self):
        with self.assertRaises(ValueError):
            playbooks.run_playbook(
                "no_such", DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester")
        with self.assertRaises(ValueError):
            playbooks.run_playbook("loop", 999999, FERNET_KEY, "tester")


class TestKnowledgeBase(unittest.TestCase):
    def test_ingest_txt_search_and_delete(self):
        marker = uuid.uuid4().hex[:8]
        phrase = f"紫金山光纤熔接规范{marker}"
        paragraph = (
            f"{phrase}：熔接前须清洁光纤端面，熔接损耗应小于 0.05dB，"
            "热缩管加热完成后放入盘纤盒固定，弯曲半径不小于 30mm。"
            "验收时用 OTDR 复测全程衰减，收光功率应高于 -24dBm 警告阈值。"
        )
        content = "\n\n".join([paragraph] * 12) + "\n\n" + (
            "交换机日常巡检包括 CPU、内存、接口错包与光功率检查，"
            "异常应及时记录并处理。" * 20)
        name = f"光纤熔接规范-{marker}.txt"
        result = kb.ingest(name, content.encode("utf-8"), FERNET_KEY)
        self.assertEqual(result["name"], name)
        self.assertGreaterEqual(result["chunk_count"], 2)
        self.assertIn(result["embed_status"], ("embedded", "bm25"))

        docs = kb.list_docs()
        self.assertTrue(any(d["id"] == result["doc_id"] for d in docs))

        hits = kb.search(phrase, top_k=5, fernet_key=FERNET_KEY)
        self.assertTrue(hits, "知识库检索应命中刚导入的文档")
        self.assertEqual(hits[0]["doc_name"], name)
        self.assertIn(phrase, hits[0]["content"])
        self.assertGreater(hits[0]["score"], 0)

        deleted = kb.delete_doc(result["doc_id"])
        self.assertTrue(deleted["ok"])
        self.assertFalse(any(d["id"] == result["doc_id"] for d in kb.list_docs()))
        hits = kb.search(phrase, top_k=5, fernet_key=FERNET_KEY)
        self.assertFalse(any(h["doc_name"] == name for h in hits))

    def test_ingest_md_and_reject_bad_files(self):
        marker = uuid.uuid4().hex[:8]
        md = f"# 应急预案{marker}\n\n核心交换机故障时先切换备用链路，再定位故障端口。\n"
        result = kb.ingest(f"应急预案-{marker}.md", md.encode("utf-8"), FERNET_KEY)
        try:
            hits = kb.search(f"应急预案{marker}", fernet_key=FERNET_KEY)
            self.assertTrue(any(h["doc_name"] == f"应急预案-{marker}.md" for h in hits))
        finally:
            kb.delete_doc(result["doc_id"])

        with self.assertRaises(ValueError):
            kb.ingest("恶意程序.exe", b"MZ....", FERNET_KEY)
        with self.assertRaises(ValueError):
            kb.ingest("空文件.txt", b"", FERNET_KEY)
        with self.assertRaises(ValueError):
            kb.delete_doc(999999)

    def test_chunking_and_tokenize(self):
        chunks = kb._chunk_text("甲" * 2000)
        self.assertGreaterEqual(len(chunks), 3)
        self.assertTrue(all(len(c) <= 800 for c in chunks))
        tokens = kb._tokenize("光纤熔接规范 optical fiber")
        self.assertIn("光纤", tokens)
        self.assertIn("熔接", tokens)
        self.assertIn("optical", tokens)


class TestReports(unittest.TestCase):
    def test_generate_weekly_report(self):
        result = reports.generate_report("weekly", "tester")
        _CLEANUP["report_ids"].append(result["report_id"])
        self.assertEqual(result["kind"], "weekly")
        summary = result["summary"]
        for key in ("inspection_count", "anomaly_count", "crit_count",
                    "offline_count", "alert_count", "deploy_count",
                    "compliance_latest_score", "backup_count", "device_count"):
            self.assertIn(key, summary)
        self.assertGreaterEqual(summary["device_count"], 3)

        report = reports.get_report(result["report_id"])
        self.assertIsNotNone(report)
        content = report["content_md"]
        for section in ("# 网络运维周报", "## 概览", "巡检次数", "巡检异常",
                        "## 设备在线情况", "## 告警", "## 变更统计",
                        "## 合规得分趋势", "## 配置备份", "## 建议"):
            self.assertIn(section, content)
        self.assertIn(result["period_start"], content)

        listed = reports.list_reports()
        self.assertTrue(any(r["id"] == result["report_id"] for r in listed))

        md = reports.export_report(result["report_id"], "md")
        self.assertEqual(md, content)
        html_text = reports.export_report(result["report_id"], "html")
        self.assertIn("<h1>网络运维周报</h1>", html_text)
        self.assertIn("<table>", html_text)
        self.assertIn('charset="utf-8"', html_text)

    def test_generate_monthly_and_invalid(self):
        result = reports.generate_report("monthly", "tester")
        _CLEANUP["report_ids"].append(result["report_id"])
        self.assertEqual(result["kind"], "monthly")
        self.assertIn("月报", reports.get_report(result["report_id"])["content_md"])

        with self.assertRaises(ValueError):
            reports.generate_report("daily", "tester")
        with self.assertRaises(ValueError):
            reports.export_report(result["report_id"], "pdf")
        with self.assertRaises(ValueError):
            reports.export_report(999999, "md")
        self.assertIsNone(reports.get_report(999999))

    def test_html_export_escapes_script(self):
        html_text = reports._md_to_html("# 标题<script>alert(1)</script>\n\n正文<b>加粗</b>")
        self.assertNotIn("<script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)
        self.assertNotIn("<b>加粗</b>", html_text)


class TestMonitor(unittest.TestCase):
    def test_collect_traffic_demo_profile_rates(self):
        result = monitor.collect_traffic(
            list(DEVICE_IDS.values()), FERNET_KEY, "tester", interval_sec=0)
        self.assertTrue(result["samples"])
        self.assertIn("CLI", result["note"])
        # v1.8 双通道：演示设备走 CLI，note 与 channels 标注通道
        self.assertIn("SNMP 0 台 / CLI", result["note"])
        self.assertTrue(all(c["via"] == "cli" for c in result["channels"]))
        self.assertIn("演示", result["note"])
        self.assertLessEqual(len(result["top"]), 10)
        totals = [s["in_bps"] + s["out_bps"] for s in result["top"]]
        self.assertEqual(totals, sorted(totals, reverse=True))

        # 华为 XGE0/0/1 画像入向 76 MB/s -> 608 Mbps，量级必须吻合
        xge = next(s for s in result["samples"]
                   if s["device_name"] == "核心交换机-华为"
                   and s["interface"] == "XGE0/0/1")
        self.assertAlmostEqual(xge["in_bps"], 76_000_000 * 8, delta=1)
        self.assertAlmostEqual(xge["out_bps"], 72_000_000 * 8, delta=1)
        # 华三 GE1/0/12 错包计数应带出
        acc = next(s for s in result["samples"] if s["interface"] == "GE1/0/12")
        self.assertEqual(acc["in_errors"], 15234)

        top = monitor.traffic_top(hours=24, limit=5)
        self.assertTrue(top)
        self.assertLessEqual(len(top), 5)
        self.assertGreater(top[0]["total_bps"], 0)

    def test_collect_traffic_two_sample_diff(self):
        result = monitor.collect_traffic(
            [DEVICE_IDS["mock_huawei_core"]], FERNET_KEY, "tester", interval_sec=1)
        xge = next(s for s in result["samples"] if s["interface"] == "XGE0/0/1")
        # 两次采样差值法算出的速率应接近画像速率 608 Mbps（允许计时误差）
        self.assertGreater(xge["in_bps"], 400_000_000)
        self.assertLess(xge["in_bps"], 850_000_000)

    def test_collect_optical_levels_and_alert(self):
        result = monitor.collect_optical(
            DEVICE_IDS["mock_huawei_core"], FERNET_KEY, "tester")
        self.assertTrue(result["supported"])
        by_name = {i["name"]: i for i in result["items"]}
        self.assertEqual(by_name["GE0/0/3"]["level"], "warn")
        self.assertAlmostEqual(by_name["GE0/0/3"]["rx_dbm"], -27.9)
        self.assertEqual(by_name["XGE0/0/1"]["level"], "ok")

        result = monitor.collect_optical(
            DEVICE_IDS["mock_h3c_acc"], FERNET_KEY, "tester")
        by_name = {i["name"]: i for i in result["items"]}
        self.assertEqual(by_name["GE1/0/48"]["level"], "crit")
        self.assertAlmostEqual(by_name["GE1/0/48"]["rx_dbm"], -29.5)
        self.assertIn("GE1/0/48", result["message"])

        # 告警模块已就绪时应落一条光功率告警；未就绪时 message 注明未上报
        alert = db.query_one(
            "SELECT * FROM alerts WHERE source='optical' AND device_id=?"
            " ORDER BY id DESC",
            (DEVICE_IDS["mock_h3c_acc"],),
        )
        try:
            import app.alerts  # noqa: F401
            alerts_ready = True
        except ImportError:
            alerts_ready = False
        if alerts_ready:
            self.assertIsNotNone(alert, "光功率超阈值应上报告警")
            self.assertEqual(alert["level"], "crit")
        else:
            self.assertIn("未上报", result["message"])

        healthy = monitor.collect_optical(
            DEVICE_IDS["mock_ruijie_agg"], FERNET_KEY, "tester")
        self.assertTrue(healthy["supported"])
        self.assertTrue(all(i["level"] == "ok" for i in healthy["items"]))

    def test_monitor_invalid_params(self):
        with self.assertRaises(ValueError):
            monitor.collect_optical(999999, FERNET_KEY, "tester")
        with self.assertRaises(ValueError):
            monitor.collect_traffic([999999], FERNET_KEY, "tester", interval_sec=0)
        with self.assertRaises(ValueError):
            monitor.collect_traffic(
                [DEVICE_IDS["mock_huawei_core"]], FERNET_KEY, "tester",
                interval_sec=-1)
        with self.assertRaises(ValueError):
            monitor.traffic_top(hours=0)


if __name__ == "__main__":
    unittest.main()
