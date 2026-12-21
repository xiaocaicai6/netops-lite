"""v1.9 第二阶段测试：1.3 采集数据历史化 + 1.2 拓扑自动化 + 2.1 自基线。

覆盖：metric_samples 逐点入库/命名/via/30 天清理/趋势与迷你图数据/
老库平滑迁移；topology_links 持久化/stale 保留与清理/变化事件与
去重冷却/自动匹配（IP→主机名→编辑距离）/认领与解除/定时刷新到期
与无人登录跳过/手动刷新 API 与只读权限；自基线偏离与光功率斜率
触发及不触发边界（样本不足/斜率临界/跨度不足）、静态阈值回归
（evaluate_rules 不变 + 两者并存）、报告基线摘要。
运行：python -m unittest tests.test_v190_history_topology_baseline -v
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
                      tempfile.mkdtemp(prefix="netops-v190-"))

from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import db, inspection, metrics, monitor, topology  # noqa: E402
from app.devices import parsers  # noqa: E402
from app.devices.mock_data import MOCK_DEVICES  # noqa: E402
from app.devices.snmp_oids import (  # noqa: E402
    LLDP_LOC_PORT_DESC, LLDP_REM_MAN_ADDR_IF_ID, LLDP_REM_PORT_DESC,
    LLDP_REM_SYS_NAME, parse_lldp_rows)
from app.devices.transport import reset_mock_state  # noqa: E402
from app.main import app  # noqa: E402

KEY = Fernet.generate_key()
ROOT = Path(__file__).parent.parent
TABLES = ("metric_samples", "topology_links", "neighbor_claims",
          "inspection_results", "inspections", "topology_overrides",
          "traffic_samples", "alerts", "devices", "audit_logs",
          "platform_logs")


def clean_db():
    db.init_db()
    for table in TABLES:
        db.execute(f"DELETE FROM {table}")
    for key in ("topology_last_refresh_at", "topology_last_attempt_at",
                "maintenance_last_cleanup_date"):
        db.execute("DELETE FROM settings WHERE key=?", (key,))
    db.set_setting("topology_refresh_min", "30")
    reset_mock_state()


def add_device(name="核心交换机", ip="10.0.0.1", vendor="huawei",
               is_mock=0, mock_key="", status="online"):
    return db.execute(
        "INSERT INTO devices(name, vendor, model, ip, port, username,"
        " password_enc, group_name, is_mock, mock_key, status, created_at)"
        " VALUES (?, ?, '', ?, 22, 'admin', '', '默认分组', ?, ?, ?, ?)",
        (name, vendor, ip, is_mock, mock_key, status, db.now_iso()))


def add_mock_devices():
    ids = {}
    for m in MOCK_DEVICES:
        ids[m["mock_key"]] = add_device(
            name=m["name"], ip=m["ip"], vendor=m["vendor"], is_mock=1,
            mock_key=m["mock_key"])
    return ids


def ts_days_ago(days, base=None):
    base = base or datetime.now()
    return (base - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def seed_samples(device_id, metric, values, start_days_ago=13, step_hours=12):
    """从 start_days_ago 起每 step_hours 一个样本写入历史。"""
    base = datetime.now() - timedelta(days=start_days_ago)
    for i, value in enumerate(values):
        stamp = (base + timedelta(hours=step_hours * i)).strftime(
            "%Y-%m-%d %H:%M:%S")
        metrics.record_samples(device_id, [{"metric": metric, "value": value}],
                               ts=stamp)


class V190Base(unittest.TestCase):
    def setUp(self):
        clean_db()

    def tearDown(self):
        clean_db()


# ------------------------------------------------------------------ 1.3

class TestMetricHistory(V190Base):
    def test_inspection_records_samples_with_names_and_via(self):
        ids = add_mock_devices()
        inspection.run_inspection(None, KEY, "tester")
        rows = db.query("SELECT * FROM metric_samples")
        self.assertTrue(rows)
        metrics_seen = {r["metric"] for r in rows}
        self.assertIn("cpu_percent", metrics_seen)
        self.assertIn("memory_percent", metrics_seen)
        self.assertTrue(any(m.startswith("interface_in_errors:")
                            for m in metrics_seen))
        self.assertTrue(any(m.startswith("interface_out_errors:")
                            for m in metrics_seen))
        self.assertTrue(all(r["via"] == "cli" for r in rows))
        self.assertTrue(all(r["source"] == "inspection" for r in rows))
        core_cpu = [r for r in rows if r["device_id"] == ids["mock_huawei_core"]
                    and r["metric"] == "cpu_percent"]
        self.assertEqual(len(core_cpu), 1)
        self.assertEqual(core_cpu[0]["value"], 87.0)

    def test_optical_and_traffic_monitor_record_samples(self):
        ids = add_mock_devices()
        core = ids["mock_huawei_core"]
        result = monitor.collect_optical(core, KEY, "tester")
        self.assertTrue(result["supported"])
        rx = db.query("SELECT * FROM metric_samples WHERE device_id=?"
                      " AND metric LIKE 'optical_rx:%'", (core,))
        self.assertTrue(rx)
        self.assertTrue(all(r["source"] == "monitor" for r in rx))
        monitor.collect_traffic([core], KEY, "tester", interval_sec=0)
        errors = db.query(
            "SELECT * FROM metric_samples WHERE device_id=? AND source='monitor'"
            " AND metric LIKE 'interface_%_errors:%'", (core,))
        self.assertTrue(errors)
        self.assertTrue(db.query("SELECT * FROM traffic_samples"))

    def test_record_skips_none_and_bad_values(self):
        device_id = add_device()
        count = metrics.record_samples(device_id, [
            {"metric": "cpu_percent", "value": 42},
            {"metric": "memory_percent", "value": None},
            {"metric": "", "value": 1},
            {"metric": "cpu_percent", "value": "bad"},
            {"metric": "cpu_percent", "value": float("nan")},
        ])
        self.assertEqual(count, 1)

    def test_cleanup_keeps_30_days(self):
        device_id = add_device()
        metrics.record_samples(device_id, [{"metric": "cpu_percent", "value": 1}],
                               ts=ts_days_ago(31))
        metrics.record_samples(device_id, [{"metric": "cpu_percent", "value": 2}],
                               ts=ts_days_ago(29))
        metrics.record_samples(device_id, [{"metric": "cpu_percent", "value": 3}])
        deleted = metrics.cleanup_old_samples()
        self.assertEqual(deleted, 1)
        values = [r["value"] for r in db.query(
            "SELECT value FROM metric_samples ORDER BY value")]
        self.assertEqual(values, [2.0, 3.0])

    def test_device_trends_empty_and_populated(self):
        device_id = add_device()
        empty = metrics.device_trends(device_id, days=7)
        self.assertEqual(empty["cpu"], [])
        self.assertEqual(empty["memory"], [])
        self.assertEqual(empty["optical"], [])
        seed_samples(device_id, "cpu_percent", [10, 20, 30],
                     start_days_ago=3, step_hours=24)
        seed_samples(device_id, "optical_rx:XGE0/0/1", [-8.0, -8.5],
                     start_days_ago=2, step_hours=24)
        seed_samples(device_id, "cpu_percent", [99], start_days_ago=20)
        trends = metrics.device_trends(device_id, days=7)
        self.assertEqual([p["value"] for p in trends["cpu"]], [10.0, 20.0, 30.0])
        self.assertEqual(trends["optical"][0]["interface"], "XGE0/0/1")
        self.assertEqual(len(trends["optical"][0]["points"]), 2)

    def test_trend_prefers_metric_samples_and_falls_back(self):
        device_id = add_device()
        # 无时序数据：回退巡检历史（空）
        legacy = inspection.trend(device_id, "cpu", days=30)
        self.assertEqual(legacy["points"], [])
        self.assertEqual(legacy["source"], "inspection")
        seed_samples(device_id, "cpu_percent", [11, 22],
                     start_days_ago=2, step_hours=24)
        seed_samples(device_id, "interface_in_errors:GE0/0/1", [5, 9],
                     start_days_ago=2, step_hours=24)
        seed_samples(device_id, "interface_out_errors:GE0/0/1", [1, 2],
                     start_days_ago=2, step_hours=24)
        cpu = inspection.trend(device_id, "cpu", days=30)
        self.assertEqual(cpu["source"], "metric_samples")
        self.assertEqual([p["value"] for p in cpu["points"]], [11.0, 22.0])
        errors = inspection.trend(device_id, "errors", days=30)
        self.assertEqual([p["value"] for p in errors["points"]], [6.0, 11.0])
        with self.assertRaises(ValueError):
            inspection.trend(device_id, "temperature")

    def test_migration_recreates_tables_and_setting(self):
        db.execute("DROP TABLE metric_samples")
        db.execute("DROP TABLE topology_links")
        db.execute("DROP TABLE neighbor_claims")
        db.execute("DELETE FROM settings WHERE key='topology_refresh_min'")
        db.init_db()
        for table in ("metric_samples", "topology_links", "neighbor_claims"):
            self.assertTrue(db.query_one(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                (table,)))
        self.assertEqual(db.get_settings()["topology_refresh_min"], "30")
        # 再次 init 幂等
        db.init_db()


# ------------------------------------------------------------------ 2.1

class TestBaseline(V190Base):
    def test_deviation_triggers_above_mean_plus_3sigma(self):
        device_id = add_device()
        # 25 个样本均值 20、σ≈2.8，当前 45 远超 mean+3σ≈28.5
        seed_samples(device_id, "cpu_percent", [18, 22] * 12 + [20])
        result = metrics.evaluate_baseline(
            device_id, {"cpu_percent": 45, "memory_percent": None})
        self.assertEqual(len(result["anomalies"]), 1)
        anomaly = result["anomalies"][0]
        self.assertEqual(anomaly["level"], "warn")
        self.assertEqual(anomaly["category"], "基线")
        self.assertIn("偏离基线", anomaly["message"])
        self.assertEqual(anomaly["dedup_key"],
                         f"baseline:{device_id}:cpu_percent")
        entry = result["summary"]["metrics"]["cpu_percent"]
        self.assertTrue(entry["deviated"])
        self.assertGreater(entry["deviation_sigma"], 3)
        self.assertLess(entry["normal_low"], entry["mean"])
        self.assertGreater(entry["normal_high"], entry["mean"])

    def test_deviation_not_triggered_within_band(self):
        device_id = add_device()
        seed_samples(device_id, "cpu_percent", [18, 22] * 12 + [20])
        result = metrics.evaluate_baseline(device_id, {"cpu_percent": 25})
        self.assertEqual(result["anomalies"], [])
        self.assertFalse(
            result["summary"]["metrics"]["cpu_percent"]["deviated"])

    def test_deviation_not_triggered_insufficient_samples(self):
        device_id = add_device()
        seed_samples(device_id, "cpu_percent", [10] * 19)  # 19 < 20
        result = metrics.evaluate_baseline(device_id, {"cpu_percent": 99})
        self.assertEqual(result["anomalies"], [])
        entry = result["summary"]["metrics"]["cpu_percent"]
        self.assertFalse(entry["enough_samples"])
        self.assertEqual(entry["samples"], 19)

    def test_deviation_boundary_exactly_20_samples(self):
        device_id = add_device()
        seed_samples(device_id, "memory_percent", [50] * 20)
        # σ=0，当前 > mean 即偏离
        result = metrics.evaluate_baseline(device_id, {"memory_percent": 51})
        self.assertEqual(len(result["anomalies"]), 1)
        result2 = metrics.evaluate_baseline(device_id, {"memory_percent": 50})
        self.assertEqual(result2["anomalies"], [])

    def test_optical_slope_triggers(self):
        device_id = add_device()
        # 7 天内每天降 0.3dB -> 斜率约 -2.1 dB/周
        seed_samples(device_id, "optical_rx:XGE0/0/1",
                     [-8.0, -8.3, -8.6, -8.9, -9.2, -9.5],
                     start_days_ago=6, step_hours=24)
        result = metrics.evaluate_baseline(
            device_id, {}, optical_current=[
                {"name": "XGE0/0/1", "rx_dbm": -9.8}])
        self.assertEqual(len(result["anomalies"]), 1)
        self.assertEqual(result["anomalies"][0]["category"], "光功率劣化")
        self.assertIn("持续劣化", result["anomalies"][0]["message"])
        entry = result["summary"]["optical"][0]
        self.assertTrue(entry["degrading"])
        self.assertLess(entry["slope_db_per_week"], -0.5)

    def test_optical_slope_boundary_not_triggered(self):
        device_id = add_device()
        # 7 天降 0.42dB -> 斜率约 -0.42 dB/周，未达 -0.5 阈值
        seed_samples(device_id, "optical_rx:XGE0/0/1",
                     [-8.0, -8.07, -8.14, -8.21, -8.28, -8.35],
                     start_days_ago=6, step_hours=24)
        result = metrics.evaluate_baseline(
            device_id, {}, optical_current=[
                {"name": "XGE0/0/1", "rx_dbm": -8.42}])
        self.assertEqual(result["anomalies"], [])
        entry = result["summary"]["optical"][0]
        self.assertTrue(entry["enough_samples"])
        self.assertGreater(entry["slope_db_per_week"], -0.5)

    def test_optical_slope_insufficient_samples_or_span(self):
        device_id = add_device()
        # 样本不足（3+当前=4 <5）
        seed_samples(device_id, "optical_rx:GE0/0/1", [-8.0, -9.0, -10.0],
                     start_days_ago=6, step_hours=48)
        result = metrics.evaluate_baseline(
            device_id, {}, optical_current=[{"name": "GE0/0/1", "rx_dbm": -11}])
        self.assertEqual(result["anomalies"], [])
        # 跨度不足 1 天（6 个样本挤在几小时内急降也不报）
        base = datetime.now() - timedelta(hours=5)
        for i in range(6):
            metrics.record_samples(
                device_id, [{"metric": "optical_rx:GE0/0/2",
                             "value": -8.0 - i}],
                ts=(base + timedelta(hours=i)).strftime("%Y-%m-%d %H:%M:%S"))
        result2 = metrics.evaluate_baseline(
            device_id, {}, optical_current=[{"name": "GE0/0/2", "rx_dbm": -14}])
        self.assertEqual(result2["anomalies"], [])

    def test_linear_slope_and_mean_std_pure(self):
        base = datetime(2026, 12, 1)
        points = [(base + timedelta(days=i), 10 - i) for i in range(8)]
        self.assertAlmostEqual(metrics.linear_slope_per_week(points), -7.0)
        self.assertIsNone(metrics.linear_slope_per_week(points[:1]))
        self.assertIsNone(metrics.linear_slope_per_week(
            [(base, 1), (base, 2)]))
        mean, std = metrics.mean_std([2, 4, 4, 4, 5, 5, 7, 9])
        self.assertEqual(mean, 5.0)
        self.assertEqual(std, 2.0)

    def test_static_thresholds_unchanged_and_coexist(self):
        # evaluate_rules 行为不变：静态阈值照常触发、无基线概念
        data = {"cpu_percent": 95, "memory_percent": 50, "interfaces": [],
                "optical": [{"name": "XGE0/0/1", "rx_dbm": -30}]}
        anomalies = inspection.evaluate_rules(data, inspection.get_thresholds())
        categories = {a["category"] for a in anomalies}
        self.assertIn("CPU", categories)
        self.assertIn("光功率", categories)
        self.assertNotIn("基线", categories)
        # 巡检中两者并存：历史基线低 + 当前 mock CPU 87（静态 warn）
        ids = add_mock_devices()
        seed_samples(ids["mock_huawei_core"], "cpu_percent", [18, 22] * 12 + [20])
        result = inspection.run_inspection(
            [ids["mock_huawei_core"]], KEY, "tester")
        report = inspection.get_report(result["inspection_id"])
        device_report = report["devices"][0]
        cats = [a["category"] for a in device_report["anomalies"]]
        self.assertIn("CPU", cats)      # 静态阈值
        self.assertIn("基线", cats)     # 自基线叠加
        self.assertIn("baseline", device_report["data"])
        # 告警去重键稳定：再巡检一次不新增基线告警
        before = db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE category='基线'")["c"]
        inspection.run_inspection([ids["mock_huawei_core"]], KEY, "tester")
        after = db.query_one(
            "SELECT COUNT(*) c FROM alerts WHERE category='基线'")["c"]
        self.assertEqual(before, 1)
        self.assertEqual(after, 1)
        # 报告导出含基线摘要
        md = inspection.export_report(result["inspection_id"], "md")
        self.assertIn("自基线", md)
        self.assertIn("正常区间", md)


# ------------------------------------------------------------------ 1.2

class TestMatching(V190Base):
    def test_edit_distance(self):
        self.assertEqual(topology.edit_distance("kitten", "sitting"), 3)
        self.assertEqual(topology.edit_distance("sw-core-01", "sw-core-01"), 0)
        self.assertEqual(topology.edit_distance("", "abc"), 3)
        self.assertEqual(topology.edit_distance("abc", ""), 3)

    def test_match_priority_ip_hostname_fuzzy(self):
        devices = [
            {"id": 1, "name": "核心交换机", "ip": "10.0.0.1"},
            {"id": 2, "name": "SW-CORE-01", "ip": "10.0.0.2"},
            {"id": 3, "name": "接入交换机", "ip": "10.0.0.3"},
        ]
        # IP 精确优先于名称
        self.assertEqual(
            topology.match_neighbor("SW-CORE-01", "10.0.0.3", devices),
            (3, "ip"))
        # 主机名归一化相等
        self.assertEqual(
            topology.match_neighbor("sw_core_01", "", devices), (2, "hostname"))
        # 编辑距离 1
        self.assertEqual(
            topology.match_neighbor("SW-CORE-02", "", devices), (2, "fuzzy"))
        # 距离过大不匹配
        self.assertEqual(
            topology.match_neighbor("完全无关的邻居XYZ", "", devices), (None, ""))
        # 排除自身
        self.assertEqual(
            topology.match_neighbor("核心交换机", "10.0.0.1", devices,
                                    exclude_device_id=1), (None, ""))

    def test_fuzzy_tie_not_matched(self):
        devices = [{"id": 1, "name": "SW-CORE-01", "ip": ""},
                   {"id": 2, "name": "SW-CORE-02", "ip": ""}]
        # 与两者距离都为 1，并列不猜
        self.assertEqual(topology.match_neighbor("SW-CORE-03", "", devices),
                         (None, ""))

    def test_parse_lldp_mgmt_ip_cli_and_snmp(self):
        text = """Local Interface: XGE0/0/1
Neighbor Device: SW-AGG-01
Neighbor Interface: XGE1/0/25
Management Address: 10.0.0.2
Local Interface: GE0/0/3
Management Address: 10.0.0.3
Neighbor Device: SW-ACC-01
Neighbor Interface: GE1/0/48"""
        neighbors = parsers.parse_lldp(text)
        self.assertEqual(neighbors[0]["neighbor_mgmt_ip"], "10.0.0.2")
        self.assertEqual(neighbors[1]["neighbor_mgmt_ip"], "10.0.0.3")
        # SNMP lldpRemManAddrTable 索引解析（带长度前缀）
        rows = parse_lldp_rows(
            {f"{LLDP_LOC_PORT_DESC}.1": "XGE0/0/1"}, {},
            {}, {},
            {f"{LLDP_REM_PORT_DESC}.0.1.1": "XGE1/0/25"},
            {f"{LLDP_REM_SYS_NAME}.0.1.1": "SW-AGG-01"},
            {f"{LLDP_REM_MAN_ADDR_IF_ID}.0.1.1.1.4.10.0.0.2": 2})
        self.assertEqual(rows[0]["neighbor_mgmt_ip"], "10.0.0.2")
        self.assertEqual(rows[0]["neighbor"], "SW-AGG-01")


class TestTopologySync(V190Base):
    def _device(self):
        device_id = add_device(name="本端交换机", ip="10.0.0.1")
        return db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))

    def test_first_sync_baseline_no_events_then_new_neighbor_event(self):
        device = self._device()
        nb1 = [{"local_interface": "XGE0/0/1", "neighbor": "邻居A",
                "neighbor_interface": "GE1/0/1", "neighbor_mgmt_ip": ""}]
        result = topology.sync_device_links(device, nb1, via="cli")
        self.assertEqual(result["new"], 1)
        self.assertEqual(result["events"], [])  # 首次建基线不刷屏
        self.assertEqual(db.query("SELECT * FROM alerts"), [])
        nb2 = nb1 + [{"local_interface": "XGE0/0/2", "neighbor": "邻居B",
                      "neighbor_interface": "GE1/0/2",
                      "neighbor_mgmt_ip": "10.0.0.9"}]
        result2 = topology.sync_device_links(device, nb2, via="snmp")
        self.assertEqual(len(result2["events"]), 1)
        alerts = db.query("SELECT * FROM alerts WHERE source='topology'")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["level"], "info")
        self.assertEqual(alerts[0]["category"], "拓扑变化")
        self.assertIn("新邻居", alerts[0]["title"])
        # 重复刷新同一邻居不重复报
        result3 = topology.sync_device_links(device, nb2, via="snmp")
        self.assertEqual(result3["events"], [])
        self.assertEqual(len(db.query("SELECT * FROM alerts")), 1)

    def test_link_disappeared_stale_and_reappear(self):
        device = self._device()
        nb = [{"local_interface": "XGE0/0/1", "neighbor": "邻居A",
               "neighbor_interface": "GE1/0/1", "neighbor_mgmt_ip": ""}]
        topology.sync_device_links(device, nb)
        gone = topology.sync_device_links(device, [])
        self.assertEqual(gone["disappeared"], 1)
        link = db.query_one("SELECT * FROM topology_links")
        self.assertEqual(link["status"], "stale")  # 不直接删
        self.assertTrue(link["stale_since"])
        self.assertTrue(link["first_seen"])
        alerts = db.query("SELECT * FROM alerts WHERE source='topology'")
        self.assertEqual(len(alerts), 1)
        self.assertIn("链路消失", alerts[0]["title"])
        # 拓扑视图仍展示历史链路
        topo = topology.build_topology()
        self.assertEqual(topo["links"][0]["state"], "stale")
        # 重新出现
        back = topology.sync_device_links(device, nb)
        self.assertEqual(back["new"], 1)
        link = db.query_one("SELECT * FROM topology_links")
        self.assertEqual(link["status"], "active")
        self.assertEqual(link["stale_since"], "")

    def test_port_change_event_and_cooldown(self):
        device = self._device()
        nb = [{"local_interface": "XGE0/0/1", "neighbor": "邻居A",
               "neighbor_interface": "GE1/0/1", "neighbor_mgmt_ip": ""}]
        topology.sync_device_links(device, nb)
        changed = [dict(nb[0], neighbor_interface="GE1/0/2")]
        result = topology.sync_device_links(device, changed)
        self.assertEqual(result["port_changed"], 1)
        self.assertIn("端口变化", result["events"][0])
        # 1 小时内端口再变：冷却防刷屏，不新增事件
        changed2 = [dict(nb[0], neighbor_interface="GE1/0/3")]
        result2 = topology.sync_device_links(device, changed2)
        self.assertEqual(result2["events"], [])
        self.assertEqual(len(db.query("SELECT * FROM alerts")), 1)
        link = db.query_one("SELECT * FROM topology_links")
        self.assertEqual(link["neighbor_interface"], "GE1/0/3")

    def test_stale_purge_after_30_days(self):
        device = self._device()
        nb = [{"local_interface": "XGE0/0/1", "neighbor": "邻居A",
               "neighbor_interface": "GE1/0/1", "neighbor_mgmt_ip": ""}]
        topology.sync_device_links(device, nb)
        topology.sync_device_links(device, [])
        db.execute("UPDATE topology_links SET stale_since=?",
                   (ts_days_ago(31),))
        self.assertEqual(topology.purge_stale_links(), 1)
        self.assertEqual(db.query("SELECT * FROM topology_links"), [])

    def test_claim_and_unclaim_persist_and_reapply(self):
        device = self._device()
        target_id = add_device(name="台账汇聚", ip="10.0.0.50")
        nb = [{"local_interface": "XGE0/0/1", "neighbor": "未知邻居X",
               "neighbor_interface": "GE1/0/1",
               "neighbor_mgmt_ip": "10.0.0.99"}]
        topology.sync_device_links(device, nb)
        topo = topology.build_topology()
        ext = [n for n in topo["nodes"] if n["match_status"] == "unmatched"]
        self.assertEqual(len(ext), 1)
        claim = topology.claim_neighbor("未知邻居X", "10.0.0.99",
                                        target_id, username="tester")
        self.assertEqual(claim["updated_links"], 1)
        link = db.query_one("SELECT * FROM topology_links")
        self.assertEqual(link["neighbor_device_id"], target_id)
        self.assertEqual(link["match_kind"], "claim")
        # 后续刷新自动应用认领
        topology.sync_device_links(device, nb)
        link = db.query_one("SELECT * FROM topology_links")
        self.assertEqual(link["match_kind"], "claim")
        topo2 = topology.build_topology()
        self.assertFalse([n for n in topo2["nodes"]
                          if n["match_status"] == "unmatched"])
        self.assertEqual(len(topo2["claims"]), 1)
        # 解除认领恢复未匹配
        topology.unclaim_neighbor(claim["claim_id"], username="tester")
        link = db.query_one("SELECT * FROM topology_links")
        self.assertIsNone(link["neighbor_device_id"])
        self.assertEqual(link["match_kind"], "")
        with self.assertRaises(ValueError):
            topology.claim_neighbor("", "", target_id)
        with self.assertRaises(ValueError):
            topology.claim_neighbor("x", "", 99999)

    def test_refresh_mock_devices_and_failure_keeps_links(self):
        ids = add_mock_devices()
        result = topology.refresh_topology(KEY, "tester")
        self.assertTrue(result["ok"])
        self.assertEqual(result["refreshed"], 3)
        self.assertTrue(db.query("SELECT * FROM topology_links"))
        self.assertTrue(topology.last_refresh_at())
        # 采集失败的设备旧链路保持 active 且留痕日志
        bad_id = add_device(name="不可达真机", ip="192.0.2.1")
        device = db.query_one("SELECT * FROM devices WHERE id=?", (bad_id,))
        topology.sync_device_links(device, [{
            "local_interface": "GE0/0/1", "neighbor": "邻居A",
            "neighbor_interface": "GE1/0/1", "neighbor_mgmt_ip": ""}])
        with mock.patch.object(
                topology, "collect_neighbors",
                side_effect=ValueError("设备未开启 LLDP，拓扑无法自动发现")):
            failed = topology.refresh_topology(KEY, "tester",
                                               device_ids=[bad_id])
        self.assertEqual(failed["failed"], 1)
        link = db.query_one(
            "SELECT * FROM topology_links WHERE device_id=?", (bad_id,))
        self.assertEqual(link["status"], "active")
        logs = db.query("SELECT * FROM platform_logs WHERE summary LIKE"
                        " '%拓扑刷新失败%'")
        self.assertTrue(logs)
        self.assertEqual(ids["mock_huawei_core"], ids["mock_huawei_core"])

    def test_scheduled_refresh_due_interval_and_no_key(self):
        add_mock_devices()
        db.set_setting("topology_refresh_min", "30")
        # 隔离：全量跑时调度线程可能已写入尝试/刷新时间
        db.execute("DELETE FROM settings WHERE key IN"
                   " ('topology_last_attempt_at',"
                   " 'topology_last_refresh_at')")
        # 从未刷新 -> 到期，起线程（mock 设备无需密钥）
        with mock.patch.object(topology.threading, "Thread") as thread_cls:
            self.assertTrue(topology.maybe_scheduled_refresh(lambda: KEY))
            thread_cls.assert_called_once()
        # 刚尝试过 -> 未到期不重复
        with mock.patch.object(topology.threading, "Thread") as thread_cls:
            self.assertFalse(topology.maybe_scheduled_refresh(lambda: KEY))
            thread_cls.assert_not_called()
        # 间隔 0 关闭
        db.set_setting("topology_refresh_min", "0")
        db.execute("DELETE FROM settings WHERE key='topology_last_attempt_at'")
        self.assertFalse(topology.maybe_scheduled_refresh(lambda: KEY))
        # 无人登录 + 有真设备 -> 跳过不刷新
        db.set_setting("topology_refresh_min", "30")
        add_device(name="真机", ip="10.0.0.8")
        with mock.patch.object(topology.threading, "Thread") as thread_cls:
            self.assertFalse(topology.maybe_scheduled_refresh(lambda: None))
            thread_cls.assert_not_called()

    def test_build_topology_legacy_seed_from_inspection(self):
        ids = add_mock_devices()
        inspection.run_inspection(None, KEY, "tester")
        # 模拟老库：链路表为空但有巡检数据
        db.execute("DELETE FROM topology_links")
        topo = topology.build_topology()
        self.assertEqual(len(topo["nodes"]), 3)
        self.assertTrue(topo["links"])
        self.assertTrue(all(l["match_kind"] == "hostname"
                            for l in topo["links"]))
        self.assertIn("last_refresh_at", topo)
        self.assertEqual(topo["refresh_interval_min"], 30)
        self.assertEqual(ids["mock_huawei_core"], ids["mock_huawei_core"])


# ------------------------------------------------------------------ API/UI

class TestApiAndUi(V190Base):
    @classmethod
    def setUpClass(cls):
        clean_db()
        db.execute("DELETE FROM users")
        cls.client = TestClient(app)
        cls.client.__enter__()
        resp = cls.client.post("/api/auth/setup", json={
            "username": "admin", "password": "AdminPass#2026"})
        if resp.status_code != 200:
            resp = cls.client.post("/api/auth/login", json={
                "username": "admin", "password": "AdminPass#2026"})
        assert resp.status_code == 200, resp.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        clean_db()

    def test_trends_refresh_claims_settings_api(self):
        ids = add_mock_devices()
        core = ids["mock_huawei_core"]
        # 趋势空态不报错
        resp = self.client.get(f"/api/devices/{core}/trends?days=7")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["cpu"], [])
        self.assertEqual(
            self.client.get("/api/devices/99999/trends").status_code, 404)
        # 手动刷新拓扑
        resp = self.client.post("/api/topology/refresh")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["ok"])
        topo = self.client.get("/api/topology").json()
        self.assertTrue(topo["links"])
        self.assertTrue(topo["last_refresh_at"])
        # 认领 API
        resp = self.client.post("/api/topology/claims", json={
            "neighbor_name": "外部邻居", "neighbor_mgmt_ip": "10.9.9.9",
            "device_id": core})
        self.assertEqual(resp.status_code, 200, resp.text)
        claim_id = resp.json()["claim_id"]
        claims = self.client.get("/api/topology/claims").json()
        self.assertEqual(len(claims), 1)
        resp = self.client.delete(f"/api/topology/claims/{claim_id}")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(self.client.get("/api/topology/claims").json(), [])
        # 设置拓扑刷新间隔（含钳制）
        resp = self.client.put("/api/settings",
                               json={"topology_refresh_min": 45})
        self.assertEqual(resp.status_code, 200, resp.text)
        settings = self.client.get("/api/settings").json()
        self.assertEqual(settings["system"]["topology_refresh_min"], 45)
        self.client.put("/api/settings", json={"topology_refresh_min": 99999})
        settings = self.client.get("/api/settings").json()
        self.assertEqual(settings["system"]["topology_refresh_min"], 1440)
        self.client.put("/api/settings", json={"topology_refresh_min": 30})

    def test_readonly_cannot_refresh_or_claim(self):
        self.client.post("/api/users", json={
            "username": "viewer190", "password": "ViewerPass#2026",
            "role": "readonly"})
        viewer = TestClient(app)
        viewer.__enter__()
        self.addCleanup(viewer.__exit__, None, None, None)
        resp = viewer.post("/api/auth/login", json={
            "username": "viewer190", "password": "ViewerPass#2026"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(viewer.post("/api/topology/refresh").status_code, 403)
        self.assertEqual(viewer.post("/api/topology/claims", json={
            "neighbor_name": "x", "device_id": 1}).status_code, 403)
        self.assertEqual(viewer.get("/api/topology").status_code, 200)

    def test_frontend_hooks_present(self):
        html = (ROOT / "app" / "static" / "index.html").read_text(
            encoding="utf-8")
        for marker in ("wb-trend-cpu", "wb-trend-optical", "drawMiniTrend",
                       "loadWbTrends", "refreshTopologyNow",
                       "claimTopoNeighbor", "unclaimTopoNeighbor",
                       "set-topology-refresh", "MATCH_KIND_LABEL",
                       "wb-topo-events", "wb-baseline-summary"):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
