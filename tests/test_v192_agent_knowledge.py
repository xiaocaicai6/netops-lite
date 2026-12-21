"""v1.9.2 第四阶段测试：4.1 Agent 可操作性 + 4.2 知识沉淀闭环。

覆盖：后续命令建议内置场景（CPU/光衰本端+对端/DHCP/LLDP 提案）
按厂商给命令、模型建议服务端校验（厂商写反/灾难级丢弃、去重限量、
正文剥离）、建议点击执行路径（只读直达/变更建审批单/灾难级拦截）；
剧本上下文注入（脱敏限长、明示、接续不重查信号）；引用巡检数据
（时间戳/via/stale>24h/同特征知识引用、上下文注入意图）；
巡检异常草稿生成去重（同特征/已忽略/已入库只计数）、草稿入库
（处置必填）/忽略/删除、对话笔记保存与结构化字段、检索结构化
优先与来源明示、老手册兼容；条目升级剧本（候选提取、只读默认勾、
变更标提案步、灾难级剔除、需确认、提案步运行不执行、自定义剧本
编辑/删除）；脱敏；API 与只读权限；前端钩子。
运行：python -m unittest tests.test_v192_agent_knowledge -v
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v192-"))

from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import (agent, db, followups, inspection, kb, knowledge,  # noqa: E402
                 playbooks)
from app.devices.mock_data import MOCK_DEVICES  # noqa: E402
from app.devices.transport import reset_mock_state  # noqa: E402
from app.main import app  # noqa: E402

KEY = Fernet.generate_key()
ROOT = Path(__file__).parent.parent
TABLES = ("custom_playbooks", "kb_entries", "kb_chunks", "kb_docs",
          "topology_links", "neighbor_claims", "command_approvals",
          "inspection_results", "inspections", "alerts", "devices",
          "audit_logs", "platform_logs", "users")


def clean_db():
    db.init_db()
    for table in TABLES:
        db.execute(f"DELETE FROM {table}")
    reset_mock_state()


def add_device(name="核心交换机-华为", vendor="huawei", model="S12700E-8",
               mock_key="mock_huawei_core", ip="10.0.0.1"):
    return db.execute(
        "INSERT INTO devices(name, vendor, model, ip, port, username,"
        " password_enc, group_name, is_mock, mock_key, status, created_at)"
        " VALUES (?, ?, ?, ?, 22, 'demo', '', '演示', 1, ?, 'online', ?)",
        (name, vendor, model, ip, mock_key, db.now_iso()))


def cpu_result(device_id, cpu=95, raw_cpu="CPU Usage: 95%"):
    return {"device": {"id": device_id, "name": "核心交换机-华为",
                       "vendor": "huawei", "model": "S12700E-8"},
            "status": "ok",
            "data": {"cpu_percent": cpu, "memory_percent": 62,
                     "channel": "cli", "via": {"cpu": "cli"}},
            "raw": {"cpu": raw_cpu},
            "anomalies": [{"level": "crit", "category": "CPU",
                           "message": f"CPU 使用率 {cpu}%，超过严重阈值 90%"}]}


class V192Base(unittest.TestCase):
    def setUp(self):
        clean_db()
        self.device_id = add_device()


class TestFollowups(V192Base):
    def test_cpu_scenario_huawei_commands(self):
        items = followups.build_followups(
            "CPU 高怎么办", "结论：CPU 过高",
            {"anomalies": cpu_result(self.device_id)["anomalies"],
             "device_id": self.device_id},
            default_device_id=self.device_id)
        commands = [i["command"] for i in items]
        self.assertIn("display cpu-usage", commands)
        self.assertTrue(all(i["classification"] == "readonly"
                            for i in items))
        self.assertTrue(all(i["action"] == "execute" for i in items))
        self.assertLessEqual(len(items), 4)

    def test_cpu_scenario_cisco_sorted(self):
        cisco_id = add_device("思科交换机", "cisco", "C9300",
                              "mock_cisco_sw", "10.0.0.9")
        items = followups.build_followups(
            "cpu 使用率过高", "", {"device_id": cisco_id},
            default_device_id=cisco_id)
        self.assertIn("show processes cpu sorted",
                      [i["command"] for i in items])

    def test_dhcp_scenario_pool_commands(self):
        items = followups.build_followups(
            "终端拿不到地址，DHCP 异常", "",
            {"device_id": self.device_id},
            default_device_id=self.device_id)
        commands = [i["command"] for i in items]
        self.assertIn("display dhcp server statistics", commands)
        self.assertIn("display ip pool", commands)

    def test_optical_peer_resolved_via_topology(self):
        peer_id = add_device("汇聚交换机-华三", "h3c", "S6800",
                             "mock_h3c_agg", "10.0.0.2")
        now = db.now_iso()
        db.execute(
            "INSERT INTO topology_links(device_id, local_interface,"
            " neighbor_name, neighbor_interface, neighbor_device_id,"
            " match_kind, via, status, first_seen, last_seen)"
            " VALUES (?, 'GE0/0/3', 'agg', 'GE1/0/3', ?, 'hostname',"
            " 'cli', 'active', ?, ?)",
            (self.device_id, peer_id, now, now))
        items = followups.build_followups(
            "GE0/0/3 光衰过高收光低", "",
            {"anomalies": [{"level": "warn", "category": "光功率",
                            "message": "接口 GE0/0/3 收光功率 -26.0 dBm"}],
             "device_id": self.device_id},
            default_device_id=self.device_id)
        local = [i for i in items if i["device_id"] == self.device_id]
        peer = [i for i in items if i["device_id"] == peer_id]
        self.assertTrue(any("GE0/0/3" in i["command"] for i in local))
        self.assertEqual(len(peer), 1)
        self.assertIn("对端", peer[0]["label"])
        self.assertIn("GE1/0/3", peer[0]["command"])
        self.assertEqual(peer[0]["action"], "execute")

    def test_optical_peer_unknown_is_manual_not_fake_button(self):
        items = followups.build_followups(
            "光衰过高", "", {"device_id": self.device_id},
            default_device_id=self.device_id)
        peer = [i for i in items if "对端" in i["label"]]
        self.assertEqual(len(peer), 1)
        self.assertEqual(peer[0]["action"], "manual")
        self.assertIn("对端设备", peer[0]["note"])

    def test_lldp_disabled_proposal_sequence(self):
        items = followups.build_followups(
            "拓扑查不到", "设备未开启 LLDP，拓扑无法自动发现",
            {"key_fields": {"lldp_status": "disabled"},
             "device_id": self.device_id},
            default_device_id=self.device_id)
        proposal = [i for i in items if i["action"] == "propose"]
        self.assertEqual(len(proposal), 1)
        self.assertEqual(proposal[0]["command_sequence"],
                         ["system-view", "lldp enable", "quit"])
        self.assertEqual(proposal[0]["classification"], "change")

    def test_model_candidates_validated_and_dropped(self):
        items = followups.validate_candidates([
            {"label": "厂商写反", "command": "show cpu"},
            {"label": "灾难级", "command": "format flash:"},
            {"label": "正常只读", "command": "display logbuffer"},
            {"label": "重复", "command": "display logbuffer"},
            {"label": "超限第三条", "command": "display version"},
        ], default_device_id=self.device_id)
        self.assertEqual([i["command"] for i in items],
                         ["display logbuffer", "display version"])

    def test_model_change_candidate_marked_propose(self):
        items = followups.validate_candidates(
            [{"label": "开 LLDP",
              "command_sequence": ["system-view", "lldp enable", "quit"]}],
            default_device_id=self.device_id)
        self.assertEqual(items[0]["action"], "propose")
        self.assertEqual(items[0]["classification"], "change")

    def test_parse_model_followups_strips_block(self):
        reply = ('结论：CPU 高。\n\n```followup_commands\n'
                 '[{"label": "查日志", "command": "display logbuffer"}]\n```')
        clean, candidates = followups.parse_model_followups(reply)
        self.assertNotIn("followup_commands", clean)
        self.assertEqual(candidates[0]["command"], "display logbuffer")
        clean2, candidates2 = followups.parse_model_followups(
            "结论。\n```followup_commands\n不是JSON\n```")
        self.assertEqual(candidates2, [])
        self.assertNotIn("不是JSON", clean2)

    def test_executed_command_not_suggested_again(self):
        items = followups.build_followups(
            "CPU 高", "",
            {"device_id": self.device_id,
             "executed_commands": ["display cpu-usage"]},
            default_device_id=self.device_id)
        self.assertNotIn("display cpu-usage",
                         [i["command"] for i in items])

    def test_no_device_no_followups(self):
        self.assertEqual(followups.build_followups(
            "CPU 高", "", {}, default_device_id=None), [])


class TestAgentIntegration(V192Base):
    def ctx(self):
        return {"username": "admin", "fernet_key": KEY, "role": "admin",
                "device_id": self.device_id}

    def run_with_llm(self, message, content, context=None):
        captured = {}

        def fake(config, messages, tools):
            captured["messages"] = messages
            return {"content": content, "tool_calls": []}

        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "ollama",
                                             "model": "qwen3"}), \
                mock.patch.object(agent.llm, "check_available",
                                  return_value=(True, "")), \
                mock.patch.object(agent.llm, "chat_completion",
                                  side_effect=fake):
            result = agent.run_agent(self.ctx(), [], message,
                                     context=context)
        return result, captured

    def test_reply_followups_builtin_and_model(self):
        content = ('结论：CPU 使用率过高。\n\n```followup_commands\n'
                   '[{"label": "查版本", "command": "display version"},'
                   ' {"label": "坏建议", "command": "show cpu"}]\n```')
        result, _ = self.run_with_llm("CPU 高怎么办", content)
        self.assertNotIn("followup_commands", result["reply"])
        commands = [f["command"] for f in result["followup_commands"]]
        self.assertIn("display cpu-usage", commands)
        self.assertNotIn("show cpu", commands)
        self.assertLessEqual(len(result["followup_commands"]), 4)

    def test_playbook_context_injected_and_marked(self):
        result_pb = playbooks.run_playbook(
            "cpu_high", self.device_id, KEY, "admin")
        self.assertIn("context", result_pb)
        self.assertIn("结论", result_pb["context"]["text"])
        result, captured = self.run_with_llm(
            "请基于剧本结果分析", "结论：基于剧本，CPU 高源于广播风暴。",
            context=result_pb["context"])
        system = captured["messages"][0]["content"]
        self.assertIn("剧本结果上下文", system)
        self.assertIn("不要重查", system)
        self.assertEqual(result["context_used"]["kind"], "playbook")
        # 剧本已跑命令不重复建议
        suggested = [f["command"] for f in result["followup_commands"]]
        for step in result_pb["steps"]:
            self.assertNotIn(step["command"], suggested)

    def test_playbook_context_sanitized_redacted_capped(self):
        evil = {"kind": "playbook", "name": "x", "device_id": self.device_id,
                "device_name": "core", "conclusion": "password cipher abc123",
                "steps": [{"title": "t", "command": "display version",
                           "verdict": "warn", "finding": "token=supersecret",
                           "output_excerpt": "y" * 5000}] * 20,
                "text": "前端伪造文本不应被信任"}
        clean = agent.sanitize_playbook_context(evil)
        self.assertNotIn("abc123", clean["text"])
        self.assertNotIn("supersecret", clean["text"])
        self.assertNotIn("前端伪造", clean["text"])
        self.assertLessEqual(len(clean["text"]), 4000)
        self.assertLessEqual(len(clean["steps"]), 8)
        self.assertIsNone(agent.sanitize_playbook_context(
            {"kind": "other", "text": "x"}))
        self.assertIsNone(agent.sanitize_playbook_context(None))

    def seed_inspection(self, hours_ago=1, anomalies=None):
        when = (datetime.now() - timedelta(hours=hours_ago)).strftime(
            "%Y-%m-%d %H:%M:%S")
        insp_id = db.execute(
            "INSERT INTO inspections(started_at, finished_at, status)"
            " VALUES (?, ?, 'done')", (when, when))
        data = {"cpu_percent": 95, "memory_percent": 62, "channel": "snmp",
                "via": {"cpu": "snmp", "log": "cli"},
                "interfaces": [{"name": "GE0/0/1", "status": "up"}],
                "lldp_status": "enabled", "optical": []}
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id,"
            " device_name, status, data_json, raw_json, anomalies_json)"
            " VALUES (?, ?, '核心交换机-华为', 'ok', ?, '{}', ?)",
            (insp_id, self.device_id, db.dumps(data),
             db.dumps(anomalies if anomalies is not None
                      else cpu_result(self.device_id)["anomalies"])))
        return insp_id, when

    def test_device_status_cites_inspection_with_via(self):
        _id, when = self.seed_inspection(hours_ago=1)
        parsed = json.loads(agent.tool_get_device_status(
            self.ctx(), {"device_id": self.device_id}))
        self.assertEqual(parsed["inspected_at"], when)
        self.assertEqual(parsed["channel"], "snmp")
        self.assertEqual(parsed["via"]["cpu"], "snmp")
        self.assertFalse(parsed["stale"])
        self.assertEqual(parsed["summary"]["cpu_percent"], 95)

    def test_device_status_stale_over_24h(self):
        self.seed_inspection(hours_ago=30)
        parsed = json.loads(agent.tool_get_device_status(
            self.ctx(), {"device_id": self.device_id}))
        self.assertTrue(parsed["stale"])
        self.assertGreater(parsed["age_hours"], 24)
        self.assertIn("重新巡检", parsed["guidance"])
        self.assertIn("不要把旧数据说成当前状态", parsed["guidance"])

    def test_recent_status_intent_injects_inspection(self):
        _id, when = self.seed_inspection(hours_ago=30)
        result, captured = self.run_with_llm(
            "这台设备最近状态怎么样", f"结论：{when} 巡检 CPU 95%，数据已过期建议重巡。")
        system = captured["messages"][0]["content"]
        self.assertIn("最近巡检数据", system)
        self.assertIn(when, system)
        self.assertIn("已过期", system)
        self.assertEqual(result["context_used"]["kind"], "inspection")
        self.assertTrue(result["context_used"]["stale"])

    def test_search_inspection_annotated_with_knowledge_ref(self):
        self.seed_inspection(hours_ago=2)
        knowledge.create_drafts_from_inspection(
            1, [cpu_result(self.device_id)])
        draft = knowledge.list_entries(status="draft")[0]
        knowledge.publish_entry(draft["id"],
                                {"resolution": "display cpu-usage 定位进程"})
        hits = json.loads(agent.tool_search_inspection(
            self.ctx(), {"keyword": "CPU"}))
        self.assertEqual(len(hits), 1)
        self.assertIn("inspected_at", hits[0])
        self.assertEqual(hits[0]["channel"], "snmp")
        self.assertIsNotNone(hits[0]["knowledge_ref"])
        self.assertEqual(hits[0]["knowledge_ref"]["source_label"], "巡检草稿")


class TestKnowledgeDrafts(V192Base):
    def test_draft_created_and_deduped_same_feature(self):
        first = knowledge.create_drafts_from_inspection(
            1, [cpu_result(self.device_id, 95)])
        self.assertEqual(first["created"], 1)
        # 数值不同但同特征：不重复生成，只计数
        second = knowledge.create_drafts_from_inspection(
            2, [cpu_result(self.device_id, 97)])
        self.assertEqual(second, {"created": 0, "deduped": 1, "matched": 0})
        drafts = knowledge.list_entries(status="draft")
        self.assertEqual(len(drafts), 1)
        self.assertEqual(drafts[0]["occurrences"], 2)
        self.assertEqual(drafts[0]["source"], "inspection_draft")
        self.assertEqual(drafts[0]["category"], "CPU")
        self.assertIn("CPU 95%", drafts[0]["evidence"])

    def test_draft_evidence_redacted(self):
        result = cpu_result(
            self.device_id,
            raw_cpu="CPU 95%\npassword cipher $1a$TopSecret99\n"
                    "snmp-agent community read PrivateComm")
        knowledge.create_drafts_from_inspection(1, [result])
        evidence = knowledge.list_entries(status="draft")[0]["evidence"]
        self.assertNotIn("TopSecret99", evidence)
        self.assertNotIn("PrivateComm", evidence)
        self.assertIn("***", evidence)

    def test_publish_requires_resolution_then_published(self):
        knowledge.create_drafts_from_inspection(
            1, [cpu_result(self.device_id)])
        draft = knowledge.list_entries(status="draft")[0]
        with self.assertRaises(ValueError):
            knowledge.publish_entry(draft["id"])
        published = knowledge.publish_entry(
            draft["id"], {"resolution": "display cpu-usage 定位高占用进程",
                          "impact": "整机转发变慢",
                          "verification": "display cpu-usage 复测 <80%"})
        self.assertEqual(published["status"], "published")
        self.assertTrue(published["published_at"])
        # 已入库同特征再巡检：不生成草稿，计 matched
        again = knowledge.create_drafts_from_inspection(
            2, [cpu_result(self.device_id, 96)])
        self.assertEqual(again, {"created": 0, "deduped": 1, "matched": 1})

    def test_ignored_suppresses_regeneration_and_delete(self):
        knowledge.create_drafts_from_inspection(
            1, [cpu_result(self.device_id)])
        draft = knowledge.list_entries(status="draft")[0]
        knowledge.ignore_entry(draft["id"])
        again = knowledge.create_drafts_from_inspection(
            2, [cpu_result(self.device_id, 96)])
        self.assertEqual(again["created"], 0)
        knowledge.delete_entry(draft["id"])
        self.assertEqual(knowledge.list_entries(), [])
        # 删除后同特征可重新生成
        third = knowledge.create_drafts_from_inspection(
            3, [cpu_result(self.device_id, 96)])
        self.assertEqual(third["created"], 1)

    def test_parse_category_skipped(self):
        result = cpu_result(self.device_id)
        result["anomalies"] = [{"level": "warn", "category": "解析",
                                "message": "采集项 cpu 未结构化"}]
        outcome = knowledge.create_drafts_from_inspection(1, [result])
        self.assertEqual(outcome["created"], 0)

    def test_run_inspection_hook_creates_drafts(self):
        outcome = inspection.run_inspection([self.device_id], KEY, "admin")
        self.assertIn("knowledge_drafts", outcome)
        # 演示华为 CPU 87% 超警告阈值 + 接口 down 等异常应生成草稿
        self.assertGreaterEqual(outcome["knowledge_drafts"]["created"], 1)
        self.assertTrue(knowledge.list_entries(status="draft"))


class TestKnowledgeNotesAndSearch(V192Base):
    def test_chat_note_saved_structured_and_redacted(self):
        entry = knowledge.create_entry({
            "source": "chat_note", "title": "DHCP 拿不到地址处置",
            "category": "DHCP", "device_id": self.device_id,
            "feature": "终端 DHCP 获取不到地址，地址池耗尽",
            "impact": "新终端无法上网",
            "resolution": "display ip pool 查占用，扩容地址池；"
                          "password cipher ShouldNotLeak1",
            "verification": "终端重新获取地址成功",
            "question": "DHCP 拿不到地址怎么办",
            "answer": "查地址池占用率"}, username="admin")
        self.assertEqual(entry["status"], "published")
        self.assertEqual(entry["source_label"], "对话笔记")
        self.assertEqual(entry["device_name"], "核心交换机-华为")
        self.assertNotIn("ShouldNotLeak1", entry["resolution"])
        hits = kb.search("DHCP 地址池耗尽 获取不到地址")
        self.assertTrue(hits)
        self.assertEqual(hits[0]["source_type"], "knowledge_entry")
        self.assertEqual(hits[0]["source_label"], "对话笔记")

    def test_structured_entry_prioritized_over_manual(self):
        kb.ingest("华为手册.md",
                  "DHCP 地址池配置方法：进入系统视图配置地址池网段与租期，"
                  "终端获取地址失败时检查地址池。".encode(), KEY)
        knowledge.create_entry({
            "source": "chat_note", "title": "DHCP 地址池耗尽实战",
            "category": "DHCP", "feature": "DHCP 地址池耗尽终端获取不到地址",
            "resolution": "display ip pool 后扩容地址池"}, username="admin")
        hits = kb.search("DHCP 地址池 终端获取不到地址", top_k=5)
        self.assertGreaterEqual(len(hits), 2)
        self.assertEqual(hits[0]["source_type"], "knowledge_entry")
        manual = [h for h in hits if h["source_type"] == "manual"]
        self.assertTrue(manual)
        self.assertEqual(manual[0]["source_label"], "手册")

    def test_draft_not_searchable(self):
        knowledge.create_drafts_from_inspection(
            1, [cpu_result(self.device_id)])
        hits = kb.search("CPU 使用率 超过严重阈值")
        self.assertEqual(
            [h for h in hits if h["source_type"] == "knowledge_entry"], [])

    def test_signature_cross_device_interface(self):
        a = knowledge.signature_for(
            "光功率", "接口 GE0/0/3 收光功率 -26.0 dBm，低于警告阈值 -24 dBm")
        b = knowledge.signature_for(
            "光功率", "接口 XGE0/0/1 收光功率 -27.5 dBm，低于警告阈值 -24 dBm")
        self.assertEqual(a, b)


class TestEntryToPlaybook(V192Base):
    def make_entry(self):
        return knowledge.create_entry({
            "source": "chat_note", "title": "CPU 高处置套路",
            "category": "CPU", "device_id": self.device_id,
            "feature": "CPU 使用率过高",
            "resolution": ("1. display cpu-usage\n"
                           "2. display logbuffer | include CPU\n"
                           "3. system-view\n"
                           "4. storm-control broadcast min-rate 100\n"
                           "5. format flash:\n"
                           "观察五分钟"),
            "verification": "display cpu-usage 复测"}, username="admin")

    def test_preview_candidates_readonly_default_proposal_marked(self):
        entry = self.make_entry()
        preview = knowledge.playbook_preview(entry["id"])
        by_command = {c["command"]: c for c in preview["candidates"]}
        self.assertTrue(by_command["display cpu-usage"]["selected"])
        self.assertEqual(by_command["display cpu-usage"]["kind"], "readonly")
        self.assertFalse(
            by_command["storm-control broadcast min-rate 100"]["selected"])
        self.assertEqual(
            by_command["storm-control broadcast min-rate 100"]["kind"],
            "proposal")
        self.assertNotIn("format flash:", by_command)  # 灾难级剔除

    def test_create_requires_confirm(self):
        entry = self.make_entry()
        with self.assertRaises(ValueError):
            knowledge.create_playbook_from_entry(
                entry["id"], {"commands": ["display cpu-usage"]})

    def test_generated_playbook_runs_proposal_not_executed(self):
        entry = self.make_entry()
        meta = knowledge.create_playbook_from_entry(entry["id"], {
            "confirm": True, "name": "CPU 高检查",
            "commands": ["display cpu-usage",
                         "storm-control broadcast min-rate 100"]},
            username="admin")
        self.assertEqual(meta["source"], "custom")
        self.assertEqual(meta["source_entry_id"], entry["id"])
        self.assertIn(meta["key"],
                      [p["key"] for p in playbooks.list_playbooks()])
        result = playbooks.run_playbook(meta["key"], self.device_id,
                                        KEY, "admin")
        readonly = [s for s in result["steps"] if s["kind"] == "readonly"]
        proposal = [s for s in result["steps"] if s["kind"] == "proposal"]
        self.assertTrue(readonly[0]["output"])
        self.assertEqual(proposal[0]["output"], "")
        self.assertIn("未在剧本中执行", proposal[0]["finding"])
        self.assertIn("提案步", result["conclusion"])
        self.assertIn("context", result)

    def test_custom_playbook_edit_delete_and_disaster_rejected(self):
        with self.assertRaises(ValueError):
            playbooks.create_custom_playbook(
                "坏剧本", steps=[{"command": "format flash:"}])
        meta = playbooks.create_custom_playbook(
            "巡检小套路", steps=[{"command": "display version"}],
            username="admin")
        updated = playbooks.update_custom_playbook(meta["id"], {
            "name": "巡检小套路 v2",
            "steps": [{"command": "display version"},
                      {"command": "lldp enable"}]}, username="admin")
        self.assertEqual(updated["name"], "巡检小套路 v2")
        self.assertEqual(updated["steps"][1]["kind"], "proposal")
        playbooks.delete_custom_playbook(meta["id"], username="admin")
        self.assertNotIn(meta["key"],
                         [p["key"] for p in playbooks.list_playbooks()])


class TestApiAndFrontend(V192Base):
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
        for table in ("custom_playbooks", "kb_entries",
                      "command_approvals"):
            db.execute(f"DELETE FROM {table}")
        reset_mock_state()

    def test_followup_click_paths_via_workbench_exec(self):
        # 只读建议点击：直达执行
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.device["id"], "command": "display cpu-usage",
            "source": "manual", "context": "Agent 后续建议：查看 CPU"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["kind"], "executed")
        # 变更建议点击：建审批单不执行
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.device["id"], "command": "",
            "command_sequence": ["system-view", "lldp enable", "quit"],
            "source": "manual", "context": "Agent 后续建议：提案开启 LLDP"})
        self.assertEqual(resp.json()["kind"], "pending")
        self.assertTrue(resp.json()["approval_id"])
        # 灾难级（篡改前端也拦）：硬拦截可见
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.device["id"], "command": "format flash:",
            "source": "manual"})
        self.assertEqual(resp.json()["kind"], "blocked")

    def test_kb_entries_api_lifecycle(self):
        knowledge.create_drafts_from_inspection(
            1, [cpu_result(self.device["id"])])
        resp = self.client.get("/api/kb/entries", params={"status": "draft"})
        self.assertEqual(resp.status_code, 200, resp.text)
        draft = resp.json()["entries"][0]
        # 未补处置入库被拒
        resp = self.client.post(f"/api/kb/entries/{draft['id']}/publish",
                                json={})
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post(f"/api/kb/entries/{draft['id']}/publish",
                                json={"resolution": "display cpu-usage"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["status"], "published")
        # 对话笔记
        resp = self.client.post("/api/kb/entries", json={
            "source": "chat_note", "title": "笔记", "category": "CPU",
            "device_id": self.device["id"], "feature": "CPU 高",
            "resolution": "display cpu-usage", "question": "CPU 高？",
            "answer": "查进程"})
        self.assertEqual(resp.status_code, 200, resp.text)
        note_id = resp.json()["id"]
        # 转剧本预览 + 生成
        resp = self.client.post(
            f"/api/kb/entries/{note_id}/playbook-preview", json={})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["candidates"])
        resp = self.client.post(f"/api/kb/entries/{note_id}/to-playbook",
                                json={"commands": ["display cpu-usage"],
                                      "confirm": True, "name": "笔记剧本"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["source"], "custom")
        resp = self.client.get("/api/playbooks")
        self.assertIn("custom", [p.get("source") for p in resp.json()])
        # 删除条目
        resp = self.client.delete(f"/api/kb/entries/{note_id}")
        self.assertEqual(resp.status_code, 200)

    def test_readonly_cannot_write_entries(self):
        self.client.post("/api/users", json={
            "username": "viewer192", "password": "ViewerPass#2026",
            "role": "readonly"})
        viewer = TestClient(app)
        viewer.__enter__()
        try:
            resp = viewer.post("/api/auth/login", json={
                "username": "viewer192", "password": "ViewerPass#2026"})
            self.assertEqual(resp.status_code, 200, resp.text)
            resp = viewer.post("/api/kb/entries", json={
                "source": "chat_note", "feature": "x",
                "resolution": "display version"})
            self.assertIn(resp.status_code, (401, 403))
            resp = viewer.get("/api/kb/entries")
            self.assertEqual(resp.status_code, 200)
        finally:
            viewer.__exit__(None, None, None)

    def test_frontend_hooks_present(self):
        html = (ROOT / "app" / "static" / "index.html").read_text(
            encoding="utf-8")
        for hook in ("followup_commands", "runFollowup", "保存为排障笔记",
                     "带入对话分析", "pendingPlaybookContext",
                     "kb-drafts", "publishKbEntry", "openEntryToPlaybook",
                     "custom-playbook-card", "proposePlaybookStep",
                     "knowledge_drafts"):
            self.assertIn(hook, html)


if __name__ == "__main__":
    unittest.main()
