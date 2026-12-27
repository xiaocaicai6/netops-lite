"""v3.0.3 回归：空气泡可见文本判定、Provider 畸形 JSON 防御、
fabric 双路径/GID IP/状态绑定、活动流内层判定、测速 sanity 与
usage 合理性、service_status 精确匹配、nccl_env 一致性、
_http_json 重定向 SSRF 防护。

口径：薄 harness 厚模型、无配方、任何一轮不许空气泡、回答精炼、
无法判定不报 ok/成功。正常演示集群/正常回复不误伤。
运行：python -m unittest tests.test_v303_cluster_agent -v
"""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v303-"))

from app import agent, cluster_ops, llm, targets  # noqa: E402
from tests.test_v250_llm_first import LlmFirstBase, tool_call  # noqa: E402
from tests.test_v301_cluster_ops import (  # noqa: E402
    BRIDGE_OK, IFACE_OK, MODELS_BODY, PING_OK, chat_body, run_service)

EMPTY = {"content": "", "tool_calls": [], "finish_reason": "stop",
         "reasoning_content": "", "usage": {}}


class AgentScriptBase(LlmFirstBase):
    def run_script(self, script, message):
        calls = []

        def fake(config, messages, tools):
            calls.append(messages)
            item = script.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        with mock.patch.object(agent.llm, "get_llm_config",
                               return_value={"provider": "custom",
                                             "model": "fake-flash",
                                             "channel_name": "默认通道"}), \
                mock.patch.object(agent.llm, "check_available",
                                  return_value=(True, "")), \
                mock.patch.object(agent.llm, "chat_completion",
                                  side_effect=fake):
            return agent.run_agent(self.ctx(), [], message), calls


class TestSubstantiveReply(AgentScriptBase):
    def test_visible_empty_forms(self):
        for text in ("", "  ", "。", "👍👍", "✓✓", "##\n---",
                     "|  |  |\n|---|---|\n|  |  |",
                     "- [ ]\n- [ ]", "```\n```", "```python\n```",
                     "​‌﻿", "́́", "&nbsp;",
                     "<br><div></div>", "![](http://x/y.png)",
                     "[ ](http://x)", "嗯嗯", "啊", "hmm",
                     "---\n***", "> \n> ", "** **",
                     "（模型未返回内容）", None, 123, ["好的"]):
            self.assertFalse(agent._is_substantive_reply(text),
                             repr(text))

    def test_short_confirmations_pass(self):
        for text in ("好的", "已完成", "ok", "OK。", "是", "否", "42",
                     "好", "可以", "收到", "完成", "结论：链路正常。",
                     "## 结论", "| 状态 | 正常 |\n|---|---|",
                     "ありがとうございます。", "감사합니다."):
            self.assertTrue(agent._is_substantive_reply(text),
                            repr(text))

    def test_short_confirmation_no_rerun(self):
        for reply in ("好的", "ok", "已完成"):
            result, calls = self.run_script(
                [{"content": reply, "tool_calls": []}], "确认一下")
            self.assertEqual(len(calls), 1, reply)
            self.assertIn(reply, result["reply"])

    def test_markdown_empty_then_conclusion(self):
        script = [{"content": "|  |  |\n|---|---|\n|  |  |",
                   "tool_calls": []},
                  {"content": "结论：fabric 双路径均通。", "tool_calls": []}]
        result, calls = self.run_script(script, "fabric 通吗")
        self.assertEqual(len(calls), 2)
        self.assertIn("结论", result["reply"])

    def test_emoji_only_then_conclusion(self):
        script = [{"content": "👍👍", "tool_calls": []},
                  {"content": "结论：已确认，方案为先巡检再提案。",
                   "tool_calls": []}]
        result, calls = self.run_script(script, "看看状态")
        self.assertEqual(len(calls), 2)
        self.assertIn("结论", result["reply"])


class TestLlmMalformed(AgentScriptBase):
    def test_openai_malformed_payloads(self):
        base_msg = {"content": "结论正常。", "tool_calls": []}
        cases = [
            [], {"choices": {}}, {"choices": []},
            {"choices": ["x"]},
            {"choices": [{"message": "x"}]},
            {"choices": [{"message": {**base_msg, "content": {"a": 1}}}]},
            {"choices": [{"message": {**base_msg, "content": 123}}]},
            {"choices": [{"message": {**base_msg, "content": [123]}}]},
            {"choices": [{"message": {**base_msg, "content": [
                {"type": "text", "text": 123}]}}]},
            {"choices": [{"message": {
                **base_msg, "reasoning_content": {"x": 1}}}]},
            {"choices": [{"message": {
                **base_msg, "reasoning_content": ["想"]}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": {}}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": "x"}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": ["x"]}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": [
                {"id": "1", "function": "list_targets"}]}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": [
                {"id": "1"}]}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": [
                {"id": "1", "function": {"name": 123,
                                         "arguments": "{}"}}]}}]},
            {"choices": [{"message": {**base_msg, "tool_calls": [
                {"id": "1", "function": {"name": "list_targets",
                                         "arguments": 123}}]}}]},
            {"choices": [{"message": base_msg, "finish_reason": 123}]},
            {"choices": [{"message": base_msg}], "usage": "x"},
            {"error": {"message": "boom"}, "choices": []},
        ]
        for payload in cases:
            with self.assertRaises(llm.LLMError, msg=repr(payload)):
                llm.parse_openai_response(payload)

    def test_openai_normal_variants_pass(self):
        out = llm.parse_openai_response({"choices": [{
            "finish_reason": "tool_calls",
            "message": {"content": None, "reasoning_content": "想…",
                        "tool_calls": [{
                            "id": "c1", "type": "function",
                            "function": {"name": "list_targets",
                                         "arguments": {"a": 1}}}]}}],
            "usage": {"total_tokens": 10}})
        self.assertEqual(out["content"], "")
        self.assertEqual(out["tool_calls"][0]["function"]["arguments"],
                         '{"a": 1}')
        out = llm.parse_openai_response({"choices": [{"message": {
            "content": [{"type": "text", "text": "结论"},
                        {"type": "output_text", "text": "正常。"}]}}]})
        self.assertEqual(out["content"], "结论正常。")

    def test_anthropic_malformed_payloads(self):
        cases = [
            [], {"content": "结论"}, {"content": ["x"]},
            {"content": [{"type": "text", "text": 123}]},
            {"content": [{"type": "thinking", "thinking": {"x": 1}}]},
            {"content": [{"type": "tool_use", "id": "t1",
                          "name": "list_targets", "input": "x"}]},
            {"content": [{"type": "tool_use", "id": "t1",
                          "name": 123, "input": {}}]},
            {"content": [{"type": "tool_use",
                          "name": "list_targets", "input": {}}]},
            {"content": [{"type": "mystery", "text": "x"}]},
            {"content": [{"type": "text", "text": "结论"}],
             "stop_reason": 123},
            {"content": [{"type": "text", "text": "结论"}],
             "usage": []},
            {"error": {"message": "boom"}, "content": []},
        ]
        for payload in cases:
            with self.assertRaises(llm.LLMError, msg=repr(payload)):
                llm.parse_anthropic_response(payload)

    def test_anthropic_normal_passes(self):
        out = llm.parse_anthropic_response({
            "stop_reason": "tool_use", "usage": {"output_tokens": 9},
            "content": [{"type": "thinking", "thinking": "想…"},
                        {"type": "redacted_thinking", "data": "x"},
                        {"type": "text", "text": "结论。"},
                        {"type": "tool_use", "id": "t1",
                         "name": "list_targets", "input": {}}]})
        self.assertEqual(out["content"], "结论。")
        self.assertEqual(out["tool_calls"][0]["function"]["name"],
                         "list_targets")

    def test_anthropic_chat_malformed_is_llm_error(self):
        class Resp:
            status_code = 200
            text = ""

            def json(self):
                return {"content": "不是数组"}

        config = {"provider": "anthropic", "protocol": "anthropic",
                  "model": "claude-sonnet-4-5",
                  "base_url": "https://api.anthropic.com",
                  "api_key": "k", "temperature": 0.2}
        with mock.patch.object(llm, "_http", return_value=Resp()):
            with self.assertRaises(llm.LLMError):
                llm.chat_completion(config, [{"role": "user",
                                              "content": "hi"}])

    def test_agent_malformed_after_tool_keeps_facts(self):
        for bad in ({"content": 123, "tool_calls": []},
                    {"content": "", "tool_calls": [],
                     "reasoning_content": {"x": 1}},
                    RuntimeError("provider 炸了")):
            script = [tool_call("list_targets", {}), bad]
            result, _ = self.run_script(script, "集群现在什么状态")
            self.assertIn("已查到", result["reply"], bad)
            self.assertIn("可执行方案", result["reply"], bad)
            self.assertEqual(len(result["tool_trace"]), 1, bad)
            self.assertIsNotNone(result["llm_error"], bad)

    def test_agent_malformed_tool_call_recovers(self):
        script = [{"content": "", "tool_calls": [
                       {"id": "c1", "function": "oops"}]},
                  {"content": "结论：工具调用畸形，已按现有信息给出方案。",
                   "tool_calls": []}]
        result, calls = self.run_script(script, "看看目标")
        self.assertEqual(len(calls), 2)
        self.assertIn("结论", result["reply"])
        self.assertEqual(result["tool_trace"][0]["status"], "error")


# ------------------------------------------------------------ fabric 夹具

def node_out(ips, gid_ips=None, mtu=9000, down=False, extra_link="",
             rdma=True):
    lines = []
    ifaces = ["enp1s0f0np0", "enP2p1s0f0np0"][:len(ips)]
    for iface in ifaces:
        if down:
            lines.append(f"2: {iface}: <BROADCAST,MULTICAST> "
                         f"mtu {mtu} qdisc mq state DOWN")
        else:
            lines.append(f"2: {iface}: <BROADCAST,MULTICAST,UP,"
                         f"LOWER_UP> mtu {mtu} qdisc mq state UP")
    if extra_link:
        lines.append(extra_link)
    for iface, ip in zip(ifaces, ips):
        lines.append(f"{iface} UP {ip}/24")
    if rdma:
        for iface in ifaces:
            dev = "roc" + iface[1:]
            lines.append(f"{dev} port 1 ==> {iface} (Up)")
    gid_list = gid_ips if gid_ips is not None else ips
    for idx, ip in enumerate(gid_list):
        # 双口 GID 分别在各自 HCA 上（与真机 show_gids 一致）
        dev = "rocep1s0f0" if idx == 0 else "roceP2p1s0f0"
        lines.append(f"{dev}  1   3   ::ffff:{ip}   {ip}   v2")
    return "\n".join(lines)


def members2(dual=False):
    if dual:
        return [{"id": 1, "name": "spark-1", "role": "head",
                 "fabric_ips": ["10.20.1.11", "10.20.2.11"]},
                {"id": 2, "name": "spark-2", "role": "worker",
                 "fabric_ips": ["10.20.1.12", "10.20.2.12"]}]
    return [{"id": 1, "name": "spark-1", "role": "head",
             "fabric_ips": ["10.20.1.11"]},
            {"id": 2, "name": "spark-2", "role": "worker",
             "fabric_ips": ["10.20.1.12"]}]


def run_fabric(members, node_outputs, switch_outputs=None,
               ping_handler=None):
    cluster = {"id": 7, "name": "测试集群", "members": members,
               "switch_device_id": 99, "service": {}, "is_mock": False}
    outputs = switch_outputs or {
        "/interface/bridge/port/print": BRIDGE_OK,
        "/interface/print": IFACE_OK}
    ping_cmds = []

    class FakeTransport:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def run_command(self, cmd):
            return outputs.get(cmd, "")

    def fake_run_host(row, command, password="", timeout=120):
        if command.startswith("ping"):
            ping_cmds.append(command)
            if ping_handler:
                output, exit_code = ping_handler(command)
            else:
                output, exit_code = PING_OK, 0
            return {"output": output, "exit_code": exit_code,
                    "timeout": False}
        result = node_outputs[row["id"]]
        if isinstance(result, str):
            result = {"output": result, "exit_code": 0,
                      "timeout": False}
        return result

    with mock.patch.object(cluster_ops.targets, "get_cluster",
                           return_value=cluster), \
            mock.patch.object(cluster_ops.targets, "get_host_row",
                              side_effect=lambda hid: {"id": hid}), \
            mock.patch.object(cluster_ops.targets, "host_password",
                              return_value=""), \
            mock.patch.object(cluster_ops.db, "query_one",
                              return_value={"id": 99,
                                            "vendor": "mikrotik",
                                            "password_enc": ""}), \
            mock.patch.object(cluster_ops, "make_transport",
                              return_value=FakeTransport()), \
            mock.patch.object(cluster_ops, "run_host_command",
                              side_effect=fake_run_host):
        return cluster_ops.fabric_checks(7), ping_cmds


def find_check(result, needle):
    return next(c for c in result["checks"] if needle in c["name"])


class TestFabricV303(unittest.TestCase):
    def test_happy_correct_gid_ip_all_ok(self):
        result, _ = run_fabric(members2(), {
            1: node_out(["10.20.1.11"]),
            2: node_out(["10.20.1.12"])})
        self.assertTrue(result["ok"], result["checks"])
        self.assertEqual(result["anomalies"], [])

    def test_dual_path_all_ips_pinged_second_path_failure(self):
        def ping(command):
            if command.endswith("10.20.2.12"):
                return ("3 packets transmitted, 0 received, "
                        "100% packet loss", 1)
            return PING_OK, 0

        result, cmds = run_fabric(members2(dual=True), {
            1: node_out(["10.20.1.11", "10.20.2.11"]),
            2: node_out(["10.20.1.12", "10.20.2.12"])},
            ping_handler=ping)
        self.assertEqual(len(cmds), 4)
        for ip in ("10.20.1.11", "10.20.2.11",
                   "10.20.1.12", "10.20.2.12"):
            self.assertTrue(any(c.endswith(ip) for c in cmds), ip)
        self.assertEqual(find_check(result, "巨帧 ping")["status"],
                         "crit")
        self.assertFalse(result["ok"])

    def test_single_member_ping_untested_not_ok(self):
        members = members2()[:1]
        switch = {
            "/interface/bridge/port/print":
                "Flags: H - HW-OFFLOAD\n"
                " 0  H qsfp28-1-1  bridge1  yes    1",
            "/interface/print":
                " # NAME TYPE ACTUAL-MTU L2MTU MAX-L2MTU\n"
                " 1 RS qsfp28-1-1 ether 9000 9216 9216"}
        result, cmds = run_fabric(
            members, {1: node_out(["10.20.1.11"])},
            switch_outputs=switch)
        self.assertEqual(cmds, [])
        ping = find_check(result, "巨帧 ping")
        self.assertEqual(ping["status"], "unknown")
        self.assertIn("未测", ping["detail"])
        self.assertFalse(result["ok"])

    def test_ping_sent_mismatch_unknown_not_crit(self):
        result, _ = run_fabric(
            members2(),
            {1: node_out(["10.20.1.11"]), 2: node_out(["10.20.1.12"])},
            ping_handler=lambda c: (
                "1 packets transmitted, 1 received, 0% packet loss", 0))
        ping = find_check(result, "巨帧 ping")
        self.assertEqual(ping["status"], "unknown")
        self.assertIn("sent=1", ping["detail"])
        self.assertFalse(cluster_ops.parse_ping(
            "1 packets transmitted, 1 received, 0% packet loss",
            expected_sent=3)["ok"])

    def test_ping_summary_missing_unknown(self):
        result, _ = run_fabric(
            members2(),
            {1: node_out(["10.20.1.11"]), 2: node_out(["10.20.1.12"])},
            ping_handler=lambda c: ("PING 10.20.1.12: 56 bytes", 0))
        self.assertEqual(find_check(result, "巨帧 ping")["status"],
                         "unknown")

    def test_gid_ip_swapped_or_duplicated_crit(self):
        for gid1, gid2 in ((["10.20.1.12"], ["10.20.1.11"]),
                           (["10.20.1.11"], ["10.20.1.11"])):
            result, _ = run_fabric(members2(), {
                1: node_out(["10.20.1.11"], gid_ips=gid1),
                2: node_out(["10.20.1.12"], gid_ips=gid2)})
            self.assertEqual(find_check(result, "GID")["status"],
                             "crit", (gid1, gid2))
            self.assertFalse(result["ok"])

    def test_gid_second_path_missing_unknown(self):
        result, _ = run_fabric(members2(dual=True), {
            1: node_out(["10.20.1.11", "10.20.2.11"],
                        gid_ips=["10.20.1.11"]),
            2: node_out(["10.20.1.12", "10.20.2.12"])})
        self.assertEqual(find_check(result, "GID")["status"],
                         "unknown")

    def test_bridge_xh_ih_disabled_not_ok(self):
        for flags in ("XH", "IH"):
            switch = {
                "/interface/bridge/port/print":
                    "Flags: X - DISABLED, I - INACTIVE, H - HW-OFFLOAD\n"
                    f" 0 {flags} qsfp28-1-1  bridge1  yes    1\n"
                    " 1  H qsfp28-1-2  bridge1  yes    1",
                "/interface/print": IFACE_OK}
            result, _ = run_fabric(
                members2(),
                {1: node_out(["10.20.1.11"]),
                 2: node_out(["10.20.1.12"])},
                switch_outputs=switch)
            bridge = find_check(result, "桥硬件卸载")
            self.assertNotEqual(bridge["status"], "ok", flags)
            self.assertIn("qsfp28-1-1", bridge["detail"])
            self.assertFalse(result["ok"])

    def test_switch_iface_down_and_actual_mtu_1500_not_ok(self):
        for iface_out in (
                " # NAME TYPE ACTUAL-MTU L2MTU MAX-L2MTU\n"
                " 1  S qsfp28-1-1 ether 9000 9216 9216\n"
                " 2 RS qsfp28-1-2 ether 9000 9216 9216",
                " # NAME TYPE ACTUAL-MTU L2MTU MAX-L2MTU\n"
                " 1 RS qsfp28-1-1 ether 1500 9216 9216\n"
                " 2 RS qsfp28-1-2 ether 9000 9216 9216"):
            switch = {"/interface/bridge/port/print": BRIDGE_OK,
                      "/interface/print": iface_out}
            result, _ = run_fabric(
                members2(),
                {1: node_out(["10.20.1.11"]),
                 2: node_out(["10.20.1.12"])},
                switch_outputs=switch)
            self.assertNotEqual(find_check(result, "L2MTU")["status"],
                                "ok", iface_out)
            self.assertFalse(result["ok"])

    def test_node_iface_down_mtu9000_not_ok(self):
        result, _ = run_fabric(members2(), {
            1: node_out(["10.20.1.11"]),
            2: node_out(["10.20.1.12"], down=True)})
        mtu = find_check(result, "spark-2 高速接口 MTU")
        self.assertEqual(mtu["status"], "warn")
        self.assertIn("DOWN", mtu["detail"])

    def test_unrelated_iface_mtu9000_cannot_impersonate(self):
        extra = ("9: enp9s0f0np0: <BROADCAST,MULTICAST,UP,LOWER_UP> "
                 "mtu 9000 qdisc mq state UP")
        result, _ = run_fabric(members2(), {
            1: node_out(["10.20.1.11"]),
            2: node_out(["10.20.1.12"], mtu=1500, extra_link=extra)})
        self.assertEqual(
            find_check(result, "spark-2 高速接口 MTU")["status"],
            "warn")


class TestActivityStream(unittest.TestCase):
    def test_fabric_warn_shows_warning_not_done(self):
        result = json.dumps({"ok": False, "check": "fabric",
                             "message": "fabric 核查未通过",
                             "result": {"ok": False, "anomalies": [
                                 {"level": "warn",
                                  "message": "巨帧 ping 未测"}]}},
                            ensure_ascii=False)
        entry = agent._trace_entry("cluster_checks",
                                   {"check": "fabric"}, result)
        self.assertEqual(entry["status"], "warning")
        self.assertTrue(entry["attention"])
        self.assertEqual(entry["anomaly_count"], 1)

    def test_benchmark_failure_shows_error(self):
        result = json.dumps({"ok": False, "check": "benchmark",
                             "result": {"ok": False,
                                        "detail": "输出塌缩"}},
                            ensure_ascii=False)
        entry = agent._trace_entry("cluster_checks",
                                   {"check": "benchmark"}, result)
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["status_label"], "未通过")

    def test_fabric_crit_shows_error_and_ok_stays_ok(self):
        crit = json.dumps({"ok": False, "check": "fabric",
                           "result": {"ok": False, "anomalies": [
                               {"level": "crit",
                                "message": "ping 失败"}]}},
                          ensure_ascii=False)
        self.assertEqual(agent._trace_entry(
            "cluster_checks", {"check": "fabric"}, crit)["status"],
            "error")
        ok = json.dumps({"ok": True, "check": "fabric",
                         "result": {"ok": True, "anomalies": []}},
                        ensure_ascii=False)
        self.assertEqual(agent._trace_entry(
            "cluster_checks", {"check": "fabric"}, ok)["status"], "ok")

    def test_tool_cluster_checks_outer_ok_reflects_inner(self):
        with mock.patch.object(
                cluster_ops, "fabric_checks",
                return_value={"ok": False, "checks": [],
                              "anomalies": [{"level": "warn",
                                             "message": "未测"}]}):
            out = json.loads(agent.tool_cluster_checks(
                {"cluster_id": 7, "fernet_key": None, "username": ""},
                {"cluster_id": 7, "check": "fabric"}))
        self.assertFalse(out["ok"])
        self.assertIn("未通过", out["message"])


class TestSanityUsageService(unittest.TestCase):
    def test_sanity_long_period_and_numbered_sentence(self):
        unit = "".join(chr(0x4E00 + i) for i in range(80))
        self.assertFalse(
            cluster_ops.check_output_sanity(unit * 3)["ok"])
        numbered = "".join(
            f"{i}. 这是一段完整的网络运维说明文字内容。"
            for i in range(1, 6))
        self.assertFalse(
            cluster_ops.check_output_sanity(numbered)["ok"])

    def test_sanity_token_sequence_and_rotation(self):
        self.assertFalse(cluster_ops.check_output_sanity(
            " ".join(f"token{i}" for i in range(50)))["ok"])
        self.assertFalse(cluster_ops.check_output_sanity(
            "alpha beta gamma " * 10)["ok"])

    def test_sanity_kana_hangul_and_listing_not_killed(self):
        for text in ("ありがとうございます。",
                     "안녕하세요, 감사합니다.",
                     "こんにちは、今日は良い天気ですね。",
                     "检查清单：" + "，".join(
                         f"第{i}项核对接口速率与错误计数"
                         for i in range(12)) + "。"):
            self.assertTrue(
                cluster_ops.check_output_sanity(text)["ok"], text)

    def test_benchmark_usage_fake_throughput_rejected(self):
        for tokens in (128, 100000):
            result = run_service(
                [chat_body(), chat_body(reply="ok", tokens=tokens)],
                cluster_ops.service_benchmark, concurrency=1)
            self.assertFalse(result["ok"], result)
            self.assertIsNone(result["aggregate_tok_s"])
            self.assertIsNone(result["single_stream_tok_s"])
            self.assertIn("completion_tokens", result["detail"])

    def test_benchmark_content_non_string_no_type_error(self):
        for reply in (123, [{"type": "text", "text": 123}],
                      {"text": "x"}):
            result = run_service(
                [chat_body(), chat_body(reply=reply, tokens=20)],
                cluster_ops.service_benchmark, concurrency=1)
            self.assertFalse(result["ok"], result)
            self.assertIsNone(result["aggregate_tok_s"])

    def test_benchmark_warmup_error_200_not_pass(self):
        result = run_service(
            [json.dumps({"error": {"message": "model loading"}})],
            cluster_ops.service_benchmark, concurrency=1)
        self.assertFalse(result["ok"])
        self.assertIn("预热", result["detail"])
        self.assertIn("error", result["detail"])
        self.assertIsNone(result["aggregate_tok_s"])

    def test_benchmark_normal_not_killed(self):
        result = run_service(
            [chat_body(), chat_body(
                reply="网络运维说明：先确认链路与接口状态，再核对路由"
                      "与策略，变更前备份配置并走审批。",
                finish="length", tokens=64)],
            cluster_ops.service_benchmark, concurrency=1)
        self.assertTrue(result["ok"], result)
        self.assertIsNotNone(result["aggregate_tok_s"])

    def test_health_model_name_mismatch(self):
        result = run_service(
            [json.dumps({"data": [{"id": "other-model"}]}),
             chat_body()],
            cluster_ops.service_health)
        self.assertFalse(result["ok"])
        self.assertIn("配置模型", result["detail"])

    def test_health_normal_not_killed(self):
        result = run_service([MODELS_BODY, chat_body()],
                             cluster_ops.service_health)
        self.assertTrue(result["ok"], result)

    def _service_status(self, outputs):
        cluster = {"id": 7, "members": [
            {"id": 1, "name": "spark-1", "role": "head"},
            {"id": 2, "name": "spark-2", "role": "worker"}],
            "service": {"container": "inference"}}

        def fake_run(row, command, password="", timeout=20):
            return outputs[row["id"]]

        with mock.patch.object(cluster_ops.targets, "get_cluster",
                               return_value=cluster), \
                mock.patch.object(cluster_ops.targets, "get_host_row",
                                  side_effect=lambda hid: {"id": hid}), \
                mock.patch.object(cluster_ops.targets, "host_password",
                                  return_value=""), \
                mock.patch.object(cluster_ops, "run_host_command",
                                  side_effect=fake_run):
            return cluster_ops.service_status(7)

    def test_service_status_exact_name_and_restarting(self):
        up = {"output": "inference img Up 5 minutes",
              "exit_code": 0, "timeout": False}
        restarting = {
            "output": "inference-old img Up 5 minutes\n"
                      "inference img Restarting (1) 3 seconds ago",
            "exit_code": 0, "timeout": False}
        result = self._service_status({1: up, 2: restarting})
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["nodes"][1]["container_running"])
        # 只有同名前缀旧容器在跑也不算
        only_old = {"output": "inference-old img Up 5 minutes",
                    "exit_code": 0, "timeout": False}
        result = self._service_status({1: only_old, 2: only_old})
        self.assertEqual(result["status"], "stopped")

    def test_service_status_exit_and_timeout_unknown(self):
        up = {"output": "inference img Up 5 minutes",
              "exit_code": 0, "timeout": False}
        for bad in ({"output": "inference img Up 5 minutes",
                     "exit_code": 1, "timeout": False},
                    {"output": "inference img Up 5 minutes",
                     "exit_code": None, "timeout": True}):
            result = self._service_status({1: up, 2: bad})
            self.assertNotEqual(result["status"], "running")
            self.assertEqual(result["nodes"][1]["status"], "unknown")
            self.assertFalse(result["nodes"][1]["container_running"])

    def _nccl(self, outputs):
        cluster = {"id": 7, "members": [
            {"id": 1, "name": "spark-1", "role": "head"},
            {"id": 2, "name": "spark-2", "role": "worker"}]}

        def fake_run(row, command, password="", timeout=20):
            return outputs[row["id"]]

        with mock.patch.object(cluster_ops.targets, "get_cluster",
                               return_value=cluster), \
                mock.patch.object(cluster_ops.targets, "get_host_row",
                                  side_effect=lambda hid: {"id": hid}), \
                mock.patch.object(cluster_ops.targets, "host_password",
                                  return_value=""), \
                mock.patch.object(cluster_ops, "run_host_command",
                                  side_effect=fake_run):
            return cluster_ops.nccl_env_check(7)

    def test_nccl_env_inconsistent_and_missing_marked(self):
        env = ("NCCL_IB_HCA=rocep1s0f0\nNCCL_IB_GID_INDEX={}\n"
               "NCCL_IB_TC=106\nNCCL_SOCKET_IFNAME=enp1s0f0np0\n"
               "GLOO_SOCKET_IFNAME=enp1s0f0np0")
        result = self._nccl({
            1: {"output": env.format(3), "exit_code": 0,
                "timeout": False},
            2: {"output": env.format(4), "exit_code": 0,
                "timeout": False}})
        self.assertFalse(result["ok"])
        self.assertIn("NCCL_IB_GID_INDEX",
                      result["inconsistent_keys"])
        self.assertTrue(result["anomalies"])
        result = self._nccl({
            1: {"output": env.format(3), "exit_code": 0,
                "timeout": False},
            2: {"output": "", "exit_code": 1, "timeout": False}})
        self.assertFalse(result["ok"])
        self.assertTrue(result["nodes"][1]["missing"])
        result = self._nccl({
            1: {"output": env.format(3), "exit_code": 0,
                "timeout": False},
            2: {"output": env.format(3), "exit_code": 0,
                "timeout": False}})
        self.assertTrue(result["ok"], result)


class TestHttpRedirect(unittest.TestCase):
    def test_redirect_allowed_rules(self):
        self.assertTrue(cluster_ops._redirect_allowed(
            "http://192.168.1.11:30000/v1/models", "/v1/models/"))
        self.assertTrue(cluster_ops._redirect_allowed(
            "http://svc.local:30000/v1/models",
            "https://svc.local/v1/models"))
        self.assertFalse(cluster_ops._redirect_allowed(
            "http://svc.local/v1/models",
            "http://169.254.169.254/latest/meta-data/"))
        self.assertFalse(cluster_ops._redirect_allowed(
            "https://example.com/check", "http://192.168.1.1/admin"))
        self.assertFalse(cluster_ops._redirect_allowed(
            "https://svc.local/v1/models", "http://svc.local/v1/models"))

    def test_validate_url_rejects_file_and_metadata(self):
        for url in ("file:///etc/passwd",
                    "http://169.254.169.254/latest/meta-data/",
                    "http://metadata.google.internal/computeMetadata/",
                    "gopher://example.com/"):
            with self.assertRaises(ValueError, msg=url):
                cluster_ops._validate_http_url(url)
        # 内网推理服务地址不误伤
        cluster_ops._validate_http_url("http://192.168.1.11:30000/v1")

    def test_http_json_redirect_integration(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redir-meta":
                    self.send_response(302)
                    self.send_header(
                        "Location",
                        "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                elif self.path == "/redir-same":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                    self.end_headers()
                else:
                    body = b'{"data": []}'
                    self.send_response(200)
                    self.send_header("Content-Type",
                                     "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            ok = cluster_ops._http_json(f"{base}/redir-same",
                                        timeout=5)
            self.assertEqual(ok["status"], 200)
            with self.assertRaises(
                    (urllib.error.HTTPError, ValueError)):
                cluster_ops._http_json(f"{base}/redir-meta", timeout=5)
        finally:
            server.shutdown()
            server.server_close()


class TestDemoClusterNotHurt(LlmFirstBase):
    def test_demo_cluster_fabric_health_benchmark(self):
        seed = targets.seed_demo_cluster(username="admin")
        cluster_id = seed["cluster_id"]
        fabric = cluster_ops.fabric_checks(cluster_id)
        self.assertTrue(fabric["ok"], fabric["checks"])
        self.assertEqual(fabric["anomalies"], [])
        ping = find_check(fabric, "巨帧 ping")
        self.assertIn("24/24", ping["detail"])
        nccl = cluster_ops.nccl_env_check(cluster_id)
        self.assertTrue(nccl["ok"], nccl)
        from app.host_transport import _mock_state
        for host_id in seed["host_ids"]:
            state = _mock_state(targets.get_host_row(host_id))
            state["service_up"] = True
            state["containers"]["inference"] = {
                "image": "scitrera/dgx-spark-sglang:0.5.10",
                "status": "Up 5 minutes"}
        health = cluster_ops.service_health(cluster_id)
        self.assertTrue(health["ok"], health)
        bench = cluster_ops.service_benchmark(cluster_id,
                                              concurrency=8)
        self.assertTrue(bench["ok"], bench)
        self.assertGreater(bench["aggregate_tok_s"], 50)
        status = cluster_ops.service_status(cluster_id)
        self.assertEqual(status["status"], "running", status)


if __name__ == "__main__":
    unittest.main()
