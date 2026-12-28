"""v3.0.1 任务 D：fabric/测速防假 ok 回归。

口径：
- fabric 无数据/采集失败/只解析到子集不得报 ok，unknown/warn/crit
  进 anomalies（anomaly level 只用 warn/crit，unknown 映射 warn 并
  带 status="unknown"，因 alerts 只支持 info/warn/crit）；顶层 ok
  仅当所有 check 均为 ok。
- parse_ping 交叉核对 sent/received/loss/duplicates，ok 需
  received==sent 且 loss==0 且无 duplicates。
- sanity 拦单 token/短塌缩与长周期重复，不误杀「你好。」/「hello」。
- 健康冒烟看 choices/usage/finish_reason（length 截断判不 ok）；
  测速逐条校验、usage 缺失/0 不 ok、finish_reason=length 为预期
  正常、非 JSON 响应返回 ok=False 不抛异常。
运行：python -m unittest tests.test_v301_cluster_ops -v
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v301-"))

from app import cluster_ops  # noqa: E402

BRIDGE_OK = """Flags: H - HW-OFFLOAD
 #    INTERFACE   BRIDGE   HW  PVID
 0  H qsfp28-1-1  bridge1  yes    1
 1  H qsfp28-1-2  bridge1  yes    1"""
IFACE_OK = """ #    NAME            TYPE     ACTUAL-MTU  L2MTU  MAX-L2MTU
 1 RS qsfp28-1-1      ether        9000  9216       9216
 2 RS qsfp28-1-2      ether        9000  9216       9216"""
PING_OK = "3 packets transmitted, 3 received, 0% packet loss"


def node_output(mtu=True, rdma="up", gid_index=3, gid_ip="10.20.1.11"):
    lines = []
    if mtu:
        lines.append("2: enp1s0f0np0: <BROADCAST,MULTICAST,UP> "
                     "mtu 9000 qdisc mq state UP")
    else:
        lines.append("2: eth0: <BROADCAST,MULTICAST,UP> "
                     "mtu 1500 qdisc mq state UP")
    if rdma == "up":
        lines.append("rocep1s0f0 port 1 ==> enp1s0f0np0 (Up)")
    elif rdma == "down":
        lines.append("rocep1s0f0 port 1 ==> enp1s0f0np0 (Down)")
    if gid_index is not None:
        lines.append(f"rocep1s0f0  1   {gid_index}   ::ffff:{gid_ip}"
                     f"   {gid_ip}   v2")
    # v3.0.5 收紧：addr 证据缺失判 unknown，fixture 补
    # ip -br addr 行（fabric IP 归属 enp1s0f0np0）
    lines.append(f"enp1s0f0np0 UP {gid_ip}/24")
    return "\n".join(lines)


def members_default():
    return [{"id": 1, "name": "spark-1", "role": "head",
             "fabric_ips": ["10.20.1.11"]},
            {"id": 2, "name": "spark-2", "role": "worker",
             "fabric_ips": ["10.20.1.12"]}]


def run_fabric(switch_outputs=None, vendor="mikrotik", switch_id=99,
               switch_row="default", node_results=None, members=None,
               ping_output=PING_OK, ping_exit=0):
    members = members if members is not None else members_default()
    cluster = {"id": 7, "name": "测试集群", "members": members,
               "switch_device_id": switch_id, "service": {},
               "is_mock": False}
    outputs = switch_outputs if switch_outputs is not None else {
        "/interface/bridge/port/print": BRIDGE_OK,
        "/interface/print": IFACE_OK,
        "display interface brief": "GE1 up 100G"}
    node_results = node_results or {}

    class FakeTransport:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def run_command(self, cmd):
            return outputs.get(cmd, "")

    def fake_run_host(row, command, password="", timeout=120):
        if command.startswith("ping"):
            return {"output": ping_output, "exit_code": ping_exit,
                    "timeout": False}
        member = next((m for m in members if m["id"] == row["id"]), None)
        default_ip = (member["fabric_ips"][0] if member
                      and member.get("fabric_ips") else "10.20.1.11")
        result = node_results.get(row["id"],
                                  node_output(gid_ip=default_ip))
        if isinstance(result, str):
            result = {"output": result, "exit_code": 0, "timeout": False}
        return result

    row = ({"id": 99, "vendor": vendor, "password_enc": ""}
           if switch_row == "default" else switch_row)
    with mock.patch.object(cluster_ops.targets, "get_cluster",
                           return_value=cluster), \
            mock.patch.object(cluster_ops.targets, "get_host_row",
                              side_effect=lambda hid: {"id": hid}), \
            mock.patch.object(cluster_ops.targets, "host_password",
                              return_value=""), \
            mock.patch.object(cluster_ops.db, "query_one",
                              return_value=row), \
            mock.patch.object(cluster_ops, "make_transport",
                              return_value=FakeTransport()), \
            mock.patch.object(cluster_ops, "run_host_command",
                              side_effect=fake_run_host):
        return cluster_ops.fabric_checks(7)


def find_check(result, needle):
    return next(c for c in result["checks"] if needle in c["name"])


class TestFabricEvidence(unittest.TestCase):
    def assert_not_ok_with_anomaly(self, result, needle):
        check = find_check(result, needle)
        self.assertNotEqual(check["status"], "ok", check)
        self.assertFalse(result["ok"], result["checks"])
        self.assertTrue(
            any(needle in a["message"] for a in result["anomalies"]),
            result["anomalies"])
        return check

    def test_happy_path_all_ok(self):
        result = run_fabric()
        self.assertTrue(result["ok"], result["checks"])
        self.assertEqual(result["anomalies"], [])
        self.assertTrue(all(c["status"] == "ok"
                            for c in result["checks"]))

    def test_switch_empty_output_unknown(self):
        result = run_fabric(switch_outputs={
            "/interface/bridge/port/print": "",
            "/interface/print": ""})
        bridge = self.assert_not_ok_with_anomaly(result, "桥硬件卸载")
        self.assertEqual(bridge["status"], "unknown")
        l2mtu = self.assert_not_ok_with_anomaly(result, "L2MTU")
        self.assertEqual(l2mtu["status"], "unknown")
        # anomaly level 映射 warn（alerts 不支持 unknown），status 保留
        anomaly = next(a for a in result["anomalies"]
                       if "桥硬件卸载" in a["message"])
        self.assertEqual(anomaly["level"], "warn")
        self.assertEqual(anomaly["status"], "unknown")

    def test_switch_error_output_unknown(self):
        result = run_fabric(switch_outputs={
            "/interface/bridge/port/print": "bad command name port",
            "/interface/print": "bad command name print"})
        self.assertEqual(find_check(result, "桥硬件卸载")["status"],
                         "unknown")
        self.assert_not_ok_with_anomaly(result, "L2MTU")

    def test_switch_hw_ports_insufficient_warn_top_not_ok(self):
        # 只有 warn、无 crit 时顶层 ok 也必须为 False（证据不齐）
        bridge_one = BRIDGE_OK.splitlines()[0] + "\n" + \
            BRIDGE_OK.splitlines()[2]
        result = run_fabric(switch_outputs={
            "/interface/bridge/port/print": bridge_one,
            "/interface/print": IFACE_OK})
        self.assertEqual(find_check(result, "桥硬件卸载")["status"],
                         "warn")
        self.assertFalse(any(c["status"] == "crit"
                             for c in result["checks"]))
        self.assertFalse(result["ok"])

    def test_l2mtu_partial_coverage_not_ok(self):
        iface_one = "\n".join(IFACE_OK.splitlines()[:2])
        result = run_fabric(switch_outputs={
            "/interface/bridge/port/print": BRIDGE_OK,
            "/interface/print": iface_one})
        l2mtu = self.assert_not_ok_with_anomaly(result, "L2MTU")
        self.assertEqual(l2mtu["status"], "unknown")
        self.assertIn("1/2", l2mtu["detail"])

    def test_l2mtu_unparseable_unknown(self):
        result = run_fabric(switch_outputs={
            "/interface/bridge/port/print": BRIDGE_OK,
            "/interface/print": " # NAME TYPE\n 1 RS qsfp28-1-1 ether"})
        self.assertEqual(find_check(result, "L2MTU")["status"],
                         "unknown")
        self.assertFalse(result["ok"])

    def test_switch_record_missing_unknown(self):
        result = run_fabric(switch_row=None)
        self.assert_not_ok_with_anomaly(result, "交换机核查")

    def test_no_switch_bound_warn_top_not_ok(self):
        result = run_fabric(switch_id=None)
        self.assertEqual(find_check(result, "高速交换机")["status"],
                         "warn")
        self.assertFalse(result["ok"])

    def test_non_mikrotik_unknown_with_anomaly(self):
        result = run_fabric(vendor="huawei")
        self.assert_not_ok_with_anomaly(result, "交换机接口状态")

    def test_node_exit_nonzero_crit_no_fake_ok(self):
        result = run_fabric(node_results={2: {
            "output": node_output(), "exit_code": 127,
            "timeout": False}})
        node = self.assert_not_ok_with_anomaly(result, "节点 spark-2")
        self.assertEqual(node["status"], "crit")
        # 失败节点不得再出现 MTU/RDMA ok
        self.assertFalse(any("spark-2" in c["name"]
                             and c["status"] == "ok"
                             for c in result["checks"]))
        # 且 GID 只剩一台证据 -> unknown
        self.assertEqual(find_check(result, "GID")["status"], "unknown")

    def test_node_exit_none_and_timeout_not_ok(self):
        for result_override in (
                {"output": node_output(), "exit_code": None,
                 "timeout": False},
                {"output": node_output(), "exit_code": None,
                 "timeout": True}):
            result = run_fabric(node_results={2: result_override})
            node = self.assert_not_ok_with_anomaly(result, "节点 spark-2")
            self.assertEqual(node["status"], "warn")
            self.assertFalse(any("spark-2" in c["name"]
                                 and c["status"] == "ok"
                                 for c in result["checks"]))

    def test_node_command_not_found_crit(self):
        out = node_output() + "\nbash: show_gids: command not found"
        result = run_fabric(node_results={2: out})
        node = self.assert_not_ok_with_anomaly(result, "节点 spark-2")
        self.assertEqual(node["status"], "crit")

    def test_node_mtu_missing_unknown(self):
        # v3.0.5：addr 证据行须带 spark-2 的 fabric IP
        result = run_fabric(node_results={
            2: node_output(mtu=False, gid_ip="10.20.1.12")})
        mtu = self.assert_not_ok_with_anomaly(result, "spark-2 高速接口 MTU")
        self.assertEqual(mtu["status"], "unknown")

    def test_rdma_no_evidence_unknown_not_up(self):
        result = run_fabric(node_results={2: node_output(rdma="none")})
        rdma = self.assert_not_ok_with_anomaly(result, "spark-2 RDMA")
        self.assertEqual(rdma["status"], "unknown")
        self.assertNotIn("均 Up", rdma["detail"])

    def test_rdma_down_crit(self):
        result = run_fabric(node_results={2: node_output(rdma="down")})
        self.assertEqual(find_check(result, "spark-2 RDMA")["status"],
                         "crit")
        self.assertFalse(result["ok"])

    def test_gid_partial_missing_unknown(self):
        result = run_fabric(node_results={
            2: node_output(gid_index=None)})
        gid = self.assert_not_ok_with_anomaly(result, "GID")
        self.assertEqual(gid["status"], "unknown")
        self.assertIn("spark-2", gid["detail"])

    def test_gid_all_missing_unknown(self):
        result = run_fabric(node_results={
            1: node_output(gid_index=None),
            2: node_output(gid_index=None)})
        gid = self.assert_not_ok_with_anomaly(result, "GID")
        self.assertEqual(gid["status"], "unknown")

    def test_gid_inconsistent_crit(self):
        result = run_fabric(node_results={2: node_output(gid_index=4)})
        self.assertEqual(find_check(result, "GID")["status"], "crit")
        self.assertFalse(result["ok"])

    def test_ping_partial_pairs_unknown(self):
        members = members_default()
        members[1]["fabric_ips"] = []
        result = run_fabric(members=members)
        ping = self.assert_not_ok_with_anomaly(result, "巨帧 ping")
        self.assertEqual(ping["status"], "unknown")
        self.assertIn("1/2", ping["detail"])

    def test_ping_no_fabric_ip_unknown(self):
        members = members_default()
        for m in members:
            m["fabric_ips"] = []
        result = run_fabric(members=members)
        ping = self.assert_not_ok_with_anomaly(result, "巨帧 ping")
        self.assertEqual(ping["status"], "unknown")
        self.assertIn("0/2", ping["detail"])

    def test_ping_failure_crit(self):
        result = run_fabric(
            ping_output="3 packets transmitted, 0 received, "
                        "100% packet loss", ping_exit=1)
        self.assertEqual(find_check(result, "巨帧 ping")["status"],
                         "crit")
        self.assertFalse(result["ok"])


class TestParsePing(unittest.TestCase):
    def test_ok_exact(self):
        parsed = cluster_ops.parse_ping(PING_OK)
        self.assertTrue(parsed["ok"])
        self.assertEqual((parsed["sent"], parsed["received"]), (3, 3))

    def test_received_less_than_sent_loss_zero_not_ok(self):
        parsed = cluster_ops.parse_ping(
            "3 packets transmitted, 2 received, 0% packet loss")
        self.assertFalse(parsed["ok"])
        self.assertFalse(parsed["consistent"])

    def test_received_zero_not_ok(self):
        self.assertFalse(cluster_ops.parse_ping(
            "3 packets transmitted, 0 received, 100% packet loss")["ok"])

    def test_received_greater_than_sent_duplicates_not_ok(self):
        parsed = cluster_ops.parse_ping(
            "3 packets transmitted, 4 received, +1 duplicates, "
            "0% packet loss")
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["duplicates"], 1)

    def test_duplicates_with_received_equal_sent_not_ok(self):
        # 保守口径：有 duplicates 即不 ok，哪怕 received==sent、loss=0
        self.assertFalse(cluster_ops.parse_ping(
            "3 packets transmitted, 3 received, +3 duplicates, "
            "0% packet loss")["ok"])

    def test_loss_inconsistent_not_ok(self):
        self.assertFalse(cluster_ops.parse_ping(
            "3 packets transmitted, 3 received, 33% packet loss")["ok"])
        self.assertFalse(cluster_ops.parse_ping(
            "10 packets transmitted, 9 received, 0% packet loss")["ok"])

    def test_sent_zero_and_unparsed_not_ok(self):
        self.assertFalse(cluster_ops.parse_ping(
            "0 packets transmitted, 0 received, 0% packet loss")["ok"])
        self.assertFalse(cluster_ops.parse_ping("ping: unknown host")
                         ["ok"])


class TestSanity(unittest.TestCase):
    def assert_collapse(self, text):
        self.assertFalse(cluster_ops.check_output_sanity(text)["ok"],
                         text)

    def assert_healthy(self, text):
        self.assertTrue(cluster_ops.check_output_sanity(text)["ok"],
                        text)

    def test_single_token_and_short_collapse(self):
        for text in ("!", "!!!!", "a a a", "ok ok ok", "ok, ok, ok",
                     "你好你好你好", "好的好的好的", "ababab",
                     "abcabcabc", "好", "...", "the the the"):
            self.assert_collapse(text)

    def test_short_healthy_reply_not_killed(self):
        # 健康冒烟短回复/单个有意义词不误杀
        for text in ("你好。", "hello", "谢谢。", "42", "ha ha",
                     "这是一段正常中文回答，内容完整。"):
            self.assert_healthy(text)

    def test_long_period_repeat_blocked(self):
        sentence = "先确认链路与接口状态，再核对路由与策略，变更前备份配置。"
        self.assert_collapse(sentence * 5)
        self.assert_collapse("网络运维说明文字。" * 6)
        # 带前缀、重复段覆盖过半也拦
        self.assert_collapse("好的，以下是说明。" + sentence * 5)

    def test_normal_long_text_not_killed(self):
        text = ("第一段讲链路检查的方法与判据。第二段讲路由核对的顺序。"
                "第三段讲策略变更的审批流程。第四段讲配置备份与回滚。"
                "第五段讲变更后的业务验证。第六段讲日志留存与告警处置。")
        self.assert_healthy(text)
        listing = "检查清单：" + "，".join(
            f"第{i}项核对接口速率与错误计数" for i in range(12)) + "。"
        self.assert_healthy(listing)


def chat_body(reply="你好，我是推理服务。", finish="stop", tokens=20,
              usage=True, choices=True):
    data = {}
    if choices:
        choice = {"message": {"role": "assistant", "content": reply}}
        if finish is not Ellipsis:
            choice["finish_reason"] = finish
        data["choices"] = [choice]
    if usage:
        data["usage"] = {"completion_tokens": tokens}
    return json.dumps(data, ensure_ascii=False)


MODELS_BODY = json.dumps({"data": [{"id": "m1"}]})


def run_service(bodies, func, **kwargs):
    cluster = {"id": 7, "name": "测试集群", "members": [],
               "switch_device_id": None, "is_mock": False,
               "service": {"model": "m1",
                           "base_url": "http://127.0.0.1:8000"}}
    queue = list(bodies)
    lock = threading.Lock()

    def fake_http(url, payload=None, timeout=30.0):
        # 模拟真实推理耗时，避免瞬时返回触发吞吐物理上限判定
        time.sleep(0.06)
        with lock:
            body = queue.pop(0)
        return {"status": 200, "body": body, "elapsed_ms": 5}

    with mock.patch.object(cluster_ops.targets, "get_cluster",
                           return_value=cluster), \
            mock.patch.object(cluster_ops, "_http_json",
                              side_effect=fake_http):
        return func(7, **kwargs)


class TestServiceHealthSmoke(unittest.TestCase):
    def health(self, smoke_body):
        return run_service([MODELS_BODY, smoke_body],
                           cluster_ops.service_health)

    def test_happy(self):
        result = self.health(chat_body())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["smoke"]["finish_reason"], "stop")
        self.assertEqual(result["smoke"]["completion_tokens"], 20)

    def test_usage_missing_or_zero_not_ok(self):
        for body in (chat_body(usage=False), chat_body(tokens=0)):
            result = self.health(body)
            self.assertFalse(result["ok"], result)
            self.assertFalse(result["smoke"]["ok"])
            self.assertIn("completion_tokens", result["smoke"]["detail"])

    def test_finish_reason_abnormal_not_ok(self):
        # length：冒烟一句话 64 token 内未自然结束，判不 ok（截断）
        for finish in ("length", "error", "content_filter", None,
                       Ellipsis):
            result = self.health(chat_body(finish=finish))
            self.assertFalse(result["smoke"]["ok"], (finish, result))
            self.assertFalse(result["ok"])

    def test_choices_missing_not_ok(self):
        result = self.health(chat_body(choices=False))
        self.assertFalse(result["smoke"]["ok"])
        self.assertIn("choices", result["smoke"]["detail"])

    def test_collapse_reply_not_ok(self):
        result = self.health(chat_body(reply="!" * 32))
        self.assertFalse(result["smoke"]["ok"])

    def test_models_non_json_no_exception(self):
        result = run_service(["<html>502</html>"],
                             cluster_ops.service_health)
        self.assertFalse(result["ok"])
        self.assertIn("非 JSON", result["detail"])

    def test_smoke_non_json_no_exception(self):
        result = self.health("not json at all")
        self.assertFalse(result["ok"])
        self.assertFalse(result["smoke"]["ok"])
        self.assertIn("非 JSON", result["smoke"]["detail"])


class TestBenchmark(unittest.TestCase):
    def bench(self, replies, concurrency=2):
        return run_service([chat_body()] + replies,
                           cluster_ops.service_benchmark,
                           concurrency=concurrency)

    def test_happy_length_finish_allowed(self):
        # 测速带 max_tokens，finish_reason=length 是预期结束
        result = self.bench([chat_body(reply="运维说明内容完整，"
                                       "包含链路与路由核对。",
                                       finish="length", tokens=128),
                             chat_body(reply="另一段完整的运维说明，"
                                       "包含备份与回滚步骤。",
                                       finish="length", tokens=128)])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["total_completion_tokens"], 256)
        self.assertEqual(len(result["reply_checks"]), 2)

    def test_second_reply_collapse_not_ok(self):
        result = self.bench([
            chat_body(reply="第一条回复内容正常完整。", tokens=64),
            chat_body(reply="ok ok ok ok", tokens=64)])
        self.assertFalse(result["ok"], result)
        self.assertTrue(result["reply_checks"][0]["ok"])
        self.assertFalse(result["reply_checks"][1]["ok"])
        self.assertIn("第 2 条", result["detail"])

    def test_any_usage_missing_or_zero_not_ok(self):
        for bad in (chat_body(reply="内容正常。", usage=False),
                    chat_body(reply="内容正常。", tokens=0)):
            result = self.bench([
                chat_body(reply="第一条回复内容正常完整。", tokens=64),
                bad])
            self.assertFalse(result["ok"], result)
            self.assertIn("completion_tokens", result["detail"])

    def test_finish_reason_error_or_missing_not_ok(self):
        for finish in ("error", "content_filter", None, Ellipsis):
            result = self.bench([
                chat_body(reply="回复内容正常完整。", finish=finish,
                          tokens=64)], concurrency=1)
            self.assertFalse(result["ok"], (finish, result))

    def test_non_json_reply_no_exception(self):
        result = self.bench([
            chat_body(reply="第一条回复内容正常完整。", tokens=64),
            "<html>error</html>"])
        self.assertFalse(result["ok"], result)
        self.assertIn("非 JSON", result["detail"])

    def test_warmup_non_json_not_ok(self):
        result = run_service(["garbage"],
                             cluster_ops.service_benchmark,
                             concurrency=1)
        self.assertFalse(result["ok"])
        self.assertIn("非 JSON", result["detail"])


if __name__ == "__main__":
    unittest.main()
