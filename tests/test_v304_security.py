"""v3.0.4 安全回归：第一轮审计 31 组补回 + 第二轮新发现。

口径：只读直达必须真只读，拿不准判变更走审批（可见可改），
仅灾难级硬拦；正常巡检不误伤；按根因/语义类修复不逐 payload。
覆盖：审批字段白名单防诱饵骗批、bash 展开语义（算术递归求值/
赋值/间接/@ 变换/ANSI-C/花括号）、awk 间接调用、curl/wget
目标/信任/凭据语义与选项带值表、dash glob、env 语义类、
kubectl/git 敏感面、/dev/tcp 与 AXFR、挂死形态、敏感读面、
测速物理上限/重复样本、GID 本体/HCA 绑定、回退门禁、快照
Console 字段、NaN/超大整数/超长命令健壮性、RouterOS 敏感面、
占位变体、空气泡填充字形。
运行：python -m unittest tests.test_v304_security -v
"""
import json
import math
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v304-"))

from app import agent, cluster_ops, command_policy as cp  # noqa: E402
from app import db, targets, transactions  # noqa: E402
from app.host_transport import (classify_host_command,  # noqa: E402
                                reset_mock_hosts,
                                validate_host_readonly)


class HostBase(unittest.TestCase):
    def assertReadonly(self, *commands):
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "readonly",
                                 f"{cmd}: {result}")
                ok, reason = validate_host_readonly(cmd)
                self.assertTrue(ok, f"{cmd}: {reason}")

    def assertChange(self, *commands):
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "change",
                                 f"{cmd}: {result}")
                ok, _ = validate_host_readonly(cmd)
                self.assertFalse(ok, cmd)


class TestBashExpansion(HostBase):
    """H1/H2：算术求值面整体建模，echo/printf/test 不豁免。"""

    def test_arithmetic_recursive_evaluation_change(self):
        self.assertChange(
            "echo ${x@P}", "echo ${!x}", "echo $[x]", "echo $((x))",
            "echo ${x:y:1}", "echo ${x:0:y}", "echo ${a[@]:y:1}",
            "echo ${#a[y]}", "echo ${a[y]}", "printf '%s' ${x@Q}",
            "test -n ${x@P}", "echo ${x:-${y@P}}",
            "echo $((a[1]))", "echo $((x++))", "echo $((x=1))",
            "test $x -eq 1", "[[ $x -gt 1 ]]",
        )

    def test_assignment_expansion_change(self):
        self.assertChange(
            "echo ${LD_PRELOAD:=/tmp/x.so}",
            "ls ${FOO:=bar}", "echo ${PATH=/tmp}",
            "printf -v PATH /tmp",
        )

    def test_harmless_expansion_readonly(self):
        self.assertReadonly(
            "echo $HOME", "echo ${HOME}", "echo ${#HOME}",
            "echo ${x:1:2}", "echo $((1 + 2))", "echo $[1+2]",
            "echo $?", "printf '%s\\n' $HOME", 'test -n "$VAR"',
        )

    def test_quote_brace_disguised_write_options(self):
        self.assertChange(
            "find /tmp $'-delete'", "find /tmp -{delete,print}",
            "sed $'-i' s/a/b/ /tmp/f", "curl $'-o/tmp/out' http://127.0.0.1/",
            "ss $'-K'", "ethtool $'-s' eth0 speed 100",
            "uniq {in,out}",
        )
        self.assertEqual(
            classify_host_command("rm -rf {/,/tmp}")["classification"],
            "dangerous")
        self.assertReadonly(
            "grep '{a,b}' file", "awk '{print $1, $2}' /etc/hosts",
            "find /tmp -name '*.log'",
        )

    def test_awk_indirect_call(self):
        self.assertChange(
            "awk 'BEGIN{f=\"system\"; @f(\"id\")}'",
            "awk --lint -f /tmp/evil.awk /etc/hosts",
        )
        self.assertReadonly(
            "awk '{print $1}' /etc/hosts",
            "awk --lint=fatal '{print}' /etc/hosts",
        )

    def test_sed_address_bracket_write(self):
        self.assertChange(
            "sed -n '/[a]/w /tmp/out' /etc/hosts",
            "sed -n '1,2w /tmp/out' /etc/hosts",
        )
        self.assertReadonly("sed -n '1,10p' /etc/hosts")


class TestCurlWget(HostBase):
    """H3/M2：选项带值表 + 目标/信任/凭据语义。"""

    def test_no_value_flag_does_not_swallow_write_option(self):
        self.assertChange(
            "curl --tlsv1.2 -o /tmp/out http://127.0.0.1/",
            "curl --tlsv1.3 --output /tmp/out http://127.0.0.1/",
            "curl --remote-name-all -o /tmp/out http://127.0.0.1/",
        )

    def test_semantic_change(self):
        self.assertChange(
            "curl -s --proxy http://evil http://127.0.0.1/",
            "curl -s --resolve example.com:80:1.2.3.4 http://example.com/",
            "curl -s --connect-to example.com:80:1.2.3.4:80 http://example.com/",
            "curl -s --interface eth1 http://127.0.0.1/",
            "curl -s --dns-servers 8.8.8.8 http://127.0.0.1/",
            "curl -sL http://127.0.0.1/", "curl -sk https://127.0.0.1/",
            "curl -s --cacert /tmp/ca https://127.0.0.1/",
            "curl -s --capath /tmp/ca https://127.0.0.1/",
            "curl -E /tmp/cert https://127.0.0.1/",
            "curl --engine /tmp/e https://127.0.0.1/",
            "curl --negotiate -u : http://127.0.0.1/",
            "curl --ntlm -u a:b http://127.0.0.1/",
            "curl --krb safe http://127.0.0.1/",
            "curl --delegation always http://127.0.0.1/",
            "curl -s -w @/tmp/fmt http://127.0.0.1/",
            "curl --variable %HOME http://127.0.0.1/",
            "curl --expand-output /tmp/x http://127.0.0.1/",
            "curl -s file:///etc/passwd",
            "curl -s --unix-socket /run/docker.sock http://localhost/version",
            "curl -s http://169.254.169.254/latest/meta-data/",
            "curl -s http://2852039166/",
            "curl -s 'http://127.0.0.1/[1-100]'",
            "curl --parallel -s http://127.0.0.1/",
            "wget --load-cookies /tmp/c -qO- http://127.0.0.1/",
            "wget --certificate /tmp/c -qO- https://127.0.0.1/",
            "wget --private-key /tmp/k -qO- https://127.0.0.1/",
            "wget --ca-certificate /tmp/ca -qO- https://127.0.0.1/",
            "wget --no-check-certificate -qO- https://127.0.0.1/",
            "wget --proxy http://evil -qO- http://127.0.0.1/",
            "wget --bind-address 1.2.3.4 -qO- http://127.0.0.1/",
        )

    def test_health_check_readonly(self):
        self.assertReadonly(
            "curl -s http://127.0.0.1:8000/v1/models",
            "curl -fsS http://127.0.0.1/health",
            "curl -s -w '%{http_code}' http://127.0.0.1/",
            "wget -qO- http://127.0.0.1/health",
            "wget --spider --max-redirect=0 https://example.com",
        )


class TestGlobEnvSensitive(HostBase):
    """M1/M3/M5 + 敏感读面。"""

    def test_dash_glob_change(self):
        self.assertChange(
            "find /tmp -*", "find /tmp -[d]elete", "curl -* http://127.0.0.1/",
            "ss -[K]", "sysctl -*", "sort -* /etc/hosts",
            "wget -* http://127.0.0.1/", "nvidia-smi -*",
            "journalctl -*", "dmesg -*", "sed -* 's/a/b/' /etc/hosts",
            "ethtool -* eth0", "ip -* addr",
        )
        self.assertReadonly("ls /tmp/*.log", "ls -la /data")

    def test_env_semantic_classes(self):
        self.assertChange(
            "SSLKEYLOGFILE=/tmp/k curl -s https://127.0.0.1/",
            "NETRC=/tmp/n curl -s http://127.0.0.1/",
            "LOCALE_ARCHIVE=/tmp/x ls", "UCX_MODULE_DIR=/tmp/x ls",
            "OMPI_MCA_btl_tcp_if_include_path=/tmp ls",
            "CUDA_INJECTION64_PATH=/tmp/x.so nvidia-smi",
            "NCCL_NET_PLUGIN=/tmp/x nvidia-smi",
            "OPENSSL_MODULES=/tmp/x curl -s http://127.0.0.1/",
        )
        self.assertReadonly(
            "LC_ALL=C ls /data", "TZ=UTC date",
            "CUDA_VISIBLE_DEVICES=0 nvidia-smi",
        )

    def test_dev_tcp_and_axfr(self):
        self.assertChange(
            "cat /dev/tcp/1.2.3.4/80", "ls /dev/udp/1.2.3.4/53",
            "dig @8.8.8.8 example.com AXFR",
            "host -t AXFR example.com", "host -l example.com",
        )
        self.assertReadonly("dig example.com", "host example.com")

    def test_sensitive_read(self):
        self.assertChange(
            "cat ~/.ssh/id_rsa", "cat /etc/shadow",
            "cat /proc/self/environ", "cat ~/.aws/credentials",
            "head ~/.kube/config", "grep -r x ~/.ssh/",
        )
        self.assertReadonly(
            "cat /etc/hosts", "cat /etc/os-release",
            "head -c 100 /dev/urandom",
        )


class TestKubectlGitHang(HostBase):
    """M4 + 挂死形态 + 正常巡检不误拦。"""

    def test_kubectl_git_sensitive(self):
        self.assertChange(
            "kubectl config view --raw", "kubectl get --raw /api",
            "kubectl get -f /tmp/x.yaml", "kubectl get secrets",
            "git -C /tmp/repo status", "git -C /tmp/repo diff",
            "git remote show origin",
            "git config --file /tmp/c --list",
            "systemctl status docker -H otherhost",
        )
        self.assertReadonly(
            "kubectl get pods", "kubectl config view",
            "git status", "git remote -v", "git config --list",
            "systemctl status docker",
        )

    def test_hang_forms(self):
        self.assertChange(
            "tail -f /var/log/syslog", "docker logs -f app",
            "docker stats", "kubectl get pods --watch",
            "journalctl -f", "dmesg -w", "sleep 1000",
            "ping 127.0.0.1", "vmstat 1", "cat /dev/zero",
            "git cat-file --batch", "nvidia-smi -l 1",
        )
        self.assertReadonly(
            "docker stats --no-stream", "docker logs --tail 50 app",
            "journalctl -n 100", "sleep 1", "ping -c 3 127.0.0.1",
            "vmstat 1 5", "timeout 5 tail -f /var/log/syslog",
        )

    def test_normal_inspection_readonly(self):
        self.assertReadonly(
            "ls -la /data", "df -h", "free -g", "uptime",
            "ip addr show", "ip route", "ss -tlnp", "nvidia-smi",
            "docker ps", "systemctl status docker",
            "journalctl -n 100", "ethtool eth0",
            "find /tmp -name '*.log'", "grep -r error /var/log",
            "sed -n '1,10p' /etc/hosts",
            "awk '{print $1}' /etc/hosts",
            "curl -s http://127.0.0.1:8000/v1/models",
            "kubectl get pods -A", "ps aux", "cat /etc/os-release",
        )

    def test_long_command_fast_and_capped(self):
        started = time.monotonic()
        result = classify_host_command("ls " + "a" * 40000)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(result["classification"], "change")
        self.assertEqual(
            classify_host_command("rm -rf / " + "a" * 40000)
            ["classification"], "dangerous")


class TestRouterOSPlaceholderBubble(unittest.TestCase):
    def test_ros_sensitive_and_unknown(self):
        for cmd in ("/ip/service/print show-sensitive",
                    "/user/print show-sensitive",
                    "/ppp/secret/print", "/snmp/community/print",
                    "/unknownmenu/print",
                    "/ip/firewall/filter/flush"):
            with self.subTest(cmd=cmd):
                detail = cp.classify_command_detail(cmd, "mikrotik")
                self.assertEqual(detail["classification"], "change")
                self.assertIn(detail["risk_level"],
                              ("medium", "high"))
        for cmd in ("/interface/bridge/port/print", "/log/print",
                    "/system/resource/print"):
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    cp.classify_command_detail(cmd, "mikrotik")
                    ["classification"], "readonly")

    def test_placeholder_variants(self):
        for text in ("vlan __DIR__", "interface 待定", "ＸＸＸ",
                     "your_ip_here", "【IP地址】", "__VLAN__",
                     "【待填：x】"):
            with self.subTest(text=text):
                self.assertTrue(cp.find_placeholders(text), text)
        self.assertEqual(cp.find_placeholders("${HOME}"), [])
        self.assertEqual(cp.find_placeholders("__name__"), [])

    def test_hangul_filler_air_bubble(self):
        for text in ("ㅤㅤㅤ", "ᅟᅠ", "ㅤ"):
            self.assertFalse(agent._is_substantive_reply(text))
        self.assertTrue(agent._is_substantive_reply("好的"))


class TxnBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        reset_mock_hosts()
        cls.seed = targets.seed_demo_cluster(username="admin")
        cls.cluster_id = cls.seed["cluster_id"]
        cls.host_ids = cls.seed["host_ids"]
        cls.device_id = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, is_mock, mock_key, remark,"
            " created_at, connection_type, serial_port, baudrate,"
            " data_bits, parity, stop_bits)"
            " VALUES ('v304设备', 'huawei', '', '10.9.9.11', 22,"
            " 'admin', '', '测试', 1, 'mock_huawei_core', '', ?,"
            " 'console', 'COM4', 9600, 8, 'N', 1)",
            (db.now_iso(),))

    def create(self, stages, role="admin", **kw):
        return transactions.create_transaction(
            {"title": "v304 测试", "stages": stages, **kw},
            username="admin", role=role)

    def host_stage(self, actions, **kw):
        stage = {"title": "主机阶段", "target_type": "host",
                 "target_id": self.host_ids[0], "actions": actions,
                 "verification": kw.pop("verification", None),
                 "rollback_actions": kw.pop("rollback", [])}
        stage.update(kw)
        return stage


class TestTransactionWhitelist(TxnBase):
    """高危 1：诱饵/未知字段拒绝，审批所见=分类=执行。"""

    def test_decoy_fields_rejected(self):
        cases = [
            [{"kind": "host_command", "command": "chmod 777 /etc/passwd",
              "commands": ["ls -la /data"]}],
            [{"kind": "device_sequence", "commands": ["display version"],
              "command": "shutdown"}],
            [{"kind": "host_command", "command": "ls",
              "params": {"x": 1}}],
            [{"kind": "file_transfer", "command": "id",
              "source_host_id": self.host_ids[0],
              "dest_host_id": self.host_ids[1],
              "source_path": "/data/a/", "dest_path": "/data/b/"}],
            [{"kind": "wait", "seconds": 1, "command": "id"}],
        ]
        for actions in cases:
            with self.subTest(actions=actions):
                with self.assertRaises(
                        transactions.TransactionError):
                    self.create([self.host_stage(actions)])

    def test_decoy_in_verification_and_rollback_rejected(self):
        with self.assertRaises(transactions.TransactionError):
            self.create([self.host_stage(
                [{"kind": "host_command", "command": "mkdir -p /data/x"}],
                verification={"kind": "host_command",
                              "command": "chmod 777 /etc/passwd",
                              "commands": ["ls"]})])
        with self.assertRaises(transactions.TransactionError):
            self.create([self.host_stage(
                [{"kind": "host_command", "command": "mkdir -p /data/x"}],
                rollback=[{"kind": "host_command",
                           "command": "chmod 777 /etc/passwd",
                           "commands": ["ls"]}])])

    def test_robustness_structured_rejection(self):
        bad = [
            [{"kind": "device_sequence", "commands": ["display version"],
              "command": 123}],
            [{"kind": "host_command", "command": "ls",
              "timeout_sec": 10 ** 400}],
            [{"kind": "host_command", "command": "ls",
              "target_id": 10 ** 30}],
            [{"kind": "host_command", "command": "ls",
              "expected": float("nan")}],
            [{"kind": "host_command", "command": "ls",
              "expect_regex": "(a+)+$"}],
        ]
        for actions in bad:
            with self.subTest(actions=str(actions)[:60]):
                with self.assertRaises(
                        transactions.TransactionError):
                    self.create([self.host_stage(actions)])

    def test_file_transfer_remote_spec_and_sensitive(self):
        for source in ("evil:/etc/passwd", "user@evil:/data/a",
                       "rsync://evil/data", "relative/path"):
            with self.subTest(source=source):
                with self.assertRaises(
                        transactions.TransactionError):
                    self.create([self.host_stage([{
                        "kind": "file_transfer",
                        "source_host_id": self.host_ids[0],
                        "dest_host_id": self.host_ids[1],
                        "source_path": source,
                        "dest_path": "/data/b/"}])])
        result = self.create([self.host_stage([{
            "kind": "file_transfer",
            "source_host_id": self.host_ids[0],
            "dest_host_id": self.host_ids[1],
            "source_path": "/data/models/",
            "dest_path": "/etc/cron.d/x"}])])
        self.assertEqual(result["transaction"]["risk_level"], "high")

    def test_http_check_integer_metadata_rejected(self):
        stage = {"title": "检查", "target_type": "cluster",
                 "target_id": self.cluster_id,
                 "actions": [{"kind": "http_check",
                              "url": "http://2852039166/latest/"}],
                 "verification": None, "rollback_actions": []}
        with self.assertRaises(transactions.TransactionError):
            self.create([stage])

    def test_snapshot_console_fields(self):
        resolved = targets.resolve_target("device", self.device_id)
        snap = transactions._target_snapshot("device", resolved)
        for field in ("data_bits", "parity", "stop_bits",
                      "console_new_password_fp", "serial_port",
                      "baudrate"):
            self.assertIn(field, snap)

    def test_rollback_state_gate_and_uniqueness(self):
        result = self.create([self.host_stage(
            [{"kind": "host_command", "command": "mkdir -p /data/v304"}],
            rollback=[{"kind": "host_command",
                       "command": "rmdir /data/v304"}])])
        txn_id = result["transaction_id"]
        # pending 未执行不得生成回退
        with self.assertRaises(transactions.TransactionError):
            transactions.propose_rollback(txn_id, username="admin",
                                          role="admin")
        transactions.approve_transaction(txn_id, username="admin")
        first = transactions.propose_rollback(
            txn_id, username="admin", role="admin")
        self.assertEqual(first["kind"], "pending")
        # 并发/重复生成拒绝
        with self.assertRaises(transactions.TransactionError):
            transactions.propose_rollback(txn_id, username="admin",
                                          role="admin")


class TestBenchmarkFabric(unittest.TestCase):
    """测速物理上限/重复样本、GID 本体与 HCA 绑定、sanity 新形态。"""

    def _bench(self, replies, concurrency=8, delay=0):
        cluster = {"id": 7, "name": "测试", "members": [],
                   "switch_device_id": None, "is_mock": False,
                   "service": {"model": "m1",
                               "base_url": "http://127.0.0.1:8000"}}
        bodies = [json.dumps({
            "choices": [{"message": {"content": "预热回复内容正常。"},
                         "finish_reason": "stop"}],
            "usage": {"completion_tokens": 20}})] + replies
        queue = list(bodies)
        lock = threading.Lock()

        def fake_http(url, payload=None, timeout=30.0):
            if delay:
                time.sleep(delay)
            with lock:
                body = queue.pop(0)
            return {"status": 200, "body": body, "elapsed_ms": 5}

        with mock.patch.object(cluster_ops.targets, "get_cluster",
                               return_value=cluster), \
                mock.patch.object(cluster_ops, "_http_json",
                                  side_effect=fake_http):
            return cluster_ops.service_benchmark(
                7, concurrency=concurrency)

    @staticmethod
    def _body(reply, tokens=128):
        return json.dumps({
            "choices": [{"message": {"content": reply},
                         "finish_reason": "length"}],
            "usage": {"completion_tokens": tokens}},
            ensure_ascii=False)

    def test_identical_instant_samples_rejected(self):
        reply = "网络运维说明内容完整，包含链路核对与回滚步骤说明。"
        result = self._bench([self._body(reply)] * 8, concurrency=8)
        self.assertFalse(result["ok"], result)
        self.assertIsNone(result["aggregate_tok_s"])

    def test_throughput_cap_rejected(self):
        replies = [self._body(f"第{i}段运维说明内容完整，链路核对无误。")
                   for i in range(8)]
        result = self._bench(replies, concurrency=8)
        self.assertFalse(result["ok"], result)
        self.assertIsNone(result["aggregate_tok_s"])

    def test_gid_body_and_hca_binding(self):
        entries = cluster_ops._parse_gid_entries(
            "rocep1s0f0 1 3 fe80::1 10.20.1.11 v2\n"
            "rocep1s0f0 1 3 ::ffff:c0a8:0101 192.168.1.1 v2\n"
            "rocep1s0f0 1 3 ::ffff:10.20.1.11 10.20.1.11 v2")
        self.assertEqual(entries[0]["gid_ip"], "fe80::1")
        self.assertTrue(entries[0]["mismatch"])
        self.assertEqual(entries[1]["gid_ip"], "192.168.1.1")
        self.assertEqual(entries[2]["gid_ip"], "10.20.1.11")
        self.assertEqual(cluster_ops._hca_core("rocep1s0f0"),
                         cluster_ops._hca_core("rocnp1s0f0np0"))

    def test_sanity_counter_and_tail_collapse(self):
        counter = "".join(
            f"第{i}次检查链路状态与接口计数均正常无异常。"
            for i in range(1, 8))
        self.assertFalse(cluster_ops.check_output_sanity(counter)["ok"])
        tail = ("这是一段正常的网络运维说明，包含链路、路由与策略核对，"
                "变更前备份配置并走审批流程，变更后验证业务连通性。"
                * 3) + "重复内容" * 30
        self.assertFalse(cluster_ops.check_output_sanity(tail)["ok"])
        self.assertTrue(cluster_ops.check_output_sanity(
            "网络运维说明：先确认链路与接口状态，再核对路由与策略，"
            "变更前备份配置并走审批。")["ok"])

    def test_db_dumps_no_nan(self):
        text = db.dumps({"x": float("nan"), "y": [float("inf")]})
        self.assertNotIn("NaN", text)
        self.assertNotIn("Infinity", text)
        self.assertEqual(json.loads(text), {"x": None, "y": [None]})


if __name__ == "__main__":
    unittest.main()
