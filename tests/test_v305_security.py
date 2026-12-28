"""v3.0.5 安全修复回归（2026-12-28 审计补跑 + 审计新发现高危）。

覆盖：ANSI-C 引号脱同步与转义状态机、输入重定向敏感读、
事务通道 RouterOS 相对菜单行、灾难缩写展开、主机中危清单、
RouterOS 敏感读/高影响/挂死、整段配置中文注释、fabric
GID/HCA/port/addr、测速相似度簇、sanity 新形态、
expect_regex、file_transfer 规范化、空气泡长文本。
正常巡检形态一并断言只读直达不误伤。
"""
import os
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v305-"))

from app import cluster_ops, db, transactions
from app.agent import _is_substantive_reply
from app.command_policy import (catastrophic_command_label,
                                classify_command_detail,
                                normalize_sequence, parse_config_text,
                                risk_level, validate_readonly_command)
from app.host_transport import classify_host_command, is_metadata_host
from app.transactions import (TransactionError, _classify_action,
                              _classify_http_check,
                              _expect_regex_issue,
                              _expect_regex_search,
                              _run_verification)


def setUpModule():
    db.init_db()


def host(command):
    return classify_host_command(command)


def device(command, vendor=None):
    return classify_command_detail(command, vendor)


class AnsiCQuoteTests(unittest.TestCase):
    def test_ansi_c_desync_blocked(self):
        for cmd in (r"echo $'\''; reboot; echo ''",
                    r"echo $'\''; rm -rf /; echo ''",
                    r"echo $'\''; cat /etc/shadow; echo ''"):
            self.assertNotEqual(host(cmd)["classification"],
                                "readonly", cmd)

    def test_escaped_backslash_before_quote(self):
        # 审计新发现高危："a\\" 闭合引号被误判转义
        for cmd in (r'''echo "a\\"; echo $'\''; reboot''',
                    r'''echo $"a\\"; echo $'\''; reboot''',
                    r'''echo "a\\"; reboot'''):
            result = host(cmd)
            self.assertEqual(result["classification"], "change", cmd)
            self.assertEqual(result["risk"], "high", cmd)

    def test_ansi_c_in_comment_not_decoded(self):
        self.assertEqual(
            host(r"echo ok # $'\''; reboot")["classification"],
            "readonly")

    def test_unclosed_quote_change(self):
        self.assertEqual(host("echo 'abc")["classification"],
                         "change")
        self.assertEqual(host(r"echo $'abc")["classification"],
                         "change")

    def test_normal_quotes_readonly(self):
        for cmd in ('echo "hello world"', "echo 'a;b'",
                    r'echo "a\\b"', "grep 'error' /var/log/syslog"):
            self.assertEqual(host(cmd)["classification"],
                             "readonly", cmd)


class InputRedirectTests(unittest.TestCase):
    def test_sensitive_redirect(self):
        for cmd in ("cat < /etc/shadow", "head < ~/.ssh/id_rsa",
                    "cat < /dev/tcp/1.2.3.4/443", "cat < /dev/zero",
                    "cat < /dev/sda", "echo hi < /etc/shadow",
                    "cat <> /etc/shadow", "cat < /dev/stdin",
                    "cat < /dev/pts/0"):
            self.assertNotEqual(host(cmd)["classification"],
                                "readonly", cmd)

    def test_redirect_high(self):
        self.assertEqual(host("cat < /dev/sda")["risk"],
                         "high")
        self.assertEqual(host("cat /dev/sda")["risk"], "high")
        self.assertEqual(host("dd if=/dev/sda of=/tmp/x")
                         ["risk"], "high")

    def test_normal_redirect_readonly(self):
        for cmd in ("cat < /etc/hosts", "echo hi < /dev/null",
                    "head -c 10 /dev/zero", "ls -l /dev/sda"):
            self.assertEqual(host(cmd)["classification"],
                             "readonly", cmd)

    def test_special_devices(self):
        for cmd in ("cat /dev/kmsg", "cat /dev/mem", "cat /dev/tty",
                    "cat /proc/1/cmdline"):
            self.assertNotEqual(host(cmd)["classification"],
                                "readonly", cmd)
        self.assertEqual(host("cat /proc/self/cmdline")
                         ["classification"], "readonly")


class SensitivePathTests(unittest.TestCase):
    def test_normalized_and_glob(self):
        for cmd in ("cat /etc//shadow", "cat /etc/./shadow",
                    "cat /etc/../etc/shadow", "cat /etc/shad*",
                    "cat ~/.ssh/id_*", "cat ~/.ssh/id_rsa",
                    "grep -r . ~/.aws", "cat .env.local",
                    "sed -n '1r /etc/shadow' /etc/hosts"):
            self.assertNotEqual(host(cmd)["classification"],
                                "readonly", cmd)

    def test_listing_not_hurt(self):
        for cmd in ("ls ~/.aws", "ls ~/.ssh", "ls /data/*",
                    "cat /etc/hosts", "ls -la /etc"):
            self.assertEqual(host(cmd)["classification"],
                             "readonly", cmd)


class HostMediumTests(unittest.TestCase):
    def test_brace_overflow_sentinel(self):
        many = ",".join(f"o{i}" for i in range(70))
        self.assertEqual(host(f"find /tmp -{{{many}}}")
                         ["classification"], "change")
        self.assertEqual(host("find /tmp -name {1..100}")
                         ["classification"], "change")
        self.assertEqual(host(f"echo -{{{many}}}")
                         ["classification"], "readonly")

    def test_env_suffix(self):
        for cmd in ("HTTPS_PROXY=http://x curl http://a/",
                    "X_CA_BUNDLE=/tmp/ca curl http://a/",
                    "SVC_ENDPOINT=http://x curl http://a/"):
            self.assertNotEqual(host(cmd)["classification"],
                                "readonly", cmd)

    def test_nvidia_smi_glued(self):
        for cmd in ("nvidia-smi -f/tmp/out",
                    "nvidia-smi -ac1200,1000",
                    "nvidia-smi -pm1"):
            self.assertEqual(host(cmd)["classification"],
                             "change", cmd)
        for cmd in ("nvidia-smi topo -m", "nvidia-smi dmon -s p",
                    "nvidia-smi nvlink -s", "nvidia-smi"):
            self.assertEqual(host(cmd)["classification"],
                             "readonly", cmd)

    def test_kubectl_secret_anywhere(self):
        for cmd in ("kubectl get pods secret",
                    "kubectl get pods,secret",
                    "kubectl describe pods secrets"):
            self.assertEqual(host(cmd)["classification"],
                             "change", cmd)
        self.assertEqual(host("kubectl get pods -l app=secret")
                         ["classification"], "readonly")

    def test_target_short_cluster(self):
        for cmd in ("docker ps -DHtcp://evil",
                    "systemctl status -aHother",
                    "kubectl get pods -Ashttps://evil"):
            self.assertEqual(host(cmd)["classification"],
                             "change", cmd)
        self.assertEqual(host("kubectl get pods -nsfoo")
                         ["classification"], "readonly")

    def test_wget_redirect(self):
        self.assertEqual(host("wget -qO- http://example.com/")
                         ["classification"], "change")
        self.assertEqual(
            host("wget -qO- --max-redirect=0 http://example.com/")
            ["classification"], "readonly")
        self.assertEqual(host("wget -qO- http://127.0.0.1/health")
                         ["classification"], "readonly")

    def test_hang_forms(self):
        for cmd in ("ss -E", "dmesg -W", "ip monitor"):
            self.assertEqual(host(cmd)["classification"],
                             "change", cmd)
        for cmd in ("timeout 5 ss -E", "timeout 5 dmesg -W",
                    "timeout 5 ip monitor", "ss -tlnp"):
            self.assertEqual(host(cmd)["classification"],
                             "readonly", cmd)


class AbbreviationTests(unittest.TestCase):
    def test_catastrophic_abbrev(self):
        self.assertIsNotNone(catastrophic_command_label(
            "reset saved-c", "huawei"))
        self.assertIsNotNone(catastrophic_command_label(
            "fo flash:", "huawei"))
        self.assertIsNotNone(catastrophic_command_label(
            "wr er", "cisco"))
        self.assertIsNotNone(catastrophic_command_label(
            "era startup-config", "cisco"))

    def test_reload_abbrev_high(self):
        self.assertEqual(risk_level("rel", "huawei")[0], "high")
        self.assertEqual(risk_level("rel", "cisco")[0], "high")

    def test_ambiguous_not_hard_blocked(self):
        for cmd in ("in", "cl", "de"):
            self.assertIsNone(catastrophic_command_label(
                cmd, "huawei"), cmd)

    def test_unknown_vendor_min3(self):
        self.assertIsNotNone(catastrophic_command_label(
            "reset saved-c", None))
        self.assertIsNone(catastrophic_command_label(
            "fo flash:", None))

    def test_readonly_abbrev(self):
        ok, _ = validate_readonly_command("dis ver", "huawei")
        self.assertTrue(ok)
        ok, _ = validate_readonly_command("sh ip int br", "cisco")
        self.assertTrue(ok)


class RouterOSTests(unittest.TestCase):
    def test_sensitive_read(self):
        for cmd in ("/interface/wifi/security-profiles/print",
                    "/system/script/print", "/file/print detail",
                    "/file/print contents"):
            self.assertEqual(device(cmd, "mikrotik")
                             ["classification"], "change", cmd)
        self.assertEqual(device("/file/print", "mikrotik")
                         ["classification"], "readonly")

    def test_high_impact(self):
        for cmd in ("/user/add name=x", "/user/group/add name=g",
                    "/system/script/add name=s",
                    "/system/scheduler/remove 0",
                    "/tool/netwatch/add host=1.1.1.1",
                    "/container/add image=x",
                    "/ip/service/enable telnet",
                    "/ip/service/set telnet disabled=no",
                    "/ip/service/enable ftp",
                    "/ip/service/enable www",
                    "/ip/service/enable api",
                    "/certificate/import file-name=x"):
            self.assertEqual(device(cmd, "mikrotik")["risk_level"],
                             "high", cmd)
        self.assertEqual(device("/ip/service/enable ssh",
                                "mikrotik")["risk_level"], "medium")

    def test_hang(self):
        for cmd in ("/log/print follow",
                    "/interface/print interval=1",
                    "/interface/ethernet/monitor ether1",
                    "/tool/torch ether1", "/ping 1.1.1.1",
                    "/ping 1.1.1.1 count=200"):
            self.assertEqual(device(cmd, "mikrotik")
                             ["classification"], "change", cmd)
        for cmd in ("/interface/ethernet/monitor ether1 once",
                    "/ping 1.1.1.1 count=5",
                    "/interface/bridge/print"):
            self.assertEqual(device(cmd, "mikrotik")
                             ["classification"], "readonly", cmd)

    def test_transaction_relative_menu_high(self):
        action = {"kind": "device_sequence",
                  "commands": ["/interface/bridge",
                               "set bridge1 mtu=9000"]}
        result = _classify_action(action, "device", "nonexistent")
        self.assertEqual(result["classification"], "change")
        self.assertEqual(result["risk"], "high")


class ConfigCommentTests(unittest.TestCase):
    def test_trailing_chinese_comment(self):
        parsed = parse_config_text(
            "system-view\nvlan 100 # 办公网\n"
            "interface GigabitEthernet0/0/1 // 上联口\n"
            "description 上联口 # 核心\n"
            "port default vlan 100 办公网\n"
            "rule 10 permit ip source any # 放行\nquit",
            "huawei")
        self.assertIn("vlan 100", parsed["commands"])
        self.assertIn("interface GigabitEthernet0/0/1",
                      parsed["commands"])
        self.assertIn("description 上联口 # 核心",
                      parsed["commands"])
        self.assertIn("port default vlan 100", parsed["commands"])
        self.assertIn("rule 10 permit ip source any",
                      parsed["commands"])

    def test_quoted_hash_kept(self):
        parsed = parse_config_text(
            '/interface bridge\n'
            'add name=bridge1 comment="上联 #1" # 注释',
            "mikrotik")
        self.assertIn('add name=bridge1 comment="上联 #1"',
                      parsed["commands"])


class FabricTests(unittest.TestCase):
    def test_gid_non_mapped_mismatch(self):
        out = ("rocep1s0f0 1 3 fe80::1 10.0.0.1 v2\n"
               "rocep1s0f0 1 4 ::ffff:10.0.0.1 10.0.0.1 v2\n"
               "rocep1s0f0 1 5 10.0.0.1 10.0.0.1 v2\n")
        entries = cluster_ops._parse_gid_entries(out)
        by_index = {e["index"]: e for e in entries}
        self.assertTrue(by_index[3]["mismatch"])
        self.assertFalse(by_index[4]["mismatch"])
        self.assertTrue(by_index[5]["mismatch"])

    def test_hca_core(self):
        core = cluster_ops._hca_core
        self.assertEqual(core("rocep1s0f0"), core("rocnp1s0f0np0"))
        self.assertEqual(core("rocep1s0f0"), core("enp1s0f0np0"))
        self.assertNotEqual(core("mlx5_0"), core("ib0"))

    def test_metadata_decoded(self):
        for host_name in ("2852039166", "0xA9FEA9FE",
                          "0251.0376.0251.0376",
                          "169.254.169.254"):
            self.assertTrue(
                cluster_ops._is_metadata_target(host_name),
                host_name)
        self.assertFalse(
            cluster_ops._is_metadata_target("10.0.0.1"))


class BenchmarkSanityTests(unittest.TestCase):
    def test_similarity_cluster(self):
        texts = ["网络运维说明第一段内容用于测试重复样本判定。"] * 2 + \
                ["网络运维说明第一段内容用于测试重复样本判定!"]
        self.assertEqual(
            cluster_ops._largest_similarity_cluster(texts), 3)
        varied = ["交换机巡检先看端口状态与错误计数。",
                  "光模块收发功率偏低时先清洁端面。",
                  "路由收敛慢要查邻居状态与定时器。"]
        self.assertEqual(
            cluster_ops._largest_similarity_cluster(varied), 1)

    def test_sanity_new_forms(self):
        sanity = cluster_ops.check_output_sanity
        # 两句交替
        a = "这是一句足够长的重复生成内容用于塌缩检测。"
        b = "这是另一句同样足够长的重复生成内容啊。"
        self.assertFalse(sanity((a + b) * 3)["ok"])
        # 中文数字编号重复句
        lines = [f"第{num}项：检查交换机端口状态与链路质量是否正常。"
                 for num in ("一", "二", "三", "四")]
        self.assertFalse(sanity("\n".join(lines))["ok"])
        # 正常文本放行
        self.assertTrue(sanity(
            "巡检完成：核心交换机端口全部 Up，错误计数为零，"
            "上行链路利用率约三成，建议下周复查光功率。")["ok"])


class ExpectRegexTests(unittest.TestCase):
    def test_dangerous_rejected(self):
        for pat in (r"(a|aa)+$", r"(a+)+$", r"(a?)*", r"((a)+)+",
                    r"(a)\1", r"(?P=n)", r"\k<n>"):
            self.assertIsNotNone(_expect_regex_issue(pat), pat)

    def test_normal_allowed(self):
        for pat in (r"(abc)+", r"[a-z]+", r"(a|b)", r"ok.*",
                    r"(?:ab|cd)+", r"Version \d+\.\d+"):
            self.assertIsNone(_expect_regex_issue(pat), pat)

    def test_stored_pattern_refused_at_run(self):
        stage = {"verification": {"kind": "device_sequence",
                                  "commands": ["display version"],
                                  "expect_regex": r"(a|aa)+$"},
                 "target_type": "device", "target_id": "x"}
        result = _run_verification(stage, None)
        self.assertEqual(result["status"], "failed")


class FileTransferTests(unittest.TestCase):
    def classify(self, path):
        action = {"kind": "file_transfer", "source_path": path,
                  "dest_path": "/data/model.bin"}
        return _classify_action(action, "cluster", "x")

    def test_normalized_sensitive(self):
        for path in ("//etc/shadow", "/data/../etc/shadow",
                     "/etc/./shadow", "/dev/sda", "/etc",
                     "/home/x/.ssh", "/data/../data/model.bin"):
            self.assertEqual(self.classify(path)["risk"], "high",
                             path)

    def test_normal_path(self):
        self.assertEqual(self.classify("/data/model.bin")["risk"],
                         "medium")


class AirBubbleTests(unittest.TestCase):
    def test_long_text_linear(self):
        for text in ("[" * 100000, "<!--" + "x" * 100000,
                     "嗯" * 100000, "|" * 50000 + "-" * 50000):
            start = time.time()
            self.assertFalse(_is_substantive_reply(text))
            self.assertLess(time.time() - start, 2)
        self.assertTrue(_is_substantive_reply(
            "结论是端口已恢复。" + "嗯" * 100000))


class AuditACRouterOSContextTests(unittest.TestCase):
    """审计 A1：嵌套菜单相对行上下文跟踪。"""

    def seq(self, commands):
        return normalize_sequence(commands, "mikrotik")

    def test_nested_relative_menu_high(self):
        for commands in (
                ["/interface", "bridge", "set bridge1 mtu=9000"],
                ["/ip", "service", "enable telnet"],
                ["/system", "script", "add name=s3"],
                ["user", "add name=x group=full"],
                ["/user", "..", "user", "add name=x group=full"],
                ["/interface/bridge", "..", "bridge",
                 "set bridge1 mtu=9000"],
                ["interface", "bridge", "set bridge1 mtu=9000"]):
            result = self.seq(commands)
            self.assertEqual(result["classification"], "change",
                             commands)
            self.assertEqual(result["risk_level"], "high", commands)

    def test_relative_print_readonly(self):
        for commands in (["/interface/bridge", "print"],
                         ["/interface", "bridge", "print"],
                         ["interface", "bridge", "print"]):
            result = self.seq(commands)
            self.assertEqual(result["classification"], "readonly",
                             commands)
            self.assertEqual(result["risk_level"], "none", commands)

    def test_transaction_nested_relative_high(self):
        action = {"kind": "device_sequence",
                  "commands": ["/ip", "service", "enable telnet"]}
        result = _classify_action(action, "device", "nonexistent")
        self.assertEqual(result["risk"], "high")


class AuditACRouterOSAbbrevTests(unittest.TestCase):
    """审计 A2：缩写段/参数 fail-closed 最坏语义。"""

    def test_param_abbrev_not_readonly(self):
        for cmd in ("/file/print det", "/file/print cont",
                    "/log/print fol", "/user/print show-sens",
                    "/interface/print inter=1",
                    "/interface/print fil=out.txt"):
            self.assertEqual(device(cmd, "mikrotik")
                             ["classification"], "change", cmd)
        for cmd in ("/file/print", "/log/print",
                    "/interface/print stats", "/user/print"):
            self.assertEqual(device(cmd, "mikrotik")
                             ["classification"], "readonly", cmd)

    def test_menu_abbrev_high(self):
        for cmd in ("/us/add name=x group=full",
                    "/ip/se/enable telnet",
                    "/interface/br/set bridge1 mtu=9000",
                    "/system/scr/add name=s",
                    "/system/sc/add name=s",
                    "/ip/service/en telnet",
                    "/ip/service/enable tel",
                    "/user/ad name=x group=full"):
            result = device(cmd, "mikrotik")
            self.assertEqual(result["classification"], "change", cmd)
            self.assertEqual(result["risk_level"], "high", cmd)

    def test_relative_verb_abbrev_high(self):
        for commands in (
                ["/user", "ad name=x group=full"],
                ["/ip/service", "en telnet"],
                ["/interface/bridge", "se bridge1 mtu=9000"],
                ["/user", "re admin"],
                ["/ip/service", "di ssh"],
                ["/ip", "se", "en telnet"]):
            result = normalize_sequence(commands, "mikrotik")
            self.assertEqual(result["risk_level"], "high", commands)

    def test_huawei_reboot_abbrev_high(self):
        for cmd in ("reb", "rebo", "reboot"):
            self.assertEqual(risk_level(cmd, "huawei")[0], "high",
                             cmd)
            self.assertEqual(device(cmd, "huawei")["risk_level"],
                             "high", cmd)


class AuditCAirRepeatTests(unittest.TestCase):
    """审计 C4 + 低危：空气短语重复与长文本不可见标记。"""

    def test_air_phrase_repetition(self):
        for text in ("模型未返回内容" * 2, "暂无回复" * 3,
                     "hmm hmm hmm", "um um um", "lol lol lol",
                     "模型未返回内容" * 2000,
                     "嗯模型未返回内容嗯", "hmm暂无回复lol"):
            self.assertFalse(_is_substantive_reply(text), text[:30])
        for text in ("好的", "ok", "结论：链路正常。",
                     "模型未返回内容，但已查到端口 Down。"):
            self.assertTrue(_is_substantive_reply(text), text)

    def test_long_invisible_markers(self):
        for text in ("[](" + "https://example.com/" + "a" * 20000
                     + ")",
                     "![](" + "https://example.com/" + "a" * 20000
                     + ".png)",
                     "[^1]" * 5000,
                     "<span hidden>" + "不可见内容" * 3000
                     + "</span>",
                     '<div style="display:none">' + "x" * 20000
                     + "</div>"):
            start = time.time()
            self.assertFalse(_is_substantive_reply(text), text[:30])
            self.assertLess(time.time() - start, 2)
        self.assertTrue(_is_substantive_reply(
            "[结论](https://example.com/" + "a" * 20000 + ")"))


class AuditCMetadataTests(unittest.TestCase):
    """审计 C5：各通道共用元数据集合与归一。"""

    HOSTS = ("fd00:ec2::254",
             "fd00:0ec2:0000:0000:0000:0000:0000:0254",
             "::ffff:169.254.169.254", "::ffff:a9fe:a9fe",
             "0:0:0:0:0:ffff:a9fe:a9fe",
             "0:0:0:0:0:ffff:169.254.169.254",
             "metadata.google", "metadata",
             "metadata.google.internal", "169.254.169.254",
             "2852039166", "100.100.100.200")

    def test_shared_metadata_set(self):
        for host_name in self.HOSTS:
            self.assertTrue(is_metadata_host(host_name), host_name)
            self.assertTrue(
                cluster_ops._is_metadata_target(host_name), host_name)
        for host_name in ("10.0.0.1", "example.com", "::ffff:10.0.0.1",
                          "fd00:ec2::255"):
            self.assertFalse(is_metadata_host(host_name), host_name)

    def test_host_and_transaction_channels(self):
        for host_name in ("[fd00:ec2::254]",
                          "[::ffff:a9fe:a9fe]", "metadata.google",
                          "metadata"):
            result = host(f"curl -s http://{host_name}/latest/")
            self.assertEqual(result["classification"], "change",
                             host_name)
        for url in ("http://[fd00:ec2::254]/",
                    "http://[::ffff:169.254.169.254]/",
                    "http://metadata.google/",
                    "http://metadata/"):
            with self.assertRaises(TransactionError, msg=url):
                _classify_http_check({"url": url}, "cluster", None,
                                     400)


class AuditCExpectRegexTests(unittest.TestCase):
    """审计 C6：相邻量词串拒绝、全局标志放行。"""

    def test_adjacent_quantifiers_rejected(self):
        for pat in (r"a*a*a*a*b", r".*.*.*x",
                    r"[a-z]*[a-z]*[a-z]*!",
                    r"(?:a|aa)" * 6, r"a+a+a+b",
                    r"\d*\d*\d*x"):
            self.assertIsNotNone(_expect_regex_issue(pat), pat)

    def test_global_flags_and_normal_allowed(self):
        for pat in (r"(?i)ok", r"(?s).*", r"(?i)version \d+",
                    r"a+b+", r"[a-z]+[0-9]+", r"(abc)+",
                    r"Version \d+\.\d+", r".*ok.*"):
            self.assertIsNone(_expect_regex_issue(pat), pat)


class AuditCLowTests(unittest.TestCase):
    """审计 C7 低危：GID 截断/无映射、sanity 轮转、file_transfer。"""

    def test_gid_truncated_hex_not_mapped(self):
        out = ("rocep1s0f0 1 3 ffff:0a14:010b 10.20.1.11 v2\n"
               "rocep1s0f0 1 4 ::ffff:0a14:010b 10.20.1.11 v2\n"
               "rocep1s0f0 1 5 0:0:0:0:0:ffff:0a14:010b "
               "10.20.1.11 v2\n")
        entries = cluster_ops._parse_gid_entries(out)
        by_index = {e["index"]: e for e in entries}
        self.assertTrue(by_index[3]["mismatch"])
        self.assertFalse(by_index[4]["mismatch"])
        self.assertFalse(by_index[5]["mismatch"])

    def test_gid_no_rdma_mapping_unknown(self):
        cluster = {"id": 7, "name": "t", "switch_device_id": None,
                   "service": {}, "is_mock": False,
                   "members": [{"id": 1, "name": "spark-1",
                                "role": "head",
                                "fabric_ips": ["10.20.1.11"]}]}
        output = ("2: enp1s0f0np0: <BROADCAST,MULTICAST,UP> "
                  "mtu 9000 qdisc mq state UP\n"
                  "enp1s0f0np0 UP 10.20.1.11/24\n"
                  "rocep1s0f0 1 3 ::ffff:10.20.1.11 "
                  "10.20.1.11 v2")
        with mock.patch.object(cluster_ops.targets, "get_cluster",
                               return_value=cluster), \
                mock.patch.object(cluster_ops.targets,
                                  "get_host_row",
                                  side_effect=lambda hid: {"id": hid}), \
                mock.patch.object(cluster_ops.targets,
                                  "host_password", return_value=""), \
                mock.patch.object(
                    cluster_ops, "run_host_command",
                    return_value={"output": output, "exit_code": 0,
                                  "timeout": False}):
            result = cluster_ops.fabric_checks(7)
        gid = [c for c in result["checks"]
               if c["name"] == "RoCE GID 索引一致性"]
        self.assertEqual(gid[0]["status"], "unknown")

    def test_sanity_token_rotation_17_20(self):
        sanity = cluster_ops.check_output_sanity
        for period in (17, 20):
            tokens = [f"tok{i}" for i in range(period)]
            self.assertFalse(
                sanity(" ".join(tokens * 3))["ok"], period)
        self.assertTrue(sanity(
            "巡检完成核心交换机端口全部正常错误计数为零"
            "上行链路利用率约三成建议下周复查光功率")["ok"])

    def test_file_transfer_sensitive_write(self):
        for path in ("/data/id_rsa", "/home/x/.ssh/authorized_keys",
                     "/data/authorized_keys", "/home/x/.bashrc",
                     "/etc/cron.d/job", "/data/cron.daily/job",
                     "/var/spool/cron/root", "/usr/local/bin/tool",
                     "/usr/local/sbin/tool"):
            action = {"kind": "file_transfer",
                      "source_path": "/data/model.bin",
                      "dest_path": path}
            self.assertEqual(
                _classify_action(action, "cluster", "x")["risk"],
                "high", path)
        action = {"kind": "file_transfer",
                  "source_path": "/data/model.bin",
                  "dest_path": "/data/model2.bin"}
        self.assertEqual(
            _classify_action(action, "cluster", "x")["risk"],
            "medium")


class Review2ExpectRegexTests(unittest.TestCase):
    """复审中危：分隔符重置相邻串 + 执行层超时兜底。"""

    def test_separator_does_not_reset(self):
        for pat in (".*a" * 8 + "b", "a*(?:)" * 8 + "b",
                    r"a*(?:a{0})" * 8 + "b", "a*(?:|)" * 8 + "b",
                    ".*a" * 4 + "b", "a*a" * 4 + "b",
                    r"(a|a)+", r"(ab|a[b])+", r"(a+){3}",
                    r"(.*ab){3}",
                    r"(?:.*a.*a.*a)(?:.*a.*a.*a)b"):
            self.assertIsNotNone(_expect_regex_issue(pat), pat)

    def test_normal_forms_allowed(self):
        for pat in (r"\d{1,3}(\.\d{1,3}){3}", r"(abc|def)+",
                    r"(a|b)+", r"\d+\.\d+\.\d+\.\d+",
                    r"([0-9a-f]{2}:){5}[0-9a-f]{2}",
                    r".*error.*timeout.*",
                    r"[a-z]+-[a-z]+-[a-z]+-[a-z]+"):
            self.assertIsNone(_expect_regex_issue(pat), pat)

    def test_search_timeout_kills_child(self):
        start = time.time()
        self.assertIsNone(_expect_regex_search(
            ".*a" * 8 + "b", "a" * 2000, timeout=0.5))
        self.assertLess(time.time() - start, 3)
        self.assertTrue(_expect_regex_search(
            r"Version \d+\.\d+", "Version 7.1"))
        self.assertFalse(_expect_regex_search(
            r"Version \d+\.\d+", "no version here"))

    def test_verification_timeout_failed_not_hang(self):
        stage = {"verification": {"kind": "host_command",
                                  "command": "cat /tmp/out",
                                  "expect_regex": ".*a.*a.*ab"},
                 "target_type": "host", "target_id": 1}
        with mock.patch.object(
                transactions, "_execute_action",
                return_value={"success": True,
                              "output": "a" * 5000}), \
                mock.patch.object(
                    transactions, "_EXPECT_REGEX_TIMEOUT_SEC", 0.5):
            start = time.time()
            result = _run_verification(stage, None)
            self.assertLess(time.time() - start, 3)
        self.assertEqual(result["status"], "failed")
        self.assertIn("超时", result["detail"])

    def test_verification_regex_pass_and_miss(self):
        stage = {"verification": {"kind": "host_command",
                                  "command": "cat /tmp/out",
                                  "expect_regex":
                                      r"\d{1,3}(\.\d{1,3}){3}"},
                 "target_type": "host", "target_id": 1}
        with mock.patch.object(
                transactions, "_execute_action",
                return_value={"success": True,
                              "output": "ip 10.0.0.1 up"}):
            self.assertEqual(
                _run_verification(stage, None)["status"], "passed")
        with mock.patch.object(
                transactions, "_execute_action",
                return_value={"success": True,
                              "output": "no address"}):
            self.assertEqual(
                _run_verification(stage, None)["status"], "failed")


class Review2RouterOSShortTests(unittest.TestCase):
    """复审中危：短参数名/1 字母段阈值残留。"""

    def test_short_param_not_readonly(self):
        for cmd in ("/interface/print in=1",
                    "/interface/print fi=out.txt",
                    "/export fi=out", "/user/print show",
                    "/interface/print show", "/export show",
                    "/file/print d", "/interface/print i=1",
                    "/interface/print f=out", "/export f=out",
                    "/log/print f", "/user/print s",
                    "/file/print c"):
            result = device(cmd, "mikrotik")
            self.assertEqual(result["classification"], "change", cmd)
            self.assertEqual(result["risk_level"], "medium", cmd)

    def test_one_letter_menu_and_service_high(self):
        for cmd in ("/u/add", "/u/add name=x group=full",
                    "/i/se/enable telnet", "/s/script/add",
                    "/ip/service/enable t",
                    "/ip/service/enable a",
                    "/ip/service/enable f",
                    "/user/a name=x", "/ip/service/e telnet",
                    "/i/b/set bridge1 mtu=9000",
                    "/ip/service/set t d=no"):
            result = device(cmd, "mikrotik")
            self.assertEqual(result["classification"], "change", cmd)
            self.assertEqual(result["risk_level"], "high", cmd)
        self.assertEqual(device("/ip/service/enable ssh",
                                "mikrotik")["risk_level"], "medium")

    def test_relative_one_letter_sequence_high(self):
        for commands in (["/u", "add name=x"],
                         ["s", "script", "add name=x"]):
            result = normalize_sequence(commands, "mikrotik")
            self.assertEqual(result["classification"], "change",
                             commands)
            self.assertEqual(result["risk_level"], "high", commands)

    def test_patrol_readonly_not_hurt(self):
        patrol = [
            "/interface/print", "/interface/print stats",
            "/interface/ethernet/print stats",
            "/interface/bridge/print",
            "/interface/bridge/port/print", "/ip/address/print",
            "/ip/route/print", "/ip/service/print",
            "/system/resource/print", "/system/identity/print",
            "/log/print", "/file/print", "/export",
            "/export verbose", "/user/print",
            "/interface/print detail",
            "/interface/print where name=ether1",
            "/interface/print count-only",
            "/ip/route/print where dst-address=0.0.0.0/0",
            "/ping 1.1.1.1 count=5",
            "/interface/ethernet/monitor ether1 once",
            "/system/clock/print", "/ip/dns/print",
            "/interface/wireless/print"]
        for cmd in patrol:
            self.assertEqual(device(cmd, "mikrotik")
                             ["classification"], "readonly", cmd)


class Review2AirSynonymTests(unittest.TestCase):
    """复审低-中：空气短语同义漏判。"""

    def test_synonyms_are_air(self):
        for text in ("模型未返回任何内容", "模型没有返回内容",
                     "暂无回复内容", "没有回复", "暂无内容",
                     "模型未返回內容", "暫無回覆", "沒有回覆",
                     "請稍候", "處理中", "ｈｍｍ", "ＨＭＭ",
                     "ｈｍｍｈｍｍ", "no response no response",
                     "No Response", "处理中处理中",
                     "请稍候请稍候", "处理中", "请稍候",
                     "please wait please wait",
                     "模型未返回内容x", "模型未返回内容了",
                     "没有回复了", "处理中…", "no responsex"):
            self.assertFalse(_is_substantive_reply(text), text)

    def test_normal_short_confirm_kept(self):
        for text in ("好的", "ok", "ＯＫ", "是", "否", "42",
                     "已完成", "处理完成", "结论：链路正常。",
                     "模型未返回内容，但已查到端口 Down。",
                     "请稍候，正在查端口状态",
                     "稍等，端口已恢复",
                     "没有回复的原因是设备离线", "嗯好"):
            self.assertTrue(_is_substantive_reply(text), text)



class FinalReviewExpectRegexFlagTests(unittest.TestCase):
    """终审中危：expect_regex 判定层 (?i)/(?x)/类内转义语义。"""

    def test_ignorecase_overlap_rejected(self):
        for pat in (r"(?i)" + r"[a]*A" * 6 + "+b",
                    r"(?i)(aB|Ab)+$",
                    r"(?i:" + r"[a]*A" * 6 + "+b)",
                    r"(?i:(aB|Ab))+$",
                    r"(?i)((aB|Ab)|cd)+",
                    r"(?i)" + r"[a-c]*C" * 6 + "+d",
                    r"(?i)" + (r"[k]*" + "K") * 6 + "+b"):
            self.assertIsNotNone(_expect_regex_issue(pat), pat)

    def test_verbose_separator_not_mandatory(self):
        for pat in (r"(?x)a* a* a* a* b",
                    "(?x)a* #x\na* #y\na* b",
                    r"(?x:a* a* a* b)",
                    "(?x:a* #c\na* a* b)"):
            self.assertIsNotNone(_expect_regex_issue(pat), pat)

    def test_class_escape_decoded(self):
        for pat in ((r"[\x41]*A" * 6) + "+b",
                    (r"[\101]*A" * 6) + "+b",
                    (r"[\b]*" + "\x08") * 6 + "+b",
                    (r"[\b]*\x08" * 6) + "+b",
                    (r"[\x41-\x5a]*B" * 6) + "+c",
                    (r"[A]*\x41" * 6) + "+b"):
            self.assertIsNotNone(_expect_regex_issue(pat), pat)

    def test_normal_flag_forms_allowed(self):
        for pat in (r"\d{1,3}(\.\d{1,3}){3}", r"(abc|def)+",
                    r"(a|b)+", r"(?i)ok", r"(?i)OK.*done",
                    r"(?i)(ab|cd)+", r"(?i)Version \d+",
                    r"(?x)Version\ \d+\.\d+",
                    "(?x)ok # comment\ndone", r"(?x)[ ]+ok",
                    r"(?x:a b c)", r"(?x)a*\#a*\#a*\#a*b",
                    (r"[\x41]*B" * 6) + "+c",
                    r"(?i)" + r"[a]*b" * 6 + "+c",
                    r"([0-9a-f]{2}:){5}[0-9a-f]{2}"):
            self.assertIsNone(_expect_regex_issue(pat), pat)


class FinalReviewRouterOSEnableTests(unittest.TestCase):
    """终审中危：enable 未知/选择器/序号目标按最坏语义 high。"""

    def test_unknown_selector_number_high(self):
        for cmd in ("/ip/service/enable [find]",
                    '/ip/service/enable [find name~"tel"]',
                    "/ip/service/enable 0",
                    "/ip/service/enable 0,1",
                    "/ip/service/enable",
                    "/ip/service/enable foo",
                    "/ip/service/enable [find disabled=yes]",
                    "/ip/service/en [find]",
                    "/ip/se/enable 0",
                    "/ip/service/enable telnet",
                    "/ip/service/set [find] disabled=no",
                    "/ip/service/disable [find]"):
            result = device(cmd, "mikrotik")
            self.assertEqual(result["classification"], "change", cmd)
            self.assertEqual(result["risk_level"], "high", cmd)
        result = normalize_sequence(
            ["/ip/service", "enable [find]"], "mikrotik")
        self.assertEqual(result["risk_level"], "high")

    def test_explicit_safe_service_medium(self):
        for cmd in ("/ip/service/enable ssh",
                    "/ip/service/enable https",
                    "/ip/service/enable winbox",
                    "/ip/service/enable [find name=ssh]",
                    '/ip/service/enable [find name="ssh"]',
                    "/ip/service/enable ssh,https",
                    "/ip/service/set ssh disabled=no",
                    "/ip/service/set [find name=ssh] disabled=no"):
            result = device(cmd, "mikrotik")
            self.assertEqual(result["risk_level"], "medium", cmd)
        result = normalize_sequence(
            ["/ip/service", "enable ssh"], "mikrotik")
        self.assertEqual(result["risk_level"], "medium")


class FinalReviewAirSynonymTests(unittest.TestCase):
    """终审低危：空气同义整类（组合语义生成）漏判。"""

    def test_synonym_classes_are_air(self):
        for text in ("暂无任何回复", "没有任何内容",
                     "未收到任何回复", "暫無任何回覆",
                     "返回为空", "输出为空", "模型返回为空",
                     "尚未回复", "还未回复", "還未回覆",
                     "稍等一下", "请稍等一下", "等一下",
                     "稍候片刻", "请稍候片刻", "正在等待回复",
                     "no output", "empty output", "wait please",
                     "no content", "model returned nothing",
                     "模型未给出回复", "模型沒有給出回覆",
                     "輸出為空", "没有给出任何回答",
                     "模型尚未返回", "空输出", "回复是空的",
                     "No Output"):
            self.assertFalse(_is_substantive_reply(text), text)

    def test_normal_short_confirm_kept(self):
        for text in ("好的", "ok", "是", "否", "42", "已完成",
                     "处理完成", "结论：链路正常。",
                     "等一下，端口已恢复",
                     "返回为空的原因是设备离线",
                     "no output from device, port down",
                     "等待回复期间已查到端口 Down",
                     "输出为空时改查日志", "嗯好"):
            self.assertTrue(_is_substantive_reply(text), text)


class AirSynonymLowSeverityTests(unittest.TestCase):
    """空气同义低危漏判：答复类/还没有组合/英文形态。"""

    def test_reply_class_and_negation_combos_are_air(self):
        for text in ("暂无答复", "没有答复", "暂无任何答复",
                     "未收到答复", "还没有回复", "还没回复",
                     "尚未有回复", "暂未收到回复",
                     "还没有答复", "还没答复", "尚未有答复",
                     "暂未收到答复", "还没有回应",
                     "暂未收到任何答复", "模型还没有答复",
                     "还没有收到回应", "未给出答案",
                     "答案为空", "回应为空", "答复为空",
                     "空答案", "回应是空的", "暫無答覆",
                     "還沒有回應", "暂无答复暂无答复"):
            self.assertFalse(_is_substantive_reply(text), text)

    def test_english_forms_are_air(self):
        for text in ("response is empty", "answer is empty",
                     "reply is empty", "output is empty",
                     "the response is empty",
                     "waiting for reply",
                     "waiting for response",
                     "waiting for a reply",
                     "still waiting for response",
                     "please wait a moment",
                     "please wait a second", "wait a second",
                     "no reply yet", "no response yet",
                     "no answer yet", "model gave no reply",
                     "the model gave no answer",
                     "model returned no output",
                     "the model returned nothing",
                     "no reply yet no reply yet",
                     "please wait a moment "
                     "please wait a moment"):
            self.assertFalse(_is_substantive_reply(text), text)

    def test_normal_and_substantive_tail_kept(self):
        for text in ("好的", "ok", "已完成", "是", "否", "42",
                     "还没有", "还没",
                     "等一下端口已恢复",
                     "等一下，端口已恢复",
                     "no output from device",
                     "no output from device, port down",
                     "暂无答复的原因是设备离线",
                     "还没有回复，但端口已恢复",
                     "答案已生成：端口正常",
                     "waiting for reply from device",
                     "waiting for response, port down",
                     "please wait a moment, "
                     "checking port status",
                     "no reply yet from device, port down",
                     "model gave no reply because "
                     "device offline",
                     "the model returned nothing for "
                     "ether1, checking logs",
                     "response is empty because "
                     "device offline",
                     "结论：链路正常。", "嗯好"):
            self.assertTrue(_is_substantive_reply(text), text)


if __name__ == "__main__":
    unittest.main()
