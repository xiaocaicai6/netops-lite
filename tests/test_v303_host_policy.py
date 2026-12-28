"""v3.0.3 主机/RouterOS 只读判定与占位识别回归。

口径：只读直达必须真只读，拿不准判变更走审批（可见可改），
仅灾难级硬拦；正常巡检不误伤；通用规则而非逐字符串堵。
覆盖：跨段变量展开、长选项缩写、ip 未知动作、白名单动词参数、
awk @load、wget -e、pip 全局选项、危险 env/目标切换、裸设备
灾难级、占位识别（find_placeholders/scan_placeholders）、
RouterOS where 冒号脚本与缩写风险对齐。
运行：python -m unittest tests.test_v303_host_policy -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v303-"))

from app import command_policy as cp  # noqa: E402
from app.host_transport import (classify_host_command,  # noqa: E402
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
                self.assertEqual(result["blocked_label"], "", cmd)
                ok, _ = validate_host_readonly(cmd)
                self.assertFalse(ok, cmd)

    def assertDangerous(self, *commands):
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "dangerous",
                                 f"{cmd}: {result}")
                self.assertTrue(result["blocked_label"], cmd)


class TestVariableExpansion(HostBase):
    """H1：未解析变量展开一律变更；echo/printf/test 豁免。"""

    def test_cross_segment_assignment_change(self):
        self.assertChange(
            "A=-delete; find /tmp $A",
            "A=-i; sed $A 's/a/b/' file",
            "A='{print}'; awk $A file",
            "A=set; ip link $A eth0 up",
            "$ARGS",
            "ls $ARGS",
            "ls $@",
            "ls $*",
            "ls ${arr[@]}",
            "ls $1",
            'ls "$HOME"',
            "ls ${HOME}",
            "ls ${HOME:-/tmp}",
            "cat $FILE",
            "grep -r pattern $DIR",
        )

    def test_harmless_special_and_quoted_readonly(self):
        self.assertReadonly(
            "echo $?",
            "echo $$ $# $0 $- $!",
            "echo ${?}",
            "ls '$HOME'",
            "grep '$HOME' file",
            "awk '{print $1, $3}' file",
            "echo $((1 + 2))",
        )

    def test_echo_printf_test_exempt(self):
        # 纯输出/谓词动词展开不产生写操作，豁免；ls $HOME 走审批
        self.assertReadonly(
            "echo $HOME",
            "echo ${HOME}",
            "printf '%s\\n' $HOME",
            'test -n "$VAR"',
            '[ -f "$FILE" ] && ls /data',
        )
        self.assertChange("ls $HOME")


class TestLongOptionAbbreviation(HostBase):
    """H2：特殊动词长选项只认精确全名，缩写/未知一律变更。"""

    def test_abbreviated_write_options_change(self):
        self.assertChange(
            "sed --in-p 's/a/b/' file",
            "sed --expr='s/a/b/' file",
            "sed --fi=script.sed file",
            "sort --out=/tmp/out file",
            "sort --compress-p=cat file",
            "sysctl --loa",
            "sysctl --sys",
            "sysctl --fil=/etc/sysctl.conf",
            "journalctl --rot",
            "journalctl --flu",
            "dmesg --cle",
            "ss --ki state established",
            "ss --dia=/tmp/diag",
            "arp --del 192.168.1.1",
            "arp --fil /etc/ethers",
            "awk --sour='{print}' file",
            "awk --incl=lib.awk '{print}' file",
            "awk --loa=ext '{print}' file",
            "wget --post-d=a=b -O- https://example.com",
            "wget --save-cook=/tmp/cookies -O- https://example.com",
            "git config --edi",
            "git config --remove-s user",
            "git symbolic-ref --del HEAD",
            "git log --out=/tmp/out",
            "curl --out=/tmp/out https://example.com",
            "curl --conf /tmp/curlrc https://example.com",
            "nvidia-smi --gpu-rese",
            "ethtool --show-ee eth0",
            "find /tmp -del",
            "uniq --cou file",
        )

    def test_exact_long_options_readonly(self):
        self.assertReadonly(
            "journalctl --since today -u docker -n 100",
            "ls --color=auto /tmp",
            "sed -n '1,20p' /etc/hosts",
            "sort --reverse --numeric-sort file",
            "sysctl --all",
            "dmesg --human",
            "ss --tcp --listening --numeric --processes",
            "arp --numeric",
            "awk --assign=x=1 '{print x}' file",
            "wget --spider --max-redirect=0 https://example.com",
            "git config --list",
            "git config user.name",
            "git symbolic-ref --short HEAD",
            "git log --oneline -5",
            "curl --silent https://example.com",
            "nvidia-smi --query-gpu=name --format=csv,noheader",
            "ethtool --show-eee eth0",
        )


class TestIpUnknownAction(HostBase):
    """H6：ip 未知动作不回落隐式 show。"""

    def test_unknown_and_abbreviated_change_actions(self):
        self.assertChange(
            "ip netns attach 123 ns1",
            "ip xfrm state update src 10.0.0.1 dst 10.0.0.2",
            "ip xfrm policy update",
            "ip addr repl 10.20.1.11/24 dev eth0",
            "ip link chan eth0 up",
            "ip addr dele 10.20.1.11/24 dev eth0",
            "ip route flus",
            "ip vrf exec vrf1 ls",
            "ip -n ns1 addr show",
            "ip --bat=/tmp/cmds",
        )

    def test_readonly_forms_kept(self):
        self.assertReadonly(
            "ip a",
            "ip addr show",
            "ip ad sh",
            "ip link show",
            "ip link eth0",
            "ip -br addr",
            "ip --json addr show",
            "ip route show table main",
            "ip route get 8.8.8.8",
            "ip neigh show",
            "ip xfrm state show",
            "ip netns list",
            "ip netns identify 123",
        )


class TestWhitelistVerbParams(HostBase):
    """H3/H4/H5：白名单动词写参数、awk @load、wget -e。"""

    def test_second_positional_and_cluster_write(self):
        self.assertChange(
            "xxd in.bin out.bin",
            "xxd {in,out}",
            "xxd *",
            "sensors -s",
            "sensors -us",
            "perfquery -r",
            "perfquery -R",
            "blkid -g",
            "blkid -c /tmp/blkid.cache",
            "blkid -w /dev/sda",
            "file -Cm magic",
            "file --compil magic",
            "uniq {in,out}",
            "uniq *",
            "uniq in.txt out.txt",
            "ibping -S server",
            "ping -f 127.0.0.1",
            "ping -fc 3 127.0.0.1",
            "df --sync /",
        )

    def test_awk_load_include_and_wget_execute(self):
        self.assertChange(
            "awk '@load \"filefuncs\" {print}' file",
            "awk -e '@load \"filefuncs\"' file",
            "awk '@include \"lib.awk\" {print}' file",
            "awk --ass=x=1 '{print}' file",
            "awk -W exec=prog.awk file",
            "wget -e 'output_document=/tmp/out' https://example.com",
            "wget --execute='post_data=a=b' -O- https://example.com",
            "wget --config=/tmp/wgetrc -O- https://example.com",
        )

    def test_normal_forms_readonly(self):
        self.assertReadonly(
            "xxd -l 64 in.bin",
            "sensors",
            "perfquery",
            "blkid -o value /dev/sda",
            "file /etc/hosts",
            "file -m magic file",
            "uniq -c file",
            "ibping -c 3 1",
            "ping -c 3 -M do -s 8972 10.20.1.12",
            "df -h / /data",
            "awk '{print $1}' file",
            "wget -qO- --max-redirect=0 https://example.com",
        )


class TestPipAndTargetSwitch(HostBase):
    """H7/H8：pip 全局选项、危险 env、目标切换。"""

    def test_pip_global_write_options(self):
        self.assertChange(
            "pip --log=/tmp/pip.log list",
            "pip --python=/usr/bin/python3 list",
            "pip --cache-dir=/tmp/cache list",
            "pip --index-url=https://example.com/simple list",
            "pip list --log=/tmp/pip.log",
        )
        self.assertReadonly("pip list", "pip show requests",
                            "pip -q list")

    def test_dangerous_env_prefix(self):
        self.assertChange(
            "HOME=/tmp ls",
            "CURL_HOME=/tmp curl https://example.com",
            "WGETRC=/tmp/wgetrc wget -O- https://example.com",
            "GIT_DIR=/tmp/repo git status",
            "KUBECONFIG=/tmp/kubeconfig kubectl get pods",
            "DOCKER_HOST=tcp://10.0.0.1:2375 docker ps",
            "GCONV_PATH=/tmp ls",
            "GIT_TRACE=/tmp/trace git status",
        )
        self.assertReadonly("LC_ALL=C ls /data", "TZ=UTC date",
                            "CUDA_VISIBLE_DEVICES=0 nvidia-smi")

    def test_target_switch_options(self):
        self.assertChange(
            "docker --host tcp://10.0.0.1:2375 ps",
            "docker --context prod ps",
            "kubectl --server=https://10.0.0.1 get pods",
            "kubectl --kubeconfig=/tmp/kubeconfig get pods",
            "kubectl --as=admin get pods",
            "kubectl get pods --as=admin",
            "systemctl --host=other status docker",
            "systemctl status docker --host=other",
            "journalctl --machine=other",
            "hostnamectl --host=other",
            "ssh -F /tmp/ssh_config host ls",
            "ssh -o ProxyCommand=id host",
            "curl --config /tmp/curlrc https://example.com",
        )
        self.assertReadonly(
            "docker ps",
            "docker logs --tail 50 inference",
            "kubectl get pods -A",
            "kubectl get pods -n kube-system -o wide",
            "systemctl status docker",
            "hostnamectl",
        )


class TestBareDeviceCatastrophic(HostBase):
    """H9：裸设备路径通用判定，灾难级硬拦。"""

    def test_device_write_dangerous(self):
        self.assertDangerous(
            "dd if=/dev/zero of=/dev/disk/by-id/ata-disk0",
            "dd if=/dev/zero of=/dev/dm-0",
            "dd if=/dev/zero of=/dev/loop0",
            "dd if=/dev/zero of=/dev/mapper/vg-lv",
            "shred /dev/dm-0",
            "shred /dev/disk/by-uuid/1234-5678",
            "echo x > /dev/dm-0",
            "echo x > /dev/disk/by-path/pci-0000:01:00.0",
            "cp image.img /dev/dm-0",
            "tee /dev/sda",
            "mkswap /dev/loop0",
        )

    def test_device_read_and_regular_file(self):
        # v3.0.5：cat 裸设备整盘读判变更（与 cat < /dev/sda 同口径）
        self.assertChange("cat /dev/sda")
        self.assertReadonly("lsblk /dev/nvme0n1",
                            "blkid /dev/sda")
        # 普通文件 shred/dd 至少高风险变更，不只 medium
        for cmd in ("shred /tmp/file", "dd if=a of=/tmp/b"):
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "change")
                self.assertEqual(result["risk"], "high")


class TestPlaceholders(unittest.TestCase):
    def test_placeholder_forms_found(self):
        cases = [
            "【待填:IP】", "【待填：管理地址】", "【待填:】",
            "<DIR>", "<target-ip>", "{{dir}}", "{{ target_ip }}",
            "TODO", "xxx", "XXX", "x.x.x.x", "${DIR}", "$IP",
            "CHANGE_ME", "<待填>", "[待填]", "[DIR]",
            "【待\u200b填:IP】", "TO\u200bDO", "<D\u200bIR>",
            "${D\u200bIR}", "ip=${IP}", "address=<待填>",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertTrue(cp.find_placeholders(text), text)

    def test_normal_commands_not_placeholder(self):
        cases = [
            "find . -exec ls {} ;",
            "awk '{print $1}' file",
            "echo ${HOME}",
            "echo $HOME",
            "ls ${PATH}",
            "docker version --format '{{.Server.Version}}'",
            "ls [A-Z]",
            "cat <input>",
            "description 上联口",
            "ip address 10.20.1.11 255.255.255.0",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertEqual(cp.find_placeholders(text), [], text)

    def test_shell_placeholder_vs_real_variable(self):
        self.assertTrue(cp.find_placeholders("${DIR}"))
        self.assertTrue(cp.find_placeholders("${HOST}"))
        self.assertTrue(cp.find_placeholders("${USER}"))
        self.assertEqual(cp.find_placeholders("${HOME}"), [])
        self.assertEqual(cp.find_placeholders("${PATH}"), [])
        self.assertEqual(cp.find_placeholders("${HOSTNAME}"), [])

    def test_scan_recursive_including_keys(self):
        obj = {"actions": [{"command": "ls 【待填:目录】"}],
               "【待填:键】": {"nested": ["<IP>", "normal"]},
               "count": 3}
        found = cp.scan_placeholders(obj)
        self.assertIn("【待填:目录】", found)
        self.assertIn("【待填:键】", found)
        self.assertIn("<IP>", found)
        self.assertEqual(cp.scan_placeholders(
            {"a": ["ls /data", {"b": "echo ${HOME}"}]}), [])

    def test_parse_config_placeholder_lines_kept(self):
        result = cp.parse_config_text(
            "system-view\n"
            "interface 【待填：接口】\n"
            " ip address <待填> 255.255.255.0\n"
            "vlan {{vlan_id}}\n"
            "这是说明文字行\n")
        self.assertIn("interface 【待填：接口】", result["commands"])
        self.assertIn("ip address <待填> 255.255.255.0",
                      result["commands"])
        self.assertIn("vlan {{vlan_id}}", result["commands"])
        skipped = [item["line"] for item in result["skipped"]]
        self.assertIn("这是说明文字行", skipped)


class TestRouterOS(unittest.TestCase):
    def detail(self, cmd):
        return cp.classify_command_detail(cmd, "mikrotik")

    def test_where_colon_script_after_regex_operators(self):
        for cmd in ("/interface/print where name~:execute",
                    "/interface/print where name.:execute",
                    "/interface/print where (name):execute",
                    "/interface/print where [find name=ether1]:execute"):
            with self.subTest(cmd=cmd):
                detail = self.detail(cmd)
                self.assertEqual(detail["classification"], "change")
                self.assertEqual(detail["risk_level"], "high")
                ok, _ = cp.validate_readonly_command(cmd, "mikrotik")
                self.assertFalse(ok)

    def test_where_normal_readonly_kept(self):
        for cmd in ("/interface/print where name=ether1",
                    "/interface/print where address=2001:db8::1/64",
                    "/interface/print where mac-address=AA:BB:CC:DD:EE:FF",
                    '/interface/print where comment~"[:execute]"',
                    "/interface/print where [find name=ether1]"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.detail(cmd)["classification"],
                                 "readonly", cmd)

    def test_abbreviation_risk_aligned(self):
        for cmd in ("/system/reset-config", "/system/reset-co",
                    "/disk/format-d", "/disk/format"):
            with self.subTest(cmd=cmd):
                detail = self.detail(cmd)
                self.assertEqual(detail["classification"], "dangerous")
                self.assertEqual(detail["risk_level"], "catastrophic")
                self.assertFalse(detail["can_approve"])
        for cmd, level in (("/system/reb", "high"),
                           ("/user/dis admin", "high"),
                           ("/interface/bridge/port/dis ether1", "high")):
            with self.subTest(cmd=cmd):
                detail = self.detail(cmd)
                self.assertEqual(detail["classification"], "change")
                self.assertEqual(detail["risk_level"], level)
        # reset-counters 缩写不是恢复出厂，不误伤为灾难级
        detail = self.detail("/system/reset-coun")
        self.assertNotEqual(detail["classification"], "dangerous")
        # 只读动词缩写与菜单导航保持原口径
        self.assertEqual(self.detail("/interface/prin")
                         ["classification"], "readonly")
        detail = self.detail("/interface/bridge/port")
        self.assertEqual(detail["classification"], "change")
        self.assertEqual(detail["risk_level"], "low")


class TestNormalInspection(HostBase):
    def test_common_inspection_readonly(self):
        self.assertReadonly(
            "ls -la /data/models",
            "cat /etc/os-release",
            "ps aux | grep python",
            "df -h / /data",
            "free -h; df -h /",
            "ip -br addr",
            "ip link show; ibdev2netdev; show_gids",
            "nvidia-smi --query-gpu=name,driver_version "
            "--format=csv,noheader",
            "docker ps",
            "docker version --format '{{.Server.Version}}'",
            "systemctl status docker",
            "journalctl -u docker --since today -n 100",
            "curl -s http://127.0.0.1:30000/v1/models",
            "ping -c 3 10.20.1.12",
            "ls --color=auto /tmp",
            "echo $HOME",
            "hostnamectl",
            "pip list",
            "kubectl get pods -A",
        )


if __name__ == "__main__":
    unittest.main()
