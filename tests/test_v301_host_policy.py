"""v3.0.1 主机只读判定加固验收（任务A）。

口径：只读直达必须真只读。白名单动词逐个参数审查写参数；命令替换/
进程替换/单 & 后台/写重定向/路径型二进制/sudo/env 包装执行不按
只读直达，判 change 走审批（可见可改、不硬拦），灾难级仍硬拦。
正常只读巡检（含管道组合、2>/dev/null、2>&1、引号内危险符号）
必须仍只读直达。
运行：python -m unittest tests.test_v301_host_policy -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.host_transport import (classify_host_command,  # noqa: E402
                                validate_host_readonly)


class HostPolicyBase(unittest.TestCase):
    def assertReadonly(self, *commands):
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "readonly",
                                 f"{cmd}: {result}")
                ok, reason = validate_host_readonly(cmd)
                self.assertTrue(ok, f"{cmd}: {reason}")

    def assertChange(self, *commands, risk=None):
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "change",
                                 f"{cmd}: {result}")
                if risk:
                    self.assertEqual(result["risk"], risk,
                                     f"{cmd}: {result}")
                ok, _ = validate_host_readonly(cmd)
                self.assertFalse(ok, cmd)

    def assertDangerous(self, *commands):
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "dangerous",
                                 f"{cmd}: {result}")
                self.assertTrue(result["blocked_label"], cmd)
                ok, _ = validate_host_readonly(cmd)
                self.assertFalse(ok, cmd)


class TestShellConstructs(HostPolicyBase):
    def test_background_and_substitution_change(self):
        self.assertChange(
            "ls -la /data &",
            "sleep 100 & ls",
            "ls & ls",
            "echo $(id)",
            "ls $(pwd)",
            "echo `id`",
            'echo "$(id)"',          # 双引号内仍展开执行
            "diff <(ls /a) <(ls /b)",
            "cat <(ls)",
            "tee >(cat) < file",
        )

    def test_redirect_write_change(self):
        self.assertChange(
            "ls > /tmp/out.txt",
            "ls >> /tmp/out.txt",
            "ls 1> /tmp/out.txt",
            "ls 2> /tmp/err.txt",
            "ls 2>>/tmp/err.txt",
            "ls &> /tmp/out.txt",
            "ls &>>/tmp/out.txt",
            "ls >& /tmp/out.txt",
            "echo x >| /tmp/out.txt",
            "ls 2>&1 > /tmp/out.txt",
            "cat file <> /tmp/rw.txt",
        )

    def test_quoted_symbols_not_misjudged(self):
        self.assertReadonly(
            "grep '$()' file",
            "echo 'a & b'",
            "echo 'a > b'",
            'echo "a; b | c & d"',
            "grep 'a>b' file",
            'grep "a|b" file',
            "ls 'a;b'",
            "echo $((1 + 2))",
        )

    def test_safe_redirects_readonly(self):
        self.assertReadonly(
            "ls /data 2>/dev/null",
            "ls /data 2>&1",
            "ls /data 2>&1 | head",
            "ls >/dev/null 2>&1",
            "ls 1>/dev/null",
            "grep pattern < file",
        )


class TestWrapperAndPath(HostPolicyBase):
    def test_sudo_never_readonly(self):
        self.assertChange(
            "sudo ls /data",
            "sudo -n ls",
            "sudo -u root ls",
            "timeout 5 sudo ls",
            "ls; sudo ls",
            risk="high",
        )

    def test_path_binary_not_whitelisted(self):
        self.assertChange(
            "/tmp/ls",
            "/usr/bin/ls -la",
            "./ls",
            "~/bin/ls",
            "../bin/cat file",
        )

    def test_env_wrapper_execution_change(self):
        self.assertChange(
            "env ls",
            "env FOO=1 ls",
            "env -i ls",
            "env -S 'ls -la'",
        )

    def test_env_pure_view_readonly(self):
        self.assertReadonly(
            "env",
            "printenv",
            "printenv PATH",
            "env | grep -E '^(NCCL|GLOO)_'",
            "env -u FOO",
        )

    def test_python_execution_change(self):
        self.assertChange(
            "python3 -c 'print(1)'",
            "python3 script.py",
            "python3 -V -c 'print(1)'",   # -V 不得放行后续执行
            "python3 -V script.py",
            "python -m http.server",
        )
        self.assertReadonly("python3 -V", "python3 --version")


class TestWriteParamsPerVerb(HostPolicyBase):
    def test_find_write_actions(self):
        self.assertChange(
            "find /tmp -fprint /tmp/out.txt",
            "find /tmp -fprintf /tmp/out.txt '%p\\n'",
            "find /tmp -fls /tmp/out.txt",
            "find /tmp -fprint0 /tmp/out.txt",
            "find /tmp -ok rm {} ;",
            "find /tmp -okdir rm {} ;",
            "find /tmp -delete",
            "find /tmp -exec rm {} ;",
        )
        self.assertReadonly(
            "find /data/models -type f | wc -l",
            "find /tmp -name '*.log' -mtime +7",
            "find . -name x -print0",
        )

    def test_sed_write_and_exec(self):
        self.assertChange(
            "sed -i 's/a/b/' file",
            "sed -ni 's/a/b/p' file",
            "sed -in 's/a/b/' file",
            "sed -i.bak 's/a/b/' file",
            "sed --in-place 's/a/b/' file",
            "sed --in-place=.bak 's/a/b/' file",
            "sed -n '1w /tmp/out.txt' file",
            "sed -n '/error/w /tmp/out.txt' file",
            "sed 's/a/b/w /tmp/out.txt' file",
            "sed 's/a/b/gw /tmp/out.txt' file",
            "sed 's/a/b/e' file",
            "sed -n '/re/e id' file",
            "sed -e 's/a/b/' -e 'w /tmp/out.txt' file",
        )
        self.assertReadonly(
            "sed -n '1,20p' /etc/hosts",
            "sed 's/foo/bar/g' file",
            "sed -n '/error/p' file",
            "sed -n 's/w/e/p' file",
            "sed 'y/w/e/' file",
        )

    def test_awk_write_and_exec(self):
        self.assertChange(
            "awk '{system(\"id\")}' file",
            "awk 'BEGIN{system(\"id\")}'",
            "awk '{print $1 > \"/tmp/out.txt\"}' file",
            "awk '{printf \"%s\", $1 >> \"/tmp/out.txt\"}' file",
            "awk '{print $1 | \"sort\"}' file",
            "awk '{\"id\" | getline x; print x}' file",
            "awk 'BEGIN{getline < \"/etc/hostname\"}'",
            "awk -i inplace '{print}' file",
        )
        self.assertReadonly(
            "awk '{print $1, $3}' file",
            "awk -F: '{print $1}' /etc/passwd",
            "awk '$3 > 100 {print $1}' file",
            "awk '{print ($3>100)}' file",
            "awk '{print \"system(x)\"}' file",
        )

    def test_curl_wget_write(self):
        self.assertChange(
            "curl -o /tmp/out https://example.com",
            "curl -so /tmp/out https://example.com",
            "curl -O https://example.com/file",
            "curl --output /tmp/out https://example.com",
            "curl --output=/tmp/out https://example.com",
            "curl -F file=@x https://example.com/upload",
            "curl --json '{}' https://example.com/api",
            "curl -X POST https://example.com/api",
            "curl -sX DELETE https://example.com/api",
            "curl --request=PUT https://example.com/api",
            "curl --method POST https://example.com/api",
            "curl -d a=b https://example.com/api",
            "curl --data-raw x https://example.com/api",
            "curl --data-binary @file https://example.com/api",
            "curl -T file https://example.com/upload",
            "curl --upload-file file https://example.com/upload",
            "wget https://example.com/file",
            "wget -O /tmp/out https://example.com",
            "wget --output-document=/tmp/out https://example.com",
            "wget --output-document /tmp/out https://example.com",
            "wget --post-data a=b -O- https://example.com",
            "wget --body-data a=b -O- https://example.com",
            "wget --method=POST -O- https://example.com",
        )
        self.assertReadonly(
            "curl -s http://127.0.0.1:30000/v1/models",
            "curl -fsS https://example.com/install.sh | head",
            "curl -I https://example.com",
            "curl -X GET https://example.com",
            "curl --request GET https://example.com",
            "curl -o- https://example.com",
            "wget -qO- --max-redirect=0 https://example.com",
            "wget --spider --max-redirect=0 https://example.com",
        )

    def test_sort_uniq_sar_output(self):
        self.assertChange(
            "sort -o /tmp/out file",
            "sort -o/tmp/out file",
            "sort -ro /tmp/out file",
            "sort --output=/tmp/out file",
            "uniq in.txt out.txt",
            "uniq -c in.txt out.txt",
            "sar -o /tmp/sa.out 1 5",
            "sar -o/tmp/sa.out 1 5",
        )
        self.assertReadonly(
            "sort file",
            "sort -rn file | head",
            "sort -t: -k2 file",
            "uniq -c file",
            "uniq file",
            "sar -u 1 3",
            "sar 1 3",
        )

    def test_hostname_date_write(self):
        self.assertChange(
            "hostname newname",
            "hostname -F /etc/hostname",
            "date -s '2026-01-01 00:00:00'",
            "date --set='2026-01-01'",
            "date 010112002026",
        )
        self.assertReadonly(
            "hostname",
            "hostname -f",
            "hostname -I",
            "date",
            "date +%F",
            "date -u +%FT%TZ",
            "date -d yesterday +%F",
            "date -Ins",
        )

    def test_route_arp_change(self):
        self.assertChange(
            "route add default gw 192.168.1.1",
            "route del default",
            "route -f",
            "arp -d 192.168.1.1",
            "arp -s 192.168.1.1 aa:bb:cc:dd:ee:ff",
            "arp -f /etc/ethers",
            risk="high",
        )
        self.assertReadonly(
            "route",
            "route -n",
            "route show",
            "arp -a",
            "arp -an",
            "arp -i eth0 -a",
        )

    def test_ss_dmesg_journalctl_write(self):
        self.assertChange(
            "ss -K state established",
            "ss -Ktlnp",
            "ss --kill state established",
            "dmesg -C",
            "dmesg -c",
            "dmesg --clear",
            "dmesg --read-clear",
            "journalctl --vacuum-time=1d",
            "journalctl --vacuum-size=100M",
            "journalctl --rotate",
            "journalctl --flush",
            "journalctl --sync",
            "journalctl --setup-keys",
        )
        self.assertReadonly(
            "ss -tlnp",
            "ss -s",
            "dmesg",
            "dmesg -T | tail -20",
            "dmesg -l err",
            "journalctl -u docker --since today -n 100",
            "journalctl -n 50 -u docker",
            "journalctl --disk-usage",
        )

    def test_nvidia_mlnx_rdma_write(self):
        self.assertChange(
            "nvidia-smi -pm 1",
            "nvidia-smi --persistence-mode=1",
            "nvidia-smi --gpu-reset",
            "nvidia-smi -ac 1000,1000",
            "nvidia-smi -lgc 1000",
            "nvidia-smi --lock-gpu-clocks=1000",
            "nvidia-smi -pl 300",
            "nvidia-smi -c 1",
            "nvidia-smi --compute-mode=1",
            "mlnx_qos -i enp1s0f0np0 --pfc=0,0,0,1,0,0,0,0",
            "mlnx_qos -i enp1s0f0np0 --trust=dscp",
            "mlnx_qos -i enp1s0f0np0 --dscp=106",
            "mlnx_qos -i enp1s0f0np0 --ecn=1",
            "mlnx_qos -i enp1s0f0np0 --buffer=1",
            "rdma link set dev rocep1s0f0 state down",
            "rdma link add x type rxeth",
            "rdma dev set rocep1s0f0 netns ns1",
            risk="high",
        )
        self.assertReadonly(
            "nvidia-smi",
            "nvidia-smi -L",
            "nvidia-smi -q -d MEMORY",
            "nvidia-smi --query-gpu=name,driver_version "
            "--format=csv,noheader",
            "nvidia-smi topo -m",
            "mlnx_qos -i enp1s0f0np0",
            "rdma link show",
            "rdma dev show",
        )

    def test_ethtool_sysctl_write(self):
        self.assertChange(
            "ethtool -s eth0 speed 1000",
            "ethtool -A eth0 rx off tx off",
            "ethtool -K eth0 tso off",
            "ethtool -G eth0 rx 1024",
            "ethtool -C eth0 rx-usecs 10",
            "ethtool -L eth0 combined 4",
            "ethtool -N eth0 rx-flow-hash udp4 sdfn",
            "ethtool -P eth0",
            "ethtool -T eth0",
            "ethtool -X eth0 equal 4",
            "ethtool --set-eee eth0 eee on",
            "ethtool --set-ring eth0 rx 1024",
            "sysctl -p",
            "sysctl -p /etc/sysctl.conf",
            "sysctl --load=/etc/sysctl.conf",
            "sysctl -w net.ipv4.ip_forward=1",
            "sysctl net.ipv4.ip_forward=1",
            risk="high",
        )
        self.assertReadonly(
            "ethtool enp1s0f0np0",
            "ethtool -i enp1s0f0np0",
            "ethtool -k enp1s0f0np0",
            "ethtool -g enp1s0f0np0",
            "ethtool -S enp1s0f0np0",
            "ethtool --show-eee enp1s0f0np0",
            "sysctl net.ipv4.conf.all.arp_ignore",
            "sysctl -a | grep arp",
            "sysctl -n kernel.hostname",
        )


class TestIpAbbreviations(HostPolicyBase):
    def test_ip_change_abbreviations(self):
        self.assertChange(
            "ip addr add 10.20.1.11/24 dev enp1s0f0np0",
            "ip addr a 10.20.1.11/24 dev enp1s0f0np0",
            "ip addr ad 10.20.1.11/24 dev enp1s0f0np0",
            "ip addr del 10.20.1.11/24 dev enp1s0f0np0",
            "ip addr d 10.20.1.11/24 dev enp1s0f0np0",
            "ip link set eth0 up",
            "ip link s eth0 up",
            "ip link se eth0 down",
            "ip route add default via 192.168.1.1",
            "ip route a default via 192.168.1.1",
            "ip route del default",
            "ip route flush table main",
            "ip route f",
            "ip neigh flush dev eth0",
            "ip rule add from 10.0.0.0/8 table 100",
            "ip netns add ns1",
            "ip netns exec ns1 ls",
            risk="high",
        )

    def test_ip_readonly_forms(self):
        self.assertReadonly(
            "ip addr show",
            "ip link show",
            "ip -br addr",
            "ip -j addr show",
            "ip -s link show",
            "ip route show",
            "ip route get 8.8.8.8",
            "ip neigh show",
            "ip a",
            "ip l",
            "ip r",
            "ip ad sh",
            "ip link sh",
            "ip addr show dev eth0",
            "ip link show eth0",
            "ip route show table main",
            "ip xfrm state show",
            "ip netns list",
        )


class TestGitWriteParams(HostPolicyBase):
    def test_git_change(self):
        self.assertChange(
            "git branch -D feature",
            "git branch -d feature",
            "git branch -m old new",
            "git branch -c old new",
            "git branch newfeature",
            "git remote add origin https://example.com/r.git",
            "git remote remove origin",
            "git remote set-url origin https://example.com/r.git",
            "git log --output=/tmp/out.txt",
            "git log --output /tmp/out.txt",
            "git diff --output=/tmp/out.txt",
            "git show --output /tmp/out.txt HEAD",
            "git status --output=/tmp/out.txt",
            "git checkout main",
            "git pull",
        )

    def test_git_readonly(self):
        self.assertReadonly(
            "git status",
            "git log --oneline -5",
            "git diff --stat",
            "git branch",
            "git branch -a",
            "git branch --list 'release/*'",
            "git remote",
            "git remote -v",
            "git remote get-url origin",
        )


class TestCatastrophic(HostPolicyBase):
    def test_rm_root_forms_blocked(self):
        self.assertDangerous(
            "rm -rf /",
            "rm -rf /*",
            "rm -rf / /data",
            "rm -rf / --no-preserve-root",
            "rm -rf --no-preserve-root / /tmp",
            "rm / -rf",
            "rm --recursive --force /",
            "rm --recursive --force --no-preserve-root /",
            "rm -fr ~",
            "rm -rf $HOME",
            "rm -rf ${HOME}/",
            "sudo rm -rf /",
            "/bin/rm -rf /",
            "ls; rm -rf /",
        )

    def test_other_catastrophic_blocked(self):
        self.assertDangerous(
            "mkfs.ext4 /dev/nvme0n1",
            "dd if=/dev/zero of=/dev/nvme0n1",
            "echo x > /dev/sda",
            "wipefs -a /dev/sda",
            "chmod -R 777 /",
            ":(){ :|:& };:",
        )

    def test_dangerous_words_in_readonly_not_blocked(self):
        self.assertReadonly(
            "grep -r reboot /var/log/syslog",
            "grep -E 'reboot|shutdown' /var/log/syslog",
            "echo reboot",
            "grep 'rm -rf /' /var/log/audit.log",
        )


class TestNormalInspectionReadonly(HostPolicyBase):
    def test_common_inspection(self):
        self.assertReadonly(
            "ls -la /data/models",
            "cat /etc/os-release",
            "grep -r NCCL /etc/profile",
            "ps aux",
            "df -h / /data",
            "free -h",
            "uptime",
            "uname -a",
            "lscpu",
            "hostnamectl",
            "docker ps",
            "docker images",
            "docker logs --tail 50 inference",
            "docker network ls",
            "docker system df",
            "docker version --format '{{.Server.Version}}'",
            "systemctl status docker",
            "systemctl is-active docker",
            "ibdev2netdev",
            "show_gids",
            "ping -c 3 -M do -s 8972 10.20.1.12",
            "tail -n 50 /var/log/syslog",
            "head -n 5 file",
            "du -sh /data/models",
            "jq '.data[].id' file.json",
            "sha256sum file",
            "vmstat 1 3",
            "kubectl get pods -A",
            "pip list",
        )

    def test_readonly_pipelines_and_compounds(self):
        self.assertReadonly(
            "ps aux | grep python",
            "cat file | grep x | sort | uniq -c",
            "ip addr show | grep inet",
            "nvidia-smi | head -20",
            "free -h; df -h /",
            "ip link show; ibdev2netdev; show_gids",
            "ls /data && cat /etc/hostname",
            "ls /data || true",
            "LC_ALL=C ls /data",
            "TZ=UTC date",
            "timeout 5 ls /data",
        )

    def test_change_still_visible_not_blocked(self):
        # 变更判 change 走审批即可见可改，不是 dangerous 硬拦
        for cmd in ("mkdir -p /data/x", "docker stop inference",
                    "sudo ls", "ls > /tmp/x", "env ls"):
            with self.subTest(cmd=cmd):
                result = classify_host_command(cmd)
                self.assertEqual(result["classification"], "change")
                self.assertEqual(result["blocked_label"], "")


if __name__ == "__main__":
    unittest.main()
