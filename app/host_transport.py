"""Linux 主机通道（v3.0）：SSH shell 执行、命令分级、主机画像、Mock 主机。

与网络设备通道同一安全口径：
- 只读命令（查看类）直接执行，逐段分类，管道/重定向/复合命令任一段
  为变更则整条按变更处理；
- 变更命令只能经审批事务执行（本模块只提供执行原语，调用方负责审批）；
- 灾难级（格式化/删根目录/dd 写裸设备）硬拦截且可见；
- 高风险（重启/停服务/改 IP/删镜像模型/fabric 参数）走审批+二次确认。

真实通道用 paramiko（netmiko 的依赖，ARM64 有 wheel）；主机密钥 TOFU
校验复用 devices.hostkeys。Mock 主机与真主机走同一代码路径，供演示与
测试（模拟 Spark 节点：GB10/128GB 统一内存/双路径 RoCE/Docker/推理容器）。
"""
import re
import shlex
import time

OUTPUT_LIMIT = 16000

# 只读动词白名单（命令首词）；带子命令的工具在 _READONLY_SUBCOMMANDS 细化
_READONLY_VERBS = {
    "ls", "cat", "head", "tail", "grep", "egrep", "fgrep", "df", "du",
    "free", "uptime", "hostname", "hostnamectl", "uname", "lscpu", "lsblk",
    "lsmod", "ps", "ss", "netstat", "ping", "ping6", "traceroute",
    "tracepath", "nvidia-smi", "ibstat", "ibdev2netdev", "show_gids",
    "ibv_devinfo", "ethtool", "env", "printenv", "which", "whoami", "id",
    "date", "wc", "stat", "file", "readlink", "realpath", "pwd", "echo",
    "printf", "journalctl", "dmesg", "lsusb", "lspci", "ip", "route",
    "arp", "dig", "nslookup", "host", "curl", "wget", "sha256sum",
    "md5sum", "find", "awk", "sed", "sort", "uniq", "cut", "tr", "jq",
    "python3", "python", "nproc", "vmstat", "iostat", "mpstat", "sar",
    "mlnx_qos", "rdma", "perfquery", "ibping", "sminfo",
}
# 工具 -> 只读子命令集合（不在集合内按变更处理）
_READONLY_SUBCOMMANDS = {
    "docker": {"ps", "images", "logs", "inspect", "version", "info",
               "stats", "top", "port", "history", "network", "volume",
               "system"},
    "systemctl": {"status", "is-active", "is-enabled", "show",
                  "list-units", "list-unit-files", "cat"},
    "ip": {"addr", "address", "link", "route", "neigh", "neighbour",
           "-br", "-s", "-j", "maddr"},
    "ethtool": set(),  # 无 -s/--change 即查询，见 _classify_segment 特判
    "sysctl": set(),   # 无 -w 即查询
    "ray": {"status"},
    "kubectl": {"get", "describe", "logs", "top", "version"},
    "git": {"status", "log", "diff", "branch", "remote", "rev-parse"},
    "pip": {"list", "show", "freeze"},
    "pip3": {"list", "show", "freeze"},
}
# docker network/volume/system 的只读子子命令
_DOCKER_READONLY_NESTED = {"ls", "inspect", "df", "prune"}  # prune 实际变更，下方剔除
_DOCKER_READONLY_NESTED.discard("prune")

_CATASTROPHIC_PATTERNS = [
    (r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+(/|/\*|~|\$HOME)\s*$",
     "递归强制删除根目录/家目录"),
    (r"\bmkfs(\.\w+)?\s", "格式化文件系统"),
    (r"\bdd\b[^|;]*\bof=/dev/(sd|nvme|mmcblk|vd)", "dd 直写裸块设备"),
    (r">\s*/dev/(sd|nvme|mmcblk|vd)", "重定向覆写裸块设备"),
    (r"\bwipefs\b", "擦除文件系统签名"),
    (r":\(\)\s*\{", "fork 炸弹"),
    (r"\bchmod\s+(-R\s+)?777\s+/\s*$", "根目录权限全开"),
]
_HIGH_RISK_PATTERNS = [
    (r"\b(reboot|shutdown|poweroff|halt|init\s+[06])\b", "重启/关机"),
    (r"\bsystemctl\s+(stop|restart|disable|mask|kill)\b", "停止/重启系统服务"),
    (r"\bdocker\s+(rm|rmi|stop|kill|restart|prune|volume\s+rm|network\s+rm)\b",
     "删除/停止容器或镜像"),
    (r"\bip\s+(addr|address|link|route)\s+(add|del|delete|set|flush)\b",
     "修改 IP/链路/路由"),
    (r"\bnetplan\s+(apply|try)\b", "应用 netplan 网络配置"),
    (r"\bsysctl\s+(-w|--write)\b", "修改内核参数"),
    (r"\bethtool\s+(-s|--change|-A|--pause|-K|--offload)\b", "修改网卡参数"),
    (r"\bmlnx_qos\b[^|;]*(--pfc|--trust|--dscp|--ecn)", "修改 RoCE QoS/PFC"),
    (r"\brm\s+(-[a-z]*r|-[a-z]*f)", "递归/强制删除文件"),
    (r"\b(kill|killall|pkill)\s+(-9\s+)?(-1\b|1\b)", "杀关键进程"),
    (r"\b(userdel|groupdel|passwd|usermod)\b", "修改系统账号"),
    (r"\b(iptables|nft|ufw)\b[^|;]*\b(-F|flush|delete|add|insert|deny|reject)\b",
     "修改防火墙规则"),
    (r"\bmount\b|\bumount\b", "挂载/卸载文件系统"),
    (r"\b(crontab\s+-r|systemctl\s+daemon-reload)\b", "修改计划任务/服务定义"),
]
_CHANGE_VERBS = {
    "mkdir", "touch", "cp", "mv", "rm", "ln", "chmod", "chown", "tee",
    "install", "apt", "apt-get", "yum", "dnf", "snap", "tar", "unzip",
    "rsync", "scp", "sftp", "docker", "systemctl", "service", "kill",
    "killall", "pkill", "nohup", "setsid", "modprobe", "insmod", "rmmod",
    "fallocate", "mkswap", "swapon", "swapoff", "useradd", "groupadd",
    "crontab", "at", "ldconfig", "update-alternatives", "hostnamectl",
    "timedatectl", "localectl", "nmcli", "bridge", "tc", "modinfo",
}
# hostnamectl/timedatectl/localectl 的只读子命令
_CTL_READONLY = {"status", "show", "--static", "--transient", "--pretty"}


def _split_segments(command: str) -> list[str]:
    """按 ; && || | 拆段（引号内不拆的简化实现，足够分级判定）。"""
    parts, buf, quote = [], [], None
    i = 0
    text = command or ""
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if text.startswith("&&", i) or text.startswith("||", i):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in ";|\n":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _classify_segment(segment: str) -> dict:
    """单段命令分级：readonly | change，附 risk 与原因。"""
    seg = segment.strip()
    # 去掉环境变量赋值前缀与 sudo/timeout/nohup 包装（nohup 本身是变更语义）
    wrapped_change = False
    while True:
        m = re.match(r"^([A-Z_][A-Z0-9_]*=\S+)\s+", seg)
        if m:
            seg = seg[m.end():].strip()
            continue
        m = re.match(r"^(sudo|doas)(\s+-\S+)*\s+", seg)
        if m:
            seg = seg[m.end():].strip()
            continue
        m = re.match(r"^timeout\s+(\S+\s+)?", seg)
        if m:
            seg = seg[m.end():].strip()
            continue
        m = re.match(r"^(nohup|setsid|screen|tmux)\b\s*", seg)
        if m:
            wrapped_change = True
            seg = seg[m.end():].strip()
            continue
        break
    # 输出重定向写文件 = 变更（>/dev/null 与 2>&1 除外）
    redirect = re.search(r"(?<![0-9&])>>?\s*([^\s;|&]+)", seg)
    if redirect and redirect.group(1) not in ("/dev/null", "&1", "&2"):
        return {"classification": "change", "risk": "medium",
                "reason": "输出重定向写文件"}
    try:
        tokens = shlex.split(seg)
    except ValueError:
        tokens = seg.split()
    if not tokens:
        return {"classification": "readonly", "risk": "low", "reason": "空命令"}
    verb = tokens[0].rsplit("/", 1)[-1]
    args = [t for t in tokens[1:] if not t.startswith("-")]
    flags = [t for t in tokens[1:] if t.startswith("-")]
    if wrapped_change:
        return {"classification": "change", "risk": "medium",
                "reason": "后台/会话方式启动进程"}
    # 特判工具
    if verb == "ethtool":
        if any(f in ("-s", "--change", "-A", "--pause", "-K", "--offload",
                     "-G", "--set-ring", "-C", "--coalesce") for f in flags):
            return {"classification": "change", "risk": "high",
                    "reason": "修改网卡参数"}
        return {"classification": "readonly", "risk": "low", "reason": "网卡查询"}
    if verb == "sysctl":
        if "-w" in flags or "--write" in flags or any("=" in t for t in tokens[1:]):
            return {"classification": "change", "risk": "high",
                    "reason": "修改内核参数"}
        return {"classification": "readonly", "risk": "low", "reason": "内核参数查询"}
    if verb in ("hostnamectl", "timedatectl", "localectl"):
        if not args or args[0] in _CTL_READONLY:
            return {"classification": "readonly", "risk": "low",
                    "reason": "系统信息查询"}
        return {"classification": "change", "risk": "medium",
                "reason": "修改系统设置"}
    if verb == "sed" and any(f.startswith("-i") for f in flags):
        return {"classification": "change", "risk": "medium",
                "reason": "sed 原地改文件"}
    if verb == "find" and any(t in ("-delete", "-exec", "-execdir")
                              for t in tokens):
        return {"classification": "change", "risk": "high",
                "reason": "find 批量删除/执行"}
    if verb in ("curl", "wget"):
        joined = " ".join(tokens)
        if re.search(r"(-X\s*(POST|PUT|DELETE|PATCH)|--data|--upload-file|"
                     r"-d\s|-T\s|--post)", joined):
            return {"classification": "change", "risk": "medium",
                    "reason": "HTTP 写请求"}
        if verb == "wget" and "-O-" not in joined and "--output-document=-" not in joined:
            return {"classification": "change", "risk": "low",
                    "reason": "下载文件到磁盘"}
        return {"classification": "readonly", "risk": "low",
                "reason": "HTTP 只读请求"}
    if verb in ("python3", "python"):
        # 任意代码执行按变更处理（-c 内联与脚本都可能改系统）；
        # 纯版本查询放行
        if any(f in ("-V", "--version") for f in flags):
            return {"classification": "readonly", "risk": "low",
                    "reason": "版本查询"}
        return {"classification": "change", "risk": "medium",
                "reason": "执行任意 Python 代码"}
    if verb == "ip":
        sub = args[0] if args else ""
        if sub in _READONLY_SUBCOMMANDS["ip"]:
            # ip link set / ip addr add 等在高风险模式里已判；此处再兜底
            if any(a in ("add", "del", "delete", "set", "flush")
                   for a in args[1:]):
                return {"classification": "change", "risk": "high",
                        "reason": "修改 IP/链路/路由"}
            return {"classification": "readonly", "risk": "low",
                    "reason": "网络状态查询"}
        return {"classification": "change", "risk": "high",
                "reason": "修改网络配置"}
    if verb in _READONLY_SUBCOMMANDS and verb not in ("ip",):
        sub = args[0] if args else ""
        if verb == "docker" and sub in ("network", "volume", "system"):
            nested = args[1] if len(args) > 1 else ""
            if nested in _DOCKER_READONLY_NESTED or not nested:
                return {"classification": "readonly", "risk": "low",
                        "reason": "Docker 状态查询"}
            return {"classification": "change", "risk": "high",
                    "reason": "Docker 资源变更"}
        if sub in _READONLY_SUBCOMMANDS[verb]:
            return {"classification": "readonly", "risk": "low",
                    "reason": f"{verb} 只读子命令"}
        if verb == "docker" and sub in ("run", "exec", "start", "create",
                                        "pull", "build", "load", "cp"):
            risk = "medium"
            return {"classification": "change", "risk": risk,
                    "reason": f"docker {sub}"}
        return {"classification": "change", "risk": "medium",
                "reason": f"{verb} {sub or ''} 非只读子命令"}
    if verb in _READONLY_VERBS:
        return {"classification": "readonly", "risk": "low",
                "reason": "只读查看命令"}
    if verb in _CHANGE_VERBS:
        return {"classification": "change", "risk": "medium",
                "reason": f"{verb} 为变更命令"}
    # 未知动词：保守按变更走审批，不硬拦（模型可提案、用户可批准）
    return {"classification": "change", "risk": "medium",
            "reason": f"未识别命令 {verb}，保守按变更走审批"}


def classify_host_command(command: str) -> dict:
    """主机命令整条分级：classification/risk/reason/blocked_label。"""
    text = (command or "").strip()
    if not text:
        return {"classification": "readonly", "risk": "low",
                "reason": "空命令", "blocked_label": ""}
    if "【待填" in text:
        return {"classification": "change", "risk": "medium",
                "reason": "含占位参数，批准前必须补齐",
                "blocked_label": "", "placeholder": True}
    for pattern, label in _CATASTROPHIC_PATTERNS:
        if re.search(pattern, text):
            return {"classification": "dangerous", "risk": "critical",
                    "reason": label, "blocked_label": label}
    risk_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    worst = {"classification": "readonly", "risk": "low", "reason": ""}
    for segment in _split_segments(text):
        result = _classify_segment(segment)
        if result["classification"] == "change":
            if worst["classification"] != "change" or \
                    risk_order[result["risk"]] > risk_order[worst["risk"]]:
                worst = result
    # 高风险模式逐段扫（覆盖 sudo/复合写法）；只读段的参数里出现
    # reboot 等词不触发（grep reboot 日志不是重启）
    scannable = " ; ".join(
        seg for seg in _split_segments(text)
        if _classify_segment(seg)["classification"] != "readonly")
    for pattern, label in _HIGH_RISK_PATTERNS:
        if scannable and re.search(pattern, scannable):
            if worst["classification"] != "change":
                worst = {"classification": "change", "risk": "high",
                         "reason": label}
            elif risk_order[worst["risk"]] < 2:
                worst = {**worst, "risk": "high", "reason": label}
            break
    worst.setdefault("blocked_label", "")
    return worst


def validate_host_readonly(command: str) -> tuple[bool, str]:
    result = classify_host_command(command)
    if result["classification"] == "readonly":
        return True, ""
    if result["classification"] == "dangerous":
        return False, f"灾难级命令已拦截：{result['reason']}"
    return False, f"非只读命令（{result['reason']}），变更须走审批提案"


class HostTransportError(Exception):
    pass


def _truncate(text: str, limit: int = OUTPUT_LIMIT) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    head = text[: limit * 2 // 3]
    tail = text[-(limit // 3):]
    return (head + f"\n…[输出过长已截断，原始 {len(text)} 字符，"
            "中间部分省略]…\n" + tail), True


class SSHHostTransport:
    """paramiko SSH exec 通道：退出码、超时、sudo 密码注入、输出截断保真。"""

    def __init__(self, host: dict, password: str = ""):
        self.host = host
        self.password = password or ""
        self._client = None

    def _connect(self):
        if self._client is not None:
            return self._client
        try:
            import paramiko
        except ImportError as e:  # pragma: no cover
            raise HostTransportError(
                "缺少 paramiko（netmiko 依赖），无法 SSH 连接主机") from e
        from .devices import hostkeys
        # TOFU：首次记录指纹、变更在发密码前拒绝（与设备通道同一策略）
        try:
            hostkeys.ensure_pinned(self.host.get("ip") or "",
                                   int(self.host.get("port") or 22))
        except hostkeys.HostKeyChangedError as e:
            raise HostTransportError(str(e)) from e
        client = paramiko.SSHClient()
        try:
            client.load_host_keys(str(hostkeys.known_hosts_path()))
        except Exception:  # noqa: BLE001
            pass
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        kwargs = {
            "hostname": self.host.get("ip") or "",
            "port": int(self.host.get("port") or 22),
            "username": self.host.get("username") or None,
            "timeout": 15, "banner_timeout": 15, "auth_timeout": 15,
            "allow_agent": False, "look_for_keys": False,
        }
        if self.host.get("key_path"):
            kwargs["key_filename"] = self.host["key_path"]
        if self.password:
            kwargs["password"] = self.password
        try:
            client.connect(**kwargs)
        except Exception as e:  # noqa: BLE001
            raise HostTransportError(f"SSH 连接主机失败：{e}") from e
        self._client = client
        return client

    def run(self, command: str, timeout: float = 120.0,
            progress_callback=None) -> dict:
        """执行一条命令，返回 {output, exit_code, duration_ms, truncated}。

        超时不误判：返回 exit_code=None 与 timeout 标记，由上层如实呈现；
        长任务进度回调按已收字节数节流触发。
        """
        client = self._connect()
        started = time.monotonic()
        stdin, stdout, stderr = client.exec_command(
            command, timeout=timeout, get_pty=False)
        # sudo -S 场景：命令含 sudo 且有密码时预喂密码（无提示回显）
        if self.password and re.search(r"\bsudo\b", command):
            try:
                stdin.write(self.password + "\n")
                stdin.flush()
            except Exception:  # noqa: BLE001
                pass
        chunks: list[bytes] = []
        total = 0
        last_notify = 0.0
        channel = stdout.channel
        channel.settimeout(5.0)
        timed_out = False
        while True:
            if channel.recv_ready():
                data = channel.recv(65536)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                now = time.monotonic()
                if progress_callback and now - last_notify > 2.0:
                    last_notify = now
                    try:
                        progress_callback(total, None, command, "running")
                    except Exception:  # noqa: BLE001
                        pass
            elif channel.exit_status_ready():
                # 收尾把剩余输出读完
                while channel.recv_ready():
                    chunks.append(channel.recv(65536))
                break
            elif time.monotonic() - started > timeout:
                timed_out = True
                try:
                    channel.close()
                except Exception:  # noqa: BLE001
                    pass
                break
            else:
                time.sleep(0.1)
        out = b"".join(chunks).decode("utf-8", "replace")
        err = ""
        try:
            if stderr.channel.recv_ready():
                err = stderr.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        exit_code = None
        if not timed_out:
            try:
                exit_code = channel.recv_exit_status()
            except Exception:  # noqa: BLE001
                exit_code = None
        text = out + (("\n[stderr]\n" + err) if err.strip() else "")
        text, truncated = _truncate(text)
        return {"output": text, "exit_code": exit_code,
                "timeout": timed_out, "truncated": truncated,
                "duration_ms": int((time.monotonic() - started) * 1000)}

    def close(self):
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001
                pass
            self._client = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


# ---------------------------------------------------------------- Mock 主机
# 进程内状态：容器/服务/文件随变更命令演进，演示与测试走同一路径。
_MOCK_STATE: dict[str, dict] = {}


def reset_mock_hosts() -> None:
    _MOCK_STATE.clear()


def _mock_state(host: dict) -> dict:
    key = host.get("mock_key") or f"host-{host.get('id')}"
    if key not in _MOCK_STATE:
        idx = 1
        m = re.search(r"(\d+)$", key)
        if m:
            idx = int(m.group(1))
        _MOCK_STATE[key] = {
            "index": idx,
            "hostname": f"spark-{idx}",
            "containers": {},   # name -> {image, status}
            "files": {"/data/models/Qwen3.5-397B-A17B-NVFP4/config.json": 4096},
            "service_up": False,
            "collapse_output": False,  # 测速 sanity 演示：输出塌缩
            "netplan_applied": False,
            "sysctl": {},
        }
    return _MOCK_STATE[key]


class MockHostTransport:
    """模拟 DGX Spark 节点（GB10 / 128GB / 双路径 200G RoCE / Docker）。"""

    def __init__(self, host: dict, password: str = ""):
        self.host = host
        self.state = _mock_state(host)

    def run(self, command: str, timeout: float = 120.0,
            progress_callback=None) -> dict:
        started = time.monotonic()
        output, exit_code = self._dispatch(command.strip(), progress_callback)
        output, truncated = _truncate(output)
        return {"output": output, "exit_code": exit_code, "timeout": False,
                "truncated": truncated,
                "duration_ms": max(1, int((time.monotonic() - started) * 1000))}

    def _dispatch(self, cmd: str, progress_callback=None):
        st = self.state
        idx = st["index"]
        low = cmd.lower()
        # 复合命令逐段执行拼接（只读批量常用 ; 与 &&）
        segments = _split_segments(cmd)
        if len(segments) > 1 and all(
                classify_host_command(s)["classification"] == "readonly"
                for s in segments):
            outs, code = [], 0
            for seg in segments:
                out, code = self._dispatch(seg, progress_callback)
                outs.append(out)
                if code != 0:
                    break
            return "\n".join(o for o in outs if o), code
        if "hostnamectl" in low or low == "hostname":
            return (f" Static hostname: spark-{idx}\n"
                    " Operating System: Ubuntu 24.04.3 LTS\n"
                    " Architecture: arm64"), 0
        if "uname" in low:
            return "Linux spark-%d 6.11.0-1016-nvidia aarch64 GNU/Linux" % idx, 0
        if "nproc" in low or "lscpu" in low:
            return ("Architecture: aarch64\nCPU(s): 20\n"
                    "Model name: NVIDIA Grace"), 0
        if low.startswith("free"):
            return ("               total        used        free      shared  "
                    "buff/cache   available\n"
                    "Mem:           121Gi        18Gi        92Gi       1.0Gi"
                    "        11Gi       101Gi\n"
                    "Swap:           64Gi          0B        64Gi"), 0
        if low.startswith("df"):
            return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                    "/dev/nvme0n1p2  3.7T  890G  2.7T  25% /\n"
                    "/dev/nvme0n1p2  3.7T  890G  2.7T  25% /data"), 0
        if "nvidia-smi" in low:
            return ("NVIDIA GB10, 580.142, 13.0\n"
                    "GPU 0: NVIDIA GB10 (UUID: GPU-mock-%d)\n"
                    "Memory-Usage: 12288MiB / 131072MiB (unified)" % idx), 0
        if "docker" in low and ("version" in low or "info" in low):
            return "Docker version 27.5.1, build mock\nServer Version: 27.5.1", 0
        if re.search(r"docker\s+ps", low):
            lines = ["CONTAINER ID   IMAGE   STATUS   NAMES"]
            for name, c in st["containers"].items():
                lines.append(f"mock{idx}   {c['image']}   {c['status']}   {name}")
            return "\n".join(lines), 0
        if re.search(r"docker\s+images", low):
            return ("REPOSITORY   TAG   SIZE\n"
                    "scitrera/dgx-spark-sglang   0.5.10   28.4GB"), 0
        if re.search(r"docker\s+logs", low):
            if st["service_up"]:
                return ("[sglang] server started on 0.0.0.0:30000\n"
                        "[sglang] tp=4 ep=1 cuda_graph_max_bs=8\n"
                        "[sglang] ready"), 0
            return "Error: container not running", 1
        if re.search(r"docker\s+(run|start)", low):
            name_m = re.search(r"--name[= ](\S+)", cmd)
            name = name_m.group(1) if name_m else "inference"
            image = cmd.split()[-1] if cmd.split() else ""
            st["containers"][name] = {"image": image, "status": "Up 5 seconds"}
            if "sglang" in low or "vllm" in low or "inference" in name:
                st["service_up"] = True
            return f"mock-container-{idx}-{name}", 0
        if re.search(r"docker\s+(stop|rm|kill)", low):
            name = cmd.split()[-1]
            st["containers"].pop(name, None)
            if not st["containers"]:
                st["service_up"] = False
            return name, 0
        if re.search(r"docker\s+pull", low):
            if progress_callback:
                for pct in (25, 50, 75, 100):
                    progress_callback(pct, 100, cmd, "running")
            return "Status: Downloaded newer image", 0
        if "ibdev2netdev" in low:
            return ("rocep1s0f0 port 1 ==> enp1s0f0np0 (Up)\n"
                    "roceP2p1s0f0 port 1 ==> enP2p1s0f0np0 (Up)"), 0
        if "show_gids" in low:
            return ("DEV     PORT  INDEX  GID                       IPv4      VER\n"
                    "rocep1s0f0  1   3   ::ffff:10.20.1.1%d   10.20.1.1%d   v2\n"
                    "roceP2p1s0f0 1   3   ::ffff:10.20.2.1%d   10.20.2.1%d   v2"
                    % (idx, idx, idx, idx)), 0
        if "ibstat" in low or "ibv_devinfo" in low:
            return ("CA 'rocep1s0f0'\n\tState: Active\n\tRate: 200\n"
                    "CA 'roceP2p1s0f0'\n\tState: Active\n\tRate: 200"), 0
        if "ip -br addr" in low or "ip addr" in low or "ip address" in low:
            return ("lo               UNKNOWN 127.0.0.1/8\n"
                    f"enp1s0f0np0      UP      10.20.1.1{idx}/24\n"
                    f"enP2p1s0f0np0    UP      10.20.2.1{idx}/24\n"
                    f"eth0             UP      192.168.1.1{idx}/24"), 0
        if "ip link" in low:
            return ("2: enp1s0f0np0: <BROADCAST,MULTICAST,UP,LOWER_UP> "
                    "mtu 9000 qdisc mq state UP\n"
                    "3: enP2p1s0f0np0: <BROADCAST,MULTICAST,UP,LOWER_UP> "
                    "mtu 9000 qdisc mq state UP"), 0
        if "ethtool" in low:
            return ("Settings for enp1s0f0np0:\n\tSpeed: 200000Mb/s\n"
                    "\tDuplex: Full\n\tLink detected: yes"), 0
        if low.startswith("ping"):
            target = cmd.split()[-1]
            size_m = re.search(r"-s\s+(\d+)", cmd)
            size = size_m.group(1) if size_m else "56"
            return (f"PING {target} ({target}) {size} bytes of data.\n"
                    f"{int(size)+8} bytes from {target}: icmp_seq=1 ttl=64 "
                    "time=0.182 ms\n"
                    "3 packets transmitted, 3 received, 0% packet loss"), 0
        if "ib_write_bw" in low:
            if progress_callback:
                progress_callback(50, 100, cmd, "running")
            return ("#bytes     #iterations    BW peak[MB/sec]    "
                    "BW average[MB/sec]   MsgRate[Mpps]\n"
                    " 65536      5000           24576.00           24320.50"
                    "        0.371\n"
                    "BW average: 194.56 Gb/sec"), 0
        if "mlnx_qos" in low:
            if "--pfc" in low or "--trust" in low:
                return "PFC configuration applied", 0
            return ("Priority trust state: dscp\n"
                    "enabled 0 0 0 1 0 0 0 0"), 0
        if "sysctl" in low:
            if "-w" in low or "=" in low:
                kv = cmd.split()[-1]
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    st["sysctl"][k] = v
                return kv.replace("=", " = "), 0
            return ("net.ipv4.conf.all.arp_ignore = 1\n"
                    "net.ipv4.conf.all.arp_announce = 2"), 0
        if "netplan" in low:
            st["netplan_applied"] = True
            return "", 0
        if "rsync" in low or "scp" in low:
            if progress_callback:
                for pct in (10, 40, 70, 100):
                    progress_callback(pct, 100, cmd, "running")
            return ("sending incremental file list\n"
                    "Qwen3.5-397B-A17B-NVFP4/model.safetensors\n"
                    "  244,000,000,000 100%  1.85GB/s    0:02:07 (xfr#1, "
                    "to-chk=0/12)"), 0
        if "systemctl" in low:
            if "status" in low or "is-active" in low:
                return "active", 0
            return "", 0
        if "curl" in low:
            if "/v1/models" in low:
                if st["service_up"]:
                    return ('{"object":"list","data":[{"id":'
                            '"Qwen3.5-397B-A17B-NVFP4"}]}'), 0
                return "curl: (7) Failed to connect", 7
            return "{}", 0
        if low.startswith("ls"):
            path = cmd.split()[-1] if len(cmd.split()) > 1 else ""
            if "/data/models" in path:
                return "Qwen3.5-397B-A17B-NVFP4", 0
            return "total 8\ndrwxr-xr-x 2 spark spark 4096 .", 0
        if low.startswith("du"):
            return "244G\t/data/models/Qwen3.5-397B-A17B-NVFP4", 0
        if "find" in low and "wc" in low:
            return "12", 0
        if low.startswith("cat") and "netplan" in low:
            return ("network:\n  version: 2\n  ethernets:\n"
                    "    enp1s0f0np0:\n"
                    f"      addresses: [10.20.1.1{idx}/24]\n      mtu: 9000"), 0
        if "env" in low or "printenv" in low:
            return ("NCCL_IB_HCA=rocep1s0f0,roceP2p1s0f0\n"
                    "NCCL_IB_GID_INDEX=3\nNCCL_IB_TC=106\n"
                    "NCCL_SOCKET_IFNAME=enp1s0f0np0\n"
                    "GLOO_SOCKET_IFNAME=enp1s0f0np0"), 0
        if "uptime" in low:
            return " 10:00:00 up 12 days,  3:21,  1 user,  load average: 0.42, 0.38, 0.35", 0
        if "ps " in low or low == "ps":
            return ("PID TTY TIME CMD\n  1234 ? 00:12:30 python3 -m "
                    "sglang.launch_server"), 0
        if "ss " in low or low.startswith("ss"):
            return ("State  Recv-Q Send-Q Local Address:Port\n"
                    "LISTEN 0 4096 0.0.0.0:30000"), 0
        if "journalctl" in low:
            return "mock journal line: service healthy", 0
        if classify_host_command(cmd)["classification"] == "readonly":
            return f"[mock {st['hostname']}] {cmd}: ok", 0
        # 变更命令受理（审批后才会走到这里）
        return "", 0

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def make_host_transport(host: dict, password: str = ""):
    if host.get("is_mock"):
        return MockHostTransport(host, password)
    return SSHHostTransport(host, password)


def run_host_command(host: dict, command: str, password: str = "",
                     timeout: float = 120.0, progress_callback=None) -> dict:
    with make_host_transport(host, password) as transport:
        return transport.run(command, timeout=timeout,
                             progress_callback=progress_callback)


# ------------------------------------------------------------ 主机画像
_PROFILE_COMMANDS = [
    ("os", "hostnamectl"),
    ("kernel", "uname -a"),
    ("cpu", "lscpu"),
    ("memory", "free -h"),
    ("disk", "df -h / /data"),
    ("gpu", "nvidia-smi --query-gpu=name,driver_version,memory.total "
            "--format=csv,noheader"),
    ("docker", "docker version --format '{{.Server.Version}}'"),
    ("interfaces", "ip -br addr"),
    ("links", "ip link show"),
    ("rdma", "ibdev2netdev"),
    ("gids", "show_gids"),
]


def parse_host_profile(raw: dict) -> dict:
    """把画像命令回显解析成结构化字段；解析不了的留空不编造。"""
    profile: dict = {"raw_keys": sorted(raw.keys())}
    os_text = raw.get("os", "")
    m = re.search(r"Operating System:\s*(.+)", os_text)
    if m:
        profile["os"] = m.group(1).strip()
    m = re.search(r"Static hostname:\s*(\S+)", os_text)
    if m:
        profile["hostname"] = m.group(1)
    m = re.search(r"CPU\(s\):\s*(\d+)", raw.get("cpu", ""))
    if m:
        profile["cpu_cores"] = int(m.group(1))
    m = re.search(r"Model name:\s*(.+)", raw.get("cpu", ""))
    if m:
        profile["cpu_model"] = m.group(1).strip()
    m = re.search(r"Mem:\s*([\d.]+)([KMGT]i?)", raw.get("memory", ""))
    if m:
        factor = {"K": 1 / 1048576, "M": 1 / 1024, "G": 1, "T": 1024}
        profile["memory_gb"] = round(
            float(m.group(1)) * factor.get(m.group(2)[0], 1), 1)
    m = re.search(r"(\d+(?:\.\d+)?)([KMGT])\s+\d+%\s+/", raw.get("disk", ""))
    disks = re.findall(r"(\S+)\s+(\d+(?:\.\d+)?[KMGT])\s+"
                       r"(\d+(?:\.\d+)?[KMGT])\s+(\d+(?:\.\d+)?[KMGT])\s+"
                       r"(\d+)%\s+(\S+)", raw.get("disk", ""))
    if disks:
        profile["disks"] = [{"filesystem": d[0], "size": d[1], "used": d[2],
                             "avail": d[3], "use_percent": int(d[4]),
                             "mount": d[5]} for d in disks]
    gpu_text = raw.get("gpu", "").strip()
    if gpu_text and "failed" not in gpu_text.lower():
        first = gpu_text.splitlines()[0]
        parts = [p.strip() for p in first.split(",")]
        profile["gpu"] = parts[0]
        if len(parts) > 1:
            profile["driver"] = parts[1]
        if len(parts) > 2:
            profile["gpu_memory"] = parts[2]
        cuda = re.search(r"CUDA(?: Version)?:?\s*([\d.]+)", gpu_text)
        if cuda:
            profile["cuda"] = cuda.group(1)
    docker_text = raw.get("docker", "").strip()
    if docker_text and "error" not in docker_text.lower():
        profile["docker"] = docker_text.splitlines()[0].strip()
    interfaces = []
    for line in raw.get("interfaces", "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] != "lo":
            interfaces.append({"name": parts[0], "state": parts[1],
                               "addresses": parts[2:]})
    mtu_by_iface = {}
    for m in re.finditer(r"\d+:\s*(\S+):.*?\bmtu\s+(\d+)", raw.get("links", "")):
        mtu_by_iface[m.group(1)] = int(m.group(2))
    for iface in interfaces:
        if iface["name"] in mtu_by_iface:
            iface["mtu"] = mtu_by_iface[iface["name"]]
    if interfaces:
        profile["interfaces"] = interfaces
    rdma = []
    for line in raw.get("rdma", "").splitlines():
        m = re.match(r"(\S+)\s+port\s+\d+\s+==>\s+(\S+)\s+\((\w+)\)", line)
        if m:
            rdma.append({"device": m.group(1), "interface": m.group(2),
                         "state": m.group(3)})
    if rdma:
        profile["rdma"] = rdma
    gids = []
    for line in raw.get("gids", "").splitlines():
        m = re.match(r"(\S+)\s+\d+\s+(\d+)\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(v\d)",
                     line)
        if m:
            gids.append({"device": m.group(1), "index": int(m.group(2)),
                         "ipv4": m.group(3), "version": m.group(4)})
    if gids:
        profile["roce_gids"] = gids
    return profile


def collect_host_profile(host: dict, password: str = "") -> dict:
    """只读批量采集主机画像；单项失败降级标注，不编造。"""
    raw, errors = {}, {}
    with make_host_transport(host, password) as transport:
        for key, command in _PROFILE_COMMANDS:
            try:
                result = transport.run(command, timeout=30)
                if result["exit_code"] not in (0, None):
                    errors[key] = (result["output"] or "")[:200]
                raw[key] = result["output"]
            except Exception as e:  # noqa: BLE001
                errors[key] = str(e)[:200]
                raw[key] = ""
    profile = parse_host_profile(raw)
    if errors:
        profile["collect_errors"] = errors
    return profile
