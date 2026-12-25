"""Linux 主机通道（v3.0）：SSH shell 执行、命令分级、主机画像、Mock 主机。

与网络设备通道同一安全口径：
- 只读命令（查看类）直接执行，逐段分类，管道/重定向/复合命令任一段
  为变更则整条按变更处理；只读判定必须真只读——白名单动词逐个参数
  审查写参数，命令替换/进程替换/后台/写重定向/路径型二进制/sudo/
  env 包装执行一律不按只读直达，拿不准判变更走审批（可见可改，
  不硬拦正常需求）；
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

# 只读动词白名单（命令首词）；带子命令/写参数的工具在下方逐个特判，
# 不在特判里放行的参数形态保守按变更走审批。
_READONLY_VERBS = {
    "ls", "cat", "head", "tail", "grep", "egrep", "fgrep", "df", "du",
    "free", "uptime", "uname", "lscpu", "lsblk", "lsmod", "ps", "netstat",
    "ping", "ping6", "traceroute", "tracepath", "ibstat", "ibdev2netdev",
    "show_gids", "ibv_devinfo", "which", "whoami", "id", "wc", "stat",
    "file", "readlink", "realpath", "pwd", "echo", "printf", "lsusb",
    "lspci", "dig", "nslookup", "host", "sha256sum", "md5sum", "cut",
    "tr", "jq", "nproc", "vmstat", "iostat", "mpstat", "perfquery",
    "ibping", "sminfo", "true", "false", ":", "test", "[", "[[",
    "printenv", "basename", "dirname", "seq", "expr", "sleep", "diff",
    "comm", "column", "rev", "tac", "nl", "od", "xxd", "hexdump",
    "strings", "cksum", "sum", "getent", "groups", "users", "who",
    "last", "w", "tty", "arch", "getconf", "lsns", "lsipc", "findmnt",
    "blkid", "ipcs", "sensors", "lsof",
}
# 工具 -> 只读子命令集合（不在集合内按变更处理；git/ip 等另有逐参数特判）
_READONLY_SUBCOMMANDS = {
    "docker": {"ps", "images", "logs", "inspect", "version", "info",
               "stats", "top", "port", "history", "network", "volume",
               "system", "container", "image"},
    "systemctl": {"status", "is-active", "is-enabled", "show",
                  "list-units", "list-unit-files", "cat", "list-timers",
                  "list-sockets", "list-jobs", "is-system-running",
                  "get-default", "show-environment"},
    "ray": {"status"},
    "kubectl": {"get", "describe", "logs", "top", "version",
                "cluster-info", "api-resources", "api-versions",
                "explain"},
    "pip": {"list", "show", "freeze", "check"},
    "pip3": {"list", "show", "freeze", "check"},
}
# docker network/volume/system/container/image 的只读子子命令
_DOCKER_READONLY_NESTED = {"ls", "inspect", "df", "history", "ps",
                           "images", "logs", "top", "port", "stats"}
_CHANGE_VERBS = {
    "mkdir", "touch", "cp", "mv", "rm", "rmdir", "ln", "chmod", "chown",
    "tee", "install", "apt", "apt-get", "yum", "dnf", "snap", "tar",
    "unzip", "zip", "rsync", "scp", "sftp", "docker", "systemctl",
    "service", "kill", "killall", "pkill", "nohup", "setsid", "modprobe",
    "insmod", "rmmod", "fallocate", "mkswap", "swapon", "swapoff",
    "useradd", "groupadd", "crontab", "at", "ldconfig",
    "update-alternatives", "nmcli", "bridge", "tc", "modinfo",
    "reboot", "shutdown", "poweroff", "halt", "telinit", "init",
    "bash", "sh", "zsh", "dash", "ksh", "fish", "su", "runuser", "pkexec",
    "xargs", "watch", "flock", "eval", "exec", "source", ".", "cd",
    "export", "unset", "alias", "mount", "umount", "iptables", "nft",
    "ufw", "netplan", "dd", "shred", "userdel", "groupdel", "passwd",
    "usermod", "screen", "tmux",
}
# hostnamectl/timedatectl/localectl 的只读子命令
_CTL_READONLY = {"status", "show", "list-timezones", "list-locales",
                 "list-keymaps", "list-x11-keymap-layouts",
                 "list-x11-keymap-models", "list-x11-keymap-variants",
                 "list-x11-keymap-options", "show-timesync"}
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
# 前置环境变量赋值里能注入代码/改变命令解析的变量（其余如 LC_ALL=C、
# TZ=UTC、CUDA_VISIBLE_DEVICES=0 的只读巡检保持直达）
_DANGEROUS_ENV_VARS = {
    "PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "BASH_ENV",
    "ENV", "SHELLOPTS", "BASHOPTS", "IFS", "GIT_SSH", "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF", "LESSOPEN", "LESSCLOSE", "NODE_OPTIONS",
    "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "OPENSSL_CONF", "OPENSSL_ENGINES",
    "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR", "GIT_CEILING_DIRECTORIES",
}
_BARE_DEVICE_RE = r"/dev/(?:sd|nvme|mmcblk|vd|hd|xvd)[a-z0-9]*"


def _result(classification, risk, reason):
    return {"classification": classification, "risk": risk,
            "reason": reason}


def _readonly(reason="只读查看命令"):
    return _result("readonly", "low", reason)


def _change(risk, reason):
    return _result("change", risk, reason)


def _worst(candidates):
    """多个判定候选合并：任一变更即变更，取最高风险（同级取靠后者，
    让动词特判的具体原因盖过通用的 shell 构造原因）。"""
    best = None
    for cand in candidates:
        if cand is None or cand["classification"] != "change":
            continue
        if best is None or _RISK_ORDER[cand["risk"]] >= \
                _RISK_ORDER[best["risk"]]:
            best = cand
    return best


# ------------------------------------------------------------ shell 扫描
def _mask_shell(text: str) -> str:
    """引号感知掩码（与原文等长）：单引号内全掩码；双引号内掩码普通
    字符但保留 $( 与反引号（双引号内仍会展开执行）；转义字符、注释
    掩码。掩码后剩下的 & ; | > < $() 等才是真 shell 构造，
    grep '$()' / echo 'a & b' 这类引号内符号不会误判。"""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            out.append(" ")
            i += 1
            while i < n and text[i] != "'":
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(" ")
                i += 1
            continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n and \
                        text[i + 1] in '$`"\\\n':
                    out.extend("  ")
                    i += 2
                elif text.startswith("$(", i):
                    out.extend("$(")
                    i += 2
                elif text[i] == "`":
                    out.append("`")
                    i += 1
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append(" ")
                i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.extend("  " if text[i + 1] != "\n" else " \n")
            i += 2
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t;|&(\n"):
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_comments(text: str) -> str:
    """去掉注释（等长空格填充），保留引号内容供分词。"""
    masked = _mask_shell(text)
    chars = list(text)
    i, n = 0, len(text)
    # 注释在掩码中表现为 # 起始的空格段；用同样的词首规则定位
    quote = None
    while i < n:
        ch = text[i]
        if quote:
            if ch == quote and not (quote == '"' and i > 0
                                    and text[i - 1] == "\\"):
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t;|&(\n") \
                and masked[i] == " ":
            while i < n and text[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        i += 1
    return "".join(chars)


def _split_segments(command: str) -> list[str]:
    """按 ; && || | |& 换行拆段（引号/注释内不拆）。单 & 后台不拆，
    留在段内由构造扫描判变更。"""
    text = command or ""
    masked = _mask_shell(text)
    parts, start, i = [], 0, 0
    while i < len(text):
        if masked.startswith("&&", i) or masked.startswith("||", i) \
                or masked.startswith("|&", i):
            parts.append(text[start:i])
            i += 2
            start = i
            continue
        if masked[i] in ";|\n":
            parts.append(text[start:i])
            i += 1
            start = i
            continue
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _redirect_spans(segment: str) -> list[dict]:
    """扫描重定向（引号感知）：返回 [{start,end,target,kind}]，
    kind=readonly|change|dangerous。2>/dev/null、2>&1、>&2 等
    不写文件的形态放行；数字重定向写文件、&>file、>&file 判变更；
    写裸块设备判灾难。"""
    masked = _mask_shell(segment)
    spans = []
    i, n = 0, len(segment)
    while i < n:
        op = None
        start = i
        if masked.startswith("&>>", i):
            op = "&>>"
        elif masked.startswith("&>", i):
            op = "&>"
        elif masked[i] in "><":
            # 数字 fd 前缀并入跨度（如 2>file）
            j = i
            while j > start and masked[j - 1].isdigit():
                j -= 1
            if j < i and (j == 0 or masked[j - 1] in " \t;|&("):
                start = j
            for cand in ("<<<", "<<-", "<<", "<>", "<&", ">>", ">|",
                         ">&", ">", "<"):
                if masked.startswith(cand, i):
                    op = cand
                    break
        if op is None:
            i += 1
            continue
        pos = i + len(op)
        while pos < n and segment[pos] in " \t":
            pos += 1
        # 解析目标（引号目标取引号内原文）
        target, end = "", pos
        if pos < n and segment[pos] in ("'", '"'):
            quote = segment[pos]
            end = pos + 1
            buf = []
            while end < n and segment[end] != quote:
                if quote == '"' and segment[end] == "\\" and end + 1 < n:
                    buf.append(segment[end + 1])
                    end += 2
                else:
                    buf.append(segment[end])
                    end += 1
            target = "".join(buf)
            end = min(end + 1, n)
        else:
            while end < n and masked[end] not in " \t;|&()<>":
                end += 1
            target = segment[pos:end]
        if op in (">&", "<&"):
            target = "&" + target
        if op in ("<", "<&", "<<<"):
            kind = "readonly"
        elif op in ("<<", "<<-"):
            kind = "change"  # heredoc 正文无法逐行核实，保守走审批
        elif op == "<>":
            kind = "readonly" if target == "/dev/null" else "change"
        else:  # 输出重定向
            if target in ("/dev/null", "/dev/stdout", "/dev/stderr",
                          "/dev/fd/1", "/dev/fd/2", "&0", "&1", "&2",
                          "&-", "-"):
                kind = "readonly"
            elif re.fullmatch(_BARE_DEVICE_RE, target or ""):
                kind = "dangerous"
            else:
                kind = "change"
        spans.append({"start": start, "end": end, "target": target,
                      "op": op, "kind": kind})
        i = max(end, i + len(op))
    return spans


def _construct_candidates(segment: str, spans: list[dict]) -> list[dict]:
    """shell 构造层判定：命令替换/进程替换/后台/写重定向。"""
    masked = _mask_shell(segment)
    candidates = []
    # 命令替换 $()（$(( 算术展开不算，但其内嵌的 $( 仍会被扫到）
    for m in re.finditer(r"\$\(", masked):
        nxt = masked[m.end():m.end() + 1]
        if nxt != "(":
            candidates.append(_change("medium", "命令替换 $() 执行子命令"))
            break
    if "`" in masked:
        candidates.append(_change("medium", "反引号命令替换执行子命令"))
    if "<(" in masked or ">(" in masked:
        candidates.append(_change("medium", "进程替换 <()/>() 执行子命令"))
    # 单 & 后台（排除 &&、|&、&>、>&、<&）
    i = 0
    while i < len(masked):
        if masked[i] == "&":
            prev = masked[i - 1] if i else ""
            nxt = masked[i + 1] if i + 1 < len(masked) else ""
            if nxt == "&":
                i += 2
                continue
            if prev not in "|><" and nxt != ">":
                candidates.append(_change("medium", "单 & 后台执行"))
                break
        i += 1
    for span in spans:
        if span["kind"] == "dangerous":
            candidates.append(_change("high", "重定向覆写裸块设备"))
        elif span["kind"] == "change":
            if span["op"] in ("<<", "<<-"):
                candidates.append(_change("medium", "heredoc 输入"))
            else:
                candidates.append(_change("medium", "输出重定向写文件"))
    return candidates


def _tokenize(segment: str, spans: list[dict]):
    """去注释、去重定向跨度、去后台 & 后分词；引号不闭合返回 None。"""
    cleaned = list(_strip_comments(segment))
    for span in spans:
        for pos in range(span["start"], min(span["end"], len(cleaned))):
            if cleaned[pos] != "\n":
                cleaned[pos] = " "
    masked = _mask_shell(segment)
    for pos, ch in enumerate(masked):
        if ch == "&":
            prev = masked[pos - 1] if pos else ""
            nxt = masked[pos + 1] if pos + 1 < len(masked) else ""
            if prev not in "|><&" and nxt not in ">&":
                cleaned[pos] = " "
    try:
        return shlex.split("".join(cleaned))
    except ValueError:
        return None


# ------------------------------------------------------------ 参数解析工具
def _long_name(token: str) -> str:
    return token[2:].split("=", 1)[0]


def _has_long(rest, names) -> bool:
    return any(t.startswith("--") and _long_name(t) in names for t in rest)


def _split_args(rest, short_arg_taking=frozenset(),
                long_arg_taking=frozenset()):
    """把参数拆成 (位置参数, 旗标 token 列表, {短旗标字符})。
    short_arg_taking 里的字符会吞掉簇内剩余或下一个 token 作值，
    避免把值里的字母误当旗标（如 sort -to 的 o 是分隔符不是 -o）。"""
    positionals, flags, short_chars = [], [], set()
    i, only_pos = 0, False
    while i < len(rest):
        token = rest[i]
        if only_pos or token == "-" or not token.startswith("-") \
                or token == "":
            positionals.append(token)
            i += 1
            continue
        if token == "--":
            only_pos = True
            i += 1
            continue
        flags.append(token)
        if token.startswith("--"):
            if "=" not in token and _long_name(token) in long_arg_taking:
                i += 2
            else:
                i += 1
            continue
        consumed_next = False
        for pos, ch in enumerate(token[1:]):
            short_chars.add(ch)
            if ch in short_arg_taking:
                if pos == len(token[1:]) - 1:
                    consumed_next = True
                break
        i += 2 if consumed_next else 1
    return positionals, flags, short_chars


def _dangerous_env_name(name: str, value: str = "") -> bool:
    if name in _DANGEROUS_ENV_VARS:
        return True
    if name.startswith(("LD_", "DYLD_")):
        return True
    if name.endswith("_PAGER") or name in ("PAGER", "GIT_PAGER"):
        return value not in ("cat", "")
    return False


# ------------------------------------------------------------ 包装层解析
def _parse_wrappers(tokens):
    """剥离赋值/sudo/timeout/nohup/command/time 等包装。
    返回 (候选判定列表, 动词下标或 None, 特殊只读结果或 None)。
    sudo 一律至少变更/高风险，不剥离后按只读。"""
    candidates = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", token, re.S)
        if m:
            if _dangerous_env_name(m.group(1), m.group(2)):
                candidates.append(_change(
                    "high", f"环境变量 {m.group(1)} 可注入代码/改变解析"))
            i += 1
            continue
        verb = token.rsplit("/", 1)[-1]
        if verb in ("sudo", "doas") and "/" not in token:
            candidates.append(_change("high", "sudo 提权执行，走审批"))
            i += 1
            i = _skip_sudo_options(tokens, i)
            continue
        if verb == "timeout" and "/" not in token:
            i += 1
            i, ok = _skip_timeout_options(tokens, i)
            if not ok:
                candidates.append(_change("medium", "timeout 用法无法核实"))
            continue
        if verb in ("nohup", "setsid") and "/" not in token:
            candidates.append(_change("medium", "后台/会话方式启动进程"))
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") \
                    and tokens[i] != "-":
                i += 1
            continue
        if verb == "command" and "/" not in token:
            rest = tokens[i + 1:]
            if rest and rest[0] in ("-v", "-V") and len(rest) == 2:
                return candidates, None, _readonly("command 查询命令位置")
            i += 1
            while i < len(tokens) and tokens[i] in ("-p", "-v", "-V"):
                i += 1
            continue
        if verb == "builtin" and "/" not in token:
            i += 1
            continue
        if verb == "time" and "/" not in token:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") \
                    and tokens[i] != "-":
                if tokens[i] in ("-o", "--output") or \
                        tokens[i].startswith(("--output=", "-o")) \
                        and tokens[i] not in ("-o",):
                    candidates.append(_change("medium",
                                              "time 输出写文件"))
                if tokens[i] in ("-o", "--output"):
                    i += 1  # 跳过文件名
                i += 1
            continue
        if verb == "exec" and "/" not in token:
            candidates.append(_change("medium", "exec 替换当前 shell"))
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 2 if tokens[i] == "-a" else 1
            continue
        break
    if i >= len(tokens):
        return candidates, None, None
    return candidates, i, None


def _skip_sudo_options(tokens, i):
    arg_taking = set("ughpCTDRUte")
    while i < len(tokens):
        token = tokens[i]
        if token == "--":
            return i + 1
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
            i += 1
            continue
        if token.startswith("--"):
            name = _long_name(token)
            i += 1
            if "=" not in token and name in (
                    "user", "group", "host", "prompt", "chdir",
                    "close-from", "command-timeout", "other-user",
                    "type", "role", "login-class"):
                i += 1
            continue
        if token.startswith("-") and token != "-":
            consumed_next = False
            for pos, ch in enumerate(token[1:]):
                if ch in arg_taking:
                    consumed_next = pos == len(token[1:]) - 1
                    break
            i += 2 if consumed_next else 1
            continue
        break
    return i


def _skip_timeout_options(tokens, i):
    while i < len(tokens):
        token = tokens[i]
        if token in ("-k", "-s", "--signal", "--kill-after"):
            i += 2
            continue
        if token.startswith(("--signal=", "--kill-after=", "-k", "-s")) \
                and token not in ("-k", "-s"):
            i += 1
            continue
        if token in ("--foreground", "--preserve-status", "--verbose",
                     "-v", "--"):
            i += 1
            continue
        break
    if i < len(tokens) and re.fullmatch(r"\d+(\.\d+)?[smhd]?",
                                         tokens[i]):
        return i + 1, True
    return i, False


# ------------------------------------------------------------ 灾难级判定
def _catastrophic_label(segment: str):
    """灾难级硬拦：按动词解析判定，引号内危险词（grep 'rm -rf /'）
    不触发；rm 选项在后/长选项/多目标/带 --no-preserve-root 等
    形态只要递归+强制且目标含根/家目录即硬拦。"""
    masked = _mask_shell(segment)
    if re.search(r"(\w+)\s*\(\)\s*\{\s*\1\s*\|\s*\1\s*&", masked) \
            or re.search(r":\(\)\s*\{", masked):
        return "fork 炸弹"
    for span in _redirect_spans(segment):
        if span["kind"] == "dangerous":
            return "重定向覆写裸块设备"
    tokens = _tokenize(segment, _redirect_spans(segment))
    if not tokens:
        return None
    # 剥掉子 shell/命令替换残片与包装，找到真动词
    while tokens and tokens[0] in ("(", "{", "!", "$(", "`"):
        tokens = tokens[1:]
    if tokens:
        tokens[0] = tokens[0].lstrip("({!`").removeprefix("$(")
    _, idx, _ = _parse_wrappers(tokens)
    if idx is None:
        return None
    verb = tokens[idx].rsplit("/", 1)[-1]
    rest = tokens[idx + 1:]
    # env/xargs 包装执行时继续找内层动词
    if verb in ("env", "xargs"):
        inner = _inner_command_tokens(verb, rest)
        if inner:
            verb = inner[0].rsplit("/", 1)[-1]
            rest = inner[1:]
    if verb.startswith("mkfs"):
        return "格式化文件系统"
    if verb == "wipefs":
        return "擦除文件系统签名"
    if verb in ("shred", "blkdiscard") and any(
            re.fullmatch(_BARE_DEVICE_RE, t) for t in rest):
        return "擦除裸块设备"
    if verb == "dd":
        if any(re.match(r"of=" + _BARE_DEVICE_RE + r"$", t)
               for t in rest):
            return "dd 直写裸块设备"
        return None
    if verb == "chmod":
        positionals, _, chars = _split_args(rest)
        modes = [p for p in positionals
                 if p in ("777", "0777", "a+rwx", "ugo+rwx")]
        targets = [p for p in positionals if p not in modes]
        if modes and any(_is_root_target(t) for t in targets):
            return "根目录权限全开"
        return None
    if verb != "rm":
        return None
    recursive = force = False
    targets = []
    only_pos = False
    for token in rest:
        token = token.rstrip(")}`")
        if not token:
            continue
        if only_pos or not token.startswith("-") or token == "-":
            targets.append(token)
            continue
        if token == "--":
            only_pos = True
            continue
        if token.startswith("--"):
            name = _long_name(token)
            if name == "recursive":
                recursive = True
            elif name == "force":
                force = True
            continue
        for ch in token[1:]:
            if ch in "rR":
                recursive = True
            elif ch == "f":
                force = True
    if recursive and force and any(_is_root_target(t) for t in targets):
        return "递归强制删除根目录/家目录"
    return None


def _is_root_target(target: str) -> bool:
    t = target.strip().rstrip(")}`")
    if t in ("/", "/*", "//", "/.", "/..", "/./*", "~", "~/", "~/*",
             "$HOME", "${HOME}", "$HOME/", "${HOME}/", "$HOME/*",
             "${HOME}/*"):
        return True
    if t.startswith("/") and "*" not in t:
        # /tmp/..、/data/../ 等归一后为根
        parts = []
        for part in t.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return not parts
    return False


def _inner_command_tokens(verb, rest):
    """env/xargs 包装时取出内层命令 token（找不到返回空）。"""
    i = 0
    if verb == "env":
        while i < len(rest):
            token = rest[i]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                i += 1
            elif token in ("-u", "--unset", "-C", "--chdir"):
                i += 2
            elif token.startswith("-") and token != "-":
                i += 1
            else:
                break
        return rest[i:]
    # xargs：跳过选项（带值选项吞下一个）
    arg_taking = set("anPLIdE")
    while i < len(rest) and rest[i].startswith("-") and rest[i] != "-":
        token = rest[i]
        consumed = False
        if not token.startswith("--"):
            for pos, ch in enumerate(token[1:]):
                if ch in arg_taking:
                    consumed = pos == len(token[1:]) - 1
                    break
        elif "=" not in token and _long_name(token) in (
                "max-args", "max-procs", "max-lines", "replace",
                "delimiter", "eof", "arg-file"):
            consumed = True
        i += 2 if consumed else 1
    return rest[i:]


# ------------------------------------------------------------ 高风险判定
def _high_risk_label(segment: str):
    """高风险升级：按真动词判定，grep/echo 参数里的危险词不触发。"""
    tokens = _tokenize(segment, _redirect_spans(segment))
    if not tokens:
        return None
    _, idx, _ = _parse_wrappers(tokens)
    if idx is None:
        return None
    verb = tokens[idx].rsplit("/", 1)[-1]
    rest = tokens[idx + 1:]
    if verb in ("env", "xargs"):
        inner = _inner_command_tokens(verb, rest)
        if inner:
            verb = inner[0].rsplit("/", 1)[-1]
            rest = inner[1:]
    positionals = [t for t in rest if not t.startswith("-")]
    sub = positionals[0] if positionals else ""
    if verb in ("reboot", "shutdown", "poweroff", "halt", "telinit"):
        return "重启/关机"
    if verb == "init" and sub in ("0", "6"):
        return "重启/关机"
    if verb == "systemctl" and sub in (
            "stop", "restart", "disable", "mask", "kill", "isolate",
            "halt", "poweroff", "reboot", "emergency", "rescue",
            "daemon-reload"):
        return "停止/重启系统服务"
    if verb == "docker" and (sub in ("rm", "rmi", "stop", "kill",
                                     "restart", "prune")
                             or (sub in ("volume", "network", "container",
                                         "image", "system")
                                 and len(positionals) > 1
                                 and positionals[1] in ("rm", "prune",
                                                        "remove"))):
        return "删除/停止容器或镜像"
    if verb == "netplan" and sub in ("apply", "try"):
        return "应用 netplan 网络配置"
    if verb == "rm":
        recursive = force = False
        for token in rest:
            if token.startswith("--"):
                recursive |= _long_name(token) == "recursive"
                force |= _long_name(token) == "force"
            elif token.startswith("-") and token != "-":
                recursive |= any(c in "rR" for c in token[1:])
                force |= "f" in token[1:]
        if recursive or force:
            return "递归/强制删除文件"
    if verb in ("kill", "killall", "pkill") and any(
            t in ("1", "-1") for t in rest):
        return "杀关键进程"
    if verb in ("userdel", "groupdel", "passwd", "usermod"):
        return "修改系统账号"
    if verb in ("iptables", "nft", "ufw") and any(
            t in ("-F", "-A", "-D", "-I", "flush", "delete", "add",
                  "insert", "deny", "reject") for t in rest):
        return "修改防火墙规则"
    if verb in ("mount", "umount"):
        return "挂载/卸载文件系统"
    if verb == "crontab" and "-r" in rest:
        return "修改计划任务"
    if verb in ("bash", "sh", "zsh", "dash", "ksh", "fish") and \
            any(t == "-c" or (t.startswith("-") and not
                               t.startswith("--") and "c" in t[1:])
                for t in rest):
        return "shell 内联执行任意命令"
    if verb in ("su", "runuser", "pkexec", "eval"):
        return "切换用户/任意代码执行"
    return None


# ------------------------------------------------------------ 逐动词特判
def _classify_env(rest):
    """env 纯查看（无命令）只读；env 包装执行（带命令）判变更。"""
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("-S", "--split-string") or \
                token.startswith(("--split-string=", "-S")) \
                and token not in ("-S",):
            return _change("medium", "env -S 拆分执行命令")
        if token in ("-u", "--unset", "-C", "--chdir"):
            i += 2
            continue
        if token.startswith(("--unset=", "--chdir=")):
            i += 1
            continue
        if token in ("-i", "--ignore-environment", "-0", "--null",
                     "-v", "--debug", "-", "--help", "--version"):
            i += 1
            continue
        if token == "--":
            i += 1
            break
        if token.startswith("-"):
            return _change("medium", f"env 未识别选项 {token}，保守按变更")
        break
    # 其后：赋值* [命令]；只有赋值是打印环境，有命令即包装执行
    while i < len(rest) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                                      rest[i]):
        i += 1
    if i < len(rest):
        return _change("medium", "env 包装执行命令")
    return _readonly("env 查看环境变量")


def _classify_python(rest):
    # 纯版本/帮助查询只读；-V 后再带 -c/脚本仍是执行代码，判变更
    if rest and all(t in ("-V", "--version", "-h", "--help")
                    for t in rest):
        return _readonly("Python 版本查询")
    return _change("medium", "执行任意 Python 代码")


def _classify_hostname(rest):
    query = {"-a", "-A", "-d", "-f", "-i", "-I", "-s", "-y", "-h", "-V",
             "--alias", "--all-fqdns", "--domain", "--fqdn",
             "--ip-address", "--all-ip-addresses", "--short", "--yp",
             "--nis", "--help", "--version"}
    for token in rest:
        if token in query:
            continue
        if token.startswith("-") and token != "-" and \
                all("-" + c in query for c in token[1:]):
            continue
        return _change("medium", "hostname 带参数为改名/写操作")
    return _readonly("hostname 查询")


def _classify_date(rest):
    i = 0
    while i < len(rest):
        token = rest[i]
        if token.startswith("+"):
            i += 1
            continue
        if token in ("-s", "--set") or token.startswith("--set="):
            return _change("medium", "date 设置系统时间")
        if token in ("-d", "--date", "-r", "--reference"):
            i += 2
            continue
        if token.startswith(("--date=", "--reference=", "--rfc-3339=",
                             "--iso-8601")):
            i += 1
            continue
        if token in ("-u", "--utc", "--universal", "-R", "--rfc-email",
                     "--rfc-2822", "--debug", "-h", "--help",
                     "--version"):
            i += 1
            continue
        if token.startswith("-") and token != "-":
            # 簇内：d/r/s 带值（s 即设置时间），I 的剩余是格式名
            consumed_next = False
            bad = False
            for pos, ch in enumerate(token[1:]):
                if ch == "s":
                    return _change("medium", "date 设置系统时间")
                if ch in "dr":
                    consumed_next = pos == len(token[1:]) - 1
                    break
                if ch == "I":
                    break
                if ch not in "uRhV":
                    bad = True
                    break
            if bad:
                return _change("medium",
                               f"date 未识别选项 {token}，保守按变更")
            i += 2 if consumed_next else 1
            continue
        return _change("medium", "date 带位置参数为设置系统时间")
    return _readonly("date 查询")


def _classify_route(rest):
    positionals, flags, chars = _split_args(rest, short_arg_taking={"A"},
                                            long_arg_taking={"family"})
    if "f" in chars or _has_long(rest, {"flush"}):
        return _change("high", "route 清空路由表")
    if positionals and positionals[0] not in ("show", "list", "get"):
        return _change("high", "route 变更路由")
    if any(f not in ("-n", "-e", "-v", "-h", "--help", "--version")
           and not f.startswith(("-A", "--family"))
           for f in flags):
        return _change("high", "route 未识别参数，保守按变更")
    return _readonly("route 查询")


def _classify_arp(rest):
    # -d 删除 / -s 设置 / -f 从文件设置；-i/-H 等带值选项的值不算旗标
    positionals, flags, chars = _split_args(
        rest, short_arg_taking=set("iApHtfd"))
    # 上面把 d 当带值是为了 -d host；但出现 -d 本身即删除
    if chars & set("dsf") or _has_long(rest, {"delete", "set", "file"}):
        return _change("high", "arp 变更邻居表")
    if positionals and (positionals[0] in ("add", "del", "delete",
                                           "set") or len(positionals) > 1):
        return _change("high", "arp 变更邻居表")
    if chars - set("anveiApHt"):
        return _change("high", "arp 未识别参数，保守按变更")
    return _readonly("arp 查询")


def _classify_ss(rest):
    # -K/--kill 杀连接；-D/--diag 把诊断写文件；-k 小写是查询别误判
    _, _, chars = _split_args(rest, short_arg_taking={"F"})
    if "K" in chars or _has_long(rest, {"kill"}):
        return _change("high", "ss -K 强制关闭连接")
    if "D" in chars or _has_long(rest, {"diag"}):
        return _change("medium", "ss 诊断输出写文件")
    return _readonly("ss 查询")


def _classify_dmesg(rest):
    _, _, chars = _split_args(rest, short_arg_taking=set("flsFn"))
    if chars & set("cCDEn") or _has_long(
            rest, {"clear", "read-clear", "console-off", "console-on",
                   "console-level"}):
        return _change("medium", "dmesg 清除日志/改控制台设置")
    return _readonly("dmesg 查看")


def _classify_journalctl(rest):
    for token in rest:
        if token.startswith("--"):
            name = _long_name(token)
            if name.startswith("vacuum") or name in (
                    "rotate", "flush", "sync", "setup-keys",
                    "update-catalog", "relinquish-var"):
                return _change("medium", "journalctl 日志维护写操作")
    return _readonly("journalctl 查看")


def _classify_nvidia_smi(rest):
    write_long_prefixes = ("set-", "reset-", "lock-", "create-",
                           "destroy-", "clear-", "enable-", "disable-")
    write_longs = {
        "persistence-mode", "ecc-config", "applications-clocks",
        "auto-boost-default", "auto-boost-permission",
        "applications-clocks-permission", "power-limit", "compute-mode",
        "gpu-reset", "accounting-mode", "multi-instance-gpu",
        "gpu-operation-mode", "driver-model", "filename",
        "fan-speed", "clocks-event-reasons-reset",
    }
    write_shorts = {
        "-pm", "-e", "-ac", "-aac", "-acp", "-lgc", "-lmc", "-rgc",
        "-rmc", "-pl", "-c", "-r", "-f", "-am", "-caa", "-mig", "-cgi",
        "-dgi", "-cci", "-dci", "-gom", "-dm",
    }
    query_subs = {"topo", "nvlink", "dmon", "pmon", "stats", "conmon"}
    i = 0
    while i < len(rest):
        token = rest[i]
        if token.startswith("--"):
            name = _long_name(token)
            if name in write_longs or name.startswith(write_long_prefixes):
                return _change("high", "nvidia-smi 修改 GPU 设置")
            # 带值查询选项的值不是位置参数（--query-gpu name 等）
            if "=" not in token and (name in (
                    "id", "display", "loop", "loop-ms", "format",
                    "unit") or name.startswith("query-")):
                i += 2
            else:
                i += 1
            continue
        if token.startswith("-") and token != "-":
            base = token.split("=", 1)[0]
            if base in write_shorts or any(
                    base.startswith(w) and len(base) > len(w)
                    and base[len(w):].replace(",", "").replace(
                        ".", "").isdigit()
                    for w in ("-pm", "-pl", "-c", "-lgc", "-lmc")):
                return _change("high", "nvidia-smi 修改 GPU 设置")
            # -i/-d/-l 等带值查询选项吞掉下一个 token（-q -d MEMORY）
            i += 2 if base in ("-i", "-d", "-l", "-g", "-u") \
                and token == base else 1
            continue
        if token not in query_subs:
            return _change("high", "nvidia-smi 未识别参数，保守按变更")
        i += 1
    return _readonly("nvidia-smi 查询")


def _classify_mlnx_qos(rest):
    # 纯查询只有 -i <iface>；其余长旗标（--pfc/--trust/--dscp/
    # --ecn/--buffer 等）无论带不带赋值都按写 QoS 参数处理
    i = 0
    while i < len(rest):
        token = rest[i]
        if token == "-i":
            i += 2
            continue
        if token.startswith("-i") and len(token) > 2:
            i += 1
            continue
        if token in ("-h", "--help", "-v", "--version") or \
                token.startswith("--interface"):
            i += 1 if "=" in token else 2
            continue
        return _change("high", "mlnx_qos 修改 RoCE QoS/PFC 参数")
    return _readonly("mlnx_qos 查询")


def _classify_rdma(rest):
    positionals = []
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("-N", "--netns"):
            i += 2
            continue
        if token.startswith("-") and token != "-":
            i += 1
            continue
        positionals.append(token)
        i += 1
    if not positionals:
        return _readonly("rdma 查询")
    change_actions = {"set", "add", "del", "delete", "flush", "change",
                      "create", "destroy", "modify", "exec"}
    readonly_actions = {"show", "list", "get", "help"}
    # 对象后第一个动作词决定；link/dev/resource/statistic/system 等
    for action in positionals[1:3]:
        if action in change_actions:
            return _change("high", "rdma 变更 RDMA 设备/链路")
        if action in readonly_actions:
            return _readonly("rdma 查询")
    if len(positionals) == 1:
        return _readonly("rdma 查询")
    return _change("high", "rdma 未识别动作，保守按变更")


def _classify_ethtool(rest):
    write_shorts = set("sAKGCLNPTXEWF")
    query_shorts = set("ikgSaclnxmd e".replace(" ", "")) | {"j", "h"}
    write_longs = {"change", "pause", "offload", "coalesce",
                   "config-nfc", "flash", "test", "cable-test",
                   "cable-test-tdr", "change-eeprom", "reset",
                   "phy-tunable", "tunable"}
    for token in rest:
        if token.startswith("--"):
            name = _long_name(token)
            if name.startswith("set-") or name in write_longs:
                return _change("high", "ethtool 修改网卡参数")
            if name.startswith("show-") or name in (
                    "driver", "statistics", "register-dump",
                    "eeprom-dump", "dump-module-eeprom", "json",
                    "help", "version"):
                continue
            return _change("high", "ethtool 未识别参数，保守按变更")
        if token.startswith("-") and token != "-":
            for ch in token[1:]:
                if ch in write_shorts:
                    return _change("high", "ethtool 修改网卡参数")
                if ch not in query_shorts:
                    return _change("high",
                                   "ethtool 未识别参数，保守按变更")
    return _readonly("ethtool 查询")


def _classify_sysctl(rest):
    _, _, chars = _split_args(rest, short_arg_taking={"r"})
    if chars & set("pwf") or _has_long(
            rest, {"load", "write", "system", "file"}):
        return _change("high", "sysctl 加载/修改内核参数")
    for token in rest:
        if not token.startswith("-") and "=" in token:
            return _change("high", "sysctl 修改内核参数")
    return _readonly("sysctl 查询")


# ip 对象/动作缩写归一（iproute2 唯一前缀匹配的常用形态；
# 单字母 s 按 set 判变更，show 的缩写是 sh，宁可走审批不误放行）
_IP_OBJECTS = {
    "address", "addrlabel", "l2tp", "link", "maddress", "monitor",
    "mroute", "mrule", "neighbour", "neighbor", "netconf", "netns",
    "nexthop", "ntable", "route", "rule", "tcp_metrics", "token",
    "tunnel", "tuntap", "vrf", "xfrm", "fou", "ila", "macsec", "seg6",
    "ioam", "stats",
}
_IP_OBJECT_ALIASES = {"a": "address", "ad": "address", "add": "address",
                      "addr": "address", "l": "link", "r": "route",
                      "n": "neighbour", "neigh": "neighbour",
                      "maddr": "maddress", "nh": "nexthop",
                      "tcpm": "tcp_metrics"}
_IP_READONLY_ACTIONS = {
    "show", "sh", "sho", "list", "li", "lis", "l", "get", "ge", "g",
    "help", "h", "monitor", "identify", "pids", "save",
}
_IP_CHANGE_ACTIONS = {
    "add", "ad", "a", "delete", "del", "de", "d", "set", "se", "s",
    "flush", "fl", "flu", "f", "change", "cha", "ch", "c", "replace",
    "rep", "re", "append", "app", "ap", "prepend", "pre", "pr",
    "exec", "exe", "ex", "create", "cre", "destroy", "modify",
    "restore", "prl",
}


def _classify_ip(rest):
    i = 0
    # 全局选项（-br/-j/-s/-4/-c 等）；-b 批量文件执行命令判变更
    while i < len(rest):
        token = rest[i]
        if not token.startswith("-") or token == "-":
            break
        name = token.lstrip("-").split("=", 1)[0]
        if name in ("b", "batch"):
            return _change("high", "ip -b 批量执行文件内命令")
        if name in ("V", "version", "h", "help") and i == len(rest) - 1:
            return _readonly("ip 版本/帮助查询")
        if name in ("f", "family", "l", "loops", "rc", "rcvbuf",
                    "n", "netns") and "=" not in token:
            i += 2
            continue
        i += 1
    if i >= len(rest):
        return _readonly("ip 查询")
    obj = rest[i]
    if obj in _IP_OBJECT_ALIASES:
        obj = _IP_OBJECT_ALIASES[obj]
    elif obj not in _IP_OBJECTS:
        matches = [o for o in _IP_OBJECTS if o.startswith(obj)]
        if len(matches) == 1:
            obj = matches[0]
        else:
            return _change("high", "ip 未识别对象，保守按变更")
    positionals = [t for t in rest[i + 1:] if not t.startswith("-")]
    if not positionals:
        return _readonly("ip 网络状态查询")
    # xfrm state/policy、l2tp tunnel/session、ioam namespace 等
    # 子对象后才是动作词
    actions = positionals[:1]
    if positionals[0] in ("state", "policy", "tunnel", "session",
                          "namespace") and len(positionals) > 1:
        actions = positionals[1:2]
    action = actions[0]
    if action in _IP_CHANGE_ACTIONS:
        return _change("high", "ip 修改网络配置")
    if action in _IP_READONLY_ACTIONS:
        return _readonly("ip 网络状态查询")
    # 无动作词（ip link eth0 / ip route 8.8.8.8）为隐式 show；
    # 但第二位置出现变更动作词的写法保守判变更
    if len(positionals) > 1 and positionals[1] in _IP_CHANGE_ACTIONS \
            and positionals[1] in ("set", "add", "del", "delete",
                                   "flush", "exec"):
        return _change("high", "ip 修改网络配置")
    return _readonly("ip 网络状态查询")


def _classify_find(rest):
    write_actions = {"-fprint", "-fprint0", "-fprintf", "-fls"}
    exec_actions = {"-delete", "-exec", "-execdir", "-ok", "-okdir"}
    for token in rest:
        if token in exec_actions:
            return _change("high", "find 批量删除/执行命令")
        if token in write_actions:
            return _change("medium", "find 输出写文件")
    return _readonly("find 查找")


def _sed_script_write(script: str):
    """解析 sed 脚本找 w/W 写文件、e 执行（含 s///w、s///e 旗标）。
    地址正则、s/y 的模式与替换文本里的 w/e 不误判。"""
    i, n = 0, len(script)

    def skip_delimited(pos, delim):
        pos += 1
        while pos < n:
            if script[pos] == "\\":
                pos += 2
                continue
            if script[pos] == delim:
                return pos + 1
            if delim == "[" and script[pos] == "]":
                pass
            pos += 1
        return pos

    while i < n:
        ch = script[i]
        if ch in " \t;{}\n":
            i += 1
            continue
        if ch == "#":
            while i < n and script[i] != "\n":
                i += 1
            continue
        # 地址：数字/$/正则，可带 ,addr 与 ! 否定
        for _ in range(2):
            if i < n and (script[i].isdigit() or script[i] == "$"):
                while i < n and (script[i].isdigit() or script[i] == "$"):
                    i += 1
            elif i < n and script[i] == "/":
                i = skip_delimited(i, "/")
            elif i + 1 < n and script[i] == "\\" and script[i + 1] in "/|#%":
                i = skip_delimited(i + 1, script[i + 1])
            if i < n and script[i] in ",+~":
                i += 1
                while i < n and script[i].isdigit():
                    i += 1
                continue
            break
        while i < n and script[i] in " \t!":
            i += 1
        if i >= n:
            break
        cmd = script[i]
        i += 1
        if cmd in "wW":
            return "sed w 命令写文件"
        if cmd == "e":
            return "sed e 命令执行命令"
        if cmd == "s" and i < n:
            delim = script[i]
            i = skip_delimited(i, delim)
            i = skip_delimited(i - 1, delim) if i > 0 else i
            # s 旗标段
            while i < n and script[i] not in " \t;{}\n":
                if script[i] in "wW":
                    return "sed s///w 写文件"
                if script[i] == "e":
                    return "sed s///e 执行命令"
                i += 1
            continue
        if cmd == "y" and i < n:
            delim = script[i]
            i = skip_delimited(i, delim)
            i = skip_delimited(i - 1, delim) if i > 0 else i
            continue
        if cmd in "aicrR":
            # 文本/文件名占到行尾或分号
            while i < n and script[i] not in ";\n":
                i += 1
            continue
        if cmd in "btT:":
            while i < n and script[i] not in ";\n{}":
                i += 1
            continue
        # 其余单字母命令（p/d/n/h/x/q/l/F/= 等）只读
    return None


def _classify_sed(rest):
    scripts = []
    i = 0
    only_pos = False
    while i < len(rest):
        token = rest[i]
        if only_pos or not token.startswith("-") or token == "-":
            if not scripts:
                scripts.append(token)
            i += 1
            continue
        if token == "--":
            only_pos = True
            i += 1
            continue
        if token.startswith("--"):
            name = _long_name(token)
            if name == "in-place":
                return _change("medium", "sed 原地改文件")
            if name == "expression":
                if "=" in token:
                    scripts.append(token.split("=", 1)[1])
                    i += 1
                else:
                    scripts.append(rest[i + 1] if i + 1 < len(rest)
                                   else "")
                    i += 2
                continue
            if name == "file":
                return _change("medium",
                               "sed -f 脚本文件内容无法核实，保守按变更")
            i += 1
            continue
        # 短旗标簇：-ni/-in/-i.bak 都含 i；-e/-f 带值
        consumed_next = False
        for pos, ch in enumerate(token[1:]):
            if ch == "i":
                return _change("medium", "sed 原地改文件")
            if ch == "e":
                if pos < len(token[1:]) - 1:
                    scripts.append(token[1:][pos + 1:])
                else:
                    scripts.append(rest[i + 1] if i + 1 < len(rest)
                                   else "")
                    consumed_next = True
                break
            if ch == "f":
                return _change("medium",
                               "sed -f 脚本文件内容无法核实，保守按变更")
            if ch == "l":
                consumed_next = pos == len(token[1:]) - 1
                break
        i += 2 if consumed_next else 1
    for script in scripts:
        reason = _sed_script_write(script)
        if reason:
            return _change("medium", reason)
    return _readonly("sed 只读处理")


def _awk_program_write(program: str):
    # 掩码字符串/正则字面量，避免 print "system(x)"、/system(/ 误判
    masked = re.sub(r'"(?:\\.|[^"\\])*"', '""', program)
    masked = re.sub(r"(^|[{;(!~,\n])\s*/(?:\\.|[^/\\\n])*/",
                    r"\1/RE/", masked)
    if re.search(r"\bsystem\s*\(", masked):
        return "awk system() 执行命令"
    if re.search(r"\bgetline\b", masked):
        return "awk getline 读取管道/文件"
    if "|&" in masked:
        return "awk 双向管道执行命令"
    # print/printf 在括号深度 0 的 > / >> / | 是重定向/管道，
    # 深度内的 > 是比较（print ($3>100) 不误判）
    for m in re.finditer(r"\b(?:print|printf)\b", masked):
        depth = 0
        j = m.end()
        while j < len(masked):
            ch = masked[j]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and ch in ";}":
                break
            elif depth == 0 and ch == "|":
                return "awk print 管道执行命令"
            elif depth == 0 and ch == ">" and \
                    masked[j + 1:j + 2] != "=":
                return "awk print 重定向写文件"
            j += 1
    return None


def _classify_awk(rest):
    programs = []
    i = 0
    only_pos = False
    while i < len(rest):
        token = rest[i]
        if only_pos or not token.startswith("-") or token == "-":
            if not programs:
                programs.append(token)
            i += 1
            continue
        if token == "--":
            only_pos = True
            i += 1
            continue
        if token.startswith("--"):
            name = _long_name(token)
            if name in ("file", "include", "load"):
                return _change("medium",
                               "awk 脚本/扩展文件无法核实，保守按变更")
            if name == "source":
                if "=" in token:
                    programs.append(token.split("=", 1)[1])
                    i += 1
                else:
                    programs.append(rest[i + 1] if i + 1 < len(rest)
                                    else "")
                    i += 2
                continue
            i += 2 if ("=" not in token and name in (
                "assign", "field-separator", "lint")) else 1
            continue
        consumed_next = False
        for pos, ch in enumerate(token[1:]):
            if ch in "fil":
                return _change("medium",
                               "awk 脚本/扩展文件无法核实，保守按变更")
            if ch == "e":
                if pos < len(token[1:]) - 1:
                    programs.append(token[1:][pos + 1:])
                else:
                    programs.append(rest[i + 1] if i + 1 < len(rest)
                                    else "")
                    consumed_next = True
                break
            if ch in "Fv":
                consumed_next = pos == len(token[1:]) - 1
                break
        i += 2 if consumed_next else 1
    for program in programs:
        reason = _awk_program_write(program)
        if reason:
            return _change("medium", reason)
    return _readonly("awk 只读处理")


def _classify_sort(rest):
    if _has_long(rest, {"output", "compress-program"}):
        return _change("medium", "sort 输出写文件/执行压缩程序")
    _, _, chars = _split_args(rest, short_arg_taking=set("ktST"))
    if "o" in chars:
        return _change("medium", "sort -o 输出写文件")
    return _readonly("sort 只读排序")


def _classify_uniq(rest):
    positionals, _, _ = _split_args(
        rest, short_arg_taking=set("fsw"),
        long_arg_taking={"skip-fields", "skip-chars", "check-chars"})
    if len(positionals) > 1 and positionals[1] != "-":
        return _change("medium", "uniq 第二位置参数为输出文件")
    return _readonly("uniq 只读去重")


def _classify_sar(rest):
    _, _, chars = _split_args(rest, short_arg_taking=set("fPIn"))
    if "o" in chars:
        return _change("medium", "sar -o 采样数据写文件")
    return _readonly("sar 查询")


def _classify_curl(rest):
    write_longs = {
        "output", "output-dir", "remote-name", "remote-name-all",
        "json", "upload-file", "config", "libcurl", "trace",
        "body-data", "body-file", "post-data", "post-file",
        "trace-ascii", "dump-header", "cookie-jar", "quote",
        "mail-from", "mail-rcpt", "ftp-create-dirs", "create-dirs",
        "etag-save", "alt-svc", "hsts",
    }
    arg_longs = {
        "header", "user-agent", "user", "referer", "cookie", "proxy",
        "interface", "resolve", "connect-to", "max-time",
        "connect-timeout", "retry", "write-out", "range", "time-cond",
        "cacert", "cert", "key", "request", "method", "url",
        "limit-rate", "speed-limit", "speed-time", "form", "data",
    }
    i = 0
    while i < len(rest):
        token = rest[i]
        if token.startswith("--"):
            name = _long_name(token)
            value = token.split("=", 1)[1] if "=" in token else (
                rest[i + 1] if i + 1 < len(rest) else "")
            if name in ("request", "method"):
                if value.upper() not in ("GET", "HEAD"):
                    return _change("medium", "HTTP 写请求")
                i += 1 if "=" in token else 2
                continue
            if name == "output" and value == "-":
                i += 1 if "=" in token else 2
                continue
            if name == "dump-header" and value == "-":
                i += 1 if "=" in token else 2
                continue
            if name in write_longs or name.startswith(("data", "form")):
                return _change("medium", "curl 写文件/写请求")
            i += 2 if ("=" not in token and name in arg_longs) else 1
            continue
        if token.startswith("-") and token != "-":
            # 短旗标簇：-so file、-sX POST、-oFILE 都要逐字符看；
            # 带值旗标吞掉簇内剩余或下一个 token
            arg_taking = set("AbcCDeEFHKoQrTuUwxXyYz")
            consumed_next = False
            for pos, ch in enumerate(token[1:]):
                tail = token[1:][pos + 1:]
                value = tail or (rest[i + 1] if i + 1 < len(rest)
                                 else "")
                if ch == "O":
                    return _change("medium", "curl -O 下载文件到磁盘")
                if ch == "o":
                    if value != "-":
                        return _change("medium", "curl -o 输出写文件")
                    consumed_next = not tail
                    break
                if ch in "dFT":
                    return _change("medium", "curl 写请求/上传文件")
                if ch == "X":
                    if value.upper() not in ("GET", "HEAD"):
                        return _change("medium", "HTTP 写请求")
                    consumed_next = not tail
                    break
                if ch in "cDKQ":
                    if not (ch == "D" and value == "-"):
                        return _change("medium", "curl 写文件/写请求")
                    consumed_next = not tail
                    break
                if ch in arg_taking:
                    consumed_next = not tail
                    break
            i += 2 if consumed_next else 1
            continue
        i += 1
    return _readonly("HTTP 只读请求")


def _classify_wget(rest):
    stdout = False
    spider = False
    i = 0
    arg_shorts = set("OoaPiBe lwtTU".replace(" ", ""))
    while i < len(rest):
        token = rest[i]
        if token.startswith("--"):
            name = _long_name(token)
            value = token.split("=", 1)[1] if "=" in token else (
                rest[i + 1] if i + 1 < len(rest) else "")
            if name in ("post-data", "post-file", "body-data",
                        "body-file", "save-cookies", "output-file",
                        "append-output", "save-headers"):
                return _change("medium", "wget 写请求/写文件")
            if name == "method":
                if value.upper() not in ("GET", "HEAD"):
                    return _change("medium", "HTTP 写请求")
                i += 1 if "=" in token else 2
                continue
            if name == "output-document":
                if value == "-":
                    stdout = True
                    i += 1 if "=" in token else 2
                    continue
                return _change("low", "下载文件到磁盘")
            if name == "spider":
                spider = True
            if name in ("recursive", "mirror", "page-requisites",
                        "convert-links", "input-file"):
                return _change("low", "下载文件到磁盘")
            i += 2 if ("=" not in token and name in (
                "header", "user-agent", "user", "password", "timeout",
                "tries", "wait", "directory-prefix", "load-cookies",
                "bind-address", "limit-rate", "execute")) else 1
            continue
        if token.startswith("-") and token != "-":
            consumed_next = False
            for pos, ch in enumerate(token[1:]):
                tail = token[1:][pos + 1:]
                value = tail or (rest[i + 1] if i + 1 < len(rest)
                                 else "")
                if ch == "O":
                    if value == "-":
                        stdout = True
                    else:
                        return _change("low", "下载文件到磁盘")
                    consumed_next = not tail
                    break
                if ch in "oa":
                    return _change("medium", "wget 日志写文件")
                if ch in "rmpk":
                    return _change("low", "下载文件到磁盘")
                if ch in arg_shorts:
                    consumed_next = not tail
                    break
            i += 2 if consumed_next else 1
            continue
        i += 1
    if stdout or spider:
        return _readonly("HTTP 只读请求")
    return _change("low", "下载文件到磁盘")


def _classify_git(rest):
    # 全局选项：-C 目录只读，-c 配置覆盖可注入 pager/fsmonitor 判变更
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("--version", "--help", "-h"):
            return _readonly("git 版本/帮助查询")
        if token == "-c" or token.startswith("-c") and len(token) > 2:
            return _change("medium", "git -c 配置覆盖可注入执行程序")
        if token in ("-C", "--git-dir", "--work-tree", "--namespace",
                     "--exec-path", "--super-prefix"):
            i += 2
            continue
        if token.startswith(("--git-dir=", "--work-tree=",
                             "--namespace=", "--exec-path=")) or \
                token in ("--bare", "--no-pager", "--literal-pathspecs",
                          "--glob-pathspecs", "--noglob-pathspecs",
                          "--icase-pathspecs", "--no-optional-locks"):
            i += 1
            continue
        if token in ("-p", "--paginate"):
            return _change("medium", "git 分页器执行程序")
        break
    if i >= len(rest):
        return _readonly("git 帮助查询")
    sub, args = rest[i], rest[i + 1:]
    # 所有只读子命令共通的写参数
    for token in args:
        if token == "--output" or token.startswith("--output="):
            return _change("medium", "git --output 写文件")
        if token in ("--ext-diff", "--textconv"):
            return _change("medium", "git 外部 diff/转换程序执行")
    if sub in ("status", "rev-parse", "ls-files", "ls-tree", "cat-file",
               "describe", "merge-base", "name-rev", "for-each-ref",
               "show-ref", "count-objects", "check-ignore",
               "check-attr", "var"):
        return _readonly(f"git {sub} 只读子命令")
    if sub in ("log", "diff", "show", "rev-list", "shortlog", "blame"):
        _, _, chars = _split_args(args, short_arg_taking=set("nGSLU"))
        if "o" in chars:
            return _change("medium", "git -o 输出写文件")
        return _readonly(f"git {sub} 只读子命令")
    if sub == "branch":
        positionals, flags, chars = _split_args(
            args, short_arg_taking={"u"},
            long_arg_taking={"contains", "no-contains", "merged",
                             "no-merged", "points-at", "format",
                             "sort", "set-upstream-to", "track"})
        if chars & set("dDmMcCf") or _has_long(args, {
                "delete", "move", "copy", "force", "track", "no-track",
                "set-upstream-to", "unset-upstream",
                "edit-description"}):
            return _change("medium", "git branch 变更分支")
        listing = bool(chars & set("larv")) or _has_long(
            args, {"list", "all", "remotes", "verbose", "show-current",
                   "contains", "no-contains", "merged", "no-merged",
                   "points-at"})
        if positionals and not listing:
            return _change("medium", "git branch 带位置参数为新建分支")
        return _readonly("git branch 只读子命令")
    if sub == "remote":
        positionals = [t for t in args if not t.startswith("-")]
        if not positionals:
            return _readonly("git remote 只读子命令")
        if positionals[0] in ("show", "get-url"):
            return _readonly("git remote 只读子命令")
        return _change("medium", "git remote 变更远端配置")
    if sub == "config":
        if _has_long(args, {"get", "get-all", "get-regexp", "list",
                            "get-urlmatch", "get-color", "get-colorbool"}) \
                or "-l" in args:
            return _readonly("git config 查询")
        positionals = [t for t in args if not t.startswith("-")]
        if len(positionals) <= 1 and not _has_long(args, {
                "unset", "unset-all", "add", "replace-all", "edit",
                "rename-section", "remove-section"}):
            return _readonly("git config 查询")
        return _change("medium", "git config 修改配置")
    if sub == "tag":
        positionals, _, chars = _split_args(
            args, short_arg_taking=set("mF"))
        if chars & set("dasf") or _has_long(
                args, {"delete", "annotate", "sign", "force", "edit"}):
            return _change("medium", "git tag 变更标签")
        if positionals and not (chars & {"l"} or _has_long(
                args, {"list", "contains", "no-contains", "merged",
                       "no-merged", "points-at", "format", "sort"})):
            return _change("medium", "git tag 带位置参数为新建标签")
        return _readonly("git tag 只读子命令")
    if sub == "stash":
        positionals = [t for t in args if not t.startswith("-")]
        if positionals and positionals[0] in ("list", "show"):
            return _readonly("git stash 只读子命令")
        return _change("medium", "git stash 变更暂存")
    if sub == "reflog":
        positionals = [t for t in args if not t.startswith("-")]
        if not positionals or positionals[0] == "show":
            return _readonly("git reflog 只读子命令")
        return _change("medium", "git reflog 变更引用日志")
    if sub == "symbolic-ref":
        positionals = [t for t in args if not t.startswith("-")]
        if len(positionals) <= 1 and "-d" not in args and \
                not _has_long(args, {"delete"}):
            return _readonly("git symbolic-ref 查询")
        return _change("medium", "git symbolic-ref 修改引用")
    return _change("medium", f"git {sub} 非只读子命令")


def _classify_subcommand_tool(verb, rest):
    """docker/systemctl/kubectl/ray/pip：全局选项后看子命令。"""
    global_arg = {
        "docker": {"-H", "--host", "--context", "--config", "--log-level"},
        "systemctl": {"-H", "--host", "-M", "--machine", "-t", "--type",
                      "--state", "-p", "--property", "-n", "--lines",
                      "-o", "--output", "--since", "--until"},
        "kubectl": {"--context", "--kubeconfig", "-n", "--namespace",
                    "--cluster", "--user", "-s", "--server"},
        "ray": set(),
        "pip": {"--index-url", "--proxy", "--timeout"},
        "pip3": {"--index-url", "--proxy", "--timeout"},
    }[verb]
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("--version", "--help", "-h") or \
                (verb == "docker" and token in ("-v",)):
            return _readonly(f"{verb} 版本/帮助查询")
        if token in global_arg:
            i += 2
            continue
        if token.startswith("-") and token != "-":
            i += 1
            continue
        break
    if i >= len(rest):
        # systemctl/docker 无子命令为列表/帮助，只读
        return _readonly(f"{verb} 状态查询")
    sub, args = rest[i], rest[i + 1:]
    if verb == "kubectl" and sub == "config":
        positionals = [t for t in args if not t.startswith("-")]
        if positionals and positionals[0] in (
                "view", "current-context", "get-contexts",
                "get-clusters", "get-users"):
            return _readonly("kubectl config 查询")
        return _change("medium", "kubectl config 变更配置")
    if verb == "kubectl" and sub == "auth":
        positionals = [t for t in args if not t.startswith("-")]
        if positionals and positionals[0] == "can-i":
            return _readonly("kubectl auth can-i 查询")
        return _change("medium", "kubectl auth 非只读子命令")
    if verb == "docker" and sub in ("network", "volume", "system",
                                    "container", "image"):
        nested = [t for t in args if not t.startswith("-")]
        if not nested or nested[0] in _DOCKER_READONLY_NESTED:
            return _readonly("Docker 状态查询")
        return _change("high", "Docker 资源变更")
    if sub in _READONLY_SUBCOMMANDS[verb]:
        return _readonly(f"{verb} 只读子命令")
    if verb == "docker" and sub in ("run", "exec", "start", "create",
                                    "pull", "build", "load", "cp",
                                    "push", "tag", "commit", "save",
                                    "import", "login", "logout"):
        return _change("medium", f"docker {sub}")
    return _change("medium", f"{verb} {sub} 非只读子命令")


def _classify_ctl(verb, rest):
    positionals = [t for t in rest if not t.startswith("-")]
    if not positionals or positionals[0] in _CTL_READONLY:
        return _readonly("系统信息查询")
    return _change("medium", "修改系统设置")


_SPECIAL_VERBS = {
    "env": _classify_env,
    "python3": _classify_python,
    "python": _classify_python,
    "hostname": _classify_hostname,
    "date": _classify_date,
    "route": _classify_route,
    "arp": _classify_arp,
    "ss": _classify_ss,
    "dmesg": _classify_dmesg,
    "journalctl": _classify_journalctl,
    "nvidia-smi": _classify_nvidia_smi,
    "mlnx_qos": _classify_mlnx_qos,
    "rdma": _classify_rdma,
    "ethtool": _classify_ethtool,
    "sysctl": _classify_sysctl,
    "ip": _classify_ip,
    "find": _classify_find,
    "sed": _classify_sed,
    "awk": _classify_awk,
    "gawk": _classify_awk,
    "mawk": _classify_awk,
    "sort": _classify_sort,
    "uniq": _classify_uniq,
    "sar": _classify_sar,
    "curl": _classify_curl,
    "wget": _classify_wget,
    "git": _classify_git,
}


def _classify_segment(segment: str) -> dict:
    """单段命令分级：readonly | change，附 risk 与原因。"""
    seg = segment.strip()
    if not seg:
        return _readonly("空命令")
    spans = _redirect_spans(seg)
    candidates = _construct_candidates(seg, spans)
    tokens = _tokenize(seg, spans)
    if tokens is None:
        candidates.append(_change("medium", "引号不闭合，无法核实"))
        return _worst(candidates)
    if not tokens:
        return _worst(candidates) or _readonly("空命令")
    wrapper_candidates, idx, special = _parse_wrappers(tokens)
    candidates.extend(wrapper_candidates)
    if special is not None:
        return _worst(candidates) or special
    if idx is None:
        # 只有赋值/包装无命令：sudo 等候选已判变更，纯赋值只读
        return _worst(candidates) or _readonly("环境变量赋值")
    verb_token = tokens[idx]
    rest = tokens[idx + 1:]
    if "/" in verb_token:
        # 任意路径同名二进制不按白名单只读（/tmp/ls、/usr/bin/ls
        # 都保守走审批，防 PATH 劫持式同名程序冒充只读命令）
        candidates.append(_change(
            "medium", f"路径型命令 {verb_token}，保守按变更走审批"))
        return _worst(candidates)
    verb = verb_token
    if verb in _SPECIAL_VERBS:
        candidates.append(_SPECIAL_VERBS[verb](rest))
    elif verb in ("docker", "systemctl", "kubectl", "ray", "pip",
                  "pip3"):
        candidates.append(_classify_subcommand_tool(verb, rest))
    elif verb in ("hostnamectl", "timedatectl", "localectl"):
        candidates.append(_classify_ctl(verb, rest))
    elif verb == "file" and ("-C" in rest or "--compile" in rest):
        candidates.append(_change("medium", "file -C 编译 magic 写文件"))
    elif verb in _READONLY_VERBS:
        candidates.append(_readonly())
    elif verb in _CHANGE_VERBS:
        candidates.append(_change("medium", f"{verb} 为变更命令"))
    else:
        # 未知动词：保守按变更走审批，不硬拦（模型可提案、用户可批准）
        candidates.append(_change(
            "medium", f"未识别命令 {verb}，保守按变更走审批"))
    return _worst(candidates) or _readonly()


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
    segments = _split_segments(text)
    for segment in segments:
        label = _catastrophic_label(segment)
        if label:
            return {"classification": "dangerous", "risk": "critical",
                    "reason": label, "blocked_label": label}
    worst = _readonly("")
    for segment in segments:
        result = _classify_segment(segment)
        if result["classification"] != "change":
            continue
        label = _high_risk_label(segment)
        if label and _RISK_ORDER[result["risk"]] < 2:
            result = _change("high", label)
        if worst["classification"] != "change" or \
                _RISK_ORDER[result["risk"]] >= _RISK_ORDER[worst["risk"]]:
            worst = result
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
                if result["exit_code"] != 0 or result.get("timeout"):
                    errors[key] = ((result["output"] or "")
                                   or "退出码为空/超时，无法判定")[:200]
                raw[key] = result["output"]
            except Exception as e:  # noqa: BLE001
                errors[key] = str(e)[:200]
                raw[key] = ""
    profile = parse_host_profile(raw)
    if errors:
        profile["collect_errors"] = errors
    return profile
