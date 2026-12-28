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
import ipaddress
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
    # 配置目录/目标切换类：HOME 决定 curl/git/kubectl/docker/ssh/wget
    # 读哪份配置（配置里可藏 pager/ProxyCommand/凭据/目标集群），
    # 其余为各工具的配置/目标/凭据定位变量，改向即换目标或注入配置
    "HOME", "CURL_HOME", "WGETRC", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR",
    "GIT_NAMESPACE", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "KUBECONFIG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
    "GCONV_PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
    "XDG_STATE_HOME", "SSH_AUTH_SOCK", "SSH_ASKPASS", "GIT_ASKPASS",
    "SUDO_ASKPASS", "DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
    "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_PROFILE",
    "AZURE_CONFIG_DIR", "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG", "ANSIBLE_CONFIG", "PIP_CONFIG_FILE",
    "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CACHE_DIR",
    "CARGO_HOME", "RUSTUP_HOME", "JAVA_HOME", "GNUPGHOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "KRB5_CONFIG", "KRB5CCNAME",
    "HISTFILE", "INPUTRC", "TERMINFO", "TERMINFO_DIRS", "TZDIR",
    "LOCPATH", "HOSTALIASES", "TMPDIR", "EDITOR", "VISUAL",
    "SUDO_EDITOR", "BROWSER", "LESS", "GOCACHE", "GOMODCACHE",
    "HELM_HOME", "HELM_CONFIG_HOME", "MINIKUBE_HOME", "TF_CLI_CONFIG_FILE",
    "VAULT_ADDR", "CONSUL_HTTP_ADDR", "NOMAD_ADDR",
}
# 配置/目标类环境变量前缀（GIT_TRACE 写文件、DOCKER_* 换 daemon、
# PIP_* 改源/缓存、ANSIBLE_* 注入配置等）；CUDA_*/NCCL_* 等计算
# 环境变量不在此列，正常巡检保持直达
_DANGEROUS_ENV_PREFIXES = (
    "GIT_", "DOCKER_", "PIP_", "ANSIBLE_", "XDG_", "NPM_CONFIG_",
    "KUBERNETES_", "HELM_", "TF_VAR_", "AWS_", "AZURE_", "GCLOUD_",
)
# 裸块设备通用判定：物理盘/分区、NVMe、eMMC、virtio、device-mapper
# （dm-*、mapper/*）、loop/ram/md/nbd/zram/pmem、/dev/disk/by-* 与
# /dev/block/* 符号链接、/dev/root。loop/ram 虽可能是镜像/内存盘，
# 直写同样毁数据，按灾难级同口径（至少不低于高风险）。
_BARE_DEVICE_RE = (
    r"/dev/(?:(?:sd|nvme|mmcblk|vd|hd|xvd)[a-z0-9]*"
    r"|dm-\d+|loop\d+(?:p\d+)?|ram\d+|md\d+|nbd\d+|sr\d+|fd\d+"
    r"|zram\d+|pmem\d+|dax\d+\.\d+|root"
    r"|mapper/.+|disk/by-[^/]+/.+|block/.+)")


def _is_bare_device(path: str) -> bool:
    return bool(path) and re.fullmatch(_BARE_DEVICE_RE, path) is not None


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


def _quote_step(quote, escaped, ch):
    """统一引号状态机（各扫描器共用同一词法）。

    逐字跟踪 escaped 标志：双引号内反斜杠转义下一字符，偶数个
    反斜杠不转义（"a\\" 的闭合引号是真闭合，不能用「前一字符
    是反斜杠」判断——那会把状态停留在引号内，后续 $'...' 不
    解码、; reboot 被掩进引号）。单引号内无转义。返回
    (新 quote, 新 escaped)；quote 为 None 表示引号外。"""
    if quote == '"':
        if escaped:
            return quote, False
        if ch == "\\":
            return quote, True
        if ch == '"':
            return None, False
        return quote, False
    if quote == "'":
        return (None, False) if ch == "'" else (quote, False)
    if ch in ("'", '"'):
        return ch, False
    return None, False


def _strip_comments(text: str) -> str:
    """去掉注释（等长空格填充），保留引号内容供分词。"""
    masked = _mask_shell(text)
    chars = list(text)
    i, n = 0, len(text)
    # 注释在掩码中表现为 # 起始的空格段；用同样的词首规则定位
    quote, escaped = None, False
    while i < n:
        ch = text[i]
        if quote:
            quote, escaped = _quote_step(quote, escaped, ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote, escaped = _quote_step(quote, escaped, ch)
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


# 无害特殊变量：退出码/PID/参数个数/脚本名/选项旗标/后台 PID，
# 展开结果是数字或固定短串，不可能变成写选项或额外参数
_HARMLESS_SPECIAL_VARS = set("?#$!0-")


def _variable_expansions(segment: str) -> list[str]:
    """段内未解析变量展开列表（引号感知）。

    单引号内不展开（awk '{print $1}'、grep '$HOME' 不误伤）；
    双引号与裸写展开（ls "$HOME"、find /tmp $A 都算）。赋值段与
    后续段靠此关联：A=-delete; find /tmp $A 的第二段含展开，
    展开值无法静态核实，一律判变更走审批。$?/$$/$#/$0 等无害
    特殊变量豁免；$@/$*/$1/${arr[@]} 等未知展开不豁免；
    $((1+2)) 纯算术豁免，含标识符/赋值/下标的算术不豁免。"""
    found = []
    i, n = 0, len(segment)
    quote = None
    while i < n:
        ch = segment[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if ch in ("'", '"') and quote is None:
            # $'...' ANSI-C 引号内不展开，按单引号处理
            quote = ch
            i += 1
            continue
        if ch == '"' and quote == '"':
            quote = None
            i += 1
            continue
        if ch == "`" and quote != "'":
            # 反引号内是子命令，构造层已判变更，跳过其内容
            end = segment.find("`", i + 1)
            i = n if end < 0 else end + 1
            continue
        if ch != "$":
            i += 1
            continue
        nxt = segment[i + 1:i + 2]
        if nxt == "(":
            if segment[i + 2:i + 3] == "(":
                # 算术展开 $((...))：纯数字/运算符豁免
                end = segment.find("))", i + 3)
                inner = segment[i + 3:end if end >= 0 else n]
                if re.search(r"[A-Za-z_]|\[|\+\+|--|(?<![=!<>])=(?!=)",
                             inner):
                    found.append("$((...))")
                i = (end + 2) if end >= 0 else n
                continue
            i += 2  # 命令替换构造层已判变更
            continue
        if nxt == "{":
            end = _balanced_brace_end(segment, i + 2)
            inner = segment[i + 2:end if end >= 0 else n]
            # ${#VAR}/${#@} 长度、${?}/${$}/${0} 等无害形态豁免；
            # ${#a[y]} 下标是算术求值面，不豁免
            if re.fullmatch(r"#[A-Za-z_][A-Za-z0-9_]*(\[[@*]\])?",
                            inner) or inner in (
                    "#", "#@", "#*", "?", "$", "!", "0", "-"):
                i = (end + 1) if end >= 0 else n
                continue
            found.append("${" + inner + "}")
            i = (end + 1) if end >= 0 else n
            continue
        if nxt == "[":
            # $[expr] 旧式算术展开：含标识符即递归求值面
            end = segment.find("]", i + 2)
            inner = segment[i + 2:end if end >= 0 else n]
            if _arithmetic_issue(inner):
                found.append("$[...]")
            i = (end + 1) if end >= 0 else n
            continue
        if nxt and (nxt.isalpha() or nxt == "_"):
            j = i + 1
            while j < n and (segment[j].isalnum() or segment[j] == "_"):
                j += 1
            found.append(segment[i:j])
            i = j
            continue
        if nxt and nxt in "@*123456789":
            found.append("$" + nxt)
            i += 2
            continue
        # $?/$$/$#/$0/$-/$! 无害；$ 后跟其他字符是字面 $
        i += 2 if nxt in _HARMLESS_SPECIAL_VARS else 1
    return found


def _balanced_brace_end(text: str, start: int) -> int:
    """${...} 平衡花括号的闭合下标（找不到返回 -1）。"""
    depth = 1
    i = start
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _arithmetic_issue(expr: str) -> bool:
    """算术表达式是否含递归求值面：标识符（变量值会被再次当算术
    表达式求值，x='a[$(id)]' 时 $((x)) 实际执行命令）、数组下标、
    赋值、++/--、内嵌展开。纯数字/运算符/括号无害。"""
    cleaned = re.sub(r"0[xX][0-9a-fA-F]+", "0", expr or "")
    if re.search(r"[A-Za-z_]|\[|\+\+|--|\$", cleaned):
        return True
    if re.search(r"(?<![=!<>+\-*/%&|^])=(?!=)", cleaned):
        return True
    return False


def _param_expansion_issue(inner: str):
    """${...} 展开语义判定：返回危险原因或 None。

    算术求值面整体建模（不逐 payload）：子串偏移/长度
    （${x:y:1}、${x:0:y}）、数组下标（${a[y]}、${#a[y]}、
    ${a[@]:y:1} 的偏移）只要不是纯数字表达式即递归求值；
    ${x@P} 等 @ 变换（提示符展开可执行）、${!x} 间接展开、
    ${VAR:=…}/${VAR=…} 赋值展开（可注入 LD_PRELOAD 到后续段）
    一律判变更。纯数字子串、长度、大小写/模式替换等只读变换
    不误伤（echo ${x:1:2}、${#x}、${x^^} 保持只读）。"""
    text = (inner or "").strip()
    if text.startswith("#") and len(text) > 1 and \
            (text[1].isalpha() or text[1] == "_"):
        # ${#VAR} / ${#a[@]} / ${#a[0]} 长度；${#a[y]} 下标算术
        m = re.fullmatch(
            r"#[A-Za-z_][A-Za-z0-9_]*(?:\[([^\]]*)\])?", text)
        if m:
            subscript = m.group(1)
            if subscript is None or subscript in ("@", "*") or \
                    re.fullmatch(r"-?\d+", subscript.strip()):
                return None
            return "参数展开下标算术求值"
        return "参数展开长度形态无法核实"
    if text.startswith("!"):
        # ${!a[@]} / ${!a[*]} 是数组键列表，只读；${!x} 间接展开、
        # ${!prefix*} 前缀匹配一律走审批
        if re.fullmatch(r"![A-Za-z_][A-Za-z0-9_]*\[[@*]\]", text):
            return None
        return "参数间接展开 ${!…}"
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*|[@*#?$!0-9-])(.*)$",
                 text, re.S)
    if not m:
        return "参数展开形态无法核实"
    rest = m.group(2)
    if rest.startswith("["):
        end = rest.find("]")
        if end < 0:
            return "参数展开下标不闭合"
        subscript = rest[1:end].strip()
        if subscript not in ("@", "*") and not \
                re.fullmatch(r"-?\d+", subscript):
            return "参数展开下标算术求值"
        rest = rest[end + 1:]
    if not rest:
        return None
    if rest.startswith("@"):
        return "参数变换展开 ${…@…}（提示符/引用变换）"
    if rest.startswith("=") or rest.startswith(":="):
        return "参数赋值展开 ${VAR:=…} 修改 shell 变量"
    if rest.startswith(":") and not rest.startswith(
            (":-", ":+", ":?", ":=")):
        # 子串 ${x:offset[:length]}：偏移/长度是算术表达式
        parts = rest[1:].split(":")
        for part in parts[:2]:
            if _arithmetic_issue(part):
                return "参数子串偏移/长度算术求值"
        return None
    # :-/:+/:? 默认值、#/% 模式删除、/ 模式替换、^/, 大小写：
    # 本身只读（内嵌展开由外层递归扫描另行判定）
    return None


def _expansion_issues(segment: str) -> list[str]:
    """段内危险展开（算术递归求值/赋值/间接/@ 变换）原因列表。

    与动词无关：echo/printf/test 不豁免含算术求值的展开——
    echo $[x]、echo ${x:y:1}、echo ${#a[y]}、echo ${x@P}、
    echo ${LD_PRELOAD:=…} 都在展开阶段执行或改状态。"""
    issues = []
    i, n = 0, len(segment)
    quote = None
    while i < n:
        ch = segment[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if ch in ("'", '"') and quote is None:
            quote = ch
            i += 1
            continue
        if ch == '"' and quote == '"':
            quote = None
            i += 1
            continue
        if ch != "$":
            i += 1
            continue
        nxt = segment[i + 1:i + 2]
        if nxt == "(" and segment[i + 2:i + 3] == "(":
            # $((...)) 算术展开（嵌套括号平衡）
            depth, j = 2, i + 3
            while j < n and depth:
                if segment[j] == "(":
                    depth += 1
                elif segment[j] == ")":
                    depth -= 1
                j += 1
            inner = segment[i + 3:j - 2 if depth == 0 else n]
            if _arithmetic_issue(inner):
                issues.append("算术展开 $((…)) 递归求值")
            i = j
            continue
        if nxt == "[":
            end = segment.find("]", i + 2)
            inner = segment[i + 2:end if end >= 0 else n]
            if _arithmetic_issue(inner):
                issues.append("旧式算术展开 $[…] 递归求值")
            i = (end + 1) if end >= 0 else n
            continue
        if nxt == "{":
            end = _balanced_brace_end(segment, i + 2)
            inner = segment[i + 2:end if end >= 0 else n]
            issue = _param_expansion_issue(inner)
            if issue:
                issues.append(issue)
            # 内嵌展开（${x:-${y@P}}）递归判定
            issues.extend(_expansion_issues(inner))
            i = (end + 1) if end >= 0 else n
            continue
        i += 1
    return issues


_ANSI_C_ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
                   "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                   "v": "\v", "\\": "\\", "'": "'", '"': '"',
                   "?": "?"}


def _decode_ansi_c_full(text: str) -> tuple[str, bool]:
    """解码 $'...' ANSI-C 引号与 $"..." 本地化引号（仅引号外）。

    返回 (规范化文本, 是否有未闭合引号)。分类入口先做此规范化，
    各扫描器（掩码/分段/分词/展开）共用同一词法：$'\'' 解码为
    普通单引号形态后，echo $'\''; reboot 的分号不再被掩进
    引号。注释感知：注释内的 $'...' 是字面文本不解码（echo ok
    # $'\''; reboot 中 reboot 在注释内不执行）。双引号状态用
    _quote_step 逐字跟踪转义（"a\\" 闭合引号不误判转义）。
    find $'-delete'、sed $'-i'、curl $'-o/tmp/out' 解码成字面
    token 再判定；$"..." 与普通双引号等价。未闭合 $'.../$"...
    无法确认命令边界，调用方判变更走审批。"""
    out, i, n = [], 0, len(text)
    quote, escaped = None, False
    unclosed = False
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            quote, escaped = _quote_step(quote, escaped, ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t;|&(\n"):
            # 注释到行尾原样保留，其中的 $'...' 不解码
            while i < n and text[i] != "\n":
                out.append(text[i])
                i += 1
            continue
        if ch in ("'", '"'):
            quote, escaped = _quote_step(quote, escaped, ch)
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == '"':
            out.append('"')
            quote, escaped = '"', False
            i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            j = i + 2
            buf = []
            closed = False
            while j < n:
                if text[j] == "'":
                    closed = True
                    break
                if text[j] == "\\" and j + 1 < n:
                    esc = text[j + 1]
                    if esc in _ANSI_C_ESCAPES:
                        buf.append(_ANSI_C_ESCAPES[esc])
                        j += 2
                    elif esc == "x":
                        hexpart = ""
                        k = j + 2
                        while k < n and len(hexpart) < 2 and \
                                text[k] in "0123456789abcdefABCDEF":
                            hexpart += text[k]
                            k += 1
                        buf.append(chr(int(hexpart, 16))
                                   if hexpart else "x")
                        j = k
                    elif esc in "01234567":
                        octpart = ""
                        k = j + 1
                        while k < n and len(octpart) < 3 and \
                                text[k] in "01234567":
                            octpart += text[k]
                            k += 1
                        buf.append(chr(int(octpart, 8) & 0xFF))
                        j = k
                    elif esc in ("u", "U"):
                        width = 4 if esc == "u" else 8
                        hexpart = text[j + 2:j + 2 + width]
                        if re.fullmatch(r"[0-9a-fA-F]+", hexpart or ""):
                            buf.append(chr(int(hexpart, 16)))
                            j += 2 + len(hexpart)
                        else:
                            buf.append(esc)
                            j += 2
                    elif esc == "c" and j + 2 < n:
                        buf.append(chr(ord(text[j + 2].upper()) & 0x1F))
                        j += 3
                    else:
                        buf.append(esc)
                        j += 2
                else:
                    buf.append(text[j])
                    j += 1
            if not closed:
                unclosed = True
            decoded = "".join(buf)
            out.append("'" + decoded.replace("'", "'\\''") + "'")
            i = j + 1 if closed else n
            continue
        out.append(ch)
        i += 1
    if quote:
        unclosed = True
    return "".join(out), unclosed


def _decode_ansi_c(text: str) -> str:
    return _decode_ansi_c_full(text)[0]


# 花括号展开超限哨兵：备选 >64 时不回退原文（原文形态会让
# -{delete,...} 等写选项藏进未展开文本），以哨兵 token 标记，
# 非纯输出动词见哨兵判变更走审批。
_BRACE_OVERFLOW = "\x00brace-overflow\x00"


def _brace_expand_word(word: str, cap: int = 64) -> list[str]:
    """单个词的花括号展开（仅未引号部分）：-{delete,print}、
    {in,out}、{1..3}、{a..z} 与嵌套。引号内 {a,b} 是字面量
    不展开（grep '{a,b}'、awk '{print $1, $2}' 不误伤）。
    备选超过 cap 返回哨兵 [_BRACE_OVERFLOW]，不回退原文。
    引号状态用 _quote_step 共用状态机（偶数反斜杠不转义）。"""
    # 找第一个未引号、含逗号或 .. 的 {..} 组
    i, n = 0, len(word)
    quote, escaped = None, False
    while i < n:
        ch = word[i]
        if quote:
            quote, escaped = _quote_step(quote, escaped, ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote, escaped = _quote_step(quote, escaped, ch)
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "{":
            depth, j = 1, i + 1
            inner_quote, inner_escaped = None, False
            while j < n and depth:
                cj = word[j]
                if inner_quote:
                    inner_quote, inner_escaped = _quote_step(
                        inner_quote, inner_escaped, cj)
                elif cj in ("'", '"'):
                    inner_quote, inner_escaped = _quote_step(
                        inner_quote, inner_escaped, cj)
                elif cj == "\\":
                    j += 1
                elif cj == "{":
                    depth += 1
                elif cj == "}":
                    depth -= 1
                j += 1
            if depth:
                return [word]
            inner = word[i + 1:j - 1]
            # 顶层逗号切分（嵌套/引号内逗号不切）
            parts, buf, d, q, q_esc = [], [], 0, None, False
            for cj in inner:
                if q:
                    buf.append(cj)
                    q, q_esc = _quote_step(q, q_esc, cj)
                    continue
                if cj in ("'", '"'):
                    q, q_esc = _quote_step(q, q_esc, cj)
                    buf.append(cj)
                elif cj == "{":
                    d += 1
                    buf.append(cj)
                elif cj == "}":
                    d -= 1
                    buf.append(cj)
                elif cj == "," and d == 0:
                    parts.append("".join(buf))
                    buf = []
                else:
                    buf.append(cj)
            parts.append("".join(buf))
            alternatives = None
            overflow = False
            if len(parts) > 1:
                alternatives = parts
            else:
                m = re.fullmatch(
                    r"(-?\d+)\.\.(-?\d+)(?:\.\.-?\d+)?", inner)
                if m:
                    lo, hi = int(m.group(1)), int(m.group(2))
                    if abs(hi - lo) + 1 > cap:
                        overflow = True
                    else:
                        step = 1 if hi >= lo else -1
                        alternatives = [str(v) for v in
                                        range(lo, hi + step, step)]
                else:
                    m = re.fullmatch(r"([A-Za-z])\.\.([A-Za-z])",
                                     inner)
                    if m:
                        if abs(ord(m.group(2))
                               - ord(m.group(1))) + 1 > cap:
                            overflow = True
                        else:
                            step = 1 if m.group(2) >= m.group(1) else -1
                            alternatives = [
                                chr(v) for v in range(
                                    ord(m.group(1)),
                                    ord(m.group(2)) + step, step)]
            if overflow:
                return [_BRACE_OVERFLOW]
            if alternatives is None:
                # 不是展开组（如 awk {print}），继续找后面的组
                i = j
                continue
            if len(alternatives) > cap:
                return [_BRACE_OVERFLOW]
            expanded = []
            for alt in alternatives:
                for variant in _brace_expand_word(
                        word[:i] + alt + word[j:], cap):
                    if variant == _BRACE_OVERFLOW:
                        return [_BRACE_OVERFLOW]
                    expanded.append(variant)
                    if len(expanded) > cap:
                        return [_BRACE_OVERFLOW]
            return expanded
        i += 1
    return [word]


def _split_raw_words(text: str) -> list[str]:
    """按未引号空白切原始词（保留引号供花括号展开判定）。
    引号状态用 _quote_step 共用状态机（偶数反斜杠不转义）。"""
    words, buf, quote, escaped = [], [], None, False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            quote, escaped = _quote_step(quote, escaped, ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote, escaped = _quote_step(quote, escaped, ch)
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(text[i:i + 2])
            i += 2
            continue
        if ch in " \t\n":
            if buf:
                words.append("".join(buf))
                buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        words.append("".join(buf))
    return words


def _tokenize(segment: str, spans: list[dict]):
    """去注释、去重定向跨度、去后台 & 后分词；引号不闭合返回 None。

    分词按 bash 真实展开顺序建模：$'...' ANSI-C 解码、未引号
    花括号展开（-{delete,print} 变 -delete/-print 两个 token），
    写选项无法用引号/花括号伪装。"""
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
    text, unclosed = _decode_ansi_c_full("".join(cleaned))
    if unclosed:
        return None
    tokens = []
    try:
        for word in _split_raw_words(text):
            for variant in _brace_expand_word(word):
                tokens.extend(shlex.split(variant))
    except ValueError:
        return None
    return tokens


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
    """环境变量按语义类判定（不逐名枚举）：加载代码/插件、写文件、
    读凭据、切换目标/配置、注入命令任一类命中即危险。

    - 加载类：LD_/DYLD_、*_PLUGIN(S)、*_MODULE_DIR/*_MODULES、
      *_INJECTION*（CUDA_INJECTION64_PATH）、*_ARCHIVE
      （LOCALE_ARCHIVE）、OPENSSL_*、UCX_*_DIR/PATH、
      OMPI_MCA_*_path 等 *_path 小写后缀（OpenMPI 组件路径）；
    - 写文件类：*_FILE/*_LOGFILE/*_KEYLOG*（SSLKEYLOGFILE）、
      *_OUTPUT/*_DUMP/*_TRACE*；
    - 凭据类：NETRC/*_NETRC、*_CREDENTIALS*、*_TOKEN/_SECRET/
      _PASSWORD/_PASSWD/_API_KEY 结尾；
    - 目标/配置类：既有名单与前缀、*_HOME（配置目录定位）、
      *_COMMAND/*_CMD 结尾（外部命令注入）。
    LC_ALL/TZ/CUDA_VISIBLE_DEVICES/NCCL_DEBUG 等计算与区域变量
    不命中，正常巡检保持直达。"""
    if name.endswith("_PAGER") or name in ("PAGER", "GIT_PAGER"):
        return value not in ("cat", "")
    if name in _DANGEROUS_ENV_VARS:
        return True
    if name.startswith(("LD_", "DYLD_", "OPENSSL_", "KRB5_", "GSS_",
                        "SASL_", "NSS_") + _DANGEROUS_ENV_PREFIXES):
        return True
    upper = name.upper()
    if "PLUGIN" in upper or "INJECTION" in upper or \
            "KEYLOG" in upper or "CREDENTIAL" in upper or \
            upper == "NETRC" or upper.endswith("_NETRC"):
        return True
    if upper.endswith(("_MODULE_DIR", "_MODULES", "_MODULE_PATH",
                       "_ARCHIVE", "_FILE", "_LOGFILE", "_LOG_FILE",
                       "_OUTPUT", "_DUMP", "_HOME", "_COMMAND",
                       "_CMD", "_TOKEN", "_SECRET", "_PASSWORD",
                       "_PASSWD", "_API_KEY", "_PRIVATE_KEY",
                       # 代理/信任根/目标切换语义类后缀：任意工具的
                       # *_PROXY 改流量路径、*_CA_*/ *_CERT_* /
                       # *_KEY_FILE 换信任根、*_HOST/*_URL/
                       # *_SERVER/*_ENDPOINT/*_ADDR/*_ADDRESS
                       # 换目标端点，一律判变更走审批
                       "_PROXY", "_CA_BUNDLE", "_CA_CERT", "_CA_PATH",
                       "_CA_FILE", "_CERT_FILE", "_CERT_DIR",
                       "_KEY_FILE", "_ADDRESS", "_ADDR", "_ENDPOINT",
                       "_HOST", "_URL", "_SERVER")):
        return True
    if "_MODULE_" in upper or upper.startswith("UCX_") and \
            upper.endswith(("_DIR", "_PATH")):
        return True
    if name.endswith(("_path", "_dir", "_file")):
        return True
    if upper.endswith("_TRACE") or "_TRACE_" in upper:
        return True
    return False


def _unknown_long_token(rest, allowed) -> str | None:
    """首个不在精确白名单内的长选项 token。

    GNU getopt_long 接受唯一前缀缩写（sed --in-p、journalctl --rot、
    git config --edi 都会被工具展开执行），故特殊动词的长选项只认
    精确全名：缩写与未知长选项一律判变更走审批，不逐个堵写选项。"""
    for token in rest:
        if token.startswith("--") and len(token) > 2:
            if _long_name(token) not in allowed:
                return token
    return None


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
    # 函数名长度有界：无界 \w+ 在超长单词上二次方回溯（40k 字符
    # 17 秒），有界后线性扫描
    if re.search(r"(?<![\w])([A-Za-z_][\w]{0,31})\s*\(\)\s*\{\s*"
                 r"\1\s*\|\s*\1\s*&", masked) \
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
    if verb in ("shred", "blkdiscard", "mkswap", "mke2fs") and any(
            _is_bare_device(t) for t in rest):
        return "擦除/格式化裸块设备"
    if verb == "badblocks" and any(
            t.startswith("-") and "w" in t[1:] and not t.startswith("--")
            for t in rest) and any(_is_bare_device(t) for t in rest):
        return "badblocks 破坏性写测试裸块设备"
    if verb == "dd":
        if any(t.startswith("of=") and _is_bare_device(t[3:])
               for t in rest):
            return "dd 直写裸块设备"
        return None
    if verb in ("cp", "mv", "install", "rsync", "tee"):
        # 拷贝/tee 的目标是裸块设备即直写设备（cp img /dev/dm-0、
        # tee /dev/disk/by-id/…）；tee 的每个位置参数都是写目标，
        # 其余动词看最后一个位置参数
        positionals = [t for t in rest if not t.startswith("-")]
        targets = positionals if verb == "tee" else positionals[-1:]
        if any(_is_bare_device(t) for t in targets):
            return "直写裸块设备"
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
    if verb == "shred":
        return "shred 不可逆擦除文件"
    if verb == "dd" and any(
            t.startswith("of=") and t[3:] not in (
                "/dev/null", "/dev/stdout", "/dev/stderr", "-")
            for t in rest):
        return "dd 直写文件/设备"
    if verb in ("fdisk", "sfdisk", "cfdisk", "sgdisk", "parted",
                "hdparm", "nvme", "smartctl") and any(
            _is_bare_device(t) for t in rest):
        return "分区/磁盘工具操作裸块设备"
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
    if _unknown_long_token(rest, {"family", "flush", "help", "version"}):
        return _change("high", "route 未识别/缩写长选项，保守按变更")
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
    if _unknown_long_token(rest, {"delete", "set", "file", "verbose",
                                  "numeric", "hw-type", "protocol",
                                  "device", "help", "version"}):
        return _change("high", "arp 未识别/缩写长选项，保守按变更")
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
    # -K/--kill 杀连接；-D/--diag 把诊断写文件；-N/--netns 换目标
    # 命名空间；-k 小写是查询别误判。长选项只认精确全名，缩写
    # （--ki/--dia=）与未知一律变更。
    if _unknown_long_token(rest, {
            "kill", "diag", "netns", "tcp", "udp", "dccp", "sctp",
            "raw", "unix", "packet", "vsock", "xdp", "tipc", "listening",
            "all", "numeric", "resolve", "processes", "extended",
            "memory", "info", "options", "summary", "ipv4", "ipv6",
            "family", "query", "filter", "no-header", "header",
            "context", "bpf", "events", "help", "version"}):
        return _change("high", "ss 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(rest, short_arg_taking=set("fAFN"))
    if "K" in chars or _has_long(rest, {"kill"}):
        return _change("high", "ss -K 强制关闭连接")
    if "D" in chars or _has_long(rest, {"diag"}):
        return _change("medium", "ss 诊断输出写文件")
    if "N" in chars or _has_long(rest, {"netns"}):
        return _change("medium", "ss 切换目标命名空间，保守按变更")
    if "F" in chars or _has_long(rest, {"filter", "bpf"}):
        return _change("medium", "ss -F/--filter 读过滤文件或 "
                                 "--bpf 加载 BPF，保守按变更")
    return _readonly("ss 查询")


def _classify_dmesg(rest):
    if _unknown_long_token(rest, {
            "clear", "read-clear", "console-off", "console-on",
            "console-level", "human", "follow", "follow-new", "decode",
            "color", "ctime", "reltime", "notime", "time-format",
            "since", "until", "level", "facility", "kernel",
            "userspace", "buffer-size", "raw", "file", "syslog",
            "json", "nopager", "show-delta", "delta", "force-prefix",
            "noescape", "help", "version"}):
        return _change("medium", "dmesg 未识别/缩写长选项，保守按变更")
    # -f follow 不带值：-fc 簇里的 c 是清除，不能当 -f 的值吞掉
    _, _, chars = _split_args(rest, short_arg_taking=set("lsFn"))
    if chars & set("cCDEn") or _has_long(
            rest, {"clear", "read-clear", "console-off", "console-on",
                   "console-level"}):
        return _change("medium", "dmesg 清除日志/改控制台设置")
    if "F" in chars or _has_long(rest, {"file"}):
        return _change("medium", "dmesg -F 读任意日志文件，保守按变更")
    return _readonly("dmesg 查看")


def _classify_journalctl(rest):
    if _unknown_long_token(rest, {
            "vacuum-size", "vacuum-time", "vacuum-files", "rotate",
            "flush", "sync", "setup-keys", "update-catalog",
            "relinquish-var", "force", "since", "until", "cursor",
            "after-cursor", "show-cursor", "lines", "reverse",
            "follow", "no-tail", "pager-end", "output", "file",
            "directory", "root", "image", "machine", "namespace",
            "unit", "user-unit", "identifier", "priority", "facility",
            "grep", "case-sensitive", "boot", "list-boots",
            "list-fields", "field", "catalog", "no-catalog", "no-pager",
            "no-hostname", "no-full", "full", "all", "quiet", "merge",
            "system", "user", "disk-usage", "verify", "interval",
            "output-fields", "exclude-identifier", "dmesg", "kernel",
            "invocation", "list-namespaces", "help", "version"}):
        return _change("medium",
                       "journalctl 未识别/缩写长选项，保守按变更")
    for token in rest:
        if token.startswith("--"):
            name = _long_name(token)
            if name.startswith("vacuum") or name in (
                    "rotate", "flush", "sync", "setup-keys",
                    "update-catalog", "relinquish-var"):
                return _change("medium", "journalctl 日志维护写操作")
            if name in ("machine", "root", "image", "file",
                        "directory", "namespace"):
                return _change("medium",
                               "journalctl 切换目标机器/根目录/日志源，"
                               "保守按变更")
        elif token.startswith("-") and token != "-" and \
                not token.startswith("--"):
            # -M machine 目标切换（簇内 M 带值，其后是值不是旗标）
            for ch in token[1:]:
                if ch == "M":
                    return _change("medium",
                                   "journalctl 切换目标机器，保守按变更")
                if ch in "ungptFoDSUMD":
                    break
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
    if _unknown_long_token(rest, write_longs | {
            "help", "version", "list-gpus", "query-gpu",
            "query-compute-apps", "query-accounted-apps",
            "query-retired-pages", "query-supported-clocks", "query",
            "display", "id", "loop", "loop-ms", "format", "unit",
            "verbose", "quiet", "dmon", "pmon", "stats", "conmon",
            "topo", "nvlink", "query-gpu-power", "query-gpu-clocks",
            "query-gpu-temperature", "query-gpu-utilization",
            "query-gpu-memory", "query-gpu-ecc", "query-gpu-pcie",
            "query-gpu-performance", "query-gpu-encoder",
            "query-gpu-decoder", "query-gpu-accounting",
            "query-gpu-inforom", "query-gpu-voltages",
            "query-gpu-fbc", "query-gpu-gom", "query-gpu-mig",
            "query-gpu-remapped-rows", "query-gpu-c2c"}):
        return _change("high",
                       "nvidia-smi 未识别/缩写长选项，保守按变更")
    if _has_long(rest, {"loop", "loop-ms"}) or any(
            re.fullmatch(r"-l(ms)?\d*", t) for t in rest):
        return _change("medium", "nvidia-smi -l/--loop 持续刷新不退出，"
                                 "保守按变更走审批")
    i = 0
    in_subcommand = False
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
            # 写短选项粘连值解析：-f/tmp/out、-ac1200,1000、
            # -pm1、-pl300、-lgc1000 等与分开写同级判定。
            # 最长写短名优先（-aac/-acp 先于 -ac、-caa 先于 -c），
            # 粘连剩余须为值形态（数字/逗号/路径/等号起）。
            for w in sorted(write_shorts, key=len, reverse=True):
                if in_subcommand and w == "-c":
                    continue  # dmon/pmon -c 是采样次数，非 compute-mode
                if base == w:
                    return _change("high", "nvidia-smi 修改 GPU 设置")
                if base.startswith(w) and len(base) > len(w) and \
                        (base[len(w)].isdigit()
                         or base[len(w)] in ",./="):
                    return _change("high", "nvidia-smi 修改 GPU 设置")
            # 子命令查询选项带值：dmon/pmon -s <选择器>、-d <延迟>、
            # -c <次数>（全局 -c 是 compute-mode 写选项，子命令内
            # -c 是采样次数，上方已按上下文区分）、
            # topo -m、nvlink -s/-g 等不误判
            if in_subcommand and base in ("-s", "-d", "-i", "-g",
                                          "-o", "-t", "-c"):
                i += 2 if token == base else 1
                continue
            # -i/-d/-l 等带值查询选项吞掉下一个 token（-q -d MEMORY）
            i += 2 if base in ("-i", "-d", "-l", "-g", "-u") \
                and token == base else 1
            continue
        if token in query_subs:
            in_subcommand = True
            i += 1
            continue
        if in_subcommand:
            # 子命令参数值（dmon -s p 的 p 已由带值选项吞掉；
            # topo/nvlink 的位置参数）不误判
            i += 1
            continue
        return _change("high", "nvidia-smi 未识别参数，保守按变更")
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
        if token in ("-h", "--help", "-v", "--version"):
            i += 1
            continue
        if token == "--interface" or token.startswith("--interface="):
            i += 1 if "=" in token else 2
            continue
        return _change("high", "mlnx_qos 修改 RoCE QoS/PFC 参数")
    return _readonly("mlnx_qos 查询")


def _classify_rdma(rest):
    if _unknown_long_token(rest, {"netns", "json", "pretty", "help",
                                  "version", "verbose", "stats"}):
        return _change("high", "rdma 未识别/缩写长选项，保守按变更")
    positionals = []
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("-N", "--netns") or \
                token.startswith(("--netns=", "-N")) and token != "-N":
            return _change("high", "rdma 切换目标命名空间，保守按变更")
        if token.startswith("-") and token != "-":
            if token.startswith("--") or all(
                    ch in "jphVv" for ch in token[1:]):
                i += 1
                continue
            return _change("high", "rdma 未识别选项，保守按变更")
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
            if name in (
                    "show-eee", "show-pause", "show-features",
                    "show-offload", "show-coalesce", "show-ring",
                    "show-channels", "show-nfc", "show-fec",
                    "show-priv-flags", "show-phy-tunable",
                    "show-tunable", "show-module-eeprom",
                    "show-time-stamping", "driver", "statistics",
                    "register-dump", "eeprom-dump",
                    "dump-module-eeprom", "json", "help", "version"):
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
    if _unknown_long_token(rest, {
            "load", "system", "write", "file", "all", "binary",
            "deprecated", "ignore", "names", "values", "pattern",
            "quiet", "help", "version"}):
        return _change("high", "sysctl 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(rest, short_arg_taking={"r"})
    if chars & set("pwf") or _has_long(
            rest, {"load", "write", "system", "file"}):
        return _change("high", "sysctl 加载/修改内核参数")
    for token in rest:
        if not token.startswith("-") and "=" in token:
            return _change("high", "sysctl 修改内核参数")
    return _readonly("sysctl 查询")


# ip 对象/动作缩写归一（iproute2 唯一前缀匹配；动作宇宙按对象
# 划分，单字母按该对象内唯一性判定，如 ip addr a=add、
# ip link s 在 set/show 间歧义按变更、ip addr s=show）。
# 未知动作绝不回落隐式 show：attach/update/repl/chan/dele/flus
# 等不在只读白名单（含缩写展开）一律变更；隐式 show 只认已知
# 选择器关键词或带数字/点/冒号/斜杠的选择器值（接口名/IP/前缀）。
_IP_OBJECTS = {
    "address", "addrlabel", "l2tp", "link", "maddress", "monitor",
    "mroute", "mrule", "neighbour", "neighbor", "netconf", "netns",
    "nexthop", "ntable", "route", "rule", "tcp_metrics", "token",
    "tunnel", "tuntap", "vrf", "xfrm", "fou", "ila", "macsec",
    "ioam", "stats", "mdb", "netns",
}
_IP_OBJECT_ALIASES = {"a": "address", "ad": "address", "add": "address",
                      "addr": "address", "l": "link", "r": "route",
                      "n": "neighbour", "neigh": "neighbour",
                      "maddr": "maddress", "nh": "nexthop",
                      "tcpm": "tcp_metrics"}
_IP_READONLY_ACTIONS = {"show", "list", "get", "count", "identify",
                        "pids", "monitor", "help", "save", "xstats"}
_IP_OBJECT_ACTIONS = {
    "address": {"show", "add", "delete", "flush", "save", "restore"},
    "addrlabel": {"show", "list", "add", "delete", "flush"},
    "link": {"show", "add", "delete", "set", "change", "property",
             "xstats"},
    "route": {"show", "list", "get", "add", "delete", "change",
              "replace", "append", "prepend", "flush", "save",
              "restore"},
    "rule": {"show", "list", "add", "delete", "flush", "save",
             "restore"},
    "neighbour": {"show", "list", "get", "add", "delete", "change",
                  "replace", "flush"},
    "neighbor": {"show", "list", "get", "add", "delete", "change",
                 "replace", "flush"},
    "netns": {"list", "show", "add", "delete", "attach", "exec",
              "set", "identify", "pids", "monitor"},
    "tunnel": {"show", "list", "add", "change", "delete", "prl"},
    "tuntap": {"show", "list", "add", "delete", "change"},
    "vrf": {"show", "list", "exec", "identify"},
    "nexthop": {"show", "list", "get", "add", "change", "delete",
                "replace", "flush"},
    "maddress": {"show", "list", "add", "delete", "change"},
    "mroute": {"show", "list", "flush", "change"},
    "mrule": {"show", "list", "add", "delete", "flush"},
    "netconf": {"show", "list"},
    "ntable": {"show", "list", "change"},
    "token": {"show", "list", "get", "set", "delete", "flush"},
    "fou": {"show", "list", "add", "delete", "change"},
    "ila": {"show", "list", "add", "delete", "change"},
    "macsec": {"show", "add", "delete", "set", "change"},
    "stats": {"show", "list", "set"},
    "mdb": {"show", "add", "delete", "change"},
    "tcp_metrics": {"show", "list", "flush", "delete"},
    "l2tp": {"show", "add", "delete", "change"},
    "ioam": {"show", "list", "add", "delete", "change"},
    "xfrm": {"show", "list", "get", "count", "add", "update",
             "delete", "deleteall", "flush", "allocspi", "monitor"},
    "monitor": {"show", "list"},
}
_IP_SELECTOR_KEYWORDS = {
    "dev", "scope", "label", "table", "via", "src", "dst", "proto",
    "type", "metric", "realm", "tos", "dsfield", "cache", "cloned",
    "exact", "match", "root", "to", "from", "priority", "fwmark",
    "iif", "oif", "uidrange", "ipproto", "sport", "dport", "tun_id",
    "goto", "suppress_prefixlength", "suppress_ifgroup", "realms",
    "protocol", "nud", "proxy", "group", "master", "up", "down",
    "dynamic", "permanent", "tentative", "deprecated", "dadfailed",
    "temporary", "mngtmpaddr", "nodad", "home", "secondary",
    "primary", "all", "default", "local", "broadcast", "multicast",
    "anycast", "unicast", "throw", "unreachable", "prohibit",
    "blackhole", "id", "vrf", "nhid", "encap", "mode", "level",
    "spi", "reqid", "mark", "if_id", "name", "pid", "file", "on",
    "off", "altname", "address", "peer", "mtu", "state", "kind",
    "parent", "lo", "global", "host", "link", "nowhere", "reachable",
    "stale", "delay", "probe", "failed", "incomplete", "noarp",
    "permanent", "none", "main", "unspec", "kernel", "boot",
    "static", "ra", "dhcp", "zebra", "bird", "babel", "bgp", "ospf",
    "rip", "isis", "eigrp", "nhrp", "mrt", "keepalived", "openr",
}
_IP_GLOBAL_LONGS = {
    "brief", "json", "pretty", "stats", "statistics", "details",
    "oneline", "resolve", "timestamp", "all", "color", "human",
    "human-readable", "iec", "force", "family", "loops", "rcvbuf",
    "version", "help", "batch", "netns",
}


def _ip_action_verdict(obj: str, token: str):
    """动作词判定：True 只读 / False 变更 / None 不是动作词。"""
    actions = _IP_OBJECT_ACTIONS.get(
        obj, {"show", "list", "get", "add", "delete", "set", "change",
              "replace", "flush", "exec", "create", "destroy",
              "modify", "update", "attach"})
    if token in actions:
        return token in _IP_READONLY_ACTIONS
    if not token.isalpha():
        return None
    candidates = [a for a in actions if a.startswith(token)]
    if not candidates:
        return None
    # 缩写候选全只读才只读；含变更候选（含歧义）一律变更
    return all(a in _IP_READONLY_ACTIONS for a in candidates)


def _classify_ip(rest):
    i = 0
    # 全局选项：-b/--batch 批量执行、-n/--netns 换目标命名空间判
    # 变更；长选项只认精确全名（--bat/--netn 缩写不放行）；
    # 未知全局选项保守按变更
    while i < len(rest):
        token = rest[i]
        if not token.startswith("-") or token == "-":
            break
        name = token.lstrip("-").split("=", 1)[0]
        if name in ("b", "batch"):
            return _change("high", "ip -b 批量执行文件内命令")
        if name in ("n", "netns"):
            return _change("high", "ip 切换目标命名空间，保守按变更")
        if token.startswith("--"):
            if name not in _IP_GLOBAL_LONGS:
                return _change("high",
                               "ip 未识别/缩写长选项，保守按变更")
            if name in ("family", "loops", "rcvbuf") and "=" not in token:
                i += 2
            else:
                i += 1
            continue
        # 单横线：长名（-brief/-json/-family）或短簇（-br/-j/-s/-4）
        if name in _IP_GLOBAL_LONGS:
            if name in ("family", "loops", "rcvbuf"):
                i += 2
            else:
                i += 1
            continue
        if name in ("V", "version", "h", "help") and i == len(rest) - 1:
            return _readonly("ip 版本/帮助查询")
        if name == "rc":  # -rc rcvbuf
            i += 2
            continue
        cluster = token[1:].split("=", 1)[0]
        if cluster and all(ch in "brjpsdot aHiec460hV".replace(" ", "")
                           for ch in cluster):
            i += 1
            continue
        if cluster and cluster[-1] in "fl" and all(
                ch in "brjpsdotaHiec460hVfl" for ch in cluster):
            i += 2  # -f family / -l loops 带值
            continue
        return _change("high", "ip 未识别全局选项，保守按变更")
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
    tail = rest[i + 1:]
    if _unknown_long_token(tail, _IP_GLOBAL_LONGS):
        return _change("high", "ip 未识别/缩写长选项，保守按变更")
    if obj == "monitor":
        return _change("medium", "ip monitor 持续监听不退出，"
                                 "保守按变更走审批（或 timeout 限时）")
    positionals = [t for t in tail if not t.startswith("-")]
    if not positionals:
        return _readonly("ip 网络状态查询")
    # 子对象后才是动作：xfrm state/policy、l2tp tunnel/session、
    # ioam namespace
    action_index = 0
    if obj == "xfrm" and positionals[0] in ("state", "policy"):
        action_index = 1
    elif obj == "l2tp" and positionals[0] in ("tunnel", "session"):
        action_index = 1
    elif obj == "ioam" and positionals[0] == "namespace":
        action_index = 1
    elif obj == "xfrm" and positionals[0] == "monitor":
        return _change("medium", "ip xfrm monitor 持续监听不退出，"
                                 "保守按变更走审批")
    if action_index >= len(positionals):
        return _readonly("ip 网络状态查询")
    action = positionals[action_index]
    verdict = _ip_action_verdict(obj, action)
    if verdict is True:
        return _readonly("ip 网络状态查询")
    if verdict is False:
        return _change("high", "ip 修改网络配置")
    # 不是已知动作：只认隐式 show 的选择器形态，其余未知动作
    # （attach/update/未知词）一律变更，不回落隐式 show
    if action in _IP_SELECTOR_KEYWORDS or re.search(r"[0-9.:/]", action):
        # 选择器后出现变更动作词的写法保守判变更
        for later in positionals[action_index + 1:]:
            if _ip_action_verdict(obj, later) is False and later in (
                    "set", "add", "delete", "flush", "exec", "update",
                    "attach", "change", "replace"):
                return _change("high", "ip 修改网络配置")
        return _readonly("ip 网络状态查询")
    return _change("high",
                   f"ip {obj} 未识别动作 {action}，保守按变更走审批")


def _classify_find(rest):
    write_actions = {"-fprint", "-fprint0", "-fprintf", "-fls"}
    exec_actions = {"-delete", "-exec", "-execdir", "-ok", "-okdir"}
    for token in rest:
        if token in exec_actions:
            return _change("high", "find 批量删除/执行命令")
        if token in write_actions:
            return _change("medium", "find 输出写文件")
        if token == "-files0-from":
            return _change("medium", "find -files0-from 读文件清单，"
                                     "保守按变更")
        if token.startswith("--") and token not in ("--help",
                                                    "--version"):
            return _change("medium",
                           "find 未识别长选项，保守按变更")
        # 写谓词缩写/近似形态（-del/-exe/-fprin）保守按变更，
        # 正常谓词（-name/-type/-mtime/-print）不受影响
        if token.startswith("-") and len(token) >= 4 and any(
                action.startswith(token)
                for action in exec_actions | write_actions):
            return _change("high", "find 写谓词缩写形态，保守按变更")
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
        if cmd in "rR":
            # r/R 把文件内容读进输出：文件名过敏感检查
            start = i
            while i < n and script[i] not in ";\n":
                i += 1
            filename = script[start:i].strip()
            if filename and _sensitive_path(filename, verb="cat"):
                return f"sed {cmd} 读取敏感文件 {filename}"
            continue
        if cmd in "aic":
            # 文本占到行尾或分号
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
            if name not in ("expression", "file", "line-length",
                            "null-data", "quiet", "silent",
                            "regexp-extended", "extended-regexp",
                            "separate", "unbuffered", "help", "version",
                            "debug", "posix", "sandbox",
                            "follow-symlinks", "binary"):
                return _change("medium",
                               "sed 未识别/缩写长选项，保守按变更")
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
            if name == "line-length" and "=" not in token:
                i += 2
                continue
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
            if ch not in "nErsuzb":
                return _change("medium",
                               f"sed 未识别选项 -{ch}，保守按变更")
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
    if re.search(r"@(load|include)\b", masked):
        return "awk @load/@include 加载扩展/脚本文件"
    if re.search(r"\bsystem\s*\(", masked):
        return "awk system() 执行命令"
    # 间接函数调用 @f(...)：函数名来自变量（f="system"; @f("id")）
    # 可指向 system/getline 等任意内建，一律判变更
    if re.search(r"@[A-Za-z_]\w*\s*\(", masked):
        return "awk 间接函数调用 @f() 可指向 system 等内建"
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
            if name in ("file", "include", "load", "exec", "profile",
                        "pretty-print", "dump-variables", "debug"):
                return _change("medium",
                               "awk 脚本/扩展文件或写文件选项，保守按变更")
            if name not in ("source", "assign", "field-separator",
                            "lint", "lint-old", "non-decimal-data",
                            "optimize", "posix", "traditional",
                            "version", "help", "copyright",
                            "interval-regexps", "use-lc-numeric",
                            "sandbox", "characters-as-bytes", "csv",
                            "bignum", "gen-pot", "source-list"):
                return _change("medium",
                               "awk 未识别/缩写长选项，保守按变更")
            if name == "source":
                if "=" in token:
                    programs.append(token.split("=", 1)[1])
                    i += 1
                else:
                    programs.append(rest[i + 1] if i + 1 < len(rest)
                                    else "")
                    i += 2
                continue
            # --lint 值可选（仅 --lint=fatal 形态），绝不吞下一个
            # token（曾吞 -f 脚本文件选项）；assign/field-separator
            # 必带值才跳过值 token
            i += 2 if ("=" not in token and name in (
                "assign", "field-separator")) else 1
            continue
        consumed_next = False
        for pos, ch in enumerate(token[1:]):
            if ch in "filEdDopg":
                return _change("medium",
                               "awk 脚本/扩展文件或写文件选项，保守按变更")
            if ch == "W":
                # -W version/help 只读，其余 -W exec/load/profile 等
                # 是长选项别名通道，一律保守按变更
                value = token[1:][pos + 1:] or (
                    rest[i + 1] if i + 1 < len(rest) else "")
                if value.split("=", 1)[0] in ("version", "help",
                                              "copyright"):
                    consumed_next = pos == len(token[1:]) - 1
                    break
                return _change("medium",
                               "awk -W 选项可注入执行/写文件，保守按变更")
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
            if ch == "L":
                # -L lint 可带可选值（-L[=fatal]），簇内剩余是值
                break
            if ch not in "bcChMnNOrStV":
                return _change("medium",
                               f"awk 未识别选项 -{ch}，保守按变更")
        i += 2 if consumed_next else 1
    for program in programs:
        reason = _awk_program_write(program)
        if reason:
            return _change("medium", reason)
    return _readonly("awk 只读处理")


def _classify_sort(rest):
    if _unknown_long_token(rest, {
            "output", "compress-program", "temporary-directory",
            "files0-from", "parallel", "buffer-size", "key",
            "field-separator", "month-sort", "check", "check-silent",
            "debug", "merge", "stable", "unique", "reverse",
            "numeric-sort", "human-numeric-sort", "general-numeric-sort",
            "version-sort", "random-sort", "random-source",
            "ignore-leading-blanks", "dictionary-order", "ignore-case",
            "ignore-nonprinting", "traditional", "zero-terminated",
            "sort", "classify", "help", "version"}):
        return _change("medium", "sort 未识别/缩写长选项，保守按变更")
    if _has_long(rest, {"output", "compress-program",
                        "temporary-directory", "files0-from",
                        "random-source"}):
        return _change("medium", "sort 输出写文件/执行压缩程序/"
                                 "读文件清单")
    _, _, chars = _split_args(rest, short_arg_taking=set("ktST"))
    if "o" in chars:
        return _change("medium", "sort -o 输出写文件")
    return _readonly("sort 只读排序")


def _classify_uniq(rest):
    if _unknown_long_token(rest, {
            "count", "repeated", "unique", "all-repeated", "group",
            "skip-fields", "skip-chars", "check-chars", "ignore-case",
            "zero-terminated", "help", "version"}):
        return _change("medium", "uniq 未识别/缩写长选项，保守按变更")
    positionals, _, _ = _split_args(
        rest, short_arg_taking=set("fsw"),
        long_arg_taking={"skip-fields", "skip-chars", "check-chars"})
    if len(positionals) > 1 and positionals[1] != "-":
        return _change("medium", "uniq 第二位置参数为输出文件")
    return _readonly("uniq 只读去重")


def _classify_sar(rest):
    if _unknown_long_token(rest, {"help", "version"}):
        return _change("medium", "sar 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(rest, short_arg_taking=set("fPIn"))
    if "o" in chars:
        return _change("medium", "sar -o 采样数据写文件")
    return _readonly("sar 查询")


def _decode_ip_host(host: str):
    """把整数/十六进制/八进制/分段 IP 形态解码为 IPv4 字符串。

    curl/wget 与 libc 解析器接受 2852039166、0xA9FEA9FE、
    0251.0376.0251.0376 等形态指向 169.254.169.254，元数据
    地址判定必须先解码，不能只认点分十进制。"""
    text = (host or "").strip().strip("[]").lower()
    if not text:
        return None
    def parse_part(part):
        try:
            if part.startswith("0x"):
                return int(part, 16)
            if len(part) > 1 and part.startswith("0") and part.isdigit():
                return int(part, 8)
            if part.isdigit():
                return int(part, 10)
        except ValueError:
            return None
        return None
    parts = text.split(".")
    if len(parts) == 1:
        value = parse_part(parts[0])
        if value is None or value > 0xFFFFFFFF:
            return None
        return ".".join(str((value >> shift) & 0xFF)
                        for shift in (24, 16, 8, 0))
    if len(parts) <= 4:
        values = [parse_part(part) for part in parts]
        if any(v is None for v in values):
            return None
        if any(v > 255 for v in values[:-1]):
            return None
        last_bits = 8 * (4 - (len(values) - 1))
        if values[-1] >= (1 << last_bits):
            return None
        octets = values[:-1]
        last = values[-1]
        for shift in range(last_bits - 8, -1, -8):
            octets.append((last >> shift) & 0xFF)
        return ".".join(str(v) for v in octets)
    return None


# 各通道（主机 curl/wget、事务 http_check、cluster 推理服务）
# 共用同一元数据集合与归一，单一事实源在此处。
_METADATA_HOSTS = {"169.254.169.254", "100.100.100.200",
                   "metadata.google", "metadata.google.internal",
                   "metadata.goog", "metadata", "instance-data",
                   "fd00:ec2::254"}
_METADATA_IPS = {"169.254.169.254", "100.100.100.200",
                 "fd00:ec2::254"}


def is_metadata_host(hostname) -> bool:
    """云元数据目标判定：短名/全名、整数/十六进制/八进制 IPv4、
    IPv6 展开式与 v4 映射形态（::ffff:169.254.169.254、
    ::ffff:a9fe:a9fe、0:0:0:0:0:ffff:a9fe:a9fe）统一归一后
    比对同一集合，各通道不得各维护一份。"""
    host = str(hostname or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return False
    host = host.split("%", 1)[0]  # IPv6 zone id 不改变目标
    if host in _METADATA_HOSTS:
        return True
    decoded = _decode_ip_host(host)
    if decoded in _METADATA_IPS:
        return True
    try:
        ip = ipaddress.ip_address(decoded or host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return str(mapped) in _METADATA_IPS
        # IPv4 兼容形态 ::a9fe:a9fe（前 96 位为零）同样解出内嵌 v4
        if int(ip) >> 32 == 0 and int(ip) > 1:
            embedded = str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
            return embedded in _METADATA_IPS
    return str(ip) in _METADATA_IPS


def _url_issue(url: str):
    """curl/wget URL 语义：非 http(s) 协议、元数据地址、glob
    放大判变更。无协议的 host:port/path 按 http 放行（本地
    健康检查 curl -s 127.0.0.1:8000/v1/models 保持只读）。"""
    text = url.strip()
    if re.search(r"\[\d+\s*-\s*\d+\]|\[[a-zA-Z]-[a-zA-Z]\]|"
                 r"\{[^}]*,[^}]*\}", text):
        return "URL glob 展开放大请求数"
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)", text)
    if m:
        scheme, authority = m.group(1).lower(), m.group(2)
        if scheme not in ("http", "https"):
            return f"非 HTTP 协议 {scheme}://（本地文件/其它协议）"
    else:
        authority = re.split(r"[/?#]", text, maxsplit=1)[0]
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        host = host.split(":", 1)[0]
    host = host.lower()
    if is_metadata_host(host):
        return "指向云元数据地址"
    return None


def _classify_curl(rest):
    """curl 逐参数语义分类。

    只读面只剩普通 HTTP(S) GET/HEAD 健康检查：写文件/写请求、
    目标切换（proxy/resolve/connect-to/interface/dns/unix
    socket）、信任根（cacert/capath/cert/key/engine/降级 TLS）、
    凭据（user/cookie/netrc/oauth/krb/negotiate/ntlm/delegation）、
    重定向跟随（-L 可跳内网/元数据）、-k 跳过校验、变量展开
    读文件/环境（--variable/--expand-*）、-w @file、URL glob
    与 --parallel 放大、非 HTTP 协议、元数据地址（含整数形态）
    一律判变更。选项带值表逐项核对：--tlsv1.2 等无值旗标、
    可选值选项不得吞掉下一个 token（曾吞 -o 写文件选项）。"""
    write_longs = {
        "output", "output-dir", "remote-name", "remote-name-all",
        "json", "upload-file", "config", "libcurl", "trace",
        "body-data", "body-file", "post-data", "post-file",
        "trace-ascii", "dump-header", "cookie-jar", "quote",
        "mail-from", "mail-rcpt", "ftp-create-dirs", "create-dirs",
        "etag-save", "alt-svc", "hsts", "variable", "expand-header",
        "expand-json", "expand-output", "expand-url",
        "expand-variable", "next", "parallel", "parallel-immediate",
        "parallel-max", "remote-header-name", "create-file-mode",
    }
    # 目标切换/信任根/凭据语义长选项
    semantic_longs = {
        "proxy", "preproxy", "https-proxy", "resolve", "connect-to",
        "interface", "dns-servers", "dns-interface", "dns-ipv4-addr",
        "dns-ipv6-addr", "unix-socket", "abstract-unix-socket",
        "location", "location-trusted", "insecure", "proxy-insecure",
        "doh-insecure", "doh-url", "cacert", "capath", "cert", "key",
        "engine", "krb", "delegation", "negotiate", "ntlm", "ntlm-wb",
        "anyauth", "user", "cookie", "netrc", "netrc-file",
        "netrc-optional", "oauth2-bearer", "aws-sigv4", "proxy-user",
        "proxy-header", "cert-type", "key-type", "pass",
        "pinnedpubkey", "ciphers", "tls13-ciphers", "curves",
        "signature-hashes", "tlsauthtype", "tlsv1.0", "tlsv1.1",
        "ssl", "ssl-reqd", "time-cond", "local-port", "ech",
        "service-name", "login-options", "mail-auth",
        "socks5", "socks5-hostname", "socks5-basic", "socks5-gssapi",
        "proxy-cacert", "proxy-cert", "proxy-key", "noproxy",
        "haproxy-protocol", "proto", "proto-redir", "proto-default",
    }
    # 必带值长选项（无值旗标 tlsv1.2/remote-name/create-dirs 等
    # 与可选值选项不在此列，绝不跳过下一个 token）
    arg_longs = {
        "header", "user-agent", "user", "referer", "cookie", "proxy",
        "interface", "resolve", "connect-to", "max-time",
        "connect-timeout", "retry", "write-out", "range", "time-cond",
        "cacert", "cert", "key", "request", "method", "url",
        "limit-rate", "speed-limit", "speed-time", "form", "data",
        "capath", "proxy-user", "proxy-header", "local-port",
        "keepalive-time", "expect100-timeout", "max-redirs",
        "retry-delay", "retry-max-time", "dns-servers",
        "unix-socket", "abstract-unix-socket", "tls-max",
        "ciphers", "tls13-ciphers", "pinnedpubkey", "cert-type",
        "key-type", "pass", "engine", "oauth2-bearer", "aws-sigv4",
        "noproxy", "socks5", "socks5-hostname", "preproxy",
        "proxy-cacert", "proxy-cert", "proxy-key", "service-name",
        "delegation", "krb", "login-options", "mail-auth",
        "ftp-port", "ftp-account", "ftp-alternative-to-user",
        "ftp-method", "ftp-ssl-ccc-mode", "tftp-blksize",
        "happy-eyeballs-timeout-ms", "max-filesize",
        "upload-file", "data-binary", "data-raw", "data-urlencode",
        "data-ascii", "form-string", "json", "quote", "config",
        "libcurl", "trace", "trace-ascii", "dump-header",
        "cookie-jar", "output", "output-dir", "etag-save",
        "alt-svc", "hsts", "mail-from", "mail-rcpt", "body-data",
        "body-file", "post-data", "post-file", "variable",
        "expand-header", "expand-json", "expand-output",
        "expand-url", "expand-variable", "url-query",
        "request-target", "proto", "proto-redir", "proto-default",
        "curves", "signature-hashes", "tlsauthtype", "ech",
        "trace-config", "create-file-mode", "dns-interface",
        "dns-ipv4-addr", "dns-ipv6-addr", "tcp-keepcnt",
        "tcp-keepidle", "tcp-keepintvl", "https-proxy",
        "socks5-gssapi-service", "parallel-max", "netrc-file",
        "doh-url", "proxy-tls-max", "tls-max", "cert-status",
        "retry-after", "ip-tos", "interface",
    }
    flag_longs = {
        "silent", "show-error", "fail", "fail-with-body",
        "fail-early", "include", "head", "verbose", "http1.0",
        "http1.1", "http2", "http2-prior-knowledge", "http3",
        "http3-only", "compressed", "compressed-ssh", "ipv4",
        "ipv6", "no-buffer", "progress-bar", "progress-meter",
        "remote-time", "globoff", "path-as-is", "raw", "basic",
        "digest", "proxy-anyauth", "proxy-basic", "proxy-digest",
        "proxy-negotiate", "proxy-ntlm", "tcp-nodelay",
        "tcp-fastopen", "no-keepalive", "retry-all-errors",
        "retry-connrefused", "disable", "disable-eprt",
        "disable-epsv", "eprt", "epsv", "ftp-pasv",
        "ftp-skip-pasv-ip", "ftp-ssl", "ftp-ssl-control",
        "ftp-ssl-reqd", "crlf", "use-ascii", "append", "list-only",
        "no-clobber", "clobber", "junk-session-cookies", "post301",
        "post302", "post303", "cert-status", "false-start",
        "no-alpn", "no-npn", "tls-earlydata", "doh-cert-status",
        "help", "version", "manual", "trace-time", "trace-ids",
        "styled-output", "no-progress-meter", "no-styled-output",
        "get", "suppress-connect-headers", "proxy-http2",
        "socks5-gssapi-nec", "buffer", "form-escape", "tlsv1",
        "tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3", "proxy-tlsv1",
        "tftp-no-options", "remote-name", "remote-name-all",
        "create-dirs", "ftp-create-dirs", "location",
        "location-trusted", "insecure", "proxy-insecure",
        "doh-insecure", "negotiate", "ntlm", "ntlm-wb", "anyauth",
        "netrc", "netrc-optional", "ssl", "ssl-reqd", "next",
        "parallel", "parallel-immediate", "remote-header-name",
        "haproxy-protocol",
    }
    if _unknown_long_token(rest, arg_longs | write_longs
                           | semantic_longs | flag_longs):
        return _change("medium", "curl 未识别/缩写长选项，保守按变更")
    globoff = any(t in ("-g", "--globoff") or
                  (t.startswith("-") and not t.startswith("--")
                   and "g" in t[1:]) for t in rest)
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
            if name == "write-out" and value.startswith("@"):
                return _change("medium", "curl -w @file 读本地文件")
            if name == "header" and value.startswith("@"):
                return _change("medium", "curl --header @file 读本地文件")
            if name == "url-query" and "@" in value:
                return _change("medium",
                               "curl --url-query @file 读本地文件")
            if name in semantic_longs or name.startswith(
                    ("proxy-", "ftp-", "tftp-", "socks", "doh-")):
                return _change(
                    "medium",
                    f"curl --{name} 切换目标/信任根/凭据语义，"
                    "保守按变更走审批")
            if name in write_longs or name.startswith(("data", "form")):
                return _change("medium", "curl 写文件/写请求/变量展开")
            if name == "url":
                issue = _url_issue(value) if not globoff else None
                if issue:
                    return _change("medium", f"curl {issue}，保守按变更")
            i += 2 if ("=" not in token and name in arg_longs) else 1
            continue
        if token.startswith("-") and token != "-":
            arg_taking = set("AbcCDeEFHKoQrTuUwxXyYz")
            consumed_next = False
            for pos, ch in enumerate(token[1:]):
                tail = token[1:][pos + 1:]
                value = tail or (rest[i + 1] if i + 1 < len(rest)
                                 else "")
                if ch == "O":
                    return _change("medium", "curl -O 下载文件到磁盘")
                if ch == "J":
                    return _change("medium",
                                   "curl -J 按远端文件名写文件")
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
                if ch in "LknEubxUp":
                    return _change(
                        "medium",
                        f"curl -{ch} 重定向/信任根/凭据/代理语义，"
                        "保守按变更走审批")
                if ch == "Z":
                    return _change("medium",
                                   "curl --parallel 放大请求数")
                if ch in "123":
                    return _change("medium",
                                   "curl 降级 TLS/SSL 版本，保守按变更")
                if ch == "w" and value.startswith("@"):
                    return _change("medium", "curl -w @file 读本地文件")
                if ch == "H" and value.startswith("@"):
                    return _change("medium",
                                   "curl -H @file 读本地文件")
                if ch in arg_taking:
                    consumed_next = not tail
                    break
            i += 2 if consumed_next else 1
            continue
        # 位置参数即 URL
        if not globoff:
            issue = _url_issue(token)
            if issue:
                return _change("medium", f"curl {issue}，保守按变更")
        i += 1
    return _readonly("HTTP 只读请求")


def _classify_wget(rest):
    """wget 逐参数语义分类：只 -O- 输出 stdout 或 --spider 的
    普通 HTTP(S) GET 只读；目标切换/信任根/凭据（proxy/
    bind-address/certificate/private-key/ca-*/no-check-
    certificate/load-cookies/user/password）、写文件/写请求、
    非 HTTP 协议、元数据地址一律判变更。带值表逐项核对，
    无值/可选值旗标不吞下一个 token。"""
    write_longs = {
        "post-data", "post-file", "body-data", "body-file",
        "save-cookies", "output-file", "append-output",
        "save-headers", "execute", "config", "hsts-file",
        "warc-file", "warc-header", "warc-max-size", "warc-cdx",
        "warc-dedup", "warc-tempdir", "warc-cdx-dedup",
        "recursive", "mirror", "page-requisites", "convert-links",
        "input-file", "directory-prefix", "metalink-over-http",
        "metalink-index", "preferred-location",
    }
    semantic_longs = {
        "load-cookies", "certificate", "private-key",
        "ca-certificate", "ca-directory", "no-check-certificate",
        "proxy", "bind-address", "user", "password", "http-user",
        "http-password", "proxy-user", "proxy-password",
        "ask-password", "certificate-type", "private-key-type",
        "ciphers", "random-file", "egd-file", "base",
        "secure-protocol", "auth-no-challenge",
    }
    arg_longs = {
        "post-data", "post-file", "body-data", "body-file",
        "save-cookies", "output-file", "append-output",
        "save-headers", "method", "output-document", "input-file",
        "execute", "config", "header", "user-agent", "user",
        "password", "timeout", "tries", "wait", "waitretry",
        "directory-prefix", "load-cookies", "bind-address",
        "limit-rate", "quota", "accept", "reject", "domains",
        "exclude-domains", "follow-tags", "ignore-tags",
        "cut-dirs", "max-redirect", "ciphers", "secure-protocol",
        "certificate", "private-key", "ca-certificate",
        "ca-directory", "random-file", "egd-file", "prefer-family",
        "family", "dns-timeout", "connect-timeout", "read-timeout",
        "proxy", "http-user", "http-password", "proxy-user",
        "proxy-password", "base", "level", "include-directories",
        "exclude-directories", "accept-regex", "reject-regex",
        "regex-type", "local-encoding", "remote-encoding",
        "max-threads", "chunk-size", "start-pos", "report-speed",
        "hsts-file", "warc-file", "warc-header", "warc-max-size",
        "warc-tempdir", "preferred-location", "certificate-type",
        "private-key-type", "restrict-file-names",
    }
    flag_longs = {
        "spider", "recursive", "mirror", "page-requisites",
        "convert-links", "no-config", "random-wait",
        "keep-session-cookies", "no-dns-cache", "ignore-case",
        "follow-ftp", "relative", "no-parent", "no-host-directories",
        "cut-dirs", "no-directories", "protocol-directories",
        "auth-no-challenge", "no-http-keep-alive", "no-cache",
        "no-cookies", "retry-connrefused", "inet4-only",
        "inet6-only", "quiet", "verbose", "debug", "help",
        "version", "no-clobber", "continue", "timestamping",
        "server-response", "content-disposition",
        "no-check-certificate", "ask-password", "no-proxy",
        "use-proxy", "force-html", "span-hosts", "no-iri",
        "unlink", "keep-badhash", "no-remove-listing",
        "preserve-permissions", "retr-symlinks", "xattr",
        "no-xattr", "no-hsts", "no-warc-compression",
        "trust-server-names", "content-on-error",
    }
    if _unknown_long_token(rest, arg_longs | write_longs
                           | semantic_longs | flag_longs):
        return _change("medium", "wget 未识别/缩写长选项，保守按变更")
    stdout = False
    spider = False
    max_redirect = None
    urls = []
    i = 0
    arg_shorts = set("OoaPiBelwtTU")
    while i < len(rest):
        token = rest[i]
        if token.startswith("--"):
            name = _long_name(token)
            value = token.split("=", 1)[1] if "=" in token else (
                rest[i + 1] if i + 1 < len(rest) else "")
            if name in semantic_longs:
                if name == "secure-protocol" and value.upper() in (
                        "TLSV1_2", "TLSV1_3", "AUTO"):
                    i += 1 if "=" in token else 2
                    continue
                return _change(
                    "medium",
                    f"wget --{name} 切换目标/信任根/凭据语义，"
                    "保守按变更走审批")
            if name in write_longs:
                return _change("medium",
                               "wget 写请求/写文件/注入配置/递归下载")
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
            if name == "max-redirect":
                max_redirect = value
            if name == "tries" and value == "0":
                return _change("medium", "wget --tries=0 无限重试")
            i += 2 if ("=" not in token and name in arg_longs) else 1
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
                if ch == "e":
                    return _change("medium",
                                   "wget -e 注入 wgetrc 命令")
                if ch in "oa":
                    return _change("medium", "wget 日志写文件")
                if ch in "rmpk":
                    return _change("low", "下载文件到磁盘")
                if ch in "iBP":
                    return _change(
                        "medium",
                        f"wget -{ch} 输入文件/目标切换，保守按变更")
                if ch == "t" and value == "0":
                    return _change("medium", "wget -t 0 无限重试")
                if ch in arg_shorts:
                    consumed_next = not tail
                    break
            i += 2 if consumed_next else 1
            continue
        issue = _url_issue(token)
        if issue:
            return _change("medium", f"wget {issue}，保守按变更")
        urls.append(token)
        i += 1
    if stdout or spider:
        # wget 默认跟随重定向（上限 20）：非回环目标可被 302
        # 跳到内网/元数据地址，判变更；--max-redirect=0 不跟随
        # 只读；回环健康检查保持只读。
        if max_redirect != "0":
            for url in urls:
                host = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", url)
                host = host.split("/")[0].rsplit("@", 1)[-1]
                if host.startswith("["):
                    host = host[1:].split("]", 1)[0]
                else:
                    host = host.split(":")[0]
                host = host.lower()
                decoded = _decode_ip_host(host) or host
                if decoded not in ("127.0.0.1", "::1", "0.0.0.0") \
                        and host not in ("localhost",):
                    return _change(
                        "medium",
                        "wget 非回环目标默认跟随重定向（可跳内网/"
                        "元数据），保守按变更走审批；"
                        "--max-redirect=0 可只读直达")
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
        if token == "--exec-path" or \
                token.startswith("--exec-path="):
            return _change("medium",
                           "git --exec-path 可执行植入的子命令程序")
        if token in ("-C", "--git-dir", "--work-tree") or \
                token.startswith(("-C", "--git-dir=", "--work-tree=",
                                  "--config-env")) and token != "-C" \
                or token == "--config-env":
            # 任意仓库的 .git/config 可藏 fsmonitor/外部 diff/
            # pager/凭据助手，status/diff/log 都会触发执行面；
            # -C/--git-dir/--work-tree 切到任意仓库一律走审批
            return _change("medium",
                           "git -C/--git-dir 切任意仓库（仓库配置可"
                           "注入 fsmonitor/外部 diff 执行），保守按变更")
        if token in ("--namespace", "--super-prefix"):
            i += 2
            continue
        if token.startswith("--namespace=") or \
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
        if token in ("--ext-diff", "--textconv",
                     "--open-files-in-pager"):
            return _change("medium", "git 外部 diff/转换程序执行")
        if token.startswith("--"):
            name = _long_name(token)
            # 写长选项缩写（--out=/tmp、--ext-dif）会被 git 展开；
            # --output-indicator-* 是 diff 标记字符设置，不是写文件
            if len(name) >= 3 and name not in (
                    "output-indicator-new", "output-indicator-old",
                    "output-indicator-context") and any(
                    write.startswith(name) for write in (
                        "output", "ext-diff", "textconv",
                        "open-files-in-pager")):
                return _change("medium",
                               "git 写长选项缩写形态，保守按变更")
    if sub == "cat-file" and any(
            t.startswith(("--batch", "--batch-check",
                          "--batch-command")) for t in args):
        return _change("medium", "git cat-file --batch 从 stdin "
                                 "持续读不退出，保守按变更")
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
        if _unknown_long_token(args, {
                "delete", "move", "copy", "force", "track", "no-track",
                "set-upstream-to", "unset-upstream",
                "edit-description", "list", "all", "remotes",
                "verbose", "show-current", "contains", "no-contains",
                "merged", "no-merged", "points-at", "format", "sort",
                "color", "no-color", "column", "no-column",
                "ignore-case", "abbrev", "no-abbrev", "help"}):
            return _change("medium",
                           "git branch 未识别/缩写长选项，保守按变更")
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
        if _unknown_long_token(args, {"verbose", "help"}):
            return _change("medium",
                           "git remote 未识别/缩写长选项，保守按变更")
        positionals = [t for t in args if not t.startswith("-")]
        if not positionals:
            return _readonly("git remote 只读子命令")
        if positionals[0] == "show":
            # remote show 联系远端（ls-remote）并可能触发凭据助手
            return _change("medium", "git remote show 联系远端/"
                                     "触发凭据助手，保守按变更")
        if positionals[0] in ("get-url",):
            return _readonly("git remote 只读子命令")
        return _change("medium", "git remote 变更远端配置")
    if sub == "config":
        if _unknown_long_token(args, {
                "get", "get-all", "get-regexp", "list", "get-urlmatch",
                "get-color", "get-colorbool", "unset", "unset-all",
                "add", "replace-all", "edit", "rename-section",
                "remove-section", "null", "name-only", "show-origin",
                "show-scope", "type", "fixed-value", "default",
                "file", "global", "system", "local", "worktree",
                "blob", "bool", "int", "bool-or-int", "path",
                "expiry-date", "color", "help"}):
            return _change("medium",
                           "git config 未识别/缩写长选项，保守按变更")
        if _has_long(args, {"file", "blob"}):
            return _change("medium", "git config --file/--blob "
                                     "读任意配置文件，保守按变更")
        # 写选项优先于查询选项（--list --edit 不能按查询放行）
        if _has_long(args, {"unset", "unset-all", "add",
                            "replace-all", "edit", "rename-section",
                            "remove-section"}) or "-e" in args:
            return _change("medium", "git config 修改配置")
        if _has_long(args, {"get", "get-all", "get-regexp", "list",
                            "get-urlmatch", "get-color",
                            "get-colorbool"}) or "-l" in args:
            return _readonly("git config 查询")
        positionals = [t for t in args if not t.startswith("-")]
        if len(positionals) <= 1:
            return _readonly("git config 查询")
        return _change("medium", "git config 修改配置")
    if sub == "tag":
        if _unknown_long_token(args, {
                "delete", "annotate", "sign", "force", "edit",
                "message", "file", "list", "contains", "no-contains",
                "merged", "no-merged", "points-at", "format", "sort",
                "color", "no-color", "column", "no-column",
                "ignore-case", "verify", "help", "cleanup",
                "local-user", "trailer"}):
            return _change("medium",
                           "git tag 未识别/缩写长选项，保守按变更")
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
        if _unknown_long_token(args, {"delete", "short", "quiet",
                                      "help"}):
            return _change("medium",
                           "git symbolic-ref 未识别/缩写长选项，"
                           "保守按变更")
        positionals = [t for t in args if not t.startswith("-")]
        if len(positionals) <= 1 and "-d" not in args and \
                not _has_long(args, {"delete"}):
            return _readonly("git symbolic-ref 查询")
        return _change("medium", "git symbolic-ref 修改引用")
    return _change("medium", f"git {sub} 非只读子命令")


# 子命令工具的全局/目标切换选项：--host/--server/--kubeconfig/
# --as/--context 等换目标或身份，即便子命令只读也判变更走审批；
# 全局选项只认精确全名白名单，缩写/未知（如 pip --log=、
# docker --hos=）一律变更。目标长选项在子命令后出现同样拦截
# （systemctl status docker --host=x、kubectl get pods --as=admin）。
_TOOL_TARGET_LONGS = {
    "docker": {"host", "context", "config"},
    "systemctl": {"host", "machine", "root", "image"},
    "kubectl": {"server", "kubeconfig", "context", "cluster", "user",
                "as", "as-group", "as-uid", "token",
                "certificate-authority", "client-certificate",
                "client-key", "proxy-url", "tls-server-name",
                "cache-dir", "insecure-skip-tls-verify"},
    "ray": {"address"},
    "pip": {"log", "python", "cache-dir", "config-file", "index-url",
            "extra-index-url", "find-links", "trusted-host", "cert",
            "client-cert", "proxy", "target", "prefix", "root",
            "build", "src", "download", "cache"},
    "pip3": {"log", "python", "cache-dir", "config-file", "index-url",
             "extra-index-url", "find-links", "trusted-host", "cert",
             "client-cert", "proxy", "target", "prefix", "root",
             "build", "src", "download", "cache"},
}
_TOOL_GLOBAL_LONGS = {
    "docker": {"debug", "log-level", "tls", "tlsverify", "tlscacert",
               "tlscert", "tlskey", "version", "help"},
    "systemctl": {"user", "system", "runtime", "type", "state",
                  "property", "lines", "output", "since", "until",
                  "no-pager", "no-legend", "no-ask-password", "full",
                  "all", "recursive", "reverse", "plain", "quiet",
                  "verbose", "help", "version", "failed", "job-mode",
                  "show-types", "legend", "no-wall",
                  "check-inhibitors", "force", "fail",
                  "ignore-dependencies", "ignore-requirements",
                  "kill-who", "kill-signal", "signal", "preset-mode",
                  "dry-run", "whoami", "value", "timestamp",
                  "transport", "now", "no-block", "wait",
                  "read-only", "mkdir", "offline"},
    "kubectl": {"namespace", "request-timeout", "match-server-version",
                "disable-compression", "v", "vmodule",
                "log-flush-frequency", "warnings-as-errors", "help",
                "version"},
    "ray": {"help", "version"},
    "pip": {"quiet", "verbose", "version", "help",
            "disable-pip-version-check", "no-color", "no-input",
            "isolated", "require-virtualenv",
            "no-python-version-warning", "no-warn-script-location",
            "debug"},
    "pip3": {"quiet", "verbose", "version", "help",
             "disable-pip-version-check", "no-color", "no-input",
             "isolated", "require-virtualenv",
             "no-python-version-warning", "no-warn-script-location",
             "debug"},
}
_TOOL_GLOBAL_ARG_LONGS = {
    "docker": {"log-level", "tlscacert", "tlscert", "tlskey"},
    "systemctl": {"type", "state", "property", "lines", "output",
                  "since", "until", "job-mode", "kill-who",
                  "kill-signal", "signal", "preset-mode", "transport"},
    "kubectl": {"namespace", "request-timeout", "v", "vmodule",
                "log-flush-frequency"},
    "ray": set(),
    "pip": set(),
    "pip3": set(),
}
# 全局短选项：(无值字符集, 带值字符集, 目标切换字符集)
_TOOL_GLOBAL_SHORTS = {
    "docker": (set("Dvh"), set(), set("H")),
    "systemctl": (set("alqfh"), set("tpno"), set("HM")),
    "kubectl": (set("h"), set("nv"), set("s")),
    "ray": (set("h"), set(), set()),
    "pip": (set("qvVh"), set(), set()),
    "pip3": (set("qvVh"), set(), set()),
}
_TOOL_READONLY_ARG_LONGS = {
    "docker": {"format", "filter", "all", "quiet", "no-trunc", "size",
               "latest", "last", "since", "until", "timestamps",
               "follow", "details", "tail", "type", "digests",
               "tree", "verbose", "help", "no-trunc", "dangling",
               "no-stream"},
    "systemctl": {"lines", "output", "since", "until", "no-pager",
                  "full", "all", "type", "state", "property",
                  "value", "plain", "no-legend", "recursive",
                  "reverse", "failed", "quiet", "verbose",
                  "show-types", "help", "version", "user", "system",
                  "runtime", "no-ask-password", "legend",
                  "timestamp", "job-mode", "dry-run", "transport",
                  "whoami", "check-inhibitors", "no-wall", "force",
                  "fail", "ignore-dependencies",
                  "ignore-requirements", "kill-who", "kill-signal",
                  "signal", "preset-mode", "now", "no-block", "wait",
                  "read-only", "mkdir", "offline"},
    "kubectl": {"output", "selector", "field-selector", "sort-by",
                "show-labels", "all-namespaces", "namespace", "watch",
                "watch-only", "ignore-not-found", "chunk-size",
                "container", "tail", "since", "since-time",
                "previous", "timestamps", "follow", "all-containers",
                "prefix", "ignore-errors", "max-log-requests",
                "limit-bytes", "raw", "template", "no-headers",
                "server-print", "dry-run", "filename", "kustomize",
                "recursive", "local", "help", "version",
                "request-timeout", "match-server-version",
                "disable-compression", "v", "vmodule",
                "warnings-as-errors", "show-kind",
                "show-managed-fields", "include-uninitialized",
                "export", "prune", "validate", "grace-period",
                "force", "cascade", "timeout", "wait", "for",
                "resource-version", "output-version",
                "log-flush-frequency", "short", "client",
                "output-version", "subresource", "all",
                "ignore-not-found", "chunk-size"},
    "ray": {"help", "verbose"},
    "pip": {"outdated", "uptodate", "format", "not-required",
            "exclude-editable", "include-editable", "path", "pre",
            "user", "local", "all", "files", "verbose", "quiet",
            "no-color", "disable-pip-version-check", "no-input",
            "isolated", "require-virtualenv", "help", "version",
            "no-python-version-warning", "no-warn-script-location",
            "debug"},
    "pip3": {"outdated", "uptodate", "format", "not-required",
             "exclude-editable", "include-editable", "path", "pre",
             "user", "local", "all", "files", "verbose", "quiet",
             "no-color", "disable-pip-version-check", "no-input",
             "isolated", "require-virtualenv", "help", "version",
             "no-python-version-warning", "no-warn-script-location",
             "debug"},
}


def _classify_subcommand_tool(verb, rest):
    """docker/systemctl/kubectl/ray/pip：全局选项后看子命令。

    全局选项逐个核实：目标切换/写语义（docker --host、kubectl
    --server/--as、systemctl --host、pip --log/--python/--cache-dir）
    判变更，未知/缩写全局选项判变更；只读子命令的参数长选项
    同样只认精确白名单。"""
    target_longs = _TOOL_TARGET_LONGS[verb]
    # 目标/写长选项在任意位置出现都拦截（子命令前后皆然）
    for token in rest:
        if token.startswith("--") and \
                _long_name(token) in target_longs:
            return _change(
                "medium",
                f"{verb} --{_long_name(token)} 切换目标/身份或写文件，"
                "保守按变更走审批")
    # 目标切换短选项在子命令后、短选项簇内任意位置同样拦截
    # （systemctl status -aHother、docker ps -DHtcp://evil、
    # kubectl get pods -Ashttps://evil）；簇解析按带值选项停步，
    # 值里的字母不算旗标（kubectl -nsfoo 的 s 是命名空间值）。
    _target_shorts = {"docker": "H", "systemctl": "HM",
                      "kubectl": "s"}.get(verb, "")
    _cluster_arg_shorts = {
        "docker": set("fneuvwlo"), "systemctl": set("tpno"),
        "kubectl": set("nolcvfk")}.get(verb, set())
    if _target_shorts:
        for token in rest:
            if not token.startswith("-") or token.startswith("--") \
                    or token == "-":
                continue
            for ch in token[1:]:
                if ch in _target_shorts:
                    return _change(
                        "medium",
                        f"{verb} {token} 切换目标/身份，"
                        "保守按变更走审批")
                if ch in _cluster_arg_shorts:
                    break
    if verb == "docker" and any(
            t.startswith("--") and _long_name(t) in (
                "tls", "tlsverify", "tlscacert", "tlscert", "tlskey")
            for t in rest):
        return _change("medium", "docker TLS 信任根/凭据选项，"
                                 "保守按变更走审批")
    i = 0
    while i < len(rest):
        token = rest[i]
        if token in ("--version", "--help", "-h") or \
                (verb == "docker" and token in ("-v",)) or \
                (verb in ("pip", "pip3") and token in ("-V",)):
            return _readonly(f"{verb} 版本/帮助查询")
        if token.startswith("--"):
            name = _long_name(token)
            if name not in _TOOL_GLOBAL_LONGS[verb]:
                return _change(
                    "medium",
                    f"{verb} 未识别/缩写全局长选项 {token}，保守按变更")
            if "=" not in token and \
                    name in _TOOL_GLOBAL_ARG_LONGS[verb]:
                i += 2
            else:
                i += 1
            continue
        if token.startswith("-") and token != "-":
            plain, arg_taking, target = _TOOL_GLOBAL_SHORTS[verb]
            consumed_next = False
            for pos, ch in enumerate(token[1:]):
                if ch in target:
                    return _change(
                        "medium",
                        f"{verb} -{ch} 切换目标/身份，保守按变更")
                if ch in arg_taking:
                    consumed_next = pos == len(token[1:]) - 1
                    break
                if ch not in plain:
                    return _change(
                        "medium",
                        f"{verb} 未识别全局选项 -{ch}，保守按变更")
            i += 2 if consumed_next else 1
            continue
        break
    if i >= len(rest):
        # systemctl/docker 无子命令为列表/帮助，只读
        return _readonly(f"{verb} 状态查询")
    sub, args = rest[i], rest[i + 1:]
    if _unknown_long_token(args, _TOOL_READONLY_ARG_LONGS[verb]):
        # 非只读子命令本身已是变更；只读子命令带未知/缩写长选项
        # 同样不直达（kubectl get --serve=、docker ps --form=）
        if sub in _READONLY_SUBCOMMANDS[verb] or (
                verb == "docker" and sub in (
                    "network", "volume", "system", "container",
                    "image")) or (
                verb == "kubectl" and sub in ("config", "auth")):
            return _change(
                "medium",
                f"{verb} {sub} 未识别/缩写长选项，保守按变更")
    if verb == "kubectl" and sub == "config":
        if _has_long(args, {"raw"}):
            return _change("medium", "kubectl config view --raw "
                                     "输出未脱敏凭据，保守按变更")
        positionals = [t for t in args if not t.startswith("-")]
        if positionals and positionals[0] in (
                "view", "current-context", "get-contexts",
                "get-clusters", "get-users"):
            return _readonly("kubectl config 查询")
        return _change("medium", "kubectl config 变更配置")
    if verb == "kubectl" and sub in ("get", "describe"):
        if _has_long(args, {"raw", "filename", "kustomize"}):
            return _change("medium", "kubectl get --raw/-f 读本地"
                                     "文件或原始 API，保守按变更")
        for token in args:
            if not token.startswith("-") or token.startswith("--") \
                    or token == "-":
                continue
            for ch in token[1:]:
                if ch in "fkK":
                    return _change(
                        "medium", "kubectl get -f/-k 读本地文件，"
                                  "保守按变更走审批")
                if ch in "nolcvs":
                    break  # 带值选项的值不是旗标（-nsfoo 不误判）
        # Secret 任意位置：get pods secret、get pods,secret、
        # describe secret x 都读凭据；选项值（-l app=secret）不算
        positionals = []
        skip_next = False
        for token in args:
            if skip_next:
                skip_next = False
                continue
            if token.startswith("--"):
                if "=" not in token and _long_name(token) in (
                        "output", "namespace", "selector",
                        "field-selector", "sort-by", "container",
                        "tail", "since", "since-time", "template",
                        "chunk-size", "limit-bytes",
                        "max-log-requests", "request-timeout",
                        "filename", "kustomize"):
                    skip_next = True
                continue
            if token.startswith("-") and token != "-":
                # 簇末尾是带值选项且无粘连值时吞下一个 token
                cluster = token[1:]
                for pos, ch in enumerate(cluster):
                    if ch in "nolcvs":
                        skip_next = pos == len(cluster) - 1
                        break
                continue
            positionals.append(token)
        for token in positionals:
            parts = re.split(r"[,/]", token.lower())
            if any(part in ("secret", "secrets") for part in parts):
                return _change("medium", "kubectl 读取 Secret 凭据，"
                                         "保守按变更走审批")
    if verb == "systemctl" and sub == "show-environment":
        return _change("medium", "systemctl show-environment 输出"
                                 "环境变量（可能含凭据），保守按变更")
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
    # --host/--machine 换目标机器；hostnamectl --pretty=Name 等
    # 带值形态是设置；未知/缩写长选项保守按变更
    for token in rest:
        if token.startswith("--"):
            name = _long_name(token)
            if name in ("host", "machine"):
                return _change("medium",
                               f"{verb} 切换目标机器，保守按变更")
            if name == "adjust-system-clock":
                return _change("medium", "timedatectl 同步系统时钟")
            if name in ("static", "transient", "pretty", "icon-name",
                        "chassis", "deployment", "location") and \
                    "=" in token:
                return _change("medium", f"{verb} 设置系统标识")
            if name not in ("help", "version", "no-ask-password",
                            "static", "transient", "pretty",
                            "icon-name", "chassis", "deployment",
                            "location", "no-convert", "transport",
                            "adjust-system-clock"):
                return _change(
                    "medium",
                    f"{verb} 未识别/缩写长选项，保守按变更")
        elif token.startswith("-") and token != "-":
            for ch in token[1:]:
                if ch in "HM":
                    return _change("medium",
                                   f"{verb} 切换目标机器，保守按变更")
                if ch != "h":
                    return _change(
                        "medium",
                        f"{verb} 未识别选项 -{ch}，保守按变更")
    positionals = [t for t in rest if not t.startswith("-")]
    if not positionals or positionals[0] in _CTL_READONLY:
        return _readonly("系统信息查询")
    return _change("medium", "修改系统设置")



# 白名单动词逐参数审查（H3）：第二位置参数写文件、簇选项藏写
# 旗标、长选项缩写等形态逐动词校验，拿不准判变更走审批。
def _classify_xxd(rest):
    if _unknown_long_token(rest, {"help", "version"}):
        return _change("medium", "xxd 未识别/缩写长选项，保守按变更")
    positionals, _, _ = _split_args(rest, short_arg_taking=set("cglosR"))
    if len(positionals) > 1 and positionals[1] != "-":
        return _change("medium", "xxd 第二位置参数为输出文件")
    return _readonly("xxd 查看")


def _classify_sensors(rest):
    if _unknown_long_token(rest, {"set", "help", "version", "raw",
                                  "no-adapter", "config-file", "json",
                                  "bus-list"}):
        return _change("medium",
                       "sensors 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(rest, short_arg_taking={"c"})
    if "s" in chars or _has_long(rest, {"set"}):
        return _change("medium", "sensors -s 设置传感器限值")
    return _readonly("sensors 查看")


def _classify_perfquery(rest):
    for token in rest:
        if token.startswith("--"):
            name = _long_name(token)
            if "reset" in name.lower():
                return _change("medium", "perfquery 复位计数器")
            if name not in ("help", "version", "Ca", "Port",
                            "timeout", "extended", "all_ports", "lid",
                            "debug"):
                return _change(
                    "medium",
                    "perfquery 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(rest, short_arg_taking=set("CPtl"))
    if chars & set("rR"):
        return _change("medium", "perfquery -r/-R 复位计数器")
    return _readonly("perfquery 查看")


def _classify_blkid(rest):
    if _unknown_long_token(rest, {
            "garbage-collect", "cache-file", "wipe", "help",
            "version", "output", "probe", "show-tags", "tag",
            "match-token", "usage", "locate", "label", "uuid",
            "list-known", "info", "offset", "size", "match-types",
            "no-encoding", "raw", "low-level"}):
        return _change("medium", "blkid 未识别/缩写长选项，保守按变更")
    # -g 回收缓存 / -c 指定缓存文件（读写）/ -w 擦除签名；
    # -o/-s/-t 等带值选项的值字母不算旗标（blkid -o value）
    _, _, chars = _split_args(
        rest, short_arg_taking=set("ostuLUnOSc"))
    if chars & set("gcw") or _has_long(
            rest, {"garbage-collect", "cache-file", "wipe"}):
        return _change("medium", "blkid 写缓存/擦除签名")
    return _readonly("blkid 查看")


def _classify_file(rest):
    if _unknown_long_token(rest, {
            "compile", "brief", "check", "debug", "exclude",
            "files-from", "separator", "mime", "mime-type",
            "mime-encoding", "keep-going", "dereference",
            "no-dereference", "magic-file", "no-buffer", "no-pad",
            "preserve-date", "parameter", "raw", "special-files",
            "version", "uncompress", "uncompress-noreport",
            "print0", "help", "extension", "apple", "exclude-quiet",
            "list", "no-sandbox"}):
        return _change("medium", "file 未识别/缩写长选项，保守按变更")
    # -C 编译 magic 写 .mgc 文件，簇写法 -Cm/-mC 同样拦截；
    # -m/-e/-f/-F/-P 带值，其值字母不算旗标
    _, _, chars = _split_args(rest, short_arg_taking=set("efFmP"))
    if "C" in chars or _has_long(rest, {"compile"}):
        return _change("medium", "file -C 编译 magic 写文件")
    return _readonly("file 查看")


def _classify_ibping(rest):
    if _unknown_long_token(rest, {"help", "version", "server",
                                  "flood"}):
        return _change("medium",
                       "ibping 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(rest, short_arg_taking=set("discGmplg"))
    if "S" in chars or _has_long(rest, {"server"}):
        return _change("medium", "ibping -S 服务端模式监听")
    if "f" in chars or _has_long(rest, {"flood"}):
        return _change("medium", "ibping -f flood 模式")
    return _readonly("ibping 探测")


def _classify_ping(rest):
    if _unknown_long_token(rest, {
            "flood", "count", "interval", "size", "deadline",
            "timeout", "pattern", "interface", "ttl", "tos",
            "quiet", "numeric", "verbose", "preload", "audible",
            "adaptive", "broadcast", "record-route", "timestamp",
            "help", "version", "ipv4", "ipv6", "mtu-discovery",
            "dont-fragment", "mark", "flowlabel", "nodeinfo",
            "strict-source-route", "loose-source-route",
            "no-route", "bypass-routing", "sndbuf", "ident",
            "usage", "no-loopback", "sticky-source", "debug",
            "ipv4", "ipv6", "fwmark", "timestamp-option"}):
        return _change("medium", "ping 未识别/缩写长选项，保守按变更")
    _, _, chars = _split_args(
        rest, short_arg_taking=set("ciswWM IptQSlTFN".replace(" ", "")))
    if "f" in chars or _has_long(rest, {"flood"}):
        return _change("medium", "ping -f flood 模式打满链路")
    return _readonly("ping 探测")


def _classify_dns(verb, rest):
    """dig/host/nslookup：AXFR/IXFR 区域传输、host -l 列全区
    是整区数据外带，判变更；普通解析查询只读。"""
    upper = [t.upper() for t in rest]
    if any(t in ("AXFR", "IXFR") or t.endswith("=AXFR")
           or t.endswith("=IXFR") for t in upper):
        return _change("medium", f"{verb} 区域传输 AXFR/IXFR，"
                                 "保守按变更走审批")
    if verb == "host":
        _, _, chars = _split_args(rest, short_arg_taking=set("tWc"))
        if "l" in chars:
            return _change("medium", "host -l 列出全区（区域传输），"
                                     "保守按变更走审批")
    if verb == "dig" and any(t in ("+trace",) for t in rest):
        return _readonly("dig 查询")
    return _readonly(f"{verb} DNS 查询")


def _classify_df(rest):
    if _unknown_long_token(rest, {
            "sync", "help", "version", "human-readable", "si",
            "block-size", "type", "exclude-type", "output", "total",
            "inodes", "local", "all", "print-type", "portability"}):
        return _change("medium", "df 未识别/缩写长选项，保守按变更")
    if _has_long(rest, {"sync"}):
        return _change("medium", "df --sync 同步文件系统")
    return _readonly("df 查看")


_WHITELIST_CHECKS = {
    "xxd": _classify_xxd,
    "sensors": _classify_sensors,
    "perfquery": _classify_perfquery,
    "blkid": _classify_blkid,
    "file": _classify_file,
    "ibping": _classify_ibping,
    "ping": _classify_ping,
    "ping6": _classify_ping,
    "df": _classify_df,
}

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
    "dig": lambda rest: _classify_dns("dig", rest),
    "host": lambda rest: _classify_dns("host", rest),
    "nslookup": lambda rest: _classify_dns("nslookup", rest),
}


_PURE_OUTPUT_VERBS = {"echo", "printf", "test", "[", "[[", "true",
                      "false", ":", "pwd", "whoami"}

# 敏感目录段：子路径一律敏感；目录本身只拦读内容/递归，
# ls/stat 等元数据查看放行（ls ~/.aws、ls ~/.ssh 只读，
# grep -r . ~/.aws 判变更）。
_SENSITIVE_DIR_SEGMENTS = {".ssh", ".gnupg", ".aws", ".kube"}
_LISTING_VERBS = {"ls", "stat", "du", "df", "file", "readlink",
                  "realpath", "basename", "dirname", "findmnt",
                  "lsblk", "blkid"}
_CONTENT_VERBS = {
    "cat", "head", "tail", "grep", "egrep", "fgrep", "sed", "awk",
    "gawk", "mawk", "cut", "tr", "wc", "sha256sum", "md5sum",
    "cksum", "sum", "strings", "od", "xxd", "hexdump", "tac", "nl",
    "rev", "diff", "comm", "jq", "sort", "uniq", "column", "dd",
    "less", "more", "base64", "openssl",
}


def _normalize_path_segments(value: str) -> list[str]:
    """路径段归一：消解 //、.、..（词法层面，不碰文件系统）。

    /etc//shadow、/etc/./shadow、/etc/../etc/shadow 都归一为
    [etc, shadow]；~/x/../.ssh/id_rsa 归一为 [~, .ssh, id_rsa]；
    相对路径的 leading .. 保留（无法确定 cwd 上级）。"""
    segments: list[str] = []
    for part in str(value or "").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if segments and segments[-1] not in ("..", "~"):
                segments.pop()
            elif not segments or segments[-1] == "..":
                segments.append(part)
            continue
        segments.append(part)
    return segments


def _glob_could_match(segment: str, literal: str) -> bool:
    """glob 段是否可能展开为敏感字面段（shad* → shadow）。"""
    if not any(ch in segment for ch in "*?["):
        return segment == literal
    import fnmatch
    return fnmatch.fnmatchcase(literal, segment)


def _sensitive_path(token: str, verb: str = "",
                    recursive: bool = False) -> bool:
    """私钥/影子口令/凭据文件/environ 类敏感读面（与 RouterOS
    show-sensitive 同口径：读也要走审批，普通文件读保持只读）。

    路径段模式 + 归一消解 //、.、..；glob 段按可能展开判
    （cat /etc/shad*、~/.ssh/id_* 判变更，ls /data/* 与
    ls /etc/shad* 元数据查看不误伤）；.ssh/.gnupg/.aws/.kube
    子路径敏感、目录本身只拦读内容/递归。只认路径形态（含 /
    或 ~），grep 的纯词 pattern 不误伤；.env 须带目录或 ~ 前缀。"""
    value = token.split("=", 1)[1] if "=" in token and \
        token.split("=", 1)[0].startswith("-") else token
    if "/" not in value and not value.startswith("~"):
        # 裸敏感文件名（cat .env.local、cat id_rsa.pem）同样敏感；
        # grep/awk 的纯词 pattern 不误伤
        if verb in ("grep", "egrep", "fgrep", "rg", "awk", "sed",
                    "find", "ls", "stat", "echo", "printf"):
            return False
        return bool(re.fullmatch(
            r"\.env(?:\..*)?|\.netrc|\.pgpass|credentials|"
            r".*\.(?:pem|key|kdbx)", value))
    segments = _normalize_path_segments(value)
    if not segments:
        return False
    has_glob = any(any(ch in seg for ch in "*?[") for seg in segments)
    # glob 只有读内容/递归时才按可能展开判；元数据查看放行
    glob_counts = (not has_glob) or recursive or \
        verb in _CONTENT_VERBS or verb == ""
    last = segments[-1]
    # .env / .env.local / .env*（带目录/~ 前缀才到这里）
    if glob_counts and (last == ".env" or last.startswith(".env.")
                        or (last.startswith(".env")
                            and len(last) > 4
                            and last[4] in "*?[")):
        return True
    if re.fullmatch(r"\.(?:netrc|pgpass)", last) or \
            last == "credentials":
        return True
    if re.search(r"\.(?:pem|key|kdbx)$", last) and glob_counts:
        return True
    if has_glob and glob_counts and any(
            _glob_could_match(last, lit) for lit in (
                "credentials", ".netrc", ".pgpass", "x.pem",
                "x.key", "x.kdbx")):
        return True
    # etc/shadow、etc/gshadow（归一后段序；含 .. 的相对穿越同样）
    for idx in range(len(segments) - 1):
        if _glob_could_match(segments[idx], "etc") and (
                _glob_could_match(segments[idx + 1], "shadow")
                or _glob_could_match(segments[idx + 1], "gshadow")) \
                and glob_counts:
            return True
        if segments[idx:idx + 3] == ["etc", "ssl", "private"]:
            return True
        if segments[idx] == ".docker" and \
                segments[idx + 1] == "config.json":
            return True
    # /proc/<pid>/environ|cmdline|maps|mem（self 的 cmdline 放行，
    # environ 含凭据一律拦）
    if len(segments) >= 3 and segments[0] == "proc":
        if segments[2] == "environ":
            return True
        if segments[1].isdigit() and segments[2] in (
                "cmdline", "maps", "mem", "smaps", "stack"):
            return True
    # 敏感目录段：子路径敏感；目录本身按动词/递归判定
    for idx, seg in enumerate(segments):
        matched_dir = seg in _SENSITIVE_DIR_SEGMENTS or (
            has_glob and any(_glob_could_match(seg, d)
                             for d in _SENSITIVE_DIR_SEGMENTS))
        if not matched_dir:
            continue
        if idx < len(segments) - 1:
            # 子路径（glob 段同样：~/.ssh/id_*、~/.ss*/id_rsa）
            if glob_counts or seg in _SENSITIVE_DIR_SEGMENTS:
                return True
            continue
        # 目录本身
        if recursive:
            return True
        if verb in _LISTING_VERBS:
            return False
        if verb in _CONTENT_VERBS or verb == "":
            return True
        return False
    return False


# 读即挂死/泄密的特殊设备（参数或输入重定向目标）：kmsg/mem/
# tty/pts/stdin 等不再按只读直达；ls/stat 元数据查看放行。
_SPECIAL_DEVICE_RE = re.compile(
    r"^/dev/(?:mem|kmem|kmsg|tty\d*|console|stdin|stdout|stderr"
    r"|pts/\d+|fd/[012])$")
_INFINITE_DEVICES = {"/dev/zero", "/dev/urandom", "/dev/random",
                     "/dev/full"}


def _device_read_issue(path: str):
    """特殊设备读判定：返回 (risk, 原因) 或 None。

    裸块设备整盘读 high（cat /dev/sda、dd if=/dev/sda）；
    /dev/tcp|udp 打开即建连接 high；无限设备读挂死 medium；
    kmsg/mem/tty/stdin 等 medium。/dev/null 放行。"""
    value = str(path or "").strip()
    if value in ("", "/dev/null"):
        return None
    if "/dev/tcp/" in value or "/dev/udp/" in value:
        return "high", "含 /dev/tcp|udp 打开即建网络连接"
    normalized = "/" + "/".join(_normalize_path_segments(value)) \
        if value.startswith("/") else value
    if _is_bare_device(normalized):
        return "high", f"读取裸块设备 {value}（整盘数据）"
    if normalized in _INFINITE_DEVICES:
        return "medium", f"读取无限设备 {value} 不退出"
    if _SPECIAL_DEVICE_RE.match(normalized):
        return "medium", f"读取特殊设备 {value}（挂死/泄密面）"
    return None


def _timeout_bounded_seconds(segment: str):
    """段首 timeout N 包装的限时秒数（无包装返回 None）。"""
    m = re.match(
        r"\s*timeout\s+(?:-\S+\s+)*?(\d+(?:\.\d+)?)([smhd]?)\b",
        segment)
    if not m:
        return None
    factor = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
    return float(m.group(1)) * factor[m.group(2)]


def _hang_issue(verb: str, rest) -> str | None:
    """挂死形态：follow/watch/无界间隔/长 sleep/无 -c ping 等。

    只读通道靠超时杀进程会留下半截状态与假失败，这类形态判
    变更走审批（审批执行带超时与进度）；timeout 限时包装的
    由调用方豁免。正常巡检（journalctl -n、docker logs --tail、
    docker stats --no-stream、vmstat 1 5、ping -c 3）不误伤。"""
    longs = {_long_name(t) for t in rest if t.startswith("--")}
    clusters = [t[1:] for t in rest
                if t.startswith("-") and not t.startswith("--")
                and t != "-"]
    def has_short(ch, arg_taking=""):
        for cluster in clusters:
            for pos, c in enumerate(cluster):
                if c == ch:
                    return True
                if c in arg_taking:
                    break
        return False
    if verb == "tail" and (has_short("f", "nc") or has_short("F", "nc")
                           or "follow" in longs):
        return "tail -f 持续跟随不退出"
    if verb == "journalctl" and (has_short("f", "ungptFoDSUMD")
                                 or "follow" in longs):
        return "journalctl -f 持续跟随不退出"
    if verb == "dmesg" and (has_short("w", "lsFn")
                            or has_short("W", "lsFn")
                            or longs & {"follow", "follow-new"}):
        return "dmesg -w/-W 持续跟随不退出"
    if verb == "ss" and (has_short("E", "fAFN")
                         or "events" in longs):
        return "ss -E 持续监听事件不退出"
    if verb == "sleep":
        total = 0.0
        for token in rest:
            if token.startswith("-"):
                continue
            m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", token)
            if token in ("infinity", "inf"):
                return "sleep infinity 不退出"
            if m:
                total += float(m.group(1)) * {
                    "": 1, "s": 1, "m": 60, "h": 3600,
                    "d": 86400}[m.group(2)]
        if total > 30:
            return f"sleep {total:.0f} 秒长等待"
    if verb in ("ping", "ping6"):
        count = None
        for idx, token in enumerate(rest):
            if token in ("-c", "--count") and idx + 1 < len(rest):
                count = rest[idx + 1]
            elif token.startswith("--count="):
                count = token.split("=", 1)[1]
            elif re.fullmatch(r"-[a-zA-Z]*c\d+", token):
                count = re.search(r"c(\d+)$", token).group(1)
        if count is None and not ({"deadline"} & longs
                                  or has_short("w", "cisWIMptQSlTFN")):
            return "ping 无 -c/--deadline 持续发包不退出"
        if count is not None and count.isdigit() and int(count) > 100:
            return f"ping -c {count} 包数过大"
    if verb in ("vmstat", "iostat", "mpstat", "sar"):
        positionals = [t for t in rest if not t.startswith("-")
                       and re.fullmatch(r"\d+(?:\.\d+)?", t)]
        if len(positionals) == 1:
            return f"{verb} 只给间隔不给次数，持续采样不退出"
    if verb == "docker":
        positionals = [t for t in rest if not t.startswith("-")]
        sub = positionals[0] if positionals else ""
        if sub == "logs" and (has_short("f", "") or "follow" in longs):
            return "docker logs -f 持续跟随不退出"
        if sub == "stats" and "no-stream" not in longs:
            return "docker stats 无 --no-stream 持续刷新不退出"
        if sub == "events":
            return "docker events 持续监听不退出"
    if verb == "kubectl":
        if longs & {"watch", "watch-only"} or has_short("w", "nso"):
            return "kubectl --watch 持续监听不退出"
        positionals = [t for t in rest if not t.startswith("-")]
        if positionals and positionals[0] == "logs" and \
                (has_short("f", "nc") or "follow" in longs):
            return "kubectl logs -f 持续跟随不退出"
    if verb == "systemctl" and "follow" in longs:
        return "systemctl --follow 持续跟随不退出"
    return None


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
    # 花括号展开超限哨兵：备选过多无法逐项核实，非纯输出动词
    # 判变更（echo -{a,b,...} 纯输出不误伤）
    if _BRACE_OVERFLOW in tokens and verb not in _PURE_OUTPUT_VERBS:
        candidates.append(_change(
            "medium", "花括号展开备选超过 64 个，展开结果无法逐项"
                      "核实，保守按变更走审批"))
    # 危险展开（算术递归求值/赋值/间接/@ 变换）与动词无关：
    # echo/printf/test 不豁免，展开阶段即执行或改状态。
    for issue in _expansion_issues(seg):
        candidates.append(_change("high", f"含{issue}，保守按变更走审批"))
        break
    # 未解析变量展开一律判变更走审批（展开值可能变成写选项/额外
    # 参数，如 A=-delete; find /tmp $A）。纯输出/谓词动词只豁免
    # 普通展开（echo $HOME 保持只读；ls $HOME 走审批）。
    expansions = _variable_expansions(seg)
    if expansions and verb not in ("echo", "printf", "test", "[", "[["):
        candidates.append(_change(
            "medium",
            f"含未解析变量展开 {expansions[0]}，展开值无法核实，"
            "保守按变更走审批"))
    # dash 开头 glob 可展开成写选项（find -*、find -[d]elete、
    # curl -del*）：特判/子命令/白名单动词统一判变更；纯输出
    # 动词参数只是文本，不误伤（echo -*、ls /tmp/*.log 保持）。
    if verb not in _PURE_OUTPUT_VERBS:
        for token in rest:
            if re.match(r"^-{1,2}[^\s]*[*?\[]", token):
                candidates.append(_change(
                    "medium",
                    f"参数 {token} 为 dash 开头 glob，展开后可能"
                    "变成写选项，保守按变更走审批"))
                break
    # 输入重定向目标与参数同过敏感/特殊设备/挂死检查，纯输出
    # 动词也查（cat < /etc/shadow、head < ~/.ssh/id_rsa、
    # cat < /dev/tcp/...、cat < /dev/zero、cat < /dev/sda、
    # echo hi < /etc/shadow 都不按只读直达）；<> 读写打开同口径。
    # head/tail 带 -c/-n 限量读无限设备有界，不误伤。
    bounded_read = verb in ("head", "tail") and any(
        re.match(r"^-[a-zA-Z]*[cn]", t)
        or t.startswith(("--bytes", "--lines")) for t in rest)
    for span in spans:
        if span["op"] not in ("<", "<>"):
            continue
        target = span["target"]
        if not target or target.startswith("&"):
            continue
        issue = _device_read_issue(target)
        if issue and not (bounded_read
                          and issue[1].startswith("读取无限设备")):
            candidates.append(_change(
                issue[0],
                f"输入重定向 {issue[1]}，保守按变更走审批"))
        elif _sensitive_path(target, verb=verb or "cat"):
            candidates.append(_change(
                "medium",
                f"输入重定向读取敏感文件 {target}"
                "（私钥/口令/凭据/environ），保守按变更走审批"))
    # /dev/tcp、/dev/udp 打开即建网络连接（任意文件型动词参数）；
    # 敏感读面（私钥/shadow/environ/凭据）与 RouterOS
    # show-sensitive 同口径走审批；特殊/无限/裸块设备读挂死或
    # 整盘泄密。纯输出动词参数只是文本，不查（重定向已在上方查）。
    if verb not in _PURE_OUTPUT_VERBS:
        recursive = any(
            t in ("-r", "-R", "--recursive", "--dereference-recursive")
            or (t.startswith("-") and not t.startswith("--")
                and verb in ("grep", "egrep", "fgrep", "ls", "du")
                and any(c in t[1:] for c in "rR")
                and not any(c in t[1:] for c in "ef"))
            for t in rest)
        for token in rest:
            if "/dev/tcp/" in token or "/dev/udp/" in token:
                candidates.append(_change(
                    "high", "参数含 /dev/tcp|udp 打开即建网络连接，"
                            "保守按变更走审批"))
                break
        for token in rest:
            if _sensitive_path(token, verb=verb,
                               recursive=recursive):
                candidates.append(_change(
                    "medium",
                    f"读取敏感文件 {token}（私钥/口令/凭据/environ），"
                    "保守按变更走审批"))
                break
        # grep -f/--file 读模式文件：敏感文件作模式同样泄密面
        if verb in ("grep", "egrep", "fgrep"):
            for idx, token in enumerate(rest):
                value = None
                if token in ("-f", "--file") and idx + 1 < len(rest):
                    value = rest[idx + 1]
                elif token.startswith("--file="):
                    value = token.split("=", 1)[1]
                elif re.match(r"^-[a-zA-Z]*f", token) \
                        and not token.startswith("--"):
                    value = token.split("f", 1)[1] or None
                if value and _sensitive_path(value, verb="cat"):
                    candidates.append(_change(
                        "medium",
                        f"grep -f 读取敏感文件 {value}，"
                        "保守按变更走审批"))
                    break
        if verb in _CONTENT_VERBS or verb == "dd":
            for token in rest:
                # dd if=<设备> 与 cat <设备> 同口径抬 high
                path = token[3:] if verb == "dd" and \
                    token.startswith("if=") else token
                issue = _device_read_issue(path)
                if issue and not (bounded_read and issue[1].startswith(
                        "读取无限设备")):
                    candidates.append(_change(
                        issue[0],
                        f"{issue[1]}，保守按变更走审批"))
                    break
    # 挂死形态（timeout 限时 ≤120 秒包装豁免）
    bounded = _timeout_bounded_seconds(seg)
    if bounded is None or bounded > 120:
        hang = _hang_issue(verb, rest)
        if hang:
            candidates.append(_change(
                "medium", f"{hang}，保守按变更走审批"
                          "（或用 timeout 限时包装）"))
    # printf -v 改 shell 变量（可改 PATH 影响后续段解析）
    if verb == "printf" and any(
            re.fullmatch(r"-[a-zA-Z]*v", t) or t == "-v"
            for t in rest):
        candidates.append(_change(
            "medium", "printf -v 修改 shell 变量，保守按变更走审批"))
    # test/[[ 算术比较对操作数做算术求值（递归执行面）
    if verb in ("test", "[", "[[") and any(
            t in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge")
            for t in rest):
        candidates.append(_change(
            "high", "test 算术比较求值操作数，保守按变更走审批"))
    if verb in ("uniq", "xxd"):
        # glob/花括号展开可能变出第二个位置参数（uniq {in,out}、
        # uniq *、xxd * 的第二文件即写目标）；引号内字面量已掩码
        masked = _mask_shell(seg)
        if re.search(r"[*?]|\{[^}]*,[^}]*\}", masked):
            candidates.append(_change(
                "medium",
                f"{verb} 参数含 glob/花括号展开，展开后位置参数"
                "个数无法核实，保守按变更走审批"))
    if verb in _SPECIAL_VERBS:
        special_result = _SPECIAL_VERBS[verb](rest)
        if verb == "ip" and bounded is not None and bounded <= 120 \
                and special_result["classification"] == "change" \
                and "monitor 持续监听" in special_result["reason"]:
            special_result = _readonly("ip monitor（timeout 限时）")
        candidates.append(special_result)
    elif verb in ("docker", "systemctl", "kubectl", "ray", "pip",
                  "pip3"):
        candidates.append(_classify_subcommand_tool(verb, rest))
    elif verb in ("hostnamectl", "timedatectl", "localectl"):
        candidates.append(_classify_ctl(verb, rest))
    elif verb in _WHITELIST_CHECKS:
        candidates.append(_WHITELIST_CHECKS[verb](rest))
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
    if re.search(r"[【\[<（(]\s*待[\u200b\u200c\u200d\ufeff]*填",
                 text) or re.search(
            r"待[\u200b\u200c\u200d\ufeff]*填\s*[:：]", text):
        return {"classification": "change", "risk": "medium",
                "reason": "含占位参数，批准前必须补齐",
                "blocked_label": "", "placeholder": True}
    # 分类入口先把 $'...'/$"..." 规范化为普通引号形态，各扫描器
    # 共用同一词法（ANSI-C 引号脱同步根治）；注释内不解码。
    text, unclosed_quote = _decode_ansi_c_full(text)
    segments = _split_segments(text)
    for segment in segments:
        label = _catastrophic_label(segment)
        if label:
            return {"classification": "dangerous", "risk": "critical",
                    "reason": label, "blocked_label": label}
    if unclosed_quote:
        return {"classification": "change", "risk": "medium",
                "reason": "引号未闭合，无法确认命令边界，保守按变更走审批",
                "blocked_label": ""}
    if len(text) > 16000:
        # 超长命令分类成本与审批可读性闸门：判变更走审批
        # （灾难级已在上方先行判定，不因超长降级）
        return {"classification": "change", "risk": "medium",
                "reason": "命令超长（>16000 字符），保守按变更走审批",
                "blocked_label": ""}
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
