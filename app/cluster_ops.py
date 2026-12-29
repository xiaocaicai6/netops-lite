"""集群运维能力（v3.0）：fabric 核查、推理服务生命周期、测速、集群巡检。

定位：通用工具与判定逻辑，供模型自由调用、供 UI 按钮生成提案；
不是固定部署流程。变更动作（启停服务、部署、改 fabric）一律生成
跨目标审批事务（transactions.py），本模块只负责只读核查、状态判定
与提案阶段数据的构造。

测速口径（防假吞吐）：先预热；token 数取响应 usage.completion_tokens
除以耗时，不数流式 chunk；输出 sanity 检查（单 token 塌缩/整段重复
判失败，不看 tok/s）；标注并发与上下文。
"""
import ipaddress
import json
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

from . import alerts, db, platform_log, targets
from .devices.transport import make_transport
from .host_transport import (is_metadata_host, run_host_command)


# ------------------------------------------------------------ fabric 核查
def parse_ib_write_bw(output: str) -> dict:
    """解析 ib_write_bw 输出：BW average Gb/sec（或 MB/sec 换算）。"""
    m = re.search(r"BW average[:\s]+([\d.]+)\s*Gb/sec", output or "")
    if m:
        return {"gbps": float(m.group(1)), "parsed": True}
    m = re.search(r"^\s*65536\s+\d+\s+([\d.]+)\s+([\d.]+)", output or "",
                  re.M)
    if m:
        return {"gbps": round(float(m.group(2)) * 8 / 1000, 2),
                "parsed": True}
    return {"gbps": None, "parsed": False}


def _mikrotik_bridge_ports(output: str) -> list[dict]:
    """解析 RouterOS bridge port：接口名 + 标志 + HW 列，绑状态。

    表格形态 ``0  H qsfp28-1-1  bridge1  yes  1``（标志可缺省，
    如无标志的 ether1 行）；detail 形态 ``interface=.. bridge=..
    hw-offload=yes disabled=no``。标志 X=DISABLED、I=INACTIVE、
    H=HW-OFFLOAD：XH/IH 是禁用/不活动的硬件卸载口，不得计入
    可用 hw port。返回 [{interface, flags, hw_offload, disabled,
    inactive}]，hw_offload 需 H 标志且 HW 列不为 no。
    """
    ports = []
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") \
                or stripped.lower().startswith("flags:"):
            continue
        if "interface=" in stripped:
            kv = dict(re.findall(r"([\w-]+)=([^\s]+)", stripped))
            name = kv.get("interface", "")
            if not name:
                continue
            disabled = kv.get("disabled", "").lower() in ("yes", "true")
            inactive = kv.get("inactive", "").lower() in ("yes", "true")
            hw = kv.get("hw-offload", kv.get("hw", "")).lower() \
                in ("yes", "true")
            ports.append({"interface": name, "flags": "",
                          "hw_offload": hw, "disabled": disabled,
                          "inactive": inactive})
            continue
        tokens = stripped.split()
        if not tokens or not tokens[0].isdigit() or len(tokens) < 3:
            continue
        idx = 1
        flags = ""
        if re.fullmatch(r"[XIDHF]+", tokens[idx]):
            flags = tokens[idx]
            idx += 1
        if idx >= len(tokens):
            continue
        name = tokens[idx]
        rest = tokens[idx + 1:]
        hw_column = None
        for token in rest:
            if token.lower() in ("yes", "no"):
                hw_column = token.lower() == "yes"
                break
        hw = ("H" in flags) and hw_column is not False
        ports.append({"interface": name, "flags": flags,
                      "hw_offload": hw,
                      "disabled": "X" in flags,
                      "inactive": "I" in flags})
    return ports


def _mikrotik_bridge_hw_ports(output: str) -> list[str]:
    """可用（未禁用/未不活动）的 HW-OFFLOAD bridge 接口名。"""
    return [port["interface"] for port in _mikrotik_bridge_ports(output)
            if port["hw_offload"] and not port["disabled"]
            and not port["inactive"]]


def _mikrotik_interface_rows(output: str) -> dict:
    """解析 RouterOS 接口回显：{name: {flags, actual_mtu, l2mtu,
    disabled, running}}，状态与 MTU 绑到具体接口对象。

    表格形态 ``1 RS qsfp28-1-1 ether 9000 9216 9216 MAC``：
    数字列依次 ACTUAL-MTU/L2MTU/MAX-L2MTU。detail 形态
    ``name=.. actual-mtu=.. l2mtu=.. disabled=no running=yes``。
    标志 X=DISABLED、R=RUNNING：无 R 视为 DOWN。
    """
    rows = {}
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") \
                or stripped.lower().startswith("flags:"):
            continue
        if "name=" in stripped and ("l2mtu=" in stripped.lower()
                                     or "actual-mtu=" in stripped.lower()
                                     or "mtu=" in stripped.lower()):
            kv = {k.lower(): v for k, v in
                  re.findall(r"([\w-]+)=([^\s]+)", stripped)}
            name = kv.get("name", "")
            if not name:
                continue

            def _int(key):
                value = kv.get(key, "")
                return int(value) if value.isdigit() else None

            rows[name] = {
                "flags": "",
                "actual_mtu": _int("actual-mtu") or _int("mtu"),
                "l2mtu": _int("l2mtu"),
                "disabled": kv.get("disabled", "").lower()
                in ("yes", "true"),
                "running": kv.get("running", "").lower()
                in ("yes", "true")}
            continue
        tokens = stripped.split()
        if not tokens or not tokens[0].isdigit() or len(tokens) < 4:
            continue
        idx = 1
        flags = ""
        if re.fullmatch(r"[XDRS]+", tokens[idx]):
            flags = tokens[idx]
            idx += 1
        if idx + 1 >= len(tokens):
            continue
        name = tokens[idx]
        numeric = []
        for token in tokens[idx + 2:]:  # 跳过 TYPE 列
            if token.isdigit():
                numeric.append(int(token))
            elif numeric:
                break
        if len(numeric) < 2:
            # 无 ACTUAL/L2 两列证据：记录行但 MTU 未知，不冒充
            rows.setdefault(name, {"flags": flags, "actual_mtu": None,
                                   "l2mtu": None,
                                   "disabled": "X" in flags,
                                   "running": "R" in flags})
            continue
        rows[name] = {"flags": flags, "actual_mtu": numeric[0],
                      "l2mtu": numeric[1],
                      "disabled": "X" in flags,
                      "running": "R" in flags}
    return rows


def _mikrotik_l2mtu_values(output: str, interface_names=None) -> list[int]:
    """指定接口的 L2MTU 列表（兼容旧调用；判定请用接口行绑定）。"""
    rows = _mikrotik_interface_rows(output)
    wanted = list(interface_names or rows.keys())
    return [rows[name]["l2mtu"] for name in wanted
            if name in rows and rows[name]["l2mtu"] is not None]


def parse_ping(output: str, expected_sent: int | None = None) -> dict:
    """解析 ping 汇总并交叉核对 sent/received/loss/duplicates。

    ok 口径（保守）：sent>0、received==sent、loss==0、无 duplicates/
    errors，且 loss 与 sent/received 推算值一致（容忍打印取整）。
    received>sent（重复包）或 received<sent 而 loss 报 0 等自相矛盾
    的汇总一律不 ok——不能只看 loss 一项就报全通。
    给 expected_sent（请求包数，如 ping -c 3）时 sent 必须与之
    相等：sent=1/received=1/loss=0 这类截断汇总不算全通，
    sent_matches=False 供调用方判 unknown/warn。
    """
    m = re.search(r"(\d+) packets transmitted, (\d+) received"
                  r"(?:, \+(\d+) duplicates)?"
                  r"(?:, \+(\d+) errors)?"
                  r", ([\d.]+)% packet loss", output or "")
    if not m:
        return {"parsed": False, "ok": False,
                "expected_sent": expected_sent, "sent_matches": False}
    sent, received = int(m.group(1)), int(m.group(2))
    duplicates = int(m.group(3) or 0)
    errors = int(m.group(4) or 0)
    loss = float(m.group(5))
    if sent > 0 and received <= sent:
        expected_loss = (sent - received) / sent * 100
        # ping 打印 loss 多为整数或一位小数，容忍取整误差
        consistent = abs(loss - expected_loss) <= 0.6
    else:
        consistent = False
    sent_matches = expected_sent is None or sent == expected_sent
    ok = (sent > 0 and received == sent and loss == 0
          and duplicates == 0 and errors == 0 and consistent
          and sent_matches)
    return {"parsed": True, "sent": sent, "received": received,
            "duplicates": duplicates, "errors": errors,
            "loss_percent": loss, "consistent": consistent,
            "expected_sent": expected_sent,
            "sent_matches": sent_matches, "ok": ok}


_COLLECTION_ERROR_RE = re.compile(
    r"(?i)(command not found|bad command name|unknown command|"
    r"unrecognized command|syntax error|no such file or directory|"
    r":\s*not found\b|permission denied|^\s*failure[: ])",
    re.M)


def _collection_error(output: str) -> str:
    """采集输出中的命令级错误标记；命中返回标记文本，否则空串。"""
    m = _COLLECTION_ERROR_RE.search(output or "")
    return m.group(0).strip() if m else ""


def _parse_ip_link(output: str) -> dict:
    """解析 ``ip link show``：{iface: {flags, mtu, state, up}}。

    up 需标志含 UP 且 state 不是 DOWN（LOWER_UP/UNKNOWN 的
    回环类不算 fabric 口 Up）；接口名剥掉 @parent 后缀。
    """
    rows = {}
    for line in (output or "").splitlines():
        m = re.match(r"\s*\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<([^>]*)>\s+"
                     r"mtu\s+(\d+).*?\bstate\s+(\S+)", line)
        if not m:
            continue
        flags = m.group(2).split(",")
        state = m.group(4).upper()
        rows[m.group(1)] = {
            "flags": flags, "mtu": int(m.group(3)), "state": state,
            "up": "UP" in flags and state != "DOWN"}
    return rows


def _normalize_ip_text(text: str) -> str:
    try:
        return str(ipaddress.ip_address((text or "").strip()))
    except ValueError:
        return (text or "").strip().lower()


def _parse_gid_entries(output: str) -> list[dict]:
    """解析 show_gids 的 v2 条目：[{device, port, index, gid,
    gid_ip, ipv4, mismatch}]。

    GID 本体必须绑定 fabric IP：IPv4 fabric 的 GID 须为
    ::ffff:a.b.c.d 且内嵌 IPv4 与 IPv4 列一致；fe80::1、
    2001:db8::1 等非 IPv4 映射形态 gid_ip 记 GID 本身，
    调用方与 fabric IP 比对不相等即判问题，不得只看 IPv4 列。
    """
    entries = []
    for line in (output or "").splitlines():
        m = re.match(r"\s*(\S+)\s+(\d+)\s+(\d+)\s+(\S+)\s+"
                     r"(\d+\.\d+\.\d+\.\d+)\s+v2\b", line)
        if not m:
            continue
        gid, ipv4 = m.group(4), m.group(5)
        embedded = gid.rsplit(":", 1)[-1] if ":" in gid else ""
        is_v4_mapped = bool(re.fullmatch(
            r"(?i)(?:::ffff:|(?:0{1,4}:){5}ffff:)"
            r"\d+\.\d+\.\d+\.\d+", gid))
        if not is_v4_mapped:
            # 十六进制 IPv4 映射形态 ::ffff:c0a8:0101 /
            # 0000:...:ffff:c0a8:0101 同样解出内嵌 IPv4 绑定
            # 只认合法 ::ffff:xxxx:xxxx 或全展开
            # 0:0:0:0:0:ffff:xxxx:xxxx；截断形态
            # （ffff:0a14:010b、0:ffff:...）不是 IPv4 映射 GID
            hex_m = re.fullmatch(
                r"(?i)(?:::ffff:|(?:0{1,4}:){5}ffff:)"
                r"([0-9a-f]{1,4}):([0-9a-f]{1,4})", gid)
            if hex_m:
                hi, lo = int(hex_m.group(1), 16), int(hex_m.group(2), 16)
                embedded = (f"{hi >> 8}.{hi & 0xFF}."
                            f"{lo >> 8}.{lo & 0xFF}")
                is_v4_mapped = True
        gid_ip = embedded if is_v4_mapped else _normalize_ip_text(gid)
        entries.append({
            "device": m.group(1), "port": int(m.group(2)),
            "index": int(m.group(3)),
            "gid": gid, "gid_ip": gid_ip, "ipv4": ipv4,
            # GID 本体非 ::ffff: IPv4 映射一律 mismatch（fe80::、
            # 裸 IPv4、IPv6 fabric 形态都不算 RoCE v2 IPv4 GID）
            "mismatch": not is_v4_mapped or embedded != ipv4})
    return entries


def _hca_core(name: str) -> str:
    """HCA 名归一核心：PCI 形态剥前缀，序号型精确绑定不碰撞。

    rocep1s0f0 / rocnp1s0f0np0 / enp1s0f0np0 / roceP2p1s0f0 /
    enP2p1s0f0np0 同一物理口在 show_gids、ibdev2netdev、
    ip link 三处命名不同，剥 roce/roc/en 前缀、npN 后缀与
    前导 n 后比 PCI 核心（p1s0f0 / p2p1s0f0）；PCI 域前缀
    （0000:、pci）同样剥掉。序号型（mlx5_0、ib0、roce0）不剥
    前缀冒充同一核心——mlx5_0 与 ib0 是不同命名空间，核心
    保留全名精确绑定，避免序号碰撞误绑。"""
    text = (name or "").strip().lower()
    text = re.sub(r"^[0-9a-f]{4}:", "", text)
    if text.startswith("pci"):
        text = text[3:].lstrip("-_")
    m = re.fullmatch(
        r"(?:roce|roc|en)?n?((?:p\d+)?p\d+s\d+f\d+)(?:np\d+)?",
        text)
    if m:
        return m.group(1)
    return text


def fabric_checks(cluster_id, fernet_key=None, username="",
                  include_ping: bool = True) -> dict:
    """只读 fabric 核查：交换机桥/MTU、节点接口/RDMA/GID、巨帧 ping 矩阵。

    全部只读命令；判定通用（换品牌交换机/换节点数成立）：链路 Up、
    MTU≥9000、GID 索引各台一致、巨帧 ping 全通。

    证据口径（防假 ok）：无数据、采集失败（exit_code 非 0/None、
    超时、输出含 command not found 等错误标记）、只解析到子集
    （L2MTU 未覆盖全部 hw port、部分节点缺 MTU/GID、ping 未测满
    期望对数）一律不得报 ok——标 unknown/warn/crit 并进 anomalies。
    顶层 ok 仅当每一项 check 均为 ok（证据齐全）时才为 True；
    warn/unknown/crit 任一出现即 False。

    anomalies 的 level 只用 warn/crit：alerts.raise_alert 只支持
    info/warn/crit（unknown 会被强制降为 warn），故 unknown 的
    check 在 anomaly 里 level=warn、另带 status="unknown" 保留原判。
    """
    cluster = targets.get_cluster(cluster_id)
    members = cluster.get("members") or []
    checks: list[dict] = []
    anomalies: list[dict] = []

    def add(name, status, detail):
        checks.append({"name": name, "status": status, "detail": detail})
        if status in ("warn", "crit", "unknown"):
            anomalies.append({
                "level": "warn" if status == "unknown" else status,
                "status": status, "category": "fabric",
                "message": f"{name}：{detail}"})

    # 交换机侧（只读）
    switch_id = cluster.get("switch_device_id")
    if switch_id:
        dev = db.query_one("SELECT * FROM devices WHERE id=?", (switch_id,))
        if not dev:
            add("交换机核查", "unknown",
                f"绑定的交换机设备 id={switch_id} 不存在，无采集证据")
        else:
            from .crypto import decrypt_text
            password = ""
            if dev.get("password_enc") and fernet_key:
                try:
                    password = decrypt_text(fernet_key,
                                            dev["password_enc"]) or ""
                except Exception:  # noqa: BLE001
                    password = ""
            vendor = (dev.get("vendor") or "").lower()
            cmds = (["/interface/bridge/port/print",
                     "/interface/print"]
                    if vendor == "mikrotik" else
                    ["display interface brief"])
            try:
                with make_transport(dev, password) as transport:
                    outputs = {c: transport.run_command(c) for c in cmds}
                bridge_out = outputs.get(cmds[0], "") or ""
                if vendor == "mikrotik":
                    bridge_err = _collection_error(bridge_out)
                    if not bridge_out.strip() or bridge_err:
                        hw_ports = []
                        add("交换机桥硬件卸载", "unknown",
                            "bridge port 采集输出为空" if not bridge_out.strip()
                            else f"bridge port 采集报错（{bridge_err}），"
                                 "无硬件卸载证据")
                    else:
                        bridge_ports = _mikrotik_bridge_ports(bridge_out)
                        hw_ports = [port["interface"]
                                    for port in bridge_ports
                                    if port["hw_offload"]
                                    and not port["disabled"]
                                    and not port["inactive"]]
                        # XH/IH：带 H 但禁用/不活动的口不得算可用，
                        # 且只要存在这类 fabric 口本项就不报 ok
                        bad_ports = [port["interface"]
                                     for port in bridge_ports
                                     if port["hw_offload"]
                                     and (port["disabled"]
                                          or port["inactive"])]
                        hw = len(hw_ports)
                        if bad_ports:
                            add("交换机桥硬件卸载", "warn",
                                f"可用 HW-OFFLOAD 口 {hw} 个"
                                f"（期望 ≥{len(members)}），但 "
                                f"{'、'.join(bad_ports)} 为禁用/不活动"
                                "（XH/IH），fabric 路径未全通")
                        else:
                            add("交换机桥硬件卸载",
                                "ok" if hw >= max(1, len(members))
                                else "warn",
                                f"可用 HW-OFFLOAD 口 {hw} 个"
                                f"（期望 ≥{len(members)}）")
                    iface_out = outputs.get(cmds[1], "") or ""
                    iface_err = _collection_error(iface_out)
                    iface_rows = _mikrotik_interface_rows(iface_out)
                    if not iface_out.strip() or iface_err:
                        add("交换机 L2MTU", "unknown",
                            "接口采集输出为空" if not iface_out.strip()
                            else f"接口采集报错（{iface_err}），"
                                 "无 L2MTU 证据")
                    elif not hw_ports:
                        add("交换机 L2MTU", "unknown",
                            "无可用 hw port 可绑定接口行，"
                            "L2MTU 无法判定")
                    else:
                        # 状态与 MTU 绑到每个 hw port 的接口行：
                        # DOWN/禁用、ACTUAL-MTU<9000、L2MTU<9216、
                        # 缺行任一出现本项不 ok，无关接口的大 MTU
                        # 不能冒充 fabric 口。
                        problems, missing = [], []
                        for port_name in hw_ports:
                            row = iface_rows.get(port_name)
                            if row is None or row["l2mtu"] is None \
                                    or row["actual_mtu"] is None:
                                missing.append(port_name)
                                continue
                            if row["disabled"] or not row["running"]:
                                problems.append(
                                    f"{port_name} 接口 DOWN/禁用")
                            if row["actual_mtu"] < 9000:
                                problems.append(
                                    f"{port_name} ACTUAL-MTU="
                                    f"{row['actual_mtu']}（期望 9000）")
                            if row["l2mtu"] < 9216:
                                problems.append(
                                    f"{port_name} L2MTU={row['l2mtu']}"
                                    "（期望 ≥9216）")
                        covered = len(hw_ports) - len(missing)
                        if problems:
                            add("交换机 L2MTU", "warn",
                                "；".join(problems)
                                + (f"；且 {'、'.join(missing)} 未解析到"
                                   "接口行" if missing else ""))
                        elif missing:
                            add("交换机 L2MTU", "unknown",
                                f"L2MTU 只解析到 {covered}/"
                                f"{len(hw_ports)} 个 hw port，"
                                f"{'、'.join(missing)} 未覆盖，"
                                "需人工核对")
                        else:
                            add("交换机 L2MTU", "ok",
                                "全部 hw port 接口 UP、ACTUAL-MTU "
                                f"{min(iface_rows[n]['actual_mtu'] for n in hw_ports)}、"
                                f"最小 L2MTU "
                                f"{min(iface_rows[n]['l2mtu'] for n in hw_ports)}"
                                f"（覆盖 {covered}/{len(hw_ports)} 个"
                                " hw port）")
                elif not bridge_out.strip() or _collection_error(bridge_out):
                    add("交换机接口状态", "unknown",
                        "交换机采集输出为空或报错，无接口状态证据")
                else:
                    add("交换机接口状态", "unknown",
                        "非 MikroTik 交换机，接口回显已采集，"
                        "速率/MTU 请结合回显判定")
            except Exception as e:  # noqa: BLE001
                add("交换机核查", "crit", f"采集失败：{e}")
    else:
        add("高速交换机", "warn", "集群未绑定高速交换机设备")

    # 节点侧（只读）
    gid_by_member: dict = {m["id"]: [] for m in members}
    gid_context: dict = {}  # member id -> {rdma: {hca: iface}, ip_owner}
    fabric_ip_by_host: dict[int, list[str]] = {}
    for member in members:
        row = targets.get_host_row(member["id"])
        password = targets.host_password(row, fernet_key)
        fabric_ip_by_host[member["id"]] = member.get("fabric_ips") or []
        try:
            result = run_host_command(
                row, "ip link show; ip -br addr; ibdev2netdev; "
                     "show_gids",
                password, timeout=30)
        except Exception as e:  # noqa: BLE001
            add(f"节点 {member['name']}", "crit", f"采集失败：{e}")
            continue
        out = result.get("output") or ""
        exit_code = result.get("exit_code")
        err_marker = _collection_error(out)
        if err_marker or exit_code not in (0, None):
            # 命令级失败（如 show_gids 未安装）：整节点证据不可信，
            # 不再基于残缺输出报 MTU/RDMA ok。
            reason = (f"输出含错误标记「{err_marker}」" if err_marker
                      else f"exit_code={exit_code}")
            add(f"节点 {member['name']}", "crit",
                f"采集命令失败（{reason}），节点 fabric 状态未知")
            continue
        if result.get("timeout") or exit_code is None:
            add(f"节点 {member['name']}", "warn",
                "采集超时或未取得 exit_code，节点 fabric 证据不完整")
            continue
        rdma = [(dev, int(port), iface, state) for dev, port,
                iface, state in re.findall(
                    r"(\S+)\s+port\s+(\d+)\s+==>\s+(\S+)\s+"
                    r"\((Up|Down)\)", out)]
        link_rows = _parse_ip_link(out)
        # MTU 绑对象（5-3）：只看 ibdev2netdev 映射的 fabric
        # 网口本身的状态与 MTU；无关接口 mtu 9000 不能冒充，
        # 映射口 DOWN/缺行/MTU<9000 均不得 ok。无 RDMA 映射时
        # 无法绑定对象，判 unknown 不猜。
        fabric_ifaces = []
        for _dev, _port, iface, _state in rdma:
            if iface not in fabric_ifaces:
                fabric_ifaces.append(iface)
        # fabric IP 归属接口（ip -br addr）作第二重绑定证据
        member_fabric_ips = [str(ip) for ip in
                             (member.get("fabric_ips") or [])]
        owner_ifaces, assigned_ips, addr_seen = [], set(), False
        ip_owner: dict[str, str] = {}
        for line in out.splitlines():
            addr_m = re.match(r"(\S+)\s+(UP|DOWN|UNKNOWN)\s+(.*)$",
                              line.strip())
            if not addr_m:
                continue
            addr_seen = True
            line_ips = re.findall(r"(\d+\.\d+\.\d+\.\d+)(?:/\d+)?",
                                  addr_m.group(3))
            hits = [ip for ip in line_ips if ip in member_fabric_ips]
            if hits:
                assigned_ips.update(hits)
                for hit in hits:
                    ip_owner[hit] = addr_m.group(1)
                if addr_m.group(1) not in owner_ifaces:
                    owner_ifaces.append(addr_m.group(1))
        if not fabric_ifaces and owner_ifaces:
            fabric_ifaces = owner_ifaces
        if not fabric_ifaces:
            add(f"节点 {member['name']} 高速接口 MTU", "unknown",
                "ibdev2netdev 无 RDMA→网口映射，无法绑定 fabric "
                "接口判定 MTU，需人工核对")
        else:
            problems, missing = [], []
            extra_owners = [iface for iface in owner_ifaces
                            if iface not in fabric_ifaces]
            if extra_owners:
                problems.append(
                    f"fabric IP 在 {'、'.join(extra_owners)} 上，"
                    "与 RDMA 映射接口不一致")
            if addr_seen and member_fabric_ips:
                unassigned = [ip for ip in member_fabric_ips
                              if ip not in assigned_ips]
                if unassigned:
                    problems.append(
                        f"fabric IP {'/'.join(unassigned)} "
                        "未分配到任何接口")
            for iface in fabric_ifaces:
                row = link_rows.get(iface)
                if row is None:
                    missing.append(iface)
                    continue
                if not row["up"]:
                    problems.append(
                        f"{iface} 接口 DOWN（state={row['state']}）")
                if row["mtu"] < 9000:
                    problems.append(
                        f"{iface} MTU={row['mtu']}（期望 9000）")
            if problems:
                add(f"节点 {member['name']} 高速接口 MTU", "warn",
                    "；".join(problems)
                    + (f"；且 {'、'.join(missing)} 未在 ip link "
                       "回显中" if missing else ""))
            elif missing:
                add(f"节点 {member['name']} 高速接口 MTU", "unknown",
                    f"fabric 接口 {'、'.join(missing)} 未在 ip link "
                    "回显中，MTU 无法判定")
            elif member_fabric_ips and not addr_seen:
                add(f"节点 {member['name']} 高速接口 MTU", "unknown",
                    "ip addr 证据缺失，fabric IP 归属接口无法判定，"
                    "MTU 绑定不完整")
            else:
                add(f"节点 {member['name']} 高速接口 MTU", "ok",
                    "fabric 接口 "
                    + "、".join(f"{iface} UP/mtu "
                                f"{link_rows[iface]['mtu']}"
                                for iface in fabric_ifaces))
        down = [f"{dev_name} port {port}"
                for dev_name, port, _iface, state in rdma
                if state == "Down"]
        if down:
            add(f"节点 {member['name']} RDMA 链路", "crit",
                f"Down 的 RDMA 设备：{down}")
        elif rdma:
            add(f"节点 {member['name']} RDMA 链路", "ok",
                f"RDMA 设备均 Up（{len(rdma)} 条）")
        else:
            add(f"节点 {member['name']} RDMA 链路", "unknown",
                "ibdev2netdev 无 Up/Down 证据，RDMA 链路状态未知")
        gid_by_member[member["id"]] = _parse_gid_entries(out)
        gid_context[member["id"]] = {
            # (device, port) 精确绑定：双口 HCA 的 port1/port2
            # 分别绑各自网口，不能只按 device 名取最后一个
            "rdma": {(dev, port): iface
                     for dev, port, iface, _st in rdma},
            "ip_owner": ip_owner, "addr_seen": addr_seen}
    # GID 一致性（5-2）：索引一致还不够——每条 v2 GID 的 IP
    # 必须等于该节点已注册 fabric IP，且每个 fabric IP 都要有
    # 对应 GID；外来/陈旧 IP（如两台都写同一 IP、IP 互换）
    # 判 crit，缺证据/缺覆盖判 unknown。
    # 跨节点 fabric IP 唯一性：两节点同 IP 时 GID/ping 都会
    # 指向错误节点，单独判 crit 不报 ok
    ip_owners: dict[str, list[str]] = {}
    for member in members:
        for ip in member.get("fabric_ips") or []:
            ip_owners.setdefault(_normalize_ip_text(str(ip)),
                                 []).append(member["name"])
    duplicates = {ip: names for ip, names in ip_owners.items()
                  if len(names) > 1}
    if duplicates:
        add("fabric IP 唯一性", "crit",
            "；".join(f"fabric IP {ip} 同时注册在 "
                      f"{'、'.join(names)}" for ip, names
                      in sorted(duplicates.items()))
            + "，跨节点地址冲突，集合通信会串话")
    gid_problems, gid_unknown = [], []
    matched_indexes = set()
    for member in members:
        entries = gid_by_member.get(member["id"]) or []
        fabric_ips = [str(ip) for ip in
                      (member.get("fabric_ips") or [])]
        if not entries:
            gid_unknown.append(f"{member['name']} 无 v2 GID 证据")
            continue
        if not fabric_ips:
            gid_unknown.append(
                f"{member['name']} 未注册 fabric IP，GID IP 无法核对")
            continue
        matched_ips = set()
        fabric_norm = {_normalize_ip_text(ip): ip for ip in fabric_ips}
        context = gid_context.get(member["id"]) or {}
        rdma_map = context.get("rdma") or {}
        ip_owner = context.get("ip_owner") or {}
        for entry in entries:
            gid_ip = entry.get("gid_ip") or entry["ipv4"]
            if gid_ip not in fabric_norm:
                gid_problems.append(
                    f"{member['name']} GID 索引 {entry['index']} 的 "
                    f"GID 本体 {entry['gid']}（{gid_ip}）不等于该节点 "
                    f"fabric IP {'/'.join(fabric_ips)}")
                continue
            if entry["mismatch"]:
                gid_problems.append(
                    f"{member['name']} GID 索引 {entry['index']} 的 "
                    f"GID 本体 {entry['gid']} 非 ::ffff: IPv4 映射"
                    f"或与 IPv4 列 {entry['ipv4']} 不一致")
                continue
            # GID 绑 HCA/接口：条目 (device, port) 须精确命中
            # ibdev2netdev 映射（PCI 形态核心归一后仍须 port
            # 相同、候选唯一），且其网口须是该 fabric IP 的
            # 归属接口；addr 证据缺失时归属无法判定判 unknown。
            fabric_ip = fabric_norm[gid_ip]
            hca_iface = None
            if not rdma_map:
                gid_unknown.append(
                    f"{member['name']} 无 RDMA→网口映射，GID 索引 "
                    f"{entry['index']} 绑定 HCA/接口无法判定")
                continue
            if rdma_map:
                key = (entry["device"], entry["port"])
                if key in rdma_map:
                    hca_iface = rdma_map[key]
                else:
                    core = _hca_core(entry["device"])
                    candidates = [
                        iface for (device, port), iface
                        in rdma_map.items()
                        if port == entry["port"]
                        and _hca_core(device) == core]
                    if len(candidates) == 1:
                        hca_iface = candidates[0]
                    elif len(candidates) > 1:
                        gid_problems.append(
                            f"{member['name']} GID 索引 "
                            f"{entry['index']} 的 HCA "
                            f"{entry['device']} port {entry['port']} "
                            "核心归一后候选不唯一，绑定歧义")
                        continue
                if hca_iface is None:
                    gid_problems.append(
                        f"{member['name']} GID 索引 {entry['index']} 在 "
                        f"未知 HCA {entry['device']} port "
                        f"{entry['port']} 上，与 RDMA 映射 "
                        f"{'/'.join(sorted(f'{d} port {pt}' for d, pt in rdma_map))} 不一致")
                    continue
            owner = ip_owner.get(fabric_ip)
            if hca_iface and not owner:
                gid_unknown.append(
                    f"{member['name']} fabric IP {fabric_ip} "
                    "归属接口无 addr 证据，GID 绑定无法判定")
                continue
            if owner and hca_iface and owner != hca_iface:
                gid_problems.append(
                    f"{member['name']} GID 索引 {entry['index']} 的 "
                    f"HCA {entry['device']} 对应网口 {hca_iface}，"
                    f"但 fabric IP {fabric_ip} 在 {owner} 上，"
                    "GID 与接口不绑定")
                continue
            matched_ips.add(fabric_ip)
            matched_indexes.add(entry["index"])
        uncovered = [ip for ip in fabric_ips if ip not in matched_ips]
        if uncovered and not any(member["name"] in problem
                                 for problem in gid_problems):
            gid_unknown.append(
                f"{member['name']} fabric IP {'/'.join(uncovered)} "
                "无对应 v2 GID")
    if len(matched_indexes) > 1:
        gid_problems.append(
            f"各节点匹配 GID 索引集合 {sorted(matched_indexes)} 不一致")
    if gid_problems:
        add("RoCE GID 索引一致性", "crit",
            "；".join(gid_problems)
            + (f"；且 {'；'.join(gid_unknown)}" if gid_unknown else "")
            + "（集合通信会挂起）")
    elif gid_unknown or not members:
        add("RoCE GID 索引一致性", "unknown",
            "；".join(gid_unknown) if gid_unknown else
            "集群无成员，GID 一致性无法确认")
    else:
        add("RoCE GID 索引一致性", "ok",
            f"各节点 GID 索引 {sorted(matched_indexes)} 一致且 GID IP "
            f"均等于各自 fabric IP（{len(members)}/{len(members)} 台）")

    # 巨帧 ping 矩阵（只读；5-1）：每对节点测全部已注册
    # fabric IP（双路径两条都测，第二条断了不能报全通）；
    # 单成员/无成员明确标未测；sent 与请求包数（-c 3）不符
    # 或汇总缺失判 unknown/warn，不报全通也不误报 crit。
    if include_ping and len(members) < 2:
        add("巨帧 ping 矩阵", "unknown",
            f"集群只有 {len(members)} 个成员，巨帧 ping 未测，"
            "不能报全通")
    elif include_ping:
        failures, unknowns, untested = [], [], []
        tested = 0
        expected = 0
        for src in members:
            row = targets.get_host_row(src["id"])
            password = targets.host_password(row, fernet_key)
            for dst in members:
                if dst["id"] == src["id"]:
                    continue
                dst_ips = []
                for ip in fabric_ip_by_host.get(dst["id"]) or []:
                    ip = str(ip).strip()
                    if ip and ip not in dst_ips:
                        dst_ips.append(ip)
                if not dst_ips:
                    expected += 1
                    untested.append(f"{src['name']}→{dst['name']}"
                                    "（目标未填 fabric IP）")
                    continue
                for dst_ip in dst_ips:
                    expected += 1
                    label = f"{src['name']}→{dst['name']}({dst_ip})"
                    try:
                        ipaddress.ip_address(dst_ip)
                    except ValueError:
                        untested.append(f"{label}（fabric IP 格式非法，"
                                        "未测）")
                        continue
                    tested += 1
                    try:
                        result = run_host_command(
                            row, f"ping -c 3 -M do -s 8972 {dst_ip}",
                            password, timeout=20)
                    except Exception:  # noqa: BLE001
                        unknowns.append(f"{label}（采集异常）")
                        continue
                    output = result.get("output") or ""
                    parsed = parse_ping(output, expected_sent=3)
                    if result.get("timeout") \
                            or result.get("exit_code") is None:
                        unknowns.append(f"{label}（超时/无 exit_code）")
                    elif _collection_error(output):
                        unknowns.append(f"{label}（ping 命令报错，"
                                        "无法判定）")
                    elif not parsed["parsed"]:
                        # 汇总缺失：exit 非 0 是真失败，exit 0
                        # 无汇总证据判 unknown
                        if result.get("exit_code") != 0:
                            failures.append(label)
                        else:
                            unknowns.append(f"{label}（无 ping 汇总）")
                    elif not parsed["sent_matches"]:
                        unknowns.append(
                            f"{label}（sent={parsed['sent']} 与请求"
                            " 3 包不符）")
                    elif not parsed["ok"] \
                            or result.get("exit_code") != 0:
                        failures.append(label)
        if failures:
            add("巨帧 ping 矩阵", "crit",
                f"共测 {tested}/{expected} 条路径，"
                f"失败：{'、'.join(failures)}"
                + (f"；无法判定：{'、'.join(unknowns)}" if unknowns
                   else "")
                + (f"；未测：{'、'.join(untested)}" if untested else ""))
        elif unknowns or untested or tested < expected:
            add("巨帧 ping 矩阵", "unknown",
                f"只确认 {tested - len(unknowns)}/{expected} 条路径全通"
                f"（共测 {tested}/{expected}）"
                + (f"；无法判定：{'、'.join(unknowns)}" if unknowns
                   else "")
                + (f"；未测：{'、'.join(untested)}" if untested else "")
                + "，不能报全通")
        else:
            add("巨帧 ping 矩阵", "ok",
                f"共测 {tested}/{expected} 条路径"
                "（每对节点全部 fabric IP），全通")
    return {"cluster_id": cluster_id, "checks": checks,
            "anomalies": anomalies,
            "ok": bool(checks)
            and all(c["status"] == "ok" for c in checks)}


def nccl_env_check(cluster_id, fernet_key=None) -> dict:
    """只读核查各节点 NCCL/Gloo 环境变量（容器外 env + 预期键）。

    判定（5-8）：预期键缺失、同键各节点值不一致、某键只在
    部分节点出现、采集失败/超时一律进 anomalies 且 ok=False
    （warn 明示，无法判定不报 ok）；全部节点齐全且一致才 ok。
    容器内环境以启动参数为准，此为节点 shell 环境——缺失可能
    是只在容器内设置，故 warn 不 crit，但仍不报 ok。
    """
    cluster = targets.get_cluster(cluster_id)
    expected = ["NCCL_IB_HCA", "NCCL_IB_GID_INDEX", "NCCL_IB_TC",
                "NCCL_SOCKET_IFNAME", "GLOO_SOCKET_IFNAME"]
    nodes, anomalies = [], []

    def anomaly(message):
        anomalies.append({"level": "warn", "status": "warn",
                          "category": "nccl_env", "message": message})

    members = cluster.get("members") or []
    if not members:
        anomaly("集群无成员，NCCL 环境无法核查")
    for member in members:
        row = targets.get_host_row(member["id"])
        error = ""
        try:
            result = run_host_command(
                row, "env | grep -E '^(NCCL|GLOO|VLLM)_'",
                targets.host_password(row, fernet_key), timeout=20)
            output = result.get("output") or ""
            # grep 无匹配 exit=1 且输出为空：是「未设置」证据，
            # 不是采集失败；超时/无 exit_code/报错才是无法判定
            if result.get("timeout") or result.get("exit_code") is None:
                error = "采集超时或未取得 exit_code"
            elif result.get("exit_code") not in (0, 1) \
                    or _collection_error(output):
                error = f"采集失败（exit_code={result.get('exit_code')}）"
            found = {k: v.strip() for k, v in
                     re.findall(r"^([A-Z0-9_]+)=(.*)$", output, re.M)}
        except Exception as e:  # noqa: BLE001
            found, error = {}, f"采集异常：{e}"
        missing = [k for k in expected if k not in found]
        if error:
            anomaly(f"节点 {member['name']} NCCL 环境{error}，"
                    "一致性无法确认")
        elif missing:
            anomaly(f"节点 {member['name']} 缺少环境变量 "
                    f"{'、'.join(missing)}（shell 环境；若只在容器内"
                    "设置请核对启动参数）")
        nodes.append({"host_id": member["id"], "name": member["name"],
                      "env": found, "missing": missing,
                      "ok": not error and not missing,
                      "error": error,
                      "note": "容器内环境以启动参数为准，此为节点 shell 环境"})
    # 跨节点一致性：任一键值不一致或只在部分节点出现都标记
    all_keys = sorted({key for node in nodes for key in node["env"]})
    inconsistent = []
    for key in all_keys:
        values = {node["env"][key] for node in nodes
                  if key in node["env"]}
        present = sum(1 for node in nodes if key in node["env"])
        if len(values) > 1:
            inconsistent.append(key)
            detail = "；".join(
                f"{node['name']}={node['env'].get(key, '（未设置）')}"
                for node in nodes)
            anomaly(f"{key} 各节点不一致：{detail}")
        elif present < len(nodes) and key not in expected:
            inconsistent.append(key)
            anomaly(f"{key} 只在 {present}/{len(nodes)} 个节点设置")
    return {"cluster_id": cluster_id, "expected_keys": expected,
            "nodes": nodes, "anomalies": anomalies,
            "inconsistent_keys": inconsistent,
            "ok": bool(nodes) and not anomalies}


# ------------------------------------------------------------ 推理服务
def _service(cluster: dict) -> dict:
    return cluster.get("service") or {}


def _head_member(cluster: dict) -> dict | None:
    members = cluster.get("members") or []
    return next((m for m in members if m["role"] == "head"),
                members[0] if members else None)


def _mock_service_up(cluster: dict) -> bool:
    from .host_transport import _mock_state
    head = _head_member(cluster)
    if not head:
        return False
    row = targets.get_host_row(head["id"])
    return bool(_mock_state(row).get("service_up"))


def _parse_docker_ps(output: str, container: str) -> dict | None:
    """从 docker ps 输出找精确同名容器行，返回 {name, status}。

    支持 --format '{{.Names}} {{.Image}} {{.Status}}'（名在首）
    与默认表格（名在尾）两种形态；只认整 token 精确相等，
    inference-old/my-inference 等同名前缀/后缀不算命中。
    """
    for line in (output or "").splitlines():
        tokens = line.split()
        if len(tokens) < 2 or tokens[0] == "CONTAINER":
            continue
        if tokens[0].lstrip("/") == container:
            status = " ".join(tokens[2:]) if len(tokens) > 2 else ""
            return {"name": container, "status": status}
        if tokens[-1].lstrip("/") == container and len(tokens) >= 4:
            status_tokens = tokens[2:-1]
            for i, token in enumerate(status_tokens):
                if token in ("Up", "Restarting", "Exited", "Created",
                             "Paused", "Dead", "Removing"):
                    status_tokens = status_tokens[i:]
                    break
            return {"name": container,
                    "status": " ".join(status_tokens)}
    return None


def service_status(cluster_id, fernet_key=None) -> dict:
    """只读：各节点容器状态 + head 服务端口监听。

    判定（5-7）：容器名精确匹配（--filter 锚定正则 + 解析层
    整 token 核对），状态须为 Up 且未 Paused；同名旧容器
    Restarting/Exited 不判 running。采集 exit_code 非 0/None
    或超时判无法确认（container_running=False + anomaly），
    不报 running。
    """
    cluster = targets.get_cluster(cluster_id)
    svc = _service(cluster)
    container = str(svc.get("container") or "inference")
    nodes, anomalies = [], []
    name_valid = bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",
                                   container))
    for member in cluster.get("members") or []:
        row = targets.get_host_row(member["id"])
        running, detail, node_status = False, "", "stopped"
        if not name_valid:
            detail = f"容器名 {container!r} 格式非法，未采集"
            node_status = "unknown"
        else:
            try:
                result = run_host_command(
                    row, "docker ps --filter "
                         f"'name=^/{container}$' "
                         "--format '{{.Names}} {{.Image}} {{.Status}}'",
                    targets.host_password(row, fernet_key), timeout=20)
                output = result.get("output") or ""
                detail = output.strip()[:300]
                if result.get("timeout") \
                        or result.get("exit_code") is None:
                    node_status = "unknown"
                    detail = ("采集超时或未取得 exit_code，容器状态"
                              f"无法确认：{detail}")
                elif result.get("exit_code") != 0:
                    node_status = "unknown"
                    detail = (f"docker ps 失败（exit_code="
                              f"{result.get('exit_code')}）：{detail}")
                else:
                    found = _parse_docker_ps(output, container)
                    if found is None:
                        node_status = "stopped"
                        detail = detail or f"无同名容器 {container}"
                    elif found["status"].startswith("Up") \
                            and "(Paused)" not in found["status"]:
                        running, node_status = True, "running"
                        detail = f"{container} {found['status']}"
                    else:
                        node_status = "stopped"
                        detail = (f"{container} 状态 "
                                  f"{found['status'] or '未知'}，"
                                  "未运行")
            except Exception as e:  # noqa: BLE001
                node_status, detail = "unknown", str(e)[:300]
        if not running:
            anomalies.append({
                "level": "warn", "status": node_status,
                "category": "service",
                "message": f"节点 {member['name']} 容器 {container} "
                           f"未运行/无法确认：{detail[:160]}"})
        nodes.append({"host_id": member["id"], "name": member["name"],
                      "role": member["role"],
                      "container_running": running,
                      "status": node_status, "detail": detail})
    status = ("running" if nodes and all(n["container_running"]
                                         for n in nodes)
              else "partial" if any(n["container_running"] for n in nodes)
              else "stopped")
    return {"cluster_id": cluster_id, "service": svc, "status": status,
            "ok": status == "running", "nodes": nodes,
            "anomalies": anomalies}


def _is_metadata_target(hostname: str) -> bool:
    """云元数据/链路本地目标：推理服务永不在此，一律拒绝。

    元数据集合与归一（IPv6 展开、v4 映射解码、metadata 短名）
    共用 host_transport.is_metadata_host；cluster 通道另加
    链路本地/组播/未指定地址的宽口径。"""
    host = (hostname or "").strip().lower().rstrip(".")
    if is_metadata_host(host):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) \
            and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_link_local or ip.is_multicast
                or ip.is_unspecified)


def _validate_http_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(str(url or ""))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"只允许 http/https 地址：{url!r}")
    if parsed.username or parsed.password:
        raise ValueError("地址不应包含账号密码")
    if _is_metadata_target(parsed.hostname):
        raise ValueError(f"拒绝访问云元数据/链路本地地址："
                         f"{parsed.hostname}")
    return parsed


def _redirect_allowed(original: str, target: str) -> bool:
    """重定向只跟随同源（或同主机 http→https 升级）跳转。

    跨主机跳转——尤其跳私网/元数据地址——拒绝，配合
    http_check 的 SSRF 防护；推理服务自身的尾斜杠/同源
    跳转不受影响。初始地址本身可以是内网推理服务地址。
    """
    try:
        src = urllib.parse.urlparse(original)
        dst = _validate_http_url(
            urllib.parse.urljoin(original, target))
    except ValueError:
        return False
    if (src.hostname or "").lower() != (dst.hostname or "").lower():
        return False
    if src.scheme == dst.scheme:
        return (src.port or (443 if src.scheme == "https" else 80)) \
            == (dst.port or (443 if dst.scheme == "https" else 80))
    # 同主机 http→https 升级放行，降级拒绝
    return src.scheme == "http" and dst.scheme == "https"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _redirect_allowed(req.full_url, newurl):
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"重定向被拒绝（跨主机或私网/元数据跳转）：{newurl}",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers,
                                        newurl)


def _http_json(url: str, payload: dict | None = None,
               timeout: float = 30.0) -> dict:
    """HTTP JSON 请求：scheme/元数据校验 + 安全重定向 + 限读。

    正常内网推理服务（私网 IP/主机名）直连不受影响；file://
    等非 http scheme、元数据地址、跨主机重定向一律拒绝。
    """
    _validate_http_url(url)
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET")
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    started = time.monotonic()
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(10 * 1024 * 1024 + 1)
        status = resp.status
    if len(raw) > 10 * 1024 * 1024:
        raise ValueError("响应体超过 10MB 上限，已拒绝")
    return {"status": status,
            "body": raw.decode("utf-8", "replace"),
            "elapsed_ms": int((time.monotonic() - started) * 1000)}


def _service_base_url(cluster: dict) -> str:
    svc = _service(cluster)
    if svc.get("base_url"):
        return str(svc["base_url"]).rstrip("/")
    head = _head_member(cluster)
    port = int(svc.get("port") or 8000)
    host_ip = (head or {}).get("ip") or "127.0.0.1"
    return f"http://{host_ip}:{port}"


def service_health(cluster_id, fernet_key=None,
                   smoke: bool = True) -> dict:
    """只读健康检查：/v1/models + chat 冒烟（内容 sanity 一并判定）。"""
    cluster = targets.get_cluster(cluster_id)
    svc = _service(cluster)
    if cluster.get("is_mock"):
        up = _mock_service_up(cluster)
        if not up:
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": "演示服务未启动（容器未运行）",
                    "models": [], "smoke": None}
        return {"cluster_id": cluster_id, "ok": True,
                "detail": "演示服务健康（Mock）",
                "models": [svc.get("model") or "mock-model"],
                "smoke": {"ok": True,
                          "reply": "你好，我是演示推理服务。",
                          "sanity": check_output_sanity(
                              "你好，我是演示推理服务。")}}
    base = _service_base_url(cluster)
    try:
        models_resp = _http_json(f"{base}/v1/models", timeout=15)
        if models_resp.get("status", 200) >= 400:
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": f"/v1/models 返回 HTTP "
                              f"{models_resp['status']}",
                    "models": [], "smoke": None}
        models_data = json.loads(models_resp["body"])
        if isinstance(models_data, dict) and models_data.get("error"):
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": "/v1/models 响应带 error 字段",
                    "models": [], "smoke": None}
        entries = models_data.get("data") \
            if isinstance(models_data, dict) else None
        models = [d["id"] for d in entries
                  if isinstance(d, dict)
                  and isinstance(d.get("id"), str) and d["id"]] \
            if isinstance(entries, list) else []
    except json.JSONDecodeError as e:
        return {"cluster_id": cluster_id, "ok": False,
                "detail": f"/v1/models 响应非 JSON：{e}", "models": [],
                "smoke": None}
    except Exception as e:  # noqa: BLE001
        return {"cluster_id": cluster_id, "ok": False,
                "detail": f"/v1/models 不可达：{e}", "models": [],
                "smoke": None}
    # 模型名核对（5-8）：已配置模型必须出现在 /v1/models 中，
    # 否则跑的不是配置的模型，健康判不 ok 并明示实际清单。
    configured_model = str(svc.get("model") or "")
    model_problem = ""
    if configured_model and models and configured_model not in models:
        model_problem = (f"配置模型 {configured_model} 不在服务模型"
                         f"清单 {'、'.join(models[:5])} 中")
    elif configured_model and not models:
        model_problem = (f"服务未返回模型清单，配置模型 "
                         f"{configured_model} 无法核对")
    smoke_result = None
    if smoke:
        model = configured_model or (models[0] if models else "")
        try:
            resp = _http_json(f"{base}/v1/chat/completions", {
                "model": model,
                "messages": [{"role": "user",
                              "content": "用一句话介绍你自己。"}],
                "max_tokens": 64}, timeout=120)
            if resp.get("status", 200) >= 400:
                smoke_result = {
                    "ok": False, "reply": "",
                    "detail": f"冒烟请求返回 HTTP {resp['status']}"}
            else:
                data = json.loads(resp["body"])
                validated = _validate_chat_response(
                    data, allow_length=False, max_tokens=64,
                    expected_model=model)
                problems = list(validated["problems"])
                smoke_result = {
                    "ok": not problems,
                    "reply": validated["reply"][:500],
                    "sanity": validated["sanity"],
                    "finish_reason": validated["finish_reason"],
                    "completion_tokens":
                        validated["completion_tokens"],
                    "detail": "；".join(problems),
                    "elapsed_ms": resp["elapsed_ms"]}
        except json.JSONDecodeError as e:
            smoke_result = {"ok": False, "reply": "",
                            "detail": f"冒烟响应非 JSON：{e}"}
        except Exception as e:  # noqa: BLE001
            smoke_result = {"ok": False, "reply": "", "detail": str(e)}
    ok = bool(models) and not model_problem \
        and (smoke_result is None or smoke_result["ok"])
    if ok:
        detail = "服务健康"
    elif model_problem:
        detail = model_problem + ("；冒烟亦未通过，见 smoke 明细"
                                  if smoke_result
                                  and not smoke_result["ok"] else "")
    elif not models:
        detail = "服务未返回模型清单"
    else:
        detail = "服务异常，见 smoke 明细"
    return {"cluster_id": cluster_id, "ok": ok, "detail": detail,
            "models": models, "smoke": smoke_result}


def _periodic_segment(scan: str, period: int) -> int:
    """周期 period 的最长严格周期片段长度。"""
    run = longest = 0
    for i in range(period, len(scan)):
        if scan[i] == scan[i - period]:
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return longest + period if longest else 0


def _similarity_norm(text: str) -> str:
    """相似度归一：NFKC + casefold + 去空白标点符号。"""
    normalized = unicodedata.normalize("NFKC", str(text or ""))
    return "".join(
        ch for ch in normalized.casefold()
        if unicodedata.category(ch)[0] in ("L", "N"))


def _texts_similar(a: str, b: str) -> bool:
    """归一后相等或字符 3-gram Jaccard ≥0.9 判相似。"""
    na, nb = _similarity_norm(a), _similarity_norm(b)
    if not na or not nb:
        return na == nb and bool(na)
    if na == nb:
        return True
    if len(na) < 3 or len(nb) < 3:
        return False
    grams_a = {na[i:i + 3] for i in range(len(na) - 2)}
    grams_b = {nb[i:i + 3] for i in range(len(nb) - 2)}
    union = grams_a | grams_b
    return bool(union) and len(grams_a & grams_b) / len(union) >= 0.9


def _largest_similarity_cluster(texts) -> int:
    """相似度图最大连通簇大小（并查集）。"""
    items = list(texts or [])
    parent = list(range(len(items)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if _texts_similar(items[i], items[j]):
                parent[find(i)] = find(j)
    counts: dict[int, int] = {}
    for i in range(len(items)):
        counts[find(i)] = counts.get(find(i), 0) + 1
    return max(counts.values()) if counts else 0


def check_output_sanity(text: str) -> dict:
    """输出塌缩检测：防 eager 单 token 塌缩与重复生成冒充高吞吐。

    判失败：空/纯符号/单字符；同一 token 重复；短周期整段重复；
    长周期（5 字以上，含 >64 字）子串重复 ≥3 遍覆盖过半；
    重复句加编号（剥编号后同一长句 ≥3 遍覆盖过半）；
    token0..token49 式递增序列占主体；三 token（及 2–8 token）
    轮转重复。正常清单（第 N 项核对…短语模板）不误杀：编号
    重复只拦剥编号后句长 ≥14 字的整句重复。
    不误杀：短回复（「你好。」「hello」）、假名/韩文等正常句
    （按 Unicode 字母判定，不只认汉字/ASCII）、正常长文。
    """
    if not isinstance(text, str):
        return {"ok": False,
                "reason": f"输出非文本（{type(text).__name__}）"}
    # NFKC 归一：全角 token/数字塌缩与半角同级判定
    cleaned = unicodedata.normalize("NFKC", text).strip()
    if not cleaned:
        return {"ok": False, "reason": "输出为空"}
    if not any(unicodedata.category(ch)[0] in ("L", "N")
               for ch in cleaned):
        return {"ok": False,
                "reason": f"输出为纯符号「{cleaned[:20]}」（单 token 塌缩）"}
    if len(cleaned) == 1:
        return {"ok": False,
                "reason": f"输出塌缩为单字符「{cleaned}」"}
    tokens = [t.strip(".,!?;:，。！？；：、\"'()[]{}<>《》「」『』")
              for t in cleaned.split()]
    tokens = [t for t in tokens if t]
    if len(tokens) >= 3 and len(set(tokens)) == 1:
        return {"ok": False,
                "reason": f"输出塌缩为 token「{tokens[0]}」重复 "
                          f"{len(tokens)} 次"}
    if len(tokens) >= 8 and len(set(tokens)) <= 2:
        return {"ok": False, "reason": "输出塌缩为重复 token"}
    # token 轮转：周期 2–64 个 token、至少 3 轮且覆盖 ≥70%
    # （alpha beta gamma alpha beta gamma …；17/20 token
    # 轮转恰 3 轮空格连接同样是重复生成塌缩）
    if len(tokens) >= 9:
        for period in range(2, 65):
            if len(tokens) < period * 3:
                break
            matches = sum(1 for i in range(period, len(tokens))
                          if tokens[i] == tokens[i - period])
            covered = matches + period
            if covered >= period * 3 \
                    and covered * 10 >= len(tokens) * 7:
                return {"ok": False,
                        "reason": f"输出为 {period} 个 token 轮转重复"
                                  "（重复生成塌缩）"}
    # 递增序列：token0 token1 … token49 / 纯数字 0 1 2 … 占主体
    if len(tokens) >= 10:
        seq = []
        for token in tokens:
            m = re.fullmatch(r"([^\d]*?)(\d+)", token)
            seq.append((m.group(1), int(m.group(2))) if m else None)
        best = run = 1
        for i in range(1, len(seq)):
            if seq[i] and seq[i - 1] \
                    and seq[i][0] == seq[i - 1][0] \
                    and seq[i][1] == seq[i - 1][1] + 1:
                run += 1
                best = max(best, run)
            else:
                run = 1
        if best >= 10 and best * 10 >= len(tokens) * 7:
            return {"ok": False,
                    "reason": "输出为递增编号序列（如 token0..token49），"
                              "疑似重复生成塌缩"}
    # 短周期整段重复（无空格形态）：1–4 字单元重复 ≥3 遍
    for unit_len in (1, 2, 3, 4):
        if len(cleaned) < unit_len * 3:
            break
        unit = cleaned[:unit_len]
        repeats, remainder = divmod(len(cleaned), unit_len)
        if remainder == 0 and unit * repeats == cleaned:
            return {"ok": False,
                    "reason": f"输出为子串「{unit}」重复 {repeats} 遍"
                              "（短塌缩）"}
    # 重复句加编号：剥行首/句首编号后同一长句重复 ≥3 遍覆盖过半
    sentences = [part.strip() for part in
                 re.split(r"[。！？!?；;\n]+", cleaned) if part.strip()]
    if len(sentences) >= 3:
        normalized = []
        for sentence in sentences:
            core = re.sub(
                r"^\s*(?:第\s*(?:\d+|[零一二三四五六七八九十百千]+)"
                r"\s*[项条步次、.)）]?|\d+\s*[.)、:：]|"
                r"[零一二三四五六七八九十百千]+\s*[、.)）]|"
                r"\d+\s+|[(（]\d+[)）])\s*", "", sentence)
            core = re.sub(r"\s+", "", core).strip("，,、：:")
            # 句尾编号（阿拉伯/中文数字）同样剥掉
            core = re.sub(r"(?:\d+|[零一二三四五六七八九十百千]+)$",
                          "", core)
            normalized.append(core)
        # 两句交替：A B A B A B…（两句不同、至少 3 轮、覆盖过半）
        cores = [c for c in normalized if len(c) >= 8]
        if len(cores) >= 6 and cores[0] != cores[1] and all(
                cores[i] == cores[i % 2] for i in range(len(cores))):
            covered = sum(len(c) for c in cores)
            if covered * 2 >= len(cleaned):
                return {"ok": False,
                        "reason": "输出为两句交替重复，"
                                  "疑似重复生成塌缩"}
        # 相似句簇：句间只改少量字（3-gram Jaccard ≥0.9）的
        # 相似句成簇 ≥3 且覆盖过半（精确重复已由下方计数覆盖）
        long_cores = [c for c in normalized if len(c) >= 14][:200]
        if len(long_cores) >= 3:
            cluster = _largest_similarity_cluster(long_cores)
            if cluster >= 3:
                # 以簇内最长句长估算覆盖（保守下界用平均句长）
                avg_len = sum(len(c) for c in long_cores) / \
                    len(long_cores)
                if cluster * avg_len * 2 >= len(cleaned):
                    return {"ok": False,
                            "reason": f"输出为 {cluster} 句相似句"
                                      "重复，疑似重复生成塌缩"}
        counts = {}
        for core in normalized:
            if len(core) >= 14:
                counts[core] = counts.get(core, 0) + 1
        for core, count in counts.items():
            if count >= 3 and count * len(core) * 2 >= len(cleaned):
                return {"ok": False,
                        "reason": f"输出为同一句加编号重复 {count} 遍，"
                                  "疑似重复生成塌缩"}
    # 句中计数器塌缩：同一长片段只换中间数字重复 ≥3 遍
    # （「第1次检查链路状态正常…第2次检查…」式，剥全部数字后
    # 同一句重复覆盖过半）；正常清单短语已由句长门槛保护
    if len(sentences) >= 3:
        stripped = [re.sub(r"(?:\d+|[零一二三四五六七八九十百千]+)",
                           "", re.sub(r"\s+", "", sent))
                    for sent in sentences]
        counts2 = {}
        for core in stripped:
            if len(core) >= 14:
                counts2[core] = counts2.get(core, 0) + 1
        for core, count in counts2.items():
            if count >= 3 and count * len(core) * 2 >= len(
                    re.sub(r"(?:\d+|[零一二三四五六七八九十百千]+)",
                           "", cleaned)):
                return {"ok": False,
                        "reason": f"输出为同一句换计数器重复 {count} 遍，"
                                  "疑似重复生成塌缩"}
    # 长文尾部塌缩：后半段为短周期重复（前文正常、尾部开始
    # 复读同一 token/短语），整段覆盖率判定会漏，单独查尾部
    if len(cleaned) >= 120:
        tail = cleaned[len(cleaned) // 2:]
        tail_tokens = [t for t in re.split(r"\s+", tail) if t]
        if len(tail_tokens) >= 8 and \
                len(set(tail_tokens)) <= max(2, len(tail_tokens) // 8):
            return {"ok": False,
                    "reason": "输出尾部塌缩为重复 token，"
                              "疑似重复生成塌缩"}
        for unit_len in (1, 2, 3, 4, 5, 6, 8, 10, 12, 16):
            if len(cleaned) < unit_len * 8:
                continue
            unit = cleaned[-unit_len:]
            if not any(unicodedata.category(c)[0] in ("L", "N")
                       for c in unit):
                continue
            repeats, pos = 0, len(cleaned)
            while pos >= unit_len and \
                    cleaned[pos - unit_len:pos] == unit:
                repeats += 1
                pos -= unit_len
            if repeats >= 6 and repeats * unit_len >= 48:
                return {"ok": False,
                        "reason": f"输出尾部为子串「{unit}」重复 "
                                  f"{repeats} 遍，疑似重复生成塌缩"}
    # 长周期重复：5–64 字直接扫描；>64 字用重复子串定位候选
    # 周期（取几处 24 字探针找下一次出现），避免 O(n×周期) 全扫。
    # 严格周期片段至少 3 个周期且覆盖全文一半以上才判失败；
    # 正常长文逐字相等只是零星命中，不误杀。
    scan = cleaned[:20000]
    n = len(scan)
    if n >= 15:
        candidates = set(range(5, min(64, n // 3) + 1))
        if n > 64 * 3:
            for offset in (0, n // 4, n // 3, n // 2):
                probe = scan[offset:offset + 24]
                if len(probe) < 24:
                    continue
                pos = scan.find(probe, offset + 1)
                while pos != -1:
                    period = pos - offset
                    if period > 64 and 3 * period <= n:
                        candidates.add(period)
                    pos = scan.find(probe, pos + 1)
        for period in sorted(candidates):
            segment = _periodic_segment(scan, period)
            if segment >= 3 * period and segment * 2 >= n:
                return {"ok": False,
                        "reason": f"输出为周期 {period} 字的子串重复"
                                  f"（覆盖全文 {segment * 100 // n}%），"
                                  "疑似重复生成塌缩"}
    return {"ok": True, "reason": "输出内容正常"}


def _completion_tokens(data: dict):
    """取 usage.completion_tokens；缺失/类型畸形返回 None。

    只认 int（及整数值 float）：字符串/布尔/小数 token 数是
    畸形计数证据，不转换冒充。
    """
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return None
    value = usage.get("completion_tokens")
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _validate_chat_response(data, *, allow_length: bool,
                            max_tokens: int | None = None,
                            expected_model: str = "") -> dict:
    """校验一条 chat/completions 响应：choices/usage/finish/sanity。

    口径：error 字段（HTTP 200 带 error）不 ok；choices 必须
    存在且 content 为文本（非字符串不抛 TypeError、判不 ok）；
    usage.completion_tokens 必须 >0 且与可见文本/max_tokens
    合理（5-6：不得超过 max_tokens；可见文本极短却报大 token
    数如回复「ok」报 128/100000 判失败，吞吐数字无效；可见
    文本很长却报极小 token 数同样不合理）；finish_reason
    必须为 stop（测速 allow_length=True 时 length 为预期结束）。
    usage 上限取可见字符数×8+16 的宽松界：正常中英文/推理
    模型思考占用都在界内，只拦明显冒充。
    """
    problems: list[str] = []
    reply = ""
    finish_reason = None
    if not isinstance(data, dict):
        return {"ok": False, "reply": "", "finish_reason": None,
                "completion_tokens": None,
                "sanity": {"ok": False, "reason": "响应不是 JSON 对象"},
                "problems": ["响应 JSON 不是对象"]}
    if data.get("error"):
        error = data["error"]
        detail = ""
        if isinstance(error, dict):
            detail = str(error.get("message") or "")[:160]
        elif isinstance(error, str):
            detail = error[:160]
        problems.append(f"响应带 error 字段{('：' + detail) if detail else ''}")
    if "model" in data and data["model"] is not None \
            and not isinstance(data["model"], str):
        problems.append("响应 model 字段非字符串")
    elif expected_model and isinstance(data.get("model"), str) \
            and data["model"] and data["model"] != expected_model:
        problems.append(
            f"响应模型 {data['model']} 与配置模型 "
            f"{expected_model} 不一致")
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices \
            or not isinstance(choices[0], dict):
        problems.append("choices 缺失或为空")
    else:
        choice = choices[0]
        finish_reason = choice.get("finish_reason")
        message = choice.get("message")
        if not isinstance(message, dict):
            problems.append("choices[0].message 缺失或非对象")
            content = None
        else:
            content = message.get("content")
        if isinstance(content, str):
            reply = content
        elif isinstance(content, list):
            parts, malformed = [], False
            for part in content:
                if not isinstance(part, dict) \
                        or part.get("type") not in ("text",
                                                    "output_text",
                                                    None) \
                        or not isinstance(part.get("text"), str):
                    malformed = True
                    break
                parts.append(part["text"])
            if malformed:
                problems.append(
                    "choices[0].message.content 数组元素畸形"
                    "（text 非字符串或 type 异常）")
            else:
                reply = "".join(parts)
                if not reply:
                    problems.append(
                        "choices[0].message.content 无文本内容")
        elif content is not None or isinstance(message, dict):
            problems.append(
                "choices[0].message.content 缺失或非文本"
                f"（{type(content).__name__}）")
    completion_tokens = _completion_tokens(data)
    if completion_tokens is None:
        problems.append("usage.completion_tokens 缺失或非数字")
    elif completion_tokens <= 0:
        problems.append(f"usage.completion_tokens={completion_tokens}"
                        "（应 >0）")
    else:
        if max_tokens and completion_tokens > max_tokens:
            problems.append(
                f"usage.completion_tokens={completion_tokens} 超过"
                f" max_tokens={max_tokens}，计数不合理")
        visible_len = len(reply.strip())
        if completion_tokens > visible_len * 8 + 16:
            problems.append(
                f"usage.completion_tokens={completion_tokens} 与可见"
                f"回复长度 {visible_len} 字不合理（疑似冒充高吞吐）")
        non_space = len(re.sub(r"\s+", "", reply))
        if non_space >= 200 and completion_tokens * 16 < non_space:
            problems.append(
                f"usage.completion_tokens={completion_tokens} 与可见"
                f"回复长度 {non_space} 字不合理（计数过小）")
    allowed = ("stop", "length") if allow_length else ("stop",)
    if finish_reason not in allowed:
        if finish_reason == "length":
            problems.append("finish_reason=length（冒烟回复被截断，"
                            "未在 max_tokens 内自然结束）")
        else:
            problems.append(f"finish_reason={finish_reason!r} 异常"
                            f"（期望 {'/'.join(allowed)}）")
    sanity = check_output_sanity(reply)
    if not sanity["ok"]:
        problems.append(sanity["reason"])
    return {"ok": not problems, "reply": reply,
            "finish_reason": finish_reason,
            "completion_tokens": completion_tokens,
            "sanity": sanity, "problems": problems}


def service_benchmark(cluster_id, fernet_key=None, concurrency: int = 1,
                      max_tokens: int = 128,
                      prompt: str = "请用中文写一段约两百字的网络运维说明。") -> dict:
    """测速：预热 + usage token 计数 + sanity；标注并发。

    演示集群返回模拟数值并明示 mock；真机走 OpenAI 兼容接口实测。
    """
    cluster = targets.get_cluster(cluster_id)
    svc = _service(cluster)
    try:
        concurrency = max(1, min(int(concurrency or 1), 32))
        max_tokens = int(max_tokens)
    except (TypeError, ValueError):
        return {"cluster_id": cluster_id, "ok": False,
                "detail": "测速参数畸形（concurrency/max_tokens "
                          "须为整数）"}
    if max_tokens <= 0:
        return {"cluster_id": cluster_id, "ok": False,
                "detail": "max_tokens 须为正整数",
                "concurrency": concurrency}
    if cluster.get("is_mock"):
        from .host_transport import _mock_state
        head = _head_member(cluster)
        collapse = False
        if head:
            collapse = bool(_mock_state(
                targets.get_host_row(head["id"])).get("collapse_output"))
        if not _mock_service_up(cluster):
            return {"cluster_id": cluster_id, "ok": False, "mock": True,
                    "detail": "演示服务未启动，无法测速"}
        reply = "!" * 64 if collapse else (
            "网络运维说明：先确认链路与接口状态，再核对路由与策略，"
            "变更前备份配置并走审批，变更后验证业务连通性。")
        sanity = check_output_sanity(reply)
        single = 16.8
        aggregate = round(single * min(concurrency, 8) * 0.76, 1) \
            if concurrency > 1 else single
        return {"cluster_id": cluster_id, "ok": sanity["ok"], "mock": True,
                "concurrency": concurrency, "max_tokens": max_tokens,
                # 未通过不报 tok/s（防假吞吐数字被当真）
                "single_stream_tok_s": single
                if sanity["ok"] and concurrency == 1 else None,
                "aggregate_tok_s": aggregate if sanity["ok"] else None,
                "sanity": sanity, "sample_reply": reply[:200],
                "detail": ("演示测速（Mock 数值，非真机实测）"
                           if sanity["ok"] else
                           "输出塌缩，吞吐数字无效（防假吞吐判定）")}
    base = _service_base_url(cluster)
    model = svc.get("model") or ""
    payload = {"model": model,
               "messages": [{"role": "user", "content": prompt}],
               "max_tokens": max_tokens}
    try:
        # 预热（冷启动惩罚不计入）；预热响应须是正常 chat
        # 响应：HTTP 200 带 error、choices 缺失、content 非
        # 文本都算预热未通过，不继续测速冒充通过（5-8）。
        warmup = _http_json(f"{base}/v1/chat/completions",
                            {**payload, "max_tokens": 16}, timeout=180)
        if warmup.get("status", 200) >= 400:
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": f"预热请求返回 HTTP {warmup['status']}，"
                              "测速未通过",
                    "concurrency": concurrency,
                    "single_stream_tok_s": None,
                    "aggregate_tok_s": None}
        try:
            warmup_data = json.loads(warmup["body"])
        except json.JSONDecodeError as e:
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": f"预热响应非 JSON：{e}",
                    "concurrency": concurrency,
                    "single_stream_tok_s": None,
                    "aggregate_tok_s": None}
        warmup_problem = ""
        if not isinstance(warmup_data, dict):
            warmup_problem = "预热响应不是 JSON 对象"
        elif warmup_data.get("error"):
            error = warmup_data["error"]
            detail = str(error.get("message") or "")[:160] \
                if isinstance(error, dict) else str(error)[:160]
            warmup_problem = f"预热响应带 error 字段：{detail}"
        else:
            choices = warmup_data.get("choices")
            message = choices[0].get("message") \
                if isinstance(choices, list) and choices \
                and isinstance(choices[0], dict) else None
            content = message.get("content") \
                if isinstance(message, dict) else None
            if not isinstance(content, (str, list)):
                warmup_problem = "预热响应 choices/content 畸形"
        if warmup_problem:
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": warmup_problem + "，测速未通过",
                    "concurrency": concurrency,
                    "single_stream_tok_s": None,
                    "aggregate_tok_s": None}
        from concurrent.futures import ThreadPoolExecutor
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(
                lambda _: _http_json(f"{base}/v1/chat/completions",
                                     payload, timeout=600),
                range(concurrency)))
        elapsed = time.monotonic() - started
    except Exception as e:  # noqa: BLE001
        return {"cluster_id": cluster_id, "ok": False,
                "detail": f"测速请求失败：{e}", "concurrency": concurrency}
    # 逐条校验（不只第一条）：每条都要 choices 存在、
    # usage.completion_tokens>0、finish_reason 为 stop/length
    # （测速带 max_tokens，length 是预期结束；error/缺失不 ok）、
    # 内容 sanity 通过。任一条不过，整体不 ok、吞吐数字无效。
    total_tokens, replies, reply_checks = 0, [], []
    for index, resp in enumerate(results, start=1):
        if resp.get("status", 200) >= 400:
            validated = {"ok": False, "reply": "",
                         "finish_reason": None,
                         "completion_tokens": None,
                         "sanity": {"ok": False,
                                    "reason": "HTTP 错误"},
                         "problems": [f"测速请求返回 HTTP "
                                      f"{resp['status']}"]}
            replies.append("")
            reply_checks.append({
                "index": index, "ok": False, "finish_reason": None,
                "completion_tokens": None,
                "sanity": validated["sanity"],
                "problems": validated["problems"]})
            continue
        try:
            data = json.loads(resp["body"])
        except json.JSONDecodeError as e:
            validated = {"ok": False, "reply": "", "finish_reason": None,
                         "completion_tokens": None,
                         "sanity": {"ok": False,
                                    "reason": "响应非 JSON"},
                         "problems": [f"响应非 JSON：{e}"]}
        else:
            validated = _validate_chat_response(
                data, allow_length=True, max_tokens=max_tokens,
                expected_model=model)
        if validated["completion_tokens"]:
            total_tokens += validated["completion_tokens"]
        replies.append(validated["reply"])
        reply_checks.append({
            "index": index, "ok": validated["ok"],
            "finish_reason": validated["finish_reason"],
            "completion_tokens": validated["completion_tokens"],
            "sanity": validated["sanity"],
            "problems": validated["problems"]})
    failed = [c for c in reply_checks if not c["ok"]]
    ok = bool(reply_checks) and not failed
    # 物理合理性上限 + 重复样本比对：瞬时返回虚报 usage 曾报出
    # 599,829 tok/s 且称逐条 sanity 通过。单流上限 5000 tok/s
    # （Spark 大模型实测约 20、聚合 n=8 约 100，上限已极宽松），
    # 超上限或并发样本全同（无独立证据）吞吐数字无效。
    plausibility = ""
    aggregate_raw = total_tokens / elapsed if elapsed else 0
    if ok and elapsed <= 0 and total_tokens > 0:
        # elapsed=0 边界：瞬时返回时 aggregate_raw 被守卫成 0，
        # 物理上限判定被绕过，虚报 usage 也判通过。耗时为 0 却
        # 报出 token 数本身就是虚报/缓存证据，吞吐数字无效。
        plausibility = (
            f"测速耗时为 0 秒却报出 {total_tokens} 个 completion "
            "token，疑似瞬时返回/虚报 usage")
    elif ok and aggregate_raw > 5000 * max(concurrency, 1):
        plausibility = (
            f"吞吐 {aggregate_raw:,.0f} tok/s 超过物理合理性上限"
            f"（单流 5000 tok/s × 并发 {concurrency}），"
            "疑似虚报 usage/瞬时返回")
    elif ok and replies:
        # 重复样本按相似度簇判（NFKC+去空白标点相等或 3-gram
        # Jaccard ≥0.9）：并发 ≥3 时最大簇 ≥3 且占比 ≥50%，或
        # 总样本 ≤3 时簇 ≥2，吞吐数字无效（无独立证据）。
        cluster = _largest_similarity_cluster(
            [r for r in replies if r.strip()])
        total = len([r for r in replies if r.strip()])
        if (concurrency >= 3 and cluster >= 3
                and cluster * 2 >= total) or \
                (total <= 3 and cluster >= 2):
            plausibility = (
                f"并发 {concurrency} 条回复中 {cluster} 条高度"
                "相似（重复样本簇），无独立证据，疑似缓存/虚报")
    if plausibility:
        ok = False
        failed = [{"index": 1, "ok": False,
                   "sanity": {"ok": False, "reason": plausibility},
                   "problems": [plausibility]}]
    sanity = (failed[0]["sanity"] if failed
              else reply_checks[0]["sanity"] if reply_checks
              else check_output_sanity(""))
    aggregate = round(total_tokens / elapsed, 1) if elapsed else 0
    if ok:
        detail = "实测（预热后，usage token 计数，逐条 sanity 通过）"
    elif failed:
        detail = (f"第 {failed[0]['index']} 条回复未通过校验："
                  + "；".join(failed[0]["problems"])
                  + "，吞吐数字无效（防假吞吐判定）")
    else:
        detail = "无测速回复，吞吐数字无效"
    return {"cluster_id": cluster_id, "ok": ok,
            "concurrency": concurrency, "max_tokens": max_tokens,
            "total_completion_tokens": total_tokens,
            "elapsed_sec": round(elapsed, 2),
            # 未通过不报 tok/s：数字只在逐条校验全过时给出
            "single_stream_tok_s": aggregate
            if ok and concurrency == 1 else None,
            "aggregate_tok_s": aggregate if ok else None,
            "sanity": sanity,
            "reply_checks": reply_checks,
            "sample_reply": (replies[0] if replies else "")[:200],
            "detail": detail}


def service_logs(cluster_id, fernet_key=None, lines: int = 100) -> dict:
    cluster = targets.get_cluster(cluster_id)
    svc = _service(cluster)
    container = svc.get("container") or "inference"
    head = _head_member(cluster)
    if not head:
        return {"cluster_id": cluster_id, "ok": False,
                "detail": "集群无成员节点", "logs": ""}
    row = targets.get_host_row(head["id"])
    try:
        result = run_host_command(
            row, f"docker logs --tail {int(lines)} {container}",
            targets.host_password(row, fernet_key), timeout=30)
        return {"cluster_id": cluster_id,
                "ok": result["exit_code"] == 0
                and not result.get("timeout"),
                "logs": result["output"][-8000:]}
    except Exception as e:  # noqa: BLE001
        return {"cluster_id": cluster_id, "ok": False, "detail": str(e),
                "logs": ""}


# ---------------------------------------------------- 服务生命周期提案构造
def build_service_stages(cluster: dict, action: str) -> list[dict]:
    """构造启停/重启的事务阶段（UI 按钮用；模型也可自组阶段提案）。

    启动命令只用集群已保存的 service 配置拼装；缺镜像/模型时阶段里
    以【待填:…】占位，批准时被护栏拦截，绝不下发占位字面量。
    """
    svc = _service(cluster)
    container = svc.get("container") or "inference"
    image = svc.get("image") or "【待填:推理镜像】"
    model = svc.get("model") or "【待填:模型】"
    port = int(svc.get("port") or 8000)
    engine = (svc.get("engine") or "sglang").lower()
    members = cluster.get("members") or []
    stages: list[dict] = []
    if action in ("stop", "restart"):
        for member in reversed(members):
            stages.append({
                "title": f"停止 {member['name']} 推理容器",
                "target_type": "host", "target_id": member["id"],
                "actions": [{"kind": "host_command",
                             "command": f"docker stop {container} || true",
                             "expected": "容器停止"}],
                "verification": {"kind": "host_command",
                                 "command": f"docker ps --filter "
                                            f"name={container} "
                                            "--format '{{.Names}}'",
                                 "expect_not_contains": container},
                "rollback_actions": []})
    if action in ("start", "restart"):
        head = _head_member(cluster)
        for member in members:
            is_head = head and member["id"] == head["id"]
            if engine == "vllm":
                serve = (f"vllm serve {model} --tensor-parallel-size "
                         f"{len(members)} --port {port}")
            else:
                serve = (f"python3 -m sglang.launch_server --model-path "
                         f"{model} --tp {len(members)} "
                         f"--nnodes {len(members)} --port {port} "
                         "--quantization modelopt_fp4")
            command = (
                f"docker run -d --name {container} --gpus all "
                f"--network host --ipc=host --privileged "
                f"-v /data/models:/data/models {image} {serve}")
            stages.append({
                "title": f"启动 {member['name']} 推理容器"
                         + ("（head）" if is_head else ""),
                "target_type": "host", "target_id": member["id"],
                "actions": [{"kind": "host_command", "command": command,
                             "expected": "容器启动，模型加载中"}],
                "verification": {"kind": "host_command",
                                 "command": f"docker ps --filter "
                                            f"name={container} "
                                            "--format '{{.Names}} {{.Status}}'",
                                 "expect_contains": container},
                "rollback_actions": [{"kind": "host_command",
                                      "command": f"docker stop {container} "
                                                 "|| true"}]})
        if head:
            stages.append({
                "title": "推理服务健康检查",
                "target_type": "cluster", "target_id": cluster["id"],
                "actions": [{"kind": "service_health",
                             "expected": "/v1/models 可达且冒烟输出正常"}],
                "verification": None, "rollback_actions": []})
    return stages


def build_deploy_stages(cluster: dict, image: str = "", model: str = "",
                        model_dir: str = "/data/models") -> list[dict]:
    """部署提案阶段：拉镜像→下载模型（head）→四机同步→启动→健康检查。

    长任务动作带 long_task 标记，执行进度可见、可取消、超时不误判。
    """
    svc = _service(cluster)
    image = image or svc.get("image") or "【待填:推理镜像】"
    model = model or svc.get("model") or "【待填:模型】"
    members = cluster.get("members") or []
    head = _head_member(cluster)
    stages: list[dict] = []
    for member in members:
        stages.append({
            "title": f"{member['name']} 拉取推理镜像",
            "target_type": "host", "target_id": member["id"],
            "actions": [{"kind": "host_command",
                         "command": f"docker pull {image}",
                         "expected": "镜像拉取完成", "long_task": True,
                         "timeout_sec": 3600}],
            "verification": {"kind": "host_command",
                             "command": "docker images --format "
                                        "'{{.Repository}}:{{.Tag}}'",
                             "expect_contains": image.split(":")[0]},
            "rollback_actions": []})
    if head:
        model_name = model.rsplit("/", 1)[-1]
        stages.append({
            "title": f"{head['name']} 下载模型权重",
            "target_type": "host", "target_id": head["id"],
            "actions": [{"kind": "host_command",
                         "command": f"hf download {model} --local-dir "
                                    f"{model_dir}/{model_name}",
                         "expected": "权重下载完成", "long_task": True,
                         "timeout_sec": 14400}],
            "verification": {"kind": "host_command",
                             "command": f"du -sh {model_dir}/{model_name}",
                             "expect_contains": model_name},
            "rollback_actions": []})
        for member in members:
            if member["id"] == head["id"]:
                continue
            stages.append({
                "title": f"模型权重同步到 {member['name']}",
                "target_type": "host", "target_id": head["id"],
                "actions": [{"kind": "file_transfer",
                             "source_host_id": head["id"],
                             "dest_host_id": member["id"],
                             "source_path": f"{model_dir}/{model_name}/",
                             "dest_path": f"{model_dir}/{model_name}/",
                             "expected": "权重同步完成，文件数/总字节一致",
                             "long_task": True, "timeout_sec": 14400}],
                "verification": {"kind": "host_command",
                                 "target_type": "host",
                                 "target_id": member["id"],
                                 "command": f"du -sh {model_dir}/{model_name}",
                                 "expect_contains": model_name},
                "rollback_actions": []})
    stages.extend(build_service_stages(cluster, "start"))
    return stages


# ------------------------------------------------------------ 集群巡检
def cluster_inspection(cluster_id, fernet_key=None, username="") -> dict:
    """集群巡检并入告警框架：节点在线/fabric/GPU 内存/服务健康。"""
    cluster = targets.get_cluster(cluster_id)
    anomalies: list[dict] = []
    node_reports = []
    for member in cluster["members"]:
        try:
            profile = targets.refresh_host_profile(
                member["id"], fernet_key=fernet_key,
                username=username)["profile"]
            online = True
        except Exception as e:  # noqa: BLE001
            profile, online = {}, False
            anomalies.append({"level": "crit", "category": "cluster",
                              "message": f"节点 {member['name']} 不可达：{e}"})
        node_reports.append({"host_id": member["id"],
                             "name": member["name"], "role": member["role"],
                             "online": online,
                             "gpu": profile.get("gpu", ""),
                             "memory_gb": profile.get("memory_gb"),
                             "disks": profile.get("disks", [])})
        for disk in profile.get("disks", []):
            if disk.get("use_percent", 0) >= 90:
                anomalies.append({
                    "level": "warn", "category": "cluster",
                    "message": f"节点 {member['name']} 磁盘 {disk['mount']} "
                               f"使用率 {disk['use_percent']}%"})
    fabric = fabric_checks(cluster_id, fernet_key=fernet_key,
                           username=username)
    anomalies.extend(fabric["anomalies"])
    health = service_health(cluster_id, fernet_key=fernet_key)
    svc = _service(cluster)
    if svc.get("engine") and not health["ok"]:
        anomalies.append({"level": "warn", "category": "cluster",
                          "message": f"推理服务不健康：{health['detail']}"})
    # 保存集群画像快照（fabric + 服务状态）
    profile = targets.build_cluster_profile(
        targets.get_cluster_row(cluster_id))
    profile["fabric"] = {**profile.get("fabric", {}),
                         "checks": fabric["checks"],
                         "checked_at": db.now_iso()}
    profile["service"] = {**svc, "status": "running" if health["ok"]
                          else "stopped", "health_detail": health["detail"]}
    targets.save_cluster_profile(cluster_id, profile)
    # 告警并入现有框架（收敛口径由 alerts.raise_alert 处理）
    raised = 0
    for anomaly in anomalies:
        try:
            alerts.raise_alert(
                anomaly["level"], "cluster",
                f"集群 {cluster['name']} 巡检异常",
                anomaly["message"], device_name=cluster["name"],
                dedup_key=f"cluster:{cluster_id}:{anomaly['message'][:80]}",
                ref_type="cluster", ref_id=cluster_id)
            raised += 1
        except Exception:  # noqa: BLE001
            pass
    platform_log.record(
        "inspection",
        f"集群巡检完成：{cluster['name']}，异常 {len(anomalies)} 条",
        level="warn" if anomalies else "info", username=username,
        device_name=cluster["name"],
        detail={"cluster_id": cluster_id, "anomalies": anomalies[:20]})
    db.audit(username, "集群巡检",
             f"{cluster['name']} 异常 {len(anomalies)} 条")
    return {"cluster_id": cluster_id, "name": cluster["name"],
            "nodes": node_reports, "fabric": fabric, "health": health,
            "anomalies": anomalies, "alerts_raised": raised,
            "inspected_at": db.now_iso()}
