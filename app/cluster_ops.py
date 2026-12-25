"""集群运维能力（v3.0）：fabric 核查、推理服务生命周期、测速、集群巡检。

定位：通用工具与判定逻辑，供模型自由调用、供 UI 按钮生成提案；
不是固定部署流程。变更动作（启停服务、部署、改 fabric）一律生成
跨目标审批事务（transactions.py），本模块只负责只读核查、状态判定
与提案阶段数据的构造。

测速口径（防假吞吐）：先预热；token 数取响应 usage.completion_tokens
除以耗时，不数流式 chunk；输出 sanity 检查（单 token 塌缩/整段重复
判失败，不看 tok/s）；标注并发与上下文。
"""
import json
import re
import time
import urllib.error
import urllib.request

from . import alerts, db, platform_log, targets
from .devices.transport import make_transport
from .host_transport import run_host_command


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


def _mikrotik_bridge_hw_ports(output: str) -> list[str]:
    """解析 RouterOS bridge port 表中带 H（HW-OFFLOAD）标志的接口名。"""
    ports = []
    for line in (output or "").splitlines():
        m = re.match(r"\s*\d+\s+([A-Z]*H[A-Z]*)\s+(\S+)\s+", line)
        if m:
            ports.append(m.group(2))
    return ports


def _mikrotik_l2mtu_values(output: str, interface_names=None) -> list[int]:
    """解析 RouterOS 接口回显中的 L2MTU。

    支持 detail 形态 ``l2mtu=9216``，也支持 ``/interface/print``
    表格形态。传 interface_names 时只取这些 fabric 接口，避免管理口
    的默认 L2MTU 把整项核查误判为异常；解析不到返回空列表。
    """
    text = output or ""
    wanted = set(interface_names or [])
    if not wanted:
        return [int(x) for x in re.findall(r"(?i)\bl2mtu[= ](\d+)", text)]

    values = []
    for line in text.splitlines():
        tokens = line.split()
        matched = [name for name in wanted if name in tokens]
        if not matched:
            continue
        labeled = re.search(r"(?i)\bl2mtu[= ](\d+)", line)
        if labeled:
            values.append(int(labeled.group(1)))
            continue
        # 表格列：# FLAGS NAME TYPE ACTUAL-MTU L2MTU MAX-L2MTU MAC...
        idx = tokens.index(matched[0])
        numeric = []
        for token in tokens[idx + 1:]:
            if token.isdigit():
                numeric.append(int(token))
            elif numeric:
                break
        if len(numeric) >= 2:
            values.append(numeric[1])
    return values


def parse_ping(output: str) -> dict:
    """解析 ping 汇总并交叉核对 sent/received/loss/duplicates。

    ok 口径（保守）：sent>0、received==sent、loss==0、无 duplicates/
    errors，且 loss 与 sent/received 推算值一致（容忍打印取整）。
    received>sent（重复包）或 received<sent 而 loss 报 0 等自相矛盾
    的汇总一律不 ok——不能只看 loss 一项就报全通。
    """
    m = re.search(r"(\d+) packets transmitted, (\d+) received"
                  r"(?:, \+(\d+) duplicates)?"
                  r"(?:, \+(\d+) errors)?"
                  r", ([\d.]+)% packet loss", output or "")
    if not m:
        return {"parsed": False, "ok": False}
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
    ok = (sent > 0 and received == sent and loss == 0
          and duplicates == 0 and errors == 0 and consistent)
    return {"parsed": True, "sent": sent, "received": received,
            "duplicates": duplicates, "errors": errors,
            "loss_percent": loss, "consistent": consistent, "ok": ok}


_COLLECTION_ERROR_RE = re.compile(
    r"(?i)(command not found|bad command name|unknown command|"
    r"unrecognized command|syntax error|no such file or directory|"
    r":\s*not found\b|permission denied|^\s*failure[: ])",
    re.M)


def _collection_error(output: str) -> str:
    """采集输出中的命令级错误标记；命中返回标记文本，否则空串。"""
    m = _COLLECTION_ERROR_RE.search(output or "")
    return m.group(0).strip() if m else ""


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
                        hw_ports = _mikrotik_bridge_hw_ports(bridge_out)
                        hw = len(hw_ports)
                        add("交换机桥硬件卸载",
                            "ok" if hw >= max(1, len(members)) else "warn",
                            f"bridge port 带 H 标志 {hw} 个"
                            f"（期望 ≥{len(members)}）")
                    iface_out = outputs.get(cmds[1], "") or ""
                    iface_err = _collection_error(iface_out)
                    mtu_values = _mikrotik_l2mtu_values(iface_out, hw_ports)
                    if not iface_out.strip() or iface_err:
                        add("交换机 L2MTU", "unknown",
                            "接口采集输出为空" if not iface_out.strip()
                            else f"接口采集报错（{iface_err}），"
                                 "无 L2MTU 证据")
                    elif not mtu_values:
                        add("交换机 L2MTU", "unknown",
                            "回显未解析到 l2mtu，需人工核对")
                    elif len(mtu_values) < len(hw_ports):
                        # 只覆盖部分 hw port：已解析的再大也不能报 ok，
                        # 未覆盖的端口 L2MTU 未知。
                        add("交换机 L2MTU", "unknown",
                            f"L2MTU 只解析到 {len(mtu_values)}/"
                            f"{len(hw_ports)} 个 hw port"
                            f"（已解析最小 {min(mtu_values)}），"
                            "其余端口未覆盖，需人工核对")
                    else:
                        add("交换机 L2MTU",
                            "ok" if min(mtu_values) >= 9216 else "warn",
                            f"最小 L2MTU {min(mtu_values)}（期望 ≥9216，"
                            f"覆盖 {len(mtu_values)}/{len(hw_ports)} 个"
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
    gid_by_member: dict = {m["id"]: set() for m in members}
    fabric_ip_by_host: dict[int, list[str]] = {}
    for member in members:
        row = targets.get_host_row(member["id"])
        password = targets.host_password(row, fernet_key)
        fabric_ip_by_host[member["id"]] = member.get("fabric_ips") or []
        try:
            result = run_host_command(
                row, "ip link show; ibdev2netdev; show_gids",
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
        mtus = [int(x) for x in re.findall(
            r"en[Pp]\S+:\s*<[^>]*>\s*mtu\s+(\d+)", out)]
        if mtus:
            add(f"节点 {member['name']} 高速接口 MTU",
                "ok" if min(mtus) >= 9000 else "warn",
                f"MTU {mtus}（期望 9000）")
        else:
            add(f"节点 {member['name']} 高速接口 MTU", "unknown",
                "回显未解析到高速接口（enp*/enP*）MTU，需人工核对")
        rdma = re.findall(r"(\S+)\s+port\s+\d+\s+==>\s+(\S+)\s+"
                          r"\((Up|Down)\)", out)
        down = [dev_name for dev_name, _iface, state in rdma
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
        for m in re.finditer(r"^\S+\s+\d+\s+(\d+)\s+\S+\s+"
                             r"\d+\.\d+\.\d+\.\d+\s+v2", out, re.M):
            gid_by_member[member["id"]].add(int(m.group(1)))
    gid_indexes = set().union(*gid_by_member.values()) \
        if gid_by_member else set()
    gid_missing = [m["name"] for m in members
                   if not gid_by_member.get(m["id"])]
    if members and not gid_missing and len(gid_indexes) == 1:
        add("RoCE GID 索引一致性", "ok",
            f"各节点 GID 索引集合 {sorted(gid_indexes)}（一致，"
            f"{len(members)}/{len(members)} 台有 v2 GID 证据）")
    elif len(gid_indexes) > 1:
        add("RoCE GID 索引一致性", "crit",
            f"各节点 GID 索引集合 {sorted(gid_indexes)}"
            "（不一致，集合通信会挂起）"
            + (f"；且 {'、'.join(gid_missing)} 无 v2 GID 证据"
               if gid_missing else ""))
    elif gid_missing and len(gid_missing) < len(members):
        add("RoCE GID 索引一致性", "unknown",
            f"只有 {len(members) - len(gid_missing)}/{len(members)} 台"
            f"有 v2 GID 证据（索引 {sorted(gid_indexes)}），"
            f"{'、'.join(gid_missing)} 缺失，一致性无法确认")
    else:
        add("RoCE GID 索引一致性", "unknown",
            "所有节点均无 v2 GID 证据（show_gids 无输出或未采集到），"
            "一致性无法确认")

    # 巨帧 ping 矩阵（只读；每对节点测第一条 fabric 路径）
    if include_ping and len(members) >= 2:
        failures = []
        untested = []
        tested = 0
        expected_pairs = len(members) * (len(members) - 1)
        for src in members:
            row = targets.get_host_row(src["id"])
            password = targets.host_password(row, fernet_key)
            for dst in members:
                if dst["id"] == src["id"]:
                    continue
                dst_ips = fabric_ip_by_host.get(dst["id"]) or []
                if not dst_ips:
                    untested.append(f"{src['name']}→{dst['name']}"
                                    "（目标未填 fabric IP）")
                    continue
                tested += 1
                try:
                    result = run_host_command(
                        row, f"ping -c 3 -M do -s 8972 {dst_ips[0]}",
                        password, timeout=20)
                    parsed = parse_ping(result.get("output") or "")
                    if (not parsed["ok"]
                            or result.get("exit_code") != 0
                            or result.get("timeout")
                            or _collection_error(result.get("output") or "")):
                        failures.append(
                            f"{src['name']}→{dst['name']}({dst_ips[0]})")
                except Exception:  # noqa: BLE001
                    failures.append(f"{src['name']}→{dst['name']}(异常)")
        if failures:
            add("巨帧 ping 矩阵", "crit",
                f"共测 {tested}/{expected_pairs} 对，"
                f"失败：{'、'.join(failures)}"
                + (f"；未测：{'、'.join(untested)}" if untested else ""))
        elif tested < expected_pairs:
            add("巨帧 ping 矩阵", "unknown",
                f"只测了 {tested}/{expected_pairs} 对且已测全通，"
                f"未测：{'、'.join(untested)}，不能报全通")
        else:
            add("巨帧 ping 矩阵", "ok",
                f"共测 {tested}/{expected_pairs} 对，全通")
    return {"cluster_id": cluster_id, "checks": checks,
            "anomalies": anomalies,
            "ok": bool(checks)
            and all(c["status"] == "ok" for c in checks)}


def nccl_env_check(cluster_id, fernet_key=None) -> dict:
    """只读核查各节点 NCCL/Gloo 环境变量（容器外 env + 预期键清单）。"""
    cluster = targets.get_cluster(cluster_id)
    expected = ["NCCL_IB_HCA", "NCCL_IB_GID_INDEX", "NCCL_IB_TC",
                "NCCL_SOCKET_IFNAME", "GLOO_SOCKET_IFNAME"]
    nodes = []
    for member in cluster["members"]:
        row = targets.get_host_row(member["id"])
        try:
            result = run_host_command(row, "env | grep -E '^(NCCL|GLOO|VLLM)_'",
                                      targets.host_password(row, fernet_key),
                                      timeout=20)
            found = dict(re.findall(r"^([A-Z_]+)=(.*)$", result["output"],
                                    re.M))
        except Exception as e:  # noqa: BLE001
            found, result = {}, {"output": str(e)}
        nodes.append({"host_id": member["id"], "name": member["name"],
                      "env": found,
                      "missing": [k for k in expected if k not in found],
                      "note": "容器内环境以启动参数为准，此为节点 shell 环境"})
    return {"cluster_id": cluster_id, "expected_keys": expected,
            "nodes": nodes}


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


def service_status(cluster_id, fernet_key=None) -> dict:
    """只读：各节点容器状态 + head 服务端口监听。"""
    cluster = targets.get_cluster(cluster_id)
    svc = _service(cluster)
    container = svc.get("container") or "inference"
    nodes = []
    for member in cluster["members"]:
        row = targets.get_host_row(member["id"])
        try:
            result = run_host_command(
                row, f"docker ps --filter name={container} "
                     "--format '{{.Names}} {{.Image}} {{.Status}}'",
                targets.host_password(row, fernet_key), timeout=20)
            running = container in result["output"]
            detail = result["output"].strip()[:300]
        except Exception as e:  # noqa: BLE001
            running, detail = False, str(e)[:300]
        nodes.append({"host_id": member["id"], "name": member["name"],
                      "role": member["role"], "container_running": running,
                      "detail": detail})
    status = ("running" if nodes and all(n["container_running"]
                                         for n in nodes)
              else "partial" if any(n["container_running"] for n in nodes)
              else "stopped")
    return {"cluster_id": cluster_id, "service": svc, "status": status,
            "nodes": nodes}


def _http_json(url: str, payload: dict | None = None,
               timeout: float = 30.0) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET")
    started = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
    return {"status": resp.status, "body": body,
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
        models_data = json.loads(models_resp["body"])
        entries = models_data.get("data") \
            if isinstance(models_data, dict) else None
        models = [d.get("id") for d in entries
                  if isinstance(d, dict) and d.get("id")] \
            if isinstance(entries, list) else []
    except json.JSONDecodeError as e:
        return {"cluster_id": cluster_id, "ok": False,
                "detail": f"/v1/models 响应非 JSON：{e}", "models": [],
                "smoke": None}
    except Exception as e:  # noqa: BLE001
        return {"cluster_id": cluster_id, "ok": False,
                "detail": f"/v1/models 不可达：{e}", "models": [],
                "smoke": None}
    smoke_result = None
    if smoke:
        model = svc.get("model") or (models[0] if models else "")
        try:
            resp = _http_json(f"{base}/v1/chat/completions", {
                "model": model,
                "messages": [{"role": "user",
                              "content": "用一句话介绍你自己。"}],
                "max_tokens": 64}, timeout=120)
            data = json.loads(resp["body"])
            # 冒烟口径：choices 存在、usage.completion_tokens>0、
            # finish_reason=stop（length 截断判不 ok，见
            # _validate_chat_response）、内容 sanity 通过。
            validated = _validate_chat_response(data, allow_length=False)
            smoke_result = {
                "ok": validated["ok"],
                "reply": validated["reply"][:500],
                "sanity": validated["sanity"],
                "finish_reason": validated["finish_reason"],
                "completion_tokens": validated["completion_tokens"],
                "detail": "；".join(validated["problems"]),
                "elapsed_ms": resp["elapsed_ms"]}
        except json.JSONDecodeError as e:
            smoke_result = {"ok": False, "reply": "",
                            "detail": f"冒烟响应非 JSON：{e}"}
        except Exception as e:  # noqa: BLE001
            smoke_result = {"ok": False, "reply": "", "detail": str(e)}
    ok = bool(models) and (smoke_result is None or smoke_result["ok"])
    return {"cluster_id": cluster_id, "ok": ok,
            "detail": "服务健康" if ok else "服务异常，见 smoke 明细",
            "models": models, "smoke": smoke_result}


def check_output_sanity(text: str) -> dict:
    """输出塌缩检测：防 eager 单 token 塌缩与重复生成冒充高吞吐。

    判失败：空输出、纯符号、单字符、同一 token 重复 ≥3 次
    （a a a / ok ok ok）、短周期（1–4 字）整段重复 ≥3 遍
    （!!!! / ababab / 你好你好你好）、长周期（5–64 字）子串重复
    ≥3 遍且覆盖全文 ≥50%（如 20 字句重复 5 遍）。
    不误杀：健康冒烟的短回复（「你好。」「hello」单个有意义词）
    与正常长文（重复片段覆盖率低、非严格周期）均判正常。
    """
    cleaned = (text or "").strip()
    if not cleaned:
        return {"ok": False, "reason": "输出为空"}
    if not re.search(r"[0-9A-Za-z\u3400-\u9fff]", cleaned):
        return {"ok": False,
                "reason": f"输出为纯符号「{cleaned[:20]}」（单 token 塌缩）"}
    if len(cleaned) == 1:
        return {"ok": False,
                "reason": f"输出塌缩为单字符「{cleaned}」"}
    tokens = [t.strip(".,!?;:，。！？；：、\"'()[]{}<>《》")
              for t in cleaned.split()]
    tokens = [t for t in tokens if t]
    if len(tokens) >= 3 and len(set(tokens)) == 1:
        return {"ok": False,
                "reason": f"输出塌缩为 token「{tokens[0]}」重复 "
                          f"{len(tokens)} 次"}
    if len(tokens) >= 8 and len(set(tokens)) <= 2:
        return {"ok": False, "reason": "输出塌缩为重复 token"}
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
    # 长周期重复：周期 p 的严格周期片段（s[i]==s[i-p] 连续成立）
    # 至少 3 个周期且覆盖全文一半以上。正常长文在任意移位下的
    # 逐字相等只是零星命中，连续段远达不到 3 个周期，不误杀。
    scan = cleaned[:20000]
    n = len(scan)
    if n >= 15:
        for period in range(1, 65):
            if 3 * period > n:
                break
            run = longest = 0
            for i in range(period, n):
                if scan[i] == scan[i - period]:
                    run += 1
                    longest = max(longest, run)
                else:
                    run = 0
            segment = longest + period if longest else 0
            if segment >= 3 * period and segment * 2 >= n:
                return {"ok": False,
                        "reason": f"输出为周期 {period} 字的子串重复"
                                  f"（覆盖全文 {segment * 100 // n}%），"
                                  "疑似重复生成塌缩"}
    return {"ok": True, "reason": "输出内容正常"}


def _completion_tokens(data: dict):
    """取 usage.completion_tokens；缺失/非数字返回 None。"""
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return None
    value = usage.get("completion_tokens")
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _validate_chat_response(data, *, allow_length: bool) -> dict:
    """校验一条 chat/completions 响应：choices/usage/finish_reason/sanity。

    口径：choices 必须存在且有文本 content；usage.completion_tokens
    必须 >0（缺失/0 说明计数证据缺失，不报 ok）；finish_reason
    必须为 stop（测速 allow_length=True 时 length 是 max_tokens
    的预期结束，也算正常）；缺失/None/error/content_filter 等
    一律不 ok。健康冒烟 allow_length=False：冒烟只要求一句话，
    64 token 内未自然结束（length 截断）说明输出异常或疑似重复
    生成，判不 ok 并在 problems 里说明。
    """
    problems: list[str] = []
    reply = ""
    finish_reason = None
    if not isinstance(data, dict):
        return {"ok": False, "reply": "", "finish_reason": None,
                "completion_tokens": None,
                "sanity": {"ok": False, "reason": "响应不是 JSON 对象"},
                "problems": ["响应 JSON 不是对象"]}
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices \
            or not isinstance(choices[0], dict):
        problems.append("choices 缺失或为空")
    else:
        choice = choices[0]
        finish_reason = choice.get("finish_reason")
        message = choice.get("message")
        content = message.get("content") if isinstance(message, dict) \
            else None
        if isinstance(content, str):
            reply = content
        elif isinstance(content, list):
            reply = "".join(part.get("text", "") for part in content
                            if isinstance(part, dict)
                            and part.get("type") == "text")
            if not reply:
                problems.append("choices[0].message.content 无文本内容")
        else:
            problems.append("choices[0].message.content 缺失或非文本")
    completion_tokens = _completion_tokens(data)
    if completion_tokens is None:
        problems.append("usage.completion_tokens 缺失或非数字")
    elif completion_tokens <= 0:
        problems.append(f"usage.completion_tokens={completion_tokens}"
                        "（应 >0）")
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
    concurrency = max(1, min(int(concurrency or 1), 32))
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
                "single_stream_tok_s": single if concurrency == 1 else None,
                "aggregate_tok_s": aggregate,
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
        # 预热（冷启动惩罚不计入）；预热响应也须是 JSON，
        # 否则端点形态不对，测速数字无意义。
        warmup = _http_json(f"{base}/v1/chat/completions",
                            {**payload, "max_tokens": 16}, timeout=180)
        try:
            json.loads(warmup["body"])
        except json.JSONDecodeError as e:
            return {"cluster_id": cluster_id, "ok": False,
                    "detail": f"预热响应非 JSON：{e}",
                    "concurrency": concurrency}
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
        try:
            data = json.loads(resp["body"])
        except json.JSONDecodeError as e:
            validated = {"ok": False, "reply": "", "finish_reason": None,
                         "completion_tokens": None,
                         "sanity": {"ok": False,
                                    "reason": "响应非 JSON"},
                         "problems": [f"响应非 JSON：{e}"]}
        else:
            validated = _validate_chat_response(data, allow_length=True)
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
            "single_stream_tok_s": aggregate if concurrency == 1 else None,
            "aggregate_tok_s": aggregate, "sanity": sanity,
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
