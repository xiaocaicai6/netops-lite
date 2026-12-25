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
    m = re.search(r"(\d+) packets transmitted, (\d+) received,"
                  r" ([\d.]+)% packet loss", output or "")
    if not m:
        return {"parsed": False, "ok": False}
    loss = float(m.group(3))
    return {"parsed": True, "sent": int(m.group(1)),
            "received": int(m.group(2)), "loss_percent": loss,
            "ok": loss == 0}


def fabric_checks(cluster_id, fernet_key=None, username="",
                  include_ping: bool = True) -> dict:
    """只读 fabric 核查：交换机桥/MTU、节点接口/RDMA/GID、巨帧 ping 矩阵。

    全部只读命令；判定通用（换品牌交换机/换节点数成立）：链路 Up、
    MTU≥9000、GID 索引四台一致、巨帧 ping 全通。解析不了的标未知。
    """
    cluster = targets.get_cluster(cluster_id)
    checks: list[dict] = []
    anomalies: list[dict] = []

    def add(name, status, detail):
        checks.append({"name": name, "status": status, "detail": detail})
        if status in ("warn", "crit"):
            anomalies.append({"level": status, "category": "fabric",
                              "message": f"{name}：{detail}"})

    # 交换机侧（只读）
    switch_id = cluster.get("switch_device_id")
    if switch_id:
        dev = db.query_one("SELECT * FROM devices WHERE id=?", (switch_id,))
        if dev:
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
                bridge_out = outputs.get(cmds[0], "")
                if vendor == "mikrotik":
                    hw_ports = _mikrotik_bridge_hw_ports(bridge_out)
                    hw = len(hw_ports)
                    add("交换机桥硬件卸载",
                        "ok" if hw >= max(1, len(cluster["members"])) else "warn",
                        f"bridge port 带 H 标志 {hw} 个"
                        f"（期望 ≥{len(cluster['members'])}）")
                    mtu_values = _mikrotik_l2mtu_values(
                        outputs.get(cmds[1], ""), hw_ports)
                    if mtu_values:
                        add("交换机 L2MTU",
                            "ok" if min(mtu_values) >= 9216 else "warn",
                            f"最小 L2MTU {min(mtu_values)}（期望 ≥9216）")
                    else:
                        add("交换机 L2MTU", "unknown",
                            "回显未解析到 l2mtu，需人工核对")
                else:
                    add("交换机接口状态", "unknown",
                        "非 MikroTik 交换机，接口回显已采集，"
                        "速率/MTU 请结合回显判定")
            except Exception as e:  # noqa: BLE001
                add("交换机核查", "crit", f"采集失败：{e}")
    else:
        add("高速交换机", "warn", "集群未绑定高速交换机设备")

    # 节点侧（只读）
    gid_indexes = set()
    fabric_ip_by_host: dict[int, list[str]] = {}
    for member in cluster["members"]:
        row = targets.get_host_row(member["id"])
        password = targets.host_password(row, fernet_key)
        fabric_ip_by_host[member["id"]] = member.get("fabric_ips") or []
        try:
            result = run_host_command(
                row, "ip link show; ibdev2netdev; show_gids",
                password, timeout=30)
            out = result["output"]
        except Exception as e:  # noqa: BLE001
            add(f"节点 {member['name']}", "crit", f"采集失败：{e}")
            continue
        mtus = [int(x) for x in re.findall(
            r"en[Pp]\S+:\s*<[^>]*>\s*mtu\s+(\d+)", out)]
        if mtus:
            add(f"节点 {member['name']} 高速接口 MTU",
                "ok" if min(mtus) >= 9000 else "warn",
                f"MTU {mtus}（期望 9000）")
        down = re.findall(r"(\S+)\s+port\s+\d+\s+==>\s+(\S+)\s+\(Down\)", out)
        add(f"节点 {member['name']} RDMA 链路",
            "crit" if down else "ok",
            f"Down 的 RDMA 设备：{down}" if down else "RDMA 设备均 Up")
        for m in re.finditer(r"^\S+\s+\d+\s+(\d+)\s+\S+\s+"
                             r"\d+\.\d+\.\d+\.\d+\s+v2", out, re.M):
            gid_indexes.add(int(m.group(1)))
    if gid_indexes:
        add("RoCE GID 索引一致性",
            "ok" if len(gid_indexes) == 1 else "crit",
            f"各节点 GID 索引集合 {sorted(gid_indexes)}"
            + ("（一致）" if len(gid_indexes) == 1
               else "（不一致，集合通信会挂起）"))

    # 巨帧 ping 矩阵（只读；每对节点测第一条 fabric 路径）
    if include_ping and len(cluster["members"]) >= 2:
        failures = []
        tested = 0
        for src in cluster["members"]:
            row = targets.get_host_row(src["id"])
            password = targets.host_password(row, fernet_key)
            for dst in cluster["members"]:
                if dst["id"] == src["id"]:
                    continue
                dst_ips = fabric_ip_by_host.get(dst["id"]) or []
                if not dst_ips:
                    continue
                tested += 1
                try:
                    result = run_host_command(
                        row, f"ping -c 3 -M do -s 8972 {dst_ips[0]}",
                        password, timeout=20)
                    parsed = parse_ping(result["output"])
                    if not parsed["ok"]:
                        failures.append(
                            f"{src['name']}→{dst['name']}({dst_ips[0]})")
                except Exception:  # noqa: BLE001
                    failures.append(f"{src['name']}→{dst['name']}(异常)")
        if tested:
            add("巨帧 ping 矩阵",
                "ok" if not failures else "crit",
                f"共测 {tested} 对" + ("，全通" if not failures
                                       else f"，失败：{'、'.join(failures)}"))
        else:
            add("巨帧 ping 矩阵", "unknown",
                "成员未填 fabric IP，无法做巨帧矩阵测试")
    return {"cluster_id": cluster_id, "checks": checks,
            "anomalies": anomalies,
            "ok": not any(c["status"] == "crit" for c in checks)}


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
        models = [d.get("id") for d in
                  json.loads(models_resp["body"]).get("data", [])]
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
            reply = (data.get("choices") or [{}])[0].get(
                "message", {}).get("content", "")
            sanity = check_output_sanity(reply)
            smoke_result = {"ok": sanity["ok"], "reply": reply[:500],
                            "sanity": sanity,
                            "elapsed_ms": resp["elapsed_ms"]}
        except Exception as e:  # noqa: BLE001
            smoke_result = {"ok": False, "reply": "", "detail": str(e)}
    ok = bool(models) and (smoke_result is None or smoke_result["ok"])
    return {"cluster_id": cluster_id, "ok": ok,
            "detail": "服务健康" if ok else "服务异常，见 smoke 明细",
            "models": models, "smoke": smoke_result}


def check_output_sanity(text: str) -> dict:
    """输出塌缩检测：单 token 重复/整段同一字符/空输出判失败。"""
    cleaned = (text or "").strip()
    if not cleaned:
        return {"ok": False, "reason": "输出为空"}
    if len(cleaned) >= 8 and len(set(cleaned)) <= 2:
        return {"ok": False,
                "reason": f"输出塌缩为重复字符「{cleaned[:20]}…」"}
    tokens = cleaned.split()
    if len(tokens) >= 8 and len(set(tokens)) <= 2:
        return {"ok": False, "reason": "输出塌缩为重复 token"}
    # 无空格长串重复同一子串（如 !!!!!! 或 abcabcabc）
    if len(cleaned) >= 24:
        for unit_len in (1, 2, 3, 4):
            unit = cleaned[:unit_len]
            if unit * (len(cleaned) // unit_len) == \
                    cleaned[:unit_len * (len(cleaned) // unit_len)]:
                return {"ok": False,
                        "reason": f"输出为子串「{unit}」无限重复（塌缩）"}
    return {"ok": True, "reason": "输出内容正常"}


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
        # 预热（冷启动惩罚不计入）
        _http_json(f"{base}/v1/chat/completions",
                   {**payload, "max_tokens": 16}, timeout=180)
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
    total_tokens, replies = 0, []
    for resp in results:
        data = json.loads(resp["body"])
        usage = data.get("usage") or {}
        total_tokens += int(usage.get("completion_tokens") or 0)
        replies.append((data.get("choices") or [{}])[0].get(
            "message", {}).get("content", ""))
    sanity = check_output_sanity(replies[0] if replies else "")
    aggregate = round(total_tokens / elapsed, 1) if elapsed else 0
    return {"cluster_id": cluster_id, "ok": sanity["ok"],
            "concurrency": concurrency, "max_tokens": max_tokens,
            "total_completion_tokens": total_tokens,
            "elapsed_sec": round(elapsed, 2),
            "single_stream_tok_s": aggregate if concurrency == 1 else None,
            "aggregate_tok_s": aggregate, "sanity": sanity,
            "sample_reply": (replies[0] if replies else "")[:200],
            "detail": ("实测（预热后，usage token 计数）" if sanity["ok"]
                       else "输出塌缩，吞吐数字无效（防假吞吐判定）")}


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
                "ok": result["exit_code"] in (0, None),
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
