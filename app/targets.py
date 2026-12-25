"""纳管对象层（v3.0）：网络设备 / Linux 主机 / 集群三类目标。

集群是逻辑对象：多台主机（head/worker）+ 高速交换机（设备台账）+
推理服务（engine/model/image/port）绑定成一个目标，画像汇总后注入
Agent 上下文，模型面对整个拓扑规划，而不是孤立机器。

凭证口径与设备一致：密码 Fernet 加密落库、永不回显；只读角色可看
台账与画像，增删改需管理员（main 层拦截）。
"""
import json

from . import db, platform_log
from .crypto import decrypt_text, encrypt_text
from .host_transport import collect_host_profile, run_host_command


class TargetError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ------------------------------------------------------------------ 主机
def _public_host(row: dict) -> dict:
    profile = db.loads(row.get("profile_json") or "{}", {})
    return {
        "id": row["id"], "name": row["name"], "ip": row.get("ip") or "",
        "port": row.get("port") or 22, "username": row.get("username") or "",
        "has_password": bool(row.get("password_enc")),
        "key_path": row.get("key_path") or "",
        "role": row.get("role") or "worker",
        "group_name": row.get("group_name") or "默认分组",
        "is_mock": bool(row.get("is_mock")),
        "status": row.get("status") or "unknown",
        "last_seen": row.get("last_seen") or "",
        "profile": profile, "profile_at": row.get("profile_at") or "",
        "remark": row.get("remark") or "",
        "created_at": row.get("created_at") or "",
    }


def list_hosts() -> list[dict]:
    return [_public_host(r) for r in
            db.query("SELECT * FROM hosts ORDER BY id")]


def get_host_row(host_id) -> dict:
    row = db.query_one("SELECT * FROM hosts WHERE id=?", (host_id,))
    if not row:
        raise TargetError(404, f"主机不存在：{host_id}")
    return row


def get_host(host_id) -> dict:
    return _public_host(get_host_row(host_id))


def create_host(payload: dict, fernet_key=None, username="") -> dict:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise TargetError(400, "主机名称不能为空")
    is_mock = 1 if payload.get("is_mock") else 0
    ip = str(payload.get("ip") or "").strip()
    if not is_mock and not ip:
        raise TargetError(400, "主机 IP 不能为空（演示主机可留空）")
    password = str(payload.get("password") or "")
    password_enc = ""
    if password:
        if not fernet_key:
            raise TargetError(400, "当前会话无凭证密钥，无法加密保存主机密码")
        password_enc = encrypt_text(fernet_key, password)
    host_id = db.execute(
        "INSERT INTO hosts(name, ip, port, username, password_enc, key_path,"
        " role, group_name, is_mock, mock_key, status, remark, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, ip, int(payload.get("port") or 22),
         str(payload.get("username") or ""), password_enc,
         str(payload.get("key_path") or ""),
         str(payload.get("role") or "worker"),
         str(payload.get("group_name") or "默认分组"), is_mock,
         str(payload.get("mock_key") or ""),
         "online" if is_mock else "unknown",
         str(payload.get("remark") or ""), db.now_iso()))
    db.audit(username, "新增主机", f"{name}（{ip or '演示'}）")
    return get_host(host_id)


def update_host(host_id, payload: dict, fernet_key=None, username="") -> dict:
    row = get_host_row(host_id)
    fields, params = [], []
    for key in ("name", "ip", "username", "key_path", "role",
                "group_name", "remark"):
        if key in payload and payload[key] is not None:
            fields.append(f"{key}=?")
            params.append(str(payload[key]))
    if payload.get("port"):
        fields.append("port=?")
        params.append(int(payload["port"]))
    if payload.get("password"):
        if not fernet_key:
            raise TargetError(400, "当前会话无凭证密钥，无法加密保存主机密码")
        fields.append("password_enc=?")
        params.append(encrypt_text(fernet_key, str(payload["password"])))
    if fields:
        params.append(host_id)
        db.execute(f"UPDATE hosts SET {', '.join(fields)} WHERE id=?", params)
    db.audit(username, "更新主机", f"{row['name']}（#{host_id}）")
    return get_host(host_id)


def delete_host(host_id, username="") -> dict:
    row = get_host_row(host_id)
    db.execute("DELETE FROM cluster_members WHERE host_id=?", (host_id,))
    db.execute("DELETE FROM hosts WHERE id=?", (host_id,))
    db.audit(username, "删除主机", f"{row['name']}（#{host_id}）")
    return {"ok": True, "deleted": host_id}


def host_password(row: dict, fernet_key) -> str:
    if not row.get("password_enc") or not fernet_key:
        return ""
    try:
        return decrypt_text(fernet_key, row["password_enc"]) or ""
    except Exception:  # noqa: BLE001
        return ""


def test_host(host_id, fernet_key=None, username="") -> dict:
    row = get_host_row(host_id)
    try:
        result = run_host_command(
            row, "hostname; uname -srm", host_password(row, fernet_key),
            timeout=20)
        ok = result["exit_code"] in (0, None) and not result["timeout"]
        output = result["output"]
    except Exception as e:  # noqa: BLE001
        ok, output = False, str(e)
    db.execute("UPDATE hosts SET status=?, last_seen=? WHERE id=?",
               ("online" if ok else "offline", db.now_iso(), host_id))
    platform_log.record(
        "device", f"主机连接测试{'成功' if ok else '失败'}：{row['name']}",
        level="info" if ok else "warn", username=username,
        device_name=row["name"], detail={"host_id": host_id,
                                         "output": output[:500]})
    return {"ok": ok, "host_id": host_id, "name": row["name"],
            "output": output[:2000]}


def refresh_host_profile(host_id, fernet_key=None, username="") -> dict:
    row = get_host_row(host_id)
    profile = collect_host_profile(row, host_password(row, fernet_key))
    db.execute(
        "UPDATE hosts SET profile_json=?, profile_at=?, status='online',"
        " last_seen=? WHERE id=?",
        (db.dumps(profile), db.now_iso(), db.now_iso(), host_id))
    return {"ok": True, "host": get_host(host_id), "profile": profile}


# ------------------------------------------------------------------ 集群
def _cluster_members(cluster_id) -> list[dict]:
    rows = db.query(
        "SELECT m.role AS member_role, m.fabric_ips_json, h.*"
        " FROM cluster_members m JOIN hosts h ON h.id=m.host_id"
        " WHERE m.cluster_id=? ORDER BY CASE m.role WHEN 'head' THEN 0"
        " ELSE 1 END, h.id", (cluster_id,))
    members = []
    for row in rows:
        public = _public_host(row)
        public["role"] = row.get("member_role") or public["role"]
        public["fabric_ips"] = db.loads(row.get("fabric_ips_json") or "[]", [])
        members.append(public)
    return members


def _public_cluster(row: dict, detail: bool = False) -> dict:
    members = _cluster_members(row["id"])
    switch = None
    if row.get("switch_device_id"):
        dev = db.query_one("SELECT id, name, vendor, model, ip, status"
                           " FROM devices WHERE id=?",
                           (row["switch_device_id"],))
        if dev:
            switch = dict(dev)
    cluster = {
        "id": row["id"], "name": row["name"],
        "remark": row.get("remark") or "",
        "switch_device_id": row.get("switch_device_id"),
        "switch_name": switch["name"] if switch else "",
        "switch": switch,
        "members": members,
        "member_host_ids": [m["id"] for m in members],
        "head_host_id": next((m["id"] for m in members
                              if m["role"] == "head"),
                             members[0]["id"] if members else None),
        "service": db.loads(row.get("service_json") or "{}", {}),
        "is_mock": bool(row.get("is_mock")),
        "created_at": row.get("created_at") or "",
    }
    if detail:
        cluster["profile"] = build_cluster_profile(row, members, switch)
        cluster["profile_at"] = row.get("profile_at") or ""
    return cluster


def build_cluster_profile(row: dict, members=None, switch=None) -> dict:
    """集群画像汇总：节点/fabric/服务。只汇总已采集事实，不编造。"""
    if members is None:
        members = _cluster_members(row["id"])
    saved = db.loads(row.get("profile_json") or "{}", {})
    nodes = []
    for m in members:
        p = m.get("profile") or {}
        nodes.append({
            "host_id": m["id"], "name": m["name"], "role": m["role"],
            "ip": m["ip"], "status": m["status"],
            "fabric_ips": m.get("fabric_ips") or [],
            "os": p.get("os", ""), "gpu": p.get("gpu", ""),
            "memory_gb": p.get("memory_gb"),
            "disks": p.get("disks", []),
            "interfaces": p.get("interfaces", []),
            "rdma": p.get("rdma", []),
            "roce_gids": p.get("roce_gids", []),
            "profile_at": m.get("profile_at", ""),
        })
    fabric = saved.get("fabric") or {}
    if not fabric:
        # 从节点画像推导 fabric 概览（链路状态/接口 MTU），速率需巡检实测
        links = []
        for node in nodes:
            for iface in node["interfaces"]:
                if iface["name"].startswith(("enp", "enP")):
                    links.append({"host": node["name"],
                                  "interface": iface["name"],
                                  "state": iface.get("state", ""),
                                  "mtu": iface.get("mtu"),
                                  "addresses": iface.get("addresses", [])})
        fabric = {"links": links,
                  "switch": (switch or {}).get("name", ""),
                  "note": "速率/RoCE 实测见集群巡检"}
    return {"nodes": nodes, "fabric": fabric,
            "service": {**db.loads(row.get("service_json") or "{}", {}),
                        **(saved.get("service") or {})},
            "node_count": len(nodes)}


def list_clusters() -> list[dict]:
    return [_public_cluster(r) for r in
            db.query("SELECT * FROM clusters ORDER BY id")]


def get_cluster_row(cluster_id) -> dict:
    row = db.query_one("SELECT * FROM clusters WHERE id=?", (cluster_id,))
    if not row:
        raise TargetError(404, f"集群不存在：{cluster_id}")
    return row


def get_cluster(cluster_id, detail: bool = True) -> dict:
    return _public_cluster(get_cluster_row(cluster_id), detail=detail)


def _save_members(cluster_id, payload: dict) -> None:
    member_ids = payload.get("member_host_ids") or []
    head_id = payload.get("head_host_id")
    fabric_ips = payload.get("fabric_ips") or {}
    db.execute("DELETE FROM cluster_members WHERE cluster_id=?", (cluster_id,))
    for host_id in member_ids:
        get_host_row(host_id)  # 校验存在
        role = "head" if head_id and int(host_id) == int(head_id) else "worker"
        ips = fabric_ips.get(str(host_id)) or fabric_ips.get(host_id) or []
        db.execute(
            "INSERT INTO cluster_members(cluster_id, host_id, role,"
            " fabric_ips_json) VALUES (?, ?, ?, ?)",
            (cluster_id, int(host_id), role, db.dumps(ips)))


def create_cluster(payload: dict, username="") -> dict:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise TargetError(400, "集群名称不能为空")
    cluster_id = db.execute(
        "INSERT INTO clusters(name, remark, switch_device_id, service_json,"
        " is_mock, mock_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (name, str(payload.get("remark") or ""),
         payload.get("switch_device_id") or None,
         db.dumps(payload.get("service") or {}),
         1 if payload.get("is_mock") else 0,
         str(payload.get("mock_key") or ""), db.now_iso()))
    _save_members(cluster_id, payload)
    db.audit(username, "新增集群", f"{name}（#{cluster_id}）")
    return get_cluster(cluster_id)


def update_cluster(cluster_id, payload: dict, username="") -> dict:
    row = get_cluster_row(cluster_id)
    fields, params = [], []
    if payload.get("name"):
        fields.append("name=?")
        params.append(str(payload["name"]))
    if "remark" in payload:
        fields.append("remark=?")
        params.append(str(payload.get("remark") or ""))
    if "switch_device_id" in payload:
        fields.append("switch_device_id=?")
        params.append(payload.get("switch_device_id") or None)
    if "service" in payload:
        fields.append("service_json=?")
        params.append(db.dumps(payload.get("service") or {}))
    if fields:
        params.append(cluster_id)
        db.execute(f"UPDATE clusters SET {', '.join(fields)} WHERE id=?",
                   params)
    if "member_host_ids" in payload:
        _save_members(cluster_id, payload)
    db.audit(username, "更新集群", f"{row['name']}（#{cluster_id}）")
    return get_cluster(cluster_id)


def delete_cluster(cluster_id, username="") -> dict:
    row = get_cluster_row(cluster_id)
    db.execute("DELETE FROM cluster_members WHERE cluster_id=?", (cluster_id,))
    db.execute("DELETE FROM clusters WHERE id=?", (cluster_id,))
    db.audit(username, "删除集群", f"{row['name']}（#{cluster_id}）")
    return {"ok": True, "deleted": cluster_id}


def save_cluster_profile(cluster_id, profile: dict) -> None:
    db.execute("UPDATE clusters SET profile_json=?, profile_at=? WHERE id=?",
               (db.dumps(profile), db.now_iso(), cluster_id))


# ------------------------------------------------------------------ 目标总览
def list_targets() -> list[dict]:
    targets = []
    for dev in db.query("SELECT id, name, vendor, model, ip, status,"
                        " connection_type FROM devices ORDER BY id"):
        targets.append({
            "type": "device", "id": dev["id"], "name": dev["name"],
            "detail": " ".join(x for x in (dev.get("vendor"),
                                           dev.get("model"),
                                           dev.get("ip")) if x),
            "status": dev.get("status") or "unknown"})
    for host in list_hosts():
        p = host.get("profile") or {}
        targets.append({
            "type": "host", "id": host["id"], "name": host["name"],
            "detail": " ".join(x for x in (host["ip"], p.get("gpu", ""),
                                           host["role"]) if x),
            "status": host["status"]})
    for cluster in list_clusters():
        svc = cluster.get("service") or {}
        targets.append({
            "type": "cluster", "id": cluster["id"], "name": cluster["name"],
            "detail": (f"{len(cluster['members'])} 节点"
                       + (f" · {svc.get('engine')}" if svc.get("engine") else "")
                       + (f" · {svc.get('model')}" if svc.get("model") else "")),
            "status": (svc.get("status") or "unknown")})
    return targets


def resolve_target(target_type: str, target_id) -> dict:
    """统一目标解析：返回 {type,id,name,row/public}，不存在抛 TargetError。"""
    if target_type == "device":
        row = db.query_one("SELECT * FROM devices WHERE id=?", (target_id,))
        if not row:
            raise TargetError(404, f"设备不存在：{target_id}")
        return {"type": "device", "id": row["id"], "name": row["name"],
                "row": row}
    if target_type == "host":
        row = get_host_row(target_id)
        return {"type": "host", "id": row["id"], "name": row["name"],
                "row": row}
    if target_type == "cluster":
        row = get_cluster_row(target_id)
        return {"type": "cluster", "id": row["id"], "name": row["name"],
                "row": row, "cluster": get_cluster(target_id)}
    raise TargetError(400, f"不支持的目标类型：{target_type}"
                           "（可选 device/host/cluster）")


# ------------------------------------------------------------ Agent 上下文
def cluster_context_text(cluster_id) -> str:
    """集群画像注入文本：事实清单供模型规划，不含流程脚本。"""
    cluster = get_cluster(cluster_id)
    profile = cluster.get("profile") or {}
    lines = [f"【当前集群】{cluster['name']}（id={cluster['id']}，"
             f"{profile.get('node_count', 0)} 节点）"]
    if cluster.get("switch"):
        sw = cluster["switch"]
        lines.append(f"高速交换机：{sw['name']}（device_id={sw['id']}，"
                     f"{sw.get('vendor', '')} {sw.get('model', '')}，"
                     f"{sw.get('ip', '')}）")
    for node in profile.get("nodes", []):
        bits = [f"{node['name']}（host_id={node['host_id']}，{node['role']}，"
                f"{node['ip'] or '演示'}，{node['status']}）"]
        if node.get("gpu"):
            bits.append(node["gpu"])
        if node.get("memory_gb"):
            bits.append(f"内存 {node['memory_gb']}GB")
        if node.get("fabric_ips"):
            bits.append("fabric " + "/".join(node["fabric_ips"]))
        ifaces = [f"{i['name']} mtu={i.get('mtu') or '?'} {i.get('state', '')}"
                  for i in node.get("interfaces", [])
                  if i["name"].startswith(("enp", "enP"))]
        if ifaces:
            bits.append("高速接口 " + "；".join(ifaces))
        gids = [f"{g['device']} idx={g['index']}"
                for g in node.get("roce_gids", [])]
        if gids:
            bits.append("RoCE GID " + "；".join(gids))
        lines.append("- " + "，".join(bits))
    svc = profile.get("service") or {}
    if svc:
        lines.append("推理服务：" + "，".join(
            f"{k}={v}" for k, v in svc.items() if v not in ("", None)))
    experience = list_target_experience("cluster", cluster_id, limit=8)
    if experience:
        lines.append("本集群已验证经验：")
        for item in experience:
            lines.append(f"- [{item['outcome']}] {item['command_pattern']}"
                         f"：{item['detail']}")
    return "\n".join(lines)


def host_context_text(host_id) -> str:
    host = get_host(host_id)
    p = host.get("profile") or {}
    lines = [f"【当前主机】{host['name']}（host_id={host['id']}，"
             f"{host['ip'] or '演示'}，{host['role']}，{host['status']}）"]
    facts = []
    for key, label in (("os", "系统"), ("gpu", "GPU"), ("driver", "驱动"),
                       ("cuda", "CUDA"), ("docker", "Docker"),
                       ("memory_gb", "内存GB"), ("cpu_cores", "CPU核")):
        if p.get(key):
            facts.append(f"{label}={p[key]}")
    if facts:
        lines.append("，".join(facts))
    for iface in p.get("interfaces", []):
        lines.append(f"- 接口 {iface['name']} {iface.get('state', '')} "
                     f"mtu={iface.get('mtu') or '?'} "
                     f"{' '.join(iface.get('addresses', []))}")
    for rdma in p.get("rdma", []):
        lines.append(f"- RDMA {rdma['device']} -> {rdma['interface']} "
                     f"({rdma['state']})")
    experience = list_target_experience("host", host_id, limit=8)
    if experience:
        lines.append("本主机已验证经验：")
        for item in experience:
            lines.append(f"- [{item['outcome']}] {item['command_pattern']}"
                         f"：{item['detail']}")
    return "\n".join(lines)


# ------------------------------------------------------------ 经验沉淀
def record_target_experience(target_type: str, target_id, command: str,
                             outcome: str, detail: str = "",
                             cluster_id=None, target_name: str = "") -> None:
    """经验按目标/集群沉淀进 agent_experience（与设备经验同一张表）。"""
    try:
        from .adaptive import command_signature
        signature = command_signature(command)
    except Exception:  # noqa: BLE001
        signature = ""
    existing = db.query_one(
        "SELECT id FROM agent_experience WHERE target_type=? AND target_id=?"
        " AND signature=? AND outcome=? AND status='active'",
        (target_type, target_id, signature, outcome)) if signature else None
    now = db.now_iso()
    if existing:
        db.execute(
            "UPDATE agent_experience SET hits=hits+1, detail=?, updated_at=?,"
            " last_seen_at=? WHERE id=?",
            (detail[:500], now, now, existing["id"]))
        return
    db.execute(
        "INSERT INTO agent_experience(device_id, device_name, vendor, outcome,"
        " signature, command_pattern, category, detail, source, status,"
        " created_at, updated_at, last_seen_at, target_type, target_id,"
        " cluster_id) VALUES (NULL, ?, '', ?, ?, ?, ?, ?, 'agent', 'active',"
        " ?, ?, ?, ?, ?, ?)",
        (target_name, outcome, signature, (command or "")[:300],
         target_type, detail[:500], now, now, now, target_type, target_id,
         cluster_id))


def list_target_experience(target_type: str, target_id, limit: int = 20):
    try:
        return db.query(
            "SELECT * FROM agent_experience WHERE target_type=? AND"
            " target_id=? AND status='active' ORDER BY hits DESC, id DESC"
            " LIMIT ?", (target_type, target_id, int(limit)))
    except Exception:  # noqa: BLE001 - 老库未迁移时不阻断
        return []


# ------------------------------------------------------------ 演示集群
def seed_demo_cluster(username: str = "") -> dict:
    """载入演示 AI 算力集群：4 台 Mock Spark + 1 台 Mock MikroTik 高速交换机。

    幂等：已存在同 mock_key 的对象直接复用。演示走与真机同一代码路径。
    """
    created = {"hosts": 0, "devices": 0, "clusters": 0}
    host_ids = []
    for idx in range(1, 5):
        mock_key = f"mock_spark_{idx}"
        row = db.query_one("SELECT * FROM hosts WHERE mock_key=?", (mock_key,))
        if not row:
            host = create_host({
                "name": f"DGX Spark {idx}（演示）",
                "ip": f"192.168.1.1{idx}", "username": "spark",
                "role": "head" if idx == 1 else "worker",
                "group_name": "AI 算力集群", "is_mock": True,
                "mock_key": mock_key,
                "remark": "演示节点（模拟 GB10/128GB）"}, username=username)
            created["hosts"] += 1
            host_id = host["id"]
        else:
            host_id = row["id"]
        host_ids.append(host_id)
        try:
            refresh_host_profile(host_id, username=username)
        except Exception:  # noqa: BLE001
            pass
    switch = db.query_one(
        "SELECT * FROM devices WHERE mock_key='mock_mikrotik_crs'")
    if not switch:
        switch_id = db.execute(
            "INSERT INTO devices(name, vendor, model, ip, port, username,"
            " password_enc, group_name, tags, status, last_seen, is_mock,"
            " mock_key, remark, created_at, connection_type)"
            " VALUES (?, 'mikrotik', 'CRS804-4DDQ', '192.168.1.2', 22,"
            " 'admin', '', '演示环境', '演示', 'online', ?, 1,"
            " 'mock_mikrotik_crs', '演示高速交换机（模拟 RouterOS）',"
            " ?, 'ssh')", ("高速交换机 CRS804（演示）", db.now_iso(),
                           db.now_iso()))
        created["devices"] += 1
    else:
        switch_id = switch["id"]
    cluster_row = db.query_one(
        "SELECT * FROM clusters WHERE mock_key='mock_spark_cluster'")
    if not cluster_row:
        fabric_ips = {str(hid): [f"10.20.1.1{i + 1}", f"10.20.2.1{i + 1}"]
                      for i, hid in enumerate(host_ids)}
        cluster = create_cluster({
            "name": "四机 Spark 集群（演示）",
            "remark": "4×DGX Spark + CRS804，Qwen3.5-397B NVFP4 演示",
            "member_host_ids": host_ids, "head_host_id": host_ids[0],
            "switch_device_id": switch_id, "fabric_ips": fabric_ips,
            "is_mock": True, "mock_key": "mock_spark_cluster",
            "service": {"engine": "sglang",
                        "model": "nvidia/Qwen3.5-397B-A17B-NVFP4",
                        "image": "scitrera/dgx-spark-sglang:0.5.10",
                        "port": 30000, "container": "inference",
                        "status": "stopped"}}, username=username)
        created["clusters"] += 1
        cluster_id = cluster["id"]
    else:
        cluster_id = cluster_row["id"]
        # 修复悬空绑定（演示设备被清理重建时 switch/成员 id 变化）
        member_ids = [m["id"] for m in _cluster_members(cluster_id)]
        if member_ids != host_ids or \
                cluster_row.get("switch_device_id") != switch_id:
            fabric_ips = {str(hid): [f"10.20.1.1{i + 1}",
                                     f"10.20.2.1{i + 1}"]
                          for i, hid in enumerate(host_ids)}
            update_cluster(cluster_id, {
                "member_host_ids": host_ids, "head_host_id": host_ids[0],
                "switch_device_id": switch_id, "fabric_ips": fabric_ips},
                username=username)
    return {"ok": True, "created": created, "cluster_id": cluster_id,
            "host_ids": host_ids, "switch_device_id": switch_id}
