"""拓扑自动化（1.2）：LLDP 定时刷新、链路持久化、邻居匹配与认领。

数据模型：
- topology_links：一行 = 一台台账设备的一个本端接口看到的一个邻居
  （邻居系统名/管理地址/邻居端口、首次/最近见到、via 通道、状态）。
  本端刷新成功但未再见到的链路标 stale 不直接删（LLDP 断了历史
  可用，拓扑页灰色虚线展示），stale 超过 30 天自动清理。
- neighbor_claims：未自动匹配邻居的人工认领映射（邻居 -> 台账设备），
  持久化后每次刷新自动应用，可解除认领（解除后恢复自动匹配结果）。

邻居自动匹配顺序：认领映射（人工指定，最高优先）→ 精确管理 IP →
主机名（归一化后相等）→ 编辑距离（短名 ≤1/长名 ≤2）且唯一最优（自实现 Levenshtein，
不加依赖；归一化去大小写与 -_./空格）。匹配排除本端设备自身。

拓扑变化事件（新邻居/链路消失/邻居端口变化）以信息级（info）进
告警中心（复用 alerts.raise_alert，source=topology），工作台/告警
中心可见；信息级默认不发邮件/Webhook（通知最低级别为 warn/crit）。
防刷屏三重：①只在状态跃迁时产生（重复刷新见到同一邻居不重复报）；
②每台设备首次同步只建基线、不逐条报新邻居；③同链路同类事件
1 小时冷却（dedup_key 前缀查最近告警）。

刷新：SNMP LLDP-MIB 优先、CLI 回退（SNMP 无邻居时用 CLI 确认，
区分「未开启 LLDP」与「确实无邻居」；确认不了不把旧链路误标
stale）。定时刷新由调度线程按设置 topology_refresh_min（默认
30 分钟，0=关闭）触发，独立线程执行不阻塞页面与计划调度；
单台失败留痕平台日志、其余设备照常，失败设备旧链路保持原样。
巡检采到的 LLDP 也同步进 topology_links（同一套跃迁/事件逻辑）。
"""
import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta

from . import db, snmp
from .crypto import decrypt_text
from .devices import parsers
from .devices.templates import vendor_commands
from .devices.transport import make_transport

STALE_RETENTION_DAYS = 30
EVENT_COOLDOWN_MINUTES = 60


def _log_state_changed(key: str, state: str) -> bool:
    """拓扑日志降噪：同一原因连续跳过/失败只记首次，状态变化才记。

    v2.5 真机日志：未登录/LLDP 未开启每 30 分钟刷 warn+error。
    状态存 settings，恢复（state 变 ok）时记一条恢复并清状态。
    返回 True 表示本次应记日志。
    """
    try:
        raw = db.get_settings().get("topology_log_state", "") or "{}"
        states = json.loads(raw)
        if not isinstance(states, dict):
            states = {}
    except Exception:  # noqa: BLE001
        states = {}
    previous = states.get(key, "")
    if previous == state:
        return False
    if state:
        states[key] = state
    else:
        states.pop(key, None)
    try:
        db.set_setting("topology_log_state",
                       json.dumps(states, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        pass
    return True
DEFAULT_REFRESH_MIN = 30

_refresh_lock = threading.Lock()
_refresh_running = False


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------------ 匹配

def normalize_name(name) -> str:
    """主机名归一化：小写、去空白与 -_./ 分隔符，供精确/模糊匹配。"""
    text = str(name or "").strip().lower()
    return "".join(ch for ch in text if ch not in " \t-_./")


def edit_distance(a: str, b: str) -> int:
    """Levenshtein 编辑距离（自实现，动态规划两行滚动）。"""
    a, b = str(a or ""), str(b or "")
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (0 if ca == cb else 1)))
        prev = cur
    return prev[-1]


def match_neighbor(neighbor_name, neighbor_mgmt_ip, devices,
                   exclude_device_id=None):
    """邻居自动匹配台账：精确 IP → 主机名 → 编辑距离。

    返回 (device_id, match_kind) 或 (None, '')。编辑距离要求归一化
    长度 ≥4、距离 ≤2 且唯一最优（并列最优不猜，避免误关联）。"""
    candidates = [d for d in devices or []
                  if exclude_device_id is None
                  or d.get("id") != exclude_device_id]
    ip = str(neighbor_mgmt_ip or "").strip()
    if ip:
        for device in candidates:
            if str(device.get("ip") or "").strip() == ip:
                return device["id"], "ip"
    norm = normalize_name(neighbor_name)
    if norm:
        for device in candidates:
            if normalize_name(device.get("name")) == norm:
                return device["id"], "hostname"
        if len(norm) >= 4:
            scored = []
            for device in candidates:
                other = normalize_name(device.get("name"))
                if len(other) < 4:
                    continue
                dist = edit_distance(norm, other)
                # 短名称（中文设备名常见）只容忍 1 字差异，避免
                # 「核心交换机」误配「接入交换机」（距离 2）；长名称容忍 2
                limit = 1 if min(len(norm), len(other)) < 8 else 2
                if dist <= limit:
                    scored.append((dist, device["id"]))
            if scored:
                scored.sort()
                if len(scored) == 1 or scored[0][0] < scored[1][0]:
                    return scored[0][1], "fuzzy"
    return None, ""


# ------------------------------------------------------------------ 认领

def claim_key(neighbor_name, neighbor_mgmt_ip) -> str:
    ip = str(neighbor_mgmt_ip or "").strip()
    if ip:
        return f"ip:{ip}"
    return f"name:{normalize_name(neighbor_name)}"


def _find_claim(neighbor_name, neighbor_mgmt_ip):
    """按 IP 键 → 名称键 → 名称/IP 字段兜底查找认领记录。"""
    ip = str(neighbor_mgmt_ip or "").strip()
    norm = normalize_name(neighbor_name)
    keys = []
    if ip:
        keys.append(f"ip:{ip}")
    if norm:
        keys.append(f"name:{norm}")
    for key in keys:
        row = db.query_one(
            "SELECT * FROM neighbor_claims WHERE neighbor_key=?", (key,))
        if row:
            return row
    for row in db.query("SELECT * FROM neighbor_claims"):
        if ip and str(row.get("neighbor_mgmt_ip") or "").strip() == ip:
            return row
        if norm and normalize_name(row.get("neighbor_name")) == norm:
            return row
    return None


def _resolve_neighbor(neighbor_name, neighbor_mgmt_ip, devices,
                      exclude_device_id=None):
    """认领优先，其次自动匹配。返回 (device_id, match_kind)。"""
    claim = _find_claim(neighbor_name, neighbor_mgmt_ip)
    if claim and claim.get("device_id") != exclude_device_id:
        if any(d.get("id") == claim["device_id"] for d in devices or []):
            return claim["device_id"], "claim"
    return match_neighbor(neighbor_name, neighbor_mgmt_ip, devices,
                          exclude_device_id=exclude_device_id)


def list_claims() -> list[dict]:
    rows = db.query(
        "SELECT c.*, d.name AS device_name FROM neighbor_claims c"
        " LEFT JOIN devices d ON d.id=c.device_id ORDER BY c.id")
    return rows


def _reapply_claim_to_links(neighbor_name, neighbor_mgmt_ip) -> int:
    """认领/解除后立即更新已有链路的关联（不等下次刷新）。"""
    devices = db.query("SELECT id, name, ip FROM devices")
    updated = 0
    for link in db.query("SELECT * FROM topology_links"):
        same = (
            (neighbor_mgmt_ip
             and str(link.get("neighbor_mgmt_ip") or "") == neighbor_mgmt_ip)
            or (normalize_name(neighbor_name)
                and normalize_name(link.get("neighbor_name"))
                == normalize_name(neighbor_name)))
        if not same:
            continue
        device_id, kind = _resolve_neighbor(
            link.get("neighbor_name"), link.get("neighbor_mgmt_ip"),
            devices, exclude_device_id=link.get("device_id"))
        db.execute(
            "UPDATE topology_links SET neighbor_device_id=?, match_kind=?"
            " WHERE id=?", (device_id, kind, link["id"]))
        updated += 1
    return updated


def claim_neighbor(neighbor_name, neighbor_mgmt_ip, device_id,
                   username="") -> dict:
    """认领未匹配邻居：映射到台账设备并持久化，后续刷新自动应用。"""
    name = str(neighbor_name or "").strip()
    ip = str(neighbor_mgmt_ip or "").strip()
    if not name and not ip:
        raise ValueError("认领需要邻居系统名或管理地址")
    device = db.query_one("SELECT id, name FROM devices WHERE id=?",
                          (device_id,))
    if not device:
        raise ValueError(f"台账设备不存在：#{device_id}")
    key = claim_key(name, ip)
    now = db.now_iso()
    existing = db.query_one(
        "SELECT id FROM neighbor_claims WHERE neighbor_key=?", (key,))
    if existing:
        db.execute(
            "UPDATE neighbor_claims SET neighbor_name=?, neighbor_mgmt_ip=?,"
            " device_id=?, created_by=?, updated_at=? WHERE id=?",
            (name, ip, device_id, username or "", now, existing["id"]))
        claim_id = existing["id"]
    else:
        claim_id = db.execute(
            "INSERT INTO neighbor_claims(neighbor_key, neighbor_name,"
            " neighbor_mgmt_ip, device_id, created_by, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (key, name, ip, device_id, username or "", now, now))
    updated = _reapply_claim_to_links(name, ip)
    db.audit(username, "拓扑邻居认领",
             f"邻居「{name or ip}」认领为台账设备「{device['name']}」"
             f"（更新链路 {updated} 条）")
    return {"ok": True, "claim_id": claim_id, "device_id": device_id,
            "device_name": device["name"], "updated_links": updated}


def unclaim_neighbor(claim_id, username="") -> dict:
    """解除认领：删除映射，已有链路恢复自动匹配结果。"""
    claim = db.query_one("SELECT * FROM neighbor_claims WHERE id=?",
                         (claim_id,))
    if not claim:
        raise ValueError(f"认领记录不存在：#{claim_id}")
    db.execute("DELETE FROM neighbor_claims WHERE id=?", (claim_id,))
    updated = _reapply_claim_to_links(claim.get("neighbor_name"),
                                      claim.get("neighbor_mgmt_ip"))
    db.audit(username, "解除拓扑邻居认领",
             f"邻居「{claim.get('neighbor_name') or claim.get('neighbor_mgmt_ip')}」"
             f"解除认领（更新链路 {updated} 条）")
    return {"ok": True, "updated_links": updated}


# ------------------------------------------------------------------ 事件

def _raise_event(kind, device, title, detail, dedup_prefix, now_text):
    """信息级拓扑变化事件进告警中心；同链路同类 1 小时冷却防刷屏。"""
    since = _fmt_ts(datetime.strptime(now_text, "%Y-%m-%d %H:%M:%S")
                    - timedelta(minutes=EVENT_COOLDOWN_MINUTES))
    recent = db.query_one(
        "SELECT id FROM alerts WHERE dedup_key LIKE ? AND ts>=?"
        " ORDER BY id DESC LIMIT 1", (dedup_prefix + "%", since))
    if recent:
        return None
    try:
        from .alerts import raise_alert
        return raise_alert(
            "info", "拓扑变化", title, detail,
            device_id=device.get("id"), device_name=device.get("name", ""),
            source="topology", dedup_key=f"{dedup_prefix}{now_text}")
    except Exception:  # noqa: BLE001 - 事件失败不阻断刷新
        return None


# ------------------------------------------------------------------ 同步

def sync_device_links(device: dict, neighbors, via="cli", now=None,
                      emit_events=True) -> dict:
    """把一台设备本次采到的 LLDP 邻居同步进 topology_links。

    调用方保证本次采集权威（刷新成功）；未再见到的旧链路标 stale
    并产生「链路消失」事件。返回 {seen, new, disappeared,
    port_changed, events:[标题...]}。"""
    base = now if isinstance(now, datetime) else datetime.now()
    now_text = _fmt_ts(base)
    devices = db.query("SELECT id, name, ip FROM devices")
    existing_rows = db.query(
        "SELECT * FROM topology_links WHERE device_id=?", (device["id"],))
    existing = {(r["local_interface"], r["neighbor_name"],
                 r["neighbor_mgmt_ip"] or ""): r for r in existing_rows}
    first_sync = not existing_rows

    batch = {}
    for nb in neighbors or []:
        name = str(nb.get("neighbor") or "").strip()
        if not name:
            continue
        key = (str(nb.get("local_interface") or "").strip(), name,
               str(nb.get("neighbor_mgmt_ip") or "").strip())
        batch[key] = nb

    result = {"seen": len(batch), "new": 0, "disappeared": 0,
              "port_changed": 0, "events": []}

    for (local_if, name, mgmt_ip), nb in batch.items():
        neighbor_if = str(nb.get("neighbor_interface") or "").strip()
        matched_id, match_kind = _resolve_neighbor(
            name, mgmt_ip, devices, exclude_device_id=device["id"])
        row = existing.get((local_if, name, mgmt_ip))
        if row is None:
            link_id = db.execute(
                "INSERT INTO topology_links(device_id, local_interface,"
                " neighbor_name, neighbor_mgmt_ip, neighbor_interface,"
                " neighbor_device_id, match_kind, via, status,"
                " first_seen, last_seen, stale_since)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, '')",
                (device["id"], local_if, name, mgmt_ip, neighbor_if,
                 matched_id, match_kind, via, now_text, now_text))
            result["new"] += 1
            if emit_events and not first_sync:
                title = f"拓扑新邻居：{device['name']} {local_if} 发现 {name}"
                detail = (f"本端 {device['name']} 接口 {local_if} 新发现 LLDP "
                          f"邻居 {name}"
                          + (f"（管理地址 {mgmt_ip}）" if mgmt_ip else "")
                          + (f"，邻居端口 {neighbor_if}" if neighbor_if else "")
                          + (f"，已自动匹配台账设备" if matched_id
                             else "，尚未纳管，可在拓扑页认领"))
                if _raise_event("new", device, title, detail,
                                f"topo:new:{link_id}:", now_text):
                    result["events"].append(title)
            continue
        was_stale = row.get("status") == "stale"
        old_if = str(row.get("neighbor_interface") or "")
        port_changed = bool(old_if and neighbor_if and old_if != neighbor_if
                            and not was_stale)
        db.execute(
            "UPDATE topology_links SET neighbor_interface=?,"
            " neighbor_device_id=?, match_kind=?, via=?, status='active',"
            " last_seen=?, stale_since='' WHERE id=?",
            (neighbor_if or old_if, matched_id, match_kind, via,
             now_text, row["id"]))
        if emit_events and was_stale and not first_sync:
            result["new"] += 1
            title = f"拓扑邻居重新出现：{device['name']} {local_if} 邻居 {name}"
            detail = (f"本端 {device['name']} 接口 {local_if} 的邻居 {name} "
                      f"重新出现（此前自 {row.get('stale_since') or '未知'} 起未见到）")
            if _raise_event("new", device, title, detail,
                            f"topo:new:{row['id']}:", now_text):
                result["events"].append(title)
        elif emit_events and port_changed:
            result["port_changed"] += 1
            title = (f"拓扑邻居端口变化：{device['name']} {local_if} "
                     f"邻居 {name} 端口 {old_if} → {neighbor_if}")
            detail = (f"本端 {device['name']} 接口 {local_if} 的邻居 {name} "
                      f"端口由 {old_if} 变为 {neighbor_if}，"
                      "请确认是否调整了跳线")
            if _raise_event("port", device, title, detail,
                            f"topo:port:{row['id']}:", now_text):
                result["events"].append(title)

    for key, row in existing.items():
        if key in batch or row.get("status") == "stale":
            continue
        db.execute(
            "UPDATE topology_links SET status='stale', stale_since=?"
            " WHERE id=?", (now_text, row["id"]))
        result["disappeared"] += 1
        if emit_events:
            title = (f"拓扑链路消失：{device['name']} {row['local_interface']} "
                     f"邻居 {row['neighbor_name']} 未再见到")
            detail = (f"本端 {device['name']} 接口 {row['local_interface']} "
                      f"此前邻居 {row['neighbor_name']}"
                      + (f"（端口 {row['neighbor_interface']}）"
                         if row.get("neighbor_interface") else "")
                      + f" 本次刷新未再见到（最近见到 {row.get('last_seen')}），"
                      "链路已标 stale 保留历史，请确认是否拔线/邻居下线")
            if _raise_event("gone", device, title, detail,
                            f"topo:gone:{row['id']}:", now_text):
                result["events"].append(title)
    return result


def purge_stale_links(days: int = STALE_RETENTION_DAYS, now=None) -> int:
    """清理 stale 超过保留天数的历史链路，返回删除条数。"""
    base = now if isinstance(now, datetime) else datetime.now()
    cutoff = _fmt_ts(base - timedelta(days=max(1, int(days))))
    return db.execute_rowcount(
        "DELETE FROM topology_links WHERE status='stale'"
        " AND stale_since<>'' AND stale_since<?", (cutoff,))


# ------------------------------------------------------------------ 刷新

def collect_neighbors(device: dict, fernet_key):
    """采集单台 LLDP 邻居：SNMP 优先、CLI 回退。

    返回 (neighbors, via, note)。SNMP 采到邻居直接用；SNMP 无邻居
    时用 CLI 确认（区分未开启/无邻居）；CLI 提示未开启 LLDP 时抛
    ValueError（调用方不标 stale）。"""
    note = ""
    if snmp.snmp_configured(device) and not device.get("is_mock"):
        try:
            neighbors = snmp.collect_lldp(device, fernet_key)
            if neighbors:
                return neighbors, "snmp", ""
            note = "SNMP LLDP-MIB 无邻居，CLI 确认"
        except Exception as e:  # noqa: BLE001 - 回退 CLI
            note = f"SNMP 采集失败已回退 CLI：{e}"
    password = ""
    if fernet_key and device.get("password_enc"):
        password = decrypt_text(fernet_key, device["password_enc"])
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        command = vendor_commands(device["vendor"])["lldp"]
        output = transport.run_command(command)
    finally:
        transport.close()
    if parsers.detect_lldp_disabled(output or ""):
        raise ValueError("设备未开启 LLDP，拓扑无法自动发现"
                         + (f"（{note}）" if note else ""))
    return parsers.parse_lldp(output or ""), "cli", note


def refresh_topology(fernet_key, username="", device_ids=None) -> dict:
    """刷新全部（或指定）设备拓扑并同步链路表。

    并发采集、串行落库；单台失败留痕平台日志且不标 stale。
    已有刷新在跑时直接返回 running 标记，不排队阻塞页面。"""
    global _refresh_running
    with _refresh_lock:
        if _refresh_running:
            return {"ok": False, "running": True,
                    "message": "拓扑刷新正在进行中，请稍后再试",
                    "refreshed_at": last_refresh_at(), "devices": [],
                    "events": []}
        _refresh_running = True
    try:
        if device_ids:
            marks = ",".join("?" * len(device_ids))
            devices = db.query(
                f"SELECT * FROM devices WHERE id IN ({marks}) ORDER BY name",
                list(device_ids))
        else:
            devices = db.query("SELECT * FROM devices ORDER BY group_name, name")
        collected: dict[int, tuple] = {}
        errors: dict[int, str] = {}
        if devices:
            with ThreadPoolExecutor(max_workers=min(10, len(devices))) as pool:
                futures = {pool.submit(collect_neighbors, d, fernet_key): d
                           for d in devices}
                for fut in as_completed(futures):
                    device = futures[fut]
                    try:
                        collected[device["id"]] = fut.result()
                    except Exception as e:  # noqa: BLE001 - 单台失败留痕
                        errors[device["id"]] = str(e)
        details, all_events = [], []
        for device in devices:
            if device["id"] in errors:
                details.append({"device_id": device["id"],
                                "device_name": device["name"], "ok": False,
                                "error": errors[device["id"]]})
                # 同因连续失败只记首次（降噪），原因变化才再记
                if _log_state_changed(f"device:{device['id']}",
                                      errors[device["id"]]):
                    try:
                        from . import platform_log
                        platform_log.record(
                            "device",
                            f"拓扑刷新失败：{device['name']}："
                            f"{errors[device['id']]}"
                            "（同因连续失败不再重复记录，恢复时另行提示）",
                            level="warn", username=username or "",
                            device_id=device["id"],
                            device_name=device["name"])
                    except Exception:  # noqa: BLE001
                        pass
                continue
            if _log_state_changed(f"device:{device['id']}", ""):
                try:
                    from . import platform_log
                    platform_log.record(
                        "device",
                        f"拓扑刷新恢复：{device['name']} 已可正常发现邻居",
                        username=username or "", device_id=device["id"],
                        device_name=device["name"])
                except Exception:  # noqa: BLE001
                    pass
            neighbors, via, note = collected[device["id"]]
            sync = sync_device_links(device, neighbors, via=via)
            all_events.extend(sync["events"])
            details.append({"device_id": device["id"],
                            "device_name": device["name"], "ok": True,
                            "via": via, "note": note,
                            "neighbors": sync["seen"], "new": sync["new"],
                            "disappeared": sync["disappeared"],
                            "port_changed": sync["port_changed"],
                            "events": sync["events"]})
        refreshed_at = db.now_iso()
        if not device_ids:
            db.set_setting("topology_last_refresh_at", refreshed_at)
        ok_count = sum(1 for d in details if d["ok"])
        # 定时刷新全成功且无变化不刷日志；手动/失败/有变化照常记录
        if device_ids or all_events or ok_count != len(devices):
            db.audit(username, "拓扑刷新",
                     f"刷新 {len(devices)} 台设备：成功 {ok_count} 台，"
                     f"失败 {len(devices) - ok_count} 台，"
                     f"变化事件 {len(all_events)} 条")
        return {"ok": ok_count == len(devices), "running": False,
                "refreshed_at": refreshed_at,
                "refreshed": ok_count,
                "failed": len(devices) - ok_count,
                "devices": details, "events": all_events,
                "message": f"拓扑刷新完成：成功 {ok_count}/{len(devices)} 台"
                           + (f"，变化事件 {len(all_events)} 条"
                              if all_events else "")}
    finally:
        with _refresh_lock:
            _refresh_running = False


def refresh_interval_min() -> int:
    try:
        value = int(float(db.get_settings().get(
            "topology_refresh_min", DEFAULT_REFRESH_MIN)))
    except (TypeError, ValueError):
        value = DEFAULT_REFRESH_MIN
    return max(0, min(value, 1440))


def last_refresh_at() -> str:
    try:
        return db.get_settings().get("topology_last_refresh_at", "") or ""
    except Exception:  # noqa: BLE001
        return ""


def maybe_scheduled_refresh(get_fernet_key, now=None) -> bool:
    """调度线程每轮调用：到期则起独立线程刷新拓扑（不阻塞调度/页面）。

    间隔 0=关闭；无人登录且存在真设备时跳过并记尝试时间（避免每
    30 秒重试刷日志），管理员登录后的下一个间隔自动恢复。顺带做
    每日维护：metric_samples 30 天清理 + stale 链路 30 天清理。"""
    base = now if isinstance(now, datetime) else datetime.now()
    _daily_maintenance(base)
    interval = refresh_interval_min()
    if interval <= 0:
        return False
    settings = db.get_settings()
    last_attempt = settings.get("topology_last_attempt_at", "") or ""
    last = last_refresh_at()
    reference = max(last_attempt, last)
    if reference:
        try:
            ref_dt = datetime.strptime(reference, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref_dt = None
        if ref_dt and base - ref_dt < timedelta(minutes=interval):
            return False
    db.set_setting("topology_last_attempt_at", _fmt_ts(base))
    try:
        fernet_key = get_fernet_key() if get_fernet_key else None
    except Exception:  # noqa: BLE001
        fernet_key = None
    if fernet_key is None and db.query_one(
            "SELECT id FROM devices WHERE is_mock=0 LIMIT 1"):
        if _log_state_changed("scheduled_skip", "not_logged_in"):
            try:
                from . import platform_log
                platform_log.record(
                    "device",
                    "拓扑定时刷新跳过：管理员未登录，无法解密设备凭证"
                    "（连续跳过不再重复记录，登录恢复后另行提示）",
                    level="warn")
            except Exception:  # noqa: BLE001
                pass
        return False
    if _log_state_changed("scheduled_skip", ""):
        try:
            from . import platform_log
            platform_log.record(
                "device", "拓扑定时刷新恢复：管理员已登录，恢复定时刷新")
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=_scheduled_refresh_run,
                     args=(fernet_key,), daemon=True,
                     name="netops-topology-refresh").start()
    return True


def _scheduled_refresh_run(fernet_key):
    try:
        refresh_topology(fernet_key, username="调度器")
    except Exception as e:  # noqa: BLE001 - 留痕不崩线程
        try:
            from . import platform_log
            platform_log.record("device", f"拓扑定时刷新异常：{e}",
                                level="error")
        except Exception:  # noqa: BLE001
            pass


def _daily_maintenance(base: datetime) -> None:
    today = base.strftime("%Y-%m-%d")
    try:
        if db.get_settings().get("maintenance_last_cleanup_date") == today:
            return
        db.set_setting("maintenance_last_cleanup_date", today)
        from . import metrics
        metrics.cleanup_old_samples(now=base)
        purge_stale_links(now=base)
    except Exception:  # noqa: BLE001 - 维护失败不阻断调度
        pass


# ------------------------------------------------------------------ 拓扑视图

def _link_state(source, target, source_interface, target_interface,
                node_by_id, iface_status, manual):
    """链路状态：任一端接口 down -> down；两端 online 且接口 up -> up；
    其余 unknown。人工链路未填接口时两端 online 即 up。"""
    s_iface = iface_status.get(source, {}).get(source_interface) \
        if source_interface else None
    t_iface = iface_status.get(target, {}).get(target_interface) \
        if target_interface else None
    if s_iface in ("down", "admin-down") or t_iface in ("down", "admin-down"):
        return "down"
    s_node = node_by_id.get(source, {})
    t_node = node_by_id.get(target, {})
    if s_node.get("status") != "online" or t_node.get("status") != "online":
        return "unknown"
    if manual and not source_interface and not target_interface:
        return "up"
    if s_iface == "up" and t_iface == "up":
        return "up"
    return "unknown"


def _link_matches(link, source, target, source_interface, target_interface):
    """人工修正与链路是否匹配（方向无关；修正未填接口则匹配任意接口）。"""
    if {link["source"], link["target"]} != {source, target}:
        return False
    if not source_interface and not target_interface:
        return True
    forward = (link.get("source_interface", "") == source_interface
               and link.get("target_interface", "") == target_interface)
    reverse = (link.get("source_interface", "") == target_interface
               and link.get("target_interface", "") == source_interface)
    return forward or reverse


def _seed_links_from_latest_inspection() -> None:
    """老库平滑迁移：topology_links 为空但已有巡检 LLDP 数据时，
    静默同步为链路基线（不产生事件），拓扑页升级后不空白。"""
    if db.query_one("SELECT id FROM topology_links LIMIT 1"):
        return
    latest = db.query_one(
        "SELECT id FROM inspections WHERE status='done' ORDER BY id DESC")
    if not latest:
        return
    devices = {d["id"]: d for d in db.query("SELECT * FROM devices")}
    for row in db.query(
            "SELECT device_id, data_json FROM inspection_results"
            " WHERE inspection_id=?", (latest["id"],)):
        device = devices.get(row["device_id"])
        if not device:
            continue
        data = db.loads(row["data_json"], {})
        neighbors = data.get("lldp_neighbors") or []
        if neighbors:
            via = (data.get("via") or {}).get("lldp", "cli")
            sync_device_links(device, neighbors, via=via,
                              emit_events=False)


def build_topology() -> dict:
    """拓扑节点/链路：台账设备 + topology_links 持久化链路。

    节点带 match_status（managed 台账 / unmatched 未纳管邻居）；
    链路带 state（up/down/unknown/stale）、via、首次/最近见到、
    match_kind（ip/hostname/fuzzy/claim/'' 未匹配）与 manual 标记。
    最后按创建时间顺序应用 topology_overrides 人工修正。"""
    _seed_links_from_latest_inspection()
    devices = db.query(
        "SELECT id, name, vendor, model, ip, group_name, status FROM devices")
    nodes = [{"id": str(d["id"]), "name": d["name"], "vendor": d["vendor"],
              "model": d["model"], "ip": d["ip"], "known": True,
              "match_status": "managed",
              "status": d.get("status") or "unknown",
              "group_name": d.get("group_name") or "默认分组"}
             for d in devices]
    node_by_id = {n["id"]: n for n in nodes}

    # 接口状态与 LLDP 未开启警告仍取最近一次巡检（与原行为一致）
    warnings = []
    iface_status: dict[str, dict[str, str]] = {}
    latest = db.query_one(
        "SELECT id FROM inspections WHERE status='done' ORDER BY id DESC")
    if latest:
        device_by_id = {str(d["id"]): d for d in devices}
        for row in db.query(
                "SELECT device_id, device_name, data_json, raw_json"
                " FROM inspection_results WHERE inspection_id=?",
                (latest["id"],)):
            data = db.loads(row["data_json"], {})
            raw = db.loads(row.get("raw_json") or "{}", {})
            if data.get("lldp_status") == "disabled" or \
                    parsers.detect_lldp_disabled(raw.get("lldp", "")):
                device = device_by_id.get(str(row["device_id"]), {})
                vendor = device.get("vendor") or ""
                command = parsers.lldp_enable_command(vendor)
                warnings.append({
                    "device_id": row["device_id"],
                    "device_name": row["device_name"],
                    "vendor": vendor,
                    "kind": "lldp_disabled",
                    "message": f"设备 {row['device_name']} 未开启 LLDP，"
                               "拓扑无法自动发现（空链路不代表无邻居）。",
                    "suggested_command": command,
                    "approval_required": True,
                    "hint": f"可提案执行 {command} 开启 LLDP"
                            "（系统自动进入配置视图，须管理员审批后才执行）。",
                })
            iface_status[str(row["device_id"])] = {
                i.get("name", ""): i.get("status", "")
                for i in data.get("interfaces", []) or []
            }

    links = []
    seen = set()
    rows = db.query(
        "SELECT * FROM topology_links"
        " ORDER BY (status='stale') ASC, last_seen DESC, id ASC")
    for row in rows:
        source = str(row["device_id"])
        if source not in node_by_id:
            continue  # 本端设备已删除，链路不展示（行保留待清理）
        matched_id = row.get("neighbor_device_id")
        if matched_id and str(matched_id) in node_by_id:
            target = str(matched_id)
        else:
            target = f"ext:{row['neighbor_name']}"
            if target not in node_by_id:
                node = {"id": target, "name": row["neighbor_name"],
                        "vendor": "", "model": "",
                        "ip": row.get("neighbor_mgmt_ip") or "",
                        "known": False, "match_status": "unmatched",
                        "neighbor_name": row["neighbor_name"],
                        "neighbor_mgmt_ip": row.get("neighbor_mgmt_ip") or "",
                        "status": "unknown", "group_name": "未纳管"}
                nodes.append(node)
                node_by_id[target] = node
            elif row.get("neighbor_mgmt_ip") and not node_by_id[target].get("ip"):
                node_by_id[target]["ip"] = row["neighbor_mgmt_ip"]
                node_by_id[target]["neighbor_mgmt_ip"] = row["neighbor_mgmt_ip"]
        if source == target:
            continue
        local_if = row.get("local_interface") or ""
        neighbor_if = row.get("neighbor_interface") or ""
        key = tuple(sorted([source, target])) + (
            tuple(sorted([local_if, neighbor_if])),)
        if key in seen:
            continue  # 双向发现的同一条链路只展示一次（active 优先）
        seen.add(key)
        stale = row.get("status") == "stale"
        links.append({
            "id": row["id"],
            "source": source, "target": target,
            "source_interface": local_if,
            "target_interface": neighbor_if,
            "state": "stale" if stale else _link_state(
                source, target, local_if, neighbor_if,
                node_by_id, iface_status, manual=False),
            "manual": False,
            "via": row.get("via") or "cli",
            "status": row.get("status") or "active",
            "first_seen": row.get("first_seen") or "",
            "last_seen": row.get("last_seen") or "",
            "stale_since": row.get("stale_since") or "",
            "neighbor_name": row.get("neighbor_name") or "",
            "neighbor_mgmt_ip": row.get("neighbor_mgmt_ip") or "",
            "neighbor_device_id": matched_id,
            "match_kind": row.get("match_kind") or "",
        })

    # 应用人工修正（按记录顺序，后操作覆盖先操作）
    try:
        overrides = db.query("SELECT * FROM topology_overrides ORDER BY id ASC")
    except Exception:  # noqa: BLE001 - 老库无此表时忽略
        overrides = []
    for ov in overrides:
        kind = ov.get("kind")
        source = str(ov.get("source") or "")
        target = str(ov.get("target") or "")
        s_iface = ov.get("source_interface") or ""
        t_iface = ov.get("target_interface") or ""
        if kind == "remove_link" and source and target:
            links = [ln for ln in links
                     if not _link_matches(ln, source, target, s_iface, t_iface)]
        elif kind == "add_link" and source and target and source != target:
            existing = next((ln for ln in links
                             if _link_matches(ln, source, target, s_iface, t_iface)
                             and ln.get("source_interface", "") == s_iface
                             and ln.get("target_interface", "") == t_iface), None)
            if existing is not None:
                existing["manual"] = True
                continue
            for nid in (source, target):
                if nid not in node_by_id:
                    node = {"id": nid, "name": nid, "vendor": "", "model": "",
                            "ip": "", "known": False,
                            "match_status": "unmatched", "status": "unknown",
                            "group_name": "未纳管"}
                    nodes.append(node)
                    node_by_id[nid] = node
            links.append({
                "source": source, "target": target,
                "source_interface": s_iface, "target_interface": t_iface,
                "state": _link_state(source, target, s_iface, t_iface,
                                     node_by_id, iface_status, manual=True),
                "manual": True, "via": "manual", "status": "active",
                "first_seen": ov.get("created_at") or "",
                "last_seen": ov.get("created_at") or "",
                "neighbor_name": "", "neighbor_mgmt_ip": "",
                "neighbor_device_id": None, "match_kind": "manual",
            })
        elif kind == "hide_node" and source:
            hidden = {n["id"] for n in nodes
                      if n["id"] == source or n["name"] == source}
            if hidden:
                nodes = [n for n in nodes if n["id"] not in hidden]
                links = [ln for ln in links
                         if ln["source"] not in hidden
                         and ln["target"] not in hidden]
                for nid in hidden:
                    node_by_id.pop(nid, None)
    return {"nodes": nodes, "links": links, "warnings": warnings,
            "based_on_inspection": latest["id"] if latest else None,
            "last_refresh_at": last_refresh_at(),
            "refresh_interval_min": refresh_interval_min(),
            "claims": list_claims()}
