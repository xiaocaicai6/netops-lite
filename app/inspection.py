"""巡检引擎：并发采集 + 规则判定 + 报告落库。无 LLM 时规则版报告照常工作。

v1.0 扩展（子任务 A）：巡检模板（采集项/阈值覆盖）、光功率规则、
批量配置备份、趋势数据、报告导出（md/html）、拓扑状态与人工修正
（topology_overrides）。旧函数签名保持兼容。
"""
import html
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta

from . import db, snmp
from .crypto import decrypt_text
from .devices import parsers
from .devices.templates import ALL_ITEMS, INSPECTION_ITEMS, vendor_commands
from .devices.transport import make_transport

# 阈值键全集（模板 thresholds 只能覆盖这些键）
_THRESHOLD_KEYS = ("cpu_warn", "cpu_crit", "mem_warn", "mem_crit",
                   "err_warn", "err_crit", "opt_rx_warn", "opt_rx_crit")
_THRESHOLD_DEFAULTS = {"cpu_warn": 80.0, "cpu_crit": 90.0, "mem_warn": 85.0,
                       "mem_crit": 95.0, "err_warn": 100.0, "err_crit": 1000.0,
                       "opt_rx_warn": -24.0, "opt_rx_crit": -28.0}


def _optical_thresholds(thresholds: dict, optical_thresholds) -> tuple[float, float]:
    """解析光功率阈值（warn, crit），优先级：显式参数 > thresholds 字典 >
    系统设置 opt_rx_warn/opt_rx_crit > 内置默认（-24/-28 dBm）。"""
    warn = crit = None
    if isinstance(optical_thresholds, dict):
        warn = optical_thresholds.get("opt_rx_warn", optical_thresholds.get("warn"))
        crit = optical_thresholds.get("opt_rx_crit", optical_thresholds.get("crit"))
    if warn is None:
        warn = (thresholds or {}).get("opt_rx_warn")
    if crit is None:
        crit = (thresholds or {}).get("opt_rx_crit")
    if warn is None or crit is None:
        try:
            settings = db.get_settings()
        except Exception:  # noqa: BLE001 - 库未初始化时用默认值，不中断判定
            settings = {}
        if warn is None:
            warn = settings.get("opt_rx_warn")
        if crit is None:
            crit = settings.get("opt_rx_crit")
    try:
        warn_f = float(warn) if warn is not None else _THRESHOLD_DEFAULTS["opt_rx_warn"]
    except (TypeError, ValueError):
        warn_f = _THRESHOLD_DEFAULTS["opt_rx_warn"]
    try:
        crit_f = float(crit) if crit is not None else _THRESHOLD_DEFAULTS["opt_rx_crit"]
    except (TypeError, ValueError):
        crit_f = _THRESHOLD_DEFAULTS["opt_rx_crit"]
    return warn_f, crit_f


def evaluate_rules(data: dict, thresholds: dict, optical_thresholds=None) -> list[dict]:
    """规则引擎：输入解析后的结构化数据，输出异常清单。

    每条异常：{level: warn|crit, category, message}
    optical_thresholds 可选：{"opt_rx_warn": -24, "opt_rx_crit": -28}
    （或 {"warn":..,"crit":..}）；不传时依次读 thresholds 字典与系统设置。
    光功率规则：收光 rx_dbm <= crit 阈值为严重，<= warn 阈值为警告。
    """
    thresholds = thresholds or {}
    t = {k: float(thresholds.get(k, _THRESHOLD_DEFAULTS[k]))
         for k in _THRESHOLD_KEYS[:6]}
    anomalies = []
    cpu = data.get("cpu_percent")
    if cpu is not None:
        if cpu >= t["cpu_crit"]:
            anomalies.append({"level": "crit", "category": "CPU",
                              "message": f"CPU 使用率 {cpu:.0f}%，超过严重阈值 {t['cpu_crit']:.0f}%"})
        elif cpu >= t["cpu_warn"]:
            anomalies.append({"level": "warn", "category": "CPU",
                              "message": f"CPU 使用率 {cpu:.0f}%，超过警告阈值 {t['cpu_warn']:.0f}%"})
    mem = data.get("memory_percent")
    if mem is not None:
        if mem >= t["mem_crit"]:
            anomalies.append({"level": "crit", "category": "内存",
                              "message": f"内存使用率 {mem:.0f}%，超过严重阈值 {t['mem_crit']:.0f}%"})
        elif mem >= t["mem_warn"]:
            anomalies.append({"level": "warn", "category": "内存",
                              "message": f"内存使用率 {mem:.0f}%，超过警告阈值 {t['mem_warn']:.0f}%"})
    for iface in data.get("interfaces", []) or []:
        in_err = iface.get("in_errors") or 0
        out_err = iface.get("out_errors") or 0
        total_err = in_err + out_err
        if total_err >= t["err_crit"]:
            anomalies.append({"level": "crit", "category": "接口错包",
                              "message": f"接口 {iface.get('name', '')} 错包严重：入 {in_err} / 出 {out_err}，疑似线缆、光模块或双工不匹配"})
        elif total_err >= t["err_warn"]:
            anomalies.append({"level": "warn", "category": "接口错包",
                              "message": f"接口 {iface.get('name', '')} 错包偏多：入 {in_err} / 出 {out_err}"})
        if iface.get("status") == "down":
            anomalies.append({"level": "warn", "category": "接口状态",
                              "message": f"接口 {iface.get('name', '')} 处于 down 状态（非管理员关闭）"})
    # 光模块收光功率（采集了 optical 才有数据）
    optical = data.get("optical") or []
    if optical:
        rx_warn, rx_crit = _optical_thresholds(thresholds, optical_thresholds)
        for item in optical:
            rx = item.get("rx_dbm")
            if rx is None:
                continue
            if rx <= rx_crit:
                anomalies.append({
                    "level": "crit", "category": "光功率",
                    "message": f"接口 {item.get('name', '')} 收光功率 {rx:.1f} dBm，"
                               f"低于严重阈值 {rx_crit:.0f} dBm，疑似光衰过大或光模块故障"})
            elif rx <= rx_warn:
                anomalies.append({
                    "level": "warn", "category": "光功率",
                    "message": f"接口 {item.get('name', '')} 收光功率 {rx:.1f} dBm，"
                               f"低于警告阈值 {rx_warn:.0f} dBm，请检查光纤链路衰减"})
    if data.get("lldp_status") == "disabled":
        anomalies.append({
            "level": "warn", "category": "LLDP",
            "message": "设备未开启 LLDP，拓扑无法自动发现；如需自动发现，"
                       "可在智能运维工作台让 Agent 提案开启 LLDP"
                       "（变更命令需管理员审批，绝不自动执行）"})
    routes = data.get("routes", {}) or {}
    if routes.get("total") is not None and not routes.get("has_default"):
        anomalies.append({"level": "warn", "category": "路由",
                          "message": "未发现默认路由 0.0.0.0/0，请确认是否为预期设计"})
    error_lines = (data.get("log", {}) or {}).get("error_lines", [])
    if error_lines:
        anomalies.append({"level": "warn", "category": "日志",
                          "message": f"日志中发现 {len(error_lines)} 条 error/down 相关记录，最新一条：{error_lines[-1][:160]}"})
    for item, status in (data.get("parse_status") or {}).items():
        if status in ("unstructured", "error"):
            anomalies.append({
                "level": "warn", "category": "解析",
                "message": f"采集项 {item} 未结构化（原始回显已保留，"
                           "请人工查看；不影响其它采集项）"})
    env = data.get("environment", {}) or {}
    if env.get("temperature_c") is not None and env["temperature_c"] >= 65:
        anomalies.append({"level": "crit", "category": "温度",
                          "message": f"设备温度 {env['temperature_c']:.0f}°C，过高"})
    for key, label in (("power", "电源"), ("fan", "风扇")):
        val = (env.get(key) or "").lower()
        if val in ("abnormal", "fail", "failed"):
            anomalies.append({"level": "crit", "category": label,
                              "message": f"{label}状态异常：{env[key]}"})
    return anomalies


def parse_device_data(raw: dict) -> dict:
    """原始回显 -> 结构化数据；单项解析失败隔离，不拖垮整台巡检。

    data["parse_status"][item] = structured / unstructured / error /
    disabled / missing。未结构化时原始回显仍保留在 raw 中供人工查看。
    """
    raw = raw or {}
    specs = [
        ("version", "version", parsers.parse_version, {}),
        ("cpu", "cpu_percent", parsers.parse_cpu, None),
        ("memory", "memory_percent", parsers.parse_memory, None),
        ("interfaces", "interfaces", parsers.parse_interfaces, []),
        ("routes", "routes", parsers.parse_routes, {}),
        ("log", "log", parsers.parse_log, []),
        ("lldp", "lldp_neighbors", parsers.parse_lldp, []),
        ("environment", "environment", parsers.parse_environment, {}),
    ]
    if "optical" in raw:
        specs.append(("optical", "optical", parsers.parse_optical, []))
    if "traffic" in raw:
        specs.append(("traffic", "traffic",
                      parsers.parse_traffic_counters, []))
    data: dict = {}
    parse_status: dict = {}
    for item, field, parser, default in specs:
        text = raw.get(item, "")
        if item not in raw:
            data[field] = default
            parse_status[item] = "missing"
            continue
        if item == "lldp" and parsers.detect_lldp_disabled(text):
            data[field] = []
            parse_status[item] = "disabled"
            continue
        try:
            value = parser(text or "")
        except Exception:  # noqa: BLE001 - 单项隔离，保留原始回显
            data[field] = default
            parse_status[item] = "error"
            continue
        data[field] = value
        empty = value in (None, [], {}) or (
            isinstance(value, dict) and value and all(
                v in (None, "", 0, False) for v in value.values()))
        # 日志无异常行、LLDP 无邻居都可能是正常空结果，不误报未结构化
        if empty and str(text or "").strip() and item not in ("log", "lldp"):
            parse_status[item] = "unstructured"
        else:
            parse_status[item] = "structured"
    data["lldp_status"] = (
        "disabled" if parsers.detect_lldp_disabled(raw.get("lldp", ""))
        else "enabled" if "lldp" in raw else "unknown")
    data["lldp_message"] = (
        "设备未开启 LLDP，拓扑无法自动发现"
        if parsers.detect_lldp_disabled(raw.get("lldp", "")) else "")
    data["parse_status"] = parse_status
    return data

def get_thresholds() -> dict:
    """全局阈值（含光功率），来自系统设置，缺失/非法时用默认值。"""
    try:
        s = db.get_settings()
    except Exception:  # noqa: BLE001
        s = {}

    def f(key):
        try:
            return float(s.get(key, _THRESHOLD_DEFAULTS[key]))
        except (TypeError, ValueError):
            return _THRESHOLD_DEFAULTS[key]

    return {k: f(k) for k in _THRESHOLD_KEYS}


def seed_default_template() -> None:
    """无任何巡检模板时建默认模板（默认采集项 + 全局阈值快照）；已有则不动。"""
    if db.query_one("SELECT id FROM inspection_templates LIMIT 1"):
        return
    db.execute(
        "INSERT INTO inspection_templates(name, items_json, thresholds_json,"
        " is_default, created_at) VALUES (?, ?, ?, 1, ?)",
        ("默认巡检模板", db.dumps(INSPECTION_ITEMS), db.dumps(get_thresholds()),
         db.now_iso()),
    )


def _load_template(template_id):
    """读取模板并解析采集项/阈值覆盖；模板不存在抛 ValueError（中文）。"""
    row = db.query_one("SELECT * FROM inspection_templates WHERE id=?", (template_id,))
    if not row:
        raise ValueError(f"巡检模板不存在：#{template_id}")
    items = db.loads(row.get("items_json") or "[]", [])
    # 只保留合法采集项（config 走备份流程，不进巡检），去重保序
    items = [i for i in dict.fromkeys(items) if i in ALL_ITEMS]
    if not items:
        items = list(INSPECTION_ITEMS)
    overrides = {}
    raw_thresholds = db.loads(row.get("thresholds_json") or "{}", {})
    if isinstance(raw_thresholds, dict):
        for key in _THRESHOLD_KEYS:
            if key in raw_thresholds:
                try:
                    overrides[key] = float(raw_thresholds[key])
                except (TypeError, ValueError):
                    continue
    return row, items, overrides


def _channel_label(data: dict) -> str:
    """巡检数据通道标注：SNMP / CLI / SNMP+CLI 混合（含回退说明）。"""
    via = data.get("via") or {}
    channels = set(via.values())
    if channels == {"snmp"}:
        label = "SNMP"
    elif channels == {"snmp", "cli"}:
        label = "SNMP+CLI 混合"
    else:
        label = "CLI"
    if data.get("snmp_error"):
        label += f"（SNMP 失败回退：{data['snmp_error']}）"
    return label


def inspect_one(device: dict, fernet_key: bytes, thresholds: dict,
                items: list[str] | None = None) -> dict:
    """单台巡检：按 items（默认 INSPECTION_ITEMS）采集并判定。

    v1.8 双通道：配了 SNMP 的设备，version/cpu/memory/interfaces/lldp/
    optical/traffic 优先 SNMP 采集，SNMP 覆盖不了的项（routes/log/
    environment 等）与 SNMP 失败的项回退 CLI；全部被 SNMP 覆盖时不
    打开 CLI 会话。data 新增 via（逐项通道）/channel/snmp_error，
    原有字段与返回结构不变。默认巡检含 routes/log/environment，
    因此默认模板下仍会使用 CLI 会话。
    """
    wanted = list(items or INSPECTION_ITEMS)
    snmp_fields: dict = {}
    covered: list[str] = []
    snmp_error = ""
    snmp_notes: list[str] = []
    if snmp.snmp_configured(device) and not device.get("is_mock"):
        try:
            result = snmp.collect_inspection_data(device, fernet_key, wanted)
            snmp_fields = result.get("fields") or {}
            covered = result.get("covered") or []
            snmp_notes = result.get("notes") or []
            item_errors = result.get("errors") or {}
            if item_errors and not covered:
                snmp_error = "；".join(
                    f"{item}：{msg}" for item, msg in item_errors.items())
        except Exception as e:  # noqa: BLE001 - 整台回退 CLI
            snmp_error = str(e)
            snmp_fields, covered = {}, []

    remaining = [item for item in wanted if item not in covered]
    raw: dict = {}
    if remaining:
        password = ""
        if fernet_key and device.get("password_enc"):
            password = decrypt_text(fernet_key, device["password_enc"])
        transport = make_transport(device, password, fernet_key=fernet_key)
        try:
            raw = transport.collect(device["vendor"], remaining)
        finally:
            transport.close()
    data = parse_device_data(raw)
    # SNMP 字段覆盖同名字段；raw 中注明来源，报告可追溯
    field_by_item = {"version": "version", "cpu": "cpu_percent",
                     "memory": "memory_percent", "interfaces": "interfaces",
                     "lldp": "lldp_neighbors", "optical": "optical",
                     "traffic": "traffic"}
    for item in covered:
        field = field_by_item.get(item)
        if field and field in snmp_fields:
            data[field] = snmp_fields[field]
        data.setdefault("parse_status", {})[item] = "structured"
        raw[item] = "[SNMP 采集] " + (
            "；".join(snmp_notes) if snmp_notes else "数据见结构化结果")
    if "lldp" in covered:
        neighbors = data.get("lldp_neighbors") or []
        # LLDP-MIB 无邻居行无法区分未开启与无邻居，不冒充 enabled/disabled
        data["lldp_status"] = "enabled" if neighbors else "unknown"
        data["lldp_message"] = "" if neighbors else \
            "SNMP LLDP-MIB 未采到邻居（可能未开启 LLDP 或暂无邻居）"
    via = {item: ("snmp" if item in covered else "cli") for item in wanted}
    data["via"] = via
    data["channel"] = ("snmp" if covered and not remaining
                       else "mixed" if covered else "cli")
    if snmp_error:
        data["snmp_error"] = snmp_error
    if snmp_notes:
        data["snmp_notes"] = snmp_notes
    anomalies = evaluate_rules(data, thresholds)
    # 全部采集失败视为设备不可达（SNMP 有数据时 CLI 全失败不算不可达）
    cli_failed = sum(1 for item in remaining
                     if isinstance(raw.get(item), str)
                     and raw[item].startswith("[采集失败]"))
    status = "unreachable" if remaining and cli_failed == len(remaining) \
        and not covered else "ok"
    if status == "unreachable":
        anomalies = [{"level": "crit", "category": "连通性",
                      "message": "设备不可达或登录失败，请检查 IP、SSH 端口与账号密码"
                                 + (f"；SNMP 亦失败：{snmp_error}"
                                    if snmp_error else "")}]
    return {"device": device, "status": status, "data": data, "raw": raw, "anomalies": anomalies}


def run_inspection(device_ids: list[int] | None, fernet_key: bytes, username: str,
                   template_id=None, trigger: str = "manual") -> dict:
    """执行一轮巡检并落库，返回报告摘要。device_ids 为空表示全部设备。

    template_id 指定时按模板 items 采集、模板 thresholds 覆盖全局阈值，
    并把 template_id/trigger 落库；模板不存在抛 ValueError（中文）。
    完成后延迟导入 alerts.raise_from_inspection 生成告警，失败不中断巡检。
    """
    items = list(INSPECTION_ITEMS)
    thresholds = get_thresholds()
    if template_id:
        _row, items, overrides = _load_template(template_id)
        thresholds.update(overrides)
    if device_ids:
        marks = ",".join("?" * len(device_ids))
        devices = db.query(f"SELECT * FROM devices WHERE id IN ({marks})", list(device_ids))
    else:
        devices = db.query("SELECT * FROM devices ORDER BY group_name, name")
    inspection_id = db.execute(
        "INSERT INTO inspections(started_at, status, template_id, trigger)"
        " VALUES (?, 'running', ?, ?)",
        (db.now_iso(), template_id or None, trigger or "manual"),
    )
    results = []
    if devices:
        with ThreadPoolExecutor(max_workers=min(20, len(devices))) as pool:
            futures = {pool.submit(inspect_one, d, fernet_key, thresholds, items): d
                       for d in devices}
            for fut in as_completed(futures):
                device = futures[fut]
                try:
                    results.append(fut.result())
                except Exception as e:  # noqa: BLE001
                    results.append({
                        "device": device, "status": "unreachable", "data": {}, "raw": {},
                        "anomalies": [{"level": "crit", "category": "连通性",
                                       "message": f"巡检异常：{e}"}],
                    })
    results.sort(key=lambda r: r["device"]["name"])
    # v1.9：自基线判定（叠加在静态阈值之上、互不影响）+ 采集数据
    # 历史化入库 + LLDP 邻居同步拓扑链路表。基线用本轮之前的历史
    # 样本判定，必须先判定再入库；任一环节失败只留痕不中断巡检。
    for r in results:
        if r["status"] != "ok":
            continue
        device, data = r["device"], r["data"]
        try:
            from . import metrics
            baseline = metrics.evaluate_baseline(
                device["id"],
                {"cpu_percent": data.get("cpu_percent"),
                 "memory_percent": data.get("memory_percent")},
                optical_current=data.get("optical") or [])
            data["baseline"] = baseline["summary"]
            r["anomalies"].extend(baseline["anomalies"])
            metrics.record_inspection_samples(device["id"], data)
        except Exception as e:  # noqa: BLE001
            try:
                from . import platform_log
                platform_log.record(
                    "inspection",
                    f"基线判定/指标入库失败：{device['name']}：{e}",
                    level="warn", device_id=device["id"],
                    device_name=device["name"])
            except Exception:  # noqa: BLE001
                pass
        try:
            neighbors = data.get("lldp_neighbors") or []
            # 权威同步条件：采到邻居，或 CLI 明确 LLDP 已开启且无邻居；
            # SNMP 无邻居（status=unknown）不确认，不把旧链路误标 stale
            if "lldp" in items and (neighbors
                                    or data.get("lldp_status") == "enabled"):
                from . import topology
                topology.sync_device_links(
                    device, neighbors,
                    via=(data.get("via") or {}).get("lldp", "cli"))
        except Exception as e:  # noqa: BLE001
            try:
                from . import platform_log
                platform_log.record(
                    "device", f"巡检拓扑同步失败：{device['name']}：{e}",
                    level="warn", device_id=device["id"],
                    device_name=device["name"])
            except Exception:  # noqa: BLE001
                pass
    total_anomalies = crit = warn = 0
    for r in results:
        db.execute(
            "INSERT INTO inspection_results(inspection_id, device_id, device_name, status,"
            " data_json, raw_json, anomalies_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (inspection_id, r["device"]["id"], r["device"]["name"], r["status"],
             db.dumps(r["data"]), db.dumps(r["raw"]), db.dumps(r["anomalies"])),
        )
        total_anomalies += len(r["anomalies"])
        crit += sum(1 for a in r["anomalies"] if a["level"] == "crit")
        warn += sum(1 for a in r["anomalies"] if a["level"] == "warn")
    summary = {
        "device_count": len(results),
        "ok_count": sum(1 for r in results if r["status"] == "ok"),
        "unreachable_count": sum(1 for r in results if r["status"] != "ok"),
        "anomaly_count": total_anomalies,
        "crit_count": crit,
        "warn_count": warn,
    }
    db.execute(
        "UPDATE inspections SET finished_at=?, status='done', summary_json=? WHERE id=?",
        (db.now_iso(), db.dumps(summary), inspection_id),
    )
    db.audit(username, "巡检", f"巡检 #{inspection_id}：{summary['device_count']} 台设备，"
                             f"异常 {total_anomalies} 条（严重 {crit} / 警告 {warn}）"
                             f"（触发方式 {trigger or 'manual'}）")
    # 告警钩子：延迟导入避免循环依赖，告警模块缺失/失败都不影响巡检结果
    try:
        from . import alerts

        try:
            alerts.raise_from_inspection(inspection_id, fernet_key=fernet_key)
        except TypeError:
            alerts.raise_from_inspection(inspection_id)
    except Exception:  # noqa: BLE001
        pass
    # 知识沉淀钩子（v1.9.2，4.2）：巡检异常自动生成知识草稿
    # （同特征去重/已入库只计数引用），失败只留痕不中断巡检
    knowledge_drafts = {"created": 0, "deduped": 0, "matched": 0}
    try:
        from . import knowledge
        knowledge_drafts = knowledge.create_drafts_from_inspection(
            inspection_id, results)
    except Exception as e:  # noqa: BLE001
        try:
            from . import platform_log
            platform_log.record(
                "inspection", f"巡检知识草稿生成失败：{e}", level="warn")
        except Exception:  # noqa: BLE001
            pass
    return {"inspection_id": inspection_id, "summary": summary,
            "template_id": template_id or None, "trigger": trigger or "manual",
            "knowledge_drafts": knowledge_drafts}


def get_report(inspection_id: int) -> dict | None:
    insp = db.query_one("SELECT * FROM inspections WHERE id=?", (inspection_id,))
    if not insp:
        return None
    rows = db.query(
        "SELECT * FROM inspection_results WHERE inspection_id=? ORDER BY device_name",
        (inspection_id,),
    )
    devices = []
    for r in rows:
        devices.append({
            "device_id": r["device_id"],
            "device_name": r["device_name"],
            "status": r["status"],
            "data": db.loads(r["data_json"], {}),
            "raw": db.loads(r["raw_json"], {}),
            "anomalies": db.loads(r["anomalies_json"], []),
        })
    return {
        "id": insp["id"],
        "started_at": insp["started_at"],
        "finished_at": insp["finished_at"],
        "status": insp["status"],
        "template_id": insp.get("template_id"),
        "trigger": insp.get("trigger") or "manual",
        "summary": db.loads(insp["summary_json"], {}),
        "devices": devices,
    }


# ------------------------------------------------------------------ 配置备份

def backup_one(device_id: int, fernet_key: bytes, username: str,
               source: str = "manual", platform_change: bool = False) -> dict:
    """备份单台设备配置到 data/configs/<device_id>/ 并落库。

    成功返回 {ok, backup_id, filename, device_name, size, config_hash,
    drift}；设备不存在/拉取失败/空配置抛 ValueError（中文）。
    v1.9.1：入库同时算归一化 SHA256 并做配置漂移判定（见
    app/config_drift.py）；platform_change=True 表示平台内变更后
    备份（审批执行后），直接更新基线不告警。漂移判定失败只留痕
    平台日志，不影响备份本身。
    """
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if not device:
        raise ValueError(f"设备不存在：#{device_id}")
    password = ""
    if fernet_key and device.get("password_enc"):
        password = decrypt_text(fernet_key, device["password_enc"])
    transport = make_transport(device, password, fernet_key=fernet_key)
    try:
        config_text = transport.run_command(vendor_commands(device["vendor"])["config"])
    except Exception as e:  # noqa: BLE001
        raise ValueError(f"拉取配置失败（{device['name']}）：{e}") from e
    finally:
        transport.close()
    if not config_text or not config_text.strip():
        raise ValueError(f"拉取配置失败（{device['name']}）：设备返回空配置，未生成备份")
    folder = db.CONFIG_DIR / str(device_id)
    folder.mkdir(parents=True, exist_ok=True)
    filename = time.strftime("%Y%m%d-%H%M%S") + ".txt"
    # 同一秒内多次备份时加序号避免覆盖
    counter = 1
    while (folder / filename).exists():
        counter += 1
        filename = time.strftime("%Y%m%d-%H%M%S") + f"-{counter}.txt"
    (folder / filename).write_text(config_text, encoding="utf-8", newline="\n")
    size = len(config_text.encode())
    from . import config_drift
    hash_value = config_drift.config_hash(config_text)
    backup_id = db.execute(
        "INSERT INTO config_backups(device_id, device_name, filename, created_at, size, source, config_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (device_id, device["name"], filename, db.now_iso(), size,
         source or "manual", hash_value),
    )
    db.audit(username, "配置备份",
             f"{device['name']} -> {filename}（来源 {source or 'manual'}）")
    drift = {}
    try:
        drift = config_drift.check_config(
            device, config_text, backup_id=backup_id,
            source=source or "manual", username=username,
            fernet_key=fernet_key, platform_change=platform_change)
    except Exception as e:  # noqa: BLE001 - 漂移判定失败不拖垮备份
        try:
            from . import platform_log
            platform_log.record(
                "config", f"配置漂移判定失败（{device['name']}）：{e}",
                level="warn", username=username, device_id=device_id,
                device_name=device["name"])
        except Exception:  # noqa: BLE001
            pass
    return {"ok": True, "backup_id": backup_id, "filename": filename,
            "device_name": device["name"], "size": size,
            "config_hash": hash_value, "drift": drift}


def backup_devices(device_ids, fernet_key: bytes, username: str,
                   source: str = "manual") -> dict:
    """批量备份；device_ids 为空/None 表示全部设备。单台失败不中断其他台。

    返回 {ok, failed, details:[{device_id, device_name, ok, backup_id?, filename?, error?}]}
    """
    if device_ids:
        ids = list(device_ids)
    else:
        ids = [d["id"] for d in db.query("SELECT id FROM devices ORDER BY group_name, name")]
    details = []
    ok = failed = 0
    for device_id in ids:
        device = db.query_one("SELECT name FROM devices WHERE id=?", (device_id,))
        name = device["name"] if device else f"#{device_id}"
        try:
            result = backup_one(device_id, fernet_key, username, source=source)
            ok += 1
            details.append({"device_id": device_id, "device_name": result["device_name"],
                            "ok": True, "backup_id": result["backup_id"],
                            "filename": result["filename"]})
        except Exception as e:  # noqa: BLE001 - 单台失败记录后继续
            failed += 1
            details.append({"device_id": device_id, "device_name": name,
                            "ok": False, "error": str(e)})
    db.audit(username, "批量配置备份",
             f"来源 {source or 'manual'}：成功 {ok} 台，失败 {failed} 台")
    return {"ok": ok, "failed": failed, "details": details}


# ------------------------------------------------------------------ 趋势与导出

def trend(device_id: int, metric: str, days: int = 30) -> dict:
    """历史趋势：metric 为 cpu|memory|errors（errors=全部接口错包总和）。

    v1.9 起优先读 metric_samples 时序表（巡检+监控逐点入库）；
    时序表无数据时回退旧口径（inspection_results 历史快照），
    老库升级后趋势不空白。非法 metric 抛 ValueError（中文）。
    返回 {device_id, metric, points:[{ts, value}], source}，时间升序。
    """
    if metric not in ("cpu", "memory", "errors"):
        raise ValueError(f"不支持的趋势指标：{metric}（可选 cpu/memory/errors）")
    try:
        days = max(1, int(days))
    except (TypeError, ValueError):
        days = 30
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    try:
        if metric == "errors":
            rows = db.query(
                "SELECT ts, SUM(value) AS value FROM metric_samples"
                " WHERE device_id=? AND ts>=? AND (metric LIKE"
                " 'interface_in_errors:%' OR metric LIKE"
                " 'interface_out_errors:%') GROUP BY ts ORDER BY ts ASC",
                (device_id, cutoff))
        else:
            column = "cpu_percent" if metric == "cpu" else "memory_percent"
            rows = db.query(
                "SELECT ts, value FROM metric_samples WHERE device_id=?"
                " AND metric=? AND ts>=? ORDER BY ts ASC, id ASC",
                (device_id, column, cutoff))
    except Exception:  # noqa: BLE001 - 老库无时序表时走旧口径
        rows = []
    if rows:
        return {"device_id": device_id, "metric": metric,
                "points": [{"ts": r["ts"], "value": r["value"]} for r in rows],
                "source": "metric_samples"}
    rows = db.query(
        "SELECT i.started_at AS ts, r.data_json AS data_json"
        " FROM inspection_results r JOIN inspections i ON i.id = r.inspection_id"
        " WHERE r.device_id=? AND i.started_at>=?"
        " ORDER BY i.started_at ASC, i.id ASC",
        (device_id, cutoff),
    )
    points = []
    for row in rows:
        data = db.loads(row["data_json"], {})
        if metric == "cpu":
            value = data.get("cpu_percent")
        elif metric == "memory":
            value = data.get("memory_percent")
        else:
            interfaces = data.get("interfaces")
            if interfaces is None:
                continue
            value = sum((i.get("in_errors") or 0) + (i.get("out_errors") or 0)
                        for i in interfaces)
        if value is None:
            continue
        points.append({"ts": row["ts"], "value": value})
    return {"device_id": device_id, "metric": metric, "points": points,
            "source": "inspection"}


_LEVEL_LABELS = {"crit": "严重", "warn": "警告"}
_STATUS_LABELS = {"ok": "正常", "unreachable": "不可达"}


def _fmt_value(value, suffix=""):
    return "—" if value is None else f"{value:g}{suffix}" if isinstance(value, (int, float)) \
        else f"{value}{suffix}"


def export_report(inspection_id: int, fmt: str) -> str:
    """导出巡检报告全文（fmt: md|html）；记录不存在/格式非法抛 ValueError。"""
    if fmt not in ("md", "html"):
        raise ValueError(f"不支持的导出格式：{fmt}（可选 md/html）")
    report = get_report(inspection_id)
    if not report:
        raise ValueError(f"巡检记录不存在：#{inspection_id}")
    return _export_md(report) if fmt == "md" else _export_html(report)


def _export_md(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"# 巡检报告 #{report['id']}",
        "",
        f"- 开始时间：{report['started_at']}",
        f"- 结束时间：{report['finished_at'] or '—'}",
        f"- 状态：{report['status']}",
        f"- 触发方式：{report.get('trigger') or 'manual'}",
        f"- 设备总数：{s.get('device_count', 0)} 台"
        f"（正常 {s.get('ok_count', 0)} / 不可达 {s.get('unreachable_count', 0)}）",
        f"- 异常总数：{s.get('anomaly_count', 0)} 条"
        f"（严重 {s.get('crit_count', 0)} / 警告 {s.get('warn_count', 0)}）",
        "",
    ]
    for dev in report["devices"]:
        data = dev["data"]
        lines.append(f"## {dev['device_name']}")
        lines.append("")
        lines.append(f"- 状态：{_STATUS_LABELS.get(dev['status'], dev['status'])}")
        lines.append(f"- 采集通道：{_channel_label(data)}")
        try:
            from . import metrics as _metrics
            _baseline_text = _metrics.baseline_summary_text(
                data.get("baseline") or {})
        except Exception:  # noqa: BLE001
            _baseline_text = ""
        if _baseline_text:
            lines.append(f"- 自基线：{_baseline_text}")
        version = (data.get("version") or {}).get("version")
        if version:
            lines.append(f"- 版本：{version}")
        lines.append(f"- CPU 使用率：{_fmt_value(data.get('cpu_percent'), '%')}")
        lines.append(f"- 内存使用率：{_fmt_value(data.get('memory_percent'), '%')}")
        routes = data.get("routes") or {}
        if routes.get("total") is not None:
            lines.append(f"- 路由条目：{routes['total']}"
                         f"（默认路由：{'有' if routes.get('has_default') else '无'}）")
        env = data.get("environment") or {}
        if env.get("temperature_c") is not None:
            lines.append(f"- 温度：{_fmt_value(env['temperature_c'], '°C')}")
        lines.append("")
        if dev["anomalies"]:
            lines.append("### 异常清单")
            lines.append("")
            lines.append("| 级别 | 类别 | 说明 |")
            lines.append("| --- | --- | --- |")
            for a in dev["anomalies"]:
                msg = str(a.get("message", "")).replace("|", "\\|").replace("\n", " ")
                lines.append(f"| {_LEVEL_LABELS.get(a.get('level'), a.get('level', ''))} "
                             f"| {a.get('category', '')} | {msg} |")
            lines.append("")
        else:
            lines.append("无异常。")
            lines.append("")
        interfaces = data.get("interfaces") or []
        if interfaces:
            lines.append("### 接口状态")
            lines.append("")
            lines.append("| 接口 | 状态 | 入错包 | 出错包 |")
            lines.append("| --- | --- | --- | --- |")
            for i in interfaces:
                lines.append(f"| {i.get('name', '')} | {i.get('status', '')} "
                             f"| {i.get('in_errors', 0)} | {i.get('out_errors', 0)} |")
            lines.append("")
        optical = data.get("optical") or []
        if optical:
            lines.append("### 光模块功率")
            lines.append("")
            lines.append("| 接口 | 收光(dBm) | 发光(dBm) | 温度(°C) |")
            lines.append("| --- | --- | --- | --- |")
            for o in optical:
                lines.append(f"| {o.get('name', '')} | {_fmt_value(o.get('rx_dbm'))} "
                             f"| {_fmt_value(o.get('tx_dbm'))} "
                             f"| {_fmt_value(o.get('temperature_c'))} |")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _export_html(report: dict) -> str:
    s = report["summary"]
    esc = html.escape
    parts = [
        "<!DOCTYPE html>",
        '<html lang="zh-CN"><head><meta charset="utf-8">',
        f"<title>巡检报告 #{report['id']}</title>",
        "<style>body{font-family:sans-serif;margin:2em;line-height:1.6;color:#222}"
        "table{border-collapse:collapse;margin:1em 0}"
        "th,td{border:1px solid #ccc;padding:4px 10px;text-align:left}"
        "th{background:#f0f0f0}.crit{color:#c00;font-weight:bold}"
        ".warn{color:#b8860b;font-weight:bold}</style></head><body>",
        f"<h1>巡检报告 #{report['id']}</h1>",
        "<ul>",
        f"<li>开始时间：{esc(str(report['started_at']))}</li>",
        f"<li>结束时间：{esc(str(report['finished_at'] or '—'))}</li>",
        f"<li>状态：{esc(str(report['status']))}</li>",
        f"<li>触发方式：{esc(str(report.get('trigger') or 'manual'))}</li>",
        f"<li>设备总数：{s.get('device_count', 0)} 台"
        f"（正常 {s.get('ok_count', 0)} / 不可达 {s.get('unreachable_count', 0)}）</li>",
        f"<li>异常总数：{s.get('anomaly_count', 0)} 条"
        f"（严重 {s.get('crit_count', 0)} / 警告 {s.get('warn_count', 0)}）</li>",
        "</ul>",
    ]
    for dev in report["devices"]:
        data = dev["data"]
        parts.append(f"<h2>{esc(str(dev['device_name']))}</h2>")
        parts.append("<ul>")
        parts.append(f"<li>状态：{esc(_STATUS_LABELS.get(dev['status'], dev['status']))}</li>")
        parts.append(f"<li>采集通道：{esc(_channel_label(data))}</li>")
        try:
            from . import metrics as _metrics
            _baseline_text = _metrics.baseline_summary_text(
                data.get("baseline") or {})
        except Exception:  # noqa: BLE001
            _baseline_text = ""
        if _baseline_text:
            parts.append(f"<li>自基线：{esc(_baseline_text)}</li>")
        version = (data.get("version") or {}).get("version")
        if version:
            parts.append(f"<li>版本：{esc(str(version))}</li>")
        parts.append(f"<li>CPU 使用率：{esc(_fmt_value(data.get('cpu_percent'), '%'))}</li>")
        parts.append(f"<li>内存使用率：{esc(_fmt_value(data.get('memory_percent'), '%'))}</li>")
        routes = data.get("routes") or {}
        if routes.get("total") is not None:
            parts.append(f"<li>路由条目：{routes['total']}"
                         f"（默认路由：{'有' if routes.get('has_default') else '无'}）</li>")
        env = data.get("environment") or {}
        if env.get("temperature_c") is not None:
            parts.append(f"<li>温度：{esc(_fmt_value(env['temperature_c'], '°C'))}</li>")
        parts.append("</ul>")
        if dev["anomalies"]:
            parts.append("<h3>异常清单</h3><table><tr><th>级别</th><th>类别</th><th>说明</th></tr>")
            for a in dev["anomalies"]:
                level = a.get("level", "")
                parts.append(
                    f'<tr><td class="{esc(str(level))}">'
                    f"{esc(_LEVEL_LABELS.get(level, str(level)))}</td>"
                    f"<td>{esc(str(a.get('category', '')))}</td>"
                    f"<td>{esc(str(a.get('message', '')))}</td></tr>")
            parts.append("</table>")
        else:
            parts.append("<p>无异常。</p>")
        interfaces = data.get("interfaces") or []
        if interfaces:
            parts.append("<h3>接口状态</h3><table><tr><th>接口</th><th>状态</th>"
                         "<th>入错包</th><th>出错包</th></tr>")
            for i in interfaces:
                parts.append(f"<tr><td>{esc(str(i.get('name', '')))}</td>"
                             f"<td>{esc(str(i.get('status', '')))}</td>"
                             f"<td>{i.get('in_errors', 0)}</td>"
                             f"<td>{i.get('out_errors', 0)}</td></tr>")
            parts.append("</table>")
        optical = data.get("optical") or []
        if optical:
            parts.append("<h3>光模块功率</h3><table><tr><th>接口</th><th>收光(dBm)</th>"
                         "<th>发光(dBm)</th><th>温度(°C)</th></tr>")
            for o in optical:
                parts.append(f"<tr><td>{esc(str(o.get('name', '')))}</td>"
                             f"<td>{esc(_fmt_value(o.get('rx_dbm')))}</td>"
                             f"<td>{esc(_fmt_value(o.get('tx_dbm')))}</td>"
                             f"<td>{esc(_fmt_value(o.get('temperature_c')))}</td></tr>")
            parts.append("</table>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


# ------------------------------------------------------------------ 拓扑
# v1.9 起拓扑实现迁至 app/topology.py（链路持久化/自动匹配/认领/
# 变化事件）；此处保留同名入口兼容既有调用（main/agent/测试）。

def _link_state(source, target, source_interface, target_interface,
                node_by_id, iface_status, manual):
    from . import topology
    return topology._link_state(source, target, source_interface,
                                target_interface, node_by_id,
                                iface_status, manual)


def _link_matches(link, source, target, source_interface, target_interface):
    from . import topology
    return topology._link_matches(link, source, target,
                                  source_interface, target_interface)


def build_topology() -> dict:
    """拓扑节点/链路（见 app/topology.build_topology）。"""
    from . import topology
    return topology.build_topology()
