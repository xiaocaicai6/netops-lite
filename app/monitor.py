"""性能监控：接口流量速率与光功率采集（v1.8 起 SNMP/CLI 双通道）。

流量速率采用接口计数器两次采样差值法：间隔 interval_sec 秒对同一设备
采两次计数器，bps = 字节差 × 8 / 实际间隔。配了 SNMP 的设备优先走
SNMP（IF-MIB 64 位计数器），未配/失败自动回退 CLI；每条样本与每台
设备标注 via: snmp|cli，接口签名与原返回结构不变（仅新增字段）。
演示（mock）设备在 interval_sec=0 时按预置流量画像速率直接计算，
与真设备差值法量级一致，note 中会注明；真设备间隔至少 2 秒。
光功率同样 SNMP 优先、失败回退 CLI；超阈值（settings.opt_rx_warn /
opt_rx_crit）时经 alerts.raise_alert 上报（延迟导入，告警模块不可用时
不影响采集本身）。
错误处理约定：设备不存在/参数非法抛 ValueError（中文），
单台采集失败记入 errors 不中断其他设备。
"""
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta

from . import db, snmp
from .crypto import decrypt_text
from .devices import parsers
from .devices.mock_data import TRAFFIC_PROFILES
from .devices.templates import vendor_commands
from .devices.transport import make_transport

_MAX_INTERVAL_SEC = 60
_MIN_REAL_INTERVAL_SEC = 2


def _get_devices(device_ids) -> list[dict]:
    if device_ids:
        marks = ",".join("?" * len(device_ids))
        devices = db.query(
            f"SELECT * FROM devices WHERE id IN ({marks}) ORDER BY name",
            list(device_ids),
        )
        if not devices:
            raise ValueError(f"设备不存在：id={device_ids}")
        return devices
    return db.query("SELECT * FROM devices ORDER BY group_name, name")


def _open_transport(device: dict, fernet_key):
    password = decrypt_text(fernet_key, device.get("password_enc", "")) if fernet_key else ""
    return make_transport(device, password, fernet_key=fernet_key)


def _sample_counters(device: dict, transport) -> list[dict]:
    command = vendor_commands(device["vendor"])["traffic"]
    output = transport.run_command(command)
    return parsers.parse_traffic_counters(output)


def collect_traffic(device_ids, fernet_key, username: str,
                    interval_sec: float = 5) -> dict:
    """采集接口流量速率并落库，返回 {samples, top, interval_sec, note, errors}。

    samples 每项：{device_id, device_name, interface, in_bps, out_bps,
    in_errors, out_errors, via}；top 为按总速率降序的前 10 条；
    channels 为每台设备实际通道 [{device_id, device_name, via, snmp_error}]。
    配了 SNMP 的设备优先 SNMP 计数器，失败自动回退 CLI 并注明原因。
    device_ids 为空表示全部设备。
    """
    try:
        interval = float(interval_sec)
    except (TypeError, ValueError):
        raise ValueError(f"采样间隔不合法：{interval_sec}") from None
    if interval < 0:
        raise ValueError("采样间隔不能为负数")
    interval = min(interval, _MAX_INTERVAL_SEC)

    devices = _get_devices(device_ids)
    if not devices:
        return {"samples": [], "top": [], "interval_sec": interval,
                "note": "暂无纳管设备，未采集流量。", "errors": [],
                "channels": []}

    has_real = any(not d.get("is_mock") for d in devices)
    # 真设备两次采样至少间隔 2 秒，计数器差值才有意义
    wait_sec = max(interval, _MIN_REAL_INTERVAL_SEC) if has_real else interval
    profile_devices = [d for d in devices if d.get("is_mock") and interval == 0]
    diff_devices = [d for d in devices if d not in profile_devices]

    samples: list[dict] = []
    errors: list[dict] = []
    counter_reset = False
    # 每台设备实际通道：{device_id: {via, snmp_error}}
    channels: dict[int, dict] = {}

    # 演示设备 interval=0：按流量画像速率直接算（字节/秒 × 8 = bps）
    for device in profile_devices:
        channels[device["id"]] = {"via": "cli", "snmp_error": ""}
        profile = TRAFFIC_PROFILES.get(device.get("mock_key"), {})
        transport = _open_transport(device, fernet_key)
        try:
            counters = {c["name"]: c for c in _sample_counters(device, transport)}
        except Exception as e:  # noqa: BLE001
            errors.append({"device_id": device["id"], "device_name": device["name"],
                           "error": str(e)})
            counters = {}
        finally:
            transport.close()
        for iface, (_in_base, _out_base, in_rate, out_rate, in_err, out_err) \
                in profile.items():
            current = counters.get(iface, {})
            samples.append({
                "device_id": device["id"], "device_name": device["name"],
                "interface": iface,
                "in_bps": round(in_rate * 8, 2), "out_bps": round(out_rate * 8, 2),
                "in_errors": current.get("in_errors", in_err),
                "out_errors": current.get("out_errors", out_err),
                "via": "cli",
            })

    # 其余设备：两次采样差值法。配 SNMP 的先试 SNMP 首采，失败回退 CLI
    # 首采（同一采样阶段内完成，不额外拉长间隔）；二采沿用已定通道。
    if diff_devices:
        transports = {}
        first: dict[int, dict] = {}
        first_started = time.monotonic()
        try:
            def _first_sample(device):
                """返回 (counters, via, snmp_error)；SNMP 失败回退 CLI。"""
                if snmp.snmp_configured(device) and not device.get("is_mock"):
                    try:
                        counters = snmp.collect_traffic_counters(
                            device, fernet_key)
                        return counters, "snmp", ""
                    except Exception as e:  # noqa: BLE001 - 回退 CLI
                        snmp_error = str(e)
                    transport = _open_transport(device, fernet_key)
                    transports[device["id"]] = transport
                    return (_sample_counters(device, transport),
                            "cli", snmp_error)
                transport = _open_transport(device, fernet_key)
                transports[device["id"]] = transport
                return _sample_counters(device, transport), "cli", ""

            with ThreadPoolExecutor(max_workers=min(10, len(diff_devices))) as pool:
                futures = {pool.submit(_first_sample, d): d
                           for d in diff_devices}
                for fut in as_completed(futures):
                    device = futures[fut]
                    try:
                        counters, via, snmp_error = fut.result()
                        first[device["id"]] = {c["name"]: c for c in counters}
                        channels[device["id"]] = {"via": via,
                                                  "snmp_error": snmp_error}
                    except Exception as e:  # noqa: BLE001
                        channels.setdefault(device["id"],
                                            {"via": "cli", "snmp_error": ""})
                        errors.append({"device_id": device["id"],
                                       "device_name": device["name"], "error": str(e)})
            first_finished = time.monotonic()
            if wait_sec > 0:
                time.sleep(wait_sec)
            second_started = time.monotonic()
            second: dict[int, dict] = {}
            ok_devices = [d for d in diff_devices if d["id"] in first]

            def _second_sample(device):
                if channels.get(device["id"], {}).get("via") == "snmp":
                    return snmp.collect_traffic_counters(device, fernet_key)
                return _sample_counters(device, transports[device["id"]])

            if ok_devices:
                with ThreadPoolExecutor(max_workers=min(10, len(ok_devices))) as pool:
                    futures = {pool.submit(_second_sample, d): d
                               for d in ok_devices}
                    for fut in as_completed(futures):
                        device = futures[fut]
                        try:
                            second[device["id"]] = {
                                c["name"]: c for c in fut.result()}
                        except Exception as e:  # noqa: BLE001
                            errors.append({"device_id": device["id"],
                                           "device_name": device["name"],
                                           "error": str(e)})
            # 实际间隔取两次采样阶段中点之差，扣除建连/采集耗时的影响
            second_finished = time.monotonic()
            elapsed = max(
                (second_started + second_finished) / 2
                - (first_started + first_finished) / 2,
                0.001,
            )
            for device in ok_devices:
                via = channels.get(device["id"], {}).get("via", "cli")
                for iface, cur in second.get(device["id"], {}).items():
                    prev = first[device["id"]].get(iface)
                    if prev is None:
                        continue
                    in_delta = cur["in_octets"] - prev["in_octets"]
                    out_delta = cur["out_octets"] - prev["out_octets"]
                    if in_delta < 0 or out_delta < 0:
                        # 计数器回绕/设备重启清零：本周期速率记 0，避免负速率
                        counter_reset = True
                        in_delta = max(in_delta, 0)
                        out_delta = max(out_delta, 0)
                    samples.append({
                        "device_id": device["id"], "device_name": device["name"],
                        "interface": iface,
                        "in_bps": round(in_delta * 8 / elapsed, 2),
                        "out_bps": round(out_delta * 8 / elapsed, 2),
                        "in_errors": cur.get("in_errors", 0),
                        "out_errors": cur.get("out_errors", 0),
                        "via": via,
                    })
        finally:
            for transport in transports.values():
                transport.close()

    ts = db.now_iso()
    for sample in samples:
        db.execute(
            "INSERT INTO traffic_samples(ts, device_id, device_name, interface,"
            " in_bps, out_bps, in_errors, out_errors, via)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, sample["device_id"], sample["device_name"], sample["interface"],
             sample["in_bps"], sample["out_bps"],
             sample["in_errors"], sample["out_errors"], sample.get("via", "cli")),
        )
    # v1.9 数据历史化：接口错包逐点入 metric_samples（失败不影响采集）
    try:
        from . import metrics
        metrics.record_traffic_samples(samples, ts=ts)
    except Exception:  # noqa: BLE001
        pass
    samples.sort(key=lambda s: s["in_bps"] + s["out_bps"], reverse=True)

    snmp_count = sum(1 for c in channels.values() if c["via"] == "snmp")
    fallback = [d for d in devices
                if channels.get(d["id"], {}).get("snmp_error")]
    note_parts = [
        "速率由接口计数器两次采样差值计算"
        f"（SNMP {snmp_count} 台 / CLI {len(channels) - snmp_count} 台），"
        f"采样间隔 {wait_sec:g} 秒"
    ]
    if fallback:
        note_parts.append(
            f"{len(fallback)} 台设备 SNMP 采集失败已回退 CLI"
            f"（{fallback[0]['name']}："
            f"{channels[fallback[0]['id']]['snmp_error']}）")
    if profile_devices:
        note_parts.append("演示设备在间隔为 0 时按预置流量画像速率计算")
    if has_real and interval < _MIN_REAL_INTERVAL_SEC:
        note_parts.append("真设备采样间隔已自动提升至至少 2 秒")
    if counter_reset:
        note_parts.append("部分接口计数器出现回绕/清零，本周期速率记为 0")
    if errors:
        note_parts.append(f"{len(errors)} 台设备采集失败，详见 errors")
    note = "；".join(note_parts) + "。"

    db.audit(username, "流量采集",
             f"采集 {len(devices)} 台设备共 {len(samples)} 个接口流量"
             f"（间隔 {wait_sec:g} 秒，SNMP {snmp_count} 台，"
             f"失败 {len(errors)} 台）")
    channel_list = [{"device_id": d["id"], "device_name": d["name"],
                     "via": channels.get(d["id"], {}).get("via", "cli"),
                     "snmp_error": channels.get(d["id"], {}).get("snmp_error", "")}
                    for d in devices]
    return {"samples": samples, "top": samples[:10],
            "interval_sec": wait_sec, "note": note, "errors": errors,
            "channels": channel_list}


def traffic_top(hours: float = 24, limit: int = 10) -> list[dict]:
    """历史流量样本 Top：最近 hours 小时内按总速率降序取前 limit 条。"""
    try:
        hours = float(hours)
    except (TypeError, ValueError):
        raise ValueError(f"时间范围不合法：{hours}") from None
    if hours <= 0:
        raise ValueError("时间范围必须大于 0 小时")
    limit = max(1, min(int(limit or 10), 100))
    since = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    rows = db.query(
        "SELECT ts, device_id, device_name, interface, in_bps, out_bps,"
        " in_errors, out_errors, via FROM traffic_samples WHERE ts>=?"
        " ORDER BY (in_bps + out_bps) DESC LIMIT ?",
        (since, limit),
    )
    for row in rows:
        row["total_bps"] = round((row["in_bps"] or 0) + (row["out_bps"] or 0), 2)
        row["via"] = row.get("via") or "cli"
    return rows


def _optical_thresholds() -> tuple[float, float]:
    s = db.get_settings()
    try:
        warn = float(s.get("opt_rx_warn", -24))
    except (TypeError, ValueError):
        warn = -24.0
    try:
        crit = float(s.get("opt_rx_crit", -28))
    except (TypeError, ValueError):
        crit = -28.0
    return warn, crit


def _finalize_optical(device: dict, parsed: list, via: str,
                      username: str, snmp_error: str = "",
                      fernet_key=None) -> dict:
    """光功率分级 + 告警 + 组装返回（SNMP/CLI 两通道共用）。"""
    warn_th, crit_th = _optical_thresholds()
    items = []
    for item in parsed:
        rx = item.get("rx_dbm")
        if rx is None:
            level = "ok"
        elif rx < crit_th:
            level = "crit"
        elif rx < warn_th:
            level = "warn"
        else:
            level = "ok"
        items.append({"name": item["name"], "rx_dbm": rx,
                      "tx_dbm": item.get("tx_dbm"),
                      "temperature_c": item.get("temperature_c"),
                      "level": level})

    bad = [i for i in items if i["level"] in ("warn", "crit")]
    alert_note = ""
    if bad:
        try:
            from .alerts import raise_alert
        except ImportError:
            raise_alert = None
            alert_note = "（告警模块未就绪，未上报告警）"
        if raise_alert is not None:
            for item in bad:
                level_cn = "严重" if item["level"] == "crit" else "警告"
                try:
                    raise_alert(
                        item["level"], "光功率",
                        f"{device['name']} 接口 {item['name']} 收光过低"
                        f"（{item['rx_dbm']:.1f} dBm，{level_cn}）",
                        detail=f"收光 {item['rx_dbm']:.1f} dBm，低于"
                               f"{'严重' if item['level'] == 'crit' else '警告'}阈值 "
                               f"{crit_th if item['level'] == 'crit' else warn_th:.0f} dBm，"
                               "请检查尾纤、法兰盘与光模块",
                        device_id=device["id"], device_name=device["name"],
                        source="optical",
                        dedup_key=f"optical:{device['id']}:{item['name']}",
                        fernet_key=fernet_key,
                    )
                except Exception as e:  # noqa: BLE001 - 告警失败不影响采集结果
                    alert_note = f"（告警上报失败：{e}）"

    # v1.9：光功率逐点入库 + 持续劣化斜率判定（先判定后入库，
    # 斜率含当前点；与静态阈值告警并存、dedup_key 去重防刷屏）
    baseline_warnings = []
    baseline = {}
    try:
        from . import metrics
        baseline = metrics.evaluate_baseline(
            device["id"], {}, optical_current=items)
        baseline_warnings = baseline["anomalies"]
        if baseline_warnings:
            try:
                from .alerts import raise_alert
                for warning in baseline_warnings:
                    raise_alert(
                        warning["level"], warning["category"],
                        f"{device['name']}：{warning['category']}异常",
                        warning["message"], device_id=device["id"],
                        device_name=device["name"], source="optical",
                        dedup_key=warning.get("dedup_key", ""),
                        fernet_key=fernet_key)
            except Exception:  # noqa: BLE001 - 告警失败不影响采集
                pass
        metrics.record_optical_samples(device["id"], items, via=via)
    except Exception:  # noqa: BLE001 - 历史化失败不影响采集结果
        baseline_warnings = []

    # v1.9.1 恢复闭环：本轮采到且收光正常的光口恢复其光功率告警；
    # 光功率劣化仅在斜率样本足够且不再劣化时恢复（样本不足不误报）
    try:
        from .alerts import recover_alerts
        for item in items:
            if item["level"] == "ok" and item["rx_dbm"] is not None:
                recover_alerts(
                    device["id"], category="光功率", source="optical",
                    dedup_key=f"optical:{device['id']}:{item['name']}",
                    fernet_key=fernet_key)
        degrading = {w.get("dedup_key") for w in baseline_warnings}
        for entry in (baseline.get("summary") or {}).get("optical") or []:
            key = f"baseline:{device['id']}:optical_rx:{entry['interface']}"
            if entry.get("enough_samples") and not entry.get("degrading") \
                    and key not in degrading:
                recover_alerts(device["id"], category="光功率劣化",
                               dedup_key=key, fernet_key=fernet_key)
    except Exception:  # noqa: BLE001 - 恢复判定失败不影响采集
        pass

    via_label = "SNMP" if via == "snmp" else "CLI"
    if bad:
        detail = "、".join(
            f"{i['name']} 收光 {i['rx_dbm']:.1f} dBm"
            f"（{'严重' if i['level'] == 'crit' else '警告'}）" for i in bad)
        message = (f"共 {len(items)} 个光口，{len(bad)} 个收光过低：{detail}"
                   f"（警告阈值 {warn_th:.0f} dBm、严重阈值 {crit_th:.0f} dBm）{alert_note}")
    else:
        message = f"共 {len(items)} 个光口，收光功率全部正常"
    if baseline_warnings:
        message += "；" + "；".join(w["message"] for w in baseline_warnings)
    message += f"（{via_label} 通道采集）"
    if snmp_error:
        message += f"；SNMP 采集失败已回退 CLI：{snmp_error}"
    db.audit(username, "光功率采集", f"{device['name']}：{message}")
    return {"device_id": device["id"], "device_name": device["name"],
            "supported": True, "items": items, "message": message,
            "via": via, "snmp_error": snmp_error,
            "baseline_warnings": baseline_warnings}


def collect_optical(device_id: int, fernet_key, username: str) -> dict:
    """采集单台设备光功率，超阈值上报告警（SNMP 优先，失败回退 CLI）。

    返回 {device_id, device_name, supported, items, message, via, snmp_error}，
    items 每项 {name, rx_dbm, tx_dbm, temperature_c, level(ok|warn|crit)}。
    采不到时 supported=False 并在 message 中文注明原因。设备不存在抛 ValueError。
    """
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if device is None:
        raise ValueError(f"设备不存在：id={device_id}")
    command = vendor_commands(device["vendor"])["optical"]

    snmp_error = ""
    if snmp.snmp_configured(device) and not device.get("is_mock"):
        try:
            parsed = snmp.collect_optical(device, fernet_key)
            return _finalize_optical(device, parsed, "snmp", username,
                                     fernet_key=fernet_key)
        except Exception as e:  # noqa: BLE001 - 回退 CLI
            snmp_error = str(e)

    transport = _open_transport(device, fernet_key)
    try:
        output = transport.run_command(command)
    except Exception as e:  # noqa: BLE001 - 采不到是预期降级路径
        db.audit(username, "光功率采集", f"{device['name']}：采集失败（{e}）")
        message = f"光功率采集失败：{e}（设备可能不支持命令 {command}）"
        if snmp_error:
            message += f"；SNMP 通道亦失败：{snmp_error}"
        return {"device_id": device["id"], "device_name": device["name"],
                "supported": False, "items": [], "message": message,
                "via": "cli", "snmp_error": snmp_error}
    finally:
        transport.close()

    parsed = parsers.parse_optical(output or "")
    if not parsed:
        db.audit(username, "光功率采集", f"{device['name']}：未采集到光模块数据")
        message = (f"未采集到光模块诊断数据：设备可能为电口、未插光模块，"
                   f"或不支持命令 {command}")
        if snmp_error:
            message += f"；SNMP 通道亦未采到：{snmp_error}"
        return {"device_id": device["id"], "device_name": device["name"],
                "supported": False, "items": [], "message": message,
                "via": "cli", "snmp_error": snmp_error}
    return _finalize_optical(device, parsed, "cli", username, snmp_error,
                             fernet_key=fernet_key)
