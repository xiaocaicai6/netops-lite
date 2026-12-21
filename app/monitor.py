"""性能监控：接口流量速率与光功率采集。

流量速率采用 CLI 接口计数器两次采样差值法（非 SNMP 轮询）：
间隔 interval_sec 秒对同一设备采两次计数器，bps = 字节差 × 8 / 实际间隔。
演示（mock）设备在 interval_sec=0 时按预置流量画像速率直接计算，
与真设备差值法量级一致，note 中会注明；真设备间隔至少 2 秒。
光功率超阈值（settings.opt_rx_warn / opt_rx_crit）时经 alerts.raise_alert
上报（延迟导入，告警模块不可用时不影响采集本身）。
错误处理约定：设备不存在/参数非法抛 ValueError（中文），
单台采集失败记入 errors 不中断其他设备。
"""
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta

from . import db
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
    in_errors, out_errors}；top 为按总速率降序的前 10 条。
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
                "note": "暂无纳管设备，未采集流量。", "errors": []}

    has_real = any(not d.get("is_mock") for d in devices)
    # 真设备两次采样至少间隔 2 秒，计数器差值才有意义
    wait_sec = max(interval, _MIN_REAL_INTERVAL_SEC) if has_real else interval
    profile_devices = [d for d in devices if d.get("is_mock") and interval == 0]
    diff_devices = [d for d in devices if d not in profile_devices]

    samples: list[dict] = []
    errors: list[dict] = []
    counter_reset = False

    # 演示设备 interval=0：按流量画像速率直接算（字节/秒 × 8 = bps）
    for device in profile_devices:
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
            })

    # 其余设备：两次采样差值法（真设备与 interval>0 的演示设备同一路径）
    if diff_devices:
        transports = {}
        first: dict[int, dict] = {}
        first_started = time.monotonic()
        try:
            for device in diff_devices:
                transports[device["id"]] = _open_transport(device, fernet_key)
            with ThreadPoolExecutor(max_workers=min(10, len(diff_devices))) as pool:
                futures = {pool.submit(_sample_counters, d, transports[d["id"]]): d
                           for d in diff_devices}
                for fut in as_completed(futures):
                    device = futures[fut]
                    try:
                        first[device["id"]] = {c["name"]: c for c in fut.result()}
                    except Exception as e:  # noqa: BLE001
                        errors.append({"device_id": device["id"],
                                       "device_name": device["name"], "error": str(e)})
            first_finished = time.monotonic()
            if wait_sec > 0:
                time.sleep(wait_sec)
            second_started = time.monotonic()
            second: dict[int, dict] = {}
            ok_devices = [d for d in diff_devices if d["id"] in first]
            if ok_devices:
                with ThreadPoolExecutor(max_workers=min(10, len(ok_devices))) as pool:
                    futures = {pool.submit(_sample_counters, d, transports[d["id"]]): d
                               for d in ok_devices}
                    for fut in as_completed(futures):
                        device = futures[fut]
                        try:
                            second[device["id"]] = {c["name"]: c for c in fut.result()}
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
                    })
        finally:
            for transport in transports.values():
                transport.close()

    ts = db.now_iso()
    for sample in samples:
        db.execute(
            "INSERT INTO traffic_samples(ts, device_id, device_name, interface,"
            " in_bps, out_bps, in_errors, out_errors) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, sample["device_id"], sample["device_name"], sample["interface"],
             sample["in_bps"], sample["out_bps"],
             sample["in_errors"], sample["out_errors"]),
        )
    samples.sort(key=lambda s: s["in_bps"] + s["out_bps"], reverse=True)

    note_parts = [
        "速率由 CLI 接口计数器两次采样差值计算（非 SNMP 轮询），"
        f"采样间隔 {wait_sec:g} 秒"
    ]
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
             f"（间隔 {wait_sec:g} 秒，失败 {len(errors)} 台）")
    return {"samples": samples, "top": samples[:10],
            "interval_sec": wait_sec, "note": note, "errors": errors}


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
        " in_errors, out_errors FROM traffic_samples WHERE ts>=?"
        " ORDER BY (in_bps + out_bps) DESC LIMIT ?",
        (since, limit),
    )
    for row in rows:
        row["total_bps"] = round((row["in_bps"] or 0) + (row["out_bps"] or 0), 2)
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


def collect_optical(device_id: int, fernet_key, username: str) -> dict:
    """采集单台设备光功率，超阈值上报告警。

    返回 {device_id, device_name, supported, items, message}，
    items 每项 {name, rx_dbm, tx_dbm, temperature_c, level(ok|warn|crit)}。
    采不到时 supported=False 并在 message 中文注明原因。设备不存在抛 ValueError。
    """
    device = db.query_one("SELECT * FROM devices WHERE id=?", (device_id,))
    if device is None:
        raise ValueError(f"设备不存在：id={device_id}")
    command = vendor_commands(device["vendor"])["optical"]
    warn_th, crit_th = _optical_thresholds()
    transport = _open_transport(device, fernet_key)
    try:
        output = transport.run_command(command)
    except Exception as e:  # noqa: BLE001 - 采不到是预期降级路径
        db.audit(username, "光功率采集", f"{device['name']}：采集失败（{e}）")
        return {"device_id": device["id"], "device_name": device["name"],
                "supported": False, "items": [],
                "message": f"光功率采集失败：{e}（设备可能不支持命令 {command}）"}
    finally:
        transport.close()

    parsed = parsers.parse_optical(output or "")
    if not parsed:
        db.audit(username, "光功率采集", f"{device['name']}：未采集到光模块数据")
        return {"device_id": device["id"], "device_name": device["name"],
                "supported": False, "items": [],
                "message": f"未采集到光模块诊断数据：设备可能为电口、未插光模块，"
                           f"或不支持命令 {command}"}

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
                    )
                except Exception as e:  # noqa: BLE001 - 告警失败不影响采集结果
                    alert_note = f"（告警上报失败：{e}）"

    if bad:
        detail = "、".join(
            f"{i['name']} 收光 {i['rx_dbm']:.1f} dBm"
            f"（{'严重' if i['level'] == 'crit' else '警告'}）" for i in bad)
        message = (f"共 {len(items)} 个光口，{len(bad)} 个收光过低：{detail}"
                   f"（警告阈值 {warn_th:.0f} dBm、严重阈值 {crit_th:.0f} dBm）{alert_note}")
    else:
        message = f"共 {len(items)} 个光口，收光功率全部正常"
    db.audit(username, "光功率采集", f"{device['name']}：{message}")
    return {"device_id": device["id"], "device_name": device["name"],
            "supported": True, "items": items, "message": message}
