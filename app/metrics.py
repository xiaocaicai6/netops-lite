"""采集数据历史化（1.3）+ 自基线画像（2.1）。

metric_samples 逐点存单指标时间序列：巡检/监控采到的 cpu/mem/光功率/
接口错包都落这里，保留 30 天自动清理（启动时 + 调度线程每日检查）。

metric 命名（接口级指标用冒号带接口名，一行一个接口一个指标）：
- cpu_percent / memory_percent：整机利用率 %
- optical_rx:<接口> / optical_tx:<接口>：收/发光功率 dBm
- interface_in_errors:<接口> / interface_out_errors:<接口>：
  接口错包累计计数器原值（与巡检静态阈值口径一致；累计值只做历史
  记录与趋势，不参与偏离基线判定，避免单调递增误报）

自基线判定（与静态阈值并存、互不影响）：
- 偏离基线：14 天窗口历史样本 ≥20，当前值 > mean + 3σ（总体标准差）
  → warn 异常「偏离基线」（cpu/内存）。当前值不计入基线样本。
- 光功率持续劣化：某光口收光 7 天线性回归斜率 < -0.5 dB/周
  → warn 异常（样本 ≥5 且时间跨度 ≥1 天才判定，避免短时抖动误报；
  斜率含当前点）。回归自实现，不加依赖。
判定结果以与静态规则同构的异常 dict 返回（level/category/message，
另带 dedup_key 供告警去重），巡检报告/告警呈现与现有异常一致；
同时产出基线摘要（正常波动区间 mean±3σ、当前偏离度、光功率斜率）
供报告展示。样本不足时摘要如实标注「样本不足」，不判定、不编造。
"""
import math
from datetime import datetime, timedelta

from . import db

RETENTION_DAYS = 30          # metric_samples 保留天数
BASELINE_WINDOW_DAYS = 14    # 偏离基线窗口
BASELINE_MIN_SAMPLES = 20    # 偏离判定最少历史样本
BASELINE_SIGMA = 3.0         # mean + 3σ
OPTICAL_SLOPE_WINDOW_DAYS = 7
OPTICAL_SLOPE_WARN_DB_PER_WEEK = -0.5
OPTICAL_SLOPE_MIN_SAMPLES = 5
OPTICAL_SLOPE_MIN_SPAN_DAYS = 1.0

_CPU = "cpu_percent"
_MEM = "memory_percent"
_LABELS = {_CPU: "CPU", _MEM: "内存"}


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _parse_ts(text) -> datetime | None:
    try:
        return datetime.strptime(str(text)[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ 写入

def record_samples(device_id, samples, source="inspection", ts=None) -> int:
    """批量写入样本并返回条数。samples: [{metric, value, via?}]，
    value 为 None/非数字的项跳过（采不到不编造）。"""
    rows = []
    stamp = ts or db.now_iso()
    for sample in samples or []:
        metric = str(sample.get("metric") or "").strip()
        value = sample.get("value")
        if not metric or value is None:
            continue
        try:
            value = float(value)
        except (TypeError, ValueError):
            continue
        if math.isnan(value) or math.isinf(value):
            continue
        rows.append((device_id, metric, stamp, value,
                     sample.get("via") or "cli", source or "inspection"))
    for row in rows:
        db.execute(
            "INSERT INTO metric_samples(device_id, metric, ts, value, via, source)"
            " VALUES (?, ?, ?, ?, ?, ?)", row)
    return len(rows)


def samples_from_inspection_data(data: dict) -> list[dict]:
    """巡检结构化数据 -> 样本清单（via 逐项取 data['via']）。"""
    data = data or {}
    via = data.get("via") or {}
    samples = [
        {"metric": _CPU, "value": data.get("cpu_percent"),
         "via": via.get("cpu", "cli")},
        {"metric": _MEM, "value": data.get("memory_percent"),
         "via": via.get("memory", "cli")},
    ]
    for iface in data.get("interfaces") or []:
        name = str(iface.get("name") or "").strip()
        if not name:
            continue
        samples.append({"metric": f"interface_in_errors:{name}",
                        "value": iface.get("in_errors"),
                        "via": via.get("interfaces", "cli")})
        samples.append({"metric": f"interface_out_errors:{name}",
                        "value": iface.get("out_errors"),
                        "via": via.get("interfaces", "cli")})
    for item in data.get("optical") or []:
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        samples.append({"metric": f"optical_rx:{name}",
                        "value": item.get("rx_dbm"),
                        "via": via.get("optical", "cli")})
        samples.append({"metric": f"optical_tx:{name}",
                        "value": item.get("tx_dbm"),
                        "via": via.get("optical", "cli")})
    return samples


def record_inspection_samples(device_id, data: dict, ts=None) -> int:
    return record_samples(device_id, samples_from_inspection_data(data),
                          source="inspection", ts=ts)


def record_traffic_samples(samples, ts=None) -> int:
    """监控流量采集的接口错包逐点入库（samples 为 collect_traffic 结果项）。"""
    count = 0
    for sample in samples or []:
        name = str(sample.get("interface") or "").strip()
        if not name or sample.get("device_id") is None:
            continue
        count += record_samples(sample["device_id"], [
            {"metric": f"interface_in_errors:{name}",
             "value": sample.get("in_errors"), "via": sample.get("via", "cli")},
            {"metric": f"interface_out_errors:{name}",
             "value": sample.get("out_errors"), "via": sample.get("via", "cli")},
        ], source="monitor", ts=ts)
    return count


def record_optical_samples(device_id, items, via="cli", ts=None) -> int:
    samples = []
    for item in items or []:
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        samples.append({"metric": f"optical_rx:{name}",
                        "value": item.get("rx_dbm"), "via": via})
        samples.append({"metric": f"optical_tx:{name}",
                        "value": item.get("tx_dbm"), "via": via})
    return record_samples(device_id, samples, source="monitor", ts=ts)


def cleanup_old_samples(days: int = RETENTION_DAYS, now=None) -> int:
    """删除超过保留天数的样本，返回删除条数（启动/调度每日调用）。"""
    base = now if isinstance(now, datetime) else datetime.now()
    cutoff = _fmt_ts(base - timedelta(days=max(1, int(days))))
    return db.execute_rowcount(
        "DELETE FROM metric_samples WHERE ts < ?", (cutoff,))


# ------------------------------------------------------------------ 读取

def series(device_id, metric: str, days: int = 7, now=None) -> list[dict]:
    """单指标近 days 天序列 [{ts, value, via}]，时间升序。"""
    base = now if isinstance(now, datetime) else datetime.now()
    since = _fmt_ts(base - timedelta(days=max(1, int(days))))
    rows = db.query(
        "SELECT ts, value, via FROM metric_samples"
        " WHERE device_id=? AND metric=? AND ts>=? ORDER BY ts ASC, id ASC",
        (device_id, metric, since))
    return [{"ts": r["ts"], "value": r["value"], "via": r.get("via") or "cli"}
            for r in rows]


def _downsample(points: list[dict], limit: int = 720) -> list[dict]:
    """点数过多时等距抽稀（保留首尾），迷你图够用且不拖慢页面。"""
    if len(points) <= limit:
        return points
    step = (len(points) - 1) / (limit - 1)
    picked = [points[round(i * step)] for i in range(limit)]
    seen, out = set(), []
    for point in picked:
        key = (point["ts"], point["value"])
        if key not in seen:
            seen.add(key)
            out.append(point)
    return out


def device_trends(device_id, days: int = 7, now=None) -> dict:
    """工作台设备详情迷你趋势：近 days 天 CPU/内存/各光口收光曲线。

    返回 {device_id, days, cpu:[点], memory:[点],
    optical:[{interface, points:[点]}]}；无数据时各序列为空列表，
    前端显示干净空态。"""
    base = now if isinstance(now, datetime) else datetime.now()
    since = _fmt_ts(base - timedelta(days=max(1, int(days))))
    rows = db.query(
        "SELECT metric, ts, value, via FROM metric_samples"
        " WHERE device_id=? AND ts>=? AND (metric IN (?, ?)"
        " OR metric LIKE 'optical_rx:%') ORDER BY ts ASC, id ASC",
        (device_id, since, _CPU, _MEM))
    cpu, memory, optical = [], [], {}
    for row in rows:
        point = {"ts": row["ts"], "value": row["value"],
                 "via": row.get("via") or "cli"}
        if row["metric"] == _CPU:
            cpu.append(point)
        elif row["metric"] == _MEM:
            memory.append(point)
        else:
            optical.setdefault(row["metric"].split(":", 1)[1], []).append(point)
    return {
        "device_id": device_id, "days": int(days),
        "cpu": _downsample(cpu), "memory": _downsample(memory),
        "optical": [{"interface": name, "points": _downsample(points)}
                    for name, points in sorted(optical.items())],
    }


# ------------------------------------------------------------------ 基线

def mean_std(values) -> tuple[float, float]:
    """均值与总体标准差（自实现）。空序列返回 (0, 0)。"""
    vals = [float(v) for v in values or []]
    if not vals:
        return 0.0, 0.0
    mean = sum(vals) / len(vals)
    variance = sum((v - mean) ** 2 for v in vals) / len(vals)
    return mean, math.sqrt(variance)


def linear_slope_per_week(points) -> float | None:
    """最小二乘线性回归斜率，单位：value/周。

    points: [(datetime, value)] 或 [{ts, value}]。样本 <2 或时间无跨度
    返回 None。自实现，不加依赖。"""
    pairs = []
    for point in points or []:
        if isinstance(point, dict):
            when, value = _parse_ts(point.get("ts")), point.get("value")
        else:
            when, value = point[0], point[1]
            if isinstance(when, str):
                when = _parse_ts(when)
        if when is None or value is None:
            continue
        pairs.append((when, float(value)))
    if len(pairs) < 2:
        return None
    origin = pairs[0][0]
    xs = [(when - origin).total_seconds() / 86400.0 for when, _ in pairs]
    ys = [value for _, value in pairs]
    if max(xs) - min(xs) <= 0:
        return None
    n = len(xs)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom == 0:
        return None
    slope_per_day = sum((x - mean_x) * (y - mean_y)
                        for x, y in zip(xs, ys)) / denom
    return slope_per_day * 7.0


def _history(device_id, metric, days, now) -> list[dict]:
    since = _fmt_ts(now - timedelta(days=days))
    until = _fmt_ts(now)
    rows = db.query(
        "SELECT ts, value FROM metric_samples WHERE device_id=? AND metric=?"
        " AND ts>=? AND ts<? ORDER BY ts ASC, id ASC",
        (device_id, metric, since, until))
    return [{"ts": r["ts"], "value": r["value"]} for r in rows]


def evaluate_baseline(device_id, current: dict, optical_current=None,
                      now=None) -> dict:
    """自基线判定：返回 {anomalies:[...], summary:{...}}。

    current: {"cpu_percent": 值, "memory_percent": 值}（可缺项/None）；
    optical_current: [{name, rx_dbm}]。历史样本取 metric_samples 中
    当前时刻之前的数据（调用方应在记录本轮样本前调用；光功率斜率
    把当前点并入回归）。静态阈值判定不在此处、完全不受影响。"""
    base = now if isinstance(now, datetime) else datetime.now()
    anomalies: list[dict] = []
    summary: dict = {"window_days": BASELINE_WINDOW_DAYS, "metrics": {},
                     "optical": []}

    for metric in (_CPU, _MEM):
        label = _LABELS[metric]
        history = _history(device_id, metric, BASELINE_WINDOW_DAYS, base)
        values = [p["value"] for p in history]
        mean, std = mean_std(values)
        cur = (current or {}).get(metric)
        entry = {
            "metric": metric, "label": label, "samples": len(values),
            "mean": round(mean, 2) if values else None,
            "std": round(std, 2) if values else None,
            "normal_low": round(mean - BASELINE_SIGMA * std, 2) if values else None,
            "normal_high": round(mean + BASELINE_SIGMA * std, 2) if values else None,
            "current": cur,
            "deviation_sigma": None,
            "enough_samples": len(values) >= BASELINE_MIN_SAMPLES,
            "deviated": False,
        }
        if cur is not None and values:
            if std > 0:
                entry["deviation_sigma"] = round((float(cur) - mean) / std, 2)
            elif float(cur) != mean:
                entry["deviation_sigma"] = None  # σ=0 时偏离度无穷大，不编造数字
        if (cur is not None and len(values) >= BASELINE_MIN_SAMPLES
                and float(cur) > mean + BASELINE_SIGMA * std):
            entry["deviated"] = True
            sigma_text = (f"，偏离 {entry['deviation_sigma']:.1f}σ"
                          if entry["deviation_sigma"] is not None else "")
            anomalies.append({
                "level": "warn", "category": "基线",
                "message": f"{label} 偏离基线：当前 {float(cur):.1f}%，"
                           f"近 {BASELINE_WINDOW_DAYS} 天正常波动区间 "
                           f"{entry['normal_low']:.1f}%~{entry['normal_high']:.1f}%"
                           f"（均值 {mean:.1f}%，样本 {len(values)}）{sigma_text}，"
                           "未必触发静态阈值，请留意是否渐进劣化",
                "dedup_key": f"baseline:{device_id}:{metric}",
            })
        summary["metrics"][metric] = entry

    for item in optical_current or []:
        name = str(item.get("name") or "").strip()
        rx = item.get("rx_dbm")
        if not name or rx is None:
            continue
        history = _history(device_id, f"optical_rx:{name}",
                           OPTICAL_SLOPE_WINDOW_DAYS, base)
        points = history + [{"ts": _fmt_ts(base), "value": float(rx)}]
        slope = linear_slope_per_week(points)
        span_days = 0.0
        if len(points) >= 2:
            first = _parse_ts(points[0]["ts"])
            if first:
                span_days = (base - first).total_seconds() / 86400.0
        enough = (len(points) >= OPTICAL_SLOPE_MIN_SAMPLES
                  and span_days >= OPTICAL_SLOPE_MIN_SPAN_DAYS
                  and slope is not None)
        entry = {
            "interface": name, "current_rx_dbm": float(rx),
            "samples": len(points), "span_days": round(span_days, 2),
            "slope_db_per_week": round(slope, 3) if slope is not None else None,
            "enough_samples": enough, "degrading": False,
        }
        if enough and slope < OPTICAL_SLOPE_WARN_DB_PER_WEEK:
            entry["degrading"] = True
            anomalies.append({
                "level": "warn", "category": "光功率劣化",
                "message": f"接口 {name} 光功率持续劣化：近 "
                           f"{OPTICAL_SLOPE_WINDOW_DAYS} 天收光斜率 "
                           f"{slope:.2f} dB/周（当前 {float(rx):.1f} dBm，"
                           f"样本 {len(points)}），早于静态阈值预警，"
                           "请检查尾纤、法兰盘与光模块衰减趋势",
                "dedup_key": f"baseline:{device_id}:optical_rx:{name}",
            })
        summary["optical"].append(entry)

    return {"anomalies": anomalies, "summary": summary}


def baseline_summary_text(summary: dict) -> str:
    """基线摘要一行文本（报告导出用）；无样本时如实说明。"""
    if not summary:
        return ""
    parts = []
    for metric in (_CPU, _MEM):
        entry = (summary.get("metrics") or {}).get(metric) or {}
        if not entry.get("samples"):
            parts.append(f"{entry.get('label', metric)} 基线样本不足"
                         f"（{entry.get('samples', 0)}/{BASELINE_MIN_SAMPLES}）")
        else:
            cur = entry.get("current")
            cur_text = f"，当前 {cur:g}%" if isinstance(cur, (int, float)) else ""
            dev = entry.get("deviation_sigma")
            dev_text = f"，偏离 {dev:g}σ" if dev is not None else ""
            parts.append(
                f"{entry.get('label', metric)} 正常区间 "
                f"{entry['normal_low']:g}%~{entry['normal_high']:g}%"
                f"（均值 {entry['mean']:g}%，样本 {entry['samples']}）"
                f"{cur_text}{dev_text}")
    for entry in summary.get("optical") or []:
        slope = entry.get("slope_db_per_week")
        if slope is not None and entry.get("enough_samples"):
            parts.append(f"{entry['interface']} 收光斜率 {slope:g} dB/周")
    return "；".join(parts)
