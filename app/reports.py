"""运维报表：周报（近 7 天）/ 月报（近 30 天）自动汇总。

数据全部来自本机 SQLite 真实记录：巡检与异常、设备在线状态、告警
（含趋势数据层 app.alerts.alert_trends 与重复高发点名）、变更统计
（审批提案/批准/执行/失败/回退 + 配置下发）、配置漂移事件、拓扑
变化、基线偏离设备清单、知识库新增（草稿/入库分开）、合规得分
趋势、配置备份；并给本期 vs 上期环比（上期无数据如实标注，
不编造百分比）。生成 Markdown 落库，可导出 md 或 html（自行把
Markdown 简单转 HTML 并转义，防 XSS）。
错误处理约定：kind/fmt 非法、报表不存在抛 ValueError（中文）。
"""
import html
import re
from collections import Counter
from datetime import datetime, timedelta

from . import db

_KINDS = {"weekly": ("周报", 7), "monthly": ("月报", 30)}


def _fmt_dt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _md_cell(value) -> str:
    """Markdown 表格单元格转义：竖线与换行不能破坏表格结构。"""
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


def _has_column(table: str, column: str) -> bool:
    cols = {r["name"] for r in db.query(f"PRAGMA table_info({table})")}
    return column in cols



def _has_table(table: str) -> bool:
    row = db.query_one(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table,))
    return row is not None


def _collect_extra(period_start: str, period_end: str) -> dict:
    """v2.0 报表增强（4.3）：变更/漂移/拓扑/知识统计。老库缺表时
    如实为 0，不报错（init_db 后表恒存在，此为防御）。"""
    out = {
        "approval_proposals": 0, "approval_by_source": [],
        "approval_approved": 0, "approval_executed": 0,
        "approval_failed": 0, "approval_rejected": 0,
        "approval_expired": 0, "rollback_proposals": 0,
        "window_proposals": 0, "approval_pending_now": 0,
        "window_pending_now": 0, "approval_recent": [],
        "drift_count": 0, "drift_real": 0, "drift_suppressed": [],
        "drift_top_devices": [], "drift_recent": [],
        "topology_count": 0, "topology_by_title": [], "topology_recent": [],
        "kb_created": 0, "kb_created_by_status": [],
        "kb_created_by_source": [], "kb_published": 0,
        "kb_draft_now": 0, "kb_recent_titles": [],
    }
    if _has_table("command_approvals"):
        proposals = db.query(
            "SELECT source, status, context, window_start"
            " FROM command_approvals WHERE created_at>=? AND created_at<=?",
            (period_start, period_end))
        out["approval_proposals"] = len(proposals)
        out["approval_by_source"] = Counter(
            r.get("source") or "manual" for r in proposals).most_common()
        out["approval_expired"] = sum(
            1 for r in proposals if r["status"] == "expired")
        out["rollback_proposals"] = sum(
            1 for r in proposals
            if str(r.get("context") or "").startswith(
                ("自动回退", "回退审批单")))
        out["window_proposals"] = sum(
            1 for r in proposals if r.get("window_start"))
        decided = db.query(
            "SELECT status FROM command_approvals"
            " WHERE decided_at>=? AND decided_at<=?",
            (period_start, period_end))
        out["approval_approved"] = sum(
            1 for r in decided
            if r["status"] in ("approved", "executed", "failed"))
        out["approval_rejected"] = sum(
            1 for r in decided if r["status"] == "rejected")
        executed = db.query(
            "SELECT status FROM command_approvals"
            " WHERE executed_at>=? AND executed_at<=?",
            (period_start, period_end))
        out["approval_executed"] = sum(
            1 for r in executed if r["status"] == "executed")
        out["approval_failed"] = sum(
            1 for r in executed if r["status"] == "failed")
        pending = db.query(
            "SELECT window_start FROM command_approvals"
            " WHERE status='pending'")
        out["approval_pending_now"] = len(pending)
        out["window_pending_now"] = sum(
            1 for r in pending if r.get("window_start"))
        out["approval_recent"] = db.query(
            "SELECT id, device_name, command, status, source, created_at"
            " FROM command_approvals WHERE created_at>=? AND created_at<=?"
            " ORDER BY id DESC LIMIT 10", (period_start, period_end))
    if _has_table("config_drift_events"):
        events = db.query(
            "SELECT device_name, detected_at, added_count, removed_count,"
            " suppressed FROM config_drift_events"
            " WHERE detected_at>=? AND detected_at<=? ORDER BY detected_at",
            (period_start, period_end))
        out["drift_count"] = len(events)
        out["drift_real"] = sum(
            1 for e in events if not (e.get("suppressed") or ""))
        out["drift_suppressed"] = Counter(
            e["suppressed"] for e in events
            if e.get("suppressed")).most_common()
        out["drift_top_devices"] = Counter(
            e["device_name"] for e in events
            if not (e.get("suppressed") or "")).most_common(5)
        out["drift_recent"] = events[-10:][::-1]
    topology = db.query(
        "SELECT title, device_name, ts FROM alerts"
        " WHERE source='topology' AND ts>=? AND ts<=? ORDER BY ts",
        (period_start, period_end))
    out["topology_count"] = len(topology)
    out["topology_by_title"] = Counter(
        t["title"] for t in topology).most_common(5)
    out["topology_recent"] = topology[-10:][::-1]
    if _has_table("kb_entries"):
        created = db.query(
            "SELECT title, status, source, created_at FROM kb_entries"
            " WHERE created_at>=? AND created_at<=? ORDER BY id DESC",
            (period_start, period_end))
        out["kb_created"] = len(created)
        out["kb_created_by_status"] = Counter(
            r["status"] for r in created).most_common()
        out["kb_created_by_source"] = Counter(
            r["source"] for r in created).most_common()
        out["kb_recent_titles"] = created[:10]
        out["kb_published"] = db.query_one(
            "SELECT COUNT(*) AS n FROM kb_entries"
            " WHERE published_at>=? AND published_at<=?",
            (period_start, period_end))["n"]
        out["kb_draft_now"] = db.query_one(
            "SELECT COUNT(*) AS n FROM kb_entries WHERE status='draft'")["n"]
    return out


def _collect(period_start: str, period_end: str) -> dict:
    """汇总周期内各项统计，返回结构化数据（供 summary 与正文共用）。"""
    inspections = db.query(
        "SELECT id, status FROM inspections WHERE started_at>=? AND started_at<=?",
        (period_start, period_end),
    )
    results = db.query(
        "SELECT r.device_name, r.status, r.anomalies_json,"
        " i.started_at AS inspection_at FROM inspection_results r"
        " JOIN inspections i ON i.id = r.inspection_id"
        " WHERE i.started_at>=? AND i.started_at<=?",
        (period_start, period_end),
    )
    anomaly_total = crit = warn = 0
    by_category = Counter()
    by_device = Counter()
    baseline_by_device: dict = {}
    unreachable = 0
    for row in results:
        if row["status"] != "ok":
            unreachable += 1
        for anomaly in db.loads(row["anomalies_json"], []):
            anomaly_total += 1
            if anomaly.get("level") == "crit":
                crit += 1
            elif anomaly.get("level") == "warn":
                warn += 1
            by_category[anomaly.get("category") or "其他"] += 1
            by_device[row["device_name"]] += 1
            if anomaly.get("category") in ("基线", "光功率劣化"):
                entry = baseline_by_device.setdefault(
                    row["device_name"],
                    {"device_name": row["device_name"], "count": 0,
                     "categories": Counter(), "latest_at": "",
                     "latest_message": ""})
                entry["count"] += 1
                entry["categories"][anomaly["category"]] += 1
                if (row.get("inspection_at") or "") >= entry["latest_at"]:
                    entry["latest_at"] = row.get("inspection_at") or ""
                    entry["latest_message"] = anomaly.get("message") or ""

    devices = db.query("SELECT name, status FROM devices ORDER BY name")
    status_counts = Counter(d.get("status") or "unknown" for d in devices)
    offline_names = [d["name"] for d in devices if d.get("status") == "offline"]

    alerts = db.query(
        "SELECT level, category, status, title, device_name, ts FROM alerts"
        " WHERE ts>=? AND ts<=? ORDER BY ts",
        (period_start, period_end),
    )
    unread_total = db.query_one(
        "SELECT COUNT(*) AS n FROM alerts WHERE status='unread'")["n"]

    deploy_jobs = db.query(
        "SELECT title, status, created_at, created_by FROM deploy_jobs"
        " WHERE created_at>=? AND created_at<=? ORDER BY created_at",
        (period_start, period_end),
    )

    compliance = db.query(
        "SELECT started_at, score FROM compliance_runs"
        " WHERE started_at>=? AND started_at<=? AND score IS NOT NULL"
        " ORDER BY started_at",
        (period_start, period_end),
    )
    scores = [float(r["score"]) for r in compliance]

    if _has_column("config_backups", "source"):
        backups = db.query(
            "SELECT source, COUNT(*) AS n FROM config_backups"
            " WHERE created_at>=? AND created_at<=? GROUP BY source",
            (period_start, period_end),
        )
        backup_by_source = {(r["source"] or "manual"): r["n"] for r in backups}
    else:
        row = db.query_one(
            "SELECT COUNT(*) AS n FROM config_backups"
            " WHERE created_at>=? AND created_at<=?",
            (period_start, period_end),
        )
        backup_by_source = {"manual": row["n"]} if row["n"] else {}

    extra = _collect_extra(period_start, period_end)
    baseline_devices = sorted(
        ({**e, "categories": e["categories"].most_common()}
         for e in baseline_by_device.values()),
        key=lambda e: -e["count"])
    return {
        **extra,
        "baseline_devices": baseline_devices,
        "baseline_device_count": len(baseline_devices),
        "baseline_anomaly_count": sum(e["count"] for e in baseline_devices),
        "inspection_count": len(inspections),
        "inspection_done": sum(1 for i in inspections if i["status"] == "done"),
        "inspected_device_times": len(results),
        "unreachable_count": unreachable,
        "anomaly_count": anomaly_total,
        "crit_count": crit,
        "warn_count": warn,
        "anomaly_by_category": by_category.most_common(),
        "anomaly_top_devices": by_device.most_common(5),
        "device_count": len(devices),
        "online_count": status_counts.get("online", 0),
        "offline_count": status_counts.get("offline", 0),
        "unknown_count": status_counts.get("unknown", 0),
        "offline_names": offline_names,
        "alert_count": len(alerts),
        "alert_crit": sum(1 for a in alerts if a["level"] == "crit"),
        "alert_warn": sum(1 for a in alerts if a["level"] == "warn"),
        "alert_by_category": Counter(
            a.get("category") or "其他" for a in alerts).most_common(),
        "alert_unread_total": unread_total,
        "deploy_count": len(deploy_jobs),
        "deploy_by_status": Counter(j["status"] for j in deploy_jobs).most_common(),
        "deploy_jobs": deploy_jobs,
        "compliance_runs": compliance,
        "compliance_latest_score": scores[-1] if scores else None,
        "compliance_avg_score": round(sum(scores) / len(scores), 1) if scores else None,
        "compliance_delta": round(scores[-1] - scores[0], 1) if len(scores) >= 2 else None,
        "backup_count": sum(backup_by_source.values()),
        "backup_by_source": sorted(backup_by_source.items()),
    }


_SOURCE_LABELS = {"manual": "手动", "schedule": "定时计划", "deploy": "变更前自动",
                  "approval_after": "审批执行后基线", "deploy_after": "下发后基线",
                  "rollback_after": "回滚后基线", "drift_auto": "漂移自动备份",
                  "drift_baseline": "漂移基线", "compliance_after": "合规拉取基线",
                  "console_wizard_after": "开局后基线", "demo": "演示预置"}
_DEPLOY_STATUS_LABELS = {
    "draft": "草稿", "running": "执行中", "done": "成功",
    "partial": "部分成功", "failed": "失败", "rolled_back": "已回滚",
}
_APPROVAL_STATUS_LABELS = {
    "pending": "待审批", "approved": "已批准", "executed": "已执行",
    "failed": "执行失败", "rejected": "已拒绝", "expired": "已过期",
}
_KB_STATUS_LABELS = {"draft": "草稿", "published": "已入库",
                     "ignored": "已忽略"}
_KB_SOURCE_LABELS = {"inspection_draft": "巡检草稿", "chat_note": "对话笔记",
                     "manual": "手工新建"}
_DRIFT_SUPPRESSED_LABELS = {"dedup_24h": "24 小时去重抑制",
                            "platform_change": "平台内变更解释"}


def _change_count(data: dict) -> int:
    """变更数口径：审批提案 + 配置下发（环比与概览共用）。"""
    return data.get("approval_proposals", 0) + data.get("deploy_count", 0)


def _comparison_rows(data: dict, prev: dict | None) -> list:
    """本期 vs 上期环比行：(指标, 本期, 上期文本, 变化文本)。

    上期全指标为 0 视为上期无数据（平台可能未启用），如实标注；
    单指标上期为 0 不编造百分比。
    """
    metrics = [
        ("巡检次数", data["inspection_count"],
         prev["inspection_count"] if prev else 0),
        ("巡检异常", data["anomaly_count"],
         prev["anomaly_count"] if prev else 0),
        ("告警", data["alert_count"], prev["alert_count"] if prev else 0),
        ("变更（审批提案+配置下发）", _change_count(data),
         _change_count(prev) if prev else 0),
        ("配置漂移（真实）", data.get("drift_real", 0),
         prev.get("drift_real", 0) if prev else 0),
        ("拓扑变化", data.get("topology_count", 0),
         prev.get("topology_count", 0) if prev else 0),
        ("知识入库", data.get("kb_published", 0),
         prev.get("kb_published", 0) if prev else 0),
    ]
    prev_has_data = prev is not None and any(v for _, _, v in metrics)
    rows = []
    for label, current, previous in metrics:
        if not prev_has_data:
            rows.append((label, current, "上期无数据", "—"))
        elif previous == 0:
            rows.append((label, current, "0",
                         f"+{current}（上期为 0，不算百分比）"
                         if current else "持平"))
        else:
            delta = current - previous
            pct = delta / previous * 100
            sign = "+" if delta > 0 else ""
            rows.append((label, current, str(previous),
                         f"{sign}{delta}（{sign}{pct:.0f}%）"
                         if delta else "持平（0%）"))
    return rows


def _render_md(kind_label: str, period_start: str, period_end: str,
               username: str, data: dict, prev: dict | None = None,
               trends: dict | None = None, prev_label: str = "") -> str:
    lines = [
        f"# 网络运维{kind_label}",
        "",
        f"- 统计周期：{period_start} 至 {period_end}",
        f"- 生成时间：{db.now_iso()}",
        f"- 生成人：{username or '系统'}",
        "",
        "## 概览",
        "",
        "| 指标 | 数值 |",
        "| --- | --- |",
        f"| 纳管设备 | {data['device_count']} 台（在线 {data['online_count']} / "
        f"离线 {data['offline_count']} / 未知 {data['unknown_count']}） |",
        f"| 巡检次数 | {data['inspection_count']} 次（完成 {data['inspection_done']} 次，"
        f"累计检查设备 {data['inspected_device_times']} 台次） |",
        f"| 巡检异常 | {data['anomaly_count']} 条（严重 {data['crit_count']} / "
        f"警告 {data['warn_count']}） |",
        f"| 设备不可达 | {data['unreachable_count']} 台次 |",
        f"| 告警 | {data['alert_count']} 条（严重 {data['alert_crit']} / "
        f"警告 {data['alert_warn']}），当前未读 {data['alert_unread_total']} 条 |",
        f"| 配置变更 | {data['deploy_count']} 次 |",
        f"| 审批变更 | 提案 {data.get('approval_proposals', 0)} 单"
        f"（批准 {data.get('approval_approved', 0)} / "
        f"执行成功 {data.get('approval_executed', 0)} / "
        f"失败 {data.get('approval_failed', 0)} / "
        f"回退提案 {data.get('rollback_proposals', 0)}），"
        f"当前待审批 {data.get('approval_pending_now', 0)} 单 |",
        f"| 配置漂移 | 真实漂移 {data.get('drift_real', 0)} 次"
        f"（事件共 {data.get('drift_count', 0)} 条） |",
        f"| 拓扑变化 | {data.get('topology_count', 0)} 次 |",
        f"| 基线偏离 | {data.get('baseline_device_count', 0)} 台设备"
        f"（{data.get('baseline_anomaly_count', 0)} 条） |",
        f"| 知识库 | 新建 {data.get('kb_created', 0)} 条，"
        f"入库 {data.get('kb_published', 0)} 条，"
        f"当前待处理草稿 {data.get('kb_draft_now', 0)} 条 |",
        f"| 配置备份 | {data['backup_count']} 份 |",
    ]
    if data["compliance_latest_score"] is not None:
        lines.append(
            f"| 合规得分 | 最新 {data['compliance_latest_score']:.1f} 分"
            f"（周期平均 {data['compliance_avg_score']:.1f} 分） |")
    else:
        lines.append("| 合规得分 | 周期内无合规检查记录 |")

    lines += ["", "## 本期 vs 上期环比", ""]
    if prev_label:
        lines.append(f"上期为紧邻本期之前的等长周期（{prev_label}）。")
        lines.append("")
    lines += ["| 指标 | 本期 | 上期 | 变化 |", "| --- | --- | --- | --- |"]
    lines += [f"| {label} | {current} | {previous} | {change} |"
              for label, current, previous, change
              in _comparison_rows(data, prev)]
    if prev is None or not any(
            prev.get(k) for k in ("inspection_count", "anomaly_count",
                                  "alert_count", "deploy_count",
                                  "approval_proposals")):
        lines += ["", "上期无数据（平台可能尚未启用或该周期无记录），"
                      "环比不编造百分比。"]

    lines += ["", "## 巡检与异常", ""]
    if data["inspection_count"] == 0:
        lines.append("周期内无巡检记录。建议在「巡检中心」开启定时巡检，避免设备异常长期无人发现。")
    elif data["anomaly_count"] == 0:
        lines.append(f"周期内共巡检 {data['inspection_count']} 次，未发现异常，设备整体健康。")
    else:
        lines += ["异常按类别分布：", "", "| 类别 | 条数 |", "| --- | --- |"]
        lines += [f"| {_md_cell(cat)} | {n} |" for cat, n in data["anomaly_by_category"]]
        if data["anomaly_top_devices"]:
            lines += ["", "异常最多的设备：", "", "| 设备 | 异常条数 |", "| --- | --- |"]
            lines += [f"| {_md_cell(name)} | {n} |"
                      for name, n in data["anomaly_top_devices"]]
    if data["unreachable_count"]:
        lines += ["", f"周期内有 {data['unreachable_count']} 台次巡检不可达，"
                      "请核查设备供电、链路与 SSH 账号。"]

    lines += ["", "## 设备在线情况", ""]
    if data["offline_names"]:
        lines.append(f"当前离线设备 {len(data['offline_names'])} 台：")
        lines += [f"- {_md_cell(name)}" for name in data["offline_names"]]
    else:
        lines.append(f"当前无离线设备（在线 {data['online_count']} 台、"
                     f"状态未知 {data['unknown_count']} 台）。")

    lines += ["", "## 告警", ""]
    if data["alert_count"] == 0:
        lines.append("周期内无新告警。")
    else:
        lines.append(f"周期内共产生告警 {data['alert_count']} 条"
                     f"（严重 {data['alert_crit']} / 警告 {data['alert_warn']}），"
                     f"当前未读 {data['alert_unread_total']} 条。")
        lines += ["", "| 类别 | 条数 |", "| --- | --- |"]
        lines += [f"| {_md_cell(cat)} | {n} |" for cat, n in data["alert_by_category"]]
    if trends:
        segment = trends.get("week" if kind_label == "周报" else "month") or {}
        daily = trends.get("daily_series") or []
        peak = max(daily, key=lambda d: d.get("count", 0), default=None)
        lines += ["", f"告警趋势（数据层 /api/alerts/trends，"
                      f"近 {segment.get('days', '')} 天共 "
                      f"{segment.get('total', 0)} 条"
                      + (f"，峰值日 {peak['date']} 共 {peak['count']} 条"
                         if peak and peak.get("count") else "") + "）："]
        offenders = trends.get("repeat_offenders") or []
        if offenders:
            lines += ["", "重复高发点名："]
            lines += [f"- {_md_cell(o.get('note') or '')}" for o in offenders]
        else:
            lines += ["", "无重复高发告警（类别近 7 天 <5 条且近 30 天 "
                          "<10 条，同设备同类别近 7 天 <3 条）。"]

    lines += ["", "## 变更统计", ""]
    source_txt = "、".join(
        f"{'Agent 提案' if src == 'agent' else '手动提案'} {n} 单"
        for src, n in data.get("approval_by_source", []))
    lines.append(
        f"审批变更：提案 {data.get('approval_proposals', 0)} 单"
        + (f"（{source_txt}）" if source_txt else "")
        + f"，批准 {data.get('approval_approved', 0)} 单，"
        f"执行成功 {data.get('approval_executed', 0)} 单，"
        f"执行失败 {data.get('approval_failed', 0)} 单，"
        f"拒绝 {data.get('approval_rejected', 0)} 单，"
        f"过期 {data.get('approval_expired', 0)} 单，"
        f"回退提案 {data.get('rollback_proposals', 0)} 单，"
        f"带变更窗口提案 {data.get('window_proposals', 0)} 单；"
        f"当前待审批 {data.get('approval_pending_now', 0)} 单"
        f"（其中窗口挂单 {data.get('window_pending_now', 0)} 单）。")
    if data.get("approval_recent"):
        lines += ["", "| 时间 | 单号 | 设备 | 命令 | 来源 | 状态 |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for row in data["approval_recent"]:
            lines.append(
                f"| {row['created_at']} | #{row['id']} | "
                f"{_md_cell(row.get('device_name') or '')} | "
                f"{_md_cell(str(row.get('command') or '')[:60])} | "
                f"{'Agent' if row.get('source') == 'agent' else '手动'} | "
                f"{_APPROVAL_STATUS_LABELS.get(row['status'], row['status'])} |")
    lines.append("")
    if data["deploy_count"] == 0:
        lines.append("周期内无配置变更下发记录。")
    else:
        status_txt = "、".join(
            f"{_DEPLOY_STATUS_LABELS.get(s, s)} {n} 次"
            for s, n in data["deploy_by_status"])
        lines.append(f"周期内共下发配置变更 {data['deploy_count']} 次（{status_txt}）：")
        lines += ["", "| 时间 | 变更标题 | 状态 | 操作人 |", "| --- | --- | --- | --- |"]
        for job in data["deploy_jobs"]:
            lines.append(
                f"| {job['created_at']} | {_md_cell(job['title'])} | "
                f"{_DEPLOY_STATUS_LABELS.get(job['status'], job['status'])} | "
                f"{_md_cell(job.get('created_by') or '')} |")

    lines += ["", "## 配置漂移", ""]
    if data.get("drift_count", 0) == 0:
        lines.append("周期内无配置漂移事件（平台外变更未检出，"
                     "或尚未建立漂移基线）。")
    else:
        suppressed_txt = "、".join(
            f"{_DRIFT_SUPPRESSED_LABELS.get(k, k)} {n} 条"
            for k, n in data.get("drift_suppressed", []))
        lines.append(
            f"周期内漂移事件 {data['drift_count']} 条，其中真实漂移"
            f"（平台外变更）{data['drift_real']} 条"
            + (f"，{suppressed_txt}" if suppressed_txt else "") + "。")
        if data.get("drift_top_devices"):
            lines += ["", "真实漂移最多的设备：", "",
                      "| 设备 | 次数 |", "| --- | --- |"]
            lines += [f"| {_md_cell(name)} | {n} |"
                      for name, n in data["drift_top_devices"]]
        if data.get("drift_recent"):
            lines += ["", "| 检出时间 | 设备 | 新增行 | 删除行 | 口径 |",
                      "| --- | --- | --- | --- | --- |"]
            for event in data["drift_recent"]:
                lines.append(
                    f"| {event['detected_at']} | "
                    f"{_md_cell(event.get('device_name') or '')} | "
                    f"{event.get('added_count') or 0} | "
                    f"{event.get('removed_count') or 0} | "
                    f"{_DRIFT_SUPPRESSED_LABELS.get(event.get('suppressed'), '真实漂移') if event.get('suppressed') else '真实漂移'} |")

    lines += ["", "## 拓扑变化", ""]
    if data.get("topology_count", 0) == 0:
        lines.append("周期内无拓扑变化事件（新邻居/链路消失/邻居端口变化）。")
    else:
        lines.append(f"周期内拓扑变化 {data['topology_count']} 次：")
        lines += ["", "| 事件 | 次数 |", "| --- | --- |"]
        lines += [f"| {_md_cell(title)} | {n} |"
                  for title, n in data.get("topology_by_title", [])]
        if data.get("topology_recent"):
            lines += ["", "最近事件："]
            lines += [f"- {t['ts']} {_md_cell(t.get('device_name') or '')}"
                      f"：{_md_cell(t['title'])}"
                      for t in data["topology_recent"]]

    lines += ["", "## 基线偏离设备清单", ""]
    if not data.get("baseline_devices"):
        lines.append("周期内无基线偏离（样本不足时不判定，"
                     "静态阈值异常见巡检章节）。")
    else:
        lines += ["| 设备 | 偏离条数 | 类别 | 最近时间 | 最近现象 |",
                  "| --- | --- | --- | --- | --- |"]
        for entry in data["baseline_devices"]:
            cats = "、".join(f"{c} {n}" for c, n in entry["categories"])
            lines.append(
                f"| {_md_cell(entry['device_name'])} | {entry['count']} | "
                f"{_md_cell(cats)} | {entry['latest_at']} | "
                f"{_md_cell(str(entry['latest_message'])[:80])} |")

    lines += ["", "## 知识库新增", ""]
    status_txt = "、".join(
        f"{_KB_STATUS_LABELS.get(k, k)} {n} 条"
        for k, n in data.get("kb_created_by_status", []))
    source_txt = "、".join(
        f"{_KB_SOURCE_LABELS.get(k, k)} {n} 条"
        for k, n in data.get("kb_created_by_source", []))
    lines.append(
        f"周期内新建知识条目 {data.get('kb_created', 0)} 条"
        + (f"（按当前状态：{status_txt}；按来源：{source_txt}）"
           if status_txt else "")
        + f"；周期内入库 {data.get('kb_published', 0)} 条"
        f"（含此前草稿本期入库）；当前待处理草稿 "
        f"{data.get('kb_draft_now', 0)} 条。")
    if data.get("kb_recent_titles"):
        lines += ["", "| 创建时间 | 标题 | 来源 | 状态 |",
                  "| --- | --- | --- | --- |"]
        for row in data["kb_recent_titles"]:
            lines.append(
                f"| {row['created_at']} | {_md_cell(row.get('title') or '')} | "
                f"{_KB_SOURCE_LABELS.get(row['source'], row['source'])} | "
                f"{_KB_STATUS_LABELS.get(row['status'], row['status'])} |")

    lines += ["", "## 合规得分趋势", ""]
    if not data["compliance_runs"]:
        lines.append("周期内无合规检查记录。建议定期运行合规检查（禁用 Telnet、启用 SSH 等基线）。")
    else:
        lines += ["| 检查时间 | 得分 |", "| --- | --- |"]
        lines += [f"| {r['started_at']} | {float(r['score']):.1f} |"
                  for r in data["compliance_runs"]]
        if data["compliance_delta"] is not None:
            direction = "上升" if data["compliance_delta"] > 0 else (
                "下降" if data["compliance_delta"] < 0 else "持平")
            lines += ["", f"周期内合规得分{direction} {abs(data['compliance_delta']):.1f} 分"
                          f"（最新 {data['compliance_latest_score']:.1f} 分，"
                          f"平均 {data['compliance_avg_score']:.1f} 分）。"]

    lines += ["", "## 配置备份", ""]
    if data["backup_count"] == 0:
        lines.append("周期内无配置备份。建议开启定时备份，变更前务必留回滚点。")
    else:
        detail = "、".join(
            f"{_SOURCE_LABELS.get(src, src)} {n} 份"
            for src, n in data["backup_by_source"])
        lines.append(f"周期内共生成配置备份 {data['backup_count']} 份（{detail}）。")

    lines += ["", "## 建议", ""]
    advice = []
    if data["crit_count"] > 0:
        advice.append(f"优先处理 {data['crit_count']} 条严重异常，避免演变为故障中断。")
    if data["offline_names"]:
        advice.append(f"核查离线设备（{'、'.join(data['offline_names'][:5])}）的供电与链路。")
    if data["alert_unread_total"] > 0:
        advice.append(f"告警中心有 {data['alert_unread_total']} 条未读告警，请及时确认处理。")
    if data["inspection_count"] == 0:
        advice.append("开启定时巡检（如每日一次），让异常在巡检中自动暴露。")
    if not data["compliance_runs"]:
        advice.append("运行一次合规检查，摸清 Telnet/SNMP 弱口令等基线风险。")
    elif data["compliance_latest_score"] is not None and data["compliance_latest_score"] < 80:
        advice.append(f"合规得分仅 {data['compliance_latest_score']:.1f} 分，"
                      "请按合规结果逐项整改高危项。")
    if data["backup_count"] == 0:
        advice.append("开启定时配置备份，保证变更可回滚、故障可恢复。")
    if data.get("drift_real", 0) > 0:
        advice.append(f"周期内 {data['drift_real']} 次真实配置漂移"
                      "（平台外变更），请核对漂移事件确认均为本人操作。")
    if data.get("baseline_devices"):
        names = "、".join(e["device_name"]
                          for e in data["baseline_devices"][:3])
        advice.append(f"基线偏离设备（{names}）留意渐进劣化，"
                      "结合工作台近 7 天趋势判断。")
    if data.get("kb_draft_now", 0) > 0:
        advice.append(f"知识库有 {data['kb_draft_now']} 条待处理草稿，"
                      "补处置方法入库后下次同特征异常可自动引用。")
    if data.get("approval_failed", 0) > 0:
        advice.append(f"周期内 {data['approval_failed']} 单审批执行失败，"
                      "请核对回退提案是否已处理。")
    if not advice:
        advice.append("本周期运行平稳，保持现有巡检与备份节奏即可。")
    lines += [f"- {item}" for item in advice]
    lines.append("")
    return "\n".join(lines)


def generate_report(kind: str, username: str) -> dict:
    """生成周报/月报并落库，返回 {report_id, kind, period_start, period_end, summary}。

    kind 非法抛 ValueError。weekly=最近 7 天，monthly=最近 30 天。
    """
    if kind not in _KINDS:
        raise ValueError(f"未知报表类型：{kind}（可选：weekly 周报 / monthly 月报）")
    label, days = _KINDS[kind]
    end_dt = datetime.now()
    period_end = _fmt_dt(end_dt)
    period_start = _fmt_dt(end_dt - timedelta(days=days))
    data = _collect(period_start, period_end)
    prev_end_dt = end_dt - timedelta(days=days)
    prev_start = _fmt_dt(prev_end_dt - timedelta(days=days))
    prev_end = _fmt_dt(prev_end_dt)
    prev = _collect(prev_start, prev_end)
    try:
        from . import alerts
        trends = alerts.alert_trends(now=end_dt)
    except Exception:  # noqa: BLE001 - 趋势数据层失败不阻断报表
        trends = None
    content_md = _render_md(label, period_start, period_end, username, data,
                            prev=prev, trends=trends,
                            prev_label=f"{prev_start} 至 {prev_end}")
    summary = {
        "kind": kind,
        "label": label,
        "device_count": data["device_count"],
        "online_count": data["online_count"],
        "offline_count": data["offline_count"],
        "inspection_count": data["inspection_count"],
        "anomaly_count": data["anomaly_count"],
        "crit_count": data["crit_count"],
        "warn_count": data["warn_count"],
        "unreachable_count": data["unreachable_count"],
        "alert_count": data["alert_count"],
        "alert_crit": data["alert_crit"],
        "alert_unread_total": data["alert_unread_total"],
        "deploy_count": data["deploy_count"],
        "compliance_latest_score": data["compliance_latest_score"],
        "compliance_avg_score": data["compliance_avg_score"],
        "backup_count": data["backup_count"],
        "approval_proposals": data.get("approval_proposals", 0),
        "approval_approved": data.get("approval_approved", 0),
        "approval_executed": data.get("approval_executed", 0),
        "approval_failed": data.get("approval_failed", 0),
        "rollback_proposals": data.get("rollback_proposals", 0),
        "change_count": _change_count(data),
        "drift_real": data.get("drift_real", 0),
        "drift_count": data.get("drift_count", 0),
        "topology_count": data.get("topology_count", 0),
        "baseline_device_count": data.get("baseline_device_count", 0),
        "kb_created": data.get("kb_created", 0),
        "kb_published": data.get("kb_published", 0),
        "kb_draft_now": data.get("kb_draft_now", 0),
        "prev": {
            "period_start": prev_start, "period_end": prev_end,
            "inspection_count": prev["inspection_count"],
            "anomaly_count": prev["anomaly_count"],
            "alert_count": prev["alert_count"],
            "change_count": _change_count(prev),
        },
    }
    report_id = db.execute(
        "INSERT INTO reports(kind, period_start, period_end, created_at, content_md,"
        " summary_json) VALUES (?, ?, ?, ?, ?, ?)",
        (kind, period_start, period_end, db.now_iso(), content_md, db.dumps(summary)),
    )
    db.audit(username, "生成报表",
             f"{label}（{period_start} 至 {period_end}）：巡检 {data['inspection_count']} 次，"
             f"异常 {data['anomaly_count']} 条，告警 {data['alert_count']} 条")
    return {"report_id": report_id, "kind": kind, "period_start": period_start,
            "period_end": period_end, "summary": summary}


def list_reports() -> list[dict]:
    """报表列表（新生成在前，不含正文）。"""
    rows = db.query(
        "SELECT id, kind, period_start, period_end, created_at, summary_json"
        " FROM reports ORDER BY id DESC"
    )
    return [{
        "id": r["id"], "kind": r["kind"],
        "label": _KINDS.get(r["kind"], (r["kind"],))[0],
        "period_start": r["period_start"], "period_end": r["period_end"],
        "created_at": r["created_at"], "summary": db.loads(r["summary_json"], {}),
    } for r in rows]


def get_report(report_id: int) -> dict | None:
    """报表详情（含 Markdown 正文），不存在返回 None。"""
    row = db.query_one("SELECT * FROM reports WHERE id=?", (report_id,))
    if row is None:
        return None
    return {
        "id": row["id"], "kind": row["kind"],
        "label": _KINDS.get(row["kind"], (row["kind"],))[0],
        "period_start": row["period_start"], "period_end": row["period_end"],
        "created_at": row["created_at"], "content_md": row["content_md"],
        "summary": db.loads(row["summary_json"], {}),
    }


# ---------------------------------------------------------------- Markdown 转 HTML

def _inline_md(escaped: str) -> str:
    """行内格式：先转义再套标签，避免正文中的 HTML 被执行。"""
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return escaped


def _md_to_html(md: str) -> str:
    """把本模块生成的 Markdown（标题/表格/列表/段落）简单转 HTML，全程转义。"""
    out = []
    lines = md.splitlines()
    i = 0
    in_list = False

    def close_list():
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    while i < len(lines):
        line = lines[i].rstrip()
        stripped = line.strip()
        if not stripped:
            close_list()
            i += 1
            continue
        heading = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if heading:
            close_list()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline_md(html.escape(heading.group(2)))}</h{level}>")
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and \
                re.match(r"^\|[\s:|-]+\|$", lines[i + 1].strip()):
            close_list()
            header = [c.strip() for c in stripped.strip("|").split("|")]
            out.append("<table><thead><tr>" + "".join(
                f"<th>{_inline_md(html.escape(c))}</th>" for c in header) + "</tr></thead><tbody>")
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip().replace("\\|", "|")
                         for c in lines[i].strip().strip("|").split("|")]
                out.append("<tr>" + "".join(
                    f"<td>{_inline_md(html.escape(c))}</td>" for c in cells) + "</tr>")
                i += 1
            out.append("</tbody></table>")
            continue
        if stripped.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_inline_md(html.escape(stripped[2:]))}</li>")
            i += 1
            continue
        close_list()
        out.append(f"<p>{_inline_md(html.escape(stripped))}</p>")
        i += 1
    close_list()
    return "\n".join(out)


def export_report(report_id: int, fmt: str) -> str:
    """导出报表文本：fmt='md' 返回 Markdown，fmt='html' 返回完整 HTML 文档。

    报表不存在或 fmt 非法抛 ValueError。
    """
    if fmt not in ("md", "html"):
        raise ValueError(f"未知导出格式：{fmt}（可选：md / html）")
    report = get_report(report_id)
    if report is None:
        raise ValueError(f"报表不存在：id={report_id}")
    if fmt == "md":
        return report["content_md"]
    title = html.escape(f"网络运维{report['label']}（{report['period_start']} 至 "
                        f"{report['period_end']}）")
    body = _md_to_html(report["content_md"])
    return (
        "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{title}</title>\n"
        "<style>body{font-family:system-ui,'Microsoft YaHei',sans-serif;"
        "max-width:860px;margin:24px auto;padding:0 16px;line-height:1.7;color:#1f2937}"
        "table{border-collapse:collapse;margin:12px 0}"
        "th,td{border:1px solid #d1d5db;padding:6px 12px;text-align:left}"
        "th{background:#f3f4f6}code{background:#f3f4f6;padding:1px 5px;border-radius:4px}"
        "</style>\n</head>\n<body>\n"
        f"{body}\n</body>\n</html>\n"
    )
