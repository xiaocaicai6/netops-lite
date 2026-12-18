"""运维报表：周报（近 7 天）/ 月报（近 30 天）自动汇总。

数据全部来自本机 SQLite 真实记录：巡检与异常、设备在线状态、告警、
配置变更（deploy_jobs）、合规得分趋势、配置备份。生成 Markdown 落库，
可导出 md 或 html（自行把 Markdown 简单转 HTML 并转义，防 XSS）。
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


def _collect(period_start: str, period_end: str) -> dict:
    """汇总周期内各项统计，返回结构化数据（供 summary 与正文共用）。"""
    inspections = db.query(
        "SELECT id, status FROM inspections WHERE started_at>=? AND started_at<=?",
        (period_start, period_end),
    )
    results = db.query(
        "SELECT r.device_name, r.status, r.anomalies_json FROM inspection_results r"
        " JOIN inspections i ON i.id = r.inspection_id"
        " WHERE i.started_at>=? AND i.started_at<=?",
        (period_start, period_end),
    )
    anomaly_total = crit = warn = 0
    by_category = Counter()
    by_device = Counter()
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

    return {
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


_SOURCE_LABELS = {"manual": "手动", "schedule": "定时计划", "deploy": "变更前自动"}
_DEPLOY_STATUS_LABELS = {
    "draft": "草稿", "running": "执行中", "done": "成功",
    "partial": "部分成功", "failed": "失败", "rolled_back": "已回滚",
}


def _render_md(kind_label: str, period_start: str, period_end: str,
               username: str, data: dict) -> str:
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
        f"| 配置备份 | {data['backup_count']} 份 |",
    ]
    if data["compliance_latest_score"] is not None:
        lines.append(
            f"| 合规得分 | 最新 {data['compliance_latest_score']:.1f} 分"
            f"（周期平均 {data['compliance_avg_score']:.1f} 分） |")
    else:
        lines.append("| 合规得分 | 周期内无合规检查记录 |")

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

    lines += ["", "## 配置变更", ""]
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
    content_md = _render_md(label, period_start, period_end, username, data)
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
