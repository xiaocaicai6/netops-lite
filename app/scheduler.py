"""定时调度：daily/weekly/interval 三种计划的下次运行计算与后台执行。

v1.9：调度线程每轮顺带检查拓扑定时刷新到期（独立线程执行，
见 app/topology.maybe_scheduled_refresh）与每日数据清理。

计划 kind：inspection（巡检）/ backup（配置备份）/
report_weekly / report_monthly（周报/月报，延迟导入 app.reports）。
无人登录（get_fernet_key() 返回 None）时计划跳过执行并记录原因，
因为设备凭证只能用登录会话里的密钥解密。
所有时间均为本地时间字符串 'YYYY-MM-DD HH:MM:SS'。
"""
import threading
from datetime import datetime, timedelta

from . import db

SKIP_NO_KEY = "跳过：管理员未登录，无法解密设备凭证"
POLL_INTERVAL_SEC = 30

_running_ids: set[int] = set()
_running_lock = threading.Lock()
_thread: threading.Thread | None = None
_stop_event = threading.Event()
# v2.0 健康自检（5.2）：调度线程心跳与启动时刻
_started_at: str = ""
_last_heartbeat: str = ""


def heartbeat_status() -> dict:
    """调度器心跳状态（健康自检用）：线程存活/启动/最近一轮时刻。"""
    return {
        "alive": bool(_thread is not None and _thread.is_alive()),
        "started_at": _started_at,
        "last_heartbeat": _last_heartbeat,
        "poll_interval_sec": POLL_INTERVAL_SEC,
        "running_schedules": sorted(_running_ids),
    }


def _parse_from_dt(from_dt) -> datetime:
    if from_dt is None:
        return datetime.now()
    if isinstance(from_dt, datetime):
        return from_dt
    if isinstance(from_dt, str):
        try:
            return datetime.strptime(from_dt.strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return datetime.fromisoformat(from_dt.strip())
    raise ValueError(f"无法解析基准时间：{from_dt!r}")


def _parse_time_of_day(value) -> tuple[int, int, int]:
    text = str(value or "08:00").strip()
    parts = text.split(":")
    try:
        hour = int(parts[0])
        minute = int(parts[1]) if len(parts) > 1 else 0
        second = int(parts[2]) if len(parts) > 2 else 0
    except (ValueError, IndexError):
        raise ValueError(f"计划时间格式不正确：{text}（应为 HH:MM）") from None
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        raise ValueError(f"计划时间超出范围：{text}")
    return hour, minute, second


def compute_next_run(schedule: dict, from_dt=None) -> str:
    """计算下次运行时间（严格晚于 from_dt），返回 'YYYY-MM-DD HH:MM:SS'。

    schedule 字段：schedule_type（daily|weekly|interval）、time_of_day（HH:MM）、
    weekday（1=周一...7=周日）、interval_hours（可为小数）。
    配置非法抛 ValueError（中文）。
    """
    schedule = schedule or {}
    base = _parse_from_dt(from_dt)
    schedule_type = str(schedule.get("schedule_type") or "daily").strip()
    if schedule_type == "interval":
        try:
            hours = float(schedule.get("interval_hours") or 0)
        except (TypeError, ValueError):
            raise ValueError(
                f"间隔小时数不正确：{schedule.get('interval_hours')}") from None
        if hours <= 0:
            raise ValueError("间隔计划的 interval_hours 必须大于 0")
        nxt = base + timedelta(hours=hours)
        return nxt.strftime("%Y-%m-%d %H:%M:%S")
    hour, minute, second = _parse_time_of_day(schedule.get("time_of_day"))
    if schedule_type == "daily":
        candidate = base.replace(hour=hour, minute=minute, second=second, microsecond=0)
        if candidate <= base:
            candidate += timedelta(days=1)
        return candidate.strftime("%Y-%m-%d %H:%M:%S")
    if schedule_type == "weekly":
        try:
            weekday = int(schedule.get("weekday") or 1)
        except (TypeError, ValueError):
            raise ValueError(f"星期不正确：{schedule.get('weekday')}（1=周一...7=周日）") from None
        if not 1 <= weekday <= 7:
            raise ValueError(f"星期超出范围：{weekday}（1=周一...7=周日）")
        offset = (weekday - base.isoweekday()) % 7
        candidate = (base + timedelta(days=offset)).replace(
            hour=hour, minute=minute, second=second, microsecond=0)
        if candidate <= base:
            candidate += timedelta(days=7)
        return candidate.strftime("%Y-%m-%d %H:%M:%S")
    raise ValueError(f"不支持的计划类型：{schedule_type}（可选 daily/weekly/interval）")


def _device_ids(schedule: dict):
    ids = db.loads(schedule.get("device_ids_json") or "[]", [])
    if not isinstance(ids, list):
        return None
    ids = [i for i in ids if isinstance(i, int) or str(i).isdigit()]
    return [int(i) for i in ids] or None


def _execute_schedule(schedule: dict, fernet_key, username: str):
    """真正执行一条计划，返回 (ok, message, detail)。不更新 schedules 表。"""
    kind = str(schedule.get("kind") or "inspection")
    if fernet_key is None:
        return False, SKIP_NO_KEY, {}
    device_ids = _device_ids(schedule)
    if kind == "inspection":
        from . import inspection

        detail = inspection.run_inspection(
            device_ids, fernet_key, username,
            template_id=schedule.get("template_id") or None, trigger="schedule")
        s = detail.get("summary", {})
        return True, (f"巡检完成（#{detail.get('inspection_id')}）："
                      f"{s.get('device_count', 0)} 台设备，异常 {s.get('anomaly_count', 0)} 条"
                      f"（严重 {s.get('crit_count', 0)} / 警告 {s.get('warn_count', 0)}）"), detail
    if kind == "cluster_inspection":
        # v3.0 集群巡检计划：device_ids_json 复用为集群 id 列表，空=全部集群
        from . import cluster_ops, db as _db

        cluster_ids = device_ids or [r["id"] for r in
                                     _db.query("SELECT id FROM clusters")]
        results, anomaly_total = [], 0
        for cluster_id in cluster_ids:
            try:
                detail = cluster_ops.cluster_inspection(
                    cluster_id, fernet_key=fernet_key, username=username)
                anomaly_total += len(detail.get("anomalies") or [])
                results.append({"cluster_id": cluster_id, "ok": True,
                                "anomalies": len(detail.get("anomalies")
                                                 or [])})
            except Exception as e:  # noqa: BLE001
                results.append({"cluster_id": cluster_id, "ok": False,
                                "error": str(e)[:200]})
        ok = all(r["ok"] for r in results)
        return ok, (f"集群巡检完成：{len(results)} 个集群，"
                    f"异常 {anomaly_total} 条"), {"clusters": results}
    if kind == "backup":
        from . import inspection

        detail = inspection.backup_devices(
            device_ids, fernet_key, username, source="schedule")
        ok = detail.get("failed", 0) == 0
        return ok, (f"配置备份完成：成功 {detail.get('ok', 0)} 台，"
                    f"失败 {detail.get('failed', 0)} 台"), detail
    if kind in ("report_weekly", "report_monthly"):
        from . import reports  # 延迟导入，避免与报表模块循环依赖

        report_kind = "weekly" if kind == "report_weekly" else "monthly"
        detail = reports.generate_report(report_kind, username)
        label = "周报" if report_kind == "weekly" else "月报"
        return True, f"{label}已生成（#{detail.get('report_id')}）", detail
    return False, f"不支持的计划种类：{kind}", {}


def _claim(schedule_id: int) -> bool:
    with _running_lock:
        if schedule_id in _running_ids:
            return False
        _running_ids.add(schedule_id)
        return True


def _release(schedule_id: int) -> None:
    with _running_lock:
        _running_ids.discard(schedule_id)


def _finish(schedule: dict, ok: bool, message: str, username: str,
            next_run_at: str | None = None) -> None:
    """回写 last_run_at/last_result/next_run_at 并记审计。"""
    if next_run_at is None:
        try:
            next_run_at = compute_next_run(schedule, from_dt=datetime.now())
        except ValueError as e:
            # 配置非法时 1 小时后重试，避免每 30 秒刷屏
            next_run_at = (datetime.now() + timedelta(hours=1)).strftime(
                "%Y-%m-%d %H:%M:%S")
            message = f"{message}（下次运行时间计算失败：{e}）"
    db.execute(
        "UPDATE schedules SET last_run_at=?, last_result=?, next_run_at=? WHERE id=?",
        (db.now_iso(), message, next_run_at, schedule["id"]),
    )
    db.audit(username, "定时计划",
             f"计划「{schedule.get('name', '')}」(#{schedule['id']})：{message}")


def run_schedule_now(schedule_id, fernet_key, username: str) -> dict:
    """手动触发一条计划，返回 {ok, message, detail}。

    计划不存在/正在执行/无人登录时 ok=False 并在 message 说明；
    无论成败都回写 last_run_at/last_result/next_run_at。
    """
    schedule = db.query_one("SELECT * FROM schedules WHERE id=?", (schedule_id,))
    if not schedule:
        return {"ok": False, "message": f"计划不存在：#{schedule_id}", "detail": {}}
    if not _claim(schedule["id"]):
        return {"ok": False, "message": "计划正在执行中，请勿重复触发", "detail": {}}
    try:
        try:
            ok, message, detail = _execute_schedule(schedule, fernet_key, username)
        except Exception as e:  # noqa: BLE001 - 执行失败记录原因，不抛给路由
            ok, message, detail = False, f"执行失败：{e}", {}
        _finish(schedule, ok, message, username)
        return {"ok": ok, "message": message, "detail": detail}
    finally:
        _release(schedule["id"])


def check_due_schedules(get_fernet_key) -> int:
    """检查并执行所有到期计划，返回本轮实际执行的计划数。

    - next_run_at 为空：只补算下次时间，不立即执行；
    - 到期：先把 next_run_at 推进到下个周期再执行（防重复执行），
      执行中同一计划不会被并发触发；
    - 无人登录（key 为 None）：跳过并把原因记入 last_result。
    """
    now_text = db.now_iso()
    executed = 0
    for schedule in db.query("SELECT * FROM schedules WHERE enabled=1 ORDER BY id"):
        next_run_at = (schedule.get("next_run_at") or "").strip()
        if not next_run_at:
            try:
                db.execute("UPDATE schedules SET next_run_at=? WHERE id=?",
                           (compute_next_run(schedule), schedule["id"]))
            except ValueError as e:
                _finish(schedule, False, f"计划配置错误：{e}", "调度器")
            continue
        if next_run_at > now_text:
            continue
        if not _claim(schedule["id"]):
            continue  # 正在执行，防重复
        try:
            # 先推进 next_run_at 再执行：长任务跨多个轮询周期也不会重复触发
            try:
                upcoming = compute_next_run(schedule, from_dt=datetime.now())
            except ValueError:
                upcoming = (datetime.now() + timedelta(hours=1)).strftime(
                    "%Y-%m-%d %H:%M:%S")
            db.execute("UPDATE schedules SET next_run_at=? WHERE id=?",
                       (upcoming, schedule["id"]))
            try:
                fernet_key = get_fernet_key() if get_fernet_key else None
            except Exception:  # noqa: BLE001 - 取密钥失败按无人登录处理
                fernet_key = None
            try:
                ok, message, _detail = _execute_schedule(schedule, fernet_key, "调度器")
            except Exception as e:  # noqa: BLE001
                ok, message = False, f"执行失败：{e}"
            _finish(schedule, ok, message, "调度器", next_run_at=upcoming)
            executed += 1
        finally:
            _release(schedule["id"])
    return executed


def start_scheduler(get_fernet_key) -> None:
    """启动后台调度线程（每 30 秒检查到期计划）。重复调用无副作用。

    get_fernet_key() 返回当前登录会话的 Fernet 密钥（bytes）或 None
    （无人登录，此时到期计划跳过并记录原因）。
    """
    global _thread, _started_at
    if _thread is not None and _thread.is_alive():
        return
    _stop_event.clear()
    _started_at = db.now_iso()

    def _loop():
        global _last_heartbeat
        while not _stop_event.is_set():
            _last_heartbeat = db.now_iso()
            try:
                check_due_schedules(get_fernet_key)
            except Exception:  # noqa: BLE001 - 单轮失败不让线程退出
                pass
            try:
                from . import topology
                topology.maybe_scheduled_refresh(get_fernet_key)
            except Exception:  # noqa: BLE001 - 拓扑刷新失败不影响计划调度
                pass
            # v2.0：变更窗口到点提醒（3.3）+ 每日数据快照（5.1）。
            # 快照不需要设备凭证密钥，无人登录也照常执行。
            try:
                from . import approvals
                try:
                    fernet_key = get_fernet_key() if get_fernet_key else None
                except Exception:  # noqa: BLE001
                    fernet_key = None
                approvals.check_window_reminders(fernet_key=fernet_key)
            except Exception:  # noqa: BLE001 - 提醒失败不影响计划调度
                pass
            try:
                from . import snapshots
                snapshots.maybe_daily_snapshot()
            except Exception:  # noqa: BLE001 - 快照失败已留痕，不拖垮调度
                pass
            _stop_event.wait(POLL_INTERVAL_SEC)

    _thread = threading.Thread(target=_loop, name="netops-scheduler", daemon=True)
    _thread.start()


def stop_scheduler() -> None:
    """停止后台调度线程（主要供测试/关机使用）。"""
    global _thread
    _stop_event.set()
    if _thread is not None:
        _thread.join(timeout=2)
        _thread = None
