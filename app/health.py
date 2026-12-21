"""健康自检（升级方案 5.2）：平台自己是否健康，一眼可见。

分项：数据库可写 / 磁盘剩余 / 调度器心跳 / 串口枚举 /
当前 LLM 通道配置完整性 / 最近数据快照。每项 ok|warn|error +
说明 + 异常处置指引一句话。不回任何凭证/Key/连接串：
LLM 只报提供方/模型名与「Key 已填/未填」，串口只报数量与端口名。
未登录口径（main 层）：只回基础存活 {status, version}，
详情需登录——探活脚本/NSSM 可判活，又不泄磁盘/串口/通道信息。
"""
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

from . import __version__, db

_DISK_WARN_GB = 5.0
_DISK_ERROR_GB = 1.0
_HEARTBEAT_STALE_SEC = 180
_SNAPSHOT_STALE_HOURS = 36


def _check(key, label, status, detail, advice=""):
    return {"key": key, "label": label, "status": status,
            "detail": detail, "advice": advice}


def _check_database() -> dict:
    try:
        conn = db.connect()
        try:
            conn.execute("SELECT COUNT(*) FROM settings").fetchone()
            # 真实写锁探测：BEGIN IMMEDIATE 拿写锁后回滚，不改任何数据
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE settings SET value=value WHERE 0")
            conn.rollback()
        finally:
            conn.close()
    except Exception as e:  # noqa: BLE001
        return _check("database", "数据库", "error",
                      f"SQLite 不可读/不可写：{e}",
                      "检查 data 目录权限与磁盘空间；必要时用最近快照恢复"
                      "（设置页「数据快照」）")
    size_mb = 0.0
    try:
        size_mb = Path(db.DB_PATH).stat().st_size / 1048576
    except OSError:
        pass
    return _check("database", "数据库", "ok",
                  f"SQLite 可读可写，库文件 {size_mb:.1f} MB")


def _check_disk() -> dict:
    try:
        usage = shutil.disk_usage(str(db.DATA_DIR))
    except OSError as e:
        return _check("disk", "磁盘剩余", "error", f"无法读取磁盘信息：{e}",
                      "检查 data 目录所在磁盘是否正常挂载")
    free_gb = usage.free / 1073741824
    total_gb = usage.total / 1073741824
    detail = f"data 所在磁盘剩余 {free_gb:.1f} GB / 共 {total_gb:.0f} GB"
    if free_gb < _DISK_ERROR_GB:
        return _check("disk", "磁盘剩余", "error", detail,
                      "立即清理磁盘：快照/配置备份/日志都在 data 目录，"
                      "空间不足会导致快照与巡检落库失败")
    if free_gb < _DISK_WARN_GB:
        return _check("disk", "磁盘剩余", "warn", detail,
                      "剩余空间偏低，建议清理旧快照或扩容，"
                      "避免每日快照失败")
    return _check("disk", "磁盘剩余", "ok", detail)


def _check_scheduler(now: datetime) -> dict:
    from . import scheduler
    status = scheduler.heartbeat_status()
    if not status["alive"]:
        return _check("scheduler", "调度器心跳", "warn",
                      "调度线程未运行（定时巡检/备份/拓扑刷新/窗口提醒/"
                      "每日快照不会执行）",
                      "重启平台后仍如此请看平台日志 system 类报错；"
                      "NSSM 服务模式下确认服务为运行状态")
    heartbeat = status.get("last_heartbeat") or ""
    age = None
    if heartbeat:
        try:
            age = (now - datetime.strptime(
                heartbeat, "%Y-%m-%d %H:%M:%S")).total_seconds()
        except ValueError:
            age = None
    if age is not None and age > _HEARTBEAT_STALE_SEC:
        return _check("scheduler", "调度器心跳", "error",
                      f"调度线程存活但心跳已停滞 {int(age)} 秒"
                      f"（最近 {heartbeat}）",
                      "可能有长任务卡住调度轮次，重启平台并看平台日志")
    return _check("scheduler", "调度器心跳", "ok",
                  f"运行中（{status.get('started_at') or '—'} 启动，"
                  f"每 {status['poll_interval_sec']} 秒一轮，"
                  f"最近心跳 {heartbeat or '—'}）")


def _check_serial() -> dict:
    try:
        from . import console_service
        result = console_service.list_ports()
    except Exception as e:  # noqa: BLE001
        return _check("serial", "串口枚举", "warn",
                      f"串口枚举异常：{e}",
                      "不用 Console 可忽略；要用请检查 pyserial 与"
                      "USB 转串口驱动")
    ports = result.get("ports") or []
    names = [str(p.get("device") or "") for p in ports if p.get("device")]
    if not result.get("available", True):
        return _check("serial", "串口枚举", "warn",
                      "串口层不可用（pyserial 未装或枚举失败）",
                      "不用 Console 可忽略；要用请 pip install pyserial "
                      "并装 USB 转串口驱动后重启")
    if not names:
        return _check("serial", "串口枚举", "warn",
                      "未枚举到串口（未插 USB 转串口线时属正常）",
                      "Console 设备要用时插线后到设备表单刷新枚举；"
                      "纯 SSH 使用可忽略")
    return _check("serial", "串口枚举", "ok",
                  f"枚举到 {len(names)} 个串口：{'、'.join(names[:8])}"
                  + ("…" if len(names) > 8 else ""))


def _check_llm() -> dict:
    try:
        from . import llm
        rows = llm.ensure_channels()
    except Exception as e:  # noqa: BLE001
        return _check("llm", "大模型通道", "warn",
                      f"通道配置读取失败：{e}",
                      "到设置页检查大模型通道配置；巡检/审批不受影响")
    current = next((r for r in rows if r.get("is_current")), None) \
        or (rows[0] if rows else None)
    if not current:
        return _check("llm", "大模型通道", "warn", "尚未配置大模型通道",
                      "到设置页新增通道（本地 Ollama 或云端 API）；"
                      "无 LLM 时巡检/审批/手动命令不受影响")
    provider = current.get("provider") or ""
    model = (current.get("model") or "").strip()
    has_url = bool((current.get("base_url") or "").strip())
    has_key = bool(current.get("api_key_enc"))
    missing = []
    if not model:
        missing.append("模型名未填")
    if not has_url:
        missing.append("BaseURL 未填")
    if provider != "ollama" and not has_key:
        missing.append("API Key 未填")
    detail = (f"当前通道「{current.get('name') or '未命名'}」"
              f"（{provider} / {model or '未填模型'}，"
              f"共 {len(rows)} 个通道）")
    if missing:
        return _check("llm", "大模型通道", "warn",
                      detail + "；" + "、".join(missing),
                      "到设置页补全当前通道配置并点「测试连接」；"
                      "对话助手暂不可用，其余功能不受影响")
    return _check("llm", "大模型通道", "ok",
                  detail + "，配置完整（未做在线连通性探测）")


def _check_snapshot(now: datetime) -> dict:
    from . import snapshots
    settings = db.get_settings()
    last_error = settings.get("snapshot_last_error") or ""
    latest = snapshots.latest_snapshot()
    if latest is None:
        return _check("snapshot", "数据快照", "warn",
                      "尚无数据快照" + (f"；最近失败：{last_error}"
                                        if last_error else ""),
                      "到设置页点「立即快照」先留一份；之后每日 "
                      f"{settings.get('snapshot_daily_time') or '03:30'} "
                      "自动快照（平台需在运行）")
    created = str(latest.get("created_at") or "")
    age_hours = None
    try:
        age_hours = (now - datetime.strptime(
            created, "%Y-%m-%d %H:%M:%S")).total_seconds() / 3600
    except ValueError:
        pass
    detail = (f"最近快照 {created}（{latest.get('reason_label') or ''}，"
              f"{latest['id']}）")
    if last_error:
        return _check("snapshot", "数据快照", "warn",
                      detail + f"；最近一次快照失败：{last_error}",
                      "检查磁盘空间与 data 目录权限后到设置页手动快照验证")
    if age_hours is not None and age_hours > _SNAPSHOT_STALE_HOURS:
        return _check("snapshot", "数据快照", "warn",
                      detail + f"，已 {age_hours:.0f} 小时未更新",
                      "确认每日快照开关开启且平台在 03:30 前后运行；"
                      "或到设置页立即快照")
    return _check("snapshot", "数据快照", "ok", detail)


def health_report(now: datetime | None = None) -> dict:
    """完整自检（登录后详情）：结构化分项 + 总体状态。"""
    now = now or datetime.now()
    checks = [
        _check_database(),
        _check_disk(),
        _check_scheduler(now),
        _check_serial(),
        _check_llm(),
        _check_snapshot(now),
    ]
    statuses = {c["status"] for c in checks}
    overall = "error" if "error" in statuses else (
        "warn" if "warn" in statuses else "ok")
    return {
        "status": overall,
        "version": __version__,
        "checked_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "checks": checks,
    }


def basic_status() -> dict:
    """未登录基础存活：只判 DB 可读，不泄任何详情。"""
    try:
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            conn.execute("SELECT 1").fetchone()
        finally:
            conn.close()
        return {"status": "ok", "version": __version__}
    except Exception:  # noqa: BLE001
        return {"status": "error", "version": __version__}
