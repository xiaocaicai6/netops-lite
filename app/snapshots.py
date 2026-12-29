"""数据快照与恢复（升级方案 5.1）：每日自动快照 + 一键恢复。

一份快照 = data/snapshots/<时间戳-原因>/ 目录：
- netops.db：SQLite VACUUM INTO 一致性副本（WAL 下安全，不停服）；
- configs.zip：data/configs 配置备份目录打包（标准库 zipfile）；
- manifest.json：创建时间/原因/版本/大小/文件数。
轮转口径：每日自动快照（daily）保留最近 N 份（默认 7，设置可调）；
手动/恢复前/升级前快照不被每日轮转删除，各自保留最近 7 份，
避免关键回滚点被日常轮转冲掉。快照失败写平台日志 + settings
snapshot_last_error，健康自检可见。
恢复口径（高危，页面一键带强确认）：恢复前自动再快照当前数据
（pre_restore），再以快照 DB 覆盖 + configs 解包覆盖；恢复后
会话失效需重新登录。取舍说明见 docs/DEPLOY.md：单机自用，
停服手工拷贝更稳但易忘步骤，一键恢复用「恢复前自动快照 +
强确认 + 旧 configs 目录留档」兜底。
路径一律动态读 db.DATA_DIR/DB_PATH/CONFIG_DIR，不缓存常量。
"""
import json
import os
import shutil
import sqlite3
import zipfile
from datetime import datetime
from pathlib import Path

from . import __version__, db, platform_log

REASONS = ("daily", "manual", "pre_restore", "pre_upgrade")
REASON_LABELS = {"daily": "每日自动", "manual": "手动",
                 "pre_restore": "恢复前自动", "pre_upgrade": "升级前自动"}
KEEP_BY_REASON = {"manual": 7, "pre_restore": 7, "pre_upgrade": 7}


class SnapshotError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def snapshot_root() -> Path:
    return Path(db.DATA_DIR) / "snapshots"


def _keep_daily() -> int:
    try:
        keep = int(float(db.get_settings().get("snapshot_keep_daily", "7")))
    except (TypeError, ValueError):
        keep = 7
    return min(max(keep, 1), 60)


def _unique_dir(root: Path, stamp: str, reason: str) -> Path:
    base = root / f"{stamp}-{reason}"
    candidate, n = base, 2
    while candidate.exists():
        candidate = root / f"{stamp}-{reason}-{n}"
        n += 1
    return candidate


def create_snapshot(reason: str = "manual", now: datetime | None = None,
                    username: str = "") -> dict:
    """创建一份快照并按原因轮转，返回快照信息 dict。失败抛 SnapshotError
    并留痕（平台日志 error + snapshot_last_error）。"""
    if reason not in REASONS:
        raise SnapshotError(400, f"不支持的快照原因：{reason}"
                                 f"（可选 {'/'.join(REASONS)}）")
    now = now or datetime.now()
    stamp = now.strftime("%Y%m%d-%H%M%S")
    root = snapshot_root()
    target = _unique_dir(root, stamp, reason)
    try:
        target.mkdir(parents=True, exist_ok=False)
        db_copy = target / "netops.db"
        conn = sqlite3.connect(str(db.DB_PATH))
        try:
            # VACUUM INTO 目标路径用参数绑定，避免路径转义问题
            conn.execute("VACUUM INTO ?", (str(db_copy),))
        finally:
            conn.close()
        config_files = 0
        configs_zip = target / "configs.zip"
        config_dir = Path(db.CONFIG_DIR)
        with zipfile.ZipFile(configs_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            if config_dir.is_dir():
                for path in sorted(config_dir.rglob("*")):
                    if path.is_file():
                        zf.write(path, path.relative_to(config_dir))
                        config_files += 1
        manifest = {
            "id": target.name,
            "created_at": now.strftime("%Y-%m-%d %H:%M:%S"),
            "reason": reason,
            "reason_label": REASON_LABELS[reason],
            "version": __version__,
            "db_size": db_copy.stat().st_size,
            "configs_size": configs_zip.stat().st_size,
            "configs_files": config_files,
        }
        (target / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8", newline="\n")
    except Exception as e:  # noqa: BLE001 - 失败留痕后统一抛 SnapshotError
        shutil.rmtree(target, ignore_errors=True)
        message = f"数据快照失败（{REASON_LABELS[reason]}）：{e}"
        try:
            db.set_setting("snapshot_last_error",
                           f"{db.now_iso()} {message}"[:500])
        except Exception:  # noqa: BLE001 - DB 本身坏时也别掩盖原错误
            pass
        platform_log.record("system", message, level="error",
                            username=username)
        raise SnapshotError(500, message + "。请检查磁盘空间与 data 目录权限，"
                                          "详情见平台日志") from e
    db.set_setting("snapshot_last_at", manifest["created_at"])
    db.set_setting("snapshot_last_error", "")
    removed = _rotate(reason)
    platform_log.record(
        "system",
        f"数据快照完成（{REASON_LABELS[reason]}）{manifest['id']}："
        f"DB {manifest['db_size']} 字节，configs {config_files} 个文件"
        + (f"，轮转删除 {removed} 份旧快照" if removed else ""),
        username=username)
    if username:
        db.audit(username, "数据快照",
                 f"{REASON_LABELS[reason]}快照 {manifest['id']}")
    return {**manifest, "rotated_removed": removed}


def _read_manifest(path: Path) -> dict | None:
    try:
        data = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not (path / "netops.db").is_file():
        return None
    data["id"] = path.name
    return data


def list_snapshots() -> list[dict]:
    """快照列表（新→旧）。无 manifest/DB 的残缺目录不展示。"""
    root = snapshot_root()
    if not root.is_dir():
        return []
    items = []
    for path in root.iterdir():
        if path.is_dir():
            manifest = _read_manifest(path)
            if manifest:
                items.append(manifest)
    items.sort(key=lambda m: (m.get("created_at") or "", m["id"]),
               reverse=True)
    return items


def latest_snapshot() -> dict | None:
    items = list_snapshots()
    return items[0] if items else None


def _rotate(reason: str) -> int:
    keep = _keep_daily() if reason == "daily" else KEEP_BY_REASON[reason]
    same = [m for m in list_snapshots() if m.get("reason") == reason]
    removed = 0
    for manifest in same[keep:]:
        shutil.rmtree(snapshot_root() / manifest["id"], ignore_errors=True)
        removed += 1
    return removed


def _snapshot_dir(snapshot_id: str) -> Path:
    """按 id 定位快照目录，防路径穿越。"""
    name = str(snapshot_id or "").strip()
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise SnapshotError(400, f"快照 id 不合法：{snapshot_id}")
    path = (snapshot_root() / name)
    if not path.is_dir() or _read_manifest(path) is None:
        raise SnapshotError(404, f"快照不存在或不完整：{name}")
    return path


def snapshot_zip_bytes(snapshot_id: str) -> bytes:
    """把一份快照打包为 zip 供下载（DB + configs.zip + manifest）。"""
    import io
    path = _snapshot_dir(snapshot_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ("netops.db", "configs.zip", "manifest.json"):
            file_path = path / name
            if file_path.is_file():
                zf.write(file_path, f"{path.name}/{name}")
    return buf.getvalue()


def restore_snapshot(snapshot_id: str, username: str = "") -> dict:
    """一键恢复（高危）：恢复前自动快照当前数据，再覆盖 DB 与 configs。

    调用方（main）负责强确认校验与恢复后会话失效。旧 configs 目录
    留档为 configs-before-restore-<时间>，不直接删除。
    """
    path = _snapshot_dir(snapshot_id)
    manifest = _read_manifest(path)
    pre = create_snapshot(reason="pre_restore", username=username)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    # DB 覆盖：先写临时文件再原子替换；清掉旧 WAL/SHM 避免新旧混杂
    tmp_db = Path(db.DATA_DIR) / f".netops-restore-{stamp}.db"
    shutil.copyfile(path / "netops.db", tmp_db)
    for suffix in ("-wal", "-shm"):
        side = Path(str(db.DB_PATH) + suffix)
        if side.exists():
            side.unlink()
    os.replace(tmp_db, db.DB_PATH)
    # configs 覆盖：旧目录留档，快照 configs.zip 解包（防路径穿越）
    config_dir = Path(db.CONFIG_DIR)
    old_configs = ""
    if config_dir.is_dir() and any(config_dir.iterdir()):
        old = Path(db.DATA_DIR) / f"configs-before-restore-{stamp}"
        shutil.move(str(config_dir), str(old))
        old_configs = old.name
    config_dir.mkdir(parents=True, exist_ok=True)
    configs_zip = path / "configs.zip"
    restored_files = 0
    if configs_zip.is_file():
        with zipfile.ZipFile(configs_zip) as zf:
            for name in zf.namelist():
                target = (config_dir / name).resolve()
                if not str(target).startswith(str(config_dir.resolve())):
                    raise SnapshotError(400, f"快照 configs 含非法路径：{name}")
                if name.endswith("/"):
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(name))
                    restored_files += 1
    db.init_db()  # 老快照平滑补列/补设置
    db.audit(username, "数据快照恢复",
             f"已恢复快照 {snapshot_id}（{manifest.get('created_at')}，"
             f"v{manifest.get('version')}）；恢复前快照 {pre['id']}"
             + (f"；旧 configs 留档 {old_configs}" if old_configs else ""))
    platform_log.record(
        "system",
        f"数据快照恢复完成：{snapshot_id}，恢复前快照 {pre['id']}，"
        f"configs 还原 {restored_files} 个文件",
        level="warn", username=username)
    return {"ok": True, "snapshot_id": snapshot_id,
            "pre_restore_snapshot_id": pre["id"],
            "configs_restored": restored_files,
            "old_configs_dir": old_configs,
            "message": "恢复完成，请重新登录（账号密码以快照时为准）；"
                       f"恢复前数据已自动快照为 {pre['id']}，可再次恢复回退"}


def maybe_daily_snapshot(now: datetime | None = None) -> dict | None:
    """scheduler 每轮调用：到每日时刻且今天尚无 daily 快照时执行。

    错过时刻（如 03:30 未开机、08:00 才启动）当天补跑一次，
    不等到次日；同一天只跑一次。失败留痕不抛（下轮会重试，
    但同一天失败后每轮重试可能刷日志——失败后当天不再重试，
    靠健康自检 snapshot_last_error 提示人工处理）。
    """
    now = now or datetime.now()
    settings = db.get_settings()
    if (settings.get("snapshot_enabled") or "1").strip() != "1":
        return None
    daily_time = (settings.get("snapshot_daily_time") or "03:30").strip()
    try:
        hour, minute = (int(x) for x in daily_time.split(":"))
    except (ValueError, AttributeError):
        hour, minute = 3, 30
    if (now.hour, now.minute) < (hour, minute):
        return None
    today = now.strftime("%Y-%m-%d")
    for manifest in list_snapshots():
        if manifest.get("reason") == "daily" and \
                str(manifest.get("created_at") or "").startswith(today):
            return None
    last_error = settings.get("snapshot_last_error") or ""
    if last_error.startswith(today):
        return None  # 当天已失败过，不刷屏重试，健康自检会提示
    try:
        return create_snapshot(reason="daily", now=now)
    except SnapshotError:
        return None  # 已留痕
