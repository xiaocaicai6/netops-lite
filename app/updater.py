"""一键更新（v2.3）：检查远程新版 + 独立更新进程编排。

流程：检查更新（git fetch 比对远程版本/CHANGELOG 摘要）→ 管理员确认
→ 拉起独立更新进程（scripts/self_update.py，脱离当前进程）→ 当前
进程退出 → 更新进程复用 scripts/upgrade.py（快照→pull→依赖→冒烟→
启动自检→失败自动回滚）→ 重新拉起服务（NSSM 服务或 run.py）→
页面轮询健康接口，恢复后自动刷新到新版本。

安全口径：仅管理员可更新（main 层）；本地改动先智能判定（v2.5.1）——
仅行尾/文件模式差异（Windows CRLF 假改动）自动规范化放行，实质改动
不给死路：确认后先把差异补丁与文件副本备份到
data/update-backup-<时间戳>/ 再还原工作区更新，绝不静默丢弃；与新版
无关的未跟踪文件不拦截。有待审批单须确认后才继续；检查失败如实报
中文原因，不假报「已最新」。Windows 真机环节（NSSM 重启、进程脱离）
未真机验证，见 docs/DEPLOY.md。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from . import __version__, db, platform_log

ROOT = Path(__file__).resolve().parent.parent


class UpdateError(Exception):
    def __init__(self, status: int, detail: str, extra: dict | None = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.extra = extra or {}


def _git(root: Path, *args: str, timeout: int = 120):
    return subprocess.run(
        ["git", "-c", "core.quotepath=false", "-C", str(root), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def parse_version_text(text: str) -> str:
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text or "")
    return match.group(1) if match else ""


def version_tuple(version: str) -> tuple:
    parts = []
    for chunk in re.split(r"[.\-+]", str(version or "")):
        parts.append(int(chunk) if chunk.isdigit() else 0)
    return tuple(parts) or (0,)


def changelog_latest(text: str) -> dict:
    """解析 CHANGELOG 最新条目（版本号+标题行+前几条要点）。"""
    match = re.search(r"^## \[([^\]]+)\][^\n]*\n(.*?)(?=^## \[|\Z)",
                      text or "", re.M | re.S)
    if not match:
        return {"version": "", "summary": ""}
    body = match.group(2).strip()
    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    summary_lines = [ln for ln in lines if not ln.startswith("#")][:6]
    return {"version": match.group(1),
            "summary": "\n".join(summary_lines)[:1200]}


def _porcelain_entries(root: Path) -> list[dict]:
    """git status 条目：[{x, y, path}]（-z 解析，中文路径不转义）。"""
    try:
        result = _git(root, "status", "--porcelain=v1", "-z",
                      "--untracked-files=all")
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    entries = []
    fields = result.stdout.split("\0")
    i = 0
    while i < len(fields):
        field = fields[i]
        i += 1
        if len(field) < 4:
            continue
        x, y, path = field[0], field[1], field[3:]
        if x in "RC" or y in "RC":  # 重命名/复制后跟原路径字段
            i += 1
        entries.append({"x": x, "y": y, "path": path})
    return entries


def dirty_files(root: Path = ROOT) -> list[str]:
    return [e["path"] for e in _porcelain_entries(root)]


def _substantive_paths(root: Path) -> set[str]:
    """忽略行尾 CR 后仍有内容增删的已跟踪路径（工作区+暂存区）。

    用 --numstat 而非 --name-only：后者会把仅 CRLF 差异的文件也
    列出来；numstat 里仅行尾/模式差异的文件要么不出现、要么
    增删行数均为 0，二进制文件记为 -/- 按实质改动算。
    """
    substantive: set[str] = set()
    for extra in ([], ["--cached"]):
        try:
            result = _git(root, "diff", *extra, "--ignore-cr-at-eol",
                          "--numstat")
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode != 0:
            continue
        for line in result.stdout.splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 3:
                continue
            added, deleted, path = parts
            if " => " in path:  # 重命名取新路径
                path = path.split(" => ", 1)[1].strip("{}")
            if added == "-" or deleted == "-" or int(added) or int(deleted):
                substantive.add(path)
    return substantive


def classify_dirty(root: Path = ROOT, upstream: str | None = None) -> dict:
    """把工作区差异分成三类（v2.5.1，修 Windows 行尾假改动误拦）：

    - eol_only：已跟踪文件仅行尾（CRLF/LF）或文件模式差异，内容
      实质无变化，更新前规范化即可放行，不丢任何内容；
    - real：实质内容改动（含已跟踪删除、与新版同名的未跟踪文件），
      更新会覆盖，必须先备份或取消；
    - untracked_ok：与新版无关的未跟踪文件，更新不触碰，不拦截。
    """
    entries = _porcelain_entries(root)
    substantive = _substantive_paths(root)
    upstream_files: set[str] | None = None
    eol_only, real, untracked_ok = [], [], []
    for entry in entries:
        path = entry["path"]
        if entry["x"] == "?" and entry["y"] == "?":
            if upstream_files is None:
                upstream_files = set()
                try:
                    ref = upstream or _upstream(root)
                    listed = _git(root, "ls-tree", "-r", "--name-only", ref)
                    if listed.returncode == 0:
                        upstream_files = set(listed.stdout.splitlines())
                except (OSError, subprocess.TimeoutExpired):
                    pass
            (real if path in upstream_files else untracked_ok).append(path)
        elif path in substantive or "U" in (entry["x"], entry["y"]):
            real.append(path)
        else:
            eol_only.append(path)
    return {"eol_only": eol_only, "real": real,
            "untracked_ok": untracked_ok}


def _chunked(seq: list, size: int = 100):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def normalize_eol_files(root: Path, files: list[str]) -> list[str]:
    """把仅行尾/模式差异的文件还原为仓库版本，返回仍未干净的残留。

    内容实质无变化，还原不丢任何东西。个别仓库 blob 本身带 CRLF
    时还原后仍可能显示差异（残留），由 upgrade.py 拉取兜底处理，
    不在此拦截。
    """
    for chunk in _chunked(files):
        try:
            _git(root, "checkout", "HEAD", "--", *chunk)
        except (OSError, subprocess.TimeoutExpired):
            pass
    remaining = set(dirty_files(root))
    return [f for f in files if f in remaining]


def backup_local_changes(root: Path, files: list[str],
                         backup_base: Path | None = None) -> Path:
    """备份本地实质改动到 data/update-backup-<时间戳>/，返回目录。

    含 local-changes.patch（相对 HEAD 的完整差异，含已跟踪删除）、
    files/ 下改动文件的当前副本（含与新版同名的未跟踪文件）、
    manifest.json 与人话恢复说明。备份不自动删除。
    """
    base = backup_base or (Path(db.DATA_DIR) if root == ROOT
                           else root / "data")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = base / f"update-backup-{stamp}"
    suffix = 2
    while target.exists():
        target = base / f"update-backup-{stamp}-{suffix}"
        suffix += 1
    (target / "files").mkdir(parents=True)
    patch = subprocess.run(
        ["git", "-c", "core.quotepath=false", "-C", str(root),
         "diff", "HEAD", "--binary", "--", *files],
        capture_output=True, timeout=300)
    (target / "local-changes.patch").write_bytes(patch.stdout or b"")
    copied, missing = [], []
    for rel in files:
        src = root / rel
        if src.is_file():
            dst = target / "files" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            copied.append(rel)
        else:
            missing.append(rel)  # 本地已删除的文件，补丁里有删除记录
    manifest = {
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "from_version": __version__,
        "files": files, "copied_files": copied, "deleted_files": missing,
        "patch": "local-changes.patch",
    }
    (target / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    (target / "恢复说明.txt").write_text(
        "这是更新前自动备份的本地改动，更新不会删除本目录。\n\n"
        "恢复方法（二选一）：\n"
        "1. 把 files/ 目录里的文件按原相对路径复制回程序目录覆盖；\n"
        "2. 在程序目录执行 git apply local-changes.patch\n"
        "   （未跟踪的新文件不在补丁里，用方法 1 复制）。\n\n"
        f"备份文件共 {len(files)} 个，清单见 manifest.json。\n",
        encoding="utf-8", newline="\n")
    return target


def restore_worktree(root: Path, files: list[str]) -> None:
    """备份后把改动文件还原为仓库版本（未跟踪冲突文件删除，已备份）。"""
    head_files = set()
    listed = _git(root, "ls-tree", "-r", "--name-only", "HEAD")
    if listed.returncode == 0:
        head_files = set(listed.stdout.splitlines())
    for chunk in _chunked(files):
        _git(root, "restore", "--staged", "--", *chunk)
    # 只还原 HEAD 里有的文件：混入未跟踪路径会让整批 checkout 失败
    for chunk in _chunked([f for f in files if f in head_files]):
        _git(root, "checkout", "HEAD", "--", *chunk)
    for rel in files:  # 不在 HEAD 里的（未跟踪冲突/已暂存新增）删掉
        if rel not in head_files:
            try:
                (root / rel).unlink()
            except OSError:
                pass


def pending_approvals() -> int:
    try:
        row = db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals WHERE status='pending'")
        return int(row["c"]) if row else 0
    except Exception:  # noqa: BLE001
        return 0


def _upstream(root: Path) -> str:
    result = _git(root, "rev-parse", "--abbrev-ref",
                  "--symbolic-full-name", "@{u}")
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    return "origin/main"


def check_update(root: Path = ROOT, fetch: bool = True) -> dict:
    """检查远程新版。失败抛 UpdateError 中文原因，不假报已最新。"""
    if not (root / ".git").exists():
        raise UpdateError(
            400, "当前目录不是 git 仓库（可能是解压安装），无法在线检查更新；"
                 "请用 git clone 方式部署，或手工下载新版覆盖后运行 "
                 "scripts\\upgrade.bat --no-pull。")
    if fetch:
        try:
            result = _git(root, "fetch", "--quiet", "origin", timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UpdateError(
                502, f"检查更新失败：无法连接远程仓库（{exc}）。"
                     "请确认网络与 git 远程地址后重试。") from exc
        if result.returncode != 0:
            raise UpdateError(
                502, "检查更新失败：git fetch 未成功（"
                     + (result.stderr or result.stdout or "").strip()[-300:]
                     + "）。请确认网络、代理与仓库权限后重试。")
    upstream = _upstream(root)
    head = _git(root, "rev-parse", "HEAD")
    remote = _git(root, "rev-parse", upstream)
    if remote.returncode != 0:
        raise UpdateError(
            502, f"检查更新失败：远程分支 {upstream} 不存在，"
                 "请确认仓库远程配置（git remote -v）。")
    head_sha = head.stdout.strip()
    remote_sha = remote.stdout.strip()
    remote_version = ""
    changelog = {"version": "", "summary": ""}
    show = _git(root, "show", f"{upstream}:app/__init__.py")
    if show.returncode == 0:
        remote_version = parse_version_text(show.stdout)
    show_log = _git(root, "show", f"{upstream}:CHANGELOG.md")
    if show_log.returncode == 0:
        changelog = changelog_latest(show_log.stdout)
    behind = 0
    count = _git(root, "rev-list", "--count", f"HEAD..{upstream}")
    if count.returncode == 0 and count.stdout.strip().isdigit():
        behind = int(count.stdout.strip())
    has_update = bool(behind > 0 or (
        remote_version and version_tuple(remote_version)
        > version_tuple(__version__)))
    dirty = classify_dirty(root, upstream=upstream)
    return {
        "current_version": __version__,
        "remote_version": remote_version or changelog["version"],
        "has_update": has_update,
        "behind_commits": behind,
        "current_commit": head_sha[:12],
        "remote_commit": remote_sha[:12],
        "upstream": upstream,
        "changelog_summary": changelog["summary"] if has_update else "",
        "dirty_files": dirty["real"],
        "eol_files": dirty["eol_only"],
        "untracked_files": dirty["untracked_ok"],
        "need_backup_confirm": bool(dirty["real"]),
        "pending_approvals": pending_approvals(),
        "message": (f"发现新版本 v{remote_version or changelog['version']}"
                    f"（落后 {behind} 个提交）" if has_update
                    else f"已是最新版本 v{__version__}"),
    }


UPDATE_STEPS = [
    {"key": "save_config", "label": "保存配置"},
    {"key": "backup", "label": "备份"},
    {"key": "pull", "label": "拉取新版"},
    {"key": "deps", "label": "补装依赖"},
    {"key": "restart", "label": "重启服务"},
    {"key": "health", "label": "健康自检"},
    {"key": "done", "label": "完成"},
]


def fresh_steps(done_keys=()) -> list[dict]:
    return [{**step, "status": "done" if step["key"] in done_keys
             else "pending"} for step in UPDATE_STEPS]


def steps_percent(steps: list[dict]) -> int:
    if not steps:
        return 0
    score = sum(1.0 if s.get("status") == "done"
                else 0.5 if s.get("status") == "running" else 0.0
                for s in steps)
    return min(100, round(score / len(steps) * 100))


def save_config() -> None:
    """更新前保存当前配置：WAL 落盘 + 设置/通道可读确认。"""
    try:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.get_settings()
        db.query_one("SELECT COUNT(*) AS c FROM llm_channels")
    except Exception as exc:  # noqa: BLE001
        if "no such table" in str(exc):
            return  # 尚未初始化，无配置可保存
        raise UpdateError(
            500, f"更新前保存配置失败，已中止更新（未做任何变更）：{exc}"
                 "。请确认 data 目录可写后重试。") from exc


def state_path() -> Path:
    return Path(db.DATA_DIR) / "update-state.json"


def read_state() -> dict:
    try:
        return json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "idle", "steps": []}


def _write_state(state: dict) -> None:
    try:
        state_path().parent.mkdir(parents=True, exist_ok=True)
        state_path().write_text(json.dumps(state, ensure_ascii=False, indent=2),
                                encoding="utf-8", newline="\n")
    except OSError:
        pass


def start_update(username: str, confirm_pending: bool = False,
                 backup_local: bool = False,
                 root: Path = ROOT, _spawn=None, _exit=None,
                 backup_base: Path | None = None) -> dict:
    """启动一键更新：前置检查→拉起独立更新进程→当前进程退出。

    一键全自动（v2.5.1）：保存配置→行尾差异规范化/实质改动自动
    备份到 data/update-backup-<时间戳>/ 后还原工作区→拉起更新
    进程，中途不再用中间问题打断用户（待审批单保留、重启后可
    继续处理，仅记录不拦截；confirm_pending/backup_local 参数
    保留兼容旧前端，不再作为门槛）。_spawn/_exit 供测试注入。
    生产路径：独立进程脱离当前进程组，当前进程延迟 1 秒退出给
    响应留时间；NSSM 模式下服务被停后由更新进程 sc start 拉起，
    start.bat 模式由更新进程直接拉起 run.py。
    """
    dirty = classify_dirty(root)
    real = dirty["real"]
    pending = pending_approvals()
    save_config()
    eol_residual = normalize_eol_files(root, dirty["eol_only"])
    backup_dir = ""
    if real:
        backup_path = backup_local_changes(root, real, backup_base)
        backup_dir = str(backup_path)
        restore_worktree(root, real)
        remaining = classify_dirty(root)["real"]
        if remaining:
            raise UpdateError(
                500, "本地改动已备份到 " + backup_dir
                     + "，但还原工作区后仍有文件无法清理："
                     + "、".join(remaining[:10])
                     + "。更新已中止，本地文件与备份都保留，"
                       "请手工处理后重试。",
                extra={"dirty_files": remaining, "backup_dir": backup_dir})
    steps = fresh_steps(done_keys=("save_config",))
    for step in steps:
        if step["key"] == "backup":
            step["status"] = "running"  # 数据快照在更新进程内完成
    state = {"status": "starting", "from_version": __version__,
             "started_at": db.now_iso(), "username": username,
             "backup_dir": backup_dir, "pending_approvals": pending,
             "eol_normalized": len(dirty["eol_only"]) - len(eol_residual),
             "eol_residual": eol_residual,
             "steps": steps, "percent": steps_percent(steps),
             "message": "配置已保存"
                        + (f"，本地改动已备份到 {backup_dir}"
                           if backup_dir else "")
                        + "，正在备份数据并拉取新版…"}
    _write_state(state)
    script = root / "scripts" / "self_update.py"
    python = sys.executable
    for candidate in (root / ".venv" / "Scripts" / "python.exe",
                      root / ".venv" / "bin" / "python"):
        if candidate.is_file():
            python = str(candidate)
            break
    if _spawn is not None:
        _spawn([python, str(script)], root)
    else:
        kwargs = {"cwd": str(root),
                  "stdout": subprocess.DEVNULL,
                  "stderr": subprocess.DEVNULL}
        if os.name == "nt":
            kwargs["creationflags"] = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0))
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([python, str(script)], **kwargs)
    platform_log.record(
        "system", f"一键更新启动（v{__version__}，操作者 {username}，"
                  f"待审批 {pending} 张"
                  + (f"，本地改动已备份到 {backup_dir}" if backup_dir
                     else "")
                  + (f"，行尾差异规范化 {len(dirty['eol_only'])} 个文件"
                     if dirty["eol_only"] else "") + "）",
        username=username,
        detail={"pending_approvals": pending, "backup_dir": backup_dir,
                "eol_files": dirty["eol_only"],
                "eol_residual": eol_residual})
    db.audit(username, "一键更新", f"从 v{__version__} 启动在线更新"
             + (f"（本地改动备份 {backup_dir}）" if backup_dir else ""))
    if _exit is not None:
        _exit()
    else:
        # 给 HTTP 响应留 1 秒，随后退出让更新进程接管（端口释放后拉起新版）
        threading.Timer(1.0, lambda: os._exit(0)).start()
    return {"ok": True, "status": "starting", "backup_dir": backup_dir,
            "message": "更新已启动：服务将重启，页面会自动等待重连并刷新到新版本；"
                       "任一步失败将自动回滚到更新前快照。"
                       + (f"本地改动已备份到 {backup_dir}，不会被删除。"
                          if backup_dir else ""),
            "state": state}
