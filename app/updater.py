"""一键更新（v2.3）：检查远程新版 + 独立更新进程编排。

流程：检查更新（git fetch 比对远程版本/CHANGELOG 摘要）→ 管理员确认
→ 拉起独立更新进程（scripts/self_update.py，脱离当前进程）→ 当前
进程退出 → 更新进程复用 scripts/upgrade.py（快照→pull→依赖→冒烟→
启动自检→失败自动回滚）→ 重新拉起服务（NSSM 服务或 run.py）→
页面轮询健康接口，恢复后自动刷新到新版本。

安全口径：仅管理员可更新（main 层）；本地有未提交改动不强行覆盖，
明确列冲突文件；有待审批单须确认后才继续；检查失败如实报中文原因，
不假报「已最新」。Windows 真机环节（NSSM 重启、进程脱离）未真机
验证，见 docs/DEPLOY.md。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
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
    return subprocess.run(["git", "-C", str(root), *args],
                          capture_output=True, text=True, timeout=timeout)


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


def dirty_files(root: Path = ROOT) -> list[str]:
    try:
        result = _git(root, "status", "--porcelain")
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    return [ln[3:].strip() for ln in result.stdout.splitlines() if ln.strip()]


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
    return {
        "current_version": __version__,
        "remote_version": remote_version or changelog["version"],
        "has_update": has_update,
        "behind_commits": behind,
        "current_commit": head_sha[:12],
        "remote_commit": remote_sha[:12],
        "upstream": upstream,
        "changelog_summary": changelog["summary"] if has_update else "",
        "dirty_files": dirty_files(root),
        "pending_approvals": pending_approvals(),
        "message": (f"发现新版本 v{remote_version or changelog['version']}"
                    f"（落后 {behind} 个提交）" if has_update
                    else f"已是最新版本 v{__version__}"),
    }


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
                                encoding="utf-8")
    except OSError:
        pass


def start_update(username: str, confirm_pending: bool = False,
                 root: Path = ROOT, _spawn=None, _exit=None) -> dict:
    """启动一键更新：前置检查→拉起独立更新进程→当前进程退出。

    _spawn/_exit 供测试注入。生产路径：独立进程脱离当前进程组，
    当前进程延迟 1 秒退出给响应留时间；NSSM 模式下服务被停后由
    更新进程 sc start 拉起，start.bat 模式由更新进程直接拉起 run.py。
    """
    dirty = dirty_files(root)
    if dirty:
        raise UpdateError(
            409, "本地有未提交改动，已中止更新（强行拉取会覆盖你的改动）："
                 + "、".join(dirty[:10])
                 + ("…" if len(dirty) > 10 else "")
                 + "。请先提交或备份这些文件，再重新检查更新。",
            extra={"dirty_files": dirty})
    pending = pending_approvals()
    if pending and not confirm_pending:
        raise UpdateError(
            409, f"当前有 {pending} 张待审批单，更新会重启服务、"
                 "审批会话将中断（审批单本身保留，重启后可继续处理）。"
                 "建议先处理完再更新，或确认继续。",
            extra={"pending_approvals": pending, "need_confirm": True})
    state = {"status": "starting", "from_version": __version__,
             "started_at": db.now_iso(), "username": username,
             "steps": [{"key": "snapshot", "label": "更新前快照",
                        "status": "pending"},
                       {"key": "pull", "label": "拉取新代码", "status": "pending"},
                       {"key": "deps", "label": "补装依赖", "status": "pending"},
                       {"key": "restart", "label": "重启服务", "status": "pending"},
                       {"key": "health", "label": "健康自检", "status": "pending"}]}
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
                  f"待审批 {pending} 张）", username=username,
        detail={"pending_approvals": pending})
    db.audit(username, "一键更新", f"从 v{__version__} 启动在线更新")
    if _exit is not None:
        _exit()
    else:
        # 给 HTTP 响应留 1 秒，随后退出让更新进程接管（端口释放后拉起新版）
        threading.Timer(1.0, lambda: os._exit(0)).start()
    return {"ok": True, "status": "starting",
            "message": "更新已启动：服务将重启，页面会自动等待重连并刷新到新版本；"
                       "任一步失败将自动回滚到更新前快照。",
            "state": state}
