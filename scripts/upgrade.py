"""天枢智能运维升级脚本核心（升级方案 5.1）：快照→更新→冒烟→失败回滚。

由 scripts/upgrade.bat 调用，也可直接运行：
    python scripts/upgrade.py [--no-pull] [--skip-pip]
                              [--skip-start-check] [--force] [--check-only]

流程：
1. 记录当前版本与 git 提交（data/upgrade-last.json）；
2. 升级前快照（SQLite VACUUM INTO + configs 打包，格式与
   app/snapshots.py 一致，设置页可见）。本脚本自带快照/恢复实现，
   不依赖 app 新模块——从没有快照功能的旧版升级也能先留回滚点；
3. git pull（--no-pull 跳过，适用于手工解压覆盖）+ pip 装依赖；
4. import 冒烟（python -c "import app.main"）+ 启动自检
   （临时端口起服务轮询 /api/health 基础存活）；
5. 任一步失败自动回滚：git 回退到记录的提交 + 快照恢复 DB/configs，
   再冒烟一次，并明确输出结果与退出码。

安全口径：升级/回滚恢复数据前请先停服务（start.bat 窗口 Ctrl+C
或 NSSM 停 NetOpsLite 服务）；检测到默认端口 8765 被占用时中止
并提示。本地改动先智能判定（v2.5.1）：仅行尾/模式差异自动规范化
放行；实质改动默认中止并说明，加 --backup-local 先把差异补丁与
文件副本备份到 data/update-backup-<时间戳>/ 再还原工作区升级，
绝不静默丢弃；--force 为确认可丢弃时使用。一键更新按钮走同一
口径（app/updater.py），本脚本自带实现不依赖 app 模块。
"""
import argparse
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def parse_version(root: Path = ROOT) -> str:
    """从 app/__init__.py 解析 __version__，解析不到返回 '未知'。"""
    try:
        text = (root / "app" / "__init__.py").read_text(encoding="utf-8")
    except OSError:
        return "未知"
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    return match.group(1) if match else "未知"


def decide_rollback(smoke_ok: bool, start_check_ok: bool) -> bool:
    """回滚决策：冒烟或启动自检任一失败即回滚。"""
    return not (smoke_ok and start_check_ok)


def data_dir(root: Path = ROOT) -> Path:
    env = os.environ.get("NETOPS_DATA_DIR")
    return Path(env) if env else root / "data"


def git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", "core.quotepath=false", "-C", str(root), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)


def git_commit(root: Path = ROOT) -> str:
    try:
        result = git(root, "rev-parse", "HEAD")
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def git_dirty(root: Path = ROOT) -> bool:
    try:
        result = git(root, "status", "--porcelain")
    except (OSError, subprocess.TimeoutExpired):
        return False
    return bool(result.stdout.strip()) if result.returncode == 0 else False


def classify_dirty(root: Path = ROOT) -> dict:
    """本地改动三分类（与 app/updater.py 同口径，脚本自带实现）。

    eol_only 仅行尾/模式差异；real 实质改动（含与上游同名的未
    跟踪文件）；untracked_ok 与新版无关的未跟踪文件不拦截。
    判定用 diff --ignore-cr-at-eol --numstat（--name-only 会把
    仅 CRLF 差异也列出，不可用）。
    """
    try:
        status = git(root, "status", "--porcelain=v1", "-z",
                     "--untracked-files=all")
    except (OSError, subprocess.TimeoutExpired):
        return {"eol_only": [], "real": [], "untracked_ok": []}
    entries = []
    fields = status.stdout.split("\0")
    i = 0
    while i < len(fields):
        field = fields[i]
        i += 1
        if len(field) < 4:
            continue
        if field[0] in "RC" or field[1] in "RC":
            i += 1
        entries.append((field[0], field[1], field[3:]))
    substantive = set()
    for extra in ([], ["--cached"]):
        result = git(root, "diff", *extra, "--ignore-cr-at-eol",
                     "--numstat")
        if result.returncode != 0:
            continue
        for line in result.stdout.splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 3:
                continue
            added, deleted, path = parts
            if " => " in path:
                path = path.split(" => ", 1)[1].strip("{}")
            if added == "-" or deleted == "-" or int(added) or int(deleted):
                substantive.add(path)
    upstream_files = None
    eol_only, real, untracked_ok = [], [], []
    for x, y, path in entries:
        if x == "?" and y == "?":
            if upstream_files is None:
                upstream_files = set()
                listed = git(root, "ls-tree", "-r", "--name-only",
                             "@{u}")
                if listed.returncode == 0:
                    upstream_files = set(listed.stdout.splitlines())
            (real if path in upstream_files else untracked_ok).append(path)
        elif path in substantive or "U" in (x, y):
            real.append(path)
        else:
            eol_only.append(path)
    return {"eol_only": eol_only, "real": real,
            "untracked_ok": untracked_ok}


def _chunked(seq: list, size: int = 100):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def normalize_eol_files(root: Path, files: list[str]) -> list[str]:
    for chunk in _chunked(files):
        git(root, "checkout", "HEAD", "--", *chunk)
    remaining = set()
    result = git(root, "status", "--porcelain=v1", "-z",
                 "--untracked-files=all")
    fields = result.stdout.split("\0")
    i = 0
    while i < len(fields):
        field = fields[i]
        i += 1
        if len(field) >= 4:
            if field[0] in "RC" or field[1] in "RC":
                i += 1
            remaining.add(field[3:])
    return [f for f in files if f in remaining]


def backup_local_changes(root: Path, files: list[str]) -> Path:
    """备份实质改动到 data/update-backup-<时间戳>/（补丁+副本+说明）。"""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = data_dir(root) / f"update-backup-{stamp}"
    suffix = 2
    while target.exists():
        target = data_dir(root) / f"update-backup-{stamp}-{suffix}"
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
            missing.append(rel)
    (target / "manifest.json").write_text(json.dumps(
        {"created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         "from_version": parse_version(root), "files": files,
         "copied_files": copied, "deleted_files": missing,
         "patch": "local-changes.patch"},
        ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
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
    head_files = set()
    listed = git(root, "ls-tree", "-r", "--name-only", "HEAD")
    if listed.returncode == 0:
        head_files = set(listed.stdout.splitlines())
    for chunk in _chunked(files):
        git(root, "restore", "--staged", "--", *chunk)
    # 只还原 HEAD 里有的文件：混入未跟踪路径会让整批 checkout 失败
    for chunk in _chunked([f for f in files if f in head_files]):
        git(root, "checkout", "HEAD", "--", *chunk)
    for rel in files:
        if rel not in head_files:
            try:
                (root / rel).unlink()
            except OSError:
                pass


def pull_or_reset(root: Path, allow_reset: bool) -> tuple[bool, str]:
    """git pull --ff-only；因残留行尾差异被拒时兜底 reset 到上游。

    兜底条件：调用方已授权（--force/已备份/仅行尾残留）且本地
    没有领先上游的提交（reset 不会丢本地提交）。
    """
    result = git(root, "pull", "--ff-only")
    output = (result.stdout or result.stderr).strip()
    if result.returncode == 0:
        return True, output
    if not allow_reset:
        return False, output
    ahead = git(root, "rev-list", "--count", "@{u}..HEAD")
    if ahead.returncode != 0 or ahead.stdout.strip() != "0":
        return False, output
    git(root, "fetch", "--quiet", "origin")
    reset = git(root, "reset", "--hard", "@{u}")
    if reset.returncode == 0:
        return True, (output + "\n[兜底] pull 被本地行尾差异拒绝，"
                      "已直接对齐到远程最新提交（本地无领先提交，"
                      "实质改动已备份或不存在）。")
    return False, output + "\n" + (reset.stderr or "").strip()


def make_snapshot(root: Path = ROOT, now: datetime | None = None) -> dict:
    """升级前快照（自带实现，目录格式与 app/snapshots.py 一致）。"""
    now = now or datetime.now()
    data = data_dir(root)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    target = data / "snapshots" / f"{stamp}-pre_upgrade"
    suffix = 2
    while target.exists():
        target = data / "snapshots" / f"{stamp}-pre_upgrade-{suffix}"
        suffix += 1
    target.mkdir(parents=True)
    db_path = data / "netops.db"
    config_files = 0
    if db_path.is_file():
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("VACUUM INTO ?", (str(target / "netops.db"),))
        finally:
            conn.close()
    else:
        # 尚未首次运行（无 DB）：建空库占位并在 manifest 标注
        sqlite3.connect(str(target / "netops.db")).close()
    config_dir = data / "configs"
    with zipfile.ZipFile(target / "configs.zip", "w",
                         zipfile.ZIP_DEFLATED) as zf:
        if config_dir.is_dir():
            for path in sorted(config_dir.rglob("*")):
                if path.is_file():
                    zf.write(path, path.relative_to(config_dir))
                    config_files += 1
    manifest = {
        "id": target.name,
        "created_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "reason": "pre_upgrade",
        "reason_label": "升级前自动",
        "version": parse_version(root),
        "db_size": (target / "netops.db").stat().st_size,
        "configs_size": (target / "configs.zip").stat().st_size,
        "configs_files": config_files,
        "db_existed": db_path.is_file(),
    }
    (target / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    return manifest


def restore_snapshot_dir(snapshot_dir: Path, root: Path = ROOT) -> dict:
    """把一份快照目录恢复到 data（DB 覆盖 + configs 解包覆盖）。"""
    data = data_dir(root)
    data.mkdir(parents=True, exist_ok=True)
    db_copy = snapshot_dir / "netops.db"
    if not db_copy.is_file():
        raise FileNotFoundError(f"快照缺少 netops.db：{snapshot_dir}")
    tmp_db = data / f".netops-upgrade-restore-{int(time.time())}.db"
    shutil.copyfile(db_copy, tmp_db)
    for suffix in ("-wal", "-shm"):
        side = Path(str(data / "netops.db") + suffix)
        if side.exists():
            side.unlink()
    os.replace(tmp_db, data / "netops.db")
    config_dir = data / "configs"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    old_configs = ""
    if config_dir.is_dir() and any(config_dir.iterdir()):
        old = data / f"configs-before-restore-{stamp}"
        shutil.move(str(config_dir), str(old))
        old_configs = old.name
    config_dir.mkdir(parents=True, exist_ok=True)
    restored = 0
    configs_zip = snapshot_dir / "configs.zip"
    if configs_zip.is_file():
        with zipfile.ZipFile(configs_zip) as zf:
            for name in zf.namelist():
                target = (config_dir / name).resolve()
                if not str(target).startswith(str(config_dir.resolve())):
                    raise ValueError(f"快照 configs 含非法路径：{name}")
                if name.endswith("/"):
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(name))
                    restored += 1
    return {"configs_restored": restored, "old_configs_dir": old_configs}


def port_in_use(port: int = 8765) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def find_free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def smoke_import(python: str, root: Path = ROOT) -> tuple[bool, str]:
    """import 冒烟：新代码至少能被解释器完整导入。"""
    try:
        result = subprocess.run(
            [python, "-c", "import app.main; print(app.__version__)"],
            cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"冒烟执行失败：{e}"
    if result.returncode != 0:
        tail = (result.stderr or result.stdout or "").strip()[-2000:]
        return False, tail
    return True, result.stdout.strip()


def start_check(python: str, root: Path = ROOT,
                timeout_sec: int = 30) -> tuple[bool, str]:
    """启动自检：临时端口起服务，轮询 /api/health 基础存活后停掉。"""
    port = find_free_port()
    env = {**os.environ, "NETOPS_NO_BROWSER": "1",
           "NETOPS_PORT": str(port)}
    try:
        proc = subprocess.Popen(
            [python, "run.py"], cwd=str(root), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        return False, f"启动失败：{e}"
    try:
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if proc.poll() is not None:
                return False, f"服务启动后立即退出（退出码 {proc.returncode}）"
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/health",
                        timeout=2) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                if body.get("status") == "ok":
                    return True, f"健康自检通过（v{body.get('version')}）"
            except Exception:  # noqa: BLE001 - 未就绪继续轮询
                time.sleep(0.5)
        return False, f"启动自检超时（{timeout_sec} 秒内 /api/health 未就绪）"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def _venv_python(root: Path) -> str:
    for candidate in (root / ".venv" / "Scripts" / "python.exe",
                      root / ".venv" / "bin" / "python"):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def main(argv=None, on_step=None) -> int:
    """on_step(key) 可选回调：snapshot/pull/deps 步开始时通知（进度条）。"""
    def notify(key):
        if on_step is not None:
            try:
                on_step(key)
            except Exception:  # noqa: BLE001 - 进度回调失败不影响升级
                pass
    parser = argparse.ArgumentParser(description="天枢智能运维升级/回滚")
    parser.add_argument("--no-pull", action="store_true",
                        help="跳过 git pull（手工解压覆盖后用）")
    parser.add_argument("--skip-pip", action="store_true",
                        help="跳过 pip 依赖安装")
    parser.add_argument("--skip-start-check", action="store_true",
                        help="跳过启动自检（只做 import 冒烟）")
    parser.add_argument("--force", action="store_true",
                        help="工作区有未提交改动/服务运行中也继续（慎用）")
    parser.add_argument("--backup-local", action="store_true",
                        help="本地实质改动先备份到 data/update-backup-"
                             "时间戳/ 再还原工作区升级")
    parser.add_argument("--check-only", action="store_true",
                        help="只检查当前版本/提交/服务状态，不做任何变更")
    args = parser.parse_args(argv)
    root = ROOT
    python = _venv_python(root)
    version_before = parse_version(root)
    commit_before = git_commit(root)
    print(f"当前版本 v{version_before}"
          + (f"，git 提交 {commit_before[:12]}" if commit_before
             else "（无 git 提交记录）"))
    if args.check_only:
        print("服务端口 8765："
              + ("占用中（服务运行中）" if port_in_use() else "空闲"))
        print("工作区：" + ("有未提交改动" if git_dirty(root) else "干净"))
        return 0
    if port_in_use() and not args.force:
        print("[中止] 检测到 8765 端口占用，服务可能正在运行。"
              "请先停服务（start.bat 窗口 Ctrl+C，或 NSSM 停 "
              "NetOpsLite 服务）再升级；确认无碍加 --force。")
        return 2
    dirty = classify_dirty(root)
    eol_residual = []
    if dirty["eol_only"]:
        eol_residual = normalize_eol_files(root, dirty["eol_only"])
        print(f"[规范化] {len(dirty['eol_only'])} 个文件仅行尾/模式差异"
              "（内容无实质变化，常见于 Windows 行尾转换），"
              "已自动规范化，不拦截升级。")
    if dirty["real"] and not args.force:
        if not args.backup_local:
            print(f"[中止] 检测到 {len(dirty['real'])} 个文件与仓库版本"
                  "有实质差异（不是行尾问题）："
                  + "、".join(dirty["real"][:10])
                  + ("…" if len(dirty["real"]) > 10 else "")
                  + "。直接升级会覆盖它们。可加 --backup-local："
                    "先把这些文件和差异补丁备份到 "
                    "data/update-backup-时间戳/（含恢复说明，不自动"
                    "删除）再升级；或在设置页点「立即更新」选择"
                    "「备份本地改动并更新」。本地文件当前保持原样。")
            return 2
        backup_dir = backup_local_changes(root, dirty["real"])
        restore_worktree(root, dirty["real"])
        print(f"[备份] 本地实质改动已备份到 {backup_dir}，"
              "工作区已还原，继续升级。")

    notify("snapshot")
    print("正在做升级前快照（DB + configs）…")
    try:
        snapshot = make_snapshot(root)
    except Exception as e:  # noqa: BLE001
        print(f"[失败] 升级前快照失败，已中止升级（未做任何变更）：{e}")
        return 1
    print(f"快照完成：{snapshot['id']}（DB {snapshot['db_size']} 字节，"
          f"configs {snapshot['configs_files']} 个文件）")
    state = {"version_before": version_before, "commit_before": commit_before,
             "snapshot_id": snapshot["id"],
             "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    (data_dir(root) / "upgrade-last.json").write_text(
        json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")

    def rollback(reason: str) -> int:
        print(f"[回滚] {reason}，正在自动回滚到升级前状态…")
        ok = True
        if commit_before:
            result = git(root, "reset", "--hard", commit_before)
            if result.returncode != 0:
                ok = False
                print(f"[回滚] git 回退失败：{result.stderr.strip()[-500:]}")
            else:
                print(f"[回滚] 代码已回退到提交 {commit_before[:12]}"
                      f"（v{version_before}）")
        else:
            print("[回滚] 无 git 提交记录，代码未回退"
                  "（请手工恢复旧版代码目录）")
            ok = False
        try:
            restored = restore_snapshot_dir(
                data_dir(root) / "snapshots" / snapshot["id"], root)
            print(f"[回滚] 数据已从快照 {snapshot['id']} 恢复"
                  f"（configs {restored['configs_restored']} 个文件）")
        except Exception as e:  # noqa: BLE001
            ok = False
            print(f"[回滚] 数据恢复失败：{e}；快照保留在 "
                  f"data/snapshots/{snapshot['id']}，可手工恢复")
        smoke_ok, smoke_msg = smoke_import(python, root)
        print("[回滚] 回滚后冒烟：" + ("通过" if smoke_ok
                                      else f"仍失败：{smoke_msg[-500:]}"))
        print("[结果] 升级失败，已回滚" + ("完成，可按旧版启动。"
                                          if ok and smoke_ok else
                                          "但回滚未完全成功，"
                                          "请按上方提示手工处理。"))
        return 1

    if not args.no_pull:
        notify("pull")
        print("正在 git pull 更新代码…")
        try:
            # 残留行尾差异/已备份/--force 时允许 reset 兜底对齐上游
            ok, output = pull_or_reset(
                root, allow_reset=bool(args.force or args.backup_local
                                       or eol_residual))
        except (OSError, subprocess.TimeoutExpired) as e:
            return rollback(f"git pull 执行失败：{e}")
        print(output[-1000:])
        if not ok:
            return rollback("git pull 失败（网络/冲突）")
    if not args.skip_pip:
        notify("deps")
        print("正在安装/更新依赖…")
        result = subprocess.run(
            [python, "-m", "pip", "install", "-q", "-r",
             str(root / "requirements.txt")],
            cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
        if result.returncode != 0:
            return rollback("依赖安装失败："
                            + (result.stderr or "")[-1000:])
    print("正在做 import 冒烟检查…")
    smoke_ok, smoke_msg = smoke_import(python, root)
    if not smoke_ok:
        return rollback(f"import 冒烟失败：{smoke_msg[-1000:]}")
    print(f"冒烟通过（新版本 v{smoke_msg}）")
    start_ok, start_msg = True, "已跳过启动自检"
    if not args.skip_start_check:
        print("正在做启动自检（临时端口起服务查 /api/health）…")
        start_ok, start_msg = start_check(python, root)
    if decide_rollback(smoke_ok, start_ok):
        return rollback(f"启动自检失败：{start_msg}")
    print(f"启动自检：{start_msg}")
    print(f"[结果] 升级成功：v{version_before} → v{parse_version(root)}。"
          f"升级前快照 {snapshot['id']} 保留在 data/snapshots/，"
          "设置页可查看/下载/恢复。现在可双击 start.bat 或启动 "
          "NSSM 服务，登录后到设置页看健康自检面板。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
