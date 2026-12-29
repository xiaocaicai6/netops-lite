"""一键更新独立进程（v2.3）：由设置页「立即更新」拉起，脱离主进程。

主进程退出后本进程接管：等待端口释放 → 复用 scripts/upgrade.py
（快照→git pull→依赖→import 冒烟→启动自检→失败自动回滚）→
重新拉起服务（NSSM 服务 sc start，否则直接起 run.py）→ 轮询
/api/health 确认新版就绪。每步写 data/update-state.json，页面据此
显示进度；服务重启期间页面自动等待重连。

Windows 真机环节（NSSM 服务重启、DETACHED 进程脱离）未真机验证；
失败时状态文件与 data/update.log 留痕，可手工运行
scripts\\upgrade.bat 或 start.bat 恢复。
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import upgrade as upgrade_core  # noqa: E402


def data_dir() -> Path:
    env = os.environ.get("NETOPS_DATA_DIR")
    return Path(env) if env else ROOT / "data"


STEP_DEFS = [("save_config", "保存配置"), ("backup", "备份"),
             ("pull", "拉取新版"), ("deps", "补装依赖"),
             ("restart", "重启服务"), ("health", "健康自检"),
             ("done", "完成")]


def fresh_steps() -> list:
    return [{"key": k, "label": label, "status": "pending"}
            for k, label in STEP_DEFS]


def steps_percent(steps: list) -> int:
    score = sum(1.0 if s["status"] == "done"
                else 0.5 if s["status"] == "running" else 0.0
                for s in steps)
    return min(100, round(score / len(steps) * 100)) if steps else 0


def _previous_state() -> dict:
    try:
        return json.loads((data_dir() / "update-state.json")
                          .read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_state(status: str, steps: list, message: str = "",
                version: str = "") -> None:
    previous = _previous_state()
    state = {"status": status, "steps": steps, "message": message,
             "percent": 100 if status == "done" else steps_percent(steps),
             "backup_dir": previous.get("backup_dir", ""),
             "from_version": previous.get("from_version", ""),
             "version": version or upgrade_core.parse_version(ROOT),
             "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    try:
        data_dir().mkdir(parents=True, exist_ok=True)
        (data_dir() / "update-state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
        with open(data_dir() / "update.log", "a", encoding="utf-8") as fh:
            fh.write(f"[{state['updated_at']}] {status} {message}\n")
    except OSError:
        pass


def set_step(steps: list, key: str, status: str) -> None:
    for step in steps:
        if step["key"] == key:
            step["status"] = status


def wait_port_free(port: int = 8765, timeout: int = 60) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return True
        time.sleep(0.5)
    return False


def nssm_service_exists(name: str = "NetOpsLite") -> bool:
    if os.name != "nt":
        return False
    try:
        result = subprocess.run(["sc", "query", name], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=15)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def relaunch_service(python: str) -> str:
    """拉起新版服务：NSSM 服务优先，否则直接起 run.py（脱离进程）。"""
    if nssm_service_exists():
        subprocess.run(["sc", "start", "NetOpsLite"], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=60)
        return "NSSM 服务 NetOpsLite"
    kwargs = {"cwd": str(ROOT), "stdout": subprocess.DEVNULL,
              "stderr": subprocess.DEVNULL,
              "env": {**os.environ, "NETOPS_NO_BROWSER": "1"}}
    if os.name == "nt":
        kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0))
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen([python, "run.py"], **kwargs)
    return "run.py 直接启动"


def wait_health(port: int = 8765, timeout: int = 90) -> tuple[bool, str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/health", timeout=2) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            if body.get("status") == "ok":
                return True, str(body.get("version") or "")
        except Exception:  # noqa: BLE001 - 未就绪继续轮询
            time.sleep(1)
    return False, ""


def main() -> int:
    steps = fresh_steps()
    set_step(steps, "save_config", "done")  # 主进程启动更新前已完成
    set_step(steps, "backup", "running")
    python = upgrade_core._venv_python(ROOT)
    backup_dir = _previous_state().get("backup_dir", "")
    write_state("running", steps, "配置已保存，等待旧服务退出后备份数据…")
    if not wait_port_free():
        set_step(steps, "backup", "failed")
        write_state("failed", steps,
                    "旧服务 60 秒内未退出（端口仍占用），已中止更新；"
                    "请手工停服务后运行 scripts\\upgrade.bat。"
                    + (f"本地改动备份在 {backup_dir}。" if backup_dir
                       else ""))
        return 1
    # 复用 upgrade.py 全流程：快照→pull→依赖→冒烟→启动自检→失败回滚。
    # --force：主进程已退出；本地改动已在启动前自动处理（行尾差异
    # 规范化、实质改动自动备份后还原，见 app/updater.py），pull 被
    # 残留行尾差异拒绝时由 upgrade.py 兜底对齐上游。
    step_labels = {"backup": "正在备份数据（快照）…",
                   "pull": "正在拉取新版…", "deps": "正在补装依赖…"}
    current = {"key": "backup"}

    def on_step(key):
        mapped = {"snapshot": "backup"}.get(key, key)
        order = [k for k, _ in STEP_DEFS]
        for earlier in order[:order.index(mapped)]:
            if earlier != "done":
                set_step(steps, earlier, "done")
        set_step(steps, mapped, "running")
        current["key"] = mapped
        write_state("running", steps, step_labels.get(mapped, "更新中…"))

    code = upgrade_core.main(["--force"], on_step=on_step)
    if code != 0:
        set_step(steps, current["key"], "failed")
        write_state("rolled_back", steps,
                    "更新失败，已自动回滚到更新前快照，正在按旧版重启…")
        relaunch_service(python)
        ok, version = wait_health()
        write_state("rolled_back" if ok else "failed", steps,
                    (f"更新未成功，已回滚并重启旧版 v{version}；"
                     "失败步骤见进度条，原因见 data/update.log。"
                     + (f"本地改动备份在 {backup_dir}。"
                        if backup_dir else "")) if ok else
                    "回滚后服务未就绪，请手工双击 start.bat 启动并查看日志。",
                    version=version)
        return 1
    for key in ("backup", "pull", "deps"):
        set_step(steps, key, "done")
    set_step(steps, "restart", "running")
    write_state("running", steps, "正在重启服务…")
    how = relaunch_service(python)
    set_step(steps, "restart", "done")
    set_step(steps, "health", "running")
    write_state("running", steps, f"服务已拉起（{how}），健康自检中…")
    ok, version = wait_health()
    set_step(steps, "health", "done" if ok else "failed")
    if ok:
        set_step(steps, "done", "done")
    write_state("done" if ok else "failed", steps,
                (f"更新完成，当前版本 v{version}。"
                 + (f"本地改动备份在 {backup_dir}，不会被删除。"
                    if backup_dir else "")) if ok else
                "新版服务健康自检超时，请手工双击 start.bat 并查看日志；"
                "更新前快照在 data/snapshots/ 可恢复。",
                version=version)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
