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


def write_state(status: str, steps: list, message: str = "",
                version: str = "") -> None:
    state = {"status": status, "steps": steps, "message": message,
             "version": version or upgrade_core.parse_version(ROOT),
             "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    try:
        data_dir().mkdir(parents=True, exist_ok=True)
        (data_dir() / "update-state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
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
                                text=True, timeout=15)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def relaunch_service(python: str) -> str:
    """拉起新版服务：NSSM 服务优先，否则直接起 run.py（脱离进程）。"""
    if nssm_service_exists():
        subprocess.run(["sc", "start", "NetOpsLite"], capture_output=True,
                       text=True, timeout=60)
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
    steps = [{"key": "snapshot", "label": "更新前快照", "status": "pending"},
             {"key": "pull", "label": "拉取新代码", "status": "pending"},
             {"key": "deps", "label": "补装依赖", "status": "pending"},
             {"key": "restart", "label": "重启服务", "status": "pending"},
             {"key": "health", "label": "健康自检", "status": "pending"}]
    python = upgrade_core._venv_python(ROOT)
    write_state("running", steps, "等待旧服务退出…")
    if not wait_port_free():
        set_step(steps, "restart", "failed")
        write_state("failed", steps,
                    "旧服务 60 秒内未退出（端口仍占用），已中止更新；"
                    "请手工停服务后运行 scripts\\upgrade.bat。")
        return 1
    # 复用 upgrade.py 全流程：快照→pull→依赖→冒烟→启动自检→失败回滚。
    # --force：主进程已退出、工作区干净已在启动前校验。
    for key in ("snapshot", "pull", "deps"):
        set_step(steps, key, "running")
    write_state("running", steps, "快照、拉取代码与补装依赖中…")
    code = upgrade_core.main(["--force"])
    if code != 0:
        for key in ("snapshot", "pull", "deps"):
            set_step(steps, key, "failed")
        write_state("rolled_back", steps,
                    "更新失败，已自动回滚到更新前快照，正在按旧版重启…")
        relaunch_service(python)
        ok, version = wait_health()
        write_state("rolled_back" if ok else "failed", steps,
                    f"已回滚并重启旧版 v{version}，请查看 data/update.log "
                    "与升级输出定位失败原因。" if ok else
                    "回滚后服务未就绪，请手工双击 start.bat 启动并查看日志。",
                    version=version)
        return 1
    for key in ("snapshot", "pull", "deps"):
        set_step(steps, key, "done")
    set_step(steps, "restart", "running")
    write_state("running", steps, "正在重启服务…")
    how = relaunch_service(python)
    set_step(steps, "restart", "done")
    set_step(steps, "health", "running")
    write_state("running", steps, f"服务已拉起（{how}），健康自检中…")
    ok, version = wait_health()
    set_step(steps, "health", "done" if ok else "failed")
    write_state("done" if ok else "failed", steps,
                f"更新完成，当前版本 v{version}。" if ok else
                "新版服务健康自检超时，请手工双击 start.bat 并查看日志；"
                "更新前快照在 data/snapshots/ 可恢复。",
                version=version)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
