"""启动入口：默认只监听 127.0.0.1:8765，仅本机可访问。

如需改端口：环境变量 NETOPS_PORT=9000 python run.py
不建议改监听地址到 0.0.0.0（单机版设计为仅本机使用）。
"""
import os
import webbrowser

import uvicorn

if __name__ == "__main__":
    # 启动前 import 冒烟（v2.0）：NSSM 服务模式不走 start.bat，
    # 这里兜底给出中文指引写入服务日志，不静默崩溃。
    try:
        import app.main  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        print(f"[错误] 程序代码导入失败，服务未启动：{exc}")
        print("处理：运行 scripts/upgrade.bat 可自动回滚到升级前版本"
              "与数据快照；或删除 .venv 后重新双击 start.bat 重装依赖。")
        raise SystemExit(1) from exc
    port = int(os.environ.get("NETOPS_PORT", "8765"))
    url = f"http://127.0.0.1:{port}"
    print(f"单机版网络智能运维助手已启动：{url}")
    print("按 Ctrl+C 停止。")
    if os.environ.get("NETOPS_NO_BROWSER") != "1":
        webbrowser.open(url)
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, log_level="info")
