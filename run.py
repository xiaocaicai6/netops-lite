"""启动入口：默认只监听 127.0.0.1:8765，仅本机可访问。

如需改端口：环境变量 NETOPS_PORT=9000 python run.py
不建议改监听地址到 0.0.0.0（单机版设计为仅本机使用）。
"""
import os
import webbrowser

import uvicorn

if __name__ == "__main__":
    port = int(os.environ.get("NETOPS_PORT", "8765"))
    url = f"http://127.0.0.1:{port}"
    print(f"单机版网络智能运维助手已启动：{url}")
    print("按 Ctrl+C 停止。")
    if os.environ.get("NETOPS_NO_BROWSER") != "1":
        webbrowser.open(url)
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, log_level="info")
