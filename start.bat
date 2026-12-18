@echo off
chcp 65001 >nul
cd /d %~dp0
echo ============================================
echo  单机版网络智能运维助手 - 一键启动
echo ============================================
where python >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Python，请先安装 Python 3.12 或更高版本（ARM64 版）：
  echo        https://www.python.org/downloads/windows/
  echo        安装时请勾选 "Add python.exe to PATH"
  pause
  exit /b 1
)
if not exist .venv (
  echo 首次运行：正在创建虚拟环境并安装依赖，请稍候...
  python -m venv .venv
  .venv\Scripts\python -m pip install --upgrade pip
  .venv\Scripts\python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo [错误] 依赖安装失败，请检查网络后重试。
    pause
    exit /b 1
  )
)
echo 正在启动，浏览器将自动打开 http://127.0.0.1:8765
echo 关闭此窗口或按 Ctrl+C 可停止服务。
.venv\Scripts\python run.py
pause
