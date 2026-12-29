@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d %~dp0
echo ============================================
echo  天枢智能运维 Tianshu Ops - 一键启动
echo ============================================
where python >nul 2>nul
if errorlevel 1 goto :nopython
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)" >nul 2>nul
if errorlevel 1 goto :nopython
if not exist .venv\Scripts\python.exe (
  echo 首次运行：正在创建虚拟环境，请稍候...
  python -m venv .venv
  if errorlevel 1 (
    echo [错误] 虚拟环境创建失败，请删除 .venv 文件夹后重试。
    pause
    exit /b 1
  )
)
echo 正在检查依赖（已装好会很快跳过）...
.venv\Scripts\python -m pip install -q -r requirements.txt
if errorlevel 1 (
  echo [错误] 依赖安装失败，请检查网络后重新双击 start.bat。
  echo        不用删 .venv，下次启动会自动重试安装。
  pause
  exit /b 1
)
echo 正在做启动前冒烟检查（import app）...
.venv\Scripts\python -c "import app.main" >nul 2>data-smoke-error.log
if errorlevel 1 (
  echo [错误] 程序代码导入失败，服务未启动。常见原因与处理：
  echo        1^) 升级后代码/依赖不完整：运行 scripts\upgrade.bat
  echo           可自动回滚到升级前版本与数据快照；
  echo        2^) 依赖损坏：删除 .venv 文件夹后重新双击 start.bat；
  echo        3^) 详细报错见同目录 data-smoke-error.log。
  pause
  exit /b 1
)
del data-smoke-error.log >nul 2>nul
echo 正在启动，浏览器将自动打开 http://127.0.0.1:8765
echo 关闭此窗口或按 Ctrl+C 可停止服务。
.venv\Scripts\python run.py
pause
exit /b 0
:nopython
echo [错误] 未检测到 Python 3.12 或更高版本，请先安装 ARM64 版：
echo        https://www.python.org/downloads/windows/
echo        安装时请勾选 "Add python.exe to PATH"
pause
exit /b 1
