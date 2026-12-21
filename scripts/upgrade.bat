@echo off
chcp 65001 >nul
rem ============================================================
rem NetOps Lite 升级（v2.0）：先快照再更新，冒烟/自检失败自动回滚
rem 用法：先停服务（start.bat 窗口 Ctrl+C，或 NSSM 停 NetOpsLite），
rem       再双击本脚本。核心逻辑在 scripts\upgrade.py，可传参数：
rem       upgrade.bat --no-pull   跳过 git pull（手工解压覆盖后用）
rem       upgrade.bat --check-only 只检查不变更
rem ============================================================
setlocal
cd /d "%~dp0.."
echo ============================================
echo  NetOps Lite 升级（快照 -^> 更新 -^> 冒烟/自检 -^> 失败自动回滚）
echo ============================================
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
where %PY% >nul 2>nul
if errorlevel 1 (
  echo [错误] 未找到 Python，请先双击 start.bat 成功启动一次，
  echo        或安装 Python 3.12+ ARM64 版后重试。
  pause
  exit /b 1
)
"%PY%" scripts\upgrade.py %*
set "CODE=%ERRORLEVEL%"
echo.
if "%CODE%"=="0" (
  echo 升级完成。现在可双击 start.bat 启动，登录后到设置页看健康自检。
) else (
  echo 升级未成功（退出码 %CODE%），请看上方输出：脚本已尝试自动回滚，
  echo 升级前快照保留在 data\snapshots\，可手工恢复。
)
pause
exit /b %CODE%
