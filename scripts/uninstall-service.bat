@echo off
chcp 65001 >nul
rem ============================================================
rem NetOps Lite 卸载 Windows 服务（NSSM）
rem 用法：右键「以管理员身份运行」本脚本。只移除服务注册，
rem 不删除项目文件与 data 数据；之后仍可双击 start.bat 前台启动。
rem ============================================================
setlocal
cd /d "%~dp0.."
set "ROOT=%CD%"
set "SERVICE=NetOpsLite"

net session >nul 2>&1
if errorlevel 1 (
  echo [错误] 需要管理员权限：请右键本脚本，选择「以管理员身份运行」。
  pause
  exit /b 1
)

set "NSSM="
if exist "%ROOT%\scripts\nssm.exe" set "NSSM=%ROOT%\scripts\nssm.exe"
if not defined NSSM if exist "%ROOT%\tools\nssm.exe" set "NSSM=%ROOT%\tools\nssm.exe"
if not defined NSSM (
  for /f "delims=" %%i in ('where nssm.exe 2^>nul') do set "NSSM=%%i"
)
if not defined NSSM (
  echo [错误] 未找到 nssm.exe，无法卸载服务。
  echo 请把注册时用的 nssm.exe 放回 scripts\ 或 tools\ 目录后重试，
  echo 或在管理员命令行执行：sc stop %SERVICE% ^&^& sc delete %SERVICE%
  pause
  exit /b 1
)

"%NSSM%" status %SERVICE% >nul 2>&1
if errorlevel 1 (
  echo 服务 %SERVICE% 不存在，无需卸载。
  pause
  exit /b 0
)

echo 即将停止并移除服务 %SERVICE%（项目文件与 data 数据不受影响）。
set /p CONFIRM=确认卸载？输入 Y 继续：
if /i not "%CONFIRM%"=="Y" (
  echo 已取消。
  pause
  exit /b 0
)

"%NSSM%" stop %SERVICE%
"%NSSM%" remove %SERVICE% confirm
echo.
echo 服务 %SERVICE% 已卸载。之后可双击 start.bat 前台启动，
echo 或重新运行 scripts\install-service.bat 注册服务。
pause
endlocal
