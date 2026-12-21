@echo off
chcp 65001 >nul
rem ============================================================
rem NetOps Lite 注册为 Windows 服务（NSSM）
rem 前置：1) 已双击 start.bat 成功启动过一次（生成 .venv）；
rem       2) 已下载 NSSM 并把 nssm.exe 放到 scripts\ 或 tools\ 目录，
rem          或加入 PATH（下载与 ARM64 说明见 docs\DEPLOY.md）。
rem 用法：右键「以管理员身份运行」本脚本。
rem 效果：服务 NetOpsLite 开机自启、崩溃自动重启、日志写 data\logs\。
rem 注意：设备凭证密钥只在管理员登录后驻留内存，服务自启后需管理员
rem       登录一次解锁，定时巡检/探活的 SNMP 与 SSH 凭证才能解密。
rem ============================================================
setlocal
cd /d "%~dp0.."
set "ROOT=%CD%"
set "SERVICE=NetOpsLite"

rem --- 管理员权限检查 ---
net session >nul 2>&1
if errorlevel 1 (
  echo [错误] 需要管理员权限：请右键本脚本，选择「以管理员身份运行」。
  pause
  exit /b 1
)

rem --- 定位 nssm.exe：scripts\ -> tools\ -> PATH ---
set "NSSM="
if exist "%ROOT%\scripts\nssm.exe" set "NSSM=%ROOT%\scripts\nssm.exe"
if not defined NSSM if exist "%ROOT%\tools\nssm.exe" set "NSSM=%ROOT%\tools\nssm.exe"
if not defined NSSM (
  for /f "delims=" %%i in ('where nssm.exe 2^>nul') do set "NSSM=%%i"
)
if not defined NSSM (
  echo [错误] 未找到 nssm.exe。
  echo 请到 https://nssm.cc/download 下载 NSSM，把 nssm.exe 放到
  echo   %ROOT%\scripts\  或  %ROOT%\tools\  目录后重试。
  echo Windows 11 ARM（骁龙 X）机器请优先找 ARM64 版；若只有 x64 版，
  echo Windows 11 ARM 可通过转译运行 x64 程序，但未经本机验证，详见 docs\DEPLOY.md。
  pause
  exit /b 1
)
echo 使用 NSSM：%NSSM%

rem --- 检查 .venv（先 start.bat 跑通一次） ---
if not exist "%ROOT%\.venv\Scripts\python.exe" (
  echo [错误] 未找到 .venv\Scripts\python.exe。
  echo 请先双击 start.bat 成功启动一次（自动建虚拟环境并装依赖），再运行本脚本。
  pause
  exit /b 1
)

rem --- 已存在同名服务则先停再重装 ---
"%NSSM%" status %SERVICE% >nul 2>&1
if not errorlevel 1 (
  echo 服务 %SERVICE% 已存在，先停止并移除后重新注册...
  "%NSSM%" stop %SERVICE% >nul 2>&1
  "%NSSM%" remove %SERVICE% confirm
)

if not exist "%ROOT%\data\logs" mkdir "%ROOT%\data\logs"

rem --- 注册服务 ---
"%NSSM%" install %SERVICE% "%ROOT%\.venv\Scripts\python.exe" "run.py"
if errorlevel 1 (
  echo [错误] 服务注册失败，请检查上方 NSSM 输出。
  pause
  exit /b 1
)
"%NSSM%" set %SERVICE% AppDirectory "%ROOT%"
"%NSSM%" set %SERVICE% DisplayName "NetOps Lite 网络智能运维助手"
"%NSSM%" set %SERVICE% Description "单机版网络智能运维助手（FastAPI+SQLite），Web 界面默认 http://127.0.0.1:8765"
rem 开机自启
"%NSSM%" set %SERVICE% Start SERVICE_AUTO_START
rem 服务模式不自动打开浏览器
"%NSSM%" set %SERVICE% AppEnvironmentExtra NETOPS_NO_BROWSER=1
rem 崩溃自动重启：退出后 5 秒重启，10 秒内反复崩溃则节流
"%NSSM%" set %SERVICE% AppExit Default Restart
"%NSSM%" set %SERVICE% AppRestartDelay 5000
"%NSSM%" set %SERVICE% AppThrottle 10000
rem 日志重定向与轮转（单文件 10MB，保留轮转文件）
"%NSSM%" set %SERVICE% AppStdout "%ROOT%\data\logs\service-stdout.log"
"%NSSM%" set %SERVICE% AppStderr "%ROOT%\data\logs\service-stderr.log"
"%NSSM%" set %SERVICE% AppStdoutCreationDisposition 4
"%NSSM%" set %SERVICE% AppStderrCreationDisposition 4
"%NSSM%" set %SERVICE% AppRotateFiles 1
"%NSSM%" set %SERVICE% AppRotateOnline 1
"%NSSM%" set %SERVICE% AppRotateBytes 10485760

echo.
echo 服务 %SERVICE% 已注册（开机自启、崩溃自动重启）。
echo 日志：%ROOT%\data\logs\service-stdout.log / service-stderr.log
echo 正在启动服务...
"%NSSM%" start %SERVICE%
echo.
echo 完成。浏览器打开 http://127.0.0.1:8765 登录使用。
echo 提醒：服务自启后需管理员登录一次解锁设备凭证密钥，
echo       定时巡检/探活（含 SNMP）才能解密凭证正常采集。
echo 卸载服务：以管理员身份运行 scripts\uninstall-service.bat
pause
endlocal
