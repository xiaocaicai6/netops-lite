# 参与开发（CONTRIBUTING）

欢迎提 Issue 和 PR。项目定位：单机运行、只读优先的网络运维助手，
改动请守住这条红线——**不给 Agent 增加变更执行能力，
不削弱命令白名单，不把服务默认暴露到局域网**。

## 本地开发

```bash
git clone <仓库地址> netops-lite && cd netops-lite
python -m venv .venv
.venv\Scripts\activate        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python run.py                  # http://127.0.0.1:8765
```

- Python 3.11+；Windows 骁龙 X 用 ARM64 版。
- 开发调试优先用**演示模式**（载入演示设备），不要拿生产设备试新代码；
  演示设备与真机走同一代码路径，足够验证巡检/报告/拓扑/diff/对话工具链。
- 运行时数据在 `data/`（已被 `.gitignore` 排除），不要提交数据库、
  配置备份、`.env` 或任何真实凭证/回显。贴回显到 Issue 前务必脱敏
  （真实 IP、账号、配置细节打码）。

## 跑测试

```bash
python -m unittest discover -s tests -v
```

提交前必须全部通过。以下改动必须同步补/改测试用例：

- 回显解析器（`app/devices/parsers.py`）：附脱敏回显样本
- 命令白名单（`app/agent.py`）：放行与拦截各有用例
- LLM 协议适配（`app/llm.py`）：请求转换与响应解析
- 巡检规则（`app/inspection.py`）、加密（`app/crypto.py`）
- 调度/告警/合规/下发/剧本/知识库/报表/监控逻辑（对应 tests/test_*.py）

## 代码约定

- 后端 Python，前端原生 JS 单页（`app/static/index.html`），
  不引入构建工具和外部 CDN，保持离线可用。
- 新增依赖前先确认有 Windows ARM64 wheel，且确有必要；
  能用标准库解决的不要加依赖。
- 新厂商、新工具的扩展方法见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#如何扩展)。
- 用户可见文案用中文；错误提示要说清原因和下一步怎么办，不抛原始堆栈给用户。

## 提交规范

- 一个提交只做一件事；提交信息格式：`类型: 简述`，
  类型用 `feat`（新功能）/ `fix`（修复）/ `docs`（文档）/
  `refactor`（重构）/ `test`（测试）/ `chore`（杂项）。
  例：`fix: 华三内存回显解析兼容 V7 格式`
- 功能变更同步更新 `CHANGELOG.md` 的未发布/对应版本条目；
  部署方式变化同步更新 `docs/DEPLOY.md`。
- 提 PR 时说明：改了什么、怎么验证的（测试结果/演示模式截图）、
  是否影响数据格式或已存凭证的解密。

## 报问题（Issue）

请带上：操作系统与 Python 版本、厂商/型号/固件版本（涉及设备时）、
复现步骤、页面报错原文或审计日志片段、脱敏后的命令回显（如解析问题）。
