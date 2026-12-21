# 架构说明（NetOps Lite）

给二次开发/调优的人看：模块怎么分、数据怎么流、安全红线怎么落地、
新厂商/新工具怎么扩展。部署问题看 [DEPLOY.md](DEPLOY.md)。

## 总体形态

单进程单机应用：FastAPI 后端同时托管前端单页，SQLite 存结构化数据，
配置备份存本地文件，设备采集走 SSH 或 Console 串口，大模型走 HTTP API（本地 Ollama 或云端）。
无消息队列、无外部服务依赖，`python run.py` 一个进程跑全部。

```
浏览器（static/index.html 单页）
        │  HTTP / JSON + WebSocket 终端（session cookie 鉴权）
        ▼
app/main.py ── FastAPI 路由层（双角色鉴权/登录锁定、参数校验、组装响应）
   ├── app/inspection.py ── 巡检引擎（模板/并发采集/规则判定/趋势/导出/拓扑/批量备份）
   ├── app/scheduler.py ─── 进程内定时调度（巡检/备份/报表计划，30 秒轮询）
   ├── app/discovery.py ─── 网段扫描发现（TCP 探测 + SSH banner 识别厂商）
   ├── app/devices_io.py ── CSV 批量导入 + 定时探活（离线/恢复触发告警）
   ├── app/alerts.py ────── 告警中心（去重/确认/恢复/静默）+ 邮件/Webhook 通知
   ├── app/compliance.py ── 配置合规基线检查（正则规则库 + 加权得分）
   ├── app/deploy.py ────── 配置下发门禁（回滚点/二次确认/校验/一键回滚）
   ├── app/playbooks.py ─── 6 个故障剧本（只读检查 + 判定 + 处置建议）
   ├── app/kb.py ────────── 知识库（PDF/TXT/MD 切块，向量/BM25 检索）
   ├── app/reports.py ───── 周报/月报汇总与导出
   ├── app/monitor.py ───── 流量（CLI 计数器差值）/光功率监控
   ├── app/agent.py ─────── 对话 Agent（只读工具 + propose_command 变更提案 + 白名单 + 知识库引用）
   ├── app/approvals.py ─── 命令分级与审批（只读直达/变更待批/高风险二次确认/灾难级硬拦截，工作台与 Agent 共用）
   ├── app/console_service.py Console 捕获/开局/密码恢复/终端会话与审计
   ├── app/llm.py ───────── LLM 适配层（OpenAI 兼容 / Anthropic 双协议）
   ├── app/crypto.py ────── 主密码哈希、凭证加解密、多管理员密钥包装
   ├── app/db.py ────────── SQLite 数据层（data/netops.db，老库平滑迁移）
   └── app/devices/ ─────── 采集层
        ├── transport.py   Transport 抽象：SSH / Serial / Mock（按 connection_type 选择）
        ├── serial_transport.py pyserial 串口、独占锁、MockSerialTransport、raw 会话
        ├── console_protocol.py 四厂商登录状态机/提示符/波特率探测/开局命令/恢复引导/开机日志规则
        ├── templates.py   各厂商只读命令模板 + netmiko 驱动类型
        ├── parsers.py     回显文本 → 结构化字段的正则解析器
        └── mock_data.py   演示设备回显数据
        │
        ├── SSH / Console 串口 ──► 交换机 / 路由器（华为/华三/锐捷/思科）
        └── HTTP ─► Ollama 本地 / OpenAI / Anthropic / 自定义兼容 API
```

## 模块职责

| 模块 | 职责 | 改它时注意 |
|---|---|---|
| `run.py` | 启动入口：端口（`NETOPS_PORT`）、监听 127.0.0.1、开浏览器 | 监听地址是安全决定，不要改 0.0.0.0 |
| `app/main.py` | 全部 HTTP 接口、双角色鉴权/登录锁定/session、设置读写、整站备份恢复 | 新接口加在这里；写操作走 require_admin 并写审计 |
| `app/db.py` | 建表与数据访问（含 Console 会话/捕获表、`command_approvals` 审批单表）、老库加列迁移（MIGRATION_COLUMNS） | 数据目录由 `NETOPS_DATA_DIR` 决定，默认 `data/`；新列走迁移清单，新表用 `CREATE TABLE IF NOT EXISTS` 老库自动建 |
| `app/scheduler.py` | 定时计划计算与到期执行（防重复、无密钥跳过留痕） | 凭证密钥由管理员登录后驻留内存传入 |
| `app/alerts.py` | 告警产生/去重/恢复、SMTP 与四种 Webhook 通知 | 通知失败不抛异常；内网地址不走代理 |
| `app/compliance.py` | 合规规则种子与判定（剔除否定/注释行防误判） | seed 不覆盖用户改过的规则 |
| `app/deploy.py` | 下发门禁全流程 + 危险命令清单（`dangerous_command_label`） | **批量变更红线所在**：大模型只有 draft_config，无执行权；危险清单与 approvals 共用同一份 |
| `app/playbooks.py` | 剧本定义与判定 | 参数白名单校验防命令注入；判定不了降级 info 不误报 |
| `app/kb.py` | 文档切块、Ollama embedding / BM25 双路检索 | 无 Ollama 自动降级并标记 embed_status |
| `app/monitor.py` | 流量差值采样、光功率采集与告警 | 计数器回绕记 0 并注明 |
| `app/crypto.py` | PBKDF2 主密码哈希、主密码派生 Fernet 密钥、凭证加解密 | 改派生参数会让已存凭证解不开，慎改 |
| `app/inspection.py` | 线程池并发巡检、规则判定（阈值/异常分级）、LLDP 拓扑构建 | 阈值默认值与设置页联动 |
| `app/agent.py` | 工具定义与实现、白名单校验、Agent 工具调用循环、`tool_calls` 明细组装 | **只读红线所在**，见下；变更只能经 `propose_command` 建审批单 |
| `app/approvals.py` | 命令三级分级、审批单建单/批准执行/拒绝/惰性过期、工作台设备状态摘要 | **单条变更红线所在**：分级口径单一事实源（复用 agent 白名单 + deploy 危险清单，不复制清单）；全部动作写审计 |
| `app/llm.py` | 提供方配置解析、双协议请求/响应转换、测试连接、Key 掩码 | 新提供方优先走 OpenAI 兼容协议 |
| `app/devices/transport.py` | Transport 抽象：run_command（只读）/ send_config（变更，仅下发流程） | 上层只依赖接口；按 connection_type 选 SSH/Serial/Mock |
| `app/console_service.py` | Console 捕获、开局向导、密码恢复、终端录制与审计 | 最高权限通道：仅管理员、独占锁、空闲超时、密码脱敏 |
| `app/devices/console_protocol.py` | 登录状态机、提示符、波特率探测、开局命令、恢复步骤、开机日志规则 | 改提示符/登录流程必须配模拟回显测试 |
| `app/devices/serial_transport.py` | pyserial 真串口与 Mock 串口、独占锁、raw 会话 | Mock 与真串口共用状态机代码路径 |
| `app/devices/templates.py` | 厂商 → netmiko 类型 + 各采集项只读命令 | 新厂商从这里加 |
| `app/devices/parsers.py` | CPU/内存/接口/路由/日志/LLDP/环境回显解析 | 改解析必须配测试用例 |
| `app/devices/mock_data.py` | 3 台 SSH 演示设备 + 1 台 Console 演示机的回显与预置异常 | 演示与真机同路径，改采集逻辑要同步 |
| `app/static/index.html` | 前端单页：7 分组导航 + 组内子页签（见下「前端结构」），原 14 视图中对话并入智能运维工作台 | 无构建、无 CDN，原生 JS + SVG；只读角色隐藏写按钮 |

## 前端结构（v1.2.0）

导航为顶层 7 分组、组内子页签（`NAV_GROUPS` 定义，`switchView` 按视图反查所属组；
单视图的组不显示子页签条；旧 `chat` 视图名保留为兼容别名，跳工作台对话区）：

| 分组 | 子页签（视图） |
|---|---|
| 总览 | 总览看板 |
| 智能运维 | 智能运维工作台（导航带待审批角标，30 秒轮询刷新） |
| 设备 | 设备纳管、Console 直连 |
| 巡检监控 | 巡检中心、性能监控、故障剧本 |
| 配置拓扑 | 配置管理、拓扑图 |
| 告警报表 | 告警中心（带未读角标）、报表中心、知识库 |
| 系统 | 日志、审计日志、系统设置 |

### 智能运维工作台三区

顶部：当前设备选择、连接状态、设备状态摘要（`GET /api/workbench/device-status/{id}`：
在线状态/最后在线、最近巡检 CPU/内存/异常数、该设备待审批单数；无巡检数据时字段如实为空）。

- **左：Agent 对话区**（原对话助手，`view-chat` 容器并入工作台）。提问自动带当前设备
  上下文；回答是视觉主角，`tool_calls` 明细退为紧凑活动流：连续成功只读命令
  合并为一行，展开看命令/设备/关键字段/摘要；失败、警告、拦截、无权或含异常
  的条目单独醒目呈现；待审批命令内嵌紧凑审批行，可直接在对话区批准/拒绝。
- **右上：终端区**。SSH 设备显示命令转录流（手动命令与 Agent 只读/提案动作按时间
  追加，Agent 结果为摘要截断）；Console 设备显示交互终端，与「设备 → Console 直连」
  页**共享同一条 WebSocket 串口会话**（`consoleWs` + `consoleTermOwner` 标记归属，
  同一串口不能双占，两处输出同步，切到其他设备时提示会话冲突、需先断开）。
  终端下方是手动命令框，经 `POST /api/workbench/exec` 走服务端分级审批；
  串口被终端占用期间手动命令不能同时执行，界面有提示。
- **右下：状态与审批区**。待审批队列（可切换当前设备/全部设备）+ 最近已处理；
  管理员可批准（批准即执行并回显结果）/拒绝（可填理由），只读角色只能看。

布局：宽屏左右分栏（对话 | 终端+审批上下叠），窄屏（媒体查询断点）切换为
「对话 / 终端 / 状态与审批」三页签，状态与审批页签带待审批角标。
状态色统一口径：成功绿、警告橙、危险红、待审批黄、信息蓝。

## 核心数据流

### 巡检

```
前端点「一键巡检」
  → main.py 校验登录，取台账设备（凭证用会话内密钥解密）
  → inspection.py 线程池并发，每台设备一个 Transport
  → transport.collect() 按 templates.py 模板逐项跑只读命令
      （version/cpu/memory/interfaces/routes/log/lldp/environment，
        单项失败不中断，错误写进该项回显）
  → parsers.py 把回显解析成结构化字段
  → 规则判定：CPU/内存超阈值、接口 down、错包、日志 error 关键词等 → 异常清单（分级）
  → 原始回显 + 结构化结果 + 异常落库（inspections / inspection_results）
  → 前端渲染报告（总览 / 每台详情 / 异常 / 原始回显）
```

Console 设备与 SSH 设备共用同一 Transport 接口：串口层先经登录状态机
（用户名/密码/特权/改密/分页关闭/提示符判定）建立会话，再逐条执行模板命令；
同一串口独占锁定，终端/捕获/巡检冲突时明确报错。交互终端走 WebSocket raw 通道，
不经 Agent 白名单（管理员直连），但全程录制审计、密码脱敏、空闲超时断开；
Agent 与巡检经 Console 时仍只走 run_command 白名单与模板命令，
单条配置变更经命令审批批准后走同一串口通道执行，批量变更仍只能经 deploy 下发门禁
或开局向导的确认流程。

配置备份是独立流程：拉 `config` 模板命令回显 → 存
`data/configs/<设备>/时间戳` 文件 → `config_backups` 表记索引；
diff 由 `difflib` 生成，前端高亮增删行。
拓扑由最近巡检的 LLDP 解析结果构建节点/链路，邻居名与台账设备名匹配则合并节点。

### 对话排障

```
用户在工作台提问（自动带当前设备上下文） → main.py → agent.run_agent()
  → llm.py 按设置页提供方组装请求（带 9 个工具的 schema）
  → 模型返回 tool_call → agent.py 执行对应工具 → 结果回喂模型 → 循环至最终回答
  → 回答连同 tool_calls 明细返回前端，渲染为紧凑活动流并在终端转录流留痕
```

工具共 9 个：8 个只读工具 `list_devices`、`get_device_status`、`run_readonly_command`、
`get_config`、`diff_config`、`get_topology`、`search_inspection`、`search_kb`，
加 1 个变更提案工具 `propose_command(device_id, command_sequence, reason,
target_interface/target_context, verification_commands)`——它不执行变更，
只调用 `approvals.submit_command(source="agent")` 建序列审批单（只读时直接
执行、危险时拦截、缺目标上下文返回 `needs_input` 不建单、只读角色提案被拒），
把完整序列、回退与 `kind/approval_id` 以 JSON 回喂模型。系统提示词与回答
后处理共同要求结论先行、关键发现带数字、异常与下一步齐全，不倾倒回显，
批准前不得声称已执行。
设备为 Console 连接时 run_readonly_command 自动走串口，白名单不变。

返回结构：`{reply, tool_trace, tool_calls, llm_available, citations}`。
`tool_calls` 与旧字段 `tool_trace` 同内容，每条明细除旧字段
`{tool/name, args, status, result_preview/output_summary, approval_id}` 外，
还含 `classification/key_fields/error_classification/parse_status/attention`
及提案的完整 `approval` 对象；status 取值
`ok | warning | pending（提案待审批）| blocked（危险拦截）| forbidden（只读角色提案被拒）| error`，
`approval_id` 仅 propose_command 建单时非空。前端紧凑活动流与转录流只消费
这一明细，不解析回答文本；对话区展开详情只给摘要与关键字段，完整回显在
终端与审计中核对。

### 命令策略与序列审批（v1.5 起，v1.7 风险分级）

手动命令、Agent、巡检模板、剧本与配置下发共用
`app/command_policy.py` 作为单一事实源：只读白名单与管道过滤、风险分级清单、整段配置解析（`parse_config_text`：注释/提示符/行号/回显头剥离，存疑行标出）、
四厂商提示符视图判定、常用命令—视图规则、序列规范化/自动补全、校验命令
与回退序列生成都在这里，不再各处复制清单。

| 分级 | 判定 | 处理 |
|---|---|---|
| `readonly` | display/show/ping/tracert/traceroute，且管道段仅为 include/exclude/begin/count/section | 直接执行，不建单，写审计 |
| `change`（低/中风险） | 常规配置变更（接口/VLAN/路由/ACL 等）与描述/sysname/保存等小影响变更 | 建待审批单，逐行风险标签，批准后按序执行 |
| `change`（高风险） | reload/reboot、删/擦普通文件、覆盖启动配置、删路由协议、关远程管理、拼接/重定向/管道到变更 | 建待审批单，批准时二次确认（已知风险） |
| `dangerous`（灾难级） | format、factory-reset、reset saved-configuration、删启动配置/系统镜像、clear configuration、initialize、控制字符 | 硬拦截、不建单，对话区明示原因与本地控制台替代路径 |
| `needs_input` | 裸 `ip address/shutdown` 等缺目标接口/上下文 | 事前拦截、不建单，返回建议序列与缺失字段，绝不编造接口 |

```
手动命令 / Agent propose_command
  → command_policy.normalize_sequence（视图校验、自动补全、回退生成）
  → readonly: 直接执行；needs_input/blocked: 不建单；change: 建序列审批单
管理员批准 → transport.execute_sequence（Console/SSH/Mock 同一接口）
  → 每行发送前核对提示符视图；失败立即停，后续行 skipped
  → 成功后跑只读 verification_commands；逐行结果落库
回退 → POST /api/approvals/{id}/rollback-proposal 只生成新 pending 单
```

提示符判定只把已知子视图后缀当子视图，主机名含连字符（如
`[CONSOLE-HW]`、`[CORE-SW-01]`）仍是系统视图；`[HUAWEI-Vlanif1]`、
`[HUAWEI-vlan100]`、`[HUAWEI-ospf-1]` 等才进入对应子视图。未知命令不
误拦，只给警告；已知命令视图不符时自动补导航或事前要求补全。

审批单表 `command_approvals` 在原字段外新增 `sequence_json`、
`execution_json`、`rollback_json`，老库启动自动补列；老单批准前重新
规范化，缺上下文时保持 pending 并返回 400。API 入口
`POST /api/workbench/exec` 与 `POST /api/approvals` 共用同一逻辑，支持
`command_sequence/target_interface/target_context/verification_commands`。

交互终端 WebSocket 双向二进制帧原样转发字节（兼容旧文本帧），前端以
屏幕状态机处理退格回显、ANSI 光标与清行；退格模式华为/华三默认 BS
`0x08`、思科/锐捷默认 DEL `0x7F`，可切换并持久化，多行粘贴逐行节流。

### 配置下发（批量变更通道）

```
前端创建任务（标题+配置片段+目标设备）
  → deploy.validate_config 拦截灾难级命令（format/恢复出厂/删启动配置），高风险警告标注
  → 管理员输入「确认下发」二次确认（路由层校验）
  → 逐台：backup_one 存回滚点 → transport.send_config 下发
          → 拉当前配置与回滚点 diff + 逐行校验下发行是否生效
  → 结果落库 + 审计；失败/误改可一键回滚（回滚点全文下发+校验）
大模型 draft_config 只生成草案文本，永远不进执行路径。
```

### 定时计划与告警

调度线程每 30 秒查到期计划（执行前先推进 next_run_at 防重复），
凭证密钥取自管理员登录后驻留内存的副本；无人登录则跳过并记录原因。
巡检异常/探活离线/光功率超阈/合规高危统一进 alerts.raise_alert
（dedup_key 去重），再按级别门槛与静默时段发邮件/Webhook。

## 只读红线如何落地

四层防线，改代码时不要削弱任何一层：

1. **工具层**：Agent 只有只读工具 + `propose_command` 提案工具，没有任何
   直接写设备配置的工具——变更提案必须经管理员在审批队列批准才执行；
   巡检/备份命令全部来自 `templates.py` 的只读模板。
2. **命令白名单**（`command_policy`）：模型自由生成的只读命令首词须在
   `display/show/ping/tracert/traceroute` 内；管道只允许
   include/exclude/begin/count/section 过滤段逐段校验，重定向、拼接、
   命令替换与管道到变更按高风险走审批，灾难级硬拦截并记录日志。
3. **命令分级审批**（`approvals.classify_command`）：工作台手动命令与 Agent 提案
   同一口径——只读直达、变更待批（高风险二次确认）、灾难级硬拦截可见、拼接拆行审批；只读角色不可提案/审批
   （后端 403）；审批单默认 30 分钟过期。批量下发仍走 deploy 门禁，两条通道互不替代。
4. **凭证与权限**：设备密码、云端 API Key 以主密码派生密钥 Fernet 加密存储，
   明文只在服务端内存会话中短暂存在；服务只监听 127.0.0.1；
   建议设备侧再开只读账号，形成第五层。

每次命令执行与拦截、审批提案/批准/拒绝/过期、登录、巡检、备份、设置变更都写 `audit_logs`。

## LLM 双协议适配

`app/llm.py` 对上层暴露统一接口，内部两种协议：

- **OpenAI 兼容**（Ollama / OpenAI / 自定义）：`POST {base_url}/chat/completions`，
  `tools` + `tool_calls` function calling。Ollama 走其 `/v1` 兼容端点，
  与云端共用代码路径。
- **Anthropic**：`POST {base_url}/v1/messages`，`x-api-key` 头，
  `tool_use` / `tool_result` 内容块与内部统一格式互转。

提供方配置解析顺序：设置页保存值 > 环境变量 `NETOPS_LLM_*` > 内置默认值。
模型不支持工具调用时，Agent 降级为普通对话并在回答中明确说明，
不会编造设备数据。错误（超时/鉴权/模型不存在）统一转中文提示。

模型自助拉取（v1.4.0）：设置页「获取模型列表」走管理员接口
`POST /api/llm/models`，用页面当前 BaseURL 与 Key（留空用已保存 Key，
不回传明文）实时请求提供方：Ollama `GET /api/tags`、OpenAI/自定义
`GET {base}/models`（Bearer）、Anthropic `GET /v1/models`
（`x-api-key` + `anthropic-version`，自动分页）；结果在页面可搜索点选，
失败按鉴权/地址或接口不支持/超时/连接等分类给中文提示且不阻塞手动填写。
Ollama 下载走后台任务 + 轮询：`POST /api/llm/ollama/pull` 启动守护线程
流式读取 `/api/pull` NDJSON 进度并汇总各层字节，`GET .../pull/{id}`
查百分比/状态，`POST .../pull/{id}/cancel` 取消；同一时间只跑一个下载，
完成后前端自动刷新本地列表并选中。模型列表获取与下载开始/完成/失败/取消
均写审计，只读角色不可调用。

## 如何扩展

### 新增厂商（以中兴为例）

1. `app/devices/templates.py` 的 `VENDORS` 加一项：`label`、netmiko
   `netmiko_type`（查 netmiko 支持列表）、各采集项只读命令
   （version/cpu/memory/interfaces/routes/log/lldp/environment/config 九项）。
2. `app/devices/parsers.py` 按该厂商回显格式补解析分支
   （先拿真实回显样本，脱敏后写成测试用例）。
3. 前端台账表单的厂商下拉加选项（`app/static/index.html`）。
4. `tests/test_core.py` 加解析用例，跑通全部测试再提交。

### 新增 Agent 工具

在 `app/agent.py` 里：写工具实现函数 → 注册进 `TOOLS_IMPL` →
在 `TOOLS_SCHEMA` 加 schema（名称、描述、参数）。
工具内若要下发设备命令，只读命令必须先过 `validate_readonly_command` 并写审计；
变更命令不得直接执行，只能经 `approvals.submit_command` 建审批单。
新增工具还要在前端 `TOOL_LABEL` 加中文名，紧凑活动行才能正确显示。

### 调巡检规则/阈值

阈值默认值在设置中管理（设置页可改）；新增判定规则改
`app/inspection.py` 的规则判定部分，并补测试。

## 测试

```bash
python -m unittest discover -s tests -v
```

覆盖（220 个用例）：回显解析器、白名单、加密、巡检规则与模板、
调度计算、扫描/导入/探活、告警去重与通知格式、合规判定、下发+回滚全流程、
6 剧本判定、知识库导入检索、报表汇总、流量差值、光功率告警、
Anthropic 协议转换与 tool_use 解析；Console 四厂商登录状态机、提示符/分页、波特率探测、串口独占锁、开局命令、开机日志规则、Console API/终端权限，socat 虚拟串口对上的真实 pyserial 通道；以及命令分级与审批全流程
（`tests/test_approvals.py` 三级分级与审批全流程；
`tests/test_v150_regression.py` 14 个：S5700 三个真机失败夹具、模拟改 IP
序列审批/校验/回退、失败停行、老单兼容、终端字节流、Agent 质量与 DOM 冒烟）。改解析器、白名单、协议适配、
下发/合规/剧本/审批分级判定逻辑时必须同步补/改用例。


## 平台日志（v1.7）

`app/platform_log.py` + SQLite 表 `platform_logs`：结构化事件（时间、级别、
类型、操作者、设备、摘要、详情 JSON、关联类型/ID、耗时 ms），覆盖命令
执行、审批（提案/批准/拒绝/过期/执行结果）、报错与异常堆栈、登录权限、
模型调用（提供方/模型/耗时/成败，不记 Key 与完整提示词）、配置变更、
系统启停。既有 `db.audit()` 自动镜像汇入，关键路径显式 `record()` 补
结构化详情；密码/Key/community 落库前脱敏。接口 `GET /api/logs`
（筛选分页，管理员全量、只读仅本人）、`GET /api/logs/export`
（JSON/CSV，字段稳定供调优）、`POST /api/logs/cleanup`（管理员）；
保留策略设置 `log_retention_days`（默认 90）/ `log_max_rows`
（默认 50000），启动与手动清理时按策略删除最旧。审计日志保留人读流水，
与平台日志分工不重复造。
