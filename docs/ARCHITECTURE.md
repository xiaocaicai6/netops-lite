# 架构说明（天枢智能运维 Tianshu Ops）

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
   ├── app/alerts.py ────── 告警中心（去重/收敛/确认/恢复闭环/趋势）+ 邮件/Webhook 通知
   ├── app/config_drift.py 配置漂移（归一化哈希/基线/diff/平台变更判定）
   ├── app/compliance.py ── 配置合规基线检查（正则规则库 + 加权得分）
   ├── app/deploy.py ────── 配置下发门禁（回滚点/二次确认/校验/一键回滚）
   ├── app/playbooks.py ─── 6 个内置剧本 + 自定义剧本（只读步直达/提案步不执行）+ 剧本对话上下文
   ├── app/knowledge.py ─── 知识沉淀（巡检草稿/对话笔记/结构化条目/升级剧本）
   ├── app/followups.py ─── Agent 后续命令建议（场景规则/模型建议校验）
   ├── app/kb.py ────────── 知识库（手册切块向量/BM25 + 结构化条目合并检索）
   ├── app/reports.py ───── 周报/月报汇总与导出
   ├── app/monitor.py ───── 流量（计数器差值）/光功率监控（SNMP/CLI 双通道）
   ├── app/snmp.py ──────── SNMP v2c/v3 采集通道（pysnmp，失败回退 CLI）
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
        ├── snmp_oids.py   四厂商 SNMP OID 映射 + 纯解析（聚合/光功率换算/LLDP）
        ├── mock_syntax.py 四厂商配置命令语法判定（dry-run 预演）
        └── mock_data.py   演示设备回显数据（含思科预演模拟）
        │
        ├── SSH / Console 串口 / SNMP(UDP 161) ──► 交换机 / 路由器（华为/华三/锐捷/思科）
        └── HTTP ─► Ollama 本地 / OpenAI / Anthropic / 自定义兼容 API
```

## 模块职责

| 模块 | 职责 | 改它时注意 |
|---|---|---|
| `run.py` | 启动入口：端口（`NETOPS_PORT`）、监听 127.0.0.1、开浏览器 | 监听地址是安全决定，不要改 0.0.0.0 |
| `app/main.py` | 全部 HTTP 接口、双角色鉴权/登录锁定/session、设置读写、整站备份恢复 | 新接口加在这里；写操作走 require_admin 并写审计 |
| `app/db.py` | 建表与数据访问（含 Console 会话/捕获表、`command_approvals` 审批单表）、老库加列迁移（MIGRATION_COLUMNS） | 数据目录由 `NETOPS_DATA_DIR` 决定，默认 `data/`；新列走迁移清单，新表用 `CREATE TABLE IF NOT EXISTS` 老库自动建 |
| `app/scheduler.py` | 定时计划计算与到期执行（防重复、无密钥跳过留痕）；每轮顺带拓扑刷新、变更窗口提醒、每日快照与心跳更新 | 凭证密钥由管理员登录后驻留内存传入；拓扑刷新独立线程不阻塞调度；快照不需密钥 |
| `app/alerts.py` | 告警产生/去重/5 分钟收敛（呈现分组+通知抑制、升级突破）/恢复闭环（[已恢复] 同渠道含时长、仅已通知才发）/趋势点名、SMTP 与四种 Webhook 通知 | 通知失败不抛异常；内网地址不走代理；恢复判定只认已评估类别 |
| `app/config_drift.py` | 配置归一化（易变行剥离）+ SHA256、config_baselines 基线、漂移事件/diff 掩码、平台变更解释（显式标记或 72h 记录兜底） | 挂全部配置拉取路径；巡检不拉配置，靠定时备份触发 |
| `app/compliance.py` | 合规规则种子与判定（剔除否定/注释行防误判） | seed 不覆盖用户改过的规则 |
| `app/deploy.py` | 下发门禁全流程 + 危险命令清单（`dangerous_command_label`） | **批量变更红线所在**：大模型只有 draft_config，无执行权；危险清单与 approvals 共用同一份 |
| `app/playbooks.py` | 剧本定义与判定 | 参数白名单校验防命令注入；判定不了降级 info 不误报 |
| `app/kb.py` | 文档切块、Ollama embedding / BM25 双路检索 | 当前通道为 Ollama 才向量化，否则降级 BM25 并标记 embed_status |
| `app/monitor.py` | 流量差值采样、光功率采集与告警（SNMP 优先、失败回退 CLI，via 标注） | 计数器回绕记 0 并注明 |
| `app/snmp.py` | SNMP v2c/v3 authPriv 同步封装（专用线程独立 event loop 桥接 pysnmp asyncio）、配置解析、巡检/流量/光功率/探活/LLDP 高层采集 | 失败抛中文 SnmpError 供上层回退；单台总时长上限防阻塞；凭证解密需管理员已登录 |
| `app/devices/snmp_oids.py` | 标准 MIB 与四厂商私有 OID 映射、纯函数解析（多实体聚合、光功率换算、LLDP 行解析） | 未核实 OID 不编造（锐捷光功率/内存当前值），注释标注可信度与待真机核实项 |
| `app/crypto.py` | PBKDF2 主密码哈希、主密码派生 Fernet 密钥、凭证加解密 | 改派生参数会让已存凭证解不开，慎改 |
| `app/inspection.py` | 线程池并发巡检、静态阈值规则判定、趋势/导出/批量备份；拓扑入口委托 topology.py | 阈值默认值与设置页联动；基线判定在 metrics.py 叠加，不改静态规则 |
| `app/metrics.py` | 采集数据历史化（metric_samples 逐点入库/30 天清理/趋势序列）+ 自基线画像（mean+3σ 偏离、光功率斜率回归） | 当前值不计入基线样本（先判定后入库）；接口错包为累计值只记录不参与偏离判定 |
| `app/topology.py` | 拓扑自动化：LLDP 定时/手动刷新、topology_links 持久化与 stale、邻居自动匹配/认领、变化事件 | 刷新失败不标 stale；事件只在状态跃迁产生 + 1 小时冷却防刷屏 |
| `app/agent.py` | 工具定义与实现、白名单校验、Agent 工具调用循环、`tool_calls` 明细组装 | **只读红线所在**，见下；变更只能经 `propose_command` 建审批单 |
| `app/approvals.py` | 命令三级分级、审批单建单/批准执行（执行后备份更新漂移基线）/拒绝/惰性过期（窗口单除外）、dry-run 预演、变更窗口设置/改期/到点提醒、工作台设备状态摘要 | **单条变更红线所在**：分级口径单一事实源；窗外批准拒绝保留挂单；全部动作写审计 |
| `app/change_window.py` | 变更窗口纯时间逻辑：HH:MM 校验、跨零点区间、下个窗口、错过判定（本机本地时间） | 无 DB 依赖，approvals/scheduler/测试共用 |
| `app/snapshots.py` | 数据快照：VACUUM INTO + configs zip、按原因轮转、每日调度判定、一键恢复（恢复前自动快照） | 路径动态读 db.DATA_DIR；失败留痕 snapshot_last_error |
| `app/health.py` | 健康自检分项（DB 可写/磁盘/调度心跳/串口/LLM 通道/快照）与未登录基础存活 | 不回凭证/Key/BaseURL；详情需登录（main 分级） |
| `app/reports.py` | 周报/月报汇总（变更/漂移/拓扑/基线/知识/告警趋势/环比）+ md/html 导出 | 趋势消费 alerts.alert_trends；上期无数据不编造 |
| `scripts/upgrade.py` | 升级核心：记录版本/提交→自带快照→pull→pip→冒烟→启动自检→失败回滚 | 自带快照实现不依赖 app 新模块（旧版可升级）；bat 仅转发 |
| `app/llm.py` | 多通道档案（`llm_channels`）与当前通道解析、双协议请求/响应转换、测试连接与健康落库、Key 掩码 | 新提供方优先走 OpenAI 兼容协议；所有 LLM 用途统一走当前通道 |
| `app/devices/transport.py` | Transport 抽象：run_command（只读）/ send_config（变更，仅下发流程） | 上层只依赖接口；按 connection_type 选 SSH/Serial/Mock |
| `app/console_service.py` | Console 捕获、开局向导、密码恢复、终端录制与审计 | 最高权限通道：仅管理员、独占锁、空闲超时、密码脱敏 |
| `app/devices/console_protocol.py` | 登录状态机、提示符、波特率探测、开局命令、恢复步骤、开机日志规则 | 改提示符/登录流程必须配模拟回显测试 |
| `app/devices/serial_transport.py` | pyserial 真串口与 Mock 串口、独占锁、raw 会话 | Mock 与真串口共用状态机代码路径 |
| `app/devices/templates.py` | 厂商 → netmiko 类型 + 各采集项只读命令 | 新厂商从这里加 |
| `app/devices/parsers.py` | CPU/内存/接口/路由/日志/LLDP/环境回显解析 | 改解析必须配测试用例 |
| `app/devices/mock_data.py` | 3 台 SSH 演示设备 + 1 台 Console 演示机的回显与预置异常；思科数据仅供预演不进演示清单 | 演示与真机同路径，改采集逻辑要同步 |
| `app/devices/mock_syntax.py` | 四厂商常见配置命令语法判定（ok/可疑/模拟未覆盖），只管语法不管视图顺序 | 未知命令绝不判 ok；错厂商语法给正确写法提示 |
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
  → inspection.py 线程池并发；配了 SNMP 的设备先经 snmp.py 采
      version/cpu/memory/interfaces/lldp/optical/traffic（失败整台回退），
      剩余项（routes/log/environment 等）再走 CLI Transport；
      全部被 SNMP 覆盖时不打开 CLI 会话。data.via 逐项标注通道
  → transport.collect() 按 templates.py 模板逐项跑只读命令
      （version/cpu/memory/interfaces/routes/log/lldp/environment，
        单项失败不中断，错误写进该项回显）
  → parsers.py 把回显解析成结构化字段
  → 规则判定：CPU/内存超阈值、接口 down、错包、日志 error 关键词等 → 异常清单（分级）
  → 自基线判定（metrics.py，静态阈值之外叠加）：14 天 mean+3σ 偏离、
      光功率 7 天斜率劣化 → 同构异常并入清单，基线摘要进 data.baseline
  → 指标逐点入 metric_samples（cpu/mem/光功率/接口错包，保留 30 天）；
      LLDP 邻居同步 topology_links（变化事件信息级进告警中心）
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
配置漂移（v1.9.1，`app/config_drift.py`）：每次配置拉取入库算
归一化 SHA256（剥思科/锐捷 running-config 头部、注释时间戳、
uptime 等易变行）与 `config_baselines` 基线比较；变化且近 72h
无平台审批/下发记录 → 漂移告警（diff 摘要、敏感行掩码）+ 事件
落 `config_drift_events` + 漂移后配置自动备份为新基线，24h 去重。
平台内变更（审批执行/下发/回滚/开局）完成后立即备份变更后配置
更新基线，备份失败时 72h 内平台记录兜底解释。巡检模板不含
config 项，漂移靠定时备份/合规拉取触发。
拓扑（v1.9）由 topology_links 持久化链路构建：定时刷新（默认 30 分钟，
设置 topology_refresh_min，0=关闭）与巡检同步共同维护，SNMP LLDP-MIB
优先、CLI 回退；邻居按认领映射 → 精确管理 IP → 主机名 → 编辑距离
（自实现，短名 ≤1/长名 ≤2 且唯一最优）自动匹配台账，未匹配的可在
拓扑页认领（neighbor_claims 持久化）。刷新未再见到的链路标 stale
保留 30 天（历史可用），新邻居/链路消失/端口变化以信息级事件进
告警中心（状态跃迁触发 + 首次同步只建基线 + 同链路同类 1 小时冷却）。
老库链路表为空时首次打开拓扑页自动用最近巡检 LLDP 静默建基线。

### 对话排障

```
用户在工作台提问（自动带当前设备上下文） → main.py → agent.run_agent()
  → llm.py 按当前大模型通道组装请求（带 9 个工具的 schema；配置在请求发起时取定快照，中途切换只影响后续对话）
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

返回结构：`{reply, tool_trace, tool_calls, llm_available, citations, channel, llm_error, channels}`。
通道调用失败时 `llm_error` 带失败原因与通道、`channels` 带全部通道摘要，
前端渲染可选框「切换并重试」；服务端不自动切换（费用/数据去向须用户确认）。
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
回退 → 执行失败自动生成回退 pending 单（含失败行号，不自动执行；
       首个变更行生效前失败不建单）；手动入口
       POST /api/approvals/{id}/rollback-proposal 同样只生成新 pending 单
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

#### 命令超时分级与瞬断自愈（v1.8）

`command_policy.command_timeout(command, base)` 为 SSH/Console 共用口径：
完整配置 180 秒（9600 波特率大配置，高于方案 120 秒）、大输出 120 秒、
日志 90 秒、tracert 90 秒、保存 120 秒、ping 按计数
`clamp(15+3×count, 45, 300)`（默认 45 秒）、其他用 base（默认 60 秒）。
SSH `run_command`/序列逐行/`send_config`（取各行最大值且不低于 120 秒）、
Console `_effective_command_timeout`/序列/`send_config` 逐行应用。

瞬断自愈：单条只读命令会话内重连重发一次（原已有）；整段只读/导航序列
传输瞬断时 `approvals._execute_sequence_on_device` 重连整段重发一次；
含任何变更行绝不重发。序列失败自动回退单见上。

串口占用：`serial_transport` 锁注册表带占用标签/开始时间/closer，
`console_service` 注册表带会话类型/用户/开始时间，终端另注册 stop_event。
`POST /api/console/force-release`（管理员）依次停捕获、停终端、调用
closer 真关串口会话、清注册表，写审计与平台日志；同步型在途操作
（识别/探测/向导/恢复）无可停句柄时只清登记并注明可能报错。

### SNMP 采集通道（v1.8）

`app/snmp.py` 同步封装 pysnmp 7 asyncio API：每次采集在专用线程新建
event loop 与 SnmpEngine，不阻塞 FastAPI 事件循环；单请求超时/重试/
单台总时长上限来自设置（默认 2 秒/1 次/15 秒），超限抛 SnmpError
由 monitor/inspection/devices_io 回退 CLI。OID 映射与纯解析在
`app/devices/snmp_oids.py`（标准 MIB 优先、厂商私有 CPU/内存/光功率、
HOST-RESOURCES 回退、LLDP-MIB 为 1.2 预留 `collect_lldp`）。
设备 SNMP 凭证与 SSH 密码同为 Fernet 加密列，未解锁时明确报错回退。
pysnmp 为纯 Python wheel（仅依赖 pyasn1），v3 DES/AES 复用
cryptography>=47 的 decrepit 模块，无需 pysnmpcrypto，Windows ARM64 可装。
验收替身为子进程假 Agent + 管道传输（沙箱禁 UDP、同进程 Agent/Manager
干扰 USM 发现）；真机与两通道偏差未验证。

## 配置下发（批量变更通道）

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
每轮顺带检查拓扑定时刷新到期（独立线程执行）、变更窗口到点提醒、
每日数据快照到期（03:30，错过补跑、不需密钥）与每日清理
（metric_samples/stale 链路 30 天保留），并更新心跳供健康自检。
巡检异常（含自基线）/探活离线/光功率超阈/合规高危/配置漂移统一进
alerts.raise_alert（dedup_key 去重），再按级别门槛与静默时段发
邮件/Webhook；拓扑变化为信息级（info），只进告警中心与工作台，
默认不发通知。收敛与恢复闭环（v1.9.1）：同设备 5 分钟窗口事件
合并呈现（主事件最严重、子事件折叠），通知侧同级抑制、升级突破；
恢复判定（探活上线/巡检已评估无异常/光功率正常/合规转通过）
触发后同渠道发 [已恢复] 含持续时长，仅当初已通知的告警才发；
`alert_trends` 提供每类周/月计数与重复高发点名供报表消费。
审批 dry-run（v1.9.1）：批准前在同厂商 Mock（隔离状态）逐行
预演，`mock_syntax` 判定语法（ok/可疑/模拟未覆盖），与
command_policy 视图校验分开呈现，不改审批状态、写平台日志。

## Agent 可操作性与知识沉淀（v1.9.2，升级方案第四阶段）

后续命令建议（`app/followups.py`）：回答附带 `followup_commands`，
内置场景（CPU/内存/光衰本端+对端/DHCP/接口/路由/LLDP 未开启）
按厂商给命令，模型建议以回答末尾代码块给出；两路统一服务端校验
（`classify_command_detail` 分类、display/show 厂商适配、灾难级
丢弃、去重限量 ≤4），不合规不展示。点击不走新通道：只读与变更
都进既有 `/api/workbench/exec`（`approvals.submit_command` 再次
分级，只读直达、变更建 pending 单），前端篡改也绕不过分级。
剧本联动：`run_playbook` 返回 `context`（结论+关键回显，脱敏、
步数/摘录/总长上限），前端一键带入随下一条 `/api/chat` 的
`context` 字段注入，服务端 `sanitize_playbook_context` 重建不
信任前端原文，回答以 `context_used` 明示，剧本已跑命令进入
建议去重信号。引用巡检数据取舍：当前设备「最近状态」类问题
上下文注入最近巡检结构化字段（确定性、零工具往返、保证带
inspected_at/via/channel 与同特征知识引用），跨设备走
`get_device_status`/`search_inspection` 工具同口径；>24h 标
stale 必须明示并建议重巡，两路都不重新采集。

知识沉淀（`app/knowledge.py`，表 `kb_entries`）：巡检完成钩子把
异常生成草稿（现象/设备/回显摘要脱敏/特征签名=类别+归一化现象
哈希，跨设备/接口/数值同签名），同特征已有草稿/已入库/已忽略
只累计 occurrences 不重复生成；草稿补处置方法（必填）一键入库，
对话笔记保存即入库，四字段（特征/影响/处置/验证）+来源+关联
设备/类型。`kb.search` 合并手册片段与已入库条目（条目归一分
加权优先，草稿/忽略不参与），结果带 source_type/source_label
明示来源，老手册兼容。`match_published` 按签名给巡检引用与工具
结果挂 knowledge_ref，下次同特征自动引用。条目升级剧本：预览
提取处置/验证中的命令候选（只读默认勾、变更标提案、灾难级
剔除），用户确认后落 `custom_playbooks`；剧本引擎运行只读步
直达判定、提案步只展示不执行（另建审批单），与内置剧本同一
`list_playbooks`/`run_playbook` 入口（key=`custom-<id>`）。

## 变更窗口、报表、快照与健康自检（v2.0，升级方案第五阶段收官）

变更窗口（`app/change_window.py` + approvals 列
window_start/end/set_at/reminded_for）：每日重复时段、本机本地
时间、可跨零点；提案（手动/Agent）或审批卡设置/改期/清除。
批准时窗外抛 409 拒绝并告知下个窗口（单保留 pending），窗内
走原批准流程（高风险二次确认不变，窗口检查在前避免无谓弹
确认）；窗口单不走普通过期。scheduler 每轮
`check_window_reminders`：窗口开启/错过各每周期提醒一次
（reminded_for 去重），平台日志逐单留痕，外部通知仅告警通知
启用且未被级别/静默抑制时汇总发一条；到点不自动执行。

报表增强（`app/reports.py`）：`_collect` 增变更统计（提案/
批准/执行/失败/拒绝/过期/回退/窗口单）、漂移事件（真实/抑制
分开）、拓扑变化（alerts source=topology）、基线偏离设备清单
（巡检异常 category=基线/光功率劣化聚合）、知识新建按状态/
来源与入库数；告警趋势直接消费 `alerts.alert_trends()` 对应
周/月段与 repeat_offenders；环比用等长上期同口径 collect，
上期全零标「上期无数据」不编造百分比。导出沿用 md/html。

快照与升级回滚（`app/snapshots.py`、`scripts/upgrade.py`）：
快照目录 `data/snapshots/<时间-原因>/`（netops.db VACUUM INTO
+ configs.zip + manifest.json），daily 保留 7（可配）、manual/
pre_restore/pre_upgrade 各保留 7 不被日常轮转冲掉；恢复带强
确认+恢复前自动快照+旧 configs 留档+会话失效。整站备份排除
snapshots 防膨胀。upgrade.py 自带快照/恢复实现（从无快照功能
的旧版升级也能先留回滚点），流程为记录版本/提交→快照→pull→
pip→import 冒烟→临时端口启动自检查 /api/health→失败 git
回退+快照恢复；start.bat 与 run.py 均做 import 冒烟中文指引
（NSSM 不走 start.bat 由 run.py 兜底，NETOPS_NO_BROWSER 不变）。

健康自检（`app/health.py`）：分项 ok/warn/error+说明+处置
指引，DB 写锁探测（BEGIN IMMEDIATE 回滚不改数据）、磁盘、
scheduler 心跳（heartbeat_status）、串口枚举、当前 LLM 通道
完整性（只报提供方/模型/缺项，不回 Key/BaseURL）、最近快照。
`/api/health` 未登录只回基础存活（异常 503），登录后详情——
探活可判活又不泄信息。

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

多通道（v1.8.1）：通道档案存 `llm_channels` 表（名称/提供方/BaseURL/
Key 密文/温度/超时/健康状态），`is_current` 恰好一条；`get_llm_config()`
默认返回当前通道，Agent/配置草案/Console 分析/知识库向量化全部经此
统一入口，无硬编码旧配置。旧单通道 settings 首次访问由
`ensure_channels()` 迁移为「默认通道」（其余提供方原配置一并迁移，
Key 密文原样搬移），当前通道同步回旧 settings 键兼容降级。
配置解析顺序：通道保存值 > 环境变量 `NETOPS_LLM_*`（仅当前通道）>
内置默认值。通道 CRUD/复制/切换走 `/api/llm/channels*`（写操作管理员
专用，只读不见 Key 掩码）；删除当前通道自动回退剩余第一个并提示，
至少保留一个。切换写审计 + 平台日志（通道名/提供方/模型，不记 Key）。
前端通道选择统一为紧凑可选框：工作台对话输入区工具行 + 设置页
「当前通道/编辑通道」可选框，顶栏不展示通道信息。
模型不支持工具调用时，Agent 降级为普通对话并在回答中明确说明，
不会编造设备数据。错误（超时/鉴权/模型不存在）统一转中文提示。

模型自助拉取（v1.4.0，v1.8.1 按通道）：设置页「获取模型列表」走管理员
接口 `POST /api/llm/channels/{id}/models`（旧 `POST /api/llm/models`
兼容保留），用所选通道页面当前 BaseURL 与 Key（留空用该通道已保存
Key；改了提供方时绝不把原提供方 Key 发给新提供方）实时请求提供方：Ollama `GET /api/tags`、OpenAI/自定义
`GET {base}/models`（Bearer）、Anthropic `GET /v1/models`
（`x-api-key` + `anthropic-version`，自动分页）；结果在页面可搜索点选，
失败按鉴权/地址或接口不支持/超时/连接等分类给中文提示且不阻塞手动填写。
测试连接走 `POST /api/llm/channels/{id}/test`，结果落库为通道健康
标识（最近成功/失败与时间）。Ollama 下载按所选通道地址走
`POST /api/llm/channels/{id}/ollama/pull`（旧入口兼容），后台任务 + 轮询：启动守护线程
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

覆盖（407 个用例）：回显解析器、白名单、加密、巡检规则与模板、
调度计算、扫描/导入/探活、告警去重与通知格式、合规判定、下发+回滚全流程、
6 剧本判定、知识库导入检索、报表汇总、流量差值、光功率告警、
Anthropic 协议转换与 tool_use 解析；Console 四厂商登录状态机、提示符/分页、波特率探测、串口独占锁、开局命令、开机日志规则、Console API/终端权限，socat 虚拟串口对上的真实 pyserial 通道；以及命令分级与审批全流程
（`tests/test_approvals.py` 三级分级与审批全流程；
`tests/test_v150_regression.py` 14 个：S5700 三个真机失败夹具、模拟改 IP
序列审批/校验/回退、失败停行、老单兼容、终端字节流、Agent 质量与 DOM 冒烟）。改解析器、白名单、协议适配、
下发/合规/剧本/审批分级判定逻辑时必须同步补/改用例。
`tests/test_v180_snmp_robustness.py` 32 个：SNMP 假 Agent（子进程+管道）
v2c/v3 authPriv 编解码、四厂商 OID 映射、双通道回退与 via 标注、探活优先、
设备 SNMP 凭证掩码/迁移、超时分级、只读序列重发/变更不重发、失败自动
回退单、串口占用详情与强制释放真停会话、NSSM 脚本关键参数。
`tests/test_v192_agent_knowledge.py` 36 个：后续建议场景/校验/
点击三路径、剧本上下文注入、巡检引用时效、草稿去重入库、笔记
与结构化优先检索、条目升级剧本只读约束、脱敏与权限。
`tests/test_v200_window_reports_snapshot_health.py` 34 个：窗口
跨零点/错过/窗外拒绝/改期/提醒去重、报表新章节与环比、快照
轮转/恢复/失败留痕、健康分级不泄密、升级脚本快照冒烟回滚决策。
`tests/test_v190_history_topology_baseline.py` 31 个：metric_samples
入库/命名/via/30 天清理/趋势与老数据回退/老库迁移、拓扑匹配优先级
与编辑距离、认领/解除、stale 保留与清理、变化事件与冷却、定时刷新
到期/关闭/无人登录跳过、自基线偏离与光功率斜率触发及不触发边界
（样本不足/斜率临界/跨度不足）、静态阈值回归与两者并存、API 权限。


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

## Agent 自适应执行引擎（v2.3，app/adaptive.py）

目标驱动而非逐错打补丁：`build_plan` 先形成目标/步骤/验证方法，
`extract_goal` 提炼可判定条件（如 VLAN 生效接口数），审批执行后
`evaluate_goal` 按校验回显证据判定达成，未达成自动诊断并生成修正
提案（走审批、绝不自动重发变更）。环境画像 `device_profiles`
持久化固件/接口/VLAN/已验证命令/坑，只读回显自动学习；经验记忆
`agent_experience` 沉淀命令成败，同类任务复用已验证路径、避开已
证伪写法，新证据推翻旧经验，可转知识条目。只读执行经
`execute_readonly_adaptive`：状态缓存（TTL 可配，变更后失效）→
经验避坑 → 按错误类别的通用自愈策略（等价命令/动词适配/简化/
能力探测/本地过滤/分段采集/重连），自愈预算可配、耗尽汇总求助。
批量采集 `run_readonly_batch` 同一会话一次往返。决策轨迹写平台
日志 agent 类别。边界：权限不足/功能未开启/串口占用不自愈重试，
直接说明或提案；变更自愈只提案；灾难级硬拦不变。

## 日志统一与一键更新（v2.3）

日志单入口：`platform_log._merged_items` 合并审计原件与平台日志，
审计镜像行去重，页签按类别筛选（含 audit 虚拟类别）。一键更新
`app/updater.py` 检查远程版本/摘要，`scripts/self_update.py`
独立进程复用 `scripts/upgrade.py` 快照/拉取/回滚后拉起服务
（NSSM `sc start` 或 run.py），状态写 `data/update-state.json`。

## v3.0 目标+拓扑架构：从单设备到集群

v3.0 把纳管对象从「一台网络设备」扩到「目标+拓扑」：Agent 面对的
不再是孤立机器，而是一个带画像的目标（设备/主机/集群），规划时
能看到成员、链路与服务状态。典型场景是 AI 算力集群（如四台
DGX Spark + 高速交换机跑 TP=4 推理服务），但目标层本身与具体
硬件无关，普通 Linux 主机与既有网络设备同样适用。单机形态不变：
仍是一个 Python 进程 + SQLite，无外部服务依赖。

### 三类纳管对象（app/targets.py）

| 类型 | 表 | 说明 |
|---|---|---|
| 网络设备 `device` | `devices`（既有台账） | 交换机/路由器，SSH/Console/SNMP 通道不变；集群的高速交换机也是台账里的一台设备 |
| Linux 主机 `host` | `hosts` | SSH shell 通道（`app/host_transport.py`）：管理 IP/端口/用户、密码 Fernet 加密永不回显或本机私钥路径、角色 head/worker/standalone、分组、画像快照 `profile_json` |
| 集群 `cluster` | `clusters` + `cluster_members` | 逻辑对象：多台主机（head/worker，各带双路径 fabric IP）+ 高速交换机（`switch_device_id` 引设备台账）+ 推理服务（`service_json`：engine/model/image/port/container）绑定成一个目标 |

`list_targets()` 把三类对象汇成统一目标清单，`resolve_target()`
统一解析 `{type, id, name, row}`，工具层与审批事务只认这一层
抽象，不各自拼台账。凭证口径与设备一致：密码加密落库、永不
回显；只读角色可看台账与画像，增删改需管理员（main 层拦截）；
主机 SSH 主机密钥 TOFU 校验复用 `devices.hostkeys`。

### 集群画像

画像是「已采集事实的汇总」，只汇总不编造：

- **主机画像**（`host_transport.collect_host_profile` /
  `parse_host_profile`）：OS、GPU、内存、磁盘、接口（含 MTU 与
  地址）、RDMA 设备与 RoCE GID 等只读采集结果，落
  `hosts.profile_json` + `profile_at` 时间戳。
- **集群画像**（`targets.build_cluster_profile`）：节点清单
  （角色/管理 IP/fabric IP/状态/GPU/内存/接口/RDMA/GID）、
  fabric 概览（链路状态与 MTU、交换机；速率/RoCE 实测以集群
  巡检为准，画像不冒充实测）、推理服务状态。
- **上下文注入**：`cluster_context_text()` / `host_context_text()`
  把画像渲染成事实清单注入 Agent 上下文——只给事实，不含流程
  脚本；模型据此判断已有什么、还缺什么。画像带采集时间，过期
  事实应明示并可重新采集，不拿旧画像当现状。
- **目标经验**：命令成败按目标沉淀（`record_target_experience`），
  与设备经验记忆同口径：已验证路径复用、已证伪写法避开、新证据
  可推翻。

### 跨目标分阶段审批事务

单设备变更仍走既有序列审批（`command_approvals`）；跨多个目标的
变更（如四台节点 + 交换机协同改 fabric/起服务）走分阶段审批事务
（`approval_transactions`）：一张事务单含阶段数组 `stages_json`
（每阶段：目标/动作/预期/验证/风险/状态/输出），状态机
`pending|partial|executing|executed|failed|rejected|expired|cancelled`，
`progress_json` 实时进度、`summary_json` 完成汇总，`rollback_of`
标记回退单来源，`cancel_requested` 支持执行中请求取消。

口径与单设备审批一致、只是粒度升到事务：整单先审后执，阶段按序
执行、失败即停且后续阶段不执行；高风险阶段批准时二次确认；
灾难级动作硬拦截可见；回退只生成新的待审批事务单、不自动执行；
整单成败以变更阶段结果与验证证据为准，证据不足说无法判定，
不误报失败。主机命令分级在 `host_transport.classify_host_command`：
只读动词/子命令白名单逐段分类，管道/重定向/复合命令任一段为
变更则整条按变更处理；高风险（重启/停服务/改 IP/删镜像模型/
fabric 参数）走审批+二次确认；灾难级（格式化/删根目录/dd 写
裸设备）硬拦截。网络设备侧继续用 `command_policy` 单一事实源，
两类目标的分级口径互不替代、各自封闭。

### 工具层

Agent 工具从「单设备」扩到「目标」粒度，红线不变：只有只读工具
+ 提案工具，没有任何直接写目标的工具。

- 只读：列目标、查主机/集群画像、跑只读命令（设备走既有白名单，
  主机走 `validate_host_readonly`）、查拓扑与服务状态、搜知识库。
  只读结果带关键字段与错误分类回喂模型，报错由模型自己换路，
  平台不预设探索顺序与次数。
- 提案：单目标变更建序列审批单，跨目标变更建分阶段事务单；
  提案只建单不执行，批准后才逐阶段执行并跑验证，进度与汇总
  同步回对话区与审批队列。
- Mock 与真机同路径：演示主机/集群（`seed_demo_cluster`：4 台
  Mock Spark + 1 台 Mock MikroTik 高速交换机）与真实目标共用
  transport 与分级代码，演示结论不冒充真机结论。

### 知识注入（app/cluster_knowledge.py）

v3.0 内置 AI 算力集群参考知识 12 条（四机组网与双路径 RoCE、
交换机桥/巨帧/FEC、PFC/ECN 判据、netplan/ARP、ib_write_bw
验证标准、NCCL/Gloo 环境变量、Qwen3.5-397B NVFP4 内存账、
SGLang 已验证配置、三条硬坑、vLLM 备选与限制、验收判据顺序、
测速 sanity），素材源自四机组网方案与 2026-12-23 部署增补，
明确标注**社区实测快照、非官方 turnkey**。

注入方式：`seed_builtin_knowledge()` 幂等写入既有 `kb_entries`
（`source='builtin-v300'`，按 title+source 去重，已存在含用户
编辑/忽略过的一律跳过不覆盖），以 `published` 状态入库、
`published_at` 口径与 `knowledge.publish_entry` 一致；语义字段
（root_cause/solution/commands/tags）映射到现有列
（feature/resolution/evidence），不改表结构。入库后与手册、
个人经验走同一检索（`knowledge.search_entries` / `kb.search`），
Agent 引用时来源明示。条目内容是事实与判据，不是任务配方：
不写强制步骤流程，具体怎么做由模型结合画像与现场回显判断。

### 薄 harness 原则（v2.5 定版，v3.0 延续）

意图理解与规划归接入的大模型，平台只做薄 harness 与护栏：
上下文注入（目标画像、经验、知识引用）、工具、命令分级与审批、
成败判定、错误回喂、经验记忆。不得用行为脚本、固定探索流程、
任务配方库或计划模板把模型框笨；清单外需求与清单内走同一条
通用路径。验收标准不变：大模型能理解的，Agent 也应该理解，
并且能够规划执行——同一问题直接问大模型能答、在 Agent 里答
不出来，即判定为平台包装在稀释模型能力。目标层与知识注入的
作用是给模型喂清事实（拓扑、画像、判据），不是替模型做决定。
