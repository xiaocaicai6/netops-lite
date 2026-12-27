"""SQLite 数据层（标准库 sqlite3，无 ORM）。"""
import json
import math
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("NETOPS_DATA_DIR", PROJECT_ROOT / "data"))
DB_PATH = DATA_DIR / "netops.db"
CONFIG_DIR = DATA_DIR / "configs"

_lock = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pw_salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    kdf_salt TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    model TEXT DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    port INTEGER DEFAULT 22,
    username TEXT DEFAULT '',
    password_enc TEXT DEFAULT '',
    group_name TEXT DEFAULT '默认分组',
    is_mock INTEGER DEFAULT 0,
    mock_key TEXT DEFAULT '',
    remark TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    connection_type TEXT DEFAULT 'ssh',       -- ssh | console
    serial_port TEXT DEFAULT '',              -- Console 串口，如 COM4 / /dev/ttyUSB0
    baudrate INTEGER DEFAULT 9600,
    data_bits INTEGER DEFAULT 8,
    parity TEXT DEFAULT 'N',                  -- N | E | O | M | S
    stop_bits INTEGER DEFAULT 1,
    enable_password_enc TEXT DEFAULT '',      -- enable/特权密码（Fernet 加密，永不回显）
    console_new_password_enc TEXT DEFAULT '', -- 首次登录强制改密的新密码（加密，永不回显）
    -- v1.8 SNMP 采集通道：版本 ''=未启用 | v2c | v3；凭证 Fernet 加密，永不回显
    snmp_version TEXT DEFAULT '',
    snmp_port INTEGER DEFAULT 161,
    snmp_community_enc TEXT DEFAULT '',
    snmp_v3_username TEXT DEFAULT '',
    snmp_v3_auth_protocol TEXT DEFAULT 'sha',  -- md5 | sha
    snmp_v3_auth_key_enc TEXT DEFAULT '',
    snmp_v3_priv_protocol TEXT DEFAULT 'aes',  -- des | aes
    snmp_v3_priv_key_enc TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS inspections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT '',
    status TEXT DEFAULT 'running',
    summary_json TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS inspection_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inspection_id INTEGER NOT NULL REFERENCES inspections(id),
    device_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    status TEXT NOT NULL,
    data_json TEXT DEFAULT '{}',
    raw_json TEXT DEFAULT '{}',
    anomalies_json TEXT DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS config_backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    filename TEXT NOT NULL,
    created_at TEXT NOT NULL,
    size INTEGER DEFAULT 0,
    -- v1.9.1 配置漂移：归一化（剥易变行）后配置的 SHA256，见
    -- app/config_drift.py；老备份为空，首次检测时按文件补算
    config_hash TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    username TEXT DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- ===== v1.0 完整版新增表 =====
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'inspection',   -- inspection | backup | report_weekly | report_monthly
    device_ids_json TEXT DEFAULT '[]',          -- 空数组表示全部设备
    template_id INTEGER,
    schedule_type TEXT NOT NULL DEFAULT 'daily',-- daily | weekly | interval
    time_of_day TEXT DEFAULT '08:00',
    weekday INTEGER DEFAULT 1,                  -- 1=周一 ... 7=周日
    interval_hours REAL DEFAULT 24,
    enabled INTEGER DEFAULT 1,
    last_run_at TEXT DEFAULT '',
    last_result TEXT DEFAULT '',
    next_run_at TEXT DEFAULT '',
    created_by TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inspection_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    items_json TEXT NOT NULL DEFAULT '[]',
    thresholds_json TEXT DEFAULT '{}',
    is_default INTEGER DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'warn',         -- warn | crit
    category TEXT DEFAULT '',
    device_id INTEGER,
    device_name TEXT DEFAULT '',
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unread',      -- unread | acked | recovered
    source TEXT DEFAULT '',                     -- inspection | health | optical | compliance | system
    dedup_key TEXT DEFAULT '',
    acked_by TEXT DEFAULT '',
    acked_at TEXT DEFAULT '',
    recovered_at TEXT DEFAULT '',
    -- v1.9.1 告警收敛/恢复闭环：created_at 为首次产生时间（ts 会被
    -- 去重更新，持续时长以 created_at 为准）；notified=1 表示产生时
    -- 确有渠道发送成功，恢复通知只发给这类告警，避免孤儿「已恢复」；
    -- notify_suppressed 记录收敛/静默/级别门槛等未通知原因；
    -- ref_type/ref_id 关联漂移事件等详情（如 config_drift）
    created_at TEXT DEFAULT '',
    notified INTEGER DEFAULT 0,
    notify_suppressed TEXT DEFAULT '',
    ref_type TEXT DEFAULT '',
    ref_id INTEGER
);
CREATE TABLE IF NOT EXISTS compliance_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    severity TEXT DEFAULT 'medium',             -- high | medium | low
    check_type TEXT NOT NULL DEFAULT 'require', -- require 必须出现 | forbid 不得出现
    patterns_json TEXT NOT NULL DEFAULT '[]',   -- 正则列表，任一命中即视为出现
    enabled INTEGER DEFAULT 1,
    weight INTEGER DEFAULT 10
);
CREATE TABLE IF NOT EXISTS compliance_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT '',
    score REAL,
    summary_json TEXT DEFAULT '{}',
    trigger TEXT DEFAULT 'manual'
);
CREATE TABLE IF NOT EXISTS compliance_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES compliance_runs(id),
    device_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    rule_key TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT DEFAULT 'medium',
    passed INTEGER NOT NULL,
    evidence TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS deploy_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    created_by TEXT DEFAULT '',
    title TEXT NOT NULL,
    config_text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',       -- draft | running | done | partial | failed | rolled_back
    summary_json TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS deploy_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES deploy_jobs(id),
    device_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',     -- pending | success | failed | rolled_back
    pre_backup_id INTEGER,
    output TEXT DEFAULT '',
    verify_diff TEXT DEFAULT '',
    error TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS topology_overrides (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,                         -- add_link | remove_link | hide_node
    source TEXT DEFAULT '',
    target TEXT DEFAULT '',
    source_interface TEXT DEFAULT '',
    target_interface TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    interface TEXT NOT NULL,
    in_bps REAL DEFAULT 0,
    out_bps REAL DEFAULT 0,
    in_errors INTEGER DEFAULT 0,
    out_errors INTEGER DEFAULT 0,
    via TEXT DEFAULT 'cli'                    -- v1.8 采集通道：snmp | cli
);
CREATE TABLE IF NOT EXISTS kb_docs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    filetype TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    chunk_count INTEGER DEFAULT 0,
    embed_status TEXT DEFAULT 'bm25',           -- bm25 | embedded
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kb_chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id INTEGER NOT NULL REFERENCES kb_docs(id),
    idx INTEGER NOT NULL,
    content TEXT NOT NULL,
    embedding_json TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,                         -- weekly | monthly
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    created_at TEXT NOT NULL,
    content_md TEXT NOT NULL DEFAULT '',
    summary_json TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ts TEXT NOT NULL,
    success INTEGER NOT NULL,
    ip TEXT DEFAULT ''
);
-- ===== Console（串口）接入新增表 =====
CREATE TABLE IF NOT EXISTS console_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER,
    device_name TEXT DEFAULT '',
    username TEXT DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'terminal',    -- terminal | capture | recovery | identify
    started_at TEXT NOT NULL,
    ended_at TEXT DEFAULT '',
    status TEXT DEFAULT 'running',            -- running | completed | stopped | idle_timeout | error | interrupted
    transcript_path TEXT DEFAULT '',
    detail TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS console_captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER,
    device_name TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    ended_at TEXT DEFAULT '',
    status TEXT DEFAULT 'running',            -- running | stopped | idle_timeout | error | interrupted
    file_path TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    analysis_json TEXT DEFAULT '',
    created_by TEXT DEFAULT ''
);
-- ===== 命令审批（智能运维工作台）新增表 =====
CREATE TABLE IF NOT EXISTS command_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    device_name TEXT DEFAULT '',              -- 提案时设备名快照（设备改名/删除后仍可追溯）
    command TEXT NOT NULL,
    classification TEXT NOT NULL DEFAULT 'change',  -- readonly | change（dangerous 直接拦截不建单）
    source TEXT NOT NULL DEFAULT 'manual',    -- agent | manual
    username TEXT DEFAULT '',                 -- 提出者
    context TEXT DEFAULT '',                  -- Agent 理由 / 手动备注摘要
    status TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | rejected | executed | failed | expired
    approver TEXT DEFAULT '',                 -- 审批人（批准或拒绝者）
    decided_at TEXT DEFAULT '',               -- 审批时间
    reject_reason TEXT DEFAULT '',
    output TEXT DEFAULT '',                   -- 执行回显（截断保存）
    error TEXT DEFAULT '',                    -- 执行失败原因
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT '',
    executed_at TEXT DEFAULT '',
    sequence_json TEXT DEFAULT '{}',          -- v1.5 完整命令序列/视图/校验命令
    execution_json TEXT DEFAULT '{}',         -- v1.5 逐行执行结果
    rollback_json TEXT DEFAULT '{}',          -- v1.5 回退序列提案
    -- v2.0 变更窗口（3.3）：本地时间 HH:MM 起止，可跨零点，空=不限窗口；
    -- window_set_at 为窗口设定/改期时刻（错过窗口判定锚点）；
    -- window_reminded_for 记录已提醒的窗口开启时刻（每窗只提醒一次）
    window_start TEXT DEFAULT '',
    window_end TEXT DEFAULT '',
    window_set_at TEXT DEFAULT '',
    window_reminded_for TEXT DEFAULT ''
);
-- ===== v1.7 平台结构化日志（执行/审批/报错/登录/模型调用，供调优） =====
CREATE TABLE IF NOT EXISTS platform_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',       -- info | warn | error
    category TEXT NOT NULL DEFAULT 'other',   -- command|approval|error|auth|llm|config|device|inspection|system|other
    username TEXT DEFAULT '',
    device_id INTEGER,
    device_name TEXT DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    detail_json TEXT DEFAULT '',              -- 脱敏后的详情 JSON/文本
    ref_type TEXT DEFAULT '',                 -- approval | inspection | session 等关联类型
    ref_id INTEGER,                           -- 关联 ID（如审批单号）
    duration_ms INTEGER                       -- 执行/调用耗时（毫秒），无则 NULL
);
CREATE INDEX IF NOT EXISTS idx_platform_logs_ts ON platform_logs(ts);
CREATE INDEX IF NOT EXISTS idx_platform_logs_cat ON platform_logs(category, level);
CREATE INDEX IF NOT EXISTS idx_platform_logs_dev ON platform_logs(device_id);
-- ===== v1.9 采集数据历史化（1.3）：单指标时间序列，为趋势图/自基线做地基 =====
-- metric 命名：cpu_percent / memory_percent（整机）；
-- optical_rx:<接口> / optical_tx:<接口>（dBm）；interface_in_errors:<接口> /
-- interface_out_errors:<接口>（累计错包计数器原值）。via 标注采集通道，
-- source 标注来源（inspection 巡检 / monitor 监控采集）。
CREATE TABLE IF NOT EXISTS metric_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    metric TEXT NOT NULL,
    ts TEXT NOT NULL,
    value REAL NOT NULL,
    via TEXT DEFAULT 'cli',                   -- snmp | cli
    source TEXT DEFAULT 'inspection'          -- inspection | monitor
);
CREATE INDEX IF NOT EXISTS idx_metric_samples_dev_metric_ts
    ON metric_samples(device_id, metric, ts);
CREATE INDEX IF NOT EXISTS idx_metric_samples_ts ON metric_samples(ts);
-- ===== v1.9 拓扑自动化（1.2）：LLDP 链路持久化 + 邻居认领映射 =====
-- topology_links 一行 = 一台台账设备的一个本端接口看到的一个邻居；
-- status=active 最近一次刷新见到；stale 本端刷新成功但未再见到（保留
-- 30 天供历史查看，超期清理，见 app/topology.py）。neighbor_device_id
-- 为自动匹配/认领关联的台账设备，match_kind: ip|hostname|fuzzy|claim。
CREATE TABLE IF NOT EXISTS topology_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    local_interface TEXT NOT NULL DEFAULT '',
    neighbor_name TEXT NOT NULL DEFAULT '',
    neighbor_mgmt_ip TEXT DEFAULT '',
    neighbor_interface TEXT DEFAULT '',
    neighbor_device_id INTEGER,
    match_kind TEXT DEFAULT '',
    via TEXT DEFAULT 'cli',                   -- snmp | cli
    status TEXT NOT NULL DEFAULT 'active',    -- active | stale
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    stale_since TEXT DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_topology_links_unique
    ON topology_links(device_id, local_interface, neighbor_name, neighbor_mgmt_ip);
CREATE INDEX IF NOT EXISTS idx_topology_links_status
    ON topology_links(status, last_seen);
-- 邻居认领：未自动匹配的邻居人工映射到台账设备，持久化后每次刷新自动
-- 应用；neighbor_key 为 ip:<管理地址> 或 name:<归一化系统名>（优先 IP）。
CREATE TABLE IF NOT EXISTS neighbor_claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    neighbor_key TEXT UNIQUE NOT NULL,
    neighbor_name TEXT DEFAULT '',
    neighbor_mgmt_ip TEXT DEFAULT '',
    device_id INTEGER NOT NULL,
    created_by TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
-- ===== v1.9.1 配置漂移检测（2.2）：基线 + 漂移事件 =====
-- config_baselines 一台设备一行：当前认可的配置基线（备份行 + 归一化
-- 哈希）。平台内变更（审批执行/下发/回滚/开局）完成后立即以变更后
-- 配置备份更新基线；平台外变更在下一次备份/合规拉取时被检出为漂移，
-- 漂移后配置自动成为新基线（事件留痕在 config_drift_events）。
CREATE TABLE IF NOT EXISTS config_baselines (
    device_id INTEGER PRIMARY KEY,
    device_name TEXT DEFAULT '',
    backup_id INTEGER,
    config_hash TEXT NOT NULL DEFAULT '',
    source TEXT DEFAULT '',                   -- manual|schedule|deploy_after|approval_after|drift_auto|...
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS config_drift_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    device_name TEXT DEFAULT '',
    detected_at TEXT NOT NULL,
    prev_backup_id INTEGER,
    new_backup_id INTEGER,
    prev_hash TEXT DEFAULT '',
    new_hash TEXT DEFAULT '',
    added_count INTEGER DEFAULT 0,
    removed_count INTEGER DEFAULT 0,
    summary_json TEXT DEFAULT '{}',           -- diff 摘要（关键行/掩码 diff，见 config_drift）
    alert_id INTEGER,                         -- 关联告警（24h 去重抑制时为空）
    suppressed TEXT DEFAULT ''                -- ''|dedup_24h|platform_change
);
CREATE INDEX IF NOT EXISTS idx_config_drift_dev_time
    ON config_drift_events(device_id, detected_at);
-- ===== v1.9.2 知识沉淀闭环（4.2）：结构化知识条目 + 自定义剧本 =====
-- kb_entries 一行 = 一条结构化经验：source=inspection_draft（巡检异常
-- 自动草稿）| chat_note（对话一键沉淀）| manual（手工新建）；
-- status=draft 待处理草稿 | published 已入库（可被检索/Agent 引用）|
-- ignored 已忽略（同特征不再重复生成草稿）。signature 为故障特征
-- 签名（类别+归一化现象哈希，见 app/knowledge.py），草稿去重与
-- 同特征自动引用都靠它。evidence 为回显摘要，落库前脱敏。
CREATE TABLE IF NOT EXISTS kb_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'manual',     -- inspection_draft|chat_note|manual
    status TEXT NOT NULL DEFAULT 'draft',      -- draft|published|ignored
    signature TEXT DEFAULT '',
    category TEXT DEFAULT '',                  -- 告警/异常类别
    device_id INTEGER,
    device_name TEXT DEFAULT '',
    device_type TEXT DEFAULT '',               -- 厂商/型号等关联类型
    phenomenon TEXT DEFAULT '',                -- 现象（巡检异常原文/问题）
    feature TEXT DEFAULT '',                   -- 故障特征
    impact TEXT DEFAULT '',                    -- 影响范围
    resolution TEXT DEFAULT '',                -- 处置步骤
    verification TEXT DEFAULT '',              -- 验证方法
    evidence TEXT DEFAULT '',                  -- 回显摘要（脱敏后）
    question TEXT DEFAULT '',                  -- 对话笔记：原问题
    answer TEXT DEFAULT '',                    -- 对话笔记：排查路径/回答摘要（脱敏后）
    inspection_id INTEGER,
    occurrences INTEGER DEFAULT 1,             -- 同特征累计出现次数
    last_seen_at TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    published_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_kb_entries_status ON kb_entries(status, id);
CREATE INDEX IF NOT EXISTS idx_kb_entries_signature ON kb_entries(signature);
-- custom_playbooks：由知识条目升级生成或手工新建的剧本模板；
-- steps_json = [{title, command, kind: readonly|proposal, note}]，
-- readonly 步运行直达执行，proposal 步运行只展示不执行、需另建审批单。
CREATE TABLE IF NOT EXISTS custom_playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    vendor TEXT DEFAULT '',                    -- ''=通用 | huawei|h3c|ruijie|cisco
    steps_json TEXT DEFAULT '[]',
    source_entry_id INTEGER,
    enabled INTEGER DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
-- ===== v1.8.1 大模型多通道：可保存多个通道档案，is_current 标记当前通道 =====
-- 老库靠 CREATE TABLE IF NOT EXISTS 平滑新增；旧单通道 settings 配置由
-- app/llm.py ensure_channels() 首次访问时自动迁移为「默认通道」。
CREATE TABLE IF NOT EXISTS llm_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'ollama',  -- ollama|openai|anthropic|custom
    base_url TEXT DEFAULT '',
    model TEXT DEFAULT '',
    api_key_enc TEXT DEFAULT '',              -- Fernet 加密，页面只回掩码
    temperature REAL DEFAULT 0.2,
    timeout_sec REAL DEFAULT 300,
    is_current INTEGER DEFAULT 0,             -- 1=当前通道（恰好一条）
    sort_order INTEGER DEFAULT 0,
    last_test_ok INTEGER,                     -- NULL=未测试 | 1=成功 | 0=失败
    last_test_at TEXT DEFAULT '',
    last_test_message TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
-- ===== v2.2 Agent 自适应执行引擎：环境画像 + 经验记忆 =====
-- device_profiles 一行一设备：观测到的固件/接口/VLAN/已验证命令/坑，
-- 执行前注入 Agent 上下文；agent_experience 为命令级经验（成功/失败/
-- 坑/能力），签名=数字归一命令哈希，新证据可推翻旧结论（overturned）。
CREATE TABLE IF NOT EXISTS device_profiles (
    device_id INTEGER PRIMARY KEY,
    vendor TEXT DEFAULT '',
    model TEXT DEFAULT '',
    firmware TEXT DEFAULT '',
    interfaces_json TEXT DEFAULT '[]',
    vlans_json TEXT DEFAULT '[]',
    facts_json TEXT DEFAULT '{}',
    verified_json TEXT DEFAULT '[]',
    pitfalls_json TEXT DEFAULT '[]',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_experience (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER,
    device_name TEXT DEFAULT '',
    vendor TEXT DEFAULT '',
    firmware TEXT DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'success',  -- success|failure|pitfall|capability
    signature TEXT DEFAULT '',
    command_pattern TEXT DEFAULT '',
    category TEXT DEFAULT '',
    detail TEXT DEFAULT '',
    source TEXT DEFAULT 'agent',
    status TEXT NOT NULL DEFAULT 'active',    -- active|overturned
    hits INTEGER DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_exp_sig ON agent_experience(signature, status);
CREATE INDEX IF NOT EXISTS idx_agent_exp_device ON agent_experience(device_id, status);
-- ===== v3.0 目标+拓扑：Linux 主机 / 集群 / 跨目标分阶段审批事务 =====
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    port INTEGER DEFAULT 22,
    username TEXT DEFAULT '',
    password_enc TEXT DEFAULT '',       -- Fernet 加密，永不回显
    key_path TEXT DEFAULT '',           -- SSH 私钥路径（本机文件，不入库内容）
    role TEXT DEFAULT 'worker',         -- head | worker | standalone
    group_name TEXT DEFAULT '默认分组',
    is_mock INTEGER DEFAULT 0,
    mock_key TEXT DEFAULT '',
    status TEXT DEFAULT 'unknown',
    last_seen TEXT DEFAULT '',
    profile_json TEXT DEFAULT '{}',     -- 主机画像快照（OS/GPU/内存/磁盘/接口/RDMA）
    profile_at TEXT DEFAULT '',
    remark TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clusters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    remark TEXT DEFAULT '',
    switch_device_id INTEGER,           -- 高速交换机（devices 台账）
    service_json TEXT DEFAULT '{}',     -- 推理服务：engine/model/image/port/container
    profile_json TEXT DEFAULT '{}',     -- 集群画像快照（fabric/服务状态）
    profile_at TEXT DEFAULT '',
    is_mock INTEGER DEFAULT 0,
    mock_key TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cluster_members (
    cluster_id INTEGER NOT NULL REFERENCES clusters(id),
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    role TEXT DEFAULT 'worker',         -- head | worker
    fabric_ips_json TEXT DEFAULT '[]',  -- 高速网 IP（双路径）
    PRIMARY KEY (cluster_id, host_id)
);
-- 跨目标分阶段审批事务：stages_json 为阶段数组（目标/动作/预期/验证/
-- 风险/状态/输出），progress_json 为实时进度，summary_json 为完成汇总。
CREATE TABLE IF NOT EXISTS approval_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT '',
    goal TEXT DEFAULT '',
    cluster_id INTEGER,
    source TEXT NOT NULL DEFAULT 'agent',  -- agent | manual | service
    username TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    -- pending|partial|executing|executed|failed|rejected|expired|cancelled
    risk_level TEXT DEFAULT 'medium',
    stages_json TEXT DEFAULT '[]',
    progress_json TEXT DEFAULT '{}',
    summary_json TEXT DEFAULT '{}',
    approver TEXT DEFAULT '',
    decided_at TEXT DEFAULT '',
    reject_reason TEXT DEFAULT '',
    rollback_of INTEGER,                -- 由哪张事务单生成的回退单
    cancel_requested INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT '',
    executed_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_txn_status ON approval_transactions(status);
"""

# 老库平滑升级：需要补加的列（表, 列, DDL 类型与默认值）
MIGRATION_COLUMNS = [
    ("users", "role", "TEXT DEFAULT 'admin'"),
    ("users", "wrapped_key", "TEXT DEFAULT ''"),  # 管理员设备凭证密钥的包装副本（用本人密码派生密钥加密）
    ("devices", "tags", "TEXT DEFAULT ''"),
    ("devices", "status", "TEXT DEFAULT 'unknown'"),
    ("devices", "last_seen", "TEXT DEFAULT ''"),
    ("devices", "last_check", "TEXT DEFAULT ''"),
    # Console（串口）接入：老库平滑补列，既有设备默认仍为 SSH
    ("devices", "connection_type", "TEXT DEFAULT 'ssh'"),
    ("devices", "serial_port", "TEXT DEFAULT ''"),
    ("devices", "baudrate", "INTEGER DEFAULT 9600"),
    ("devices", "data_bits", "INTEGER DEFAULT 8"),
    ("devices", "parity", "TEXT DEFAULT 'N'"),
    ("devices", "stop_bits", "INTEGER DEFAULT 1"),
    ("devices", "enable_password_enc", "TEXT DEFAULT ''"),
    ("devices", "console_new_password_enc", "TEXT DEFAULT ''"),
    ("inspections", "template_id", "INTEGER"),
    ("inspections", "trigger", "TEXT DEFAULT 'manual'"),
    ("config_backups", "source", "TEXT DEFAULT 'manual'"),
    # v1.9.1 配置漂移 + 告警收敛/恢复闭环：老库平滑补列
    ("config_backups", "config_hash", "TEXT DEFAULT ''"),
    ("alerts", "created_at", "TEXT DEFAULT ''"),
    ("alerts", "notified", "INTEGER DEFAULT 0"),
    ("alerts", "notify_suppressed", "TEXT DEFAULT ''"),
    ("alerts", "ref_type", "TEXT DEFAULT ''"),
    ("alerts", "ref_id", "INTEGER"),
    # v1.5 命令序列审批：老审批单 sequence_json 为空时按单条命令兼容读取
    ("command_approvals", "sequence_json", "TEXT DEFAULT '{}'"),
    ("command_approvals", "execution_json", "TEXT DEFAULT '{}'"),
    ("command_approvals", "rollback_json", "TEXT DEFAULT '{}'"),
    # v1.8 SNMP 采集通道：老库平滑补列，既有设备默认未启用 SNMP（走 CLI）
    ("devices", "snmp_version", "TEXT DEFAULT ''"),
    ("devices", "snmp_port", "INTEGER DEFAULT 161"),
    ("devices", "snmp_community_enc", "TEXT DEFAULT ''"),
    ("devices", "snmp_v3_username", "TEXT DEFAULT ''"),
    ("devices", "snmp_v3_auth_protocol", "TEXT DEFAULT 'sha'"),
    ("devices", "snmp_v3_auth_key_enc", "TEXT DEFAULT ''"),
    ("devices", "snmp_v3_priv_protocol", "TEXT DEFAULT 'aes'"),
    ("devices", "snmp_v3_priv_key_enc", "TEXT DEFAULT ''"),
    ("traffic_samples", "via", "TEXT DEFAULT 'cli'"),
    # v1.8.1 大模型多通道：表由 SCHEMA 新建，此处为后续列演进预留平滑补列
    ("llm_channels", "temperature", "REAL DEFAULT 0.2"),
    ("llm_channels", "timeout_sec", "REAL DEFAULT 300"),
    ("llm_channels", "last_test_ok", "INTEGER"),
    ("llm_channels", "last_test_at", "TEXT DEFAULT ''"),
    ("llm_channels", "last_test_message", "TEXT DEFAULT ''"),
    # v1.9.2 知识沉淀：表由 SCHEMA 新建，此处为后续列演进预留平滑补列
    ("kb_entries", "signature", "TEXT DEFAULT ''"),
    ("kb_entries", "occurrences", "INTEGER DEFAULT 1"),
    ("kb_entries", "last_seen_at", "TEXT DEFAULT ''"),
    ("kb_entries", "published_at", "TEXT DEFAULT ''"),
    ("custom_playbooks", "source_entry_id", "INTEGER"),
    ("custom_playbooks", "enabled", "INTEGER DEFAULT 1"),
    # v2.0 变更窗口（3.3）：老审批单默认不限窗口，行为不变
    ("command_approvals", "window_start", "TEXT DEFAULT ''"),
    ("command_approvals", "window_end", "TEXT DEFAULT ''"),
    ("command_approvals", "window_set_at", "TEXT DEFAULT ''"),
    ("command_approvals", "window_reminded_for", "TEXT DEFAULT ''"),
    # v3.0 经验记忆按目标/集群沉淀（设备经验 target_type=device 兼容旧数据）
    ("agent_experience", "target_type", "TEXT DEFAULT 'device'"),
    ("agent_experience", "target_id", "INTEGER"),
    ("agent_experience", "cluster_id", "INTEGER"),
]

DEFAULT_SETTINGS = {
    "cpu_warn": "80",
    "cpu_crit": "90",
    "mem_warn": "85",
    "mem_crit": "95",
    "err_warn": "100",
    "err_crit": "1000",
    # LLM 配置：每种提供方独立保存（llm_<provider>_base_url/model/api_key_enc），
    # 默认值在 app/llm.py 的 PROVIDERS 中，环境变量 NETOPS_LLM_* 可作初始值
    "llm_provider": "ollama",
    # 告警通知
    "alert_notify_enabled": "0",
    "alert_notify_min_level": "crit",      # warn | crit
    "alert_silence_start": "",             # HH:MM，留空不静默
    "alert_silence_end": "",
    "alert_smtp_host": "",
    "alert_smtp_port": "465",
    "alert_smtp_user": "",
    "alert_smtp_password_enc": "",
    "alert_smtp_from": "",
    "alert_smtp_to": "",
    "alert_smtp_ssl": "1",
    "alert_webhook_type": "wecom",         # wecom 企业微信 | generic 通用JSON | dingtalk | feishu
    "alert_webhook_url": "",
    # 探活与会话
    "health_interval_min": "5",
    "session_timeout_min": "720",
    # Console 终端/开机日志捕获空闲超时（分钟，无数据自动断开/停止）
    "console_idle_timeout_min": "15",
    # 光功率阈值（dBm，收光低于此值告警）
    "opt_rx_warn": "-24",
    "opt_rx_crit": "-28",
    # 知识库 embedding 模型（Ollama）
    "kb_embedding_model": "nomic-embed-text",
    # 命令审批：pending 单过期时长（分钟），查询时惰性判定
    "approval_expire_minutes": "30",
    # v1.7 平台日志保留策略：保留天数 + 条数上限，超限自动清理最旧
    "log_retention_days": "90",
    "log_max_rows": "50000",
    # v1.8 SNMP：单请求超时（秒）/ 重试次数 / 单台一次采集总时长上限（秒，
    # 超限即回退 CLI，保证不阻塞巡检主流程）
    "snmp_timeout_sec": "2",
    "snmp_retries": "1",
    "snmp_total_timeout_sec": "15",
    # v1.9 拓扑自动化：LLDP 定时刷新间隔（分钟，默认 30，0=关闭定时刷新，
    # 仍可手动刷新/随巡检同步）
    "topology_refresh_min": "30",
    # v2.0 数据快照（5.1）：每日自动快照开关/时刻（本地时间）/自动份保留数
    "snapshot_enabled": "1",
    "snapshot_daily_time": "03:30",
    "snapshot_keep_daily": "7",
    "snapshot_last_at": "",
    "snapshot_last_error": "",
    # v2.2 Agent 自适应：自愈预算（同一目标最多策略切换次数）/ 状态缓存
    # 时长（秒，0=关）/ 能力探测开关（? 帮助类只读探测）
    "agent_heal_budget": "4",
    # v2.5 任务级预算兜底：探索批次/总时长上限（防失控，非流程束缚）
    "agent_explore_batches": "4",
    "agent_task_budget_sec": "180",
    # v2.5.2 模型空回复自动续跑次数（reasoning 模型思考烧完额度等）
    "agent_empty_reply_retries": "3",
    "agent_state_cache_sec": "120",
    "agent_probe_enabled": "1",
}


def _ensure_columns(conn) -> None:
    for table, column, ddl in MIGRATION_COLUMNS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if cols and column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db() -> None:
    with _lock:
        conn = connect()
        try:
            conn.executescript(SCHEMA)
            _ensure_columns(conn)
            # v1.9.1：老告警 created_at 回填为 ts（持续时长口径），
            # notified 保持 0（历史告警不补发恢复通知，避免升级后刷屏）
            conn.execute(
                "UPDATE alerts SET created_at=ts"
                " WHERE created_at IS NULL OR created_at=''")
            for k, v in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v)
                )
            conn.commit()
        finally:
            conn.close()


def query(sql: str, params=()) -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def query_one(sql: str, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params=()) -> int:
    with _lock:
        conn = connect()
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def execute_rowcount(sql: str, params=()) -> int:
    """执行写 SQL 并返回受影响行数（条件更新抢占状态时用）。"""
    with _lock:
        conn = connect()
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()


def get_settings() -> dict:
    return {r["key"]: r["value"] for r in query("SELECT key, value FROM settings")}


def set_setting(key: str, value: str) -> None:
    execute(
        "INSERT INTO settings(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def audit(username: str, action: str, detail: str = "") -> None:
    # v1.7：审计详情先脱敏再落库，并镜像进结构化平台日志（全量覆盖，
    # 既有调用点无需改造）；镜像失败不影响审计本身。
    try:
        from .platform_log import redact_text, record_from_audit
        safe_detail = redact_text(detail or "")
    except Exception:  # noqa: BLE001
        safe_detail = detail or ""
        record_from_audit = None
    execute(
        "INSERT INTO audit_logs(ts, username, action, detail) VALUES (?, ?, ?, ?)",
        (now_iso(), username or "", action, safe_detail[:2000]),
    )
    if record_from_audit is not None:
        try:
            record_from_audit(username or "", action, safe_detail)
        except Exception:  # noqa: BLE001 - 日志镜像失败不阻断业务
            pass


def dumps(obj) -> str:
    # NaN/Infinity 产出非法 JSON 会让前端解析失败、待审批单
    # 消失但可经 API 批准；落库前统一清洗为 null（入口另有
    # 结构化拒绝，见 transactions._validate_json_safe）
    def clean(value):
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [clean(v) for v in value]
        return value
    return json.dumps(clean(obj), ensure_ascii=False,
                      allow_nan=False)


def loads(text: str, default):
    try:
        return json.loads(text) if text else default
    except (ValueError, TypeError):
        return default
