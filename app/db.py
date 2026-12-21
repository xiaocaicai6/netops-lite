"""SQLite 数据层（标准库 sqlite3，无 ORM）。"""
import json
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
    console_new_password_enc TEXT DEFAULT ''  -- 首次登录强制改密的新密码（加密，永不回显）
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
    size INTEGER DEFAULT 0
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
    recovered_at TEXT DEFAULT ''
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
    out_errors INTEGER DEFAULT 0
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
    rollback_json TEXT DEFAULT '{}'           -- v1.5 回退序列提案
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
    # v1.5 命令序列审批：老审批单 sequence_json 为空时按单条命令兼容读取
    ("command_approvals", "sequence_json", "TEXT DEFAULT '{}'"),
    ("command_approvals", "execution_json", "TEXT DEFAULT '{}'"),
    ("command_approvals", "rollback_json", "TEXT DEFAULT '{}'"),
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
    return json.dumps(obj, ensure_ascii=False)


def loads(text: str, default):
    try:
        return json.loads(text) if text else default
    except (ValueError, TypeError):
        return default
