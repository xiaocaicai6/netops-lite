"""LLM 统一适配层：两种协议、四种提供方。

提供方：
- ollama    本地 Ollama，走其 OpenAI 兼容端点 {base}/v1/chat/completions
            （工具调用支持比原生 /api/chat 更完整、与云端共用一条代码路径）
- openai    OpenAI 官方，OpenAI 兼容协议
- anthropic Anthropic 官方，Messages 协议（/v1/messages、x-api-key、tool_use/tool_result）
- custom    自定义 OpenAI 兼容 API（DeepSeek、通义、Kimi 等）

统一接口 chat_completion() 返回规范化消息：
{"content": str, "tool_calls": [{"id", "function": {"name", "arguments"(JSON字符串)}}]}
Agent 工具循环对两种协议无感知。

配置存 SQLite 多通道档案（llm_channels，可保存多个通道、一个为当前），
API Key 加密存储；环境变量 NETOPS_LLM_* 作为当前通道初始默认值，UI 优先。
旧单通道 settings 配置首次访问自动迁移为「默认通道」。
"""
import base64
import binascii
import contextlib
import json
import os
import re
import threading
import time
import uuid
from urllib.parse import urlparse

import httpx

from . import db
from .crypto import decrypt_text

PROVIDERS = {
    "ollama": {"label": "Ollama 本地", "default_base_url": "http://localhost:11434",
               "default_model": "qwen3:14b", "protocol": "openai", "key_required": False},
    "openai": {"label": "OpenAI", "default_base_url": "https://api.openai.com/v1",
               "default_model": "gpt-4o-mini", "protocol": "openai", "key_required": True},
    "anthropic": {"label": "Anthropic", "default_base_url": "https://api.anthropic.com",
                  "default_model": "claude-sonnet-4-5", "protocol": "anthropic", "key_required": True},
    "custom": {"label": "自定义 OpenAI 兼容 API", "default_base_url": "",
               "default_model": "", "protocol": "openai", "key_required": False},
}

GUIDANCE = (
    "尚未检测到可用的大模型，对话助手暂时无法回答（巡检、报告、拓扑、配置备份等功能不受影响）。\n\n"
    "请到「系统设置 → 大模型通道」配置（可保存多个通道并快速切换），四种方式任选：\n"
    "1. Ollama 本地（推荐，数据不出本机）：安装 Ollama（https://ollama.com/download），"
    "在设置页选 Ollama，可直接下载模型（如 qwen3:14b，32GB 内存可考虑 qwen3:32b 量化版）"
    "或获取本地模型列表后点选，再测试连接。\n"
    "2. OpenAI / Anthropic：填入官方 API Key 后可获取模型列表点选，也可手动填写模型名。\n"
    "3. 自定义 OpenAI 兼容 API：DeepSeek、通义、Kimi 等，填其 BaseURL、Key 后获取模型列表点选"
    "（注意：设备回显数据将发送到云端）。"
)


class LLMError(RuntimeError):
    """已转成中文可读提示的 LLM 错误；category 供前端区分提示样式。"""

    def __init__(self, message: str, category: str = "error",
                 status: int | None = None):
        super().__init__(message)
        self.category = category
        self.status = status


class ToolUnsupportedError(LLMError):
    """模型/端点不支持工具调用，Agent 应降级为普通对话。"""


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


# ---------------------------------------------------------------- 多通道档案
# v1.8.1：可保存多个大模型通道（名称/提供方/BaseURL/Key/模型/温度/超时），
# 恰好一个为「当前通道」，所有 LLM 用途（Agent、配置草案、Console 分析、
# 知识库向量化）统一走当前通道。旧单通道 settings 配置首次访问时自动迁移：
# 当前提供方 -> 「默认通道」并设为当前；其余提供方若曾保存过非空配置，
# 一并迁为「<提供方>（原配置）」通道，避免已存 Key 丢失。Key 密文原样搬移，
# 无需解密。切换只影响后续请求：进行中的请求已在发起时取定配置快照。

_CHANNEL_LOCK = threading.RLock()  # 通道操作内嵌 ensure_channels，需可重入
DEFAULT_TEMPERATURE = 0.2
DEFAULT_TIMEOUT_SEC = 300.0


def _channel_rows() -> list[dict]:
    try:
        return db.query(
            "SELECT * FROM llm_channels ORDER BY sort_order, id")
    except Exception:  # noqa: BLE001 - 老库/未初始化时先建表再读
        db.init_db()
        return db.query(
            "SELECT * FROM llm_channels ORDER BY sort_order, id")


def _insert_channel(name, provider, base_url, model, api_key_enc,
                    temperature=DEFAULT_TEMPERATURE,
                    timeout_sec=DEFAULT_TIMEOUT_SEC, is_current=0) -> int:
    now = db.now_iso()
    sort_order = (db.query_one(
        "SELECT COALESCE(MAX(sort_order), 0) AS m FROM llm_channels") or {}
    ).get("m", 0) + 1
    return db.execute(
        "INSERT INTO llm_channels(name, provider, base_url, model,"
        " api_key_enc, temperature, timeout_sec, is_current, sort_order,"
        " created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, provider, base_url or "", model or "", api_key_enc or "",
         temperature, timeout_sec, 1 if is_current else 0, sort_order,
         now, now))


def ensure_channels() -> list[dict]:
    """保证至少有一个通道且恰好一个当前通道；首次调用完成旧配置迁移。"""
    with _CHANNEL_LOCK:
        rows = _channel_rows()
        if not rows:
            s = db.get_settings()
            provider = s.get("llm_provider") or _env(
                "NETOPS_LLM_PROVIDER") or "ollama"
            if provider not in PROVIDERS:
                provider = "ollama"
            _insert_channel(
                "默认通道", provider,
                (s.get(f"llm_{provider}_base_url") or "").strip(),
                (s.get(f"llm_{provider}_model") or "").strip(),
                s.get(f"llm_{provider}_api_key_enc") or "",
                is_current=1)
            for other, meta in PROVIDERS.items():
                if other == provider:
                    continue
                base = (s.get(f"llm_{other}_base_url") or "").strip()
                model = (s.get(f"llm_{other}_model") or "").strip()
                key_enc = s.get(f"llm_{other}_api_key_enc") or ""
                if base or model or key_enc:
                    _insert_channel(f"{meta['label']}（原配置）", other,
                                    base, model, key_enc)
            rows = _channel_rows()
        currents = [r for r in rows if r.get("is_current")]
        if len(currents) != 1:
            keep = currents[0]["id"] if currents else rows[0]["id"]
            db.execute("UPDATE llm_channels SET is_current="
                       "CASE WHEN id=? THEN 1 ELSE 0 END", (keep,))
            rows = _channel_rows()
        return rows


def _sync_legacy_settings(row: dict) -> None:
    """当前通道同步回旧 settings 键：降级旧版/旧入口读到的仍是当前配置。"""
    provider = row["provider"]
    db.set_setting("llm_provider", provider)
    db.set_setting(f"llm_{provider}_base_url", row.get("base_url") or "")
    db.set_setting(f"llm_{provider}_model", row.get("model") or "")
    db.set_setting(f"llm_{provider}_api_key_enc",
                   row.get("api_key_enc") or "")


def _row_by_id(rows: list[dict], channel_id) -> dict | None:
    for row in rows:
        if str(row["id"]) == str(channel_id):
            return row
    return None


def _decrypt_safe(fernet_key, token: str) -> str:
    """无密钥（只读且管理员未登录）时返回空串而非抛错，调用方给配置引导。"""
    if not fernet_key or not token:
        return ""
    try:
        return decrypt_text(fernet_key, token)
    except Exception:  # noqa: BLE001
        return ""


def _config_from_row(fernet_key: bytes, row: dict) -> dict:
    provider = row["provider"] if row["provider"] in PROVIDERS else "ollama"
    meta = PROVIDERS[provider]
    base_url = (row.get("base_url") or "").strip()
    model = (row.get("model") or "").strip()
    api_key = _decrypt_safe(fernet_key, row.get("api_key_enc") or "")
    if row.get("is_current"):
        # 环境变量仅作为当前通道的初始默认值（与旧单通道口径一致）
        base_url = base_url or _env("NETOPS_LLM_BASE_URL")
        model = model or _env("NETOPS_LLM_MODEL")
        api_key = api_key or _env("NETOPS_LLM_API_KEY")
    try:
        temperature = float(row.get("temperature")
                            if row.get("temperature") is not None
                            else DEFAULT_TEMPERATURE)
    except (TypeError, ValueError):
        temperature = DEFAULT_TEMPERATURE
    try:
        timeout_sec = float(row.get("timeout_sec")
                            or DEFAULT_TIMEOUT_SEC)
    except (TypeError, ValueError):
        timeout_sec = DEFAULT_TIMEOUT_SEC
    return {
        "channel_id": row["id"],
        "channel_name": row.get("name") or "",
        "provider": provider,
        "protocol": meta["protocol"],
        "base_url": (base_url or meta["default_base_url"]).rstrip("/"),
        "model": model or meta["default_model"],
        "api_key": api_key,
        "temperature": temperature,
        "timeout_sec": timeout_sec,
    }


def get_llm_config(fernet_key: bytes, provider: str | None = None,
                   channel_id: int | None = None) -> dict:
    """读取 LLM 配置：默认当前通道；channel_id 指定通道；provider 为旧入口
    兼容（优先当前通道同提供方，其次第一个该提供方通道，无则回退旧
    settings/默认值）。每次调用现读现取，切换对后续请求即时生效。"""
    rows = ensure_channels()
    if channel_id is not None:
        row = _row_by_id(rows, channel_id)
        if row is None:
            raise LLMError(f"大模型通道不存在（id={channel_id}），"
                           "可能已被删除，请刷新后重试。",
                           category="channel_not_found", status=404)
        return _config_from_row(fernet_key, row)
    current = next(r for r in rows if r.get("is_current"))
    if not provider:
        return _config_from_row(fernet_key, current)
    if provider not in PROVIDERS:
        provider = "ollama"
    if current["provider"] == provider:
        return _config_from_row(fernet_key, current)
    for row in rows:
        if row["provider"] == provider:
            return _config_from_row(fernet_key, row)
    # 无该提供方通道：旧 settings/默认值兜底（旧模型列表入口等）
    s = db.get_settings()
    meta = PROVIDERS[provider]
    return {
        "channel_id": None, "channel_name": "",
        "provider": provider, "protocol": meta["protocol"],
        "base_url": ((s.get(f"llm_{provider}_base_url") or "").strip()
                     or meta["default_base_url"]).rstrip("/"),
        "model": (s.get(f"llm_{provider}_model") or "").strip()
                 or meta["default_model"],
        "api_key": _decrypt_safe(
            fernet_key, s.get(f"llm_{provider}_api_key_enc", "")),
        "temperature": DEFAULT_TEMPERATURE,
        "timeout_sec": DEFAULT_TIMEOUT_SEC,
    }


def mask_key(api_key: str) -> str:
    if not api_key:
        return ""
    return "••••" + api_key[-4:] if len(api_key) > 4 else "••••"


def channel_public(fernet_key: bytes, row: dict,
                   include_masked_key: bool = True) -> dict:
    """通道对外视图：Key 只回掩码（只读角色连掩码也不回），绝不回明文。"""
    cfg = _config_from_row(fernet_key, row)
    last_ok = row.get("last_test_ok")
    return {
        "id": row["id"],
        "name": row.get("name") or "",
        "provider": cfg["provider"],
        "provider_label": PROVIDERS[cfg["provider"]]["label"],
        "base_url": cfg["base_url"],
        "model": cfg["model"],
        "api_key_masked": mask_key(cfg["api_key"])
                          if include_masked_key else "",
        "api_key_set": bool(cfg["api_key"]),
        "key_required": PROVIDERS[cfg["provider"]]["key_required"],
        "temperature": cfg["temperature"],
        "timeout_sec": cfg["timeout_sec"],
        "is_current": bool(row.get("is_current")),
        "last_test_ok": None if last_ok is None else bool(last_ok),
        "last_test_at": row.get("last_test_at") or "",
        "last_test_message": row.get("last_test_message") or "",
    }


def list_channels(fernet_key: bytes, role: str = "admin") -> dict:
    rows = ensure_channels()
    channels = [channel_public(fernet_key, r,
                               include_masked_key=(role == "admin"))
                for r in rows]
    current = next(c for c in channels if c["is_current"])
    return {"channels": channels, "current_channel_id": current["id"],
            "current_channel": current}


def channel_summaries() -> list[dict]:
    """无 Key 的通道摘要（对话失败时给前端一键切换入口用）。"""
    return [{"id": r["id"], "name": r.get("name") or "",
             "provider": r["provider"],
             "provider_label": PROVIDERS.get(
                 r["provider"], {}).get("label", r["provider"]),
             "model": (r.get("model") or "").strip()
                      or PROVIDERS.get(r["provider"], {}).get(
                          "default_model", ""),
             "is_current": bool(r.get("is_current"))}
            for r in ensure_channels()]


def _validate_channel(name, provider, base_url, temperature,
                      timeout_sec, exclude_id=None) -> tuple:
    name = (name or "").strip()
    if not name:
        raise LLMError("请填写通道名称，如「本地 Ollama」「公司云端」。",
                       category="invalid_channel")
    if len(name) > 60:
        raise LLMError("通道名称太长（上限 60 字）。",
                       category="invalid_channel")
    if provider not in PROVIDERS:
        raise LLMError(f"不支持的提供方：{provider}",
                       category="unsupported_provider")
    base = (base_url or "").strip().rstrip("/")
    if base:
        base = _validate_base_url(base, provider)
    try:
        temperature = float(DEFAULT_TEMPERATURE if temperature is None
                            else temperature)
    except (TypeError, ValueError):
        raise LLMError("温度须为 0–2 的数字。", category="invalid_channel")
    if not 0 <= temperature <= 2:
        raise LLMError("温度须在 0–2 之间（运维问答建议 0.2 左右）。",
                       category="invalid_channel")
    try:
        timeout_sec = float(DEFAULT_TIMEOUT_SEC if timeout_sec is None
                            else timeout_sec)
    except (TypeError, ValueError):
        raise LLMError("超时须为数字（秒）。", category="invalid_channel")
    if not 5 <= timeout_sec <= 1800:
        raise LLMError("超时须在 5–1800 秒之间（本地大模型首次加载慢，"
                       "建议 300 秒）。", category="invalid_channel")
    for row in ensure_channels():
        if exclude_id is not None and row["id"] == exclude_id:
            continue
        if (row.get("name") or "").strip().lower() == name.lower():
            raise LLMError(f"已有同名通道「{name}」，请换个名称。",
                           category="invalid_channel")
    return name, base, temperature, timeout_sec


def create_channel(fernet_key: bytes, name: str, provider: str,
                   base_url: str = "", model: str = "",
                   api_key: str | None = None,
                   temperature=None, timeout_sec=None,
                   make_current: bool = False) -> dict:
    from .crypto import encrypt_text

    name, base, temperature, timeout_sec = _validate_channel(
        name, provider, base_url, temperature, timeout_sec)
    with _CHANNEL_LOCK:
        channel_id = _insert_channel(
            name, provider, base, (model or "").strip(),
            encrypt_text(fernet_key, api_key) if api_key else "")
        db.execute(
            "UPDATE llm_channels SET temperature=?, timeout_sec=?"
            " WHERE id=?", (temperature, timeout_sec, channel_id))
        if make_current:
            db.execute("UPDATE llm_channels SET is_current="
                       "CASE WHEN id=? THEN 1 ELSE 0 END", (channel_id,))
        row = _row_by_id(_channel_rows(), channel_id)
        if row.get("is_current"):
            _sync_legacy_settings(row)
    return channel_public(fernet_key, row)


def update_channel(fernet_key: bytes, channel_id: int, name: str,
                   provider: str, base_url: str = "", model: str = "",
                   api_key: str | None = None, clear_api_key: bool = False,
                   temperature=None, timeout_sec=None) -> dict:
    """编辑通道；api_key 留空不覆盖已保存 Key，clear_api_key 显式清除。"""
    from .crypto import encrypt_text

    name, base, temperature, timeout_sec = _validate_channel(
        name, provider, base_url, temperature, timeout_sec,
        exclude_id=channel_id)
    with _CHANNEL_LOCK:
        row = _row_by_id(ensure_channels(), channel_id)
        if row is None:
            raise LLMError(f"大模型通道不存在（id={channel_id}），"
                           "可能已被删除，请刷新后重试。",
                           category="channel_not_found", status=404)
        key_enc = row.get("api_key_enc") or ""
        if clear_api_key:
            key_enc = ""
        elif api_key:
            key_enc = encrypt_text(fernet_key, api_key)
        db.execute(
            "UPDATE llm_channels SET name=?, provider=?, base_url=?,"
            " model=?, api_key_enc=?, temperature=?, timeout_sec=?,"
            " updated_at=? WHERE id=?",
            (name, provider, base, (model or "").strip(), key_enc,
             temperature, timeout_sec, db.now_iso(), channel_id))
        row = _row_by_id(_channel_rows(), channel_id)
        if row.get("is_current"):
            _sync_legacy_settings(row)
    return channel_public(fernet_key, row)


def duplicate_channel(fernet_key: bytes, channel_id: int) -> dict:
    """复制通道（含加密 Key 密文），新通道非当前、健康状态重置。"""
    with _CHANNEL_LOCK:
        rows = ensure_channels()
        row = _row_by_id(rows, channel_id)
        if row is None:
            raise LLMError(f"大模型通道不存在（id={channel_id}），"
                           "可能已被删除，请刷新后重试。",
                           category="channel_not_found", status=404)
        names = {(r.get("name") or "").lower() for r in rows}
        base_name = f"{row.get('name') or '通道'} 副本"
        name, n = base_name, 2
        while name.lower() in names:
            name = f"{base_name} {n}"
            n += 1
        new_id = _insert_channel(
            name, row["provider"], row.get("base_url") or "",
            row.get("model") or "", row.get("api_key_enc") or "",
            temperature=row.get("temperature")
            if row.get("temperature") is not None else DEFAULT_TEMPERATURE,
            timeout_sec=row.get("timeout_sec") or DEFAULT_TIMEOUT_SEC)
        new_row = _row_by_id(_channel_rows(), new_id)
    return channel_public(fernet_key, new_row)


def delete_channel(fernet_key: bytes, channel_id: int) -> dict:
    """删除通道：至少保留一个；删当前通道自动回退到剩余第一个并明确提示。"""
    with _CHANNEL_LOCK:
        rows = ensure_channels()
        row = _row_by_id(rows, channel_id)
        if row is None:
            raise LLMError(f"大模型通道不存在（id={channel_id}），"
                           "可能已被删除，请刷新后重试。",
                           category="channel_not_found", status=404)
        if len(rows) <= 1:
            raise LLMError("至少保留一个大模型通道，不能删除最后一个。"
                           "如需更换配置，请直接编辑该通道，或先新增"
                           "通道再删除它。", category="last_channel")
        was_current = bool(row.get("is_current"))
        db.execute("DELETE FROM llm_channels WHERE id=?", (channel_id,))
        remaining = _channel_rows()
        switched_to = None
        if was_current:
            fallback = remaining[0]
            db.execute("UPDATE llm_channels SET is_current="
                       "CASE WHEN id=? THEN 1 ELSE 0 END", (fallback["id"],))
            remaining = _channel_rows()
            fallback = _row_by_id(remaining, fallback["id"])
            _sync_legacy_settings(fallback)
            switched_to = channel_public(fernet_key, fallback)
        current = next(r for r in remaining if r.get("is_current"))
        message = f"已删除通道「{row.get('name')}」。"
        if switched_to:
            message += (f"它原是当前通道，已自动切换到「{switched_to['name']}」"
                        f"（{switched_to['provider_label']} · "
                        f"{switched_to['model'] or '未填模型'}），"
                        "后续对话将走该通道。")
        return {"ok": True, "deleted_id": channel_id,
                "deleted_name": row.get("name") or "",
                "was_current": was_current,
                "switched_to": switched_to,
                "current_channel_id": current["id"],
                "message": message}


def activate_channel(fernet_key: bytes, channel_id: int,
                     username: str = "") -> dict:
    """设为当前通道：即时生效于后续请求，不打断进行中请求；写平台日志
    （只记通道名/提供方/模型，绝不记 Key）。"""
    with _CHANNEL_LOCK:
        rows = ensure_channels()
        row = _row_by_id(rows, channel_id)
        if row is None:
            raise LLMError(f"大模型通道不存在（id={channel_id}），"
                           "可能已被删除，请刷新后重试。",
                           category="channel_not_found", status=404)
        previous = next(r for r in rows if r.get("is_current"))
        db.execute("UPDATE llm_channels SET is_current="
                   "CASE WHEN id=? THEN 1 ELSE 0 END", (channel_id,))
        row = _row_by_id(_channel_rows(), channel_id)
        _sync_legacy_settings(row)
    public = channel_public(fernet_key, row)
    if previous["id"] != channel_id:
        detail = (f"由「{previous.get('name')}」切换到「{public['name']}」"
                  f"（{public['provider_label']} · "
                  f"{public['model'] or '未填模型'}）")
        db.audit(username, "切换大模型通道", detail)
        try:
            from . import platform_log
            platform_log.record(
                "llm", f"切换大模型通道：{detail}", username=username,
                detail={"channel_id": public["id"],
                        "channel_name": public["name"],
                        "provider": public["provider"],
                        "model": public["model"],
                        "previous_channel_id": previous["id"],
                        "previous_channel_name": previous.get("name") or ""})
        except Exception:  # noqa: BLE001 - 日志失败不阻断切换
            pass
    return {"ok": True, "channel": public,
            "current_channel_id": public["id"],
            "message": f"已切换到通道「{public['name']}」"
                       f"（{public['provider_label']} · "
                       f"{public['model'] or '未填模型'}），"
                       "后续对话立即生效。"}


def record_channel_health(channel_id, ok: bool, message: str = "") -> None:
    """落库最近一次测试连接结果（健康标识），消息截断且不含 Key。"""
    if channel_id is None:
        return
    try:
        ensure_channels()
        db.execute(
            "UPDATE llm_channels SET last_test_ok=?, last_test_at=?,"
            " last_test_message=? WHERE id=?",
            (1 if ok else 0, db.now_iso(), str(message or "")[:300],
             channel_id))
    except Exception:  # noqa: BLE001 - 健康记录失败不阻断测试本身
        pass


def settings_for_ui(fernet_key: bytes, role: str = "admin") -> dict:
    """设置页回显：通道列表 + 当前通道；providers 为旧形状兼容。
    API Key 只回掩码，只读角色连掩码也不回，绝不回明文。"""
    data = list_channels(fernet_key, role=role)
    providers = {}
    for name, meta in PROVIDERS.items():
        cfg = get_llm_config(fernet_key, name)
        providers[name] = {
            "label": meta["label"],
            "base_url": cfg["base_url"],
            "model": cfg["model"],
            "api_key_masked": mask_key(cfg["api_key"])
                              if role == "admin" else "",
            "api_key_set": bool(cfg["api_key"]),
            "key_required": meta["key_required"],
        }
    current = data["current_channel"]
    return {"provider": current["provider"], "providers": providers,
            "channels": data["channels"],
            "current_channel_id": data["current_channel_id"],
            "current_channel": current}


def save_llm_settings(fernet_key: bytes, provider: str, base_url: str,
                      model: str, api_key: str | None) -> None:
    """旧单通道保存入口兼容：写入当前通道并立即生效。
    api_key 为 None/空字符串表示不修改已保存的 Key。"""
    from .crypto import encrypt_text

    if provider not in PROVIDERS:
        raise LLMError(f"不支持的提供方：{provider}")
    with _CHANNEL_LOCK:
        rows = ensure_channels()
        current = next(r for r in rows if r.get("is_current"))
        key_enc = current.get("api_key_enc") or ""
        if api_key:
            key_enc = encrypt_text(fernet_key, api_key)
        db.execute(
            "UPDATE llm_channels SET provider=?, base_url=?, model=?,"
            " api_key_enc=?, updated_at=? WHERE id=?",
            (provider, (base_url or "").strip(), (model or "").strip(),
             key_enc, db.now_iso(), current["id"]))
        row = _row_by_id(_channel_rows(), current["id"])
        _sync_legacy_settings(row)


# ---------------------------------------------------------------- 错误翻译

def friendly_http_error(status: int, body: str, config: dict) -> str:
    snippet = (body or "")[:300]
    if status in (401, 403):
        return f"鉴权失败（HTTP {status}）：请检查 API Key 是否正确、是否有该模型权限。服务端返回：{snippet}"
    if status == 404:
        return (f"地址或模型不存在（HTTP 404）：请检查 BaseURL（{config['base_url']}）"
                f"与模型名（{config['model']}）。服务端返回：{snippet}")
    if status == 429:
        return f"请求过于频繁或额度不足（HTTP 429）。服务端返回：{snippet}"
    if status >= 500:
        return f"模型服务端错误（HTTP {status}），稍后重试。服务端返回：{snippet}"
    return f"模型服务返回 HTTP {status}：{snippet}"


def friendly_exc_error(e: Exception, config: dict) -> str:
    if isinstance(e, httpx.TimeoutException):
        return f"连接模型服务超时（{config['base_url']}）：本地模型首次加载较慢可稍等；云端请检查网络。"
    if isinstance(e, httpx.ConnectError):
        hint = "请确认 Ollama 已启动（任务栏图标或 ollama serve）。" if config["provider"] == "ollama" \
            else "请检查 BaseURL 与网络连通性。"
        return f"无法连接模型服务 {config['base_url']}。{hint}"
    return f"调用模型失败：{e}"


def _looks_like_tool_unsupported(status: int, body: str) -> bool:
    low = (body or "").lower()
    return status in (400, 404, 422) and any(
        kw in low for kw in ("tool", "function_call", "function calling", "tools")
    ) and any(kw in low for kw in ("support", "not", "invalid", "unknown", "unexpected"))


# ---------------------------------------------------------------- 协议实现

def _openai_base(config: dict) -> str:
    base = config["base_url"].rstrip("/")
    if config["provider"] == "ollama" and not base.endswith("/v1"):
        base += "/v1"
    return base


def _anthropic_base(config: dict) -> str:
    base = config["base_url"].rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    return base


def _headers_openai(config: dict) -> dict:
    headers = {"Content-Type": "application/json"}
    if config["api_key"]:
        headers["Authorization"] = f"Bearer {config['api_key']}"
    return headers


def _headers_anthropic(config: dict) -> dict:
    return {
        "Content-Type": "application/json",
        "x-api-key": config["api_key"],
        "anthropic-version": "2023-06-01",
    }


def _is_local_url(url: str) -> bool:
    """本地/内网地址直连不走系统代理（避免代理环境变量干扰本地 Ollama）。"""
    import ipaddress
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def _http(method: str, url: str, **kwargs):
    with httpx.Client(trust_env=not _is_local_url(url)) as client:
        return client.request(method, url, **kwargs)


def check_available(config: dict) -> tuple[bool, str]:
    """轻量探测（列模型），对话前判断是否给出配置引导。"""
    if not config["base_url"]:
        return False, "尚未填写 BaseURL"
    if PROVIDERS[config["provider"]]["key_required"] and not config["api_key"]:
        return False, f"{PROVIDERS[config['provider']]['label']} 尚未填写 API Key"
    try:
        if config["protocol"] == "anthropic":
            resp = _http("GET", f"{_anthropic_base(config)}/v1/models",
                             headers=_headers_anthropic(config), timeout=8)
        else:
            resp = _http("GET", f"{_openai_base(config)}/models",
                             headers=_headers_openai(config), timeout=8)
    except Exception as e:  # noqa: BLE001
        return False, friendly_exc_error(e, config)
    if resp.status_code == 200:
        return True, "可用"
    return False, friendly_http_error(resp.status_code, resp.text, config)


# ---------------------------------------------------------------- 模型列表

def _validate_base_url(base_url: str, provider: str) -> str:
    """校验并规范化 BaseURL。只接受 http/https，避免把 Key 发到怪地址。"""
    base = (base_url or "").strip().rstrip("/")
    if not base:
        base = PROVIDERS[provider]["default_base_url"]
    if not base:
        raise LLMError("请先填写 BaseURL，再获取模型列表；也可以直接手动填写模型名。",
                       category="missing_base_url")
    parsed = urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise LLMError(f"BaseURL 格式不对：{base}。请填写完整地址，如 "
                       "https://api.openai.com/v1；也可以直接手动填写模型名。",
                       category="invalid_base_url")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise LLMError("BaseURL 不应包含账号、密码、查询参数或锚点，请检查后重试；"
                       "也可以直接手动填写模型名。", category="invalid_base_url")
    return base


def _normalize_model_config(config: dict) -> dict:
    provider = config.get("provider") or "ollama"
    if provider not in PROVIDERS:
        raise LLMError(f"不支持的提供方：{provider}", category="unsupported_provider")
    return {
        "provider": provider,
        "protocol": PROVIDERS[provider]["protocol"],
        "base_url": _validate_base_url(config.get("base_url") or "", provider),
        "model": config.get("model") or "",
        "api_key": config.get("api_key") or "",
        "channel_id": config.get("channel_id"),
        "channel_name": config.get("channel_name") or "",
        "temperature": config.get("temperature", DEFAULT_TEMPERATURE),
        "timeout_sec": config.get("timeout_sec", DEFAULT_TIMEOUT_SEC),
    }


def _redact_secret(text: str, secret: str) -> str:
    text = str(text or "")
    if secret:
        text = text.replace(secret, "••••")
    return text[:240].strip()


def _model_list_http_error(resp, config: dict) -> LLMError:
    status = resp.status_code
    label = PROVIDERS[config["provider"]]["label"]
    snippet = _redact_secret(getattr(resp, "text", ""), config.get("api_key", ""))
    suffix = f"服务端返回：{snippet}" if snippet else ""
    if status in (401, 403):
        return LLMError(
            f"鉴权失败（HTTP {status}）：{label} 的 API Key 无效、已过期或无权读取模型列表，"
            f"请检查 Key 后重试；也可以直接手动填写模型名。{suffix}",
            category="auth", status=status)
    if status in (404, 405, 501):
        return LLMError(
            f"获取模型列表失败（HTTP {status}）：BaseURL 可能不对，或该接口不支持模型列表。"
            f"请核对 BaseURL（{config['base_url']}）；不支持列表时可直接手动填写模型名。{suffix}",
            category="unsupported", status=status)
    if status == 429:
        return LLMError(
            f"请求过于频繁或额度不足（HTTP 429），稍后再获取模型列表；"
            f"也可以直接手动填写模型名。{suffix}",
            category="rate_limit", status=status)
    if status >= 500:
        return LLMError(
            f"{label} 服务端错误（HTTP {status}），稍后重试；也可以直接手动填写模型名。{suffix}",
            category="server", status=status)
    return LLMError(
        f"获取模型列表失败（HTTP {status}），请检查 BaseURL 与 API Key；"
        f"也可以直接手动填写模型名。{suffix}",
        category="http", status=status)


def _model_list_exc_error(e: Exception, config: dict) -> LLMError:
    label = PROVIDERS[config["provider"]]["label"]
    if isinstance(e, httpx.TimeoutException):
        return LLMError(
            f"获取模型列表超时：{config['base_url']} 响应太慢，请检查网络或 BaseURL 后重试；"
            "也可以直接手动填写模型名。", category="timeout")
    if isinstance(e, httpx.ConnectError):
        hint = "请确认 Ollama 已启动（任务栏图标或 ollama serve），或在下方下载模型。" \
            if config["provider"] == "ollama" else "请检查 BaseURL 是否正确、网络是否连通。"
        return LLMError(
            f"无法连接 {label}（{config['base_url']}）。{hint}也可以直接手动填写模型名。",
            category="connection")
    return LLMError(
        f"获取模型列表失败：{_redact_secret(str(e), config.get('api_key', ''))}。"
        "请检查 BaseURL 与网络；也可以直接手动填写模型名。", category="connection")


def _dedupe_models(models: list[dict]) -> list[dict]:
    seen, out = set(), []
    for model in models:
        model_id = str(model.get("id") or "").strip()
        if not model_id or model_id in seen:
            continue
        seen.add(model_id)
        item = {"id": model_id, "name": str(model.get("name") or model_id)}
        for key in ("owned_by", "created", "size", "modified_at",
                    "parameter_size", "quantization", "family"):
            if model.get(key) not in (None, ""):
                item[key] = model[key]
        out.append(item)
    return out


def _parse_openai_models(data) -> list[dict]:
    rows = []
    if isinstance(data, dict):
        rows = data.get("data") or data.get("models") or []
    elif isinstance(data, list):
        rows = data
    models = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, str):
            models.append({"id": row})
        elif isinstance(row, dict):
            models.append({
                "id": row.get("id") or row.get("name") or row.get("model") or "",
                "name": row.get("display_name") or row.get("name") or row.get("id") or "",
                "owned_by": row.get("owned_by") or row.get("owner") or "",
                "created": row.get("created"),
            })
    return _dedupe_models(models)


def _parse_ollama_models(data) -> list[dict]:
    rows = data.get("models") if isinstance(data, dict) else []
    models = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        details = row.get("details") or {}
        models.append({
            "id": row.get("name") or row.get("model") or "",
            "name": row.get("name") or row.get("model") or "",
            "size": row.get("size"),
            "modified_at": row.get("modified_at") or "",
            "parameter_size": details.get("parameter_size") or "",
            "quantization": details.get("quantization_level") or "",
            "family": details.get("family") or "",
        })
    return _dedupe_models(models)


def list_models(config: dict, timeout: float = 15) -> list[dict]:
    """按当前填写的 BaseURL + API Key 实时获取模型列表。

    返回 [{id, name, owned_by/size/...}]；失败抛带 category 的 LLMError，
    前端据此给中文提示且不阻塞手动填写。API Key 只在本函数请求时使用。
    """
    cfg = _normalize_model_config(config)
    provider = cfg["provider"]
    # 自定义兼容接口可能部署在本机且无需 Key；官方 OpenAI/Anthropic 必须有 Key。
    if provider in ("openai", "anthropic") and not cfg["api_key"]:
        raise LLMError(
            f"请先填写 {PROVIDERS[provider]['label']} 的 API Key 再获取模型列表；"
            "如果已保存过 Key，留空会自动使用已保存的 Key。也可以直接手动填写模型名。",
            category="missing_api_key")

    try:
        if provider == "ollama":
            base = cfg["base_url"][:-3] if cfg["base_url"].endswith("/v1") else cfg["base_url"]
            resp = _http("GET", f"{base}/api/tags", timeout=timeout)
            if resp.status_code != 200:
                raise _model_list_http_error(resp, cfg)
            return _parse_ollama_models(resp.json())

        if cfg["protocol"] == "anthropic":
            models, after_id = [], None
            for _ in range(20):  # Anthropic 分页上限保护，避免异常接口无限翻页
                params = {"limit": 1000}
                if after_id:
                    params["after_id"] = after_id
                resp = _http("GET", f"{_anthropic_base(cfg)}/v1/models",
                             headers=_headers_anthropic(cfg), params=params,
                             timeout=timeout)
                if resp.status_code != 200:
                    raise _model_list_http_error(resp, cfg)
                data = resp.json()
                models.extend(_parse_openai_models(data))
                if not isinstance(data, dict) or not data.get("has_more"):
                    break
                after_id = data.get("last_id")
                if not after_id:
                    break
            return _dedupe_models(models)

        resp = _http("GET", f"{_openai_base(cfg)}/models",
                     headers=_headers_openai(cfg), timeout=timeout)
        if resp.status_code != 200:
            raise _model_list_http_error(resp, cfg)
        return _parse_openai_models(resp.json())
    except LLMError:
        raise
    except ValueError as e:
        raise LLMError(
            "模型列表接口返回了无法识别的数据，BaseURL 可能填错，或该接口不支持模型列表；"
            "可直接手动填写模型名。", category="invalid_response") from e
    except Exception as e:  # noqa: BLE001
        raise _model_list_exc_error(e, cfg) from e


def list_ollama_models(base_url: str) -> list[str]:
    """兼容旧接口：只返回 Ollama 本地模型名列表。"""
    return [m["id"] for m in list_models(
        {"provider": "ollama", "base_url": base_url, "api_key": ""}, timeout=8)]


# ---------------------------------------------------------------- Ollama 下载

_PULL_JOBS: dict[str, dict] = {}
_PULL_LOCK = threading.Lock()
_PULL_ACTIVE_STATUSES = {"queued", "running", "cancelling"}
_PULL_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_PULL_STATUS_LABELS = {
    "pulling manifest": "正在获取模型清单",
    "downloading": "正在下载模型文件",
    "verifying sha256 digest": "正在校验文件完整性",
    "writing manifest": "正在写入模型清单",
    "removing any unused layers": "正在清理未使用层",
    "success": "下载完成",
}


def _ollama_base(base_url: str) -> str:
    base = _validate_base_url(base_url or "", "ollama")
    return base[:-3] if base.endswith("/v1") else base


def validate_ollama_model_name(model: str) -> str:
    name = (model or "").strip()
    if not name:
        raise LLMError("请先填写要下载的模型名，如 qwen3:14b。", category="invalid_model")
    if not _PULL_MODEL_RE.fullmatch(name) or ".." in name or "//" in name:
        raise LLMError(
            f"模型名格式不对：{name}。请填写 Ollama 模型名，如 qwen3:14b、"
            "llama3.1:8b 或 namespace/model:tag，不要带空格或命令符号。",
            category="invalid_model")
    return name


def _pull_snapshot(job: dict) -> dict:
    return {k: v for k, v in job.items() if not k.startswith("_")}


def _prune_pull_jobs(now: float | None = None) -> None:
    now = now or time.time()
    finished = [job for job in _PULL_JOBS.values()
                if job["status"] not in _PULL_ACTIVE_STATUSES]
    for job in finished:
        if now - float(job.get("_finished_ts") or job.get("_created_ts") or now) > 3600:
            _PULL_JOBS.pop(job["id"], None)
    finished = sorted(
        (job for job in _PULL_JOBS.values()
         if job["status"] not in _PULL_ACTIVE_STATUSES),
        key=lambda job: job.get("_created_ts") or 0)
    for job in finished[:-20]:
        _PULL_JOBS.pop(job["id"], None)


def _audit_pull(username: str, action: str, detail: str) -> None:
    if not username:
        return
    try:
        db.audit(username, action, detail)
    except Exception:  # noqa: BLE001 - 审计失败不拖垮下载任务
        pass


def start_ollama_pull(base_url: str, model: str, username: str = "",
                      opener=None) -> dict:
    """启动 Ollama 模型下载后台任务，立即返回任务快照供前端轮询。

    同一时间只跑一个下载，避免多任务抢带宽/磁盘；重复点同一模型返回
    已有任务，不重复拉取。opener 仅供测试注入假流式响应。
    """
    base = _ollama_base(base_url)
    name = validate_ollama_model_name(model)
    with _PULL_LOCK:
        _prune_pull_jobs()
        for job in _PULL_JOBS.values():
            if job["status"] in _PULL_ACTIVE_STATUSES:
                if job["base_url"] == base and job["model"] == name:
                    snapshot = _pull_snapshot(job)
                    snapshot["already_running"] = True
                    return snapshot
                raise LLMError(
                    f"已有模型正在下载：{job['model']}。请等它完成或先取消，"
                    "再下载其他模型。", category="busy")
        job_id = uuid.uuid4().hex[:16]
        now = time.time()
        job = {
            "id": job_id, "model": name, "base_url": base,
            "status": "queued", "percent": 0.0,
            "completed_bytes": 0, "total_bytes": 0,
            "current_status": "等待开始", "message": "下载任务已创建",
            "error": "", "cancel_requested": False,
            "started_at": db.now_iso(), "updated_at": db.now_iso(),
            "finished_at": "",
            "_created_ts": now, "_finished_ts": None,
            "_username": username, "_layers": {},
            "_cancel_event": threading.Event(), "_response": None,
        }
        _PULL_JOBS[job_id] = job
    _audit_pull(username, "Ollama下载模型", f"开始下载 {name}（{base}）")
    thread = threading.Thread(
        target=_run_ollama_pull, args=(job_id, opener),
        daemon=True, name=f"ollama-pull-{job_id}")
    thread.start()
    return _pull_snapshot(job)


def get_ollama_pull(job_id: str) -> dict | None:
    with _PULL_LOCK:
        _prune_pull_jobs()
        job = _PULL_JOBS.get(job_id)
        return _pull_snapshot(job) if job else None


def get_active_ollama_pull() -> dict | None:
    """页面刷新后重新接上仍在后台运行的下载任务。"""
    with _PULL_LOCK:
        _prune_pull_jobs()
        for job in _PULL_JOBS.values():
            if job["status"] in _PULL_ACTIVE_STATUSES:
                return _pull_snapshot(job)
    return None


def cancel_ollama_pull(job_id: str) -> dict | None:
    with _PULL_LOCK:
        job = _PULL_JOBS.get(job_id)
        if not job:
            return None
        if job["status"] in _PULL_ACTIVE_STATUSES:
            job["cancel_requested"] = True
            job["status"] = "cancelling"
            job["current_status"] = "正在取消下载"
            job["message"] = "已请求取消，等待 Ollama 停止当前传输…"
            job["updated_at"] = db.now_iso()
            job["_cancel_event"].set()
            response = job.get("_response")
            snapshot = _pull_snapshot(job)
        else:
            response = None
            snapshot = _pull_snapshot(job)
    if response is not None:
        with contextlib.suppress(Exception):
            response.close()
    return snapshot


@contextlib.contextmanager
def _open_ollama_pull_stream(base: str, model: str):
    timeout = httpx.Timeout(connect=10, read=180, write=10, pool=10)
    with httpx.Client(trust_env=not _is_local_url(base), timeout=timeout) as client:
        with client.stream("POST", f"{base}/api/pull",
                           json={"model": model, "stream": True}) as resp:
            yield resp


def _update_pull_job(job_id: str, **updates) -> dict | None:
    with _PULL_LOCK:
        job = _PULL_JOBS.get(job_id)
        if not job:
            return None
        job.update(updates)
        job["updated_at"] = db.now_iso()
        return job


def _pull_progress(job: dict, event: dict) -> dict:
    raw_status = str(event.get("status") or "").strip()
    label = _PULL_STATUS_LABELS.get(raw_status.lower(), raw_status or "正在下载")
    total = event.get("total")
    completed = event.get("completed")
    if isinstance(total, (int, float)) and total > 0:
        key = str(event.get("digest") or raw_status or "layer")
        done = completed if isinstance(completed, (int, float)) else 0
        job["_layers"][key] = {
            "total": int(total), "completed": max(0, min(int(done), int(total)))}
    layers = job.get("_layers") or {}
    total_bytes = sum(layer["total"] for layer in layers.values())
    completed_bytes = sum(layer["completed"] for layer in layers.values())
    percent = (completed_bytes * 100.0 / total_bytes) if total_bytes else job.get("percent", 0.0)
    if raw_status.lower() != "success":
        percent = min(float(percent or 0), 99.9)
    return {
        "current_status": label,
        "message": label,
        "percent": round(float(percent or 0), 1),
        "completed_bytes": int(completed_bytes),
        "total_bytes": int(total_bytes),
    }


def _finish_pull_job(job_id: str, status: str, message: str,
                     error: str = "") -> None:
    with _PULL_LOCK:
        job = _PULL_JOBS.get(job_id)
        if not job:
            return
        job.update({
            "status": status, "message": message, "error": error,
            "current_status": message,
            "percent": 100.0 if status == "success" else job.get("percent", 0.0),
            "finished_at": db.now_iso(), "updated_at": db.now_iso(),
            "_finished_ts": time.time(), "_response": None,
        })
        username, model, base = job.get("_username", ""), job["model"], job["base_url"]
    action = {"success": "Ollama下载完成", "cancelled": "Ollama下载取消"}.get(
        status, "Ollama下载失败")
    _audit_pull(username, action, f"{model}（{base}）：{message}")


def _run_ollama_pull(job_id: str, opener=None) -> None:
    with _PULL_LOCK:
        job = _PULL_JOBS.get(job_id)
        if not job:
            return
        base, model = job["base_url"], job["model"]
        cancel_event = job["_cancel_event"]
    _update_pull_job(job_id, status="running", current_status="正在连接 Ollama",
                     message="正在连接 Ollama 并请求下载…")
    opener = opener or _open_ollama_pull_stream
    saw_success = False
    try:
        with opener(base, model) as resp:
            _update_pull_job(job_id, _response=resp)
            if cancel_event.is_set():
                raise _PullCancelled()
            if resp.status_code != 200:
                with contextlib.suppress(Exception):
                    resp.read()
                body = _redact_secret(getattr(resp, "text", ""), "")
                if resp.status_code == 404:
                    raise LLMError(
                        f"Ollama 找不到模型 {model}（HTTP 404），请核对模型名与标签，"
                        f"如 qwen3:14b。{('服务端返回：' + body) if body else ''}",
                        category="not_found", status=404)
                raise LLMError(
                    f"Ollama 下载请求失败（HTTP {resp.status_code}）。"
                    f"{('服务端返回：' + body) if body else '请检查 Ollama 是否正常运行。'}",
                    category="http", status=resp.status_code)
            for line in resp.iter_lines():
                if cancel_event.is_set():
                    raise _PullCancelled()
                if isinstance(line, bytes):
                    line = line.decode("utf-8", "replace")
                line = str(line or "").strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                if event.get("error"):
                    raise LLMError(
                        f"Ollama 下载失败：{event['error']}。请核对模型名、网络与磁盘空间后重试。",
                        category="pull_error")
                with _PULL_LOCK:
                    current = _PULL_JOBS.get(job_id)
                    if not current:
                        return
                    progress = _pull_progress(current, event)
                _update_pull_job(job_id, **progress)
                if str(event.get("status") or "").strip().lower() == "success":
                    saw_success = True
            if cancel_event.is_set():
                raise _PullCancelled()
        if not saw_success:
            raise LLMError(
                "下载中断：Ollama 连接已结束，但没有返回完成状态。"
                "请检查网络、磁盘空间与 Ollama 是否仍在运行，然后重新下载；"
                "已下载的部分通常会被 Ollama 复用。", category="interrupted")
    except _PullCancelled:
        _finish_pull_job(job_id, "cancelled", "下载已取消，可重新下载同一模型继续。")
        return
    except LLMError as e:
        if cancel_event.is_set():
            _finish_pull_job(job_id, "cancelled", "下载已取消，可重新下载同一模型继续。")
        else:
            _finish_pull_job(job_id, "error", str(e), error=str(e))
        return
    except Exception as e:  # noqa: BLE001
        if cancel_event.is_set():
            _finish_pull_job(job_id, "cancelled", "下载已取消，可重新下载同一模型继续。")
            return
        cfg = {"provider": "ollama", "base_url": base, "api_key": ""}
        if isinstance(e, httpx.TimeoutException):
            message = ("下载中断：等待 Ollama 进度超时。请检查网络与 Ollama 状态后重新下载；"
                       "已下载的部分通常会被 Ollama 复用。")
        elif isinstance(e, httpx.ConnectError):
            message = (f"无法连接 Ollama（{base}），请确认已启动（任务栏图标或 ollama serve）后重试。")
        else:
            message = f"下载中断：{_model_list_exc_error(e, cfg)}"
        _finish_pull_job(job_id, "error", message, error=message)
        return
    _finish_pull_job(job_id, "success", f"模型 {model} 下载完成，已自动选中。")


class _PullCancelled(Exception):
    pass


def test_connection(config: dict) -> dict:
    """真实发一个最小请求验证 BaseURL/Key/模型，返回 {ok, message}。"""
    for missing, message in (
            (not config["base_url"], "请先填写 BaseURL"),
            (not config["model"], "请先填写模型名"),
            (PROVIDERS[config["provider"]]["key_required"]
             and not config["api_key"], "请先填写 API Key")):
        if missing:
            record_channel_health(config.get("channel_id"), False, message)
            return {"ok": False, "message": message}
    # 测试超时取通道配置但封顶 120 秒，避免页面长时间挂起
    try:
        timeout = min(float(config.get("timeout_sec") or 60), 120)
    except (TypeError, ValueError):
        timeout = 60
    try:
        message = chat_completion(
            config, [{"role": "user", "content": "ping"}], tools=None,
            max_tokens=8, timeout=timeout
        )
    except LLMError as e:
        record_channel_health(config.get("channel_id"), False, str(e))
        return {"ok": False, "message": str(e)}
    reply = (message.get("content") or "").strip()[:80]
    result = {"ok": True,
              "message": f"连接成功：{PROVIDERS[config['provider']]['label']} · 模型 {config['model']} 可用"
                         + (f"，模型回复「{reply}」" if reply else "")}
    record_channel_health(config.get("channel_id"), True, result["message"])
    return result


# ---- 对话图片（截图粘贴）校验与视觉能力判定 ----
# 只接受 png/jpg/webp，限张数与大小，并核对文件头魔数，防止伪装格式；
# 审计只记元数据（张数/类型/字节），不保存原图。

CHAT_IMAGE_MEDIA_TYPES = {"image/png", "image/jpeg", "image/webp"}
CHAT_IMAGE_MAX_COUNT = 4
CHAT_IMAGE_MAX_BYTES = 5 * 1024 * 1024
CHAT_IMAGE_MAX_TOTAL_BYTES = 10 * 1024 * 1024

_VISION_MODEL_HINTS = (
    "gpt-4o", "gpt-4.1", "gpt-5", "chatgpt-4o", "o1", "o3", "o4",
    "claude-3", "claude-sonnet-4", "claude-opus-4", "claude-haiku-4",
    "claude-4", "vision", "-vl", "vl-", "llava", "moondream",
    "minicpm-v", "glm-4v", "qwen2-vl", "qwen2.5-vl", "qwen3-vl",
    "gemini", "pixtral", "internvl",
)


def supports_vision(config: dict) -> bool:
    """按提供方 + 模型名启发式判定视觉能力。

    OpenAI/Anthropic 官方多模态模型、Ollama 视觉模型（llava/qwen*-vl 等）、
    自定义接口的 VL 类模型判为支持；其余（含本地纯文本模型）判为不支持，
    调用方必须明确提示图片未发送，绝不假装已看图。判定不准时宁可判不支持。
    """
    model = str(config.get("model") or "").strip().lower()
    if not model:
        return False
    return any(hint in model for hint in _VISION_MODEL_HINTS)


def _image_magic_ok(media_type: str, raw: bytes) -> bool:
    if media_type == "image/png":
        return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if media_type == "image/jpeg":
        return raw.startswith(b"\xff\xd8\xff")
    if media_type == "image/webp":
        return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    return False


def validate_chat_images(images) -> list[dict]:
    """校验前端传来的图片列表，返回规范化 [{media_type, data, size, name}]。

    data 为纯 base64（允许带 data URL 前缀，校验后剥离）。非法时抛
    ValueError（中文可读），调用方转 400。
    """
    if not images:
        return []
    if not isinstance(images, list):
        raise ValueError("图片字段格式不正确")
    if len(images) > CHAT_IMAGE_MAX_COUNT:
        raise ValueError(f"一次最多发送 {CHAT_IMAGE_MAX_COUNT} 张图片")
    normalized, total = [], 0
    for idx, item in enumerate(images, 1):
        if not isinstance(item, dict):
            raise ValueError(f"第 {idx} 张图片格式不正确")
        media_type = str(item.get("media_type") or "").strip().lower()
        if media_type == "image/jpg":
            media_type = "image/jpeg"
        data = str(item.get("data") or "").strip()
        if data.startswith("data:"):
            head, _, data = data.partition(",")
            declared = head[5:].split(";")[0].strip().lower()
            if declared == "image/jpg":
                declared = "image/jpeg"
            if declared and not media_type:
                media_type = declared
        if media_type not in CHAT_IMAGE_MEDIA_TYPES:
            raise ValueError(
                f"第 {idx} 张图片格式不支持（仅 png/jpg/webp）：{media_type or '未知'}")
        if not data:
            raise ValueError(f"第 {idx} 张图片内容为空")
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError) as e:
            raise ValueError(f"第 {idx} 张图片数据损坏（base64 解码失败）") from e
        if len(raw) > CHAT_IMAGE_MAX_BYTES:
            raise ValueError(
                f"第 {idx} 张图片过大（{len(raw) // 1024} KB，上限 "
                f"{CHAT_IMAGE_MAX_BYTES // 1024 // 1024} MB），请压缩或裁剪后再发")
        if not _image_magic_ok(media_type, raw):
            raise ValueError(f"第 {idx} 张图片内容与声明格式 {media_type} 不符，已拒绝")
        total += len(raw)
        if total > CHAT_IMAGE_MAX_TOTAL_BYTES:
            raise ValueError("图片总大小超过 10 MB 上限，请减少张数或压缩后再发")
        normalized.append({
            "media_type": media_type, "data": data, "size": len(raw),
            "name": str(item.get("name") or f"图片{idx}")[:120],
        })
    return normalized


def chat_completion(config: dict, messages: list[dict], tools: list[dict] | None = None,
                    max_tokens: int = 8192, timeout: float | None = None) -> dict:
    """统一对话接口，返回规范化 {content, tool_calls, finish_reason,
    reasoning_content, usage}。失败抛 LLMError（中文）。
    timeout 未指定时取通道配置 timeout_sec（默认 300 秒）。
    max_tokens 默认 8192：reasoning 型模型（如 DeepSeek 系列）思考过程
    也计入输出额度，2048 容易思考烧完额度导致 content 为空
    （finish_reason=length），真机已实证。"""
    if timeout is None:
        try:
            timeout = float(config.get("timeout_sec") or DEFAULT_TIMEOUT_SEC)
        except (TypeError, ValueError):
            timeout = DEFAULT_TIMEOUT_SEC
    try:
        if config["protocol"] == "anthropic":
            return _chat_anthropic(config, messages, tools, max_tokens,
                                   timeout)
        return _chat_openai(config, messages, tools, max_tokens, timeout)
    except LLMError:
        raise
    except Exception as e:  # noqa: BLE001 - 畸形响应/配置不得冒泡成 500
        raise LLMError(f"模型响应格式异常：{e}",
                       category="invalid_response") from e


# ---- Provider 响应畸形防御 ----
# 口径：choices/content/tool_calls/reasoning/usage/stop_reason 各层
# 类型异常一律转 LLMError（category=invalid_response），绝不把
# dict/list 偷偷 str() 成回复、绝不静默丢弃畸形 tool_call 后甩
# 空气泡、绝不让 AttributeError/TypeError 冒泡成 500。合法的
# provider 变体仍放行：content 为 null（纯工具调用）、content
# parts 数组、arguments 为对象、reasoning 别名字段。

def _malformed(detail: str):
    raise LLMError(f"模型响应格式异常：{detail}",
                   category="invalid_response")


def _resp_text(resp) -> str:
    text = getattr(resp, "text", "")
    return text[:300] if isinstance(text, str) else ""


def _optional_str(value, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        _malformed(f"{field} 应为字符串，实际为 {type(value).__name__}")
    return value


def _validate_usage(data: dict) -> dict:
    usage = data.get("usage")
    if usage is None:
        return {}
    if not isinstance(usage, dict):
        _malformed(f"usage 应为对象，实际为 {type(usage).__name__}")
    return usage


def _check_error_field(data: dict) -> None:
    error = data.get("error")
    if error:
        detail = ""
        if isinstance(error, dict):
            detail = str(error.get("message") or error.get("code")
                         or "")[:200]
        elif isinstance(error, str):
            detail = error[:200]
        _malformed(f"服务端返回 error{('：' + detail) if detail else ''}")


def parse_openai_response(data) -> dict:
    """解析 OpenAI 兼容响应 -> 规范化消息；畸形抛 LLMError。"""
    if not isinstance(data, dict):
        _malformed(f"响应应为 JSON 对象，实际为 {type(data).__name__}")
    _check_error_field(data)
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        _malformed("choices 缺失、为空或不是数组")
    choice = choices[0]
    if not isinstance(choice, dict):
        _malformed(f"choices[0] 应为对象，实际为 "
                   f"{type(choice).__name__}")
    message = choice.get("message")
    if not isinstance(message, dict):
        _malformed(f"choices[0].message 应为对象，实际为 "
                   f"{type(message).__name__}")
    if "role" in message:
        _optional_str(message.get("role"), "message.role")
    content = message.get("content")
    if content is None:
        content = ""
    elif isinstance(content, list):
        parts = []
        for i, part in enumerate(content):
            if not isinstance(part, dict):
                _malformed(f"content[{i}] 应为对象，实际为 "
                           f"{type(part).__name__}")
            if part.get("type") not in ("text", "output_text", None):
                _malformed(f"content[{i}].type 畸形："
                           f"{part.get('type')!r}")
            text = part.get("text")
            if not isinstance(text, str):
                _malformed(f"content[{i}].text 应为字符串，实际为 "
                           f"{type(text).__name__}")
            parts.append(text)
        content = "".join(parts)
    elif not isinstance(content, str):
        _malformed(f"message.content 应为字符串，实际为 "
                   f"{type(content).__name__}")
    reasoning = _optional_str(message.get("reasoning_content"),
                              "message.reasoning_content")
    if "reasoning" in message:
        alias = _optional_str(message.get("reasoning"),
                              "message.reasoning")
        reasoning = reasoning or alias
    raw_calls = message.get("tool_calls")
    if raw_calls is None:
        raw_calls = []
    if not isinstance(raw_calls, list):
        _malformed(f"message.tool_calls 应为数组，实际为 "
                   f"{type(raw_calls).__name__}")
    tool_calls = []
    for i, call in enumerate(raw_calls):
        if not isinstance(call, dict):
            _malformed(f"tool_calls[{i}] 应为对象，实际为 "
                       f"{type(call).__name__}")
        fn = call.get("function")
        if not isinstance(fn, dict):
            _malformed(f"tool_calls[{i}].function 应为对象，实际为 "
                       f"{type(fn).__name__}")
        name = fn.get("name")
        if not isinstance(name, str) or not name.strip():
            _malformed(f"tool_calls[{i}].function.name 畸形：{name!r}")
        arguments = fn.get("arguments")
        if arguments is None:
            arguments = "{}"
        elif isinstance(arguments, (dict, list)):
            arguments = json.dumps(arguments, ensure_ascii=False)
        elif not isinstance(arguments, str):
            _malformed(f"tool_calls[{i}].function.arguments 应为"
                       f"字符串，实际为 {type(arguments).__name__}")
        call_id = call.get("id")
        if call_id is None:
            call_id = ""
        elif isinstance(call_id, int) and not isinstance(call_id, bool):
            call_id = str(call_id)
        elif not isinstance(call_id, str):
            _malformed(f"tool_calls[{i}].id 应为字符串，实际为 "
                       f"{type(call_id).__name__}")
        if "type" in call:
            _optional_str(call.get("type"), f"tool_calls[{i}].type")
        tool_calls.append({
            "id": call_id, "type": call.get("type") or "function",
            "function": {"name": name, "arguments": arguments}})
    return {"content": content, "tool_calls": tool_calls,
            "finish_reason": _optional_str(
                choice.get("finish_reason"), "finish_reason"),
            "reasoning_content": reasoning,
            "usage": _validate_usage(data)}


def _chat_openai(config, messages, tools, max_tokens, timeout) -> dict:
    try:
        temperature = float(config.get("temperature", DEFAULT_TEMPERATURE))
    except (TypeError, ValueError):
        temperature = DEFAULT_TEMPERATURE
    payload = {"model": config["model"], "messages": messages,
               "temperature": temperature, "max_tokens": max_tokens}
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    try:
        resp = _http("POST", f"{_openai_base(config)}/chat/completions",
                          headers=_headers_openai(config), json=payload, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        raise LLMError(friendly_exc_error(e, config)) from e
    if resp.status_code != 200:
        if tools and _looks_like_tool_unsupported(resp.status_code,
                                                 _resp_text(resp)):
            raise ToolUnsupportedError("当前模型不支持工具调用")
        raise LLMError(friendly_http_error(resp.status_code,
                                           _resp_text(resp), config))
    try:
        data = resp.json()
    except Exception as e:  # noqa: BLE001 - 非 JSON 响应
        raise LLMError(f"模型响应格式异常：{_resp_text(resp)}",
                       category="invalid_response") from e
    return parse_openai_response(data)


# ---- Anthropic Messages 协议转换（纯函数，便于单元测试） ----

def to_anthropic_request(messages: list[dict], tools: list[dict] | None,
                         model: str, max_tokens: int,
                         temperature: float | None = None) -> dict:
    system_parts, converted = [], []
    for msg in messages:
        role, content = msg.get("role"), msg.get("content") or ""
        if role == "system":
            system_parts.append(content if isinstance(content, str) else "")
        elif role == "user":
            if isinstance(content, list):
                # OpenAI 多模态 parts -> Anthropic image/text 块
                blocks = []
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    if part.get("type") == "text" and part.get("text"):
                        blocks.append({"type": "text", "text": part["text"]})
                    elif part.get("type") == "image_url":
                        url = str((part.get("image_url") or {}).get("url") or "")
                        m = re.match(r"data:(image/(?:png|jpeg|webp));base64,(.+)",
                                     url, flags=re.S)
                        if m:
                            blocks.append({
                                "type": "image",
                                "source": {"type": "base64",
                                           "media_type": m.group(1),
                                           "data": m.group(2)}})
                converted.append({"role": "user",
                                  "content": blocks or ""})
            else:
                converted.append({"role": "user", "content": content})
        elif role == "assistant":
            blocks = []
            if content:
                blocks.append({"type": "text", "text": content})
            for call in msg.get("tool_calls") or []:
                fn = call.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except ValueError:
                    args = {}
                blocks.append({"type": "tool_use", "id": call.get("id", ""),
                               "name": fn.get("name", ""), "input": args})
            converted.append({"role": "assistant", "content": blocks or content})
        elif role == "tool":
            block = {"type": "tool_result", "tool_use_id": msg.get("tool_call_id", ""),
                     "content": content}
            # 连续 tool_result 合并进同一条 user 消息（Anthropic 要求）
            if converted and converted[-1]["role"] == "user" and isinstance(converted[-1]["content"], list):
                converted[-1]["content"].append(block)
            else:
                converted.append({"role": "user", "content": [block]})
    payload = {"model": model, "max_tokens": max_tokens, "messages": converted}
    if temperature is not None:
        payload["temperature"] = temperature
    if system_parts:
        payload["system"] = "\n".join(system_parts)
    if tools:
        payload["tools"] = [
            {"name": t["function"]["name"],
             "description": t["function"].get("description", ""),
             "input_schema": t["function"].get("parameters") or {"type": "object", "properties": {}}}
            for t in tools
        ]
    return payload


def parse_anthropic_response(data: dict) -> dict:
    """解析 Anthropic 响应 content 块 -> 规范化 {content, tool_calls}。

    畸形口径与 OpenAI 路径一致：data/content/block 各层类型异常、
    text/thinking 非字符串、tool_use 的 id/name/input 畸形、
    stop_reason/usage 类型异常一律抛 LLMError，不静默丢弃、
    不冒泡 AttributeError。redacted_thinking 为合法块（内容不可
    见，忽略）；未知 block type 视为畸形，避免静默丢内容。
    content=[] 放行（空回复由 Agent 续跑收尾，不在此误判）。
    """
    if not isinstance(data, dict):
        _malformed(f"响应应为 JSON 对象，实际为 {type(data).__name__}")
    _check_error_field(data)
    content = data.get("content")
    if not isinstance(content, list):
        _malformed(f"content 应为数组，实际为 {type(content).__name__}")
    texts, tool_calls, thinking = [], [], []
    for i, block in enumerate(content):
        if not isinstance(block, dict):
            _malformed(f"content[{i}] 应为对象，实际为 "
                       f"{type(block).__name__}")
        block_type = block.get("type")
        if block_type == "thinking":
            text = block.get("thinking")
            if not isinstance(text, str):
                _malformed(f"content[{i}].thinking 应为字符串，实际为 "
                           f"{type(text).__name__}")
            thinking.append(text)
        elif block_type == "redacted_thinking":
            if "data" in block and not isinstance(block["data"], str):
                _malformed(f"content[{i}].data 应为字符串")
        elif block_type == "text":
            text = block.get("text")
            if not isinstance(text, str):
                _malformed(f"content[{i}].text 应为字符串，实际为 "
                           f"{type(text).__name__}")
            texts.append(text)
        elif block_type == "tool_use":
            call_id = block.get("id")
            if not isinstance(call_id, str) or not call_id.strip():
                _malformed(f"content[{i}].id 畸形：{call_id!r}")
            name = block.get("name")
            if not isinstance(name, str) or not name.strip():
                _malformed(f"content[{i}].name 畸形：{name!r}")
            tool_input = block.get("input")
            if not isinstance(tool_input, dict):
                _malformed(f"content[{i}].input 应为对象，实际为 "
                           f"{type(tool_input).__name__}")
            tool_calls.append({
                "id": call_id, "type": "function",
                "function": {"name": name,
                             "arguments": json.dumps(
                                 tool_input, ensure_ascii=False)}})
        else:
            _malformed(f"content[{i}].type 畸形：{block_type!r}")
    return {"content": "".join(texts), "tool_calls": tool_calls,
            "finish_reason": _optional_str(data.get("stop_reason"),
                                           "stop_reason"),
            "reasoning_content": "".join(thinking),
            "usage": _validate_usage(data)}


def _chat_anthropic(config, messages, tools, max_tokens, timeout) -> dict:
    try:
        temperature = float(config.get("temperature", DEFAULT_TEMPERATURE))
    except (TypeError, ValueError):
        temperature = DEFAULT_TEMPERATURE
    payload = to_anthropic_request(messages, tools, config["model"],
                                   max_tokens, temperature=temperature)
    try:
        resp = _http("POST", f"{_anthropic_base(config)}/v1/messages",
                          headers=_headers_anthropic(config), json=payload, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        raise LLMError(friendly_exc_error(e, config)) from e
    if resp.status_code != 200:
        if tools and _looks_like_tool_unsupported(resp.status_code,
                                                 _resp_text(resp)):
            raise ToolUnsupportedError("当前模型不支持工具调用")
        raise LLMError(friendly_http_error(resp.status_code,
                                           _resp_text(resp), config))
    try:
        data = resp.json()
    except Exception as e:  # noqa: BLE001 - 非 JSON 响应
        raise LLMError(f"模型响应格式异常：{_resp_text(resp)}",
                       category="invalid_response") from e
    return parse_anthropic_response(data)
