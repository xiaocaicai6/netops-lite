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

配置存 SQLite（每种提供方独立保存，切换不丢失），API Key 加密存储；
环境变量 NETOPS_LLM_* 作为初始默认值，UI 设置优先。
"""
import json
import os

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
               "default_model": "", "protocol": "openai", "key_required": True},
}

GUIDANCE = (
    "尚未检测到可用的大模型，对话助手暂时无法回答（巡检、报告、拓扑、配置备份等功能不受影响）。\n\n"
    "请到「设置」页配置大模型，四种方式任选：\n"
    "1. Ollama 本地（推荐，数据不出本机）：安装 Ollama（https://ollama.com/download），"
    "执行 ollama pull qwen3:14b（32GB 内存可考虑 qwen3:32b 量化版），设置页选 Ollama 并测试连接。\n"
    "2. OpenAI / Anthropic：填入官方 API Key 与模型名。\n"
    "3. 自定义 OpenAI 兼容 API：DeepSeek、通义、Kimi 等，填其 BaseURL、Key 与模型名"
    "（注意：设备回显数据将发送到云端）。"
)


class LLMError(RuntimeError):
    """已转成中文可读提示的 LLM 错误。"""


class ToolUnsupportedError(LLMError):
    """模型/端点不支持工具调用，Agent 应降级为普通对话。"""


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


def get_llm_config(fernet_key: bytes, provider: str | None = None) -> dict:
    """读取某提供方配置（默认当前选中的）。UI 设置优先，环境变量兜底。"""
    s = db.get_settings()
    provider = provider or s.get("llm_provider") or _env("NETOPS_LLM_PROVIDER") or "ollama"
    if provider not in PROVIDERS:
        provider = "ollama"
    meta = PROVIDERS[provider]
    base_url = (s.get(f"llm_{provider}_base_url") or "").strip()
    model = (s.get(f"llm_{provider}_model") or "").strip()
    api_key = decrypt_text(fernet_key, s.get(f"llm_{provider}_api_key_enc", ""))
    if provider == (s.get("llm_provider") or "ollama"):
        # 环境变量仅作为当前提供方的初始默认值
        base_url = base_url or _env("NETOPS_LLM_BASE_URL")
        model = model or _env("NETOPS_LLM_MODEL")
        api_key = api_key or _env("NETOPS_LLM_API_KEY")
    return {
        "provider": provider,
        "protocol": meta["protocol"],
        "base_url": (base_url or meta["default_base_url"]).rstrip("/"),
        "model": model or meta["default_model"],
        "api_key": api_key,
    }


def mask_key(api_key: str) -> str:
    if not api_key:
        return ""
    return "••••" + api_key[-4:] if len(api_key) > 4 else "••••"


def settings_for_ui(fernet_key: bytes) -> dict:
    """设置页回显：含每种提供方字段，API Key 只回掩码，绝不回明文。"""
    s = db.get_settings()
    providers = {}
    for name, meta in PROVIDERS.items():
        cfg = get_llm_config(fernet_key, name)
        providers[name] = {
            "label": meta["label"],
            "base_url": cfg["base_url"],
            "model": cfg["model"],
            "api_key_masked": mask_key(cfg["api_key"]),
            "api_key_set": bool(cfg["api_key"]),
            "key_required": meta["key_required"],
        }
    return {"provider": s.get("llm_provider") or "ollama", "providers": providers}


def save_llm_settings(fernet_key: bytes, provider: str, base_url: str,
                      model: str, api_key: str | None) -> None:
    """保存并立即生效（每次对话都重新读配置，无需重启）。
    api_key 为 None/空字符串表示不修改已保存的 Key。"""
    from .crypto import encrypt_text

    if provider not in PROVIDERS:
        raise LLMError(f"不支持的提供方：{provider}")
    db.set_setting("llm_provider", provider)
    db.set_setting(f"llm_{provider}_base_url", (base_url or "").strip())
    db.set_setting(f"llm_{provider}_model", (model or "").strip())
    if api_key:
        db.set_setting(f"llm_{provider}_api_key_enc", encrypt_text(fernet_key, api_key))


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


def list_ollama_models(base_url: str) -> list[str]:
    """拉取 Ollama 本地已下载模型列表，失败抛 LLMError（前端降级为手动输入）。"""
    base = (base_url or "http://localhost:11434").rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    try:
        resp = _http("GET", f"{base}/api/tags", timeout=5)
    except Exception as e:  # noqa: BLE001
        raise LLMError(f"无法连接 Ollama（{base}），请确认已启动：{e}") from e
    if resp.status_code != 200:
        raise LLMError(f"Ollama 返回 HTTP {resp.status_code}")
    return [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]


def test_connection(config: dict) -> dict:
    """真实发一个最小请求验证 BaseURL/Key/模型，返回 {ok, message}。"""
    if not config["base_url"]:
        return {"ok": False, "message": "请先填写 BaseURL"}
    if not config["model"]:
        return {"ok": False, "message": "请先填写模型名"}
    if PROVIDERS[config["provider"]]["key_required"] and not config["api_key"]:
        return {"ok": False, "message": "请先填写 API Key"}
    try:
        message = chat_completion(
            config, [{"role": "user", "content": "ping"}], tools=None, max_tokens=8, timeout=60
        )
    except LLMError as e:
        return {"ok": False, "message": str(e)}
    reply = (message.get("content") or "").strip()[:80]
    return {"ok": True,
            "message": f"连接成功：{PROVIDERS[config['provider']]['label']} · 模型 {config['model']} 可用"
                       + (f"，模型回复「{reply}」" if reply else "")}


def chat_completion(config: dict, messages: list[dict], tools: list[dict] | None = None,
                    max_tokens: int = 2048, timeout: float = 300) -> dict:
    """统一对话接口，返回规范化 {content, tool_calls}。失败抛 LLMError（中文）。"""
    if config["protocol"] == "anthropic":
        return _chat_anthropic(config, messages, tools, max_tokens, timeout)
    return _chat_openai(config, messages, tools, max_tokens, timeout)


def _chat_openai(config, messages, tools, max_tokens, timeout) -> dict:
    payload = {"model": config["model"], "messages": messages,
               "temperature": 0.2, "max_tokens": max_tokens}
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    try:
        resp = _http("POST", f"{_openai_base(config)}/chat/completions",
                          headers=_headers_openai(config), json=payload, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        raise LLMError(friendly_exc_error(e, config)) from e
    if resp.status_code != 200:
        if tools and _looks_like_tool_unsupported(resp.status_code, resp.text):
            raise ToolUnsupportedError("当前模型不支持工具调用")
        raise LLMError(friendly_http_error(resp.status_code, resp.text, config))
    try:
        message = resp.json()["choices"][0]["message"]
    except (KeyError, IndexError, TypeError, ValueError) as e:
        raise LLMError(f"模型响应格式异常：{resp.text[:300]}") from e
    return {"content": message.get("content") or "",
            "tool_calls": message.get("tool_calls") or []}


# ---- Anthropic Messages 协议转换（纯函数，便于单元测试） ----

def to_anthropic_request(messages: list[dict], tools: list[dict] | None,
                         model: str, max_tokens: int) -> dict:
    system_parts, converted = [], []
    for msg in messages:
        role, content = msg.get("role"), msg.get("content") or ""
        if role == "system":
            system_parts.append(content)
        elif role == "user":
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
    """解析 Anthropic 响应 content 块 -> 规范化 {content, tool_calls}。"""
    texts, tool_calls = [], []
    for block in data.get("content") or []:
        if block.get("type") == "text":
            texts.append(block.get("text", ""))
        elif block.get("type") == "tool_use":
            tool_calls.append({
                "id": block.get("id", ""),
                "type": "function",
                "function": {"name": block.get("name", ""),
                             "arguments": json.dumps(block.get("input") or {}, ensure_ascii=False)},
            })
    return {"content": "".join(texts), "tool_calls": tool_calls}


def _chat_anthropic(config, messages, tools, max_tokens, timeout) -> dict:
    payload = to_anthropic_request(messages, tools, config["model"], max_tokens)
    try:
        resp = _http("POST", f"{_anthropic_base(config)}/v1/messages",
                          headers=_headers_anthropic(config), json=payload, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        raise LLMError(friendly_exc_error(e, config)) from e
    if resp.status_code != 200:
        if tools and _looks_like_tool_unsupported(resp.status_code, resp.text):
            raise ToolUnsupportedError("当前模型不支持工具调用")
        raise LLMError(friendly_http_error(resp.status_code, resp.text, config))
    try:
        return parse_anthropic_response(resp.json())
    except ValueError as e:
        raise LLMError(f"模型响应格式异常：{resp.text[:300]}") from e
