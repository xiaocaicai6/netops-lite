"""大模型多通道（v1.8.1）测试：通道 CRUD/复制/设默认、切换生效（假端点）、
老配置迁移、删除保护与回退、每通道模型拉取/测试连接/Ollama 下载、
Key 掩码加密与日志不泄 Key、失败提示与一键切换入口、只读权限、
可选框 UI（输入工具行/设置页，顶栏无通道展示、长名截断）DOM 冒烟。
运行：python -m unittest tests.test_llm_channels -v
"""
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-chan-"))

from fastapi.testclient import TestClient  # noqa: E402

from app import agent, crypto, db, kb, llm  # noqa: E402
from app.main import app  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML_PATH = ROOT / "app" / "static" / "index.html"
ADMIN_PW = "AdminPass#2026"
VIEWER_PW = "ViewerPass#2026"
SECRET = "sk-channel-secret-abcdef1234"


class FakeResponse:
    def __init__(self, status_code=200, data=None, text=""):
        self.status_code = status_code
        self._data = data if data is not None else {}
        self.text = text or json.dumps(self._data, ensure_ascii=False)

    def json(self):
        return self._data


def reset_channels():
    db.init_db()
    db.execute("DELETE FROM llm_channels")
    for key in list(db.get_settings()):
        if key.startswith("llm_"):
            db.execute("DELETE FROM settings WHERE key=?", (key,))
    db.set_setting("llm_provider", "ollama")


class ChannelTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_channels()
        cls.key = crypto.derive_fernet_key("pw123456", crypto.new_salt())

    @classmethod
    def tearDownClass(cls):
        reset_channels()

    def setUp(self):
        reset_channels()


class TestMigration(ChannelTestBase):
    def test_legacy_single_channel_migrates_to_default(self):
        db.set_setting("llm_provider", "openai")
        db.set_setting("llm_openai_base_url", "https://api.openai.com/v1")
        db.set_setting("llm_openai_model", "gpt-4o-mini")
        db.set_setting("llm_openai_api_key_enc",
                       crypto.encrypt_text(self.key, SECRET))
        db.set_setting("llm_ollama_base_url", "http://localhost:11434")
        db.set_setting("llm_ollama_model", "qwen3:14b")
        data = llm.list_channels(self.key)
        names = [c["name"] for c in data["channels"]]
        self.assertEqual(names[0], "默认通道")
        current = data["current_channel"]
        self.assertEqual(current["provider"], "openai")
        self.assertEqual(current["model"], "gpt-4o-mini")
        self.assertEqual(current["api_key_masked"], "••••1234")
        # 其余提供方原配置一并迁移，不丢
        self.assertIn("Ollama 本地（原配置）", names)
        cfg = llm.get_llm_config(self.key)
        self.assertEqual(cfg["api_key"], SECRET)
        self.assertEqual(cfg["channel_name"], "默认通道")
        # 幂等：重复 ensure 不重复迁移
        self.assertEqual(len(llm.ensure_channels()), 2)

    def test_fresh_install_gets_one_default_channel(self):
        data = llm.list_channels(self.key)
        self.assertEqual(len(data["channels"]), 1)
        self.assertEqual(data["current_channel"]["name"], "默认通道")
        self.assertEqual(data["current_channel"]["provider"], "ollama")


class TestChannelCrud(ChannelTestBase):
    def test_create_update_copy_activate_delete_fallback(self):
        llm.ensure_channels()
        cloud = llm.create_channel(
            self.key, "云端备用", "custom",
            base_url="https://api.deepseek.com", model="deepseek-chat",
            api_key=SECRET, temperature=0.5, timeout_sec=60)
        self.assertFalse(cloud["is_current"])
        self.assertEqual(cloud["api_key_masked"], "••••1234")
        self.assertEqual(cloud["temperature"], 0.5)
        # 编辑留空不覆盖 Key
        updated = llm.update_channel(
            self.key, cloud["id"], "云端备用", "custom",
            base_url="https://api.deepseek.com", model="deepseek-reasoner",
            api_key=None, temperature=0.3, timeout_sec=90)
        self.assertEqual(updated["model"], "deepseek-reasoner")
        self.assertTrue(updated["api_key_set"])
        self.assertEqual(
            llm.get_llm_config(self.key, channel_id=cloud["id"])["api_key"],
            SECRET)
        # 复制含 Key、非当前、名称自动去重
        copy1 = llm.duplicate_channel(self.key, cloud["id"])
        copy2 = llm.duplicate_channel(self.key, cloud["id"])
        self.assertEqual(copy1["name"], "云端备用 副本")
        self.assertEqual(copy2["name"], "云端备用 副本 2")
        self.assertFalse(copy1["is_current"])
        self.assertTrue(copy1["api_key_set"])
        # 设为当前
        result = llm.activate_channel(self.key, cloud["id"], username="admin")
        self.assertIn("云端备用", result["message"])
        self.assertEqual(llm.get_llm_config(self.key)["channel_id"],
                         cloud["id"])
        # 删除当前通道自动回退并明确提示
        deleted = llm.delete_channel(self.key, cloud["id"])
        self.assertTrue(deleted["was_current"])
        self.assertIsNotNone(deleted["switched_to"])
        self.assertIn("自动切换到", deleted["message"])
        self.assertNotEqual(llm.get_llm_config(self.key)["channel_id"],
                            cloud["id"])

    def test_last_channel_guard_and_validation(self):
        rows = llm.ensure_channels()
        with self.assertRaises(llm.LLMError) as ctx:
            llm.delete_channel(self.key, rows[0]["id"])
        self.assertEqual(ctx.exception.category, "last_channel")
        with self.assertRaises(llm.LLMError):
            llm.create_channel(self.key, "默认通道", "ollama")  # 同名
        with self.assertRaises(llm.LLMError):
            llm.create_channel(self.key, "x", "nope")
        with self.assertRaises(llm.LLMError):
            llm.create_channel(self.key, "x", "custom",
                               base_url="not-a-url")
        with self.assertRaises(llm.LLMError):
            llm.create_channel(self.key, "x", "ollama", temperature=3)
        with self.assertRaises(llm.LLMError):
            llm.create_channel(self.key, "x", "ollama", timeout_sec=1)
        with self.assertRaises(llm.LLMError) as ctx:
            llm.activate_channel(self.key, 99999)
        self.assertEqual(ctx.exception.status, 404)

    def test_clear_api_key(self):
        channel = llm.create_channel(
            self.key, "待清Key", "openai", model="gpt-4o-mini",
            api_key=SECRET)
        updated = llm.update_channel(
            self.key, channel["id"], "待清Key", "openai",
            model="gpt-4o-mini", clear_api_key=True)
        self.assertFalse(updated["api_key_set"])


class TestSwitchAndPerChannel(ChannelTestBase):
    def _two_channels(self):
        llm.ensure_channels()
        a = llm.create_channel(
            self.key, "通道A", "custom", base_url="https://a.example.com/v1",
            model="model-a", api_key="sk-a-1111", temperature=0.7,
            timeout_sec=45)
        b = llm.create_channel(
            self.key, "通道B", "custom", base_url="https://b.example.com/v1",
            model="model-b", api_key="sk-b-2222")
        return a, b

    def test_switch_takes_effect_on_next_request(self):
        a, b = self._two_channels()
        calls = []

        def fake_http(method, url, **kwargs):
            calls.append((url, kwargs))
            return FakeResponse(data={"choices": [
                {"message": {"content": "ok", "tool_calls": []}}]})

        with mock.patch.object(llm, "_http", side_effect=fake_http):
            llm.activate_channel(self.key, a["id"], username="admin")
            llm.chat_completion(llm.get_llm_config(self.key),
                                [{"role": "user", "content": "hi"}])
            llm.activate_channel(self.key, b["id"], username="admin")
            llm.chat_completion(llm.get_llm_config(self.key),
                                [{"role": "user", "content": "hi"}])
        self.assertEqual(calls[0][0],
                         "https://a.example.com/v1/chat/completions")
        self.assertEqual(calls[1][0],
                         "https://b.example.com/v1/chat/completions")
        self.assertEqual(calls[0][1]["headers"]["Authorization"],
                         "Bearer sk-a-1111")
        self.assertEqual(calls[1][1]["headers"]["Authorization"],
                         "Bearer sk-b-2222")
        # 通道温度/超时生效
        self.assertEqual(calls[0][1]["json"]["temperature"], 0.7)
        self.assertEqual(calls[0][1]["timeout"], 45)

    def test_per_channel_models_and_health(self):
        a, _b = self._two_channels()
        calls = []

        def fake_http(method, url, **kwargs):
            calls.append((method, url, kwargs))
            if url.endswith("/models"):
                return FakeResponse(data={"data": [{"id": "model-a"}]})
            return FakeResponse(data={"choices": [
                {"message": {"content": "pong", "tool_calls": []}}]})

        config = llm.get_llm_config(self.key, channel_id=a["id"])
        with mock.patch.object(llm, "_http", side_effect=fake_http):
            models = llm.list_models(config)
            result = llm.test_connection(config)
        self.assertEqual(models[0]["id"], "model-a")
        self.assertEqual(calls[0][1], "https://a.example.com/v1/models")
        self.assertTrue(result["ok"])
        channel = next(c for c in llm.list_channels(self.key)["channels"]
                       if c["id"] == a["id"])
        self.assertTrue(channel["last_test_ok"])
        self.assertTrue(channel["last_test_at"])
        # 失败也落健康状态
        with mock.patch.object(
                llm, "_http",
                return_value=FakeResponse(401, text="bad key")):
            result = llm.test_connection(config)
        self.assertFalse(result["ok"])
        channel = next(c for c in llm.list_channels(self.key)["channels"]
                       if c["id"] == a["id"])
        self.assertFalse(channel["last_test_ok"])

    def test_kb_embedding_follows_current_channel(self):
        llm.ensure_channels()  # 默认 Ollama 当前
        self.assertEqual(kb._ollama_base(self.key), "http://localhost:11434")
        cloud = llm.create_channel(
            self.key, "云端", "openai", model="gpt-4o-mini",
            api_key=SECRET, make_current=True)
        self.assertTrue(cloud["is_current"])
        # 当前为云端：不偷用其他通道，向量化降级 BM25
        self.assertEqual(kb._ollama_base(self.key), "")
        self.assertIsNone(kb._try_embed_all(["文本"], self.key))

    def test_agent_failure_offers_switch_without_auto_switch(self):
        a, b = self._two_channels()
        llm.activate_channel(self.key, a["id"], username="admin")
        ctx = {"username": "admin", "fernet_key": self.key,
               "role": "admin", "device_id": None}
        with mock.patch.object(llm, "check_available",
                               return_value=(True, "可用")), \
                mock.patch.object(
                    llm, "chat_completion",
                    side_effect=llm.LLMError("连接超时（假端点）")):
            result = agent.run_agent(ctx, [], "交换机 CPU 高怎么办")
        self.assertFalse(result["llm_available"])
        self.assertIn("通道A", result["reply"])
        self.assertIn("连接超时", result["reply"])
        self.assertEqual(result["llm_error"]["channel_id"], a["id"])
        others = [c for c in result["channels"] if not c["is_current"]]
        self.assertIn(b["id"], [c["id"] for c in others])
        # 不自动切换：当前仍是 A
        self.assertEqual(llm.get_llm_config(self.key)["channel_id"], a["id"])


class TestChannelApi(ChannelTestBase):
    @classmethod
    def setUpClass(cls):
        reset_channels()
        for table in ("audit_logs", "platform_logs", "users"):
            with contextlib.suppress(Exception):
                db.execute(f"DELETE FROM {table}")
        cls.client = TestClient(app)
        cls.client.__enter__()
        resp = cls.client.post("/api/auth/setup", json={
            "username": "admin", "password": ADMIN_PW})
        if resp.status_code != 200:
            resp = cls.client.post("/api/auth/login", json={
                "username": "admin", "password": ADMIN_PW})
        assert resp.status_code == 200, resp.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        reset_channels()

    def viewer_client(self):
        self.client.post("/api/users", json={
            "username": "viewer", "password": VIEWER_PW, "role": "readonly"})
        viewer = TestClient(app)
        viewer.__enter__()
        self.addCleanup(viewer.__exit__, None, None, None)
        resp = viewer.post("/api/auth/login", json={
            "username": "viewer", "password": VIEWER_PW})
        self.assertEqual(resp.status_code, 200, resp.text)
        return viewer

    def test_channel_api_crud_switch_and_no_key_leak(self):
        resp = self.client.post("/api/llm/channels", json={
            "name": "云端备用", "provider": "custom",
            "base_url": "https://api.deepseek.com", "model": "deepseek-chat",
            "api_key": SECRET, "temperature": 0.5, "timeout_sec": 60})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertNotIn(SECRET, resp.text)
        channel = resp.json()["channel"]
        self.assertEqual(channel["api_key_masked"], "••••1234")
        # 落库为密文
        row = db.query_one("SELECT api_key_enc FROM llm_channels WHERE id=?",
                           (channel["id"],))
        self.assertNotIn(SECRET, row["api_key_enc"])
        # 切换 + 平台日志/审计不泄 Key
        resp = self.client.post(
            f"/api/llm/channels/{channel['id']}/activate", json={})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("云端备用", resp.json()["message"])
        logs = db.query("SELECT summary, detail_json FROM platform_logs")
        audits = db.query("SELECT action, detail FROM audit_logs")
        blob = json.dumps(logs + audits, ensure_ascii=False)
        self.assertNotIn(SECRET, blob)
        self.assertIn("切换大模型通道", blob)
        # 状态接口带当前通道
        with mock.patch.object(llm, "check_available",
                               return_value=(True, "可用")):
            status = self.client.get("/api/llm/status").json()
        self.assertEqual(status["channel_name"], "云端备用")
        # 删除当前通道回退提示
        resp = self.client.delete(f"/api/llm/channels/{channel['id']}")
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("自动切换到", resp.json()["message"])
        # 复制
        current_id = self.client.get(
            "/api/llm/channels").json()["current_channel_id"]
        resp = self.client.post(
            f"/api/llm/channels/{current_id}/duplicate", json={})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("副本", resp.json()["channel"]["name"])

    def test_channel_models_test_pull_per_channel(self):
        resp = self.client.post("/api/llm/channels", json={
            "name": "本地二号", "provider": "ollama",
            "base_url": "http://localhost:22222", "model": "qwen3:8b"})
        channel_id = resp.json()["channel"]["id"]
        calls = []

        def fake_http(method, url, **kwargs):
            calls.append(url)
            if url.endswith("/api/tags"):
                return FakeResponse(data={"models": [{"name": "qwen3:8b"}]})
            return FakeResponse(data={"choices": [
                {"message": {"content": "pong", "tool_calls": []}}]})

        with mock.patch.object(llm, "_http", side_effect=fake_http):
            resp = self.client.post(
                f"/api/llm/channels/{channel_id}/models",
                json={"provider": "ollama",
                      "base_url": "http://localhost:22222", "api_key": ""})
            self.assertTrue(resp.json()["ok"], resp.text)
            resp = self.client.post(
                f"/api/llm/channels/{channel_id}/test",
                json={"provider": "ollama",
                      "base_url": "http://localhost:22222",
                      "model": "qwen3:8b", "api_key": ""})
            self.assertTrue(resp.json()["ok"], resp.text)
        self.assertIn("http://localhost:22222/api/tags", calls)
        self.assertIn("http://localhost:22222/v1/chat/completions", calls)
        # 健康标识落库
        channels = self.client.get("/api/llm/channels").json()["channels"]
        mine = next(c for c in channels if c["id"] == channel_id)
        self.assertTrue(mine["last_test_ok"])
        # Ollama 下载按通道地址
        job = {"id": "job1", "model": "qwen3:8b", "status": "running",
               "percent": 1.0}
        with mock.patch.object(llm, "start_ollama_pull",
                               return_value=job) as pull:
            resp = self.client.post(
                f"/api/llm/channels/{channel_id}/ollama/pull",
                json={"base_url": "", "model": "qwen3:8b"})
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(pull.call_args.args[0],
                             "http://localhost:22222")
        # 非 Ollama 通道拒绝下载
        resp = self.client.post("/api/llm/channels", json={
            "name": "云端三号", "provider": "openai", "model": "gpt-4o-mini",
            "api_key": SECRET})
        cloud_id = resp.json()["channel"]["id"]
        resp = self.client.post(
            f"/api/llm/channels/{cloud_id}/ollama/pull",
            json={"model": "qwen3:8b"})
        self.assertEqual(resp.status_code, 400)

    def test_readonly_cannot_modify_or_see_key(self):
        resp = self.client.post("/api/llm/channels", json={
            "name": "只读检查", "provider": "openai", "model": "gpt-4o-mini",
            "api_key": SECRET})
        channel_id = resp.json()["channel"]["id"]
        viewer = self.viewer_client()
        data = viewer.get("/api/llm/channels")
        self.assertEqual(data.status_code, 200, data.text)
        self.assertNotIn(SECRET, data.text)
        self.assertNotIn("••••1234", data.text)  # 只读连掩码也不见
        for method, path, body in (
                ("POST", "/api/llm/channels", {"name": "x"}),
                ("PUT", f"/api/llm/channels/{channel_id}", {"name": "x"}),
                ("DELETE", f"/api/llm/channels/{channel_id}", None),
                ("POST", f"/api/llm/channels/{channel_id}/activate", {}),
                ("POST", f"/api/llm/channels/{channel_id}/duplicate", {}),
                ("POST", f"/api/llm/channels/{channel_id}/test", {}),
                ("POST", f"/api/llm/channels/{channel_id}/models", {}),
                ("POST", f"/api/llm/channels/{channel_id}/ollama/pull", {})):
            resp = viewer.request(method, path, json=body)
            self.assertEqual(resp.status_code, 403, f"{method} {path}")


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestChannelDomSmoke(unittest.TestCase):
    def test_select_placement_and_switch_and_failure_retry(self):
        html = HTML_PATH.read_text(encoding="utf-8")
        # 可选框在对话输入工具行内，不在工作台顶栏
        topbar = html[html.index('class="wb-topbar"'):
                      html.index('id="wb-no-device"')]
        self.assertNotIn("wb-llm-channel", topbar)
        self.assertNotIn("大模型", topbar)
        meta = html[html.index('class="chat-input-meta"'):]
        meta = meta[:meta.index("</div>")]
        self.assertIn('id="wb-llm-channel"', meta)
        self.assertIn("llm-channel-select", meta)
        # 设置页可选框选当前/编辑通道
        self.assertIn('id="llm-current-channel"', html)
        self.assertNotIn('id="llm-edit-channel"', html)  # v2.3 单可选框
        self.assertIn(".llm-channel-select", html)
        self.assertIn("text-overflow: ellipsis", html)

        scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
        harness = r'''
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const script = fs.readFileSync(process.argv[2], 'utf8');
class FakeElement {
  constructor(tag = 'div') {
    this.tagName = tag.toUpperCase(); this.children = []; this.style = {};
    this.dataset = {}; this._innerHTML = ''; this.textContent = '';
    this.value = ''; this.checked = false; this.disabled = false;
    this.scrollTop = 0; this.scrollHeight = 0; this.clientHeight = 0;
    this.firstElementChild = null; this.title = '';
    const classes = new Set();
    this.classList = {
      add: (...xs) => xs.forEach(x => classes.add(x)),
      remove: (...xs) => xs.forEach(x => classes.delete(x)),
      toggle: (x, force) => { if (force === undefined) classes.has(x) ? classes.delete(x) : classes.add(x); else force ? classes.add(x) : classes.delete(x); },
      contains: x => classes.has(x),
    };
  }
  set innerHTML(v) { this._innerHTML = String(v); const c = new FakeElement('div'); c._innerHTML = this._innerHTML; this.firstElementChild = c; }
  get innerHTML() { return this._innerHTML; }
  appendChild(c) { this.children.push(c); return c; }
  remove() {} replaceWith() {} querySelector() { return null; }
  querySelectorAll() { return []; } closest() { return this; }
  focus() {} scrollIntoView() {} click() {}
  addEventListener() {} removeEventListener() {}
}
const elements = new Map();
const document = {
  body: new FakeElement('body'),
  getElementById(id) { if (!elements.has(id)) elements.set(id, new FakeElement('div')); return elements.get(id); },
  createElement(tag) { return new FakeElement(tag); },
  querySelectorAll() { return []; }, querySelector() { return null; },
};
let fetchCalls = [];
const channels = [
  {id: 1, name: '默认通道', provider: 'ollama', provider_label: 'Ollama 本地', model: 'qwen3:14b', base_url: 'http://localhost:11434', is_current: true, last_test_ok: true, last_test_at: '2026-12-21 10:00:00', temperature: 0.2, timeout_sec: 300},
  {id: 2, name: '一个名字特别特别长的云端备用通道用于截断测试啊啊啊', provider: 'custom', provider_label: '自定义 OpenAI 兼容 API', model: 'deepseek-chat', base_url: 'https://api.deepseek.com', is_current: false, last_test_ok: null, temperature: 0.2, timeout_sec: 300},
];
const sandbox = {
  console, document, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, FormData: class FormData {},
  location: {reload() {}}, confirm: () => true, prompt: () => '',
  fetch: async (path, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : {};
    fetchCalls.push({path: String(path), method: options.method || 'GET', body});
    let data = {initialized: true, logged_in: false};
    if (path === '/api/llm/channels') {
      data = {channels, current_channel_id: channels.find(c => c.is_current).id};
    } else if (path === '/api/llm/channels/2/activate') {
      channels.forEach(c => c.is_current = c.id === 2);
      data = {ok: true, message: '已切换到通道', current_channel_id: 2};
    } else if (path === '/api/llm/status') {
      data = {available: true, channel_name: 'x', provider: 'custom', model: 'deepseek-chat', base_url: 'https://api.deepseek.com'};
    } else if (path === '/api/chat') {
      data = {reply: '结论：已用新通道回答', tool_trace: [], tool_calls: [], citations: [], llm_available: true, llm_error: null, channels};
    }
    return {ok: true, status: 200, json: async () => data};
  },
};
sandbox.window = sandbox; sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(script, sandbox, {filename: 'index.html-script.js'});
(async () => {
  const run = code => vm.runInContext(code, sandbox);
  const el = id => elements.get(id) || document.getElementById(id);
  run(`me = {username: 'admin', role: 'admin'};`);
  // 长名截断
  const label = run(`llmChannelOptionLabel({name: '${channels[1].name}', provider_label: '自定义', model: 'deepseek-chat'})`);
  assert(label.includes('…') && !label.includes('截断测试啊啊啊'), label);
  // 渲染可选框：工作台 + 设置页当前/编辑
  run(`llmChannels = ${JSON.stringify(channels)}; llmCurrentChannelId = 1; editingChannelId = 1; renderLlmChannels();`);
  assert(el('wb-llm-channel').innerHTML.includes('默认通道'));
  assert.strictEqual(el('wb-llm-channel').value, '1');
  assert.strictEqual(el('llm-current-channel').value, '1');
  assert(el('llm-channel-summary').innerHTML.includes('最近测试成功'));
  // 可选框切换生效
  el('wb-llm-channel').value = '2';
  await run(`switchWbLlmChannel(document.getElementById('wb-llm-channel'))`);
  assert(fetchCalls.some(c => c.path === '/api/llm/channels/2/activate'));
  assert.strictEqual(el('wb-llm-channel').value, '2');
  // 失败气泡一键切换入口
  run(`llmChannels = ${JSON.stringify(channels)};`);
  const div = run(`appendChat('assistant', '模型调用失败：连接超时', [], [], [], false, null,
    {llm_error: {message: '连接超时', channel_id: 2},
     channels: [{id: 2, name: '云端', provider: 'custom', provider_label: '自定义', model: 'm', is_current: true},
                {id: 1, name: '默认通道', provider: 'ollama', provider_label: 'Ollama 本地', model: 'qwen3:14b', is_current: false}]})`);
  assert(div.innerHTML.includes('llm-fail-channel-select'), div.innerHTML);
  assert(div.innerHTML.includes('切换并重试'));
  // 一键切换并重试：先切回 1 再重发原问题
  run(`lastFailedChat = {wire: '原问题', display: '原问题', images: [], history: []};
       llmCurrentChannelId = 2;`);
  fetchCalls = [];
  sandbox.__btn = {
    disabled: false, textContent: '切换并重试',
    closest: () => ({querySelector: () => ({value: '1'})}),
  };
  await run(`switchChannelAndRetry(__btn)`);
  assert(fetchCalls.some(c => c.path === '/api/llm/channels/1/activate'),
         JSON.stringify(fetchCalls));
  assert(fetchCalls.some(c => c.path === '/api/chat' && c.body.message === '原问题'),
         JSON.stringify(fetchCalls));
  console.log('llm channels DOM smoke OK');
})().catch(err => { console.error(err); process.exit(1); });
'''
        with tempfile.TemporaryDirectory() as tmp:
            script_path = Path(tmp) / "index-script.js"
            harness_path = Path(tmp) / "harness.js"
            script_path.write_text(scripts[-1], encoding="utf-8", newline="\n")
            harness_path.write_text(textwrap.dedent(harness),
                                    encoding="utf-8", newline="\n")
            proc = subprocess.run(
                ["node", str(harness_path), str(script_path)],
                cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("llm channels DOM smoke OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
