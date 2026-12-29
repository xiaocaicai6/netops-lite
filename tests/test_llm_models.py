"""大模型自助拉取模型测试：四提供方模型列表、错误分类、Ollama 下载进度、
管理员权限与前端搜索/点选/下载轮询冒烟。
运行：python -m unittest tests.test_llm_models -v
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
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-llm-"))

from fastapi.testclient import TestClient  # noqa: E402

from app import db, llm  # noqa: E402
from app.main import app  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML_PATH = ROOT / "app" / "static" / "index.html"
ADMIN_PW = "AdminPass#2026"
VIEWER_PW = "ViewerPass#2026"


class FakeResponse:
    def __init__(self, status_code=200, data=None, text=""):
        self.status_code = status_code
        self._data = data if data is not None else {}
        self.text = text or json.dumps(self._data, ensure_ascii=False)

    def json(self):
        return self._data


class TestListModels(unittest.TestCase):
    def test_openai_models_uses_bearer_and_dedupes(self):
        calls = []

        def fake_http(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return FakeResponse(data={"data": [
                {"id": "gpt-4o-mini", "owned_by": "openai"},
                {"id": "gpt-4o-mini", "owned_by": "openai"},
                {"id": "gpt-4o", "owned_by": "openai"},
            ]})

        with mock.patch.object(llm, "_http", side_effect=fake_http):
            models = llm.list_models({
                "provider": "openai", "base_url": "https://api.openai.com/v1",
                "api_key": "sk-test-secret"})
        self.assertEqual([m["id"] for m in models], ["gpt-4o-mini", "gpt-4o"])
        self.assertEqual(calls[0][0], "GET")
        self.assertEqual(calls[0][1], "https://api.openai.com/v1/models")
        self.assertEqual(calls[0][2]["headers"]["Authorization"],
                         "Bearer sk-test-secret")

    def test_custom_models_and_unsupported_hint(self):
        with mock.patch.object(llm, "_http", return_value=FakeResponse(data={
                "data": [{"id": "deepseek-chat"}]})) as http:
            models = llm.list_models({
                "provider": "custom", "base_url": "https://api.deepseek.com",
                "api_key": "sk-custom"})
        self.assertEqual(models[0]["id"], "deepseek-chat")
        self.assertEqual(http.call_args.args[1],
                         "https://api.deepseek.com/models")

        with mock.patch.object(llm, "_http", return_value=FakeResponse(
                404, text="not found")):
            with self.assertRaises(llm.LLMError) as ctx:
                llm.list_models({
                    "provider": "custom", "base_url": "https://example.com/api",
                    "api_key": "sk-custom"})
        self.assertEqual(ctx.exception.category, "unsupported")
        self.assertIn("不支持模型列表", str(ctx.exception))
        self.assertIn("手动填写", str(ctx.exception))

    def test_anthropic_models_headers_and_pagination(self):
        calls = []
        pages = [
            {"data": [{"id": "claude-sonnet-4-5", "display_name": "Sonnet"}],
             "has_more": True, "last_id": "claude-sonnet-4-5"},
            {"data": [{"id": "claude-haiku-4-5"}], "has_more": False,
             "last_id": "claude-haiku-4-5"},
        ]

        def fake_http(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return FakeResponse(data=pages[len(calls) - 1])

        with mock.patch.object(llm, "_http", side_effect=fake_http):
            models = llm.list_models({
                "provider": "anthropic", "base_url": "https://api.anthropic.com",
                "api_key": "sk-ant-secret"})
        self.assertEqual([m["id"] for m in models],
                         ["claude-sonnet-4-5", "claude-haiku-4-5"])
        self.assertEqual(calls[0][1], "https://api.anthropic.com/v1/models")
        self.assertEqual(calls[0][2]["headers"]["x-api-key"], "sk-ant-secret")
        self.assertEqual(calls[0][2]["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(calls[1][2]["params"]["after_id"], "claude-sonnet-4-5")

    def test_ollama_models_parse_details_and_strip_v1(self):
        with mock.patch.object(llm, "_http", return_value=FakeResponse(data={
                "models": [{"name": "qwen3:14b", "size": 9_000_000_000,
                            "details": {"parameter_size": "14B",
                                        "quantization_level": "Q4_K_M"}}]})) as http:
            models = llm.list_models({
                "provider": "ollama", "base_url": "http://localhost:11434/v1",
                "api_key": ""})
        self.assertEqual(http.call_args.args[1], "http://localhost:11434/api/tags")
        self.assertEqual(models[0]["id"], "qwen3:14b")
        self.assertEqual(models[0]["parameter_size"], "14B")

    def test_auth_error_is_chinese_and_redacts_key(self):
        secret = "sk-do-not-leak"
        with mock.patch.object(llm, "_http", return_value=FakeResponse(
                401, text=f"invalid key {secret}")):
            with self.assertRaises(llm.LLMError) as ctx:
                llm.list_models({
                    "provider": "openai", "base_url": "https://api.openai.com/v1",
                    "api_key": secret})
        self.assertEqual(ctx.exception.category, "auth")
        self.assertIn("API Key 无效", str(ctx.exception))
        self.assertNotIn(secret, str(ctx.exception))

    def test_missing_key_and_invalid_base(self):
        with self.assertRaises(llm.LLMError) as ctx:
            llm.list_models({"provider": "custom", "base_url": "", "api_key": "x"})
        self.assertEqual(ctx.exception.category, "missing_base_url")
        with self.assertRaises(llm.LLMError) as ctx:
            llm.list_models({"provider": "openai",
                             "base_url": "https://api.openai.com/v1",
                             "api_key": ""})
        self.assertEqual(ctx.exception.category, "missing_api_key")
        with self.assertRaises(llm.LLMError) as ctx:
            llm.list_models({"provider": "custom", "base_url": "not-a-url",
                             "api_key": "x"})
        self.assertEqual(ctx.exception.category, "invalid_base_url")


class FakePullStream:
    def __init__(self, lines, status_code=200, text=""):
        self.lines = lines
        self.status_code = status_code
        self.text = text

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_lines(self):
        yield from self.lines

    def read(self):
        return self.text.encode()

    def close(self):
        pass


def wait_pull(job_id, timeout=3):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = llm.get_ollama_pull(job_id)
        if job and job["status"] not in ("queued", "running", "cancelling"):
            return job
        time.sleep(0.02)
    raise AssertionError(f"下载任务未结束：{llm.get_ollama_pull(job_id)}")


class TestOllamaPull(unittest.TestCase):
    def test_pull_stream_progress_and_success(self):
        lines = [
            json.dumps({"status": "pulling manifest"}),
            json.dumps({"status": "downloading", "digest": "sha256:a",
                        "total": 100, "completed": 40}),
            json.dumps({"status": "downloading", "digest": "sha256:b",
                        "total": 100, "completed": 100}),
            json.dumps({"status": "verifying sha256 digest"}),
            json.dumps({"status": "success"}),
        ]
        job = llm.start_ollama_pull(
            "http://localhost:11434", "qwen3:14b",
            opener=lambda base, model: FakePullStream(lines))
        done = wait_pull(job["id"])
        self.assertEqual(done["status"], "success")
        self.assertEqual(done["percent"], 100.0)
        self.assertEqual(done["completed_bytes"], 140)
        self.assertEqual(done["total_bytes"], 200)
        self.assertIn("下载完成", done["message"])

    def test_pull_interrupted_and_not_found(self):
        job = llm.start_ollama_pull(
            "http://localhost:11434", "qwen3:8b",
            opener=lambda base, model: FakePullStream([
                json.dumps({"status": "downloading", "digest": "sha256:a",
                            "total": 100, "completed": 10})]))
        done = wait_pull(job["id"])
        self.assertEqual(done["status"], "error")
        self.assertIn("下载中断", done["message"])

        job = llm.start_ollama_pull(
            "http://localhost:11434", "no-such:model",
            opener=lambda base, model: FakePullStream(
                [], status_code=404, text="model not found"))
        done = wait_pull(job["id"])
        self.assertEqual(done["status"], "error")
        self.assertIn("找不到模型", done["message"])

    def test_pull_validation_busy_dedupe_and_cancel(self):
        with self.assertRaises(llm.LLMError) as ctx:
            llm.start_ollama_pull("http://localhost:11434", "bad model; rm")
        self.assertEqual(ctx.exception.category, "invalid_model")

        release = threading.Event()

        class BlockingStream(FakePullStream):
            def iter_lines(self):
                yield json.dumps({"status": "downloading", "digest": "sha256:a",
                                  "total": 100, "completed": 1})
                release.wait(3)
                yield json.dumps({"status": "success"})

            def close(self):
                release.set()

        job = llm.start_ollama_pull(
            "http://localhost:11434", "qwen3:32b",
            opener=lambda base, model: BlockingStream([]))
        # 等线程进入下载中，避免与 busy 判断竞态
        for _ in range(100):
            if llm.get_ollama_pull(job["id"])["status"] == "running":
                break
            time.sleep(0.01)
        same = llm.start_ollama_pull("http://localhost:11434", "qwen3:32b")
        self.assertEqual(same["id"], job["id"])
        self.assertTrue(same["already_running"])
        with self.assertRaises(llm.LLMError) as ctx:
            llm.start_ollama_pull("http://localhost:11434", "llama3.1:8b")
        self.assertEqual(ctx.exception.category, "busy")
        cancelled = llm.cancel_ollama_pull(job["id"])
        self.assertIn(cancelled["status"], ("cancelling", "cancelled"))
        done = wait_pull(job["id"])
        self.assertEqual(done["status"], "cancelled")


class TestLlmModelsApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()
        for table in ("audit_logs", "users"):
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

    def test_models_api_uses_saved_key_without_leaking(self):
        resp = self.client.put("/api/settings", json={
            "llm_provider": "openai",
            "llm_base_url": "https://api.openai.com/v1",
            "llm_model": "gpt-4o-mini",
            "llm_api_key": "sk-saved-secret"})
        self.assertEqual(resp.status_code, 200, resp.text)
        captured = {}

        def fake_list(config):
            captured.update(config)
            return [{"id": "gpt-4o-mini", "name": "gpt-4o-mini"}]

        with mock.patch.object(llm, "list_models", side_effect=fake_list):
            resp = self.client.post("/api/llm/models", json={
                "provider": "openai",
                "base_url": "https://api.openai.com/v1",
                "api_key": ""})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["ok"])
        self.assertEqual(captured["api_key"], "sk-saved-secret")
        self.assertNotIn("sk-saved-secret", resp.text)

    def test_models_api_auth_failure_payload(self):
        with mock.patch.object(
                llm, "list_models",
                side_effect=llm.LLMError("鉴权失败：API Key 无效",
                                         category="auth", status=401)):
            resp = self.client.post("/api/llm/models", json={
                "provider": "anthropic",
                "base_url": "https://api.anthropic.com",
                "api_key": "bad"})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["category"], "auth")
        self.assertIn("API Key", body["message"])

    def test_pull_api_and_readonly_forbidden(self):
        job = {"id": "job1", "model": "qwen3:14b", "status": "running",
               "percent": 42.0}
        with mock.patch.object(llm, "start_ollama_pull", return_value=job), \
                mock.patch.object(llm, "get_active_ollama_pull", return_value=job), \
                mock.patch.object(llm, "get_ollama_pull", return_value=job), \
                mock.patch.object(llm, "cancel_ollama_pull", return_value=job):
            resp = self.client.post("/api/llm/ollama/pull", json={
                "base_url": "http://localhost:11434", "model": "qwen3:14b"})
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(resp.json()["job"]["percent"], 42.0)
            resp = self.client.get("/api/llm/ollama/pull/active")
            self.assertEqual(resp.status_code, 200, resp.text)
            self.assertEqual(resp.json()["job"]["id"], "job1")
            resp = self.client.get("/api/llm/ollama/pull/job1")
            self.assertEqual(resp.status_code, 200, resp.text)
            resp = self.client.post("/api/llm/ollama/pull/job1/cancel", json={})
            self.assertEqual(resp.status_code, 200, resp.text)

        viewer = self.viewer_client()
        self.assertEqual(viewer.post("/api/llm/models", json={
            "provider": "openai", "base_url": "https://api.openai.com/v1",
            "api_key": "x"}).status_code, 403)
        self.assertEqual(viewer.post("/api/llm/ollama/pull", json={
            "base_url": "http://localhost:11434",
            "model": "qwen3:14b"}).status_code, 403)
        self.assertEqual(
            viewer.get("/api/llm/ollama/pull/job1").status_code, 403)


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestLlmModelsDomSmoke(unittest.TestCase):
    def test_fetch_search_select_and_pull_flow(self):
        html = HTML_PATH.read_text(encoding="utf-8")
        self.assertIn('id="btn-llm-models"', html)
        self.assertIn('id="ollama-pull-panel"', html)
        self.assertIn("write-only", html)
        scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
        script = scripts[-1]
        harness = r'''
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const script = fs.readFileSync(process.argv[2], 'utf8');

class FakeElement {
  constructor(tag = 'div') {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.style = {};
    this.dataset = {};
    this._innerHTML = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.open = false;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.firstElementChild = null;
    const classes = new Set();
    this.classList = {
      add: (...xs) => xs.forEach(x => classes.add(x)),
      remove: (...xs) => xs.forEach(x => classes.delete(x)),
      toggle: (x, force) => {
        if (force === undefined) classes.has(x) ? classes.delete(x) : classes.add(x);
        else force ? classes.add(x) : classes.delete(x);
      },
      contains: x => classes.has(x),
    };
  }
  set innerHTML(value) {
    this._innerHTML = String(value);
    const child = new FakeElement('div');
    child._innerHTML = this._innerHTML;
    this.firstElementChild = child;
  }
  get innerHTML() { return this._innerHTML; }
  appendChild(child) { this.children.push(child); return child; }
  remove() {}
  replaceWith() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return this; }
  focus() {}
  scrollIntoView() {}
  click() {}
  addEventListener() {}
  removeEventListener() {}
}

const elements = new Map();
const providerEl = new FakeElement('input');
providerEl.value = 'openai';
let fetchCalls = [];
const document = {
  body: new FakeElement('body'),
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new FakeElement('div'));
    return elements.get(id);
  },
  createElement(tag) { return new FakeElement(tag); },
  querySelectorAll() { return []; },
  querySelector(selector) {
    if (selector.includes('llm-provider')) return providerEl;
    return null;
  },
};
const sandbox = {
  console, document, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, FormData: class FormData {},
  location: {reload() {}},
  confirm: () => true,
  prompt: () => '',
  fetch: async (path, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : {};
    fetchCalls.push({path: String(path), body});
    let data = {initialized: true, logged_in: false};
    if (path === '/api/llm/models' && body.provider === 'openai') {
      data = {ok: true, message: '已获取 2 个模型', models: [
        {id: 'gpt-4o-mini', owned_by: 'openai'},
        {id: 'gpt-4o', owned_by: 'openai'}]};
    } else if (path === '/api/llm/models' && body.provider === 'custom') {
      data = {ok: false, category: 'auth', models: [],
        message: '鉴权失败：API Key 无效，可直接手动填写模型名。'};
    } else if (path === '/api/llm/models' && body.provider === 'ollama') {
      data = {ok: true, message: '已获取 1 个模型', models: [
        {id: 'qwen3:14b', size: 9000000000, parameter_size: '14B'}]};
    } else if (path === '/api/llm/ollama/pull') {
      data = {ok: true, job: {id: 'job1', model: body.model,
        status: 'running', percent: 10, current_status: '正在下载模型文件',
        message: '正在下载模型文件'}};
    } else if (path === '/api/llm/ollama/pull/job1') {
      data = {ok: true, job: {id: 'job1', model: 'qwen3:14b',
        status: 'success', percent: 100, current_status: '下载完成',
        message: '模型 qwen3:14b 下载完成，已自动选中。',
        completed_bytes: 9000000000, total_bytes: 9000000000}};
    }
    return {ok: true, status: 200, json: async () => data};
  },
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(script, sandbox, {filename: 'index.html-script.js'});

(async () => {
  const run = code => vm.runInContext(code, sandbox);
  const el = id => elements.get(id) || document.getElementById(id);
  run(`me = {username: 'admin', role: 'admin'};
       llmSettings = {provider: 'openai', _editing: 'openai', providers: {
         ollama: {base_url: 'http://localhost:11434', model: 'qwen3:14b'},
         openai: {base_url: 'https://api.openai.com/v1', model: 'gpt-4o-mini'},
         anthropic: {base_url: 'https://api.anthropic.com', model: 'claude-sonnet-4-5'},
         custom: {base_url: 'https://example.com/v1', model: 'manual-model'}}};`);
  el('set-llm_base_url').value = 'https://api.openai.com/v1';
  el('set-llm_api_key').value = 'sk-ui-secret';
  el('set-llm_model').value = 'gpt-4o-mini';
  const fetched = await run(`fetchProviderModels(document.getElementById('btn-llm-models'))`);
  assert.strictEqual(fetched.ok, true);
  const modelCall = fetchCalls.find(c => c.path === '/api/llm/models');
  assert.strictEqual(modelCall.body.provider, 'openai');
  assert.strictEqual(modelCall.body.api_key, 'sk-ui-secret');
  assert(el('llm-model-list').innerHTML.includes('gpt-4o-mini'));
  assert(el('llm-model-picker').classList.contains('show'));

  // 搜索过滤 + 点选自动填充
  el('llm-model-search').value = 'mini';
  run(`renderLlmModelList()`);
  assert(el('llm-model-list').innerHTML.includes('gpt-4o-mini'));
  assert(!el('llm-model-list').innerHTML.includes('data-model-id="gpt-4o"'));
  run(`selectLlmModel('gpt-4o-mini')`);
  assert.strictEqual(el('set-llm_model').value, 'gpt-4o-mini');
  assert(el('llm-model-status').textContent.includes('已选择模型'));

  // 鉴权失败给中文提示且不清空手动模型名
  providerEl.value = 'custom';
  el('set-llm_base_url').value = 'https://example.com/v1';
  el('set-llm_model').value = 'manual-model';
  const failed = await run(`fetchProviderModels(document.getElementById('btn-llm-models'))`);
  assert.strictEqual(failed.ok, false);
  assert(el('llm-model-status').textContent.includes('API Key 无效'));
  assert.strictEqual(el('set-llm_model').value, 'manual-model');
  assert(!el('llm-model-picker').classList.contains('show'));

  // Ollama 下载：启动 -> 轮询成功 -> 刷新列表并自动选中
  providerEl.value = 'ollama';
  run(`fillProviderFields('ollama')`);
  assert(el('ollama-pull-panel').classList.contains('show'));
  el('ollama-pull-model').value = 'qwen3:14b';
  fetchCalls = [];
  await run(`startOllamaPull(document.getElementById('btn-ollama-pull'))`);
  assert(fetchCalls.some(c => c.path === '/api/llm/ollama/pull'
    && c.body.model === 'qwen3:14b'));
  assert.strictEqual(el('ollama-pull-percent').textContent, '100%');
  assert.strictEqual(el('set-llm_model').value, 'qwen3:14b');
  assert(el('llm-model-list').innerHTML.includes('qwen3:14b'));
  assert(el('llm-model-status').textContent.includes('自动选中'));

  console.log('llm models DOM smoke OK');
})().catch(err => { console.error(err); process.exit(1); });
'''
        with tempfile.TemporaryDirectory() as tmp:
            script_path = Path(tmp) / "index-script.js"
            harness_path = Path(tmp) / "harness.js"
            script_path.write_text(script, encoding="utf-8", newline="\n")
            harness_path.write_text(textwrap.dedent(harness), encoding="utf-8", newline="\n")
            proc = subprocess.run(
                ["node", str(harness_path), str(script_path)],
                cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("llm models DOM smoke OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
