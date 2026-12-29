"""v1.6.0 工作台对话框扩展性 + 多格式粘贴测试。

后端：图片字段校验（格式/大小/张数/魔数）、视觉能力判定、Anthropic
图片块转换、Agent 图片发送/未发送提示。
前端：Node + 轻量 DOM 替身加载 index.html 内嵌脚本，冒烟布局拖拽与
模式持久化、输入框自动增高与展开编辑、智能滚动、HTML/TSV/CSV/JSON/
YAML/XML/配置/回显粘贴转换、图片与文件附件、大段折叠、模式切换与撤销。
运行：python -m unittest tests.test_chat_paste -v
"""
import base64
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
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-paste-"))

from app import agent, llm  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML_PATH = ROOT / "app" / "static" / "index.html"

PNG_1PX = base64.b64encode(bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000a49444154789c63000100000500010d0a2db400000000"
    "49454e44ae426082")).decode()
JPEG_BYTES = base64.b64encode(b"\xff\xd8\xff\xe0" + b"\x00" * 32).decode()
WEBP_BYTES = base64.b64encode(b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 8).decode()


class TestChatImageValidation(unittest.TestCase):
    def test_valid_images_normalized(self):
        out = llm.validate_chat_images([
            {"media_type": "image/png", "data": PNG_1PX, "name": "截图.png"},
            {"media_type": "image/jpg", "data": "data:image/jpeg;base64," + JPEG_BYTES},
            {"media_type": "", "data": "data:image/webp;base64," + WEBP_BYTES},
        ])
        self.assertEqual([i["media_type"] for i in out],
                         ["image/png", "image/jpeg", "image/webp"])
        self.assertTrue(all(i["size"] > 0 for i in out))
        self.assertNotIn("data:", out[1]["data"])

    def test_rejects_bad_format_magic_count_and_size(self):
        with self.assertRaises(ValueError):
            llm.validate_chat_images(
                [{"media_type": "image/gif", "data": PNG_1PX}])
        with self.assertRaises(ValueError):  # 内容与声明格式不符
            llm.validate_chat_images(
                [{"media_type": "image/png", "data": JPEG_BYTES}])
        with self.assertRaises(ValueError):  # base64 损坏
            llm.validate_chat_images(
                [{"media_type": "image/png", "data": "!!!not-base64!!!"}])
        with self.assertRaises(ValueError):  # 超过 4 张
            llm.validate_chat_images(
                [{"media_type": "image/png", "data": PNG_1PX}] * 5)
        big = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * (5 * 1024 * 1024)).decode()
        with self.assertRaises(ValueError):  # 单张超 5 MB
            llm.validate_chat_images([{"media_type": "image/png", "data": big}])

    def test_supports_vision_heuristic(self):
        self.assertTrue(llm.supports_vision(
            {"provider": "openai", "model": "gpt-4o-mini"}))
        self.assertTrue(llm.supports_vision(
            {"provider": "anthropic", "model": "claude-sonnet-4-5"}))
        self.assertTrue(llm.supports_vision(
            {"provider": "ollama", "model": "qwen3-vl:8b"}))
        self.assertTrue(llm.supports_vision(
            {"provider": "ollama", "model": "llava:13b"}))
        self.assertFalse(llm.supports_vision(
            {"provider": "ollama", "model": "qwen3:14b"}))
        self.assertFalse(llm.supports_vision(
            {"provider": "custom", "model": "deepseek-chat"}))
        self.assertFalse(llm.supports_vision({"provider": "openai", "model": ""}))

    def test_anthropic_image_block_conversion(self):
        payload = llm.to_anthropic_request(
            [{"role": "user", "content": [
                {"type": "text", "text": "看图"},
                {"type": "image_url", "image_url": {
                    "url": "data:image/png;base64," + PNG_1PX}},
            ]}], None, "claude-sonnet-4-5", 1024)
        blocks = payload["messages"][0]["content"]
        self.assertEqual(blocks[0], {"type": "text", "text": "看图"})
        self.assertEqual(blocks[1]["type"], "image")
        self.assertEqual(blocks[1]["source"]["media_type"], "image/png")
        self.assertEqual(blocks[1]["source"]["data"], PNG_1PX)


class TestAgentImages(unittest.TestCase):
    def _run(self, model, provider="ollama"):
        captured = {}

        def fake_completion(config, messages, tools=None, **kw):
            captured["messages"] = messages
            return {"content": "结论：已分析。", "tool_calls": []}

        config = {"provider": provider, "model": model,
                  "protocol": "openai", "base_url": "http://x", "api_key": ""}
        with mock.patch.object(llm, "get_llm_config", return_value=config), \
                mock.patch.object(llm, "check_available", return_value=(True, "")), \
                mock.patch.object(llm, "chat_completion", side_effect=fake_completion), \
                mock.patch.object(agent.db, "audit") as audit, \
                mock.patch("app.kb.search", return_value=[]):
            result = agent.run_agent(
                {"username": "admin", "fernet_key": b"k", "role": "admin"},
                [], "这张截图里有什么？",
                images=[{"media_type": "image/png", "data": PNG_1PX,
                         "name": "截图.png"}])
        return result, captured, audit

    def test_vision_model_receives_image(self):
        result, captured, audit = self._run("gpt-4o-mini", provider="openai")
        self.assertTrue(result["images_sent"])
        self.assertEqual(result["image_notice"], "")
        user_msg = captured["messages"][-1]
        self.assertIsInstance(user_msg["content"], list)
        self.assertEqual(user_msg["content"][1]["type"], "image_url")
        self.assertTrue(user_msg["content"][1]["image_url"]["url"]
                        .startswith("data:image/png;base64,"))
        # 审计只记元数据，不含原图 base64
        detail = audit.call_args[0][2]
        self.assertIn("1 张图片", detail)
        self.assertNotIn(PNG_1PX[:40], detail)

    def test_text_model_explicitly_not_sent(self):
        result, captured, audit = self._run("qwen3:14b")
        self.assertFalse(result["images_sent"])
        self.assertIn("图片未发送", result["image_notice"])
        self.assertIn("图片未发送", result["reply"])
        self.assertIn("没有看到图片", result["reply"])
        user_msg = captured["messages"][-1]
        self.assertIsInstance(user_msg["content"], str)
        self.assertIn("未发送", audit.call_args[0][2])


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestWorkbenchExpandDomSmoke(unittest.TestCase):
    def test_layout_input_and_paste_flow(self):
        html = HTML_PATH.read_text(encoding="utf-8")
        scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
        self.assertTrue(scripts)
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
    this.dataset = {};
    this._innerHTML = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.open = false;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.clientHeight = 0;
    this.offsetHeight = 0;
    this.selectionStart = null;
    this.selectionEnd = null;
    this.firstElementChild = null;
    this._rect = {left: 0, top: 0, width: 1400, height: 800};
    const vars = {};
    this.style = {setProperty: (k, v) => { vars[k] = v; }, _vars: vars};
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
  remove() { this.removed = true; }
  replaceWith(next) { this._replacedWith = next; }
  querySelector() { return new FakeElement('div'); }
  querySelectorAll() { return []; }
  closest() { return this; }
  focus() { this.focused = true; }
  scrollIntoView() {}
  click() {}
  addEventListener() {}
  removeEventListener() {}
  setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; }
  getBoundingClientRect() { return this._rect; }
  setPointerCapture() {}
}

const elements = new Map();
const layoutButtons = ['balanced', 'chat', 'terminal'].map(mode => {
  const b = new FakeElement('button'); b.dataset.wbLayoutMode = mode; return b;
});
const pasteButtons = ['smart', 'plain'].map(mode => {
  const b = new FakeElement('button'); b.dataset.chatPasteMode = mode; return b;
});
const document = {
  body: new FakeElement('body'),
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new FakeElement('div'));
    return elements.get(id);
  },
  createElement(tag) { return new FakeElement(tag); },
  querySelectorAll(selector) {
    if (selector.includes('data-wb-layout-mode')) return layoutButtons;
    if (selector.includes('data-chat-paste-mode')) return pasteButtons;
    return [];
  },
  querySelector() { return null; },
  addEventListener() {},
};
const storage = new Map();
let fetchCalls = [];
const sandbox = {
  console, document, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, FormData: class FormData {},
  location: {reload() {}},
  confirm: () => true,
  prompt: () => '',
  innerHeight: 900,
  localStorage: {
    getItem: k => storage.has(k) ? storage.get(k) : null,
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: k => storage.delete(k),
  },
  addEventListener() {}, removeEventListener() {},
  fetch: async (path, options = {}) => {
    fetchCalls.push({path, body: options.body || ''});
    let data = {initialized: true, logged_in: false};
    if (String(path).includes('/api/chat')) {
      data = {reply: '结论：只按文字回答。', tool_calls: [], tool_trace: [],
              citations: [], llm_available: true,
              images_sent: false, image_notice: '图片未发送'};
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
  run(`me = {username: 'admin', role: 'admin'};
       deviceCache = [{id: 1, name: '核心交换机', connection_type: 'ssh'}];
       wbDeviceId = 1;`);
  const grid = elements.get('wb-grid');
  grid._rect = {left: 0, top: 0, width: 1400, height: 800};
  elements.get('wb-right')._rect = {left: 600, top: 0, width: 800, height: 800};

  // 布局模式切换 + 持久化 + 按钮高亮
  run(`applyWbLayoutMode('chat')`);
  assert.strictEqual(run(`wbLayout.chatPct`), 62);
  assert.strictEqual(grid.style._vars['--wb-chat-pct'], '62%');
  assert(layoutButtons[1].classList.contains('active'));
  assert(JSON.parse(storage.get('netops_wb_layout_v1')).mode === 'chat');
  run(`applyWbLayoutMode('terminal')`);
  assert.strictEqual(run(`wbLayout.chatPct`), 30);
  assert.strictEqual(run(`wbLayout.termPct`), 68);
  // 拖拽分隔条改比例（700/1400=50%）并钳制上下限
  run(`startWbDividerDrag({clientX: 700, clientY: 0, preventDefault() {},
        currentTarget: {setPointerCapture() {}}}, 'v')`);
  assert.strictEqual(run(`wbLayout.chatPct`), 50);
  assert.strictEqual(run(`wbLayout.mode`), 'custom');
  assert.strictEqual(run(`setWbChatPct(95)`), 70);
  assert.strictEqual(run(`setWbChatPct(5)`), 25);
  run(`startWbDividerDrag({clientX: 0, clientY: 400, preventDefault() {},
        currentTarget: {setPointerCapture() {}}}, 'h')`);
  assert.strictEqual(run(`wbLayout.termPct`), 50);
  // 双击恢复均衡；刷新后从 localStorage 恢复
  run(`resetWbLayout()`);
  assert.strictEqual(run(`wbLayout.chatPct`), 42);
  run(`applyWbLayoutMode('chat'); wbLayout = {mode:'balanced', chatPct:42, termPct:58};
       loadWbLayout();`);
  assert.strictEqual(run(`wbLayout.mode`), 'chat');
  assert.strictEqual(run(`wbLayout.chatPct`), 62);
  run(`resetWbLayout()`);

  // 输入框自动增高与上限、手动拉伸尊重
  const input = document.getElementById('chat-input');
  input.scrollHeight = 79;
  assert.strictEqual(run(`autoGrowChatInput()`), 79);
  input.scrollHeight = 1000;
  assert.strictEqual(run(`autoGrowChatInput()`), 205);  // 9 行上限
  assert.strictEqual(input.style.overflowY, 'auto');
  run(`chatInputManualHeight = 300`);
  assert.strictEqual(run(`autoGrowChatInput()`), 300);
  run(`chatInputManualHeight = 0`);
  input.scrollHeight = 38;

  // 展开编辑：打开带入、Esc 回填不丢、字数行数提示
  input.value = '查一下核心';
  run(`openChatExpand()`);
  assert.strictEqual(elements.get('chat-expand-modal').style.display, 'block');
  assert.strictEqual(elements.get('chat-expand-text').value, '查一下核心');
  elements.get('chat-expand-text').value = 'system-view\nvlan 100\nquit';
  run(`updateChatExpandMeta()`);
  assert(elements.get('chat-expand-count').textContent.includes('3 行'));
  run(`onChatExpandKeydown({key: 'Escape', preventDefault() {}})`);
  assert.strictEqual(elements.get('chat-expand-modal').style.display, 'none');
  assert.strictEqual(input.value, 'system-view\nvlan 100\nquit');
  assert(elements.get('chat-input-count').textContent.includes('3 行'));
  assert.strictEqual(elements.get('chat-input-seq-hint').style.display, 'inline');
  input.value = ''; run(`onChatInputChanged()`);

  // 智能滚动：翻历史不抢滚动 + 回到底部按钮；自己发送强制到底
  const box = document.getElementById('chat-box');
  box.scrollHeight = 1000; box.clientHeight = 400; box.scrollTop = 0;
  run(`chatPinnedBottom = false; appendChat('assistant', '新回答')`);
  assert.strictEqual(box.scrollTop, 0);
  assert(elements.get('chat-scroll-bottom').classList.contains('show'));
  run(`scrollChatToBottom(false)`);
  assert.strictEqual(box.scrollTop, 1000);
  assert(!elements.get('chat-scroll-bottom').classList.contains('show'));
  box.scrollTop = 0; run(`chatPinnedBottom = false; appendChat('user', '我的问题')`);
  assert.strictEqual(box.scrollTop, 1000);

  // HTML 富文本转 Markdown：标题/加粗/链接/列表/表格，脚本剥离
  const md = run(`htmlToMarkdown('<h2>巡检结果</h2><p>核心 <strong>正常</strong>，见 ' +
    '<a href="https://example.com/r">报告</a></p><ul><li>CPU 42%</li><li>内存 55%</li></ul>' +
    '<table><tr><th>设备</th><th>IP</th></tr><tr><td>核心</td><td>10.0.0.1</td></tr></table>' +
    '<script>alert(1)</' + 'script>')`);
  assert(md.includes('## 巡检结果'));
  assert(md.includes('**正常**'));
  assert(md.includes('[报告](https://example.com/r)'));
  assert(md.includes('- CPU 42%'));
  assert(md.includes('| 设备 | IP |'));
  assert(md.includes('| 核心 | 10.0.0.1 |'));
  assert(!md.includes('alert'));
  assert(!md.includes('<'));

  // Excel TSV 粘贴转表格 + 撤销恢复原文
  input.value = ''; input.selectionStart = 0; input.selectionEnd = 0;
  let r = run(`processChatPasteData({text: '名称\\tIP\\n核心\\t10.0.0.1\\n接入\\t10.0.0.2', html: '', files: []})`);
  assert.strictEqual(r.action, 'inserted');
  assert.strictEqual(r.kind, 'table');
  assert(input.value.includes('| 名称 | IP |'));
  assert(elements.get('chat-paste-notice').classList.contains('show'));
  run(`undoLastChatPaste()`);
  assert.strictEqual(input.value, '');

  // JSON/YAML/XML/CSV/配置识别与格式化；普通多行散文不乱改
  assert(run(`transformPastedText('{"a":1,"b":[1,2]}').kind`) === 'json');
  assert(run(`transformPastedText('{"a":1}').text`).includes('```json'));
  assert(run(`transformPastedText('name: core\\nip: 10.0.0.1\\nvlan: 100').kind`) === 'yaml');
  assert(run(`transformPastedText('<root><a>1</a></root>').kind`) === 'xml');
  assert(run(`transformPastedText('名称,IP\\n核心,10.0.0.1\\n接入,10.0.0.2').kind`) === 'csv');
  const cfg = run(`transformPastedText('sysname Core\\ninterface Vlanif1\\n ip address 10.0.0.1 24\\nquit')`);
  assert(cfg.text.includes('```huawei-vrp'));
  assert(cfg.text.includes(' ip address 10.0.0.1 24'));  // 缩进保真
  const prose = '今天巡检完成了\n核心设备状态正常\n明天继续观察';
  assert.strictEqual(run(`transformPastedText(${JSON.stringify(prose)}).text`), prose);
  assert.strictEqual(run(`transformPastedText('{不是json').kind`), 'plain');

  // 终端回显：默认保真 + 一键清理提示符与分页符 + 可撤销
  input.value = ''; input.selectionStart = 0; input.selectionEnd = 0;
  r = run(`processChatPasteData({text: '<HUAWEI>display vlan\\nVLAN 100 active\\n--More--\\n<HUAWEI>', html: '', files: []})`);
  assert.strictEqual(r.action, 'inserted');
  assert(elements.get('chat-paste-notice').innerHTML.includes('清理提示符'));
  run(`cleanupLastChatPaste()`);
  assert(!input.value.includes('--More--'));
  assert(!input.value.includes('<HUAWEI>'));
  assert(input.value.includes('display vlan'));
  run(`undoLastChatPaste()`);
  assert.strictEqual(input.value, '');

  // 图片粘贴预览、格式校验、删除；发送带 images 且不支持视觉有提示
  const png = 'data:image/png;base64,iVBORw0KGgo=';
  let add = run(`addChatImageAttachment({name: '截图.png', mediaType: 'image/png',
                   dataUrl: '${png}', size: 2048})`);
  assert.strictEqual(add.ok, true);
  assert(elements.get('chat-attachments').innerHTML.includes('<img'));
  assert(elements.get('chat-attachments').classList.contains('show'));
  add = run(`addChatImageAttachment({name: 'x.gif', mediaType: 'image/gif',
               dataUrl: 'data:image/gif;base64,R0lGOD', size: 100})`);
  assert.strictEqual(add.ok, false);
  input.value = '看这张截图';
  fetchCalls = [];
  await run(`sendChat()`);
  const chatCall = fetchCalls.find(c => c.path.includes('/api/chat'));
  const sent = JSON.parse(chatCall.body);
  assert.strictEqual(sent.images.length, 1);
  assert.strictEqual(sent.images[0].media_type, 'image/png');
  assert.strictEqual(run(`chatAttachments.length`), 0);

  // 文件拖放：文本文件成附件、二进制拒绝、内容随消息全文发出
  run(`handleChatFiles([{name: 'core.cfg', type: 'text/plain', size: 100,
         _text: 'sysname Core\\nvlan 100'}])`);
  assert.strictEqual(run(`chatAttachments.length`), 1);
  assert(elements.get('chat-attachments').innerHTML.includes('core.cfg'));
  run(`handleChatFiles([{name: 'evil.exe', type: 'application/octet-stream',
         size: 100, _text: 'MZ'}])`);
  assert.strictEqual(run(`chatAttachments.length`), 1);
  const composed = run(`composeChatMessage('分析配置', chatAttachments)`);
  assert(composed.wire.includes('sysname Core'));
  assert(composed.display.includes('core.cfg'));
  run(`chatAttachments = []; renderChatAttachments();`);

  // 大段粘贴折叠为芯片 + 展开编辑回填芯片
  input.value = '问题：'; input.selectionStart = 3; input.selectionEnd = 3;
  r = run(`processChatPasteData({text: '日志行\\n'.repeat(600), html: '', files: []})`);
  assert.strictEqual(r.action, 'folded');
  assert.strictEqual(input.value, '问题：');
  assert.strictEqual(run(`chatAttachments[0].kind`), 'paste');
  const attId = run(`chatAttachments[0].id`);
  run(`openChatExpand(${attId})`);
  elements.get('chat-expand-text').value = '编辑后的内容';
  run(`closeChatExpand()`);
  assert.strictEqual(run(`chatAttachments[0].content`), '编辑后的内容');
  run(`undoLastChatPaste()`);
  assert.strictEqual(run(`chatAttachments.length`), 0);

  // 纯文本模式：原样粘贴不转换，偏好持久化；切回智能恢复
  run(`setChatPasteMode('plain')`);
  assert.strictEqual(storage.get('netops_chat_paste_mode'), 'plain');
  assert(pasteButtons[1].classList.contains('active'));
  input.value = ''; input.selectionStart = 0; input.selectionEnd = 0;
  r = run(`processChatPasteData({text: '{"a":1}', html: '', files: []})`);
  assert.strictEqual(input.value, '{"a":1}');
  run(`setChatPasteMode('smart'); undoLastChatPaste();`);

  console.log('workbench expand DOM smoke OK');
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
        self.assertIn("workbench expand DOM smoke OK", proc.stdout)

    def test_static_markers_and_version(self):
        html = HTML_PATH.read_text(encoding="utf-8")
        for marker in ('id="wb-divider-v"', 'id="wb-divider-h"',
                       'data-wb-layout-mode="chat"',
                       'data-wb-layout-mode="terminal"',
                       '<textarea id="chat-input"',
                       'id="chat-expand-modal"', 'id="chat-scroll-bottom"',
                       'id="chat-attachments"', 'data-chat-paste-mode="plain"',
                       'onpaste="onChatPaste(event)"', 'ondrop="onChatDrop(event)"'):
            self.assertIn(marker, html)
        self.assertNotIn('<script src="http', html)
        init = (ROOT / "app" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('"3.0.6"', init)


if __name__ == "__main__":
    unittest.main()
