"""智能运维工作台紧凑活动流测试。

后端验证 tool_calls 结构化明细；前端用 Node + 轻量 DOM 替身直接加载
index.html 内嵌脚本，冒烟合并只读活动、异常突出、行内审批同步、
已处理折叠与批量审批确认流（不引入 jsdom 依赖）。
运行：python -m unittest tests.test_workbench_ui -v
"""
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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-ui-"))

ROOT = Path(__file__).parent.parent
HTML_PATH = ROOT / "app" / "static" / "index.html"


class TestToolTraceContract(unittest.TestCase):
    def test_trace_entry_exposes_compact_activity_fields(self):
        from app import agent

        result = json.dumps({
            "status": "success", "parse_status": "structured",
            "key_fields": {"cpu_percent": 42},
            "error_classification": {"category": "none"},
            "raw_excerpt": "CPU Usage: 42%",
        }, ensure_ascii=False)
        entry = agent._trace_entry(
            "run_readonly_command",
            {"device_id": 1, "command": "display cpu-usage"}, result)
        self.assertEqual(entry["classification"], "readonly")
        self.assertEqual(entry["status"], "ok")
        self.assertFalse(entry["attention"])
        self.assertEqual(entry["key_fields"]["cpu_percent"], 42)
        self.assertEqual(entry["raw_excerpt"], "CPU Usage: 42%")

    def test_trace_entry_marks_anomaly_and_pending(self):
        from app import agent

        warning = agent._trace_entry(
            "get_device_status", {"device_id": 1},
            json.dumps({"device": "核心", "anomalies": [{"message": "CPU 高"}]},
                       ensure_ascii=False))
        self.assertEqual(warning["status"], "warning")
        self.assertTrue(warning["attention"])
        self.assertEqual(warning["anomaly_count"], 1)

        pending = agent._trace_entry(
            "propose_command",
            {"device_id": 1, "command": "vlan 100", "reason": "新增"},
            json.dumps({
                "kind": "pending", "approval_id": 7,
                "classification": "change", "device_id": 1,
                "device_name": "核心", "command": "vlan 100",
                "approval": {"id": 7, "status": "pending",
                             "command": "vlan 100", "device_name": "核心"},
            }, ensure_ascii=False))
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(pending["classification"], "change")
        self.assertEqual(pending["approval"]["id"], 7)


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestWorkbenchDomSmoke(unittest.TestCase):
    def test_compact_activity_and_approval_flow(self):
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
    this._note = null;
    this._replacedWith = null;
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
    child._note = new FakeElement('div');
    this.firstElementChild = child;
  }
  get innerHTML() { return this._innerHTML; }
  appendChild(child) { this.children.push(child); return child; }
  remove() { this.removed = true; }
  replaceWith(next) { this._replacedWith = next; }
  querySelector(selector) {
    if (selector.includes('data-approval-note')) return this._note;
    return null;
  }
  querySelectorAll() { return []; }
  closest() { return this; }
  focus() {}
  scrollIntoView() {}
  click() {}
  addEventListener() {}
  removeEventListener() {}
}

const elements = new Map();
const approvalRows = [];
let batchChecks = [];
let fetchCalls = [];
const document = {
  body: new FakeElement('body'),
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new FakeElement('div'));
    return elements.get(id);
  },
  createElement(tag) { return new FakeElement(tag); },
  querySelectorAll(selector) {
    if (selector.includes('approval-batch-check:checked')) return batchChecks;
    if (selector.includes('data-approval-row')) return approvalRows;
    return [];
  },
  querySelector() { return null; },
};
const sandbox = {
  console, document, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, FormData: class FormData {},
  location: {reload() {}},
  confirm: () => true,
  prompt: () => '',
  fetch: async (path, options = {}) => {
    fetchCalls.push(path);
    let data = {initialized: true, logged_in: false};
    const approve = String(path).match(/\/api\/approvals\/(\d+)\/approve/);
    if (approve) {
      const id = Number(approve[1]);
      data = {kind: 'executed', output: 'ok', approval: {
        id, status: 'executed', command: 'vlan ' + id,
        device_id: 1, device_name: '核心交换机', source: 'agent'}};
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

  // 连续只读合并为一条活动行，展开详情含命令与关键字段、不含大卡片
  const grouped = run(`toolActivityHtml([
    {name:'run_readonly_command', status:'ok', classification:'readonly',
     args:{device_id:1, command:'display cpu-usage'}, key_fields:{cpu_percent:42}},
    {name:'run_readonly_command', status:'ok', classification:'readonly',
     args:{device_id:1, command:'display memory-usage'}, key_fields:{memory_percent:55}},
    {name:'get_topology', status:'ok', classification:'readonly', args:{}},
  ])`);
  assert(grouped.includes('已执行 3 条只读命令 · 全部成功'));
  assert.strictEqual((grouped.match(/activity-group/g) || []).length, 1);
  assert(grouped.includes('display cpu-usage'));
  assert(grouped.includes('cpu_percent=42'));
  assert(!grouped.includes('tool-card'));

  // 单条只读也是紧凑行；异常单独醒目呈现并打断合并
  const mixed = run(`toolActivityHtml([
    {name:'run_readonly_command', status:'ok', classification:'readonly',
     args:{device_id:1, command:'display version'}},
    {name:'run_readonly_command', status:'warning', classification:'readonly', attention:true,
     args:{device_id:1, command:'display lldp neighbor brief'},
     error_classification:{category:'feature_disabled', label:'功能未开启',
       suggested_action:'设备未开启 LLDP'}},
    {name:'run_readonly_command', status:'error', classification:'readonly', attention:true,
     args:{device_id:1, command:'display bad'}, output_summary:'命令执行失败：超时'},
  ])`);
  assert(mixed.includes('activity-attention'));
  assert(mixed.includes('功能未开启'));
  assert(mixed.includes('失败'));
  assert(!mixed.includes('已执行 3 条'));

  // Agent 待审批在对话区行内可批准/拒绝，不再跳队列
  const inline = run(`toolActivityHtml([{
    name:'propose_command', status:'pending', classification:'change', approval_id:7,
    args:{device_id:1, command:'vlan 100', reason:'新增办公 VLAN'},
    approval:{id:7, status:'pending', command:'vlan 100', device_id:1,
      device_name:'核心交换机', source:'agent', context:'新增办公 VLAN'}
  }])`);
  assert(inline.includes('data-approval-row="7"'));
  assert(inline.includes('approveApproval(7,this)'));
  assert(inline.includes('rejectApproval(7,this)'));
  assert(!inline.includes('去审批'));
  assert(!inline.includes('approval-card'));

  // 已处理默认折叠为汇总行
  const history = run(`approvalHistoryHtml([
    {id:1, status:'executed', command:'vlan 10', device_name:'核心交换机'},
    {id:2, status:'executed', command:'vlan 20', device_name:'核心交换机'},
    {id:3, status:'rejected', command:'vlan 30', device_name:'核心交换机'},
  ])`);
  assert(history.includes('<details class="approval-history"'));
  assert(!history.includes('<details class="approval-history" open'));
  assert(history.includes('已处理 3 条：批准 2 · 拒绝 1'));

  // 行内/队列镜像同步：批准只发一次请求，两处行都被替换为已执行
  approvalRows.length = 0;
  for (const origin of ['chat', 'queue']) {
    const row = new FakeElement('div');
    row.dataset = {approvalRow: '7', approvalOrigin: origin};
    approvalRows.push(row);
  }
  fetchCalls = [];
  const outcome = await run(`performApproveApproval(7)`);
  assert.strictEqual(outcome.ok, true);
  assert.strictEqual(fetchCalls.filter(p => p.includes('/approve')).length, 1);
  assert(approvalRows.every(row => row._replacedWith
    && row._replacedWith._innerHTML.includes('已执行')));
  assert(approvalRows.every(row => !row._replacedWith._innerHTML.includes('approveApproval(7')));

  // 批量批准：先出确认清单，可取消勾选，确认后逐条执行
  run(`wbPendingCache = [
    {id:11, status:'pending', command:'vlan 110', device_id:1, device_name:'核心交换机', source:'agent'},
    {id:12, status:'pending', command:'vlan 120', device_id:1, device_name:'核心交换机', source:'manual'},
    {id:13, status:'pending', command:'vlan 130', device_id:1, device_name:'核心交换机', source:'agent'},
  ];
  wbPendingCache.forEach(a => approvalStateCache.set(a.id, a));
  loadApprovals = async () => {};
  loadWorkbenchStatus = async () => {};
  refreshApprovalBadge = async () => {};`);
  batchChecks = [{value: '11'}, {value: '12'}, {value: '13'}];
  run(`openBulkApproval();`);
  const listHtml = elements.get('approval-batch-list').innerHTML;
  assert(listHtml.includes('vlan 110') && listHtml.includes('vlan 130'));
  assert.strictEqual(elements.get('approval-batch-modal').style.display, 'block');
  assert(elements.get('btn-approval-batch-confirm').textContent.includes('3 条'));
  batchChecks = [{value: '11'}, {value: '13'}];
  fetchCalls = [];
  await run(`confirmBulkApproval()`);
  assert.deepStrictEqual(
    fetchCalls.filter(p => p.includes('/approve')),
    ['/api/approvals/11/approve', '/api/approvals/13/approve']);

  // 只读角色：审批行无批准/拒绝按钮，批量入口不渲染
  run(`me = {username: 'viewer', role: 'readonly'}; renderBulkApprovalButton();`);
  assert.strictEqual(elements.get('wb-bulk-approval').innerHTML, '');
  const readonlyRow = run(`approvalRowHtml(
    {id:21, status:'pending', command:'vlan 210', device_id:1,
     device_name:'核心交换机', source:'agent'}, 'queue')`);
  assert(readonlyRow.includes('仅管理员可审批'));
  assert(!readonlyRow.includes('approveApproval(21'));

  console.log('workbench DOM smoke OK');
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
        self.assertIn("workbench DOM smoke OK", proc.stdout)

    def test_no_legacy_large_cards_in_workbench(self):
        html = HTML_PATH.read_text(encoding="utf-8")
        self.assertNotIn("tool-card", html)
        self.assertNotIn("approval-card {", html)
        self.assertIn("activity-group", html)
        self.assertIn("approval-batch-modal", html)


if __name__ == "__main__":
    unittest.main()
