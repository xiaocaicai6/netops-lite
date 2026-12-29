"""v1.7.0 回归：工作台排版/去提示、整段配置下发、拦截分级、平台日志。

对应用户五点反馈：排版乱与提示文本多；整段配置不给执行；拦截不可见；
太容易触发危险拦截；需要平台日志供调优。
运行：python -m unittest tests.test_v170_regression -v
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
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v170-"))

from app import agent, command_policy, db, platform_log  # noqa: E402
from tests.test_approvals import ApprovalApiBase  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML_PATH = ROOT / "app" / "static" / "index.html"

HUAWEI_CONFIG = """帮我把这段配置应用到当前设备
[HUAWEI]display current-configuration
#
sysname S5700-CORE
#
vlan batch 10 20
#
interface Vlanif10
 ip address 192.168.10.1 255.255.255.0
 description office-gateway delete-uplink
#
interface GigabitEthernet0/0/1
 port link-type trunk
 port trunk allow-pass vlan 10 20
#
aaa
 local-user netops password cipher $1a$secretvalue
 local-user netops service-type ssh
#
user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh
#
return
这行是说明文字，不要执行。"""


class TestRiskGrading(unittest.TestCase):
    def test_catastrophic_hard_blocked_visible(self):
        for cmd in ("format flash:", "factory-reset",
                    "reset saved-configuration", "delete startup.cfg",
                    "delete flash:/vrpcfg.zip", "write erase",
                    "erase startup-config", "clear configuration"):
            detail = command_policy.classify_command_detail(cmd, "huawei")
            self.assertEqual(detail["classification"], "dangerous", cmd)
            self.assertEqual(detail["risk_level"], "catastrophic", cmd)
            self.assertFalse(detail["can_approve"], cmd)
            self.assertIn("灾难级", detail["reason"], cmd)

    def test_high_risk_goes_approval_not_blocked(self):
        for cmd in ("reload", "reboot", "delete flash:/old.txt",
                    "erase flash:/old.cfg", "undo ospf 1",
                    "undo ssh server enable",
                    "copy running-config startup-config",
                    "display version | redirect flash:/x.txt",
                    "display version > flash:/x.txt"):
            detail = command_policy.classify_command_detail(cmd, "huawei")
            self.assertEqual(detail["classification"], "change", cmd)
            self.assertEqual(detail["risk_level"], "high", cmd)
            self.assertTrue(detail["can_approve"], cmd)

    def test_medium_low_and_no_false_positives(self):
        cases = {
            "vlan 100": "medium", "shutdown": "medium",
            "reset counters interface GigabitEthernet0/0/1": "medium",
            "description delete-uplink & core": "low",
            "sysname core-sw": "low", "save": "low",
            "lldp enable": "low",
        }
        for cmd, level in cases.items():
            detail = command_policy.classify_command_detail(cmd, "huawei")
            self.assertEqual(detail["classification"], "change", cmd)
            self.assertEqual(detail["risk_level"], level, cmd)
        # 只读永不因内容词被拦；过滤 pattern 含危险词不触发
        for cmd in ("display ssh server status",
                    "display telnet server status",
                    "display current-configuration | include shutdown",
                    "display current-configuration | include reload",
                    "show running-config | include delete"):
            detail = command_policy.classify_command_detail(cmd, "huawei")
            self.assertEqual(detail["classification"], "readonly", cmd)
        # 拼接拆行逐行审批，不整条拦截
        normalized = command_policy.normalize_sequence(
            ["vlan 10; vlan 20"], vendor="huawei")
        self.assertTrue(normalized["ok"], normalized)
        commands = [x["command"] for x in normalized["items"]]
        self.assertIn("vlan 10", commands)
        self.assertIn("vlan 20", commands)


class TestConfigParse(unittest.TestCase):
    def test_huawei_whole_config_parse(self):
        parsed = command_policy.parse_config_text(HUAWEI_CONFIG, "huawei")
        self.assertTrue(parsed["is_config"])
        self.assertEqual(command_policy.config_intent(HUAWEI_CONFIG), "apply")
        self.assertIn("interface Vlanif10", parsed["commands"])
        self.assertIn("ip address 192.168.10.1 255.255.255.0",
                      parsed["commands"])
        skipped_text = " ".join(x["line"] for x in parsed["skipped"])
        self.assertIn("说明文字", skipped_text)
        normalized = command_policy.normalize_sequence(
            parsed["commands"], vendor="huawei", config_mode=True,
            skipped_lines=parsed["skipped"])
        self.assertTrue(normalized["ok"], normalized)
        self.assertEqual(normalized["risk_level"], "medium")
        views = {x["command"]: x["view_label"] for x in normalized["items"]}
        self.assertIn("接口视图", views["ip address 192.168.10.1 255.255.255.0"])
        self.assertIn("AAA", views["local-user netops service-type ssh"])
        self.assertTrue(normalized["skipped_lines"])
        self.assertTrue(normalized["rollback_sequence"])

    def test_line_numbers_prompts_and_analyze_intent(self):
        text = ("分析一下这段配置有没有问题\n"
                "1. [CORE-SW]vlan 100\n"
                "2. interface Vlanif100\n"
                "3.  ip address 10.100.0.1 255.255.255.0\n")
        parsed = command_policy.parse_config_text(text, "huawei")
        self.assertTrue(parsed["is_config"])
        self.assertEqual(parsed["commands"][0], "vlan 100")
        self.assertEqual(command_policy.config_intent(text), "analyze")

    def test_missing_context_line_not_whole_rejected(self):
        normalized = command_policy.normalize_sequence(
            ["vlan 10", "ip address 10.0.0.1 255.255.255.0"],
            vendor="huawei", config_mode=True)
        self.assertTrue(normalized["ok"], normalized)
        flagged = [x for x in normalized["items"] if x.get("context_missing")]
        self.assertEqual(len(flagged), 1)
        self.assertTrue(normalized["warnings"])


class TestWholeConfigFlow(ApprovalApiBase):
    def approval_count(self):
        return db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals")["c"]

    def test_manual_whole_config_pending_then_execute(self):
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.console_device["id"], "command": HUAWEI_CONFIG})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "pending", body)
        self.assertEqual(body["risk_level"], "medium")
        self.assertTrue(body["skipped_lines"])
        approval = body["approval"]
        self.assertGreater(len(approval["command_sequence"]), 10)
        self.assertTrue(all("risk_level" in x
                            for x in approval["command_sequence"]))
        approved = self.client.post(
            f"/api/approvals/{body['approval_id']}/approve", json={})
        self.assertEqual(approved.status_code, 200, approved.text)
        self.assertEqual(approved.json()["kind"], "executed", approved.text)

    def test_chat_whole_config_proposes_approval(self):
        before = self.approval_count()
        resp = self.client.post("/api/chat", json={
            "message": HUAWEI_CONFIG, "history": [],
            "device_id": self.console_device["id"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(self.approval_count(), before + 1)
        self.assertIn("提交审批", body["reply"])
        self.assertTrue(body["tool_calls"])
        self.assertEqual(body["tool_calls"][0]["status"], "pending")
        self.assertTrue(body["tool_calls"][0]["approval_id"])

    def test_chat_analyze_intent_does_not_propose(self):
        before = self.approval_count()
        resp = self.client.post("/api/chat", json={
            "message": "分析一下这段配置有没有问题\n" + HUAWEI_CONFIG,
            "history": [], "device_id": self.console_device["id"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(self.approval_count(), before)

    def test_high_risk_requires_second_confirm(self):
        resp = self.propose("delete flash:/old-backup.txt",
                            device=self.console_device)
        body = resp.json()
        self.assertEqual(body["kind"], "pending", body)
        self.assertEqual(body["risk_level"], "high")
        denied = self.client.post(
            f"/api/approvals/{body['approval_id']}/approve", json={})
        self.assertEqual(denied.status_code, 428, denied.text)
        self.assertIn("二次确认", denied.json()["detail"])
        approved = self.client.post(
            f"/api/approvals/{body['approval_id']}/approve",
            json={"confirm_high_risk": True})
        self.assertEqual(approved.status_code, 200, approved.text)
        self.assertEqual(approved.json()["kind"], "executed", approved.text)

    def test_catastrophic_blocked_visible_and_agent_guidance(self):
        resp = self.propose("format flash:", device=self.console_device)
        body = resp.json()
        self.assertEqual(body["kind"], "blocked", body)
        self.assertFalse(body["can_approve"])
        self.assertIn("灾难级", body["reason"])
        # Agent 只读通道遇到可审批命令：结构化返回 can_approve 与改走审批指引
        ctx = {"username": "admin", "role": "admin", "fernet_key": None}
        result = json.loads(agent.tool_run_readonly_command(ctx, {
            "device_id": self.console_device["id"], "command": "reload"}))
        self.assertEqual(result["status"], "blocked")
        self.assertTrue(result["can_approve"])
        self.assertIn("propose_command", result["guidance"])
        entry = agent._trace_entry(
            "run_readonly_command",
            {"device_id": self.console_device["id"], "command": "reload"},
            json.dumps(result, ensure_ascii=False))
        self.assertTrue(entry["can_approve"])
        self.assertEqual(entry["risk_level"], "high")
        # 回答后处理保证拦截可见
        reply = agent.normalize_agent_reply("好的。", [entry])
        self.assertIn("拦截说明", reply)


class TestPlatformLog(ApprovalApiBase):
    def test_record_query_filter_export_cleanup_redact(self):
        db.init_db()
        platform_log.record(
            "command", "只读执行（核心）：display version",
            username="admin", device_id=1, device_name="核心",
            detail={"command": "local-user a password cipher $1a$topsecret",
                    "api_key": "sk-1234567890abcdef"},
            ref_type="approval", ref_id=42, duration_ms=123)
        platform_log.record("error", "模型调用失败：timeout", level="error",
                            username="admin",
                            detail={"provider": "ollama", "model": "qwen3:14b"})
        result = platform_log.query_logs(category="command", keyword="核心",
                                         username="admin", role="admin")
        self.assertGreaterEqual(result["total"], 1)
        item = next(x for x in result["items"] if x["ref_id"] == 42)
        self.assertEqual(item["duration_ms"], 123)
        detail_text = json.dumps(item["detail"], ensure_ascii=False)
        self.assertNotIn("topsecret", detail_text)
        self.assertNotIn("sk-1234567890abcdef", detail_text)
        exported = platform_log.export_logs(category="error",
                                            username="admin", role="admin")
        self.assertTrue(any("模型调用失败" in x["summary"] for x in exported))
        # 保留清理：旧日志按天数删除
        db.execute(
            "INSERT INTO platform_logs(ts, level, category, username, summary)"
            " VALUES ('2020-01-01 00:00:00', 'info', 'system', 'admin', '旧日志')")
        cleaned = platform_log.cleanup(retention_days=90, max_rows=50000)
        self.assertGreaterEqual(cleaned["deleted_expired"], 1)
        self.assertEqual(platform_log.query_logs(
            keyword="旧日志", username="admin", role="admin")["total"], 0)

    def test_audit_mirrored_and_readonly_scope_and_api(self):
        db.audit("admin", "登录", "登录成功（admin）")
        result = platform_log.query_logs(category="auth",
                                         username="admin", role="admin")
        self.assertTrue(any("登录成功" in x["summary"]
                            for x in result["items"]))
        # 只读角色仅见本人日志
        platform_log.record("system", "管理员专属事件", username="admin")
        viewer_result = platform_log.query_logs(username="viewer",
                                                role="readonly")
        self.assertFalse(any("管理员专属事件" in x["summary"]
                             for x in viewer_result["items"]))
        resp = self.client.get("/api/logs", params={"category": "approval",
                                                    "page_size": 5})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("items", resp.json())
        resp = self.client.get("/api/logs/export", params={"format": "csv"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("摘要", resp.text)
        resp = self.client.get("/api/logs/export", params={"format": "json"})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertIn("logs", resp.json())
        resp = self.client.post("/api/logs/cleanup", json={})
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertTrue(resp.json()["ok"])


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestFrontendV170DomSmoke(unittest.TestCase):
    def test_layout_help_risk_blocked_and_logs(self):
        html = HTML_PATH.read_text(encoding="utf-8")
        # 提示文本清理：旧常驻提示已移除，帮助收进 ? 入口
        self.assertNotIn('id="wb-term-hint"', html)
        self.assertNotIn('id="wb-approval-hint"', html)
        self.assertIn('id="wb-help-modal"', html)
        self.assertIn('id="view-logs"', html)
        self.assertIn("改为审批提案", html)
        script = re.findall(r"<script>(.*?)</script>", html, flags=re.S)[-1]
        harness = r'''
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const script = fs.readFileSync(process.argv[2], 'utf8');
class FakeElement {
  constructor(tag='div') {
    this.tagName=tag.toUpperCase(); this.children=[]; this.style={};
    this.dataset={}; this._innerHTML=''; this.textContent=''; this.value='';
    this.checked=false; this.disabled=false; this.scrollTop=0;
    this.scrollHeight=100; this.firstElementChild=null; this._note=null;
    const classes=new Set();
    this.classList={add:(...x)=>x.forEach(v=>classes.add(v)),
      remove:(...x)=>x.forEach(v=>classes.delete(v)),
      toggle:(x,f)=>{f?classes.add(x):classes.delete(x);},
      contains:x=>classes.has(x)};
  }
  set innerHTML(v){this._innerHTML=String(v); const c=new FakeElement('div');
    c._innerHTML=this._innerHTML; c._note=new FakeElement('div');
    this.firstElementChild=c;}
  get innerHTML(){return this._innerHTML;}
  appendChild(c){this.children.push(c); return c;}
  remove(){}
  replaceWith(n){this._replacedWith=n;}
  querySelector(s){return s.includes('data-approval-note')?this._note:null;}
  querySelectorAll(){return [];}
  closest(){return this;}
  focus(){this.focused=true;}
  scrollIntoView(){}
  click(){}
  addEventListener(name,fn){(this._listeners ||= {})[name]=fn;}
}
const elements=new Map();
const document={body:new FakeElement('body'),
  getElementById(id){if(!elements.has(id))elements.set(id,new FakeElement('div'));
    return elements.get(id);},
  createElement(tag){return new FakeElement(tag);},
  querySelectorAll(){return [];}, querySelector(){return null;}};
const storage=new Map();
const sandbox={console,document,setTimeout,clearTimeout,setInterval,clearInterval,
  URL,URLSearchParams,FormData:class FormData{},TextEncoder,TextDecoder,
  location:{reload(){},protocol:'http:',host:'127.0.0.1'},
  confirm:()=>true,prompt:()=>'',
  WebSocket:{OPEN:1},
  localStorage:{getItem:k=>storage.get(k)||null,setItem:(k,v)=>storage.set(k,v)},
  fetch:async()=>({ok:true,status:200,
    json:async()=>({initialized:true,logged_in:false})})};
sandbox.window=sandbox; sandbox.globalThis=sandbox;
vm.createContext(sandbox);
vm.runInContext(script,sandbox,{filename:'index.html-script.js'});
const run=code=>vm.runInContext(code,sandbox);
run(`me={username:'admin',role:'admin'};`);
// 风险标签 + 长序列折叠 + 密码掩码 + 跳过行
const items=Array.from({length:20},(_,i)=>({index:i+1,
  command:i===3?'local-user a password cipher $1a$secret':'vlan '+(100+i),
  view_label:'系统视图',status:'pending',
  risk_level:i===5?'high':'medium'}));
const card=run(`approvalRowHtml(${JSON.stringify({
  id:11,status:'pending',command:'vlan 100',device_name:'S5700',
  source:'agent',risk_level:'high',command_sequence:items,
  skipped_lines:[{line:'# comment',reason:'注释/分隔行'}]})},'queue')`);
assert(card.includes('命令序列（20 行'));
assert(card.includes('高风险'));
assert(card.includes('展开其余 8 行'));
assert(card.includes('跳过 1 行'));
assert(!card.includes('$1a$secret'));
assert(card.includes('***'));
// 拦截行可见 + 改为审批提案按钮
const blocked=run(`attentionActivityHtml({name:'run_readonly_command',
  status:'blocked',classification:'change',risk_level:'high',
  can_approve:true,command:'reload',device_id:1,device_name:'S5700',
  args:{device_id:1,command:'reload'},
  message:'该命令未按只读直达，可以改为审批提案',
  result_preview:JSON.stringify({status:'blocked',can_approve:true,
    risk_level:'high',message:'该命令未按只读直达，可以改为审批提案'})})`);
assert(blocked.includes('改为审批提案'));
assert(blocked.includes('高风险'));
assert(blocked.includes('open'));
// 日志页与帮助入口函数存在
assert.strictEqual(run(`typeof loadLogs`), 'function');
assert.strictEqual(run(`typeof exportLogs`), 'function');
assert.strictEqual(run(`typeof openWbHelp`), 'function');
run(`openWbHelp();`);
assert.strictEqual(elements.get('wb-help-modal').style.display, 'block');
console.log('v1.7 DOM smoke OK');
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
        self.assertIn("v1.7 DOM smoke OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
