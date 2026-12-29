"""v1.5.0 真机失败回归：华为 S5700 三个真实案例 + Agent 质量。

夹具直接来自用户反馈：
1. 裸 ip address 审批后在用户视图执行报 Unrecognized；
2. 交互终端退格用不了；
3. display current-configuration | include 254 被管道误拦；
外加助手回答凌乱。
运行：python -m unittest tests.test_v150_regression -v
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
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-v150-"))

from app import agent, command_policy, db  # noqa: E402
from app.devices.command_errors import classify_device_error  # noqa: E402
from app.devices.serial_transport import MockConsoleStream  # noqa: E402
from tests.test_approvals import ApprovalApiBase  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML_PATH = ROOT / "app" / "static" / "index.html"
BARE_IP = "ip address 192.168.254.2 255.255.255.0"


class TestCommandPolicyRegression(unittest.TestCase):
    def test_readonly_pipe_filters_allowed(self):
        for cmd in (
            "display current-configuration | include 254",
            "display version | include Huawei",
            "display interface brief | exclude down",
            "show running-config | section interface",
            "show ip route | begin 10.0.0.0",
            "display logbuffer | count Error",
            "display current-configuration | include shutdown",
        ):
            detail = command_policy.classify_command_detail(cmd, "huawei")
            self.assertEqual(detail["classification"], "readonly", cmd)
            ok, reason = agent.validate_readonly_command(cmd, "huawei")
            self.assertTrue(ok, (cmd, reason))

    def test_dangerous_pipe_and_redirection_go_high_risk_approval(self):
        # v1.7：管道到变更/重定向/拼接不再硬拦截，改高风险审批且可见
        for cmd in (
            "display version | redirect flash:/x.txt",
            "display version | reboot",
            "display version > flash:/x.txt",
            "display version; reboot",
            "display version && reboot",
            "display version | include $(reboot)",
        ):
            detail = command_policy.classify_command_detail(cmd, "huawei")
            self.assertEqual(detail["classification"], "change", cmd)
            self.assertEqual(detail["risk_level"], "high", cmd)
            self.assertTrue(detail["can_approve"], cmd)
            ok, _reason = agent.validate_readonly_command(cmd, "huawei")
            self.assertFalse(ok, cmd)

    def test_prompt_hostname_with_hyphen_is_system_view(self):
        cases = {
            "<CONSOLE-HW>": "user",
            "[CONSOLE-HW]": "system",
            "[CORE-SW-01]": "system",
            "[HUAWEI-Vlanif1]": "interface",
            "[CORE-SW-GigabitEthernet0/0/1]": "interface",
            "[HUAWEI-vlan100]": "vlan",
            "[HUAWEI-ospf-1]": "ospf",
            "[HUAWEI-acl-2000]": "acl",
            "[HUAWEI-aaa]": "aaa",
            "[HUAWEI-Eth-Trunk1]": "interface",
        }
        for prompt, kind in cases.items():
            self.assertEqual(command_policy.view_from_prompt(prompt)["kind"],
                             kind, prompt)

    def test_bare_ip_needs_target_and_completed_sequence_views(self):
        missing = command_policy.normalize_sequence([BARE_IP], vendor="huawei")
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["kind"], "needs_input")
        self.assertEqual(missing["missing_field"], "target_interface")
        self.assertIn("interface <接口名，如 Vlanif1>",
                      missing["suggested_sequence"])

        done = command_policy.normalize_sequence(
            [BARE_IP], vendor="huawei", target_interface="Vlanif1",
            verification_commands=[
                "display current-configuration | include 254"])
        self.assertTrue(done["ok"], done)
        self.assertEqual([x["command"] for x in done["items"]], [
            "system-view", "interface Vlanif1", BARE_IP, "quit", "return"])
        self.assertEqual([x["view_before"]["kind"] for x in done["items"]],
                         ["user", "system", "interface", "interface",
                          "system"])
        self.assertTrue(done["items"][0]["auto_completed"])
        self.assertIn("undo " + BARE_IP,
                      [x["command"] for x in done["rollback_sequence"]])

    def test_original_unrecognized_error_classified_wrong_mode(self):
        output = (f"{BARE_IP}\n            ^\n"
                  "Error: Unrecognized command found at '^' position.")
        result = classify_device_error(output, BARE_IP, "huawei")
        self.assertEqual(result["category"], "wrong_mode")
        self.assertIn("interface", result["required_views"])
        self.assertIn("完整序列", result["suggested_action"])


class TestS5700ApprovalFlow(ApprovalApiBase):
    def approval_count(self):
        return db.query_one(
            "SELECT COUNT(*) AS c FROM command_approvals")["c"]

    def test_bare_ip_not_created_then_full_sequence_executes_and_rolls_back(self):
        before = self.approval_count()
        resp = self.client.post("/api/workbench/exec", json={
            "device_id": self.console_device["id"], "command": BARE_IP})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "needs_input")
        self.assertIsNone(body["approval_id"])
        self.assertEqual(self.approval_count(), before)
        self.assertIn("目标接口", body["reason"])

        resp = self.client.post("/api/approvals", json={
            "device_id": self.console_device["id"], "command": BARE_IP,
            "target_interface": "Vlanif1", "source": "agent",
            "context": "给 Vlanif1 配置管理地址",
            "verification_commands": [
                "display current-configuration | include 254"]})
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["kind"], "pending")
        approval = body["approval"]
        self.assertEqual([x["command"] for x in approval["command_sequence"]],
                         ["system-view", "interface Vlanif1", BARE_IP,
                          "quit", "return"])
        self.assertEqual(approval["command_sequence"][2]["view_label"],
                         "接口视图（Vlanif1）")
        self.assertTrue(approval["rollback_sequence"])

        approved = self.client.post(
            f"/api/approvals/{body['approval_id']}/approve")
        self.assertEqual(approved.status_code, 200, approved.text)
        result = approved.json()
        self.assertEqual(result["kind"], "executed", result)
        self.assertEqual(result["approval"]["status"], "executed")
        self.assertTrue(all(
            x["status"] == "executed"
            for x in result["approval"]["command_sequence"]))
        self.assertIn("192.168.254.2", result["output"])

        query = self.client.post("/api/workbench/exec", json={
            "device_id": self.console_device["id"],
            "command": "display current-configuration | include 254"})
        self.assertEqual(query.json()["kind"], "executed", query.text)
        self.assertIn("192.168.254.2", query.json()["output"])

        rollback = self.client.post(
            f"/api/approvals/{body['approval_id']}/rollback-proposal",
            json={})
        self.assertEqual(rollback.status_code, 200, rollback.text)
        rollback_id = rollback.json()["approval_id"]
        self.assertEqual(rollback.json()["approval"]["status"], "pending")
        self.assertIn("undo " + BARE_IP, [
            x["command"] for x in
            rollback.json()["approval"]["command_sequence"]])
        rolled = self.client.post(f"/api/approvals/{rollback_id}/approve")
        self.assertEqual(rolled.json()["kind"], "executed", rolled.text)
        query = self.client.post("/api/workbench/exec", json={
            "device_id": self.console_device["id"],
            "command": "display current-configuration | include 254"})
        self.assertNotIn("192.168.254.2", query.json()["output"])

    def test_sequence_failure_stops_at_line_and_skips_rest(self):
        resp = self.client.post("/api/approvals", json={
            "device_id": self.console_device["id"],
            "command_sequence": [
                "system-view", "interface Vlanif1",
                "bogus-command-xyz", "quit", "return"],
            "source": "agent", "context": "验证失败停行"})
        self.assertEqual(resp.json()["kind"], "pending", resp.text)
        approval_id = resp.json()["approval_id"]
        approved = self.client.post(f"/api/approvals/{approval_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.text)
        approval = approved.json()["approval"]
        self.assertEqual(approval["status"], "failed")
        self.assertEqual(approval["execution"]["stopped_at"], 3)
        self.assertEqual([x["status"] for x in approval["command_sequence"]],
                         ["executed", "executed", "failed", "skipped",
                          "skipped"])
        self.assertTrue(approval["rollback_notes"])

    def test_old_approval_compatible_and_missing_context_not_executed(self):
        created = db.now_iso()
        old_id = db.execute(
            "INSERT INTO command_approvals(device_id, device_name, command,"
            " classification, source, username, context, status, created_at,"
            " expires_at, sequence_json, execution_json, rollback_json)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.console_device["id"], self.console_device["name"],
             "vlan 299", "change", "manual", "admin", "老单兼容", "pending",
             created, "2999-01-01T00:00:00", "{}", "{}", "{}"))
        approved = self.client.post(f"/api/approvals/{old_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.text)
        self.assertEqual(approved.json()["approval"]["status"], "executed")

        bare_id = db.execute(
            "INSERT INTO command_approvals(device_id, device_name, command,"
            " classification, source, username, context, status, created_at,"
            " expires_at, sequence_json, execution_json, rollback_json)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.console_device["id"], self.console_device["name"], BARE_IP,
             "change", "agent", "admin", "老裸命令单", "pending", created,
             "2999-01-01T00:00:00", "{}", "{}", "{}"))
        blocked = self.client.post(f"/api/approvals/{bare_id}/approve")
        self.assertEqual(blocked.status_code, 400, blocked.text)
        self.assertIn("目标接口", blocked.text)
        row = db.query_one("SELECT status FROM command_approvals WHERE id=?",
                           (bare_id,))
        self.assertEqual(row["status"], "pending")

    def test_websocket_binary_frames_preserve_control_bytes(self):
        import time
        with self.client.websocket_connect(
                f"/ws/console/{self.console_device['id']}") as ws:
            first = ws.receive_bytes()
            self.assertIn("Console 已连接".encode(), first)
            ws.send_bytes(b"admin\r")
            time.sleep(0.3)
            ws.send_bytes(b"password\r")
            time.sleep(0.3)
            ws.send_bytes(b"display versiox\x08n\r")
            time.sleep(0.5)
        sessions = self.client.get("/api/console/sessions").json()
        terminal = [s for s in sessions if s["kind"] == "terminal"]
        self.assertTrue(terminal)
        detail = self.client.get(
            f"/api/console/sessions/{terminal[0]['id']}").json()
        self.assertIn("\x08 \x08", detail["transcript"])
        self.assertIn("display version", detail["transcript"])

class TestAgentQuality(ApprovalApiBase):
    def test_schema_and_prompt_require_sequence_and_conclusion_first(self):
        schema = json.dumps(agent.TOOLS_SCHEMA, ensure_ascii=False)
        self.assertIn("command_sequence", schema)
        self.assertIn("target_interface", schema)
        # v2.5 薄 harness：工具描述只写能力与返回，不写行为脚本示例
        self.assertIn("完整变更命令序列", schema)
        self.assertIn("直接给结论", agent.SYSTEM_PROMPT)
        self.assertIn("不依赖预设任务清单", agent.SYSTEM_PROMPT)
        self.assertIn("不要倾倒大段回显", agent.SYSTEM_PROMPT)

    def test_tool_needs_input_then_pending_sequence(self):
        ctx = {"username": "admin", "role": "admin"}
        missing = json.loads(agent.tool_propose_command(ctx, {
            "device_id": self.console_device["id"], "command": BARE_IP,
            "reason": "改管理地址"}))
        self.assertEqual(missing["kind"], "needs_input")
        self.assertIsNone(missing["approval_id"])
        self.assertIn("不要编造接口名", missing["message"])

        pending = json.loads(agent.tool_propose_command(ctx, {
            "device_id": self.console_device["id"],
            "command_sequence": ["system-view", "interface Vlanif1", BARE_IP,
                                 "quit", "return"],
            "verification_commands": [
                "display current-configuration | include 254"],
            "reason": "改管理地址"}))
        self.assertEqual(pending["kind"], "pending")
        self.assertIn("批准前不会执行", pending["message"])
        self.assertEqual(len(pending["command_sequence"]), 5)

    def test_reply_postprocessing_and_tool_compaction(self):
        trace = [{"name": "propose_command", "status": "pending",
                  "approval_id": 9, "args": {"command": BARE_IP}}]
        reply = agent.normalize_agent_reply(
            "已执行 ip address 配置。\n已执行 ip address 配置。", trace)
        self.assertNotIn("已执行 ip address", reply)
        self.assertIn("已提交审批（尚未执行）", reply)
        self.assertIn("审批单 #9", reply)

        raw = json.dumps({
            "key_fields": {"matched_lines": ["ip address 192.168.254.2"]},
            "raw_excerpt": "x" * 5000,
            "output": "y" * 5000,
        }, ensure_ascii=False)
        # v2.5 薄 harness：工具结果优先保真，原始回显保留给模型判断，
        # 仅超限截断标注，不再压到模型看不懂
        compact = agent._compact_tool_result_for_model(
            "run_readonly_command", raw)
        self.assertIn("x" * 100, compact)
        self.assertIn("已截断", compact)


class TestMockS5700TerminalBytes(unittest.TestCase):
    def drain(self, stream):
        chunks = []
        while True:
            chunk = stream.read_chunk(0)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)

    def test_backspace_del_ctrl_u_history_and_pipe(self):
        stream = MockConsoleStream({
            "vendor": "huawei", "name": "S5700",
            "mock_key": "mock_console_huawei", "is_mock": 1})
        self.drain(stream)
        stream.write(b"admin\r")
        self.drain(stream)
        stream.write(b"password\r")
        self.assertIn(b"<CONSOLE-HW>", self.drain(stream))

        # BS 0x08：华为默认退格，删错字后补正并执行管道查询
        stream.write(b"display current-configuratiox\x08n | include 254\r")
        output = self.drain(stream)
        self.assertIn(b"\x08 \x08", output)
        self.assertIn(b"254", output)

        # DEL 0x7f 同样可删；Ctrl-U 清整行；上方向键调历史
        stream.write(b"display versiox\x7fn\r")
        output = self.drain(stream)
        self.assertIn(b"\x08 \x08", output)
        stream.write(b"garbage\x15display version\r")
        output = self.drain(stream)
        self.assertNotIn(b"Unrecognized", output)
        stream.write(b"\x1b[A\r")
        output = self.drain(stream)
        self.assertIn(b"display version", output)


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestFrontendV150DomSmoke(unittest.TestCase):
    def test_terminal_approval_card_and_answer_rendering(self):
        html = HTML_PATH.read_text(encoding="utf-8")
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
const sent=[];
const sandbox={console,document,setTimeout,clearTimeout,setInterval,clearInterval,
  URL,URLSearchParams,FormData:class FormData{},TextEncoder,TextDecoder,
  location:{reload(){},protocol:'http:',host:'127.0.0.1'},
  confirm:()=>true,prompt:()=>'',sent,
  WebSocket:{OPEN:1},
  localStorage:{getItem:k=>storage.get(k)||null,setItem:(k,v)=>storage.set(k,v)},
  fetch:async()=>({ok:true,status:200,
    json:async()=>({initialized:true,logged_in:false})})};
sandbox.window=sandbox; sandbox.globalThis=sandbox;
vm.createContext(sandbox);
vm.runInContext(script,sandbox,{filename:'index.html-script.js'});
(async()=>{
  const run=code=>vm.runInContext(code,sandbox);
  run(`me={username:'admin',role:'admin'};`);
  // 退格厂商适配与完整按键
  assert.strictEqual(run(`terminalKeyData({key:'Backspace'})`), '\x08');
  run(`setTerminalBackspaceMode('del');`);
  assert.strictEqual(run(`terminalKeyData({key:'Backspace'})`), '\x7f');
  assert.strictEqual(storage.get('netops_terminal_backspace_mode'),'del');
  run(`setTerminalBackspaceMode('bs');`);
  assert.strictEqual(run(`terminalKeyData({key:'u',ctrlKey:true})`), '\x15');
  assert.strictEqual(run(`terminalKeyData({key:'c',ctrlKey:true})`), '\x03');
  assert.strictEqual(run(`terminalKeyData({key:'ArrowUp'})`), '\x1b[A');
  assert.strictEqual(run(`terminalKeyData({key:'Delete'})`), '\x1b[3~');
  assert.strictEqual(run(`terminalKeyData({key:'Home'})`), '\x1b[H');
  assert.strictEqual(run(`terminalKeyData({key:'Tab'})`), '\t');
  // 终端屏幕：退格回显删得见，ANSI 清行/光标覆盖正确
  run(`clearConsoleTerm(); appendConsoleTerm('abc\\b \\b');`);
  assert.strictEqual(elements.get('console-term-output').textContent,'ab');
  run(`appendConsoleTerm('\\rXY\\x1b[K');`);
  assert.strictEqual(elements.get('console-term-output').textContent,'XY');
  run(`appendConsoleTerm('\\x1b[DZ');`);
  assert.strictEqual(elements.get('console-term-output').textContent,'XZ');
  // 粘贴多行逐行二进制发送
  run(`consoleWs={readyState:1,send:b=>sent.push(new TextDecoder().decode(b))};`);
  await run(`sendConsolePaste('display version\\ndisplay cpu-usage\\n')`);
  assert.deepStrictEqual(sent,['display version','\r','display cpu-usage','\r','\r']);
  // 审批序列卡逐行视图/自动补全/回退
  const card=run(`approvalRowHtml({id:9,status:'executed',
    command:'ip address 192.168.254.2 255.255.255.0',device_name:'S5700',
    source:'agent',command_sequence:[
      {index:1,command:'system-view',view_label:'用户视图',auto_completed:true,status:'executed'},
      {index:2,command:'interface Vlanif1',view_label:'系统视图',auto_completed:true,status:'executed'},
      {index:3,command:'ip address 192.168.254.2 255.255.255.0',view_label:'接口视图（Vlanif1）',status:'executed'}],
    rollback_sequence:[{index:1,command:'undo ip address 192.168.254.2 255.255.255.0',view_label:'接口视图（Vlanif1）'}],
    verification_commands:['display current-configuration | include 254']},'chat')`);
  assert(card.includes('命令序列（3 行'));
  assert(card.includes('接口视图（Vlanif1）'));
  assert(card.includes('自动补全'));
  assert(card.includes('生成回退审批单'));
  assert(card.includes('display current-configuration | include 254'));
  // 回答渲染：XSS 转义、有序列表、长回答折叠
  const rendered=run(`renderAssistantAnswer('结论：<script>alert(1)</'+'script>\\n1. 第一\\n2. 第二')`);
  assert(!rendered.includes('<script>'));
  assert(rendered.includes('&lt;script&gt;'));
  assert(rendered.includes('<ol>'));
  const long=run(`renderAssistantAnswer('结论：正常。\\n\\n'+'细节说明。'.repeat(220))`);
  assert(long.includes('answer-details'));
  assert(long.includes('展开详细说明'));
  console.log('v1.5 DOM smoke OK');
})().catch(err=>{console.error(err);process.exit(1);});
'''
        with tempfile.TemporaryDirectory() as tmp:
            script_path = Path(tmp) / "index-script.js"
            harness_path = Path(tmp) / "harness.js"
            script_path.write_text(script, encoding="utf-8", newline="\n")
            harness_path.write_text(textwrap.dedent(harness),
                                    encoding="utf-8", newline="\n")
            proc = subprocess.run(
                ["node", str(harness_path), str(script_path)],
                cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("v1.5 DOM smoke OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
