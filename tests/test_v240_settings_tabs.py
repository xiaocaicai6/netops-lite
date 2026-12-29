"""v2.4.0 系统设置分栏 + 移除口号副标题。

设置页改为左侧分栏导航 + 右侧单区内容（窄屏顶部页签横向滚动）：
一次只显示一个功能区、当前分栏高亮、分栏记忆、未保存改动圆点与
保存条、切换分栏/离开再回来不丢输入。侧边栏口号副标题
「单机版 · 只读优先 · 下发需确认」直接移除、不留占位。
运行：python -m unittest tests.test_v240_settings_tabs -v
"""
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
SECTIONS = ["llm", "agent", "alerts", "backup", "health",
            "system", "users", "about"]
LABELS = ["大模型", "Agent 自适应", "告警通知", "备份快照",
          "健康自检", "系统参数", "用户与安全", "关于"]


class TestSettingsTabsStatic(unittest.TestCase):
    def test_nav_and_panels_one_to_one(self):
        nav = re.findall(r'data-settings-section="(\w+)"', HTML)
        panels = re.findall(r'data-settings-panel="(\w+)"', HTML)
        self.assertEqual(nav, SECTIONS)
        self.assertEqual(panels, SECTIONS)
        for key, label in zip(SECTIONS, LABELS):
            self.assertIn(f"onclick=\"selectSettingsSection('{key}')\">"
                          f"{label}</button>", HTML)
        self.assertIn('class="settings-layout"', HTML)
        self.assertIn('role="tablist"', HTML)

    def test_single_panel_display_and_narrow_tabs_css(self):
        # 一次只显示一个功能区
        self.assertIn(".settings-panel { display: none; }", HTML)
        self.assertIn(".settings-panel.active { display: block; }", HTML)
        self.assertIn(".settings-nav-item.active", HTML)      # 当前高亮
        self.assertIn(".settings-nav-item.has-dirty::after", HTML)
        # 窄屏退化为顶部页签横向滚动
        media = HTML[HTML.index("@media (max-width: 860px)"):]
        media = media[:media.index(".settings-sub")]
        self.assertIn(".settings-layout { grid-template-columns:"
                      " minmax(0, 1fr); }", media)
        self.assertIn("flex-direction: row; overflow-x: auto", media)
        self.assertIn(".settings-nav-item { flex: 0 0 auto; }", media)

    def test_savebar_and_memory_hooks(self):
        self.assertIn('id="settings-savebar" hidden', HTML)
        self.assertIn('id="settings-dirty-hint"', HTML)
        self.assertIn("netops_settings_section", HTML)       # 分栏记忆
        self.assertIn("function selectSettingsSection(key)", HTML)
        self.assertIn("function initSettingsSection()", HTML)
        self.assertIn("captureDirtySettingsFields()", HTML)  # 不丢输入
        self.assertIn("restoreDirtySettingsFields(dirtySnapshot)", HTML)
        self.assertIn("clearSettingsDirty(SETTINGS_SAVE_SECTIONS)", HTML)

    def test_slogan_subtitle_removed_no_placeholder(self):
        self.assertNotIn("单机版 · 只读优先 · 下发需确认", HTML)
        self.assertNotIn("<small>", HTML)
        self.assertIn('<span>天枢智能运维</span></div>', HTML)
        self.assertNotIn(".sidebar .logo small", HTML)

    def test_version_current(self):
        import app
        self.assertEqual(app.__version__, "3.0.6")
        self.assertIn('id="about-version">v3.0.6<', HTML)


@unittest.skipUnless(shutil.which("node"), "需要 Node.js 做前端 DOM 冒烟")
class TestSettingsTabsDomSmoke(unittest.TestCase):
    def test_switch_memory_dirty_and_preserve(self):
        m = re.search(r"/\* SETTINGS-TABS-BEGIN \*/(.*?)/\* SETTINGS-TABS-END \*/",
                      HTML, flags=re.S)
        self.assertIsNotNone(m)
        harness = r'''
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const segment = fs.readFileSync(process.argv[2], 'utf8');

class El {
  constructor(dataset = {}) {
    this.dataset = dataset; this.value = ''; this.checked = false;
    this.type = 'text'; this.id = ''; this.name = ''; this.hidden = false;
    this.textContent = ''; this.attrs = {}; this.listeners = {};
    this.fields = []; this.panel = null;
    const classes = new Set();
    this.classList = {
      toggle: (x, force) => { force ? classes.add(x) : classes.delete(x); },
      contains: x => classes.has(x),
    };
  }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  querySelectorAll() { return this.fields; }
  closest() { return this.panel; }
}
const KEYS = ['llm','agent','alerts','backup','health','system','users','about'];
const nav = KEYS.map(k => new El({settingsSection: k}));
const panels = KEYS.map(k => new El({settingsPanel: k}));
const byId = {};
['settings-savebar', 'settings-dirty-hint', 'view-settings',
 'set-cpu_warn'].forEach(id => { byId[id] = new El(); byId[id].id = id; });
const cpu = byId['set-cpu_warn'];
cpu.value = '80'; cpu.panel = panels[2];       // alerts 分栏字段
panels[2].fields = [cpu];
const storage = new Map([['netops_settings_section', 'alerts']]);
const sandbox = {
  console, editingChannelId: 7,
  $: id => byId[id] || null,
  document: {
    querySelectorAll: sel => sel === '.settings-nav-item' ? nav
      : sel === '.settings-panel' ? panels : [],
    querySelector: () => null,
  },
  window: {localStorage: {
    getItem: k => storage.has(k) ? storage.get(k) : null,
    setItem: (k, v) => storage.set(k, String(v)),
  }},
};
vm.createContext(sandbox);
vm.runInContext(segment, sandbox);
const run = code => vm.runInContext(code, sandbox);
const activePanels = () => panels.filter(p => p.classList.contains('active'))
  .map(p => p.dataset.settingsPanel);
const activeNav = () => nav.filter(n => n.classList.contains('active'))
  .map(n => n.dataset.settingsSection);

// 初始化恢复上次分栏（alerts），且只显示一个区、导航高亮同步
run('initSettingsSection()');
assert.deepStrictEqual(activePanels(), ['alerts']);
assert.deepStrictEqual(activeNav(), ['alerts']);
assert.strictEqual(nav[2].attrs['aria-selected'], 'true');
assert.strictEqual(nav[0].attrs['aria-selected'], 'false');
// alerts 属保存分栏：保存条显示
assert.strictEqual(byId['settings-savebar'].hidden, false);

// 切换分栏：单区显示 + 记忆写入；llm 无未保存时保存条隐藏
run("selectSettingsSection('llm')");
assert.deepStrictEqual(activePanels(), ['llm']);
assert.strictEqual(storage.get('netops_settings_section'), 'llm');
assert.strictEqual(byId['settings-savebar'].hidden, true);
// 非法分栏回退 llm
run("selectSettingsSection('nope')");
assert.deepStrictEqual(activePanels(), ['llm']);

// 编辑 alerts 字段 → dirty 圆点 + 保存条 + 提示，切走再切回输入保留
run("selectSettingsSection('alerts')");
cpu.value = '90';
byId['view-settings'].listeners.input.forEach(fn => fn({target: cpu}));
assert(nav[2].classList.contains('has-dirty'));
assert(byId['settings-dirty-hint'].textContent.includes('告警通知'));
run("selectSettingsSection('about')");
assert.strictEqual(cpu.value, '90');                    // DOM 保留不丢
assert.strictEqual(byId['settings-savebar'].hidden, false);  // 有 dirty 仍可保存
run("selectSettingsSection('alerts')");
assert.strictEqual(cpu.value, '90');

// loadSettings 回填保护：快照后模拟回填覆盖，恢复后仍是未保存值
const snap = run('captureDirtySettingsFields()');
sandbox.__snap = snap; cpu.value = '80';   // 模拟 loadSettings 回填覆盖
run('restoreDirtySettingsFields(__snap)');
assert.strictEqual(cpu.value, '90');
assert(nav[2].classList.contains('has-dirty'));

// 操作类输入不标 dirty（搜索框）
const search = new El(); search.id = 'llm-model-search';
search.panel = panels[0];
byId['view-settings'].listeners.input.forEach(fn => fn({target: search}));
assert(!nav[0].classList.contains('has-dirty'));

// 保存后清 dirty：圆点与提示消失
run("clearSettingsDirty(SETTINGS_SAVE_SECTIONS)");
assert(!nav[2].classList.contains('has-dirty'));
assert.strictEqual(byId['settings-dirty-hint'].textContent, '');

console.log('settings tabs DOM smoke OK');
'''
        with tempfile.TemporaryDirectory() as tmp:
            seg_path = Path(tmp) / "segment.js"
            harness_path = Path(tmp) / "harness.js"
            seg_path.write_text(m.group(1), encoding="utf-8", newline="\n")
            harness_path.write_text(textwrap.dedent(harness),
                                    encoding="utf-8", newline="\n")
            proc = subprocess.run(
                ["node", str(harness_path), str(seg_path)],
                cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("settings tabs DOM smoke OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
