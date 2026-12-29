"""v2.5.1 测试：一键更新全自动（保存配置→自动备份→更新）+ 进度条。

真机原案：用户点自动更新被「本地有未提交改动，已中止更新」误拦，
几十个源码文件被判改动（Windows 行尾假改动），且只给「请先提交
或备份」的死路。修复口径：行尾/模式差异自动规范化放行；实质改动
点一次更新自动备份到 data/update-backup-<时间戳>/ 后继续；页面
分步进度条（保存配置/备份/拉取/装依赖/重启/自检/完成）可见，
失败停步标红并明示原因与备份位置。
运行：python -m unittest tests.test_v251_update_dirty -v
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v251-"))

from app import db, updater  # noqa: E402

ROOT = Path(__file__).parent.parent
HTML = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RepoBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init_db()

    def git(self, cwd, *args):
        return subprocess.run(
            ["git", "-c", "core.quotepath=false", "-C", str(cwd), *args],
            check=True, capture_output=True, text=True, encoding="utf-8", errors="replace")

    def make_repos(self, tmp):
        remote = Path(tmp) / "remote.git"
        work = Path(tmp) / "work"
        subprocess.run(["git", "init", "--bare", "-q", str(remote)],
                       check=True)
        subprocess.run(["git", "clone", "-q", str(remote), str(work)],
                       check=True, capture_output=True)
        self.git(work, "config", "user.email", "t@t.t")
        self.git(work, "config", "user.name", "t")
        self.git(work, "config", "core.autocrlf", "false")
        (work / "app").mkdir()
        (work / "app" / "__init__.py").write_text(
            '__version__ = "2.5.0"\n', encoding="utf-8", newline="\n")
        (work / "CHANGELOG.md").write_text(
            "# 更新日志\n\n## [2.5.0] - 2026-12-22\n\n旧版。\n",
            encoding="utf-8", newline="\n")
        (work / "code.py").write_text("line1\nline2\n", encoding="utf-8", newline="\n")
        (work / "gone.py").write_text("to delete\n", encoding="utf-8", newline="\n")
        (work / "run.sh").write_text("echo hi\n", encoding="utf-8", newline="\n")
        self.git(work, "add", "-A")
        self.git(work, "commit", "-qm", "v2.5.0")
        branch = self.git(work, "branch", "--show-current").stdout.strip()
        self.git(work, "push", "-q", "origin", branch)
        return remote, work, branch

    def push_upstream(self, tmp, remote, branch, files):
        other = Path(tmp) / "other"
        if not other.exists():
            subprocess.run(["git", "clone", "-q", str(remote), str(other)],
                           check=True, capture_output=True)
            self.git(other, "config", "user.email", "t@t.t")
            self.git(other, "config", "user.name", "t")
            self.git(other, "config", "core.autocrlf", "false")
        for rel, content in files.items():
            path = other / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
        self.git(other, "add", "-A")
        self.git(other, "commit", "-qm", "upstream")
        self.git(other, "push", "-q", "origin", branch)


class TestClassifyAndAutoUpdate(RepoBase):
    def test_crlf_and_mode_only_pass_and_normalize(self):
        """CRLF 假改动+模式差异：判定 eol_only，更新放行并规范化。"""
        with tempfile.TemporaryDirectory() as tmp:
            _remote, work, _branch = self.make_repos(tmp)
            (work / "code.py").write_bytes(b"line1\r\nline2\r\n")
            (work / "CHANGELOG.md").write_bytes(
                (work / "CHANGELOG.md").read_bytes().replace(b"\n", b"\r\n"))
            os.chmod(work / "run.sh", 0o755)
            dirty = updater.classify_dirty(work)
            self.assertEqual(dirty["real"], [])
            self.assertIn("code.py", dirty["eol_only"])
            self.assertIn("CHANGELOG.md", dirty["eol_only"])
            self.assertIn("run.sh", dirty["eol_only"])
            spawned = []
            result = updater.start_update(
                "admin", root=work,
                _spawn=lambda cmd, root: spawned.append(cmd),
                _exit=lambda: None)
            self.assertTrue(result["ok"])
            self.assertEqual(result["backup_dir"], "")
            self.assertIn("self_update.py", spawned[0][1])
            self.assertEqual((work / "code.py").read_bytes(),
                             b"line1\nline2\n")
            steps = {s["key"]: s["status"] for s in result["state"]["steps"]}
            self.assertEqual(steps["save_config"], "done")
            self.assertEqual(steps["backup"], "running")
            self.assertGreater(result["state"]["percent"], 0)

    def test_real_changes_auto_backup_then_update(self):
        """实质改动：点一次自动备份（补丁+副本+说明）后还原并更新。"""
        with tempfile.TemporaryDirectory() as tmp:
            remote, work, branch = self.make_repos(tmp)
            self.push_upstream(tmp, remote, branch,
                               {"newfile.txt": "upstream version\n"})
            self.git(work, "fetch", "-q", "origin")
            (work / "code.py").write_text("line1\n本地改动\n",
                                          encoding="utf-8", newline="\n")
            (work / "gone.py").unlink()
            (work / "newfile.txt").write_text("本地未跟踪版本\n",
                                              encoding="utf-8", newline="\n")
            (work / "notes.txt").write_text("与新版无关\n", encoding="utf-8", newline="\n")
            dirty = updater.classify_dirty(work)
            self.assertIn("code.py", dirty["real"])
            self.assertIn("gone.py", dirty["real"])
            self.assertIn("newfile.txt", dirty["real"])
            self.assertIn("notes.txt", dirty["untracked_ok"])
            spawned = []
            result = updater.start_update(
                "admin", root=work,
                _spawn=lambda cmd, root: spawned.append(cmd),
                _exit=lambda: None)
            self.assertTrue(result["ok"])
            backup = Path(result["backup_dir"])
            self.assertTrue(backup.is_dir())
            self.assertIn("update-backup-", backup.name)
            patch = (backup / "local-changes.patch").read_text(
                encoding="utf-8", errors="replace")
            self.assertIn("本地改动", patch)
            self.assertEqual(
                (backup / "files" / "code.py").read_text(encoding="utf-8"),
                "line1\n本地改动\n")
            self.assertEqual(
                (backup / "files" / "newfile.txt").read_text(
                    encoding="utf-8"),
                "本地未跟踪版本\n")
            self.assertTrue((backup / "恢复说明.txt").is_file())
            manifest = json.loads(
                (backup / "manifest.json").read_text(encoding="utf-8"))
            self.assertIn("gone.py", manifest["deleted_files"])
            # 工作区已还原、冲突未跟踪文件已移除、无关文件保留
            self.assertEqual((work / "code.py").read_text(encoding="utf-8"),
                             "line1\nline2\n")
            self.assertTrue((work / "gone.py").is_file())
            self.assertFalse((work / "newfile.txt").exists())
            self.assertTrue((work / "notes.txt").is_file())
            self.assertIn(str(backup), result["message"])
            # 备份可恢复：副本复制回即还原本地改动
            restored = (backup / "files" / "code.py").read_text(
                encoding="utf-8")
            self.assertIn("本地改动", restored)

    def test_no_click_no_change(self):
        """不点更新（取消）时本地文件保持原样，判定本身不动工作区。"""
        with tempfile.TemporaryDirectory() as tmp:
            _remote, work, _branch = self.make_repos(tmp)
            (work / "code.py").write_text("本地改动\n", encoding="utf-8", newline="\n")
            updater.classify_dirty(work)
            self.assertEqual((work / "code.py").read_text(encoding="utf-8"),
                             "本地改动\n")
            self.assertFalse(list((work / "data").glob("update-backup-*"))
                             if (work / "data").exists() else False)

    def test_check_update_reports_classification(self):
        with tempfile.TemporaryDirectory() as tmp:
            remote, work, branch = self.make_repos(tmp)
            self.push_upstream(tmp, remote, branch,
                               {"code.py": "line1\nline2\nline3\n"})
            (work / "code.py").write_bytes(b"line1\r\nline2\r\n")
            result = updater.check_update(root=work)
            self.assertTrue(result["has_update"])
            self.assertEqual(result["dirty_files"], [])
            self.assertIn("code.py", result["eol_files"])
            self.assertFalse(result["need_backup_confirm"])


class TestUpgradeScript(RepoBase):
    def test_pull_reset_fallback_for_crlf_dirty(self):
        """pull 被残留行尾差异拒绝时，授权下 reset 对齐上游。"""
        upgrade = load_script("upgrade")
        with tempfile.TemporaryDirectory() as tmp:
            remote, work, branch = self.make_repos(tmp)
            self.push_upstream(tmp, remote, branch,
                               {"code.py": "line1\nline2\nline3\n"})
            self.git(work, "fetch", "-q", "origin")
            (work / "code.py").write_bytes(b"line1\r\nline2\r\n")
            dirty = upgrade.classify_dirty(work)
            self.assertEqual(dirty["real"], [])
            self.assertIn("code.py", dirty["eol_only"])
            ok, _out = upgrade.pull_or_reset(work, allow_reset=False)
            self.assertFalse(ok)  # pull 被本地差异拒绝
            ok, out = upgrade.pull_or_reset(work, allow_reset=True)
            self.assertTrue(ok, out)
            self.assertEqual((work / "code.py").read_text(encoding="utf-8"),
                             "line1\nline2\nline3\n")

    def test_gitattributes_policy(self):
        text = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        for rule in ("*.py text eol=lf", "*.md text eol=lf",
                     "*.html text eol=lf", "*.bat text eol=crlf"):
            self.assertIn(rule, text)


class TestProgressBar(unittest.TestCase):
    def test_steps_and_percent(self):
        self_update = load_script("self_update")
        steps = self_update.fresh_steps()
        self.assertEqual([s["label"] for s in steps],
                         ["保存配置", "备份", "拉取新版", "补装依赖",
                          "重启服务", "健康自检", "完成"])
        self.assertEqual(self_update.steps_percent(steps), 0)
        self_update.set_step(steps, "save_config", "done")
        self_update.set_step(steps, "backup", "running")
        self.assertGreater(self_update.steps_percent(steps), 0)
        self.assertLess(self_update.steps_percent(steps), 100)

    def test_write_state_preserves_backup_dir_and_failure(self):
        self_update = load_script("self_update")
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("NETOPS_DATA_DIR")
            os.environ["NETOPS_DATA_DIR"] = tmp
            try:
                Path(tmp, "update-state.json").write_text(json.dumps(
                    {"backup_dir": "data/update-backup-20261222-102100",
                     "from_version": "2.5.0"}), encoding="utf-8", newline="\n")
                steps = self_update.fresh_steps()
                self_update.set_step(steps, "save_config", "done")
                self_update.set_step(steps, "backup", "done")
                self_update.set_step(steps, "pull", "failed")
                self_update.write_state(
                    "rolled_back", steps,
                    "更新未成功，已回滚；本地改动备份在 "
                    "data/update-backup-20261222-102100。")
                state = json.loads(Path(tmp, "update-state.json")
                                   .read_text(encoding="utf-8"))
                self.assertEqual(state["backup_dir"],
                                 "data/update-backup-20261222-102100")
                self.assertEqual(state["status"], "rolled_back")
                failed = [s for s in state["steps"]
                          if s["status"] == "failed"]
                self.assertEqual([s["key"] for s in failed], ["pull"])
                self.assertGreater(state["percent"], 0)
                self.assertLess(state["percent"], 100)
            finally:
                if old is None:
                    os.environ.pop("NETOPS_DATA_DIR", None)
                else:
                    os.environ["NETOPS_DATA_DIR"] = old

    def test_progress_dom_smoke(self):
        """Node 实跑进度条渲染：进行中动画、失败标红、完成 100%。"""
        begin = HTML.index("/* UPDATE-PROGRESS-BEGIN */")
        end = HTML.index("/* UPDATE-PROGRESS-END */")
        snippet = HTML[begin:end]
        script = (
            "const esc = s => String(s).replace(/&/g,'&amp;')"
            ".replace(/</g,'&lt;');\n" + snippet + """
const labels = ['保存配置','备份','拉取新版','补装依赖','重启服务','健康自检','完成'];
const mk = statuses => ({status:'running', percent: undefined,
  steps: labels.map((label,i)=>({key:'k'+i,label,status:statuses[i]}))});
const running = updateProgressHtml(mk(
  ['done','done','running','pending','pending','pending','pending']));
if (!running.includes('update-spinner')) throw new Error('无进行中动画');
if (!running.includes('2/7 步')) throw new Error('无步骤计数: '+running);
if (!/width:\\d+%/.test(running)) throw new Error('无进度条宽度');
const failed = updateProgressHtml({...mk(
  ['done','done','failed','pending','pending','pending','pending']),
  status:'rolled_back'});
if (!failed.includes('update-progress-fill failed'))
  throw new Error('失败未标红');
if (!failed.includes('update-step failed')) throw new Error('失败步未标红');
const done = updateProgressHtml({...mk(labels.map(()=>'done')),
  status:'done'});
if (!done.includes('width:100%')) throw new Error('完成非100%');
if (!done.includes('7/7 步')) throw new Error('完成计数不对');
console.log('progress-smoke-ok');
""")
        result = subprocess.run(["node", "-e", script],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("progress-smoke-ok", result.stdout)

    def test_frontend_auto_flow_text(self):
        self.assertIn("点确定后全自动完成", HTML)
        self.assertIn("自动备份到 data/update-backup-时间戳/", HTML)
        self.assertIn("updateProgressHtml", HTML)
        self.assertNotIn("请先提交/备份", HTML)
        self.assertNotIn("need_backup_confirm", HTML)


if __name__ == "__main__":
    unittest.main()
