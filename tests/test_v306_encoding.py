"""v3.0.6 回归：中文 Windows 编码四反馈。

1. snmp.py MIB UTF-8：pysnmp DirMibSource 无 encoding 读含 © 的
   MIB 源文件，GBK 默认编码下 UnicodeDecodeError，SNMP 全挂。
2. updater.py git UTF-8：_git text=True 无 encoding，git 输出
   UTF-8 中文路径/提交信息在 GBK 下解码报错，「检查更新」必挂。
3. cluster_ops.py elapsed=0：瞬时返回时吞吐守卫成 0，物理上限
   判定被绕过，虚报 usage 判通过。
4. test_v251 LF 写入：write_text 无 newline="\n"，Windows 上
   \\n 变 \\r\\n，3 个用例必失败（同类全仓 write_text 已补）。
"""
import ast
import inspect
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v306-"))

from app import cluster_ops, snmp, updater  # noqa: E402
from tests.test_v301_cluster_ops import chat_body, run_service  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestMibUtf8(unittest.TestCase):
    def test_mib_source_reads_utf8_under_gbk_default(self):
        snmp._ensure_mib_utf8()
        from pysnmp.smi import builder
        with tempfile.TemporaryDirectory() as tmp:
            mib = pathlib.Path(tmp) / "TEST-MIB.py"
            mib.write_bytes("# © 中文注释\nX = 1\n".encode("utf-8"))
            src = builder.DirMibSource(tmp).init()
            # 模拟中文 Windows：无 encoding 的 open 按 GBK 解码必炸
            real_open = open

            def gbk_open(file, mode="r", *a, **kw):
                if "b" not in mode and "encoding" not in kw:
                    kw["encoding"] = "gbk"
                return real_open(file, mode, *a, **kw)

            with mock.patch("builtins.open", gbk_open):
                data, ext = src._get_data("TEST-MIB.py", "r")
            self.assertIn("©", data)
            self.assertIn("中文注释", data)
            self.assertEqual(ext, ".py")

    def test_patch_idempotent(self):
        snmp._ensure_mib_utf8()
        snmp._ensure_mib_utf8()
        self.assertTrue(snmp._mib_utf8_patched)


class TestGitUtf8(unittest.TestCase):
    def test_git_run_explicit_utf8(self):
        with mock.patch.object(updater.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            updater._git(ROOT, "status", "--porcelain")
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs.get("encoding"), "utf-8")
        self.assertEqual(kwargs.get("errors"), "replace")

    def test_git_chinese_path_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "中文文件.txt").write_text(
                "内容\n", encoding="utf-8", newline="\n")
            proc = updater._git(root, "status", "--porcelain")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("中文文件.txt", proc.stdout)


class TestBenchmarkElapsedZero(unittest.TestCase):
    def test_elapsed_zero_fake_usage_rejected(self):
        with mock.patch.object(cluster_ops.time, "monotonic",
                               return_value=1000.0):
            result = run_service(
                [chat_body(), chat_body(
                    reply="网络运维说明：先确认链路与接口状态，再核对"
                          "路由与策略，变更前备份配置并走审批。",
                    finish="length", tokens=64)],
                cluster_ops.service_benchmark, concurrency=1)
        self.assertFalse(result["ok"], result)
        self.assertIsNone(result["aggregate_tok_s"])
        self.assertIsNone(result["single_stream_tok_s"])
        self.assertIn("耗时为 0", result["detail"])


class TestLfWritesAndEncodingScan(unittest.TestCase):
    def test_write_text_lf_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "x.py"
            path.write_text("line1\nline2\n", encoding="utf-8",
                            newline="\n")
            self.assertEqual(path.read_bytes(), b"line1\nline2\n")

    def test_no_text_subprocess_without_encoding(self):
        offenders = []
        for base in ("app", "scripts", "tests"):
            for path in sorted((ROOT / base).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    kws = {k.arg for k in node.keywords}
                    name = getattr(node.func, "attr", "")
                    if (name in ("run", "Popen", "check_output")
                            and ("text" in kws
                                 or "universal_newlines" in kws)
                            and "encoding" not in kws):
                        offenders.append(f"{path.name}:{node.lineno}")
                    if name == "write_text" and "newline" not in kws:
                        offenders.append(
                            f"{path.name}:{node.lineno} write_text")
                    if name in ("read_text", "write_text") \
                            and "encoding" not in kws:
                        offenders.append(
                            f"{path.name}:{node.lineno} {name}")
        self.assertEqual(offenders, [])

    def test_start_bat_pythonutf8(self):
        text = (ROOT / "start.bat").read_text(encoding="utf-8")
        self.assertIn("PYTHONUTF8=1", text)


if __name__ == "__main__":
    unittest.main()
