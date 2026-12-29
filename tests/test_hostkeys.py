"""单元测试：SSH 主机密钥固定（TOFU）。

运行：python -m unittest tests.test_hostkeys -v
"""
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR", tempfile.mkdtemp(prefix="netops-test-"))

import paramiko  # noqa: E402

from app.devices import hostkeys  # noqa: E402


class TestPinning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="netops-kh-")
        self._orig = hostkeys.known_hosts_path
        hostkeys.known_hosts_path = lambda: __import__("pathlib").Path(
            self.tmp) / "known_hosts"
        self.key1 = paramiko.RSAKey.generate(2048)
        self.key2 = paramiko.RSAKey.generate(2048)

    def tearDown(self):
        hostkeys.known_hosts_path = self._orig

    def test_first_seen_pins_then_same_key_ok(self):
        fp, first = hostkeys.ensure_pinned(
            "10.0.0.1", 22, fetch=lambda h, p, t: self.key1)
        self.assertTrue(first)
        self.assertTrue(fp.startswith("SHA256:"))
        fp2, first2 = hostkeys.ensure_pinned(
            "10.0.0.1", 22, fetch=lambda h, p, t: self.key1)
        self.assertFalse(first2)
        self.assertEqual(fp, fp2)

    def test_changed_key_rejected_with_fingerprints(self):
        hostkeys.ensure_pinned("10.0.0.1", 22, fetch=lambda h, p, t: self.key1)
        with self.assertRaises(hostkeys.HostKeyChangedError) as cm:
            hostkeys.ensure_pinned("10.0.0.1", 22,
                                   fetch=lambda h, p, t: self.key2)
        self.assertEqual(cm.exception.old_fp, hostkeys.fingerprint(self.key1))
        self.assertEqual(cm.exception.new_fp, hostkeys.fingerprint(self.key2))
        self.assertIn("未发送账号密码", str(cm.exception))

    def test_nonstandard_port_entry_name(self):
        hostkeys.ensure_pinned("10.0.0.2", 2222, fetch=lambda h, p, t: self.key1)
        text = hostkeys.known_hosts_path().read_text(encoding="utf-8")
        self.assertIn("[10.0.0.2]:2222", text)
        # 同 IP 的 22 端口是另一条记录，不应被误判为已固定
        _, first = hostkeys.ensure_pinned(
            "10.0.0.2", 22, fetch=lambda h, p, t: self.key2)
        self.assertTrue(first)


class _Server(paramiko.ServerInterface):
    pass


class TestFetchAgainstRealServer(unittest.TestCase):
    """起一个真实 paramiko SSH 服务端，验证取密钥路径（无认证）。"""

    def test_fetch_host_key(self):
        host_key = paramiko.RSAKey.generate(2048)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            t = paramiko.Transport(conn)
            t.add_server_key(host_key)
            try:
                t.start_server(server=_Server())
            except Exception:
                pass
            t.close()
            srv.close()

        threading.Thread(target=serve, daemon=True).start()
        got = hostkeys.fetch_host_key("127.0.0.1", port, timeout=10)
        self.assertEqual(hostkeys.fingerprint(got),
                         hostkeys.fingerprint(host_key))


if __name__ == "__main__":
    unittest.main()
