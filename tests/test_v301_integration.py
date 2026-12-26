"""v3.0.1 整合回归：版本号一致、curl 写请求补漏、exit_code=None 不报 ok。"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v301-int-"))

import app  # noqa: E402
from app import cluster_ops, host_transport  # noqa: E402
from app.host_transport import classify_host_command  # noqa: E402


class TestVersion(unittest.TestCase):
    def test_version_301(self):
        self.assertEqual(app.__version__, "3.0.3")
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "CHANGELOG.md"),
                  encoding="utf-8") as f:
            self.assertIn("## [3.0.1]", f.read())
        with open(os.path.join(root, "app", "static", "index.html"),
                  encoding="utf-8") as f:
            self.assertIn('id="about-version">v3.0.3<', f.read())


class TestCurlWriteForms(unittest.TestCase):
    def test_body_and_post_forms_are_change(self):
        for cmd in ("curl --body-data x http://a",
                    "curl --body-file /tmp/x http://a",
                    "curl --post-data x http://a",
                    "wget --body-data x http://a"):
            self.assertEqual(classify_host_command(cmd)["classification"],
                             "change", cmd)


class TestExitCodeNoneNotOk(unittest.TestCase):
    def test_service_logs_exit_none_not_ok(self):
        cluster = {"id": 1, "service": {"container": "inference"},
                   "members": [{"id": 1, "name": "n1", "role": "head"}]}
        with mock.patch.object(cluster_ops.targets, "get_cluster",
                               return_value=cluster), \
                mock.patch.object(cluster_ops.targets, "get_host_row",
                                  return_value={"id": 1}), \
                mock.patch.object(cluster_ops.targets, "host_password",
                                  return_value=""), \
                mock.patch.object(
                    cluster_ops, "run_host_command",
                    return_value={"exit_code": None, "timeout": False,
                                  "output": "partial"}):
            result = cluster_ops.service_logs(1)
        self.assertFalse(result["ok"])

    def test_profile_collect_exit_none_is_error(self):
        class FakeTransport:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def run(self, command, timeout=30):
                return {"exit_code": None, "timeout": True, "output": ""}

        with mock.patch.object(host_transport, "make_host_transport",
                               return_value=FakeTransport()):
            profile = host_transport.collect_host_profile({"id": 1})
        self.assertIn("collect_errors", profile)
        self.assertTrue(profile["collect_errors"])


if __name__ == "__main__":
    unittest.main()
