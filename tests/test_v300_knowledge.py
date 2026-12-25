"""v3.0.0 内置集群知识测试：seed 幂等、字段完整、检索可达。

覆盖：BUILTIN_CLUSTER_KNOWLEDGE 条目数与语义字段完整性（映射后
不超 kb_entries 字段上限、标签/命令不被截断）、seed_builtin_
knowledge 首次注入全 published 带 published_at、重复调用幂等
不重复不覆盖用户编辑/忽略、search_entries 能搜到 NVFP4 /
ib_write_bw / PFC 等关键条目且来源明示 builtin-v300。
运行：python -m unittest tests.test_v300_knowledge -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("NETOPS_DATA_DIR",
                      tempfile.mkdtemp(prefix="netops-v300-kb-"))

from app import cluster_knowledge, db, knowledge  # noqa: E402

REQUIRED_FIELDS = ("title", "category", "phenomenon", "root_cause",
                   "impact", "solution", "commands", "verification",
                   "tags", "device_type")


def clean_db():
    db.init_db()
    for table in ("kb_entries", "audit_logs", "platform_logs"):
        db.execute(f"DELETE FROM {table}")


class TestBuiltinEntries(unittest.TestCase):
    def test_entry_count_and_titles_unique(self):
        items = cluster_knowledge.BUILTIN_CLUSTER_KNOWLEDGE
        self.assertGreaterEqual(len(items), 8)
        self.assertLessEqual(len(items), 12)
        titles = [i["title"] for i in items]
        self.assertEqual(len(titles), len(set(titles)))

    def test_fields_complete(self):
        for item in cluster_knowledge.BUILTIN_CLUSTER_KNOWLEDGE:
            for field in REQUIRED_FIELDS:
                self.assertIn(field, item, f"{item.get('title')} 缺 {field}")
                self.assertTrue(item[field],
                                f"{item['title']} 字段 {field} 为空")
            self.assertIsInstance(item["commands"], list)
            self.assertIsInstance(item["tags"], list)

    def test_mapped_fields_within_limits_and_keep_tags_commands(self):
        for item in cluster_knowledge.BUILTIN_CLUSTER_KNOWLEDGE:
            fields = cluster_knowledge._entry_fields(item)
            # 标签拼进 feature、命令拼进 resolution，截断上限内不丢失
            self.assertIn("标签：", fields["feature"], item["title"])
            for tag in item["tags"]:
                self.assertIn(tag, fields["feature"], item["title"])
            for cmd in item["commands"]:
                self.assertIn(cmd, fields["resolution"], item["title"])
            # 快照声明落 evidence：社区实测、非官方 turnkey
            self.assertIn("社区实测快照", fields["evidence"])
            self.assertIn("非官方 turnkey", fields["evidence"])

    def test_no_behavior_script_wording(self):
        # 知识是事实与判据，不是配方流程：不得出现强制步骤式措辞
        for item in cluster_knowledge.BUILTIN_CLUSTER_KNOWLEDGE:
            text = item["solution"] + item["root_cause"]
            self.assertNotIn("第一步必须", text, item["title"])
            self.assertNotIn("必须按以下步骤", text, item["title"])


class TestSeedBuiltinKnowledge(unittest.TestCase):
    def setUp(self):
        clean_db()

    def test_seed_creates_published_entries(self):
        result = cluster_knowledge.seed_builtin_knowledge()
        total = len(cluster_knowledge.BUILTIN_CLUSTER_KNOWLEDGE)
        self.assertEqual(result, {"created": total, "skipped": 0,
                                  "total": total})
        rows = db.query("SELECT * FROM kb_entries WHERE source=?",
                        (cluster_knowledge.BUILTIN_SOURCE,))
        self.assertEqual(len(rows), total)
        for row in rows:
            self.assertEqual(row["status"], "published")
            self.assertTrue(row["published_at"])
            self.assertTrue(row["resolution"])  # publish 口径：处置必填
            self.assertTrue(row["signature"])

    def test_seed_idempotent(self):
        cluster_knowledge.seed_builtin_knowledge()
        again = cluster_knowledge.seed_builtin_knowledge()
        total = len(cluster_knowledge.BUILTIN_CLUSTER_KNOWLEDGE)
        self.assertEqual(again, {"created": 0, "skipped": total,
                                 "total": total})
        count = db.query_one(
            "SELECT COUNT(*) AS n FROM kb_entries WHERE source=?",
            (cluster_knowledge.BUILTIN_SOURCE,))["n"]
        self.assertEqual(count, total)

    def test_seed_does_not_overwrite_user_changes(self):
        cluster_knowledge.seed_builtin_knowledge()
        row = db.query_one(
            "SELECT * FROM kb_entries WHERE source=? ORDER BY id LIMIT 1",
            (cluster_knowledge.BUILTIN_SOURCE,))
        knowledge.ignore_entry(row["id"])
        db.execute("UPDATE kb_entries SET resolution='用户改过' WHERE id=?",
                   (row["id"],))
        cluster_knowledge.seed_builtin_knowledge()
        after = knowledge.get_entry(row["id"])
        self.assertEqual(after["status"], "ignored")
        self.assertEqual(after["resolution"], "用户改过")

    def test_search_finds_key_entries(self):
        cluster_knowledge.seed_builtin_knowledge()
        cases = {
            "NVFP4": ("NVFP4",),
            "ib_write_bw": ("ib_write_bw",),
            "PFC": ("PFC",),
            "NCCL_IB_HCA": ("NCCL",),
            "illegal instruction": ("illegal instruction",),
        }
        for query, needles in cases.items():
            hits = knowledge.search_entries(query, top_k=5)
            self.assertTrue(hits, f"搜 {query} 无结果")
            joined = "\n".join(h["content"] for h in hits)
            for needle in needles:
                self.assertIn(needle, joined, f"搜 {query} 未命中 {needle}")
            self.assertTrue(
                any(h["source"] == cluster_knowledge.BUILTIN_SOURCE
                    for h in hits),
                f"搜 {query} 结果来源未明示 builtin-v300")

    def test_search_top_hit_relevant(self):
        cluster_knowledge.seed_builtin_knowledge()
        hits = knowledge.search_entries("ib_write_bw 双路径带宽验证", top_k=3)
        self.assertTrue(hits)
        self.assertIn("ib_write_bw", hits[0]["title"])


if __name__ == "__main__":
    unittest.main()
