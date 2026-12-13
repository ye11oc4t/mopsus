import sqlite3
import unittest
from xml.sax.saxutils import escape

from cti import collect_feed, initialize, query, record_review


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        initialize(self.db)

    def collect(self, title, extra=""):
        xml = f"""<rss><channel><item><guid>stable</guid><title>{escape(title)}</title>
            <link>https://example.org/report</link></item>{extra}</channel></rss>"""
        return collect_feed(self.db, "aws-security", lambda url: xml.encode())

    def test_retries_corrections_and_catalog_references(self):
        self.assertEqual(self.collect("First")["new"], 1)
        self.assertEqual(self.collect("First")["revised"], 0)
        self.assertEqual(self.collect("Corrected")["revised"], 1)
        self.assertEqual(self.collect("First")["revised"], 1)
        refs = {"https://example.org/report": {"MOPSUS-2026-0016"}}
        status, data = query(self.db, "/candidates", {}, refs)
        self.assertEqual(status, 200)
        item, = data["items"]
        self.assertEqual(item["version"], 3)
        self.assertEqual(item["catalog_refs"], ["MOPSUS-2026-0016"])
        _, data = query(self.db, item["history"], {}, refs)
        self.assertEqual([r["title"] for r in data["revisions"]], ["First", "Corrected", "First"])

    def test_failed_feed_rolls_back(self):
        self.collect("First")
        invalid = "<item><title>Invalid</title><link>https://example.org/b</link><pubDate>bad</pubDate></item>"
        with self.assertRaises(ValueError):
            self.collect("Uncommitted update", invalid)
        self.assertEqual(self.db.execute("SELECT count(*) FROM revisions").fetchone()[0], 1)

    def test_review_correction_and_rereview(self):
        self.collect("Original")
        self.assertEqual(len(query(self.db, "/candidates", {"state": ["pending"]}, {})[1]["items"]), 1)
        case = "MOPSUS-2026-0016"
        index = {"https://example.org/report": {case}}
        for _ in range(2):
            record_review(self.db, 1, 1, "linked", case, "Primary disclosure", index)
        self.collect("Updated")
        with self.assertRaisesRegex(ValueError, "version 2"):
            record_review(self.db, 1, 1, "dismissed", None, "Stale review", index)
        item, = query(self.db, "/candidates", {"state": ["changed"]}, index)[1]["items"]
        self.assertEqual((item["reviewed_case"], item["reviewed_version"]), (case, 1))
        record_review(self.db, 1, 2, "proposed", None, "Separate disclosure", index)
        self.assertEqual(query(self.db, "/health", {}, index)[1]["by_state"], {"proposed": 1})
        history = query(self.db, item["history"], {}, index)[1]
        self.assertEqual(history["revisions"][1]["changes"], {"title": {"before": "Original", "after": "Updated"}})
        self.assertEqual([r["decision"] for r in history["reviews"]], ["linked", "proposed"])

    def test_invalid_review_preserves_queue(self):
        self.collect("Original")
        for decision, case in [("linked", "MISSING"), ("proposed", "MISSING")]:
            with self.assertRaises(ValueError):
                record_review(self.db, 1, 1, decision, case, "Test", {})
        self.assertEqual(query(self.db, "/health", {}, {})[1]["by_state"], {"pending": 1})
        self.assertEqual(query(self.db, "/candidates", {"state": ["other"]}, {})[0], 400)


if __name__ == "__main__":
    unittest.main()
