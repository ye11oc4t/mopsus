import sqlite3
import unittest
from xml.sax.saxutils import escape

from cti import collect_feed, initialize, query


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


if __name__ == "__main__":
    unittest.main()
