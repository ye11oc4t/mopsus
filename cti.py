"""Collect public security feed metadata and serve a local editorial queue."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import sys
from urllib.parse import parse_qs, urlsplit, urldefrag
from urllib.request import Request, urlopen

from defusedxml.ElementTree import fromstring

ROOT = Path(__file__).resolve().parent
FEEDS = {
    "google-threat-intelligence": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/",
    "aws-security": "https://aws.amazon.com/blogs/security/feed/",
}
MAX_BYTES = 4 * 1024 * 1024


class PlainText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def entries(xml):
    channel = fromstring(xml, forbid_dtd=True).find("channel")
    if channel is None:
        raise ValueError("Expected an RSS channel")
    for item in channel.findall("item"):
        title = (item.findtext("title") or "").strip()
        link = urldefrag((item.findtext("link") or "").strip()).url
        if not title or urlsplit(link).scheme not in ("https", "http") or not urlsplit(link).hostname:
            continue
        guid = (item.findtext("guid") or "").strip() or link
        summary = PlainText()
        summary.feed(item.findtext("description") or "")
        summary.close()
        date = (item.findtext("pubDate") or "").strip()
        published = parsedate_to_datetime(date).astimezone(timezone.utc).isoformat() if date else None
        yield guid, dict(title=title, url=link, published=published,
                         excerpt=" ".join(" ".join(summary.parts).split())[:450])


def initialize(db):
    db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY, source TEXT NOT NULL, guid TEXT NOT NULL,
            UNIQUE(source, guid)
        );
        CREATE TABLE IF NOT EXISTS revisions (
            report_id INTEGER NOT NULL REFERENCES reports(id), version INTEGER NOT NULL,
            observed TEXT NOT NULL, metadata TEXT NOT NULL, PRIMARY KEY(report_id, version)
        );
        CREATE TABLE IF NOT EXISTS polls (
            source TEXT PRIMARY KEY, last_success TEXT NOT NULL
        );
    """)


def collect_feed(db, name, fetch):
    # Serialize collection so overlapping runs cannot commit an older feed last.
    with db:
        db.execute("BEGIN IMMEDIATE")
        observed = datetime.now(timezone.utc).isoformat()
        new = revised = 0
        for guid, data in entries(fetch(FEEDS[name])):
            payload = json.dumps(data, ensure_ascii=False, sort_keys=True)
            db.execute("INSERT OR IGNORE INTO reports(source, guid) VALUES (?, ?)", (name, guid))
            report_id, = db.execute("SELECT id FROM reports WHERE source=? AND guid=?", (name, guid)).fetchone()
            previous = db.execute("SELECT version, metadata FROM revisions WHERE report_id=? "
                                  "ORDER BY version DESC LIMIT 1", (report_id,)).fetchone()
            if previous and previous[1] == payload:
                continue
            version = previous[0] + 1 if previous else 1
            db.execute("INSERT INTO revisions VALUES (?, ?, ?, ?)", (report_id, version, observed, payload))
            if version == 1:
                new += 1
            else:
                revised += 1
        db.execute("INSERT OR REPLACE INTO polls VALUES (?, ?)", (name, observed))
    return {"source": name, "new": new, "revised": revised}


def fetch_feed(url):
    request = Request(url, headers={"User-Agent": "Mopsus-CTI/0.1 (+https://mopsus.org/)"})
    with urlopen(request, timeout=15) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Feed exceeds size limit")
    return data


def source_index():
    result = {}
    for case in json.loads((ROOT / "catalog.json").read_text(encoding="utf-8")):
        for source in case["sources"]:
            url = urldefrag(source["url"]).url.rstrip("/")
            result.setdefault(url, set()).add(case["id"])
    return result


def query(db, path, params, index):
    if path == "/health":
        return 200, {"candidates": db.execute("SELECT count(*) FROM reports").fetchone()[0],
                     "last_success_utc": dict(db.execute("SELECT source, last_success FROM polls"))}
    if path == "/":
        return 200, {"service": "Mopsus CTI", "candidates": "/candidates", "health": "/health"}
    if path == "/candidates":
        source = params.get("source", [None])[0]
        if source is not None and source not in FEEDS:
            return 400, {"error": "Unknown source"}
        try:
            limit = int(params.get("limit", ["50"])[0])
            offset = int(params.get("offset", ["0"])[0])
            if not 1 <= limit <= 200 or not 0 <= offset <= 2**63-1:
                raise ValueError
        except ValueError:
            return 400, {"error": "Expected limit 1–200 and nonnegative offset"}
        rows = db.execute("""
            SELECT r.id, r.source, v.version, v.observed, v.metadata FROM reports r
            JOIN revisions v ON r.id=v.report_id
            WHERE v.version=(SELECT max(version) FROM revisions WHERE report_id=r.id)
              AND (? IS NULL OR r.source=?)
            ORDER BY json_extract(v.metadata, '$.published') DESC, r.id DESC LIMIT ? OFFSET ?
        """, (source, source, limit, offset))
        items = []
        for rid, feed, version, observed, metadata in rows:
            data = json.loads(metadata)
            matches = index.get(data["url"].rstrip("/"), ())
            items.append(dict(id=rid, source=feed, version=version, observed=observed,
                              catalog_refs=sorted(matches), history=f"/candidates/{rid}", **data))
        return 200, {"items": items}
    parts = path.split("/")
    if len(parts) == 3 and parts[1] == "candidates" and parts[2].isascii() and parts[2].isdigit() and len(parts[2]) <= 18:
        rid = int(parts[2])
        rows = db.execute("SELECT version, observed, metadata FROM revisions WHERE report_id=? ORDER BY version",
                          (rid,))
        history = [dict(version=v, observed=t, **json.loads(m)) for v, t, m in rows]
        if history:
            return 200, {"id": rid, "revisions": history}
    return 404, {"error": "Not found"}


def serve(path, port):
    index = source_index()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            target = urlsplit(self.path)
            with closing(sqlite3.connect(path)) as db:
                status, data = query(db, target.path, parse_qs(target.query), index)
            body = json.dumps(data, ensure_ascii=False, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"Mopsus CTI listening at http://127.0.0.1:{port}/candidates", flush=True)
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / ".cti" / "sources.sqlite3")
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect", help="Fetch the current RSS entries")
    collect.add_argument("--source", choices=FEEDS)
    commands.add_parser("serve", help="Start the local read-only API").add_argument("--port", type=int, default=4186)
    args = parser.parse_args()
    args.db.parent.mkdir(parents=True, exist_ok=True)
    failed = False
    with closing(sqlite3.connect(args.db, timeout=60)) as db:
        initialize(db)
        if args.command == "collect":
            for feed in ([args.source] if args.source else FEEDS):
                try:
                    print(json.dumps(collect_feed(db, feed, fetch_feed)))
                except (OSError, ValueError, SyntaxError, sqlite3.Error) as exc:
                    print(f"{feed}: {exc}", file=sys.stderr)
                    failed = True
    if args.command == "serve":
        serve(args.db, args.port)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
