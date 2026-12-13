"""Validate, export, or query the Mopsus incident catalog."""
import argparse
import json
from pathlib import Path

import duckdb
from jsonschema import Draft202012Validator, FormatChecker
import yaml

ROOT = Path(__file__).resolve().parent
EXPORT = ROOT / "catalog.json"


def load_records():
    validator = Draft202012Validator(json.loads((ROOT / "schema/incident.json").read_text()), format_checker=FormatChecker())
    records = []
    for path in sorted((ROOT / "incidents").glob("*.yaml")):
        record = yaml.safe_load(path.read_text(encoding="utf-8"))
        validator.validate(record)
        if path.stem != record["id"]:
            raise ValueError(f"Filename and record ID differ in {path}")
        records.append(record)
    if not records:
        raise ValueError("No incidents found")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate")
    sub.add_parser("export")
    sub.add_parser("list").add_argument("--track", choices=["core", "adjacent", "context"])
    sub.add_parser("show").add_argument("id")
    args = parser.parse_args()
    records = load_records()
    rendered = json.dumps(records, ensure_ascii=False, indent=2) + "\n"
    if args.command == "export":
        EXPORT.write_text(rendered, encoding="utf-8")
    elif args.command == "validate":
        if EXPORT.read_text(encoding="utf-8") != rendered:
            parser.exit(1, "catalog.json is stale. Run catalog.py export.\n")
        print(f"Validated {len(records)} records and catalog.json")
    else:
        with duckdb.connect() as db:
            db.execute("CREATE TABLE incidents (id VARCHAR PRIMARY KEY, track VARCHAR, title VARCHAR, record VARCHAR)")
            db.executemany("INSERT INTO incidents VALUES (?, ?, ?, ?)", [(r["id"], r["track"], r["title"], json.dumps(r, ensure_ascii=False)) for r in records])
            if args.command == "show":
                row = db.execute("SELECT record FROM incidents WHERE id = ?", [args.id]).fetchone()
                if not row:
                    parser.exit(1, f"Unknown incident {args.id}\n")
                print(json.dumps(json.loads(row[0]), ensure_ascii=False, indent=2))
            else:
                for row in db.execute("SELECT id, track, title FROM incidents WHERE (? IS NULL OR track = ?) ORDER BY id", [args.track, args.track]).fetchall():
                    print(*row, sep="\t")


if __name__ == "__main__":
    main()
