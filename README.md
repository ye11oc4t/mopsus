# Mopsus

Incident data for the [Mopsus casebook](https://mopsus.org/). Edit one YAML file in `incidents/` per record. This first snapshot imports the existing casebook. Its attribution tiers come from the source records. `reviewStatus: imported` means an independent quote and source review is pending.

The `context` track contains documented compromises with unverified attacker AI use. It includes cases where AI was the affected software or was used by responders. In these records, `confidence: unknown` refers to attacker AI attribution. The archived compromise is documented in the linked sources.

## Local use

```sh
python -m pip install -r requirements.txt
python catalog.py validate
python catalog.py list --track adjacent
python catalog.py show MOPSUS-2026-0002
```

Run `python catalog.py export` after editing a record and commit the resulting JSON. CI compares that export with the YAML files. The web repository pins a Git revision. Empty ATT&CK, ATLAS or PURL arrays indicate that the identifiers have not been assigned. The quarterly ledger records the original watchlist and its review status.

[Defensive rules](https://github.com/ye11oc4t/mopsus-rules) · [Website source](https://github.com/ye11oc4t/mopsus-web)

## CTI source collection

From this repository, install the requirements above and run:

```sh
python cti.py collect
python cti.py serve
```

Open <http://127.0.0.1:4186/candidates> for the editorial queue and <http://127.0.0.1:4186/health> for each feed's last successful collection. Run `collect` again to refresh the queue while the API is running. The default sources are Google Threat Intelligence and AWS Security. Use `collect --source google-threat-intelligence` to refresh one source.

The API lists reports in publication order. Use `?source=aws-security&limit=20&offset=0` to filter and page through results. Each item's `history` opens its observed revisions. The collector tracks changes to RSS titles, links, dates and short excerpts. A publisher's stable feed ID identifies a report, with its link as the fallback. Multiple articles about one incident remain separate for editorial review. The API links matching source URLs to case IDs from the local catalog at startup.

The queue includes general security research and announcements. Confirm the incident and AI's role against primary disclosures before adding case YAML. Local state persists in `.cti/sources.sqlite3`. Use `--db PATH` before either command to choose another database.

### Review a report

Open [pending reports](http://127.0.0.1:4186/candidates?state=pending), then read the source and the report's revision history. The following example uses placeholders for the report ID, current version and catalog case ID.

```sh
python cti.py review REPORT_ID --version VERSION --decision linked --case CASE_ID --note "Primary disclosure cited in the case."
```

Use `linked` for an existing case, `proposed` for a new case worth investigating, or `dismissed` for a feed entry outside the archive's scope. Only `linked` takes a case ID. A decision records the reviewed version and reason locally. Publication still requires a reviewed case YAML.

When feed metadata changes after a decision, the report appears in the [re-review queue](http://127.0.0.1:4186/candidates?state=changed). Open its history to compare field values and prior decisions. A fresh decision clears the re-review flag. The collector compares metadata supplied by the RSS feed, so edits confined to the publisher's full article may require a manual check.

Code is Apache-2.0. Original database curation is [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Third-party excerpts retain their source attribution.
