# Mopsus

Incident data for the [Mopsus casebook](https://mopsus.org/). Edit one YAML file in `incidents/` per record. This first snapshot imports the existing casebook. Its attribution tiers come from the source records. `reviewStatus: imported` means an independent quote and source review is pending.

## Local use

```sh
python -m pip install -r requirements.txt
python catalog.py validate
python catalog.py list --track adjacent
python catalog.py show MOPSUS-2026-0002
```

Run `python catalog.py export` after editing a record and commit the resulting JSON. CI compares that export with the YAML files. The web repository pins a Git revision. Empty ATT&CK, ATLAS or PURL arrays indicate that the identifiers have not been assigned. The quarterly ledger records the original watchlist and its review status.

[Defensive rules](https://github.com/ye11oc4t/mopsus-rules) · [Website source](https://github.com/ye11oc4t/mopsus-web)

Code is Apache-2.0. Original database curation is [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Third-party excerpts retain their source attribution.
