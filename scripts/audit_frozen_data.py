"""Inventory local inputs and record the 2026-10-17 author-resource review.

This reruns the local inventory; it does not claim to refresh web observations.
No raw data are downloaded or copied into the report.
"""
import json
from pathlib import Path

from triage.frozen_spec import verify_manifest
from triage.frozen_validation import overlap_audit
from triage.model_comparison import sha256


def main():
    root = Path.cwd()
    manifest_path = root / "results/frozen_candidates_v1.json"
    manifest = json.loads(manifest_path.read_text())
    verify_manifest(manifest, root)
    inventory = []
    raw = []
    for directory in ("data", "outputs"):
        for path in sorted((root / directory).rglob("*")):
            if not path.is_file():
                continue
            name = str(path.relative_to(root))
            identity = manifest["source_identities"].get(name)
            if name.startswith("data/raw/ait_ads/") and path.suffix == ".json":
                scenario = path.stem.rsplit("_", 1)[0]
                classification = "development_raw" if scenario in manifest["development_scenarios"] else "requires_review"
                raw.append((scenario, identity["sha256"] if identity else sha256(path)))
            elif name == "data/raw/ait_ads/labels.csv":
                classification = "development_intervals"
            elif name in ("data/processed/windows_1s.jsonl", "data/processed/windows_1s_reproduced.jsonl", "data/processed/temporal_context.npz"):
                classification = "development_derived"
            elif name == "data/sample_alerts.json":
                classification = "synthetic_fixture"
            elif name.startswith("outputs/"):
                classification = "generated_output_or_fixture"
            else:
                classification = "requires_review"
            entry = {"path": name, "bytes": path.stat().st_size, "classification": classification}
            if identity:
                entry["sha256"] = identity["sha256"]
            inventory.append(entry)
    # Scenario/file-level exclusion of known exports precedes any costly record scan.
    dev = {"scenarios": manifest["development_scenarios"], "file_sha256": [
        v["sha256"] for p, v in manifest["source_identities"].items() if p.startswith("data/raw/ait_ads/") and p.endswith(".json")]}
    local = {"scenarios": sorted({s for s, _ in raw}), "file_sha256": sorted({h for _, h in raw})}
    resources = [
        {"url": "https://zenodo.org/records/8263181", "title": "AIT Alert Data Set",
         "finding": "Eight scenarios, the same development identities; Wazuh/Suricata and AMiner JSON exports and interval labels. Not new evaluation data."},
        {"url": "https://github.com/ait-aecid/alert-data-set", "title": "Author generation/analysis repository",
         "finding": "Produces AIT-ADS from AIT-LDSv2. CSV and filtered exports reuse those runs. Filtering to attack times is unsuitable for complete temporal history. Event labels differ from time labels."},
        {"url": "https://zenodo.org/records/5789064", "title": "AIT-LDS v2.0",
         "finding": "Original eight testbed logs; underlying runs of development alerts, not unused scenarios."},
        {"url": "https://zenodo.org/records/19483937", "title": "AIT-LDS v2.1 (2026-04-09)",
         "finding": "Same eight named runs and simulation times. Adds no-pcaps archives; full archive MD5s match v2.0. New release/archive packaging does not make new scenarios."},
        {"url": "https://zenodo.org/records/4264796", "title": "AIT-LDS v1.1",
         "finding": "Four other webserver testbeds, but raw logs and different log-line label conventions, not verified compatible complete Wazuh/AMiner alert exports. No exact frozen feature/phase mapping established. Archives 3.3/3.4 GB; not downloaded."},
    ]
    result = {"schema_version": 1, "review_date": "2026-10-17", "manifest_sha256": sha256(manifest_path),
              "scope": "Repository data/ and outputs/ recursive file inventory, README and results documentation, linked official author resource metadata; not a claim about all possible public datasets",
              "local_inventory": inventory, "known_local_raw_overlap": overlap_audit(dev, local),
              "record_level_new_candidate_check": "Not applicable: no candidate passed scenario/provenance/schema admission. No record-level no-overlap claim is made.",
              "compatibility": {"known_exports": "Existing parsers, 21-count features and scenario interval labels already audited; all are development data",
                                "independent_exports": "None verified; detector/schema compatibility, exact label mapping and complete export must be established before admission",
                                "completeness": "Existing complete-export provenance is an assumption; missing collection cannot be inferred from absent seconds"},
              "official_resource_observations": resources, "independent_validation_available": False,
              "new_data_downloaded": False, "credentials_used": False,
              "decision": "Continue development OOF diagnosis; retain both provisional candidates; obtain documented unused complete compatible alert scenarios before independent evaluation"}
    if any(e["classification"] == "requires_review" for e in inventory):
        raise ValueError("Unrecognized local data found: review provenance before updating the availability decision")
    output = root / "results/frozen_data_availability.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Inventoried {len(inventory)} local files; {len(raw)} raw exports, all development data")


if __name__ == "__main__":
    main()
