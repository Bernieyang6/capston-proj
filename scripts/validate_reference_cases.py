"""Reconcile each exported case with original evidence and independent max severity."""
import argparse
from collections import Counter
import json
from pathlib import Path

from triage.model_comparison import sha256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path, default=Path("results/reference_case_adoption.json"))
    parser.add_argument("--output", type=Path, default=Path("results/reference_case_validation.json"))
    args = parser.parse_args()
    audit = json.loads(args.audit.read_text())
    totals = Counter()
    for scenario, item in audit["scenarios"].items():
        source = Path(item["input"])
        assert sha256(source) == item["input_sha256"]
        originals = {c["incident_id"]: c for c in json.loads(source.read_text())}
        assert len(originals) == item["cards"]
        assert sha256(Path(item["output"])) == item["output_sha256"]
        seen, source_refs = set(), set()
        severities, coverages = Counter(), Counter()
        for line in Path(item["output"]).open():
            exported = json.loads(line)
            identity = exported["local_id"]
            assert identity not in seen
            seen.add(identity)
            original_id = exported["alerts"][0]["evidence_locator"]["incident_id"]
            card = originals[original_id]
            assert identity == f"{card['scenario']}:{original_id}"
            assert len(exported["alerts"]) == card["alert_count"] == len(card["evidence"])
            counts = Counter(r.get("severity") or "unknown" for r in card["evidence"])
            ordered = [s for s in ("low", "medium", "high", "critical") if counts[s]]
            maximum = ordered[-1] if ordered else None
            score = exported["incident_severity"]
            assert score["severity"] == maximum
            assert score["severity_counts"] == dict(counts)
            assert score["unknown_alerts"] == counts["unknown"]
            assert score["known_alerts"] == len(card["evidence"]) - counts["unknown"]
            expected_coverage = "unavailable" if not ordered else "partial" if counts["unknown"] else "complete"
            assert score["coverage"] == expected_coverage
            severities[maximum or "unknown"] += 1; coverages[expected_coverage] += 1
            assert exported["assessment"]["candidate_incident"] is True
            assert exported["assessment"]["confirmation"] == "unconfirmed"
            assert exported["case"]["assignee"] is None
            assert "endDate" not in exported["case"]
            for key in ("risk_score", "risk_level", "risk_reason", "priority_method", "summary"):
                assert exported["legacy_baseline"][key] == card.get(key)
            for index, (alert, evidence) in enumerate(zip(exported["alerts"], card["evidence"], strict=True)):
                loc = alert["evidence_locator"]
                assert loc["card_file"] == str(source) and loc["card_file_sha256"] == item["input_sha256"]
                assert loc["incident_id"] == original_id and loc["evidence_index"] == index
                for key in ("evidence_ref", "source_file", "source_record", "raw_fingerprint"):
                    assert loc[key] == evidence.get(key)
                assert alert["description"] == evidence.get("message")
                key = (alert["type"], alert["source"], alert["sourceRef"])
                assert key not in source_refs
                source_refs.add(key)
            totals["cases_checked"] += 1
            totals["alert_links_checked"] += len(exported["alerts"])
        assert len(seen) == len(originals)
        assert dict(severities) == item["severity_counts"]
        assert dict(coverages) == item["coverage_counts"]
        print(f"Validated {scenario}: {len(seen)} cases, {len(source_refs)} alert links", flush=True)
    result = {"validation_passed": True, "adoption_audit_sha256": sha256(args.audit), **totals,
              "checks": ["Every original card and alert conserved; hashes and unique alert source references",
                         "Every severity independently recomputed; unknown/partial coverage checked",
                         "Every evidence/raw-source locator and original message reconciled",
                         "All historical score/reason/summary values preserved; all groups remain unconfirmed"],
              "limits": "No analyst ground truth; no claim of ranking accuracy or full TheHive API compatibility."}
    with args.output.open("x") as handle:
        handle.write(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
