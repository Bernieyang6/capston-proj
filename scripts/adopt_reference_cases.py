"""Export reference case projections and inspect actual project severity coverage."""
import argparse
from collections import Counter
import json
from pathlib import Path

from triage.model_comparison import sha256
from triage.reference_cases import to_reference_case, severity_sort_key


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cards-dir", type=Path, default=Path("outputs/ait_ads_v3_15m"))
    p.add_argument("--output-dir", type=Path, default=Path("outputs/reference_cases_reviewed"))
    p.add_argument("--audit", type=Path, default=Path("results/reference_case_adoption.json"))
    args = p.parse_args()
    if args.output_dir.exists() or args.audit.exists():
        p.error("Choose new output paths; existing work is preserved")
    paths = sorted(args.cards_dir.glob("*_incidents.json"))
    if not paths:
        p.error("No incident exports found")
    args.output_dir.mkdir(parents=True)
    audit = {"status": "complete", "scenarios": {}, "examples": {},
             "scope": "All cards in the specified directory; no ranking ground truth or analyst validation."}
    for path in paths:
        digest = sha256(path)
        cards = json.loads(path.read_text())
        score_counts, coverage_counts, source_counts, unknown_sources = Counter(), Counter(), Counter(), Counter()
        cases = []
        for card in cards:
            case = to_reference_case(card, source_path=str(path), source_sha256=digest)
            score = case["incident_severity"]
            score_counts[score["severity"] or "unknown"] += 1
            coverage_counts[score["coverage"]] += 1
            for row in card["evidence"]:
                source_counts[row["source"]] += 1
                if row.get("severity") in (None, "unknown", ""):
                    unknown_sources[row["source"]] += 1
            # Deterministic bounded examples for every severity/coverage combination.
            key = f"{score['severity'] or 'unknown'}/{score['coverage']}"
            if key not in audit["examples"]:
                example = {k: v for k, v in case.items() if k != "alerts"}
                example["alert_count"] = len(case["alerts"])
                example["first_three_alerts"] = case["alerts"][:3]
                audit["examples"][key] = example
            cases.append(case)
        destination = args.output_dir / (path.stem.replace("_incidents", "_cases") + ".jsonl")
        with destination.open("x") as out:
            for case in sorted(cases, key=severity_sort_key):
                out.write(json.dumps(case, separators=(",", ":")) + "\n")
        audit["scenarios"][path.stem] = {
            "input": str(path), "input_sha256": digest, "cards": len(cards),
            "severity_counts": dict(score_counts), "coverage_counts": dict(coverage_counts),
            "alert_counts_by_source": dict(source_counts), "unknown_severity_by_source": dict(unknown_sources),
            "legacy_score_by_new_severity": {severity: dict(Counter(
                str(c["legacy_baseline"]["risk_score"]) for c in cases
                if (c["incident_severity"]["severity"] or "unknown") == severity)) for severity in score_counts},
            "output": str(destination), "output_sha256": sha256(destination)}
        print(path.stem, len(cards), dict(score_counts), flush=True)
        del cases, cards
    audit["code_sha256"] = {str(p): sha256(p) for p in map(Path,
        ["src/triage/reference_cases.py", "scripts/adopt_reference_cases.py"])}
    args.audit.parent.mkdir(parents=True, exist_ok=True)
    args.audit.write_text(json.dumps(audit, indent=2) + "\n")


if __name__ == "__main__":
    main()
