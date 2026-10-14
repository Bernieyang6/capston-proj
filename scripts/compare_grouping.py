"""Compare baseline and six experimental policies, processing one scenario at a time."""
from __future__ import annotations

import argparse
import gc
import json
from pathlib import Path
from time import perf_counter

from triage.comparison import aggregate, compare_alerts, experimental_configs, transitive_chain
from triage.deduplicate import deduplicate_alerts
from triage.label import load_intervals
from triage.load_data import infer_metadata, load_alerts
from triage.correlate import correlate_alerts
from triage.main import _write_cards
from triage.summarize import summarize_incidents


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/sample_alerts.json"))
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--synthetic-chain", action="store_true")
    parser.add_argument("--max-records", type=int, help="Per-file prefix; results are limited")
    parser.add_argument("--inactivity-minutes", type=float, default=15)
    parser.add_argument("--output", type=Path, default=Path("results/incident_cards_v2_demo.json"))
    parser.add_argument("--cards-dir", type=Path, help="Optionally export all policies (large for full data)")
    args = parser.parse_args()
    configs = experimental_configs(args.inactivity_minutes)
    intervals = load_intervals(args.labels) if args.labels else None
    paths = {}
    if args.synthetic_chain:
        paths["synthetic-chain"] = []
    elif args.input.is_dir():
        for path in sorted(args.input.glob("*.json")):
            source, scenario = infer_metadata(path)
            if source not in {"wazuh", "aminer"} or scenario is None:
                raise ValueError(f"Unexpected filename: {path}")
            paths.setdefault(scenario, []).append(path)
        if not paths:
            raise ValueError("No input files")
        for scenario, files in paths.items():
            if {infer_metadata(p)[0] for p in files} != {"wazuh", "aminer"}:
                raise ValueError(f"Missing paired source for {scenario}")
    else:
        paths[args.input.stem] = [args.input]
    partitions = []
    wall_start = perf_counter()
    for scenario, files in sorted(paths.items()):
        start = perf_counter()
        normalized = transitive_chain() if args.synthetic_chain else [a for p in files for a in load_alerts(p, args.max_records)]
        loaded = len(normalized)
        alerts = deduplicate_alerts(normalized)
        del normalized
        # Raw content is fingerprinted and recoverable via file/record locators.
        # Comparisons need canonical fields only; don't keep gigabytes of raw JSON.
        for alert in alerts:
            alert.pop("raw", None)
        preparation = perf_counter() - start
        policies = compare_alerts(alerts, configs, intervals)
        if args.cards_dir:
            for name, config in configs.items():
                cards = summarize_incidents(correlate_alerts(alerts, config=config), config=config)
                _write_cards(cards, args.cards_dir / name / f"{scenario}_incidents.json")
                del cards
        partitions.append({"partition": scenario, "loaded": loaded, "retained": len(alerts),
                           "preparation_seconds": preparation, "policies": policies})
        print(f"{scenario}: loaded={loaded} retained={len(alerts)} " + " ".join(f"{k}={len(v['sizes'])}" for k, v in policies.items()), flush=True)
        del alerts
        gc.collect()
    report = {
        "input": "synthetic transitive chain" if args.synthetic_chain else str(args.input),
        "scope": "synthetic fixture" if args.synthetic_chain else ("complete supplied directory" if args.input.is_dir() and args.max_records is None else "limited demo or file prefix"),
        "max_records_per_file": args.max_records, "labels": str(args.labels) if args.labels else None,
        "definitions": {"p95": "nearest rank; median uses midpoint", "duration": "valid UTC max minus min; unknown excluded and counted",
                        "runtime": "per-policy correlation only; preparation shared; total wall includes diagnostics and optional exports",
                        "phase_mixing": "scenario-specific half-open interval proxy diagnostic; multiple phases may belong to one incident; unlabeled is not benign",
                        "concentration": "fractions of retained alerts in largest 1, 4, and ceil(1% of card count) cards",
                        "examples": "largest card per partition/policy; selected evidence is first, middle, last; full evidence is never truncated in card exports"},
        "loaded_alerts": sum(p["loaded"] for p in partitions),
        "preparation_seconds": sum(p["preparation_seconds"] for p in partitions),
        "policies": {name: {"config": config.as_dict(), **aggregate(partitions, name, intervals is not None)} for name, config in configs.items()},
        "partitions": [{**p, "policies": {name: {k: v for k, v in row.items() if k not in ("sizes", "durations")}
                                          for name, row in p["policies"].items()}} for p in partitions],
        "total_wall_seconds": perf_counter() - wall_start,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Saved comparison: {args.output}", flush=True)


if __name__ == "__main__":
    main()
