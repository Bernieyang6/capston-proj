"""Compare fixed attack-phase classifiers on identical held-out scenarios."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from triage.model_comparison import run_comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=Path, default=Path("data/processed/windows_1s.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("results/model_comparison.json"))
    parser.add_argument("--predictions", type=Path, default=Path("outputs/model_comparison/predictions.jsonl"))
    parser.add_argument("--reference", type=Path, help="Saved train_baseline.py result to reconcile (optional for fixtures)")
    args = parser.parse_args()
    if args.windows.resolve() in {args.output.resolve(), args.predictions.resolve()} or args.output.resolve() == args.predictions.resolve():
        parser.error("Inputs, metrics, and predictions must use different paths")
    result = run_comparison(args.windows, args.predictions, args.reference)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for name, entry in result["models"].items():
        print(name, "pooled macro F1", entry["pooled"]["macro_f1_present_classes"],
              "accuracy", entry["pooled"]["accuracy"], "mean scenario macro F1", entry["mean_scenario_macro_f1"])
    print(f"Wrote {args.output} and {args.predictions}")
    if args.reference and not result["baseline_reproduction"]["all_match"]:
        raise SystemExit("Baseline mismatch: inspect saved baseline_reproduction checks before interpreting results")


if __name__ == "__main__":
    main()
