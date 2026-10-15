"""Run 12 frozen model/temporal-feature combinations and one count-rule reference."""
import argparse
import json
from pathlib import Path

from triage.temporal_comparison import run_temporal_comparison


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", type=Path, default=Path("data/processed/temporal_context.npz"))
    parser.add_argument("--audit", type=Path, default=Path("results/temporal_feature_audit.json"))
    parser.add_argument("--reference", type=Path, help="Prior model_comparison.json; required for full-data baseline reconciliation")
    parser.add_argument("--predictions", type=Path, default=Path("outputs/temporal_context/predictions.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("results/temporal_context_comparison.json"))
    args = parser.parse_args()
    inputs = [args.features, args.audit] + ([args.reference] if args.reference else [])
    outputs = [args.predictions, args.output]
    if len({p.resolve() for p in inputs + outputs}) != len(inputs + outputs):
        parser.error("Inputs and outputs must use distinct paths")
    if json.loads(args.audit.read_text())["input_kind"] != "fixture" and args.reference is None:
        parser.error("Supply --reference for full-data evaluation; fixtures can omit it")
    result = run_temporal_comparison(args.features, args.audit, args.predictions, args.reference)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    print(f"Wrote {args.output} and {args.predictions}")


if __name__ == "__main__":
    main()
