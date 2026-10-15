"""Independently validate temporal features, predictions and transition diagnostics."""
import argparse
import json
from pathlib import Path

from triage.temporal_validation import validate_temporal_comparison


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=Path, default=Path("data/processed/windows_1s.jsonl"))
    parser.add_argument("--features", type=Path, default=Path("data/processed/temporal_context.npz"))
    parser.add_argument("--audit", type=Path, default=Path("results/temporal_feature_audit.json"))
    parser.add_argument("--metrics", type=Path, default=Path("results/temporal_context_comparison.json"))
    parser.add_argument("--predictions", type=Path, default=Path("outputs/temporal_context/predictions.jsonl"))
    parser.add_argument("--labels", type=Path, help="Interval CSV for post-evaluation transition diagnostics only")
    parser.add_argument("--baseline-predictions", type=Path, help="Previous experiment's predictions for exact current-feature prediction reconciliation")
    parser.add_argument("--output", type=Path, default=Path("results/temporal_context_validation.json"))
    args = parser.parse_args()
    result = validate_temporal_comparison(args.windows, args.features, args.audit, args.metrics, args.predictions,
                                          args.labels, args.baseline_predictions)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    print(f"Validated {result['prediction_rows_checked']} predictions and all saved temporal feature values; wrote {args.output}")


if __name__ == "__main__":
    main()
