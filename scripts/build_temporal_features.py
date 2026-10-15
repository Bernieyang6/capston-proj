"""Build exact past-only temporal count features without changing baseline files."""
import argparse
import json
from pathlib import Path

from triage.temporal_features import build_temporal_features


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=Path, default=Path("data/processed/windows_1s.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/temporal_context.npz"))
    parser.add_argument("--audit", type=Path, default=Path("results/temporal_feature_audit.json"))
    parser.add_argument("--input-kind", choices=("complete-export", "fixture", "incomplete-export"), required=True,
                        help="Declare the completeness assumption; incomplete exports are rejected")
    args = parser.parse_args()
    if len({p.resolve() for p in (args.windows, args.output, args.audit)}) != 3:
        parser.error("Input, feature output, and audit must have different paths")
    audit = build_temporal_features(args.windows, args.output, args.input_kind)
    args.audit.parent.mkdir(parents=True, exist_ok=True)
    args.audit.write_text(json.dumps(audit, indent=2) + "\n")
    print(f"Used {audit['all_windows']} windows; saved {audit['labeled_windows']} labeled feature rows to {args.output}")


if __name__ == "__main__":
    main()
