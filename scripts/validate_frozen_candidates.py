"""Independently validate saved frozen-candidate development diagnostics."""
import argparse
import json
from pathlib import Path

from triage.frozen_checks import validate_diagnostics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("results/frozen_candidates_v1.json"))
    parser.add_argument("--metrics", type=Path, default=Path("results/frozen_candidate_diagnostics.json"))
    parser.add_argument("--output", type=Path, default=Path("results/frozen_candidate_validation.json"))
    args = parser.parse_args()
    result = validate_diagnostics(Path.cwd(), args.manifest, args.metrics)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    print(f"Validated {result['predictions_checked']} predictions, {result['metric_groups_checked']} metric groups, all paired groups and examples")


if __name__ == "__main__":
    main()
