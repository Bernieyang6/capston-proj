"""Recompute frozen-candidate development diagnostics from saved OOF predictions."""
import argparse
import json
from pathlib import Path

from triage.frozen_validation import run_diagnostics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("results/frozen_candidates_v1.json"))
    parser.add_argument("--output", type=Path, default=Path("results/frozen_candidate_diagnostics.json"))
    args = parser.parse_args()
    result = run_diagnostics(Path.cwd(), args.manifest)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    for name, values in result["metrics"].items():
        m = values["overall"]
        print(f"{name}: {m['correct']}/{m['n']}; macro F1={m['macro_f1_present_classes']:.6f}")
    print(f"Development diagnostics only; no model refit. Wrote {args.output} ({args.output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
