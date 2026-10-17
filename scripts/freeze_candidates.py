"""Save the protocol before new-data discovery; never overwrite an existing freeze."""
import argparse
import json
from pathlib import Path

from triage.frozen_spec import create_manifest, verify_manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results/frozen_candidates_v1.json"))
    parser.add_argument("--date", default="2026-10-17", help="Protocol date in the user's local timezone")
    args = parser.parse_args()
    root = Path.cwd()
    if args.output.exists():
        verify_manifest(json.loads(args.output.read_text()), root)
        print(f"Verified existing immutable protocol: {args.output}")
        return
    manifest = create_manifest(root, args.date)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as handle:
        handle.write(json.dumps(manifest, indent=2) + "\n")
    print(f"Froze {args.output}; no new scenario labels or results have been inspected")


if __name__ == "__main__":
    main()
