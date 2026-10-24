"""Reuse local references; write new experiment artifacts to a separate destination."""
import argparse
import json
from pathlib import Path

from triage.feature_simplification import run, validate

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'validate'))
    parser.add_argument('--root', type=Path, default=Path.cwd(), help='Repository with validated local references')
    parser.add_argument('--destination', type=Path, help='Output root; default is repository root; use a fresh directory to reproduce')
    args = parser.parse_args()
    root = args.root.resolve()
    print(json.dumps((run if args.action == 'run' else validate)(root, (args.destination or root).resolve()), indent=2))
