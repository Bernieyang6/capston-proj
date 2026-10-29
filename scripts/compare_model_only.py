"""Freeze configuration BEFORE fitting, then run the model-only study."""
import argparse
import json
from pathlib import Path
from triage.model_only import protocol, run

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['freeze','run'])
    parser.add_argument('--output-dir', type=Path, default=Path('outputs/model_only'))
    parser.add_argument('--windows', type=Path, default=Path('data/processed/windows_1s.jsonl'))
    args = parser.parse_args()
    if args.stage == 'freeze':
        value = protocol(args.windows, args.output_dir/'input_audit.json')
        with (args.output_dir/'protocol.json').open('x') as handle:
            json.dump(value, handle, indent=2)
            handle.write('\n')
        print('Saved prefit protocol; no models fitted.')
    else:
        run(args.windows, args.output_dir)
