"""Freeze or resume the final fixed-target aggregate-context comparison."""
import argparse
from triage.temporal_final import freeze, run

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['freeze', 'run'])
    args = parser.parse_args()
    (freeze if args.stage == 'freeze' else run)()
