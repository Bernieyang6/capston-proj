"""Fit the three pre-specified semantic variants, reusing rich references."""
from pathlib import Path
from triage.aminer_experiment import compare

if __name__ == "__main__":
    compare(Path.cwd())
