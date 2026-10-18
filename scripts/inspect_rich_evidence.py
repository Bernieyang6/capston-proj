"""Reconcile retained evidence and sample errors using the recorded protocol."""
from pathlib import Path
from triage.rich_evidence import inspect_evidence

if __name__ == "__main__":
    result = inspect_evidence(Path.cwd())
    print(f"Saved {result['unique_inspected_windows']} selected windows; no models fitted")
