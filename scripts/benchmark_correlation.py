"""Benchmark load, exact deduplication, and correlation on a bounded file prefix.

Run each size in a fresh process so peak RSS is comparable. This deliberately
omits incident JSON serialization, which is a separate output-size concern.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import resource
from time import perf_counter

from triage.correlate import correlate_alerts
from triage.deduplicate import deduplicate_alerts
from triage.load_data import load_alerts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--max-records", type=int, required=True)
    parser.add_argument("--baseline-module", help="Path to an unmodified correlate.py for comparison")
    args = parser.parse_args()
    correlate = correlate_alerts
    if args.baseline_module:
        spec = importlib.util.spec_from_file_location("baseline_correlate", args.baseline_module)
        if spec is None or spec.loader is None:
            raise ValueError("Cannot import baseline correlator")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        correlate = module.correlate_alerts

    start = perf_counter()
    alerts = load_alerts(args.input, max_records=args.max_records)
    loaded = perf_counter()
    unique = deduplicate_alerts(alerts)
    deduplicated = perf_counter()
    incidents = correlate(unique)
    grouped = perf_counter()
    print(json.dumps({
        "input": args.input,
        "requested_records": args.max_records,
        "loaded": len(alerts),
        "unique": len(unique),
        "incidents": len(incidents),
        "load_seconds": round(loaded - start, 3),
        "deduplicate_seconds": round(deduplicated - loaded, 3),
        "correlate_seconds": round(grouped - deduplicated, 3),
        "total_seconds": round(grouped - start, 3),
        "peak_rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
    }))


if __name__ == "__main__":
    main()
