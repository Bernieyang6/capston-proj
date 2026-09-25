"""Memory-bounded schema and completeness audit for local AIT-ADS JSON Lines."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from .label import attack_label, load_intervals
from .load_data import infer_metadata, iter_raw_records
from .normalize import normalize_alert


def audit_file(path: Path, intervals: dict, max_records: int | None = None) -> dict:
    source, scenario = infer_metadata(path)
    if source not in {"wazuh", "aminer"} or scenario not in intervals:
        raise ValueError(f"Unexpected source/scenario filename: {path}")
    counts: Counter[str] = Counter()
    labels: Counter[str] = Counter()
    for record in iter_raw_records(path):
        if max_records is not None and counts["records"] >= max_records:
            break
        counts["records"] += 1
        alert = normalize_alert(record, source=source, scenario=scenario)
        for field in ("alert_id", "timestamp", "event_type", "severity", "host", "user", "source_ip", "destination_ip", "message"):
            if alert[field] in (None, "", "unknown"):
                counts[f"missing_{field}"] += 1
        native_id = record.get("id") if source == "wazuh" else record.get("AMiner", {}).get("AlertID")
        if not native_id:
            counts["missing_native_alert_id"] += 1
        label = attack_label(alert, intervals)
        labels[label or "unlabeled"] += 1
    return {"file": path.name, "source": source, "scenario": scenario, "counts": dict(counts), "labels": dict(labels)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data/raw/ait_ads"))
    parser.add_argument("--max-records", type=int, help="Limit per file for a quick audit")
    args = parser.parse_args()
    intervals = load_intervals(args.data_dir / "labels.csv")
    for path in sorted(args.data_dir.glob("*.json")):
        result = audit_file(path, intervals, args.max_records)
        print(result)


if __name__ == "__main__":
    main()
