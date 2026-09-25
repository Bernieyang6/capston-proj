"""Build nonempty one-second windows from unique incident evidence alerts."""

from __future__ import annotations

import argparse
from collections import Counter
import gc
import json
from pathlib import Path

from triage.label import load_intervals
from triage.ml_features import add_alert, empty_features, timestamp_second, window_label


def build(cards_dir: Path, labels_path: Path, output_path: Path) -> dict:
    intervals = load_intervals(labels_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    summary: dict[str, dict] = {}
    with output_path.open("w", encoding="utf-8") as output:
        for scenario in sorted(intervals):
            with (cards_dir / f"{scenario}_incidents.json").open(encoding="utf-8") as handle:
                cards = json.load(handle)
            windows: dict[int, list[int]] = {}
            alert_count = 0
            for card in cards:
                for evidence in card["evidence"]:
                    timestamp = evidence.get("timestamp")
                    if not timestamp:
                        raise ValueError(f"Missing evidence timestamp in {scenario}")
                    second = timestamp_second(timestamp)
                    features = windows.get(second)
                    if features is None:
                        features = empty_features()
                        windows[second] = features
                    add_alert(features, evidence)
                    alert_count += 1
            classes: Counter[str] = Counter()
            for second, features in sorted(windows.items()):
                label = window_label(scenario, second, intervals)
                classes[label or "unlabeled"] += 1
                output.write(json.dumps({
                    "scenario": scenario,
                    "window_start_epoch": second,
                    "label": label,
                    "features": features,
                }, separators=(",", ":")) + "\n")
            summary[scenario] = {"alerts": alert_count, "nonempty_windows": len(windows), "classes": dict(classes)}
            del cards, windows
            gc.collect()
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cards-dir", type=Path, default=Path("outputs/ait_ads"))
    parser.add_argument("--labels", type=Path, default=Path("data/raw/ait_ads/labels.csv"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/windows_1s.jsonl"))
    parser.add_argument("--summary", type=Path, default=Path("results/window_support.json"))
    args = parser.parse_args()
    summary = build(args.cards_dir, args.labels, args.output)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    for scenario, counts in summary.items():
        print(scenario, counts)
    print(f"Wrote {args.output} and {args.summary}")


if __name__ == "__main__":
    main()
