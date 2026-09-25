"""Audit completed incident cards against AIT-ADS attack-time intervals.

Reads one scenario output at a time. The resulting JSON contains aggregate
counts only; raw alert messages and IDs are never written to the report.
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timezone
import gc
import json
from pathlib import Path

from triage.label import load_intervals


def _seconds(value: str) -> float:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp has no timezone: {value}")
    return parsed.astimezone(timezone.utc).timestamp()


def _quantiles(values: list[float]) -> dict[str, float]:
    if not values:
        return {}
    ordered = sorted(values)
    return {
        "min": ordered[0],
        "median": ordered[(len(ordered) - 1) // 2],
        "p90": ordered[int((len(ordered) - 1) * 0.90)],
        "p95": ordered[int((len(ordered) - 1) * 0.95)],
        "p99": ordered[int((len(ordered) - 1) * 0.99)],
        "max": ordered[-1],
    }


def analyze(cards_dir: Path, labels_path: Path) -> dict:
    intervals = load_intervals(labels_path)
    phases = sorted({phase for rows in intervals.values() for _, _, phase in rows})
    incident_sizes: list[float] = []
    durations: list[float] = []
    size_buckets: Counter[str] = Counter()
    totals: Counter[str] = Counter()
    evidence_phase_count: Counter[str] = Counter()
    span_phase_count: Counter[str] = Counter()
    alert_classes: dict[str, Counter[str]] = {}
    pure_cards: dict[str, Counter[str]] = {}
    interval_alerts: dict[str, list[int]] = {}
    interval_cards: dict[str, list[int]] = {}
    first_evidence: dict[str, list[float | None]] = {}
    largest: list[dict] = []
    longest: list[dict] = []

    for scenario, rows in sorted(intervals.items()):
        path = cards_dir / f"{scenario}_incidents.json"
        with path.open(encoding="utf-8") as handle:
            cards = json.load(handle)
        starts = [start for start, _, _ in rows]
        alert_classes[scenario] = Counter()
        pure_cards[scenario] = Counter()
        interval_alerts[scenario] = [0] * len(rows)
        interval_cards[scenario] = [0] * len(rows)
        first_evidence[scenario] = [None] * len(rows)

        for card in cards:
            size = card["alert_count"]
            assert size == len(card["evidence"])
            start, end = _seconds(card["time_start"]), _seconds(card["time_end"])
            duration = end - start
            if duration < 0:
                raise ValueError(f"Negative duration in {path}: {card['incident_id']}")
            incident_sizes.append(size)
            durations.append(duration)
            if size == 1:
                size_buckets["1"] += 1
            elif size < 10:
                size_buckets["2-9"] += 1
            elif size < 100:
                size_buckets["10-99"] += 1
            elif size < 1000:
                size_buckets["100-999"] += 1
            elif size < 10000:
                size_buckets["1000-9999"] += 1
            else:
                size_buckets["10000+"] += 1
            totals["incidents"] += 1
            totals["alerts"] += size
            totals["singletons"] += size == 1
            for threshold, key in ((900, "over_15m"), (3600, "over_1h"), (86400, "over_1d")):
                if duration > threshold:
                    totals[key] += 1
                    totals[f"alerts_in_{key}"] += size

            span_matches = [i for i, (lo, hi, _) in enumerate(rows) if start < hi and end >= lo]
            span_phase_count[str(min(len(span_matches), 2))] += 1
            evidence_matches: set[int] = set()
            unlabeled = 0
            for alert in card["evidence"]:
                timestamp = alert.get("timestamp")
                if not timestamp:
                    totals["invalid_evidence_timestamps"] += 1
                    unlabeled += 1
                    continue
                instant = _seconds(timestamp)
                position = bisect_right(starts, instant) - 1
                if position >= 0 and instant < rows[position][1]:
                    attack = rows[position][2]
                    alert_classes[scenario][attack] += 1
                    interval_alerts[scenario][position] += 1
                    evidence_matches.add(position)
                    previous = first_evidence[scenario][position]
                    if previous is None or instant < previous:
                        first_evidence[scenario][position] = instant
                else:
                    alert_classes[scenario]["unlabeled"] += 1
                    unlabeled += 1
            for position in evidence_matches:
                interval_cards[scenario][position] += 1
            phase_count = len(evidence_matches)
            evidence_phase_count[str(min(phase_count, 2))] += 1
            if phase_count == 1 and unlabeled == 0:
                pure_cards[scenario][rows[next(iter(evidence_matches))][2]] += 1
                totals["pure_labeled_cards"] += 1
                totals["pure_labeled_alerts"] += size
            elif phase_count == 1 and unlabeled:
                totals["one_phase_plus_unlabeled"] += 1
            elif phase_count > 1:
                totals["multi_phase_alerts"] += size
            if phase_count == 0 and unlabeled == size:
                totals["wholly_unlabeled_cards"] += 1

            summary = {
                "scenario": scenario,
                "incident_id": card["incident_id"],
                "alerts": size,
                "duration_hours": round(duration / 3600, 3),
                "start": card["time_start"],
                "end": card["time_end"],
                "evidence_phases": sorted({rows[i][2] for i in evidence_matches}),
                "unlabeled_alerts": unlabeled,
            }
            largest.append(summary)
            longest.append(summary)
        del cards
        gc.collect()

    interval_details = []
    for scenario, rows in sorted(intervals.items()):
        for i, (start, end, attack) in enumerate(rows):
            first = first_evidence[scenario][i]
            interval_details.append({
                "scenario": scenario, "attack": attack, "start": start, "end": end,
                "alerts": interval_alerts[scenario][i],
                "cards_with_evidence": interval_cards[scenario][i],
                "first_alert_delay_seconds": None if first is None else round(first - start, 3),
            })
    totals["intervals"] = len(interval_details)
    totals["covered_intervals"] = sum(row["alerts"] > 0 for row in interval_details)
    return {
        "definitions": {
            "interval": "scenario-specific [start,end) UTC seconds",
            "span_overlap": "card [time_start,time_end] intersects interval",
            "evidence_overlap": "at least one card evidence timestamp falls inside interval",
            "pure_labeled_card": "every evidence alert has the same one attack-time proxy class",
        },
        "totals": dict(totals),
        "incident_size": _quantiles(incident_sizes),
        "incident_size_buckets": {name: size_buckets[name] for name in ("1", "2-9", "10-99", "100-999", "1000-9999", "10000+")},
        "duration_seconds": _quantiles(durations),
        "span_phase_counts_0_1_2plus": dict(span_phase_count),
        "evidence_phase_counts_0_1_2plus": dict(evidence_phase_count),
        "alert_classes_by_scenario": {scenario: {name: counts[name] for name in phases + ["unlabeled"]}
                                      for scenario, counts in alert_classes.items()},
        "pure_card_classes_by_scenario": {scenario: {name: counts[name] for name in phases}
                                          for scenario, counts in pure_cards.items()},
        "intervals": interval_details,
        "largest_cards": sorted(largest, key=lambda row: (-row["alerts"], row["scenario"]))[:10],
        "longest_cards": sorted(longest, key=lambda row: (-row["duration_hours"], row["scenario"]))[:10],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cards-dir", type=Path, default=Path("outputs/ait_ads"))
    parser.add_argument("--labels", type=Path, default=Path("data/raw/ait_ads/labels.csv"))
    parser.add_argument("--output", type=Path, default=Path("results/incident_audit.json"))
    args = parser.parse_args()
    report = analyze(args.cards_dir, args.labels)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Audited {report['totals']['incidents']} cards and {report['totals']['alerts']} evidence alerts -> {args.output}")


if __name__ == "__main__":
    main()
