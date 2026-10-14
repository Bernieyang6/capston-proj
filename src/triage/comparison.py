"""Reproducible grouping diagnostics, not incident-correctness measurements."""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from datetime import datetime, timedelta, timezone
import math
from time import perf_counter

from .correlate import GroupingConfig, _parse_timestamp, correlate_alerts


def experimental_configs(gap: float = 15) -> dict[str, GroupingConfig]:
    return {"baseline": GroupingConfig(), **{
        f"bounded_{span}m_{entity}": GroupingConfig("bounded", span, gap, entity)
        for entity in ("any", "two_fields") for span in (15, 30, 60)
    }}


def transitive_chain() -> list[dict]:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [{"alert_id": f"chain-{i:02d}", "scenario": "synthetic-chain",
             "timestamp": (start + timedelta(minutes=i * 10)).isoformat().replace("+00:00", "Z"),
             "host": "workstation", "user": "alice", "source": "synthetic", "severity": "low",
             "event_type": "observed_event", "message": "Synthetic observation; no attack label"}
            for i in range(13)]


def quantiles(values: list[float]) -> dict:
    """Median with midpoint; p95 uses nearest rank (ceil(.95*n)-1)."""
    if not values:
        return {"median": None, "p95": None, "max": None}
    ordered = sorted(values)
    n = len(ordered)
    return {"median": (ordered[(n - 1) // 2] + ordered[n // 2]) / 2,
            "p95": ordered[math.ceil(.95 * n) - 1], "max": ordered[-1]}


def evidence_integrity(alerts: list[dict], groups: list[list[dict]]) -> dict:
    expected = Counter(a["evidence_ref"] for a in alerts)
    observed = Counter(a["evidence_ref"] for group in groups for a in group)
    missing, extra = expected - observed, observed - expected
    result = {"missing": sum(missing.values()), "unexpected_or_duplicated": sum(extra.values()),
              "duplicate_input_refs": sum(n - 1 for n in expected.values() if n > 1)}
    result["passed"] = not any(result.values())
    return result


def measure_groups(groups: list[list[dict]], intervals: dict | None = None) -> dict:
    sizes, durations = [], []
    diagnostic = Counter()
    interval_cards = Counter()
    for group in groups:
        sizes.append(len(group))
        times = [_parse_timestamp(a.get("timestamp")) for a in group]
        valid = [t for t in times if t is not None]
        if valid:
            durations.append((max(valid) - min(valid)).total_seconds())
        else:
            diagnostic["unknown_duration_cards"] += 1
        diagnostic["invalid_timestamp_alerts"] += len(times) - len(valid)
        if intervals is None:
            continue
        scenario = group[0].get("scenario")
        rows = intervals.get(scenario, [])
        starts = [lo for lo, _, _ in rows]
        evidence_intervals = set()
        phases = set()
        for time in times:
            position = bisect_right(starts, time.timestamp()) - 1 if time else -1
            if position >= 0 and time.timestamp() < rows[position][1]:
                evidence_intervals.add(position)
                phases.add(rows[position][2])
                diagnostic["proxy_labeled_alerts"] += 1
            else:
                diagnostic["unlabeled_alerts"] += 1
        span_matches = [i for i, (lo, hi, _) in enumerate(rows)
                        if valid and min(valid).timestamp() < hi and max(valid).timestamp() >= lo]
        diagnostic["cards_with_span_interval_overlap"] += bool(span_matches)
        diagnostic["cards_spanning_multiple_intervals"] += len(span_matches) > 1
        diagnostic["cards_with_evidence_in_multiple_intervals"] += len(evidence_intervals) > 1
        diagnostic["cards_with_multiple_phase_names"] += len(phases) > 1
        for index in evidence_intervals:
            interval_cards[f"{scenario}:{index}:{rows[index][2]}"] += 1
    return {"sizes": sizes, "durations": durations, "diagnostics": dict(diagnostic),
            "cards_per_proxy_interval": dict(interval_cards)}


def compact_example(group: list[dict]) -> dict:
    times = [t for a in group if (t := _parse_timestamp(a.get("timestamp"))) is not None]
    positions = sorted({0, len(group) // 2, len(group) - 1})
    return {"scenario": group[0].get("scenario"), "alert_count": len(group),
            "duration_seconds": (max(times) - min(times)).total_seconds() if times else None,
            "event_types_top5": Counter(str(a.get("event_type") or "unknown") for a in group).most_common(5),
            "entity_counts": {field: len({a[field] for a in group if a.get(field)})
                              for field in ("host", "user", "source_ip", "destination_ip")},
            "selected_evidence": [{key: group[i].get(key) for key in (
                "evidence_ref", "alert_id", "timestamp", "source", "event_type", "host", "user",
                "source_ip", "destination_ip", "source_file", "source_record")}
                for i in positions]}


def compare_alerts(alerts: list[dict], configs: dict[str, GroupingConfig], intervals: dict | None = None) -> dict:
    results = {}
    baseline_largest = set()
    for name, config in configs.items():
        start = perf_counter()
        groups = correlate_alerts(alerts, config=config)
        elapsed = perf_counter() - start
        integrity = evidence_integrity(alerts, groups)
        if not integrity["passed"]:
            raise ValueError(f"Evidence preservation failed: {name}: {integrity}")
        measured = measure_groups(groups, intervals)
        largest = max(groups, key=len, default=[])
        if name == "baseline":
            baseline_largest = {a["evidence_ref"] for a in largest}
        fragments = [sum(a["evidence_ref"] in baseline_largest for a in group) for group in groups]
        fragments = [n for n in fragments if n]
        results[name] = {**measured, "config": config.as_dict(), "correlation_seconds": elapsed,
                         "evidence_check": integrity,
                         "largest_card_example": compact_example(largest) if largest else None,
                         "baseline_largest_card_fragments": {"cards": len(fragments),
                             "largest_fragment_alerts": max(fragments, default=0),
                             "singleton_fragments": sum(n == 1 for n in fragments)}}
        del groups
    return results


def aggregate(partitions: list[dict], name: str, labels_available: bool) -> dict:
    results = [partition["policies"][name] for partition in partitions]
    sizes = [v for row in results for v in row["sizes"]]
    durations = [v for row in results for v in row["durations"]]
    total = sum(sizes)
    descending = sorted(sizes, reverse=True)
    diagnostics = Counter()
    intervals = Counter()
    for row in results:
        diagnostics.update(row["diagnostics"])
        intervals.update(row["cards_per_proxy_interval"])
    return {"retained_alerts": total, "card_count": len(sizes), "card_size": quantiles(sizes),
            "duration_seconds": quantiles(durations),
            "concentration": {"largest_1_fraction": sum(descending[:1]) / total if total else 0,
                              "largest_4_fraction": sum(descending[:4]) / total if total else 0,
                              "largest_1_percent_cards_fraction": sum(descending[:math.ceil(len(sizes) * .01)]) / total if total else 0},
            "correlation_seconds": sum(row["correlation_seconds"] for row in results),
            "evidence_check": {"passed": all(row["evidence_check"]["passed"] for row in results),
                               **{key: sum(row["evidence_check"][key] for row in results)
                                  for key in ("missing", "unexpected_or_duplicated", "duplicate_input_refs")}},
            "timestamp_diagnostics": {key: diagnostics[key] for key in ("unknown_duration_cards", "invalid_timestamp_alerts")},
            "phase_diagnostics": dict(diagnostics) if labels_available else None,
            "cards_per_proxy_interval": dict(sorted(intervals.items())) if labels_available else None}
