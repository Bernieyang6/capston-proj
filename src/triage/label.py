"""Assign AIT-ADS attack phases by scenario and event time."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


def load_intervals(path: str | Path) -> dict[str, list[tuple[float, float, str]]]:
    """Read labels.csv, checking each scenario has non-overlapping half-open intervals."""
    intervals: dict[str, list[tuple[float, float, str]]] = {}
    with Path(path).open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != ["scenario", "attack", "start", "end"]:
            raise ValueError("Expected labels.csv columns: scenario,attack,start,end")
        for row in reader:
            scenario, attack = row["scenario"].strip(), row["attack"].strip()
            start, end = float(row["start"]), float(row["end"])
            if not scenario or not attack or start >= end:
                raise ValueError(f"Invalid label interval: {row}")
            intervals.setdefault(scenario, []).append((start, end, attack))
    for scenario, rows in intervals.items():
        rows.sort()
        for previous, current in zip(rows, rows[1:]):
            if current[0] < previous[1]:
                raise ValueError(f"Overlapping label intervals in {scenario}")
    return intervals


def attack_label(alert: Mapping[str, Any], intervals: Mapping[str, list[tuple[float, float, str]]]) -> str | None:
    """Return a phase for [start, end); None means unknown, not benign."""
    scenario, timestamp = alert.get("scenario"), alert.get("timestamp")
    if not scenario or not timestamp:
        return None
    try:
        instant = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        if instant.tzinfo is None:
            return None
        seconds = instant.astimezone(timezone.utc).timestamp()
    except (OverflowError, TypeError, ValueError):
        return None
    for start, end, attack in intervals.get(str(scenario), []):
        if start <= seconds < end:
            return attack
    return None
