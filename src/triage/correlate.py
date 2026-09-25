"""Deterministic connected-component correlation by scenario, time, and entity."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping


ENTITY_FIELDS = ("host", "user", "source_ip", "destination_ip")


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return (
            parsed.replace(tzinfo=timezone.utc)
            if parsed.tzinfo is None
            else parsed.astimezone(timezone.utc)
        )
    except (TypeError, ValueError):
        return None


def _entities(alert: Mapping[str, Any]) -> set[tuple[str, str]]:
    return {(field, str(alert[field])) for field in ENTITY_FIELDS if alert.get(field) not in (None, "")}


def correlate_alerts(
    alerts: Iterable[Mapping[str, Any]], window_minutes: int = 15
) -> list[list[dict[str, Any]]]:
    """Connect alerts in one scenario when they share an entity within the window.

    For each (scenario, field, value), only the most recent alert needs checking:
    consecutive same-entity alerts within the window connect the same component
    as every qualifying pair. This avoids a quadratic scan of dense windows.
    The time boundary is inclusive. Invalid times and alerts with no entities
    remain singletons.
    """
    if window_minutes < 0:
        raise ValueError("window_minutes must be non-negative")
    indexed = [
        (_parse_timestamp(alert.get("timestamp")), str(alert.get("alert_id") or ""), index, alert)
        for index, alert in enumerate(alerts)
    ]
    maximum_time = datetime.max.replace(tzinfo=timezone.utc)
    indexed.sort(key=lambda item: (item[0] is None, item[0] or maximum_time, item[1], item[2]))
    ordered = [item[3] for item in indexed]
    timestamps = [item[0] for item in indexed]
    parent = list(range(len(ordered)))
    rank = [0] * len(ordered)

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root == right_root:
            return
        if rank[left_root] < rank[right_root]:
            left_root, right_root = right_root, left_root
        parent[right_root] = left_root
        if rank[left_root] == rank[right_root]:
            rank[left_root] += 1

    window_seconds = window_minutes * 60
    latest: dict[tuple[str | None, str, str], int] = {}
    for current, timestamp in enumerate(timestamps):
        if timestamp is None:
            continue
        scenario = ordered[current].get("scenario")
        for field, value in _entities(ordered[current]):
            key = (str(scenario) if scenario is not None else None, field, value)
            previous = latest.get(key)
            if previous is not None and (timestamp - timestamps[previous]).total_seconds() <= window_seconds:
                union(previous, current)
            latest[key] = current

    grouped: dict[int, list[dict[str, Any]]] = {}
    for index, alert in enumerate(ordered):
        grouped.setdefault(find(index), []).append(alert if isinstance(alert, dict) else dict(alert))
    return list(grouped.values())
