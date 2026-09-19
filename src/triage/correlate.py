"""Conservative incident correlation based on time and shared entities."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping


ENTITY_FIELDS = ("host", "user", "source_ip", "destination_ip")


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _entities(alert: Mapping[str, Any]) -> set[tuple[str, str]]:
    return {(field, str(alert[field])) for field in ENTITY_FIELDS if alert.get(field) not in (None, "")}


def correlate_alerts(
    alerts: Iterable[Mapping[str, Any]], window_minutes: int = 15
) -> list[list[dict[str, Any]]]:
    """Group alerts only when a pair is within the window and shares a named entity.

    Connected qualifying pairs form an incident. Alerts with no qualifying neighbour
    deliberately remain single-alert incidents.
    """
    if window_minutes < 0:
        raise ValueError("window_minutes must be non-negative")
    ordered = sorted((dict(alert) for alert in alerts), key=lambda item: (str(item.get("timestamp") or ""), str(item.get("alert_id") or "")))
    timestamps = [_parse_timestamp(alert.get("timestamp")) for alert in ordered]
    parent = list(range(len(ordered)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    window_seconds = window_minutes * 60
    for current, timestamp in enumerate(timestamps):
        if timestamp is None:
            continue
        current_entities = _entities(ordered[current])
        if not current_entities:
            continue
        for previous in range(current - 1, -1, -1):
            prior_timestamp = timestamps[previous]
            if prior_timestamp is None:
                continue
            difference = (timestamp - prior_timestamp).total_seconds()
            if difference > window_seconds:
                break
            if _entities(ordered[previous]) & current_entities:
                union(previous, current)

    grouped: dict[int, list[dict[str, Any]]] = {}
    for index, alert in enumerate(ordered):
        grouped.setdefault(find(index), []).append(alert)
    return list(grouped.values())
