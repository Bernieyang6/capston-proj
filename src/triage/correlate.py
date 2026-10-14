"""Deterministic connected-component correlation by scenario, time, and entity."""

from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import asdict, dataclass
from itertools import combinations
import json
import math
from typing import Any, Iterable, Mapping


ENTITY_FIELDS = ("host", "user", "source_ip", "destination_ip")


@dataclass(frozen=True)
class GroupingConfig:
    """Experimental bounded settings; baseline remains the compatibility default."""

    policy: str = "baseline"
    max_duration_minutes: float | None = None
    inactivity_minutes: float = 15
    entity_policy: str = "any"

    def __post_init__(self) -> None:
        if self.policy not in {"baseline", "bounded"}:
            raise ValueError("policy must be baseline or bounded")
        if self.entity_policy not in {"any", "two_fields"}:
            raise ValueError("entity_policy must be any or two_fields")
        for name, value in (("inactivity_minutes", self.inactivity_minutes),
                            ("max_duration_minutes", self.max_duration_minutes)):
            if value is not None and (not math.isfinite(value) or value < 0):
                raise ValueError(f"{name} must be finite and non-negative")
        if self.policy == "bounded" and self.max_duration_minutes is None:
            raise ValueError("bounded policy requires an experimental maximum duration")
        if self.policy == "baseline" and (self.max_duration_minutes is not None or self.entity_policy != "any"):
            raise ValueError("baseline requires no duration cap and entity_policy=any")

    def as_dict(self) -> dict:
        return asdict(self)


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
    except (OverflowError, TypeError, ValueError):
        return None


def _entities(alert: Mapping[str, Any]) -> set[tuple[str, str]]:
    return {(field, str(alert[field])) for field in ENTITY_FIELDS if alert.get(field) not in (None, "")}


def correlate_alerts(
    alerts: Iterable[Mapping[str, Any]], window_minutes: int = 15,
    *, config: GroupingConfig | None = None,
) -> list[list[dict[str, Any]]]:
    """Connect alerts in one scenario using indexed, chronological matching.

    For each (scenario, field, value), only the most recent alert needs checking:
    consecutive same-entity alerts within the window connect the same baseline
    component as every qualifying pair. Bounded mode greedily checks complete
    component spans; it does not backtrack after rejected merges. Strict mode
    indexes pairs of entity fields instead of individual fields.
    The time boundary is inclusive. Invalid times and alerts with no entities
    remain singletons.
    """
    config = config or GroupingConfig(inactivity_minutes=window_minutes)
    indexed = [
        (_parse_timestamp(alert.get("timestamp")), str(alert.get("alert_id") or ""),
         str(alert.get("evidence_ref") or json.dumps(dict(alert), sort_keys=True, default=str)), alert)
        for alert in alerts
    ]
    maximum_time = datetime.max.replace(tzinfo=timezone.utc)
    indexed.sort(key=lambda item: (item[0] is None, item[0] or maximum_time, item[1], item[2]))
    ordered = [item[3] for item in indexed]
    timestamps = [item[0] for item in indexed]
    parent = list(range(len(ordered)))
    rank = [0] * len(ordered)
    earliest = list(timestamps)

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root == right_root:
            return
        start = min(earliest[left_root], earliest[right_root])
        # Current is the newest alert; each union rechecks the entire component.
        if config.max_duration_minutes is not None and (
            timestamps[right] - start
        ).total_seconds() > config.max_duration_minutes * 60:
            return
        if rank[left_root] < rank[right_root]:
            left_root, right_root = right_root, left_root
        parent[right_root] = left_root
        earliest[left_root] = start
        if rank[left_root] == rank[right_root]:
            rank[left_root] += 1

    window_seconds = config.inactivity_minutes * 60
    latest: dict[tuple, int] = {}
    for current, timestamp in enumerate(timestamps):
        if timestamp is None:
            continue
        scenario = ordered[current].get("scenario")
        entities = sorted(_entities(ordered[current]))
        # Pair keys require corroboration on the SAME pair of alerts. IP roles
        # remain distinct; absent fields never match or trigger a fallback.
        keys = [(str(scenario) if scenario is not None else None, *match)
                for match in combinations(entities, 2 if config.entity_policy == "two_fields" else 1)]
        candidates = set()
        for key in keys:
            previous = latest.get(key)
            if previous is not None and (timestamp - timestamps[previous]).total_seconds() <= window_seconds:
                candidates.add(previous)
        # Deterministic greedy choice: most recent matching alert first. When a
        # capped merge is rejected, do not search older components for that key.
        for previous in sorted(candidates, reverse=True):
            union(previous, current)
        for key in keys:
            latest[key] = current

    grouped: dict[int, list[dict[str, Any]]] = {}
    for index, alert in enumerate(ordered):
        grouped.setdefault(find(index), []).append(alert if isinstance(alert, dict) else dict(alert))
    return list(grouped.values())
