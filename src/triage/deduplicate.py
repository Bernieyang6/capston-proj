"""Exact, deterministic alert de-duplication."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, Mapping


def alert_fingerprint(alert: Mapping[str, Any]) -> str:
    """Hash the original record using canonical JSON; no fuzzy matching is performed."""
    original = alert.get("raw", alert)
    encoded = json.dumps(original, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def deduplicate_alerts(alerts: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Keep the first occurrence of each byte-equivalent logical raw JSON object."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for alert in alerts:
        fingerprint = alert_fingerprint(alert)
        if fingerprint not in seen:
            seen.add(fingerprint)
            unique.append(alert if isinstance(alert, dict) else dict(alert))
    return unique
