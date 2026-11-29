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


def deduplicate_alerts(
    alerts: Iterable[Mapping[str, Any]], *, keep_raw: bool = True,
) -> list[dict[str, Any]]:
    """Keep each canonical raw JSON object once per scenario, with a stable ref."""
    seen: set[tuple] = set()
    unique: list[dict[str, Any]] = []
    for alert in alerts:
        fingerprint = alert_fingerprint(alert)
        key = (alert.get("scenario"), fingerprint)
        if key not in seen:
            seen.add(key)
            retained = dict(alert)
            if not keep_raw:
                retained.pop("raw", None)
            retained["raw_fingerprint"] = fingerprint
            retained["evidence_ref"] = "evidence-" + hashlib.sha256(
                json.dumps(key, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            unique.append(retained)
    return unique
