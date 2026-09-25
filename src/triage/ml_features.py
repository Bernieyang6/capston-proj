"""Leakage-controlled features for nonempty, one-second alert windows."""

from __future__ import annotations

from bisect import bisect_right
from datetime import datetime, timezone
from typing import Any, Mapping


WINDOW_SECONDS = 1
FEATURE_NAMES = (
    "alert_count",
    "source_wazuh", "source_aminer", "source_other",
    "severity_unknown", "severity_low", "severity_medium", "severity_high", "severity_critical",
    "type_failed_login", "type_successful_login", "type_powershell", "type_registry", "type_new_user",
    "type_web_server", "type_multiple_web_server", "type_suricata_tls", "type_et_info", "type_et_policy",
    "type_aminer_detector", "type_other",
)
_POSITIONS = {name: i for i, name in enumerate(FEATURE_NAMES)}


def timestamp_second(value: str) -> int:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("A window timestamp must include a UTC offset")
    return int(parsed.astimezone(timezone.utc).timestamp())


def window_label(
    scenario: str, start: int, intervals: Mapping[str, list[tuple[float, float, str]]]
) -> str | None:
    """Label only if the entire completed window lies in one known interval."""
    rows = intervals.get(scenario, [])
    position = bisect_right([row[0] for row in rows], start) - 1
    if position < 0:
        return None
    lower, upper, attack = rows[position]
    return attack if lower <= start and start + WINDOW_SECONDS <= upper else None


def _event_family(event_type: Any) -> str:
    """Map volatile event text to fixed families, excluding embedded IPs/times."""
    value = str(event_type or "").lower()
    if value in {"failed_login", "successful_login", "powershell", "registry", "new_user"}:
        return value
    if value.startswith("multiple_web_server_"):
        return "multiple_web_server"
    if value.startswith("web_server_"):
        return "web_server"
    if value.startswith("suricata_tls_"):
        return "suricata_tls"
    if value.startswith("et_info_"):
        return "et_info"
    if value.startswith("et_policy_"):
        return "et_policy"
    if value.endswith("detector") and value.replace("_", "").isalpha():
        return "aminer_detector"
    return "other"


def empty_features() -> list[int]:
    return [0] * len(FEATURE_NAMES)


def add_alert(features: list[int], evidence: Mapping[str, Any]) -> None:
    """Read only source, severity, and event_type from a single current alert."""
    features[_POSITIONS["alert_count"]] += 1
    source = str(evidence.get("source") or "").lower()
    features[_POSITIONS[f"source_{source}" if source in {"wazuh", "aminer"} else "source_other"]] += 1
    severity = str(evidence.get("severity") or "unknown").lower()
    if severity not in {"low", "medium", "high", "critical"}:
        severity = "unknown"
    features[_POSITIONS[f"severity_{severity}"]] += 1
    features[_POSITIONS[f"type_{_event_family(evidence.get('event_type'))}"]] += 1
