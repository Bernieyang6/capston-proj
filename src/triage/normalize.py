"""Normalize heterogeneous alert records without discarding their source data."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from typing import Any, Mapping


CANONICAL_FIELDS = (
    "alert_id",
    "timestamp",
    "source",
    "event_type",
    "severity",
    "host",
    "user",
    "source_ip",
    "destination_ip",
    "message",
    "scenario",
    "raw",
    "detector_ids",
)


def _get(record: Mapping[str, Any], path: str) -> Any:
    """Return a nested value for a dotted path, or ``None`` when absent."""
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return None
        value = value[part]
    return value


def _first(record: Mapping[str, Any], *paths: str) -> Any:
    for path in paths:
        value = _get(record, path)
        if value not in (None, "", [], {}):
            return value
    return None


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        return "; ".join(str(item) for item in value) if value else None
    return str(value)


def _derived_alert_id(record: Mapping[str, Any], prefix: str) -> str:
    """Create a deterministic ID when a source record has no event identifier."""
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return f"{prefix}-{hashlib.sha256(encoded.encode('utf-8')).hexdigest()[:16]}"


def normalize_timestamp(value: Any) -> str | None:
    """Convert ISO-8601 or Unix-second timestamps to a UTC ISO-8601 string."""
    if value in (None, ""):
        return None
    if isinstance(value, list):
        value = value[0] if value else None
    if value in (None, ""):
        return None
    try:
        if isinstance(value, (int, float)) or str(value).replace(".", "", 1).isdigit():
            parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
        else:
            text = str(value).strip()
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            else:
                parsed = parsed.astimezone(timezone.utc)
        return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OverflowError, TypeError, ValueError):
        return None


def _ip(value: Any) -> str | None:
    """Accept an IP literal, including the IPv4:port form in Wazuh IDS data."""
    if value in (None, "", "?", "-"):
        return None
    text = str(value).strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if text.count(":") == 1:
        address, port = text.rsplit(":", 1)
        if port.isdigit():
            try:
                return str(ipaddress.ip_address(address))
            except ValueError:
                pass
    return None


def _severity_from_wazuh(level: Any) -> str:
    try:
        numeric = int(level)
    except (TypeError, ValueError):
        return "unknown"
    if numeric >= 12:
        return "critical"
    if numeric >= 8:
        return "high"
    if numeric >= 4:
        return "medium"
    return "low"


def _normalise_severity(value: Any, default: str = "unknown") -> str:
    if value is None:
        return default
    if isinstance(value, (int, float)) or str(value).strip().isdigit():
        return _severity_from_wazuh(value)
    text = str(value).lower()
    for severity in ("critical", "high", "medium", "low"):
        if severity in text:
            return severity
    return default


def _event_type(*values: Any) -> str:
    """Return an explainable, stable event class from available source text."""
    text = " ".join(_as_text(value) or "" for value in values).lower()
    if "powershell" in text:
        return "powershell"
    if "registry" in text:
        return "registry"
    if any(term in text for term in ("new user", "useradd", "account created", "create account")):
        return "new_user"
    if ("fail" in text or "invalid" in text) and any(
        term in text for term in ("login", "logon", "authentication", "password", "sshd")
    ):
        return "failed_login"
    if any(term in text for term in ("login succeeded", "successful login", "accepted password")):
        return "successful_login"
    cleaned = re.sub(r"[^a-z0-9]+", "_", text).strip("_")
    return cleaned[:80] if cleaned else "unknown"


def _aminer_raw_log(record: Mapping[str, Any]) -> str | None:
    logs = _get(record, "LogData.RawLogData")
    return _as_text(logs)


def _aminer_value_from_log(raw_log: str | None, key: str) -> str | None:
    if not raw_log:
        return None
    match = re.search(rf'\b{re.escape(key)}=(?:"([^"]+)"|\'([^\']+)\'|(\S+))', raw_log)
    if not match:
        return None
    value = next(part for part in match.groups() if part is not None)
    return None if value in {"?", "(none)", "-"} else value


def _normalise_generic(record: Mapping[str, Any], source: str, scenario: str | None) -> dict[str, Any]:
    timestamp = _first(record, "timestamp", "@timestamp", "time", "event.created")
    message = _first(record, "message", "description", "full_log", "event.original")
    event_type = _first(record, "event_type", "event.type") or _event_type(message)
    return {
        "alert_id": _as_text(_first(record, "alert_id", "id", "event.id")),
        "timestamp": normalize_timestamp(timestamp),
        "source": source,
        "event_type": _as_text(event_type) or "unknown",
        "severity": _normalise_severity(_first(record, "severity", "rule.level")),
        "host": _as_text(_first(record, "host", "host.name", "agent.name")),
        "user": _as_text(_first(record, "user", "user.name", "data.dstuser", "data.user")),
        "source_ip": _as_text(_first(record, "source_ip", "source.ip", "data.srcip", "data.src_ip")),
        "destination_ip": _as_text(
            _first(record, "destination_ip", "destination.ip", "data.dstip", "data.dest_ip")
        ),
        "message": _as_text(message),
        "scenario": scenario,
        "raw": dict(record),
    }


def _normalise_wazuh(record: Mapping[str, Any], scenario: str | None) -> dict[str, Any]:
    # The final fallbacks also make the CLI usable with already-canonical Wazuh
    # exports such as the bundled demo file.
    description = _first(record, "data.alert.signature", "rule.description", "description", "message", "decoder.name")
    full_log = _first(record, "full_log", "event.original", "message")
    message = _as_text(description or full_log)
    return {
        "alert_id": _as_text(_first(record, "id", "alert_id")) or _derived_alert_id(record, "wazuh"),
        "timestamp": normalize_timestamp(_first(record, "@timestamp", "timestamp", "data.timestamp", "event.created")),
        "source": "wazuh",
        "event_type": _as_text(_first(record, "event_type", "event.type"))
        or _event_type(description, full_log, _get(record, "rule.groups")),
        "severity": _normalise_severity(_first(record, "rule.level", "severity")),
        "host": _as_text(_first(record, "predecoder.hostname", "host.name", "host", "agent.ip"))
        or (_as_text(_get(record, "agent.name")) if _get(record, "agent.name") != "wazuh-client" else None),
        "user": _as_text(_first(record, "data.dstuser", "data.user", "data.srcuser", "data.audit.user", "user")),
        "source_ip": _ip(_first(record, "data.srcip", "data.src_ip", "data.source.ip", "source.ip", "source_ip")),
        "destination_ip": _ip(_first(record, "data.dstip", "data.dest_ip", "data.destination.ip", "destination_ip")),
        "message": message,
        "scenario": scenario,
        "raw": dict(record),
    }


def _normalise_aminer(record: Mapping[str, Any], scenario: str | None) -> dict[str, Any]:
    raw_log = _aminer_raw_log(record)
    component = _first(record, "AnalysisComponent.AnalysisComponentName", "AnalysisComponent.Message")
    message = " — ".join(part for part in (_as_text(component), raw_log) if part)
    remote_address = _aminer_value_from_log(raw_log, "addr")
    return {
        # AIT-ADS AMiner records expose AMiner.ID as a reporting-system ID, not a
        # unique alert ID. Derive a stable per-record ID when no alert ID exists.
        "alert_id": _as_text(_get(record, "AMiner.AlertID")) or _derived_alert_id(record, "aminer"),
        "timestamp": normalize_timestamp(
            _first(record, "LogData.Timestamps", "LogData.DetectionTimestamp", "timestamp", "@timestamp")
        ),
        "source": "aminer",
        "event_type": _as_text(_get(record, "AnalysisComponent.AnalysisComponentType")) or _event_type(component, raw_log),
        # AMiner detector scores are not Wazuh severity levels.
        "severity": None,
        # AMiner.ID is the reporting host's IP, not an alert ID.
        "host": _as_text(_get(record, "AMiner.ID")),
        "user": _aminer_value_from_log(raw_log, "acct") or _aminer_value_from_log(raw_log, "user"),
        "source_ip": _ip(remote_address),
        "destination_ip": None,
        "message": message or None,
        "scenario": scenario,
        "raw": dict(record),
    }


def normalize_alert(
    record: Mapping[str, Any], source: str | None = None, scenario: str | None = None
) -> dict[str, Any]:
    """Map one raw alert to the canonical schema and retain its unmodified payload."""
    inferred_source = (source or _first(record, "source") or "unknown").lower()
    inferred_scenario = scenario if scenario is not None else _as_text(_get(record, "scenario"))
    if inferred_source == "wazuh":
        normalized = _normalise_wazuh(record, inferred_scenario)
    elif inferred_source == "aminer":
        normalized = _normalise_aminer(record, inferred_scenario)
    else:
        normalized = _normalise_generic(record, inferred_source, inferred_scenario)
    # Additional observed identity context only: never replace event_type or
    # exact message text, both of which remain part of the presentation signature.
    if inferred_source == "wazuh":
        normalized["detector_ids"] = {
            name: _as_text(_get(record, path)) for name, path in (
                ("wazuh_rule", "rule.id"), ("suricata_gid", "data.alert.gid"),
                ("suricata_signature", "data.alert.signature_id"),
                ("suricata_revision", "data.alert.rev"),
            )
        }
    elif inferred_source == "aminer":
        normalized["detector_ids"] = {
            "aminer_component": _as_text(_get(record, "AnalysisComponent.AnalysisComponentIdentifier"))
        }
    else:
        normalized["detector_ids"] = record.get("detector_ids")
    return {field: normalized.get(field) for field in CANONICAL_FIELDS}
