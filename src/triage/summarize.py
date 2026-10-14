"""Deterministic observed-evidence summaries; scores are rule-based priorities."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Iterable, Mapping

from .correlate import ENTITY_FIELDS, GroupingConfig, _parse_timestamp
from .repeated import add_repeated_groups

ATTACK_MAPPINGS = {
    "failed_login": ("T1110", "Brute Force"),
    "powershell": ("T1059.001", "PowerShell"),
    "new_user": ("T1136", "Create Account"),
    "registry": ("T1112", "Modify Registry"),
}
SEVERITY_SCORES = {"unknown": 1, "low": 2, "medium": 5, "high": 8, "critical": 10}


def _severity_score(alert: Mapping[str, Any]) -> int:
    return SEVERITY_SCORES.get(str(alert.get("severity") or "unknown").lower(), 1)


def _attack_for_alert(alert: Mapping[str, Any]) -> tuple[str, str] | None:
    event_type = str(alert.get("event_type") or "").lower()
    message = str(alert.get("message") or "").lower()
    for marker, mapping in ATTACK_MAPPINGS.items():
        if marker == event_type or marker.replace("_", " ") in message:
            return mapping
    return None


def _risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _utc(value: datetime | None) -> str | None:
    return value.isoformat().replace("+00:00", "Z") if value else None


def summarize_incidents(
    incidents: Iterable[Iterable[Mapping[str, Any]]], *, config: GroupingConfig | None = None,
    include_repeated: bool = True,
) -> list[dict[str, Any]]:
    """Preserve v2 fields and scores, adding a separate v3 presentation layer.

    Evidence is the complete normalized detail (raw objects remain in source
    files). Timeline refs avoid duplicating messages in large JSON outputs.
    """
    cards = []
    fallback_occurrences: Counter[str] = Counter()
    for number, incident in enumerate(incidents, start=1):
        alerts = list(incident)
        if not alerts:
            continue
        techniques: dict[str, dict] = {}
        evidence = []
        entities: dict[str, set] = {field: set() for field in ENTITY_FIELDS}
        for alert in alerts:
            ref = alert.get("evidence_ref")
            if not ref:
                digest = hashlib.sha256(json.dumps(dict(alert), sort_keys=True, default=str).encode()).hexdigest()
                fallback_occurrences[digest] += 1
                ref = f"evidence-{digest}-{fallback_occurrences[digest]}"
            detail = {field: alert.get(field) for field in (
                "alert_id", "timestamp", "scenario", "source", "event_type", "severity", "message",
                *ENTITY_FIELDS, "source_file", "source_record", "raw_fingerprint", "detector_ids",
            )}
            detail["evidence_ref"] = ref
            evidence.append(detail)
            for field, values in entities.items():
                if alert.get(field) not in (None, ""):
                    values.add(str(alert[field]))
            mapping = _attack_for_alert(alert)
            if mapping:
                technique_id, technique_name = mapping
                annotation = techniques.setdefault(technique_id, {
                    "id": technique_id, "name": technique_name,
                    "basis": "deterministic event/message marker; not confirmed technique execution",
                    "evidence_alert_ids": [], "evidence_refs": [],
                })
                annotation["evidence_alert_ids"].append(alert.get("alert_id"))
                annotation["evidence_refs"].append(ref)

        maximum_time = datetime.max.replace(tzinfo=timezone.utc)
        evidence.sort(key=lambda row: (_parse_timestamp(row["timestamp"]) or maximum_time, row["evidence_ref"]))
        valid_times = [parsed for row in evidence if (parsed := _parse_timestamp(row["timestamp"])) is not None]
        start, end = (min(valid_times), max(valid_times)) if valid_times else (None, None)
        duration = (end - start).total_seconds() if start is not None else None
        scenarios = sorted({str(a["scenario"]) for a in alerts if a.get("scenario") is not None})
        scenario = scenarios[0] if len(scenarios) == 1 else None
        maximum_severity = max(_severity_score(alert) for alert in alerts)
        volume_score = min(20, max(0, len(alerts) - 1) * 4)
        entity_score = min(10, sum(bool(values) for values in entities.values()) * 2)
        technique_score = min(30, len(techniques) * 10)
        risk_score = min(100, maximum_severity * 4 + volume_score + entity_score + technique_score)
        missing = {field: sum(a.get(field) in (None, "") or
                              (field in {"source", "severity", "event_type"} and a.get(field) == "unknown")
                              for a in alerts)
                   for field in (*ENTITY_FIELDS, "scenario", "source", "severity", "event_type", "message")}
        missing["invalid_or_missing_timestamp"] = len(alerts) - len(valid_times)
        event_counts = Counter(str(a.get("event_type") or "unknown") for a in alerts)
        event_text = ", ".join(f"{name} ({count})" for name, count in sorted(event_counts.items(), key=lambda x: (-x[1], x[0]))[:3])
        if len(event_counts) > 3:
            event_text += f"; {len(event_counts) - 3} other event types"
        time_text = f"{_utc(start)} to {_utc(end)} ({duration:g} seconds)" if start else "an unknown time range"
        entity_text = "; ".join(f"{field}: " + (", ".join(sorted(values)[:3]) + (f" (+{len(values)-3} more)" if len(values) > 3 else "") if values else "unknown") for field, values in entities.items())
        summary = (f"Candidate incident in scenario {scenario or 'unknown'}: {len(alerts)} observed alerts over {time_text}. "
                   f"Observed event types: {event_text}. Entities — {entity_text}. "
                   f"Rule-based priority: {_risk_level(risk_score)} ({risk_score}/100); not an attack probability. "
                   "These observations do not establish causality or a confirmed attack.")
        if any(missing.values()):
            summary += " Missing evidence fields (alert counts): " + ", ".join(f"{k}={v}" for k, v in missing.items() if v) + "."
        cards.append({
            "schema_version": 2, "incident_id": f"incident-{number:03d}",
            "scenario": scenario, "candidate_incident": True,
            "risk_score": risk_score, "risk_level": _risk_level(risk_score), "priority_method": "rule-based",
            "alert_count": len(alerts), "time_start": _utc(start), "time_end": _utc(end),
            "duration_seconds": duration, "entities": {field: sorted(values) for field, values in entities.items()},
            "summary": summary, "missing_fields": missing, "event_type_counts": dict(sorted(event_counts.items())),
            "grouping": config.as_dict() if config else {"policy": "unspecified"},
            "attack_mappings": sorted(techniques.values(), key=lambda row: row["id"]), "evidence": evidence,
            "timeline": [row["evidence_ref"] for row in evidence],
            "risk_reason": {"maximum_severity": maximum_severity, "severity_points": maximum_severity * 4,
                            "alert_volume_points": volume_score, "entity_points": entity_score,
                            "attack_mapping_points": technique_score, "cap": 100},
        })
    if include_repeated:
        cards = [add_repeated_groups(card) for card in cards]
    return sorted(cards, key=lambda card: (-card["risk_score"], card["time_start"] or "", card["incident_id"]))
