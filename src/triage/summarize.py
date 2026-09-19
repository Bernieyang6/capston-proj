"""Create ranked, evidence-backed incident cards and simple ATT&CK explanations."""

from __future__ import annotations

from typing import Any, Iterable, Mapping


ATTACK_MAPPINGS = {
    "failed_login": ("T1110", "Brute Force"),
    "powershell": ("T1059.001", "PowerShell"),
    "new_user": ("T1136", "Create Account"),
    "registry": ("T1112", "Modify Registry"),
}
SEVERITY_SCORES = {"unknown": 1, "low": 2, "medium": 5, "high": 8, "critical": 10}


def _severity_score(alert: Mapping[str, Any]) -> int:
    value = str(alert.get("severity") or "unknown").lower()
    return SEVERITY_SCORES.get(value, SEVERITY_SCORES["unknown"])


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


def summarize_incidents(incidents: Iterable[Iterable[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    """Build sorted incident cards from correlated alert groups.

    The rule-based score deliberately exposes its ingredients: highest normalized
    severity, alert volume, distinct shared entities, and supporting ATT&CK matches.
    """
    cards: list[dict[str, Any]] = []
    for number, incident in enumerate(incidents, start=1):
        alerts = [dict(alert) for alert in incident]
        if not alerts:
            continue
        techniques: dict[str, dict[str, Any]] = {}
        evidence: list[dict[str, Any]] = []
        entities = {field: set() for field in ("host", "user", "source_ip", "destination_ip")}
        for alert in alerts:
            evidence.append(
                {
                    "alert_id": alert.get("alert_id"),
                    "timestamp": alert.get("timestamp"),
                    "source": alert.get("source"),
                    "event_type": alert.get("event_type"),
                    "severity": alert.get("severity"),
                    "message": alert.get("message"),
                }
            )
            for field, values in entities.items():
                if alert.get(field) not in (None, ""):
                    values.add(str(alert[field]))
            mapping = _attack_for_alert(alert)
            if mapping:
                technique_id, technique_name = mapping
                techniques.setdefault(
                    technique_id,
                    {"id": technique_id, "name": technique_name, "evidence_alert_ids": []},
                )["evidence_alert_ids"].append(alert.get("alert_id"))

        maximum_severity = max(_severity_score(alert) for alert in alerts)
        volume_score = min(20, max(0, len(alerts) - 1) * 4)
        entity_score = min(10, sum(bool(values) for values in entities.values()) * 2)
        technique_score = min(30, len(techniques) * 10)
        risk_score = min(100, maximum_severity * 4 + volume_score + entity_score + technique_score)
        cards.append(
            {
                "incident_id": f"incident-{number:03d}",
                "risk_score": risk_score,
                "risk_level": _risk_level(risk_score),
                "alert_count": len(alerts),
                "time_start": min(str(alert.get("timestamp") or "") for alert in alerts),
                "time_end": max(str(alert.get("timestamp") or "") for alert in alerts),
                "entities": {field: sorted(values) for field, values in entities.items() if values},
                "attack_mappings": list(techniques.values()),
                "evidence": evidence,
                "risk_reason": {
                    "maximum_severity": maximum_severity,
                    "alert_volume_points": volume_score,
                    "entity_points": entity_score,
                    "attack_mapping_points": technique_score,
                },
            }
        )
    return sorted(cards, key=lambda card: (-card["risk_score"], card["time_start"], card["incident_id"]))
