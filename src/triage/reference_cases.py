"""Offline TheHive-style investigation records with maximum-alert severity.

This is a local projection, not a TheHive API import payload. No product service
is contacted. Source severity aggregation follows Kaspersky EDR Expert's rule;
unknown/partial inputs are explicitly an adaptation, never imputed as Low.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import hashlib
import ipaddress

SEVERITIES = ("low", "medium", "high", "critical")
SCORING_SOURCE = "https://support.kaspersky.com/kedr-expert/221314"
CASE_SOURCE = "https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/about-cases/"
ALERT_SOURCE = "https://docs.strangebee.com/thehive/user-guides/analyst-corner/alerts/about-alerts/"


def maximum_alert_severity(evidence):
    counts = Counter(str(row.get("severity") or "unknown").lower() for row in evidence)
    invalid = set(counts) - set(SEVERITIES) - {"unknown"}
    if invalid:
        raise ValueError(f"Unrecognized severity: {sorted(invalid)}")
    known = sum(counts[s] for s in SEVERITIES)
    severity = next((s for s in reversed(SEVERITIES) if counts[s]), None)
    return {
        "method": "maximum_linked_alert_severity", "source": SCORING_SOURCE,
        "severity": severity, "scale": list(SEVERITIES),
        "interpretation": "ordinal incident severity, not probability or analyst-assigned incident priority",
        "coverage": "complete" if known == len(evidence) and known else "partial" if known else "unavailable",
        "known_alerts": known, "unknown_alerts": len(evidence) - known,
        "severity_counts": dict(sorted(counts.items())),
        "adaptation": "Maximum over known source-normalized severities only; unknown stays missing."
        if known < len(evidence) or not evidence else None,
    }


def _milliseconds(value):
    if value is None:
        return None
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Case timestamps must include an offset")
    return int(stamp.timestamp() * 1000)


def to_reference_case(card, *, source_path, source_sha256):
    """Retain exact member locators and legacy scores without mutating the card."""
    evidence = card["evidence"]
    if not evidence or len(evidence) != card["alert_count"]:
        raise ValueError("Expected a nonempty, complete evidence list")
    if not card.get("scenario"):
        raise ValueError("Use v2/v3 cards with explicit scenario and evidence locators")
    identity = f"{card['scenario']}:{card['incident_id']}"
    score = maximum_alert_severity(evidence)
    alerts, seen = [], set()
    for index, row in enumerate(evidence):
        ref = row.get("evidence_ref")
        if not ref or ref in seen:
            raise ValueError("Evidence references must be present and unique within each case")
        seen.add(ref)
        # SourceRef remains stable when the same evidence is regrouped.
        source_ref = hashlib.sha256(f"{card['scenario']}:{ref}".encode()).hexdigest()
        alerts.append({"type": row.get("event_type") or "unknown",
                       "source": row.get("source") or "unknown", "sourceRef": source_ref,
                       "date": _milliseconds(row.get("timestamp")),
                       "title": row.get("event_type") or "Observed alert",
                       "description": row.get("message"),
                       "evidence_locator": {"card_file": source_path, "card_file_sha256": source_sha256,
                                            "incident_id": card["incident_id"], "evidence_index": index,
                                            "evidence_ref": ref, "source_file": row.get("source_file"),
                                            "source_record": row.get("source_record"),
                                            "raw_fingerprint": row.get("raw_fingerprint")}})
    observables = []
    for field, datatype in (("host", "hostname"), ("user", "other"),
                            ("source_ip", "ip"), ("destination_ip", "ip")):
        for value in sorted(card.get("entities", {}).get(field, [])):
            observed_type = datatype
            if field == "host":
                try:
                    ipaddress.ip_address(value)
                    observed_type = "ip"
                except ValueError:
                    pass
            # Do not mark merely observed entities as IOCs.
            observables.append({"dataType": observed_type, "data": value, "tags": [f"role:{field}"],
                                "assessment": "observed; IOC status not assessed"})
    return {
        "representation": "TheHive 5 case/linked-alert/observable local projection v1",
        "representation_sources": [CASE_SOURCE, ALERT_SOURCE],
        "local_id": identity,
        "case": {"title": f"Candidate incident {identity}",
                 "description": f"Automatically correlated group of {len(evidence)} observed alerts; requires investigation.",
                 "startDate": _milliseconds(card.get("time_start")),
                 "status": "New", "tags": [f"scenario:{card['scenario']}", "candidate-incident"],
                 "assignee": None},
        "assessment": {"candidate_incident": True, "confirmation": "unconfirmed",
                       "disposition": None, "business_impact": None, "asset_criticality": None,
                       "confidence": None, "analyst_priority": None,
                       "note": "New is local investigation workflow state, not evidence of confirmation."},
        "observed_time_end": card.get("time_end"),  # Not a case closure date.
        "incident_severity": score,
        "alerts": alerts, "observables": observables,
        "unconfirmed_technique_annotations": card.get("attack_mappings", []),
        "grouping": card.get("grouping"),
        "legacy_baseline": {key: card.get(key) for key in
                            ("risk_score", "risk_level", "risk_reason", "priority_method", "summary")},
        "unavailable_workflow_fields": ["closure date", "disposition", "assignee", "TLP", "PAP", "analyst tasks"],
    }


def severity_sort_key(case):
    """Sort rated records by ordinal severity, then stable ID; unknown is separate."""
    value = case["incident_severity"]["severity"]
    return (-(SEVERITIES.index(value) + 1) if value else 0, case["local_id"])
