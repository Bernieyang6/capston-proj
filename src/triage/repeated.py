"""Lossless presentation groups over existing incident evidence, never deduplication."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json

from .correlate import ENTITY_FIELDS, _parse_timestamp

SIGNATURE_FIELDS = ("source", "event_type", "severity", *ENTITY_FIELDS, "message", "detector_ids")
POLICY = "exact-observation-v1"


def signature_fields(alert: dict) -> dict:
    # No case folding, whitespace trimming, message templating, or coercion.
    # An absent key and JSON null mean unknown; empty strings remain distinct.
    return {field: alert.get(field) for field in SIGNATURE_FIELDS}


def signature_key(alert: dict) -> str:
    return json.dumps(signature_fields(alert), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def evidence_reference(evidence: list[dict], index: int) -> str:
    """Fallback is a card-local array locator, never an ambiguous native alert ID."""
    return evidence[index].get("evidence_ref") or f"evidence-index:{index}"


def chronological_indices(evidence: list[dict]) -> list[int]:
    maximum = datetime.max.replace(tzinfo=timezone.utc)
    return sorted(range(len(evidence)), key=lambda i: (
        _parse_timestamp(evidence[i].get("timestamp")) or maximum,
        evidence_reference(evidence, i), i,
    ))


def build_repeated_groups(evidence: list[dict]) -> list[dict]:
    """Each evidence position occurs exactly once; member lists are chronological.

    Group refs are hashes of the exact signature, scoped to the containing card.
    Arrays store integer evidence positions, not copies of evidence or long refs.
    """
    grouped = {}
    for index in chronological_indices(evidence):
        alert = evidence[index]
        key = signature_key(alert)
        if key not in grouped:
            grouped[key] = {"group_ref": "observation-" + hashlib.sha256(key.encode("utf-8")).hexdigest(),
                            "fields": signature_fields(alert), "alert_count": 0,
                            "time_first": None, "time_last": None, "unknown_timestamp_count": 0,
                            "member_indices": []}
        group = grouped[key]
        group["member_indices"].append(index)
        group["alert_count"] += 1
        instant = _parse_timestamp(alert.get("timestamp"))
        if instant is None:
            group["unknown_timestamp_count"] += 1
        else:
            timestamp = instant.isoformat().replace("+00:00", "Z")
            group["time_first"] = group["time_first"] or timestamp
            group["time_last"] = timestamp
    for group in grouped.values():
        members = group["member_indices"]
        positions = sorted({0, len(members) // 2, len(members) - 1})
        group["representative_evidence_refs"] = [evidence_reference(evidence, members[i]) for i in positions]
    return sorted(grouped.values(), key=lambda g: (-g["alert_count"], g["group_ref"]))


def repeated_summary(groups: list[dict], original_count: int) -> str:
    overview = (f"{original_count:,} original alerts; {len(groups):,} displayed observation groups. "
                "Matching observations are similar records, not necessarily the same underlying event.")
    if not groups:
        return overview
    parts = []
    for group in groups[:3]:
        fields = group["fields"]
        message = fields["message"]
        # Excerpts are display only. Exact text is retained in fields and evidence.
        excerpt = "unknown message" if message is None else str(message)
        if len(excerpt) > 120:
            excerpt = excerpt[:120] + "… [excerpt]"
        parts.append(f"{group['alert_count']:,} × {fields['source'] or 'unknown source'} / "
                     f"{fields['event_type'] or 'unknown event type'}: {excerpt!r} "
                     f"({group['time_first'] or 'unknown time'} to {group['time_last'] or 'unknown time'})")
    return overview + " Most frequent: " + "; ".join(parts) + ". All groups, including single observations, remain accessible."


def add_repeated_groups(card: dict) -> dict:
    """Return an additive v3 view, sharing original evidence without mutating it."""
    evidence = card.get("evidence") or []
    groups = build_repeated_groups(evidence)
    return {**card, "schema_version": 3, "repeated_grouping": {
        "policy": POLICY, "signature_fields": list(SIGNATURE_FIELDS),
        "membership": "zero-based indices into this card's unchanged evidence array",
        "reference_scope": "containing incident; missing evidence refs use evidence-index:<position>",
        "semantics": "similar observations, not deduplication or a claim of the same underlying event",
    }, "repeated_group_count": len(groups), "repeated_groups": groups,
        "repeated_summary": repeated_summary(groups, len(evidence))}


def validate_repeated_groups(card: dict) -> dict:
    """Validate complete membership, exact signatures, times and reliable refs."""
    evidence = card.get("evidence") or []
    groups = card.get("repeated_groups") or []
    seen = Counter()
    errors = Counter()
    refs = [evidence_reference(evidence, i) for i in range(len(evidence))]
    errors["duplicate_evidence_refs"] = len(refs) - len(set(refs))
    group_refs = [g.get("group_ref") for g in groups]
    errors["duplicate_group_refs"] = len(group_refs) - len(set(group_refs))
    for group in groups:
        members = group.get("member_indices") or []
        errors["count_mismatches"] += group.get("alert_count") != len(members)
        valid = []
        for index in members:
            if type(index) is not int or not 0 <= index < len(evidence):
                errors["invalid_member_indices"] += 1
                continue
            seen[index] += 1
            valid.append(index)
            errors["signature_mismatches"] += signature_fields(evidence[index]) != group.get("fields")
        expected_ref = "observation-" + hashlib.sha256(json.dumps(
            group.get("fields"), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")).hexdigest()
        errors["invalid_group_refs"] += group.get("group_ref") != expected_ref
        member_refs = {refs[i] for i in valid}
        errors["invalid_representative_refs"] += sum(ref not in member_refs for ref in group.get("representative_evidence_refs", []))
        times = [_parse_timestamp(evidence[i].get("timestamp")) for i in valid]
        known = [t for t in times if t is not None]
        utc = lambda t: t.isoformat().replace("+00:00", "Z") if t else None
        errors["timestamp_mismatches"] += (group.get("time_first") != utc(min(known) if known else None)
                                           or group.get("time_last") != utc(max(known) if known else None)
                                           or group.get("unknown_timestamp_count") != len(times) - len(known))
    errors["missing_members"] = len(evidence) - len(seen)
    errors["duplicate_members"] = sum(count - 1 for count in seen.values() if count > 1)
    errors["card_count_mismatches"] = card.get("alert_count", len(evidence)) != len(evidence)
    errors["group_count_mismatches"] = card.get("repeated_group_count") != len(groups)
    return {"passed": not any(errors.values()), **dict(errors)}


def member_page(card: dict, group: dict, page: int = 1, page_size: int = 100) -> list[dict]:
    """Dereference only the requested page; never materialize the full group."""
    if page < 1 or page_size < 1:
        raise ValueError("page and page_size must be positive")
    evidence = card.get("evidence") or []
    return [evidence[i] for i in group["member_indices"][(page - 1) * page_size:page * page_size]]
