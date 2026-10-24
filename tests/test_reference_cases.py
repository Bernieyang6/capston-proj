import copy

import pytest

from triage.reference_cases import maximum_alert_severity, to_reference_case, severity_sort_key


@pytest.mark.parametrize("values,expected,coverage", [
    (["low", "high", "medium"], "high", "complete"),
    (["critical", "low"], "critical", "complete"),
    ([None, "medium"], "medium", "partial"),
    ([None, "unknown"], None, "unavailable"),
    ([], None, "unavailable"),
])
def test_documented_maximum_rule_and_explicit_missing_adaptation(values, expected, coverage):
    score = maximum_alert_severity([{"severity": s} for s in values])
    assert score["severity"] == expected
    assert score["coverage"] == coverage
    assert score["known_alerts"] + score["unknown_alerts"] == len(values)


def test_volume_entities_and_technique_annotations_cannot_inflate_severity():
    assert maximum_alert_severity([{"severity": "low"}] * 1000)["severity"] == "low"
    assert maximum_alert_severity([{"severity": "high", "risk_score": 0}])["severity"] == "high"
    with pytest.raises(ValueError, match="Unrecognized"):
        maximum_alert_severity([{"severity": "HIGH-ish"}])


def test_projection_preserves_provenance_and_baseline_without_confirmation():
    card = {"scenario": "fixture", "incident_id": "incident-001", "alert_count": 2,
            "evidence": [{"evidence_ref": f"ref-{i}", "source": "wazuh", "severity": "medium",
                          "timestamp": "2022-01-01T00:00:00Z"} for i in range(2)],
            "time_start": "2022-01-01T00:00:00Z", "time_end": "2022-01-01T00:01:00Z",
            "entities": {"source_ip": ["192.0.2.1"], "host": ["192.0.2.2"], "user": ["alice"]},
            "risk_score": 90, "risk_level": "critical"}
    before = copy.deepcopy(card)
    case = to_reference_case(card, source_path="fixture.json", source_sha256="digest")
    assert card == before
    assert case["assessment"]["candidate_incident"] is True
    assert case["assessment"]["confirmation"] == "unconfirmed"
    assert case["legacy_baseline"]["risk_score"] == 90
    assert case["incident_severity"]["severity"] == "medium"
    assert case["case"]["startDate"] == 1640995200000
    assert "endDate" not in case["case"]
    assert len({a["sourceRef"] for a in case["alerts"]}) == 2
    assert case["alerts"][1]["evidence_locator"]["evidence_index"] == 1
    assert "ioc" not in case["observables"][0]
    assert {o["data"]: o["dataType"] for o in case["observables"]} == {
        "192.0.2.1": "ip", "192.0.2.2": "ip", "alice": "other"}
    card["incident_id"] = "incident-002"
    regrouped = to_reference_case(card, source_path="other.json", source_sha256="other")
    assert regrouped["alerts"][0]["sourceRef"] == case["alerts"][0]["sourceRef"]
    assert severity_sort_key(case) < (0, "unknown")


def test_projection_rejects_missing_or_duplicate_member_references():
    card = {"scenario": "fixture", "incident_id": "i", "alert_count": 2,
            "evidence": [{"evidence_ref": "duplicate"}] * 2}
    with pytest.raises(ValueError, match="unique"):
        to_reference_case(card, source_path="fixture", source_sha256="hash")
