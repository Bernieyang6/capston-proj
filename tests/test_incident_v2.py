"""Boundary, conservation, provenance, summary and diagnostic regressions."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import itertools
import json
from pathlib import Path
import random

import pytest

from triage.comparison import compare_alerts, evidence_integrity, experimental_configs, measure_groups, quantiles, transitive_chain
from triage.correlate import GroupingConfig, _parse_timestamp, correlate_alerts
from triage.deduplicate import deduplicate_alerts
from triage.main import run_pipeline, _write_cards
from triage.summarize import summarize_incidents
from triage.viewer import filter_cards, load_cards


def alert(name, minute=0, **fields):
    return {"alert_id": name, "scenario": "s", "timestamp": (
        datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=minute)
    ).isoformat(), **fields}


def groups(alerts, span=15, gap=15, entity="any"):
    return correlate_alerts(alerts, config=GroupingConfig("bounded", span, gap, entity))


def memberships(result):
    return {frozenset(a["alert_id"] for a in group) for group in result}


def test_transitive_chain_baseline_and_all_experimental_spans():
    alerts = transitive_chain()
    assert len(correlate_alerts(alerts)) == 1
    for span, expected_sizes in [(15, [2] * 6 + [1]), (30, [4, 4, 4, 1]), (60, [7, 6])]:
        result = groups(alerts, span)
        assert [len(g) for g in result] == expected_sizes
        assert Counter(a["alert_id"] for g in result for a in g) == Counter(a["alert_id"] for a in alerts)


def test_bridge_checks_entire_merged_component_duration():
    # At t=25 both previous links qualify, but the t=0 group cannot join.
    alerts = [alert("a", 0, host="old"), alert("b", 10, host="old"),
              alert("c", 20, user="alice"), alert("bridge", 25, host="old", user="alice")]
    assert memberships(groups(alerts, 20)) == {frozenset({"a", "b"}), frozenset({"c", "bridge"})}
    assert len(correlate_alerts(alerts)) == 1


def test_bridge_within_cap_merges_both_groups():
    alerts = [alert("a", 0, host="one"), alert("b", 10, user="alice"),
              alert("c", 15, host="one", user="alice")]
    assert len(groups(alerts, 15)) == 1


def test_inclusive_duration_and_gap_then_one_second_over():
    assert len(groups([alert("a", host="h"), alert("b", 15, host="h")])) == 1
    assert len(groups([alert("a", host="h"), alert("b", 15 + 1/60, host="h")], 60)) == 2
    assert len(groups([alert("a", host="h"), alert("b", 15 + 1/60, host="h")], 15, 60)) == 2
    assert len(groups([alert("a", host="h"), alert("b", 0, host="h")], 0, 0)) == 1
    assert len(groups([alert("a", host="h"), alert("b", 1/60, host="h")], 60, 0)) == 2


def test_strict_policy_shared_infrastructure_and_missing_fields():
    alerts = [alert("a", host="one", destination_ip="10.0.0.1"),
              alert("b", host="two", destination_ip="10.0.0.1"),
              alert("c", 1, host="one", destination_ip="10.0.0.1"),
              alert("d", 1, destination_ip="10.0.0.1")]
    assert len(groups(alerts)) == 1
    assert memberships(groups(alerts, entity="two_fields")) == {frozenset({"a", "c"}), frozenset({"b"}), frozenset({"d"})}
    # Two fields across different alerts in a component are not corroboration.
    assert len(groups([alert("x", host="h", user="u"), alert("y", host="h", source_ip="ip")], entity="two_fields")) == 2


@pytest.mark.parametrize("policy", ["any", "two_fields"])
def test_invalid_times_missing_entities_scenarios_and_ip_roles(policy):
    alerts = [alert("a", source_ip="same"), alert("b", destination_ip="same"),
              alert("c", host="h", user="u"), alert("d", scenario="other", host="h", user="u"),
              alert("e", timestamp="bad", host="h", user="u"), alert("f", timestamp=None, host="h", user="u"),
              alert("g", host=None, user=""), alert("h")]
    assert len(groups(alerts, entity=policy)) == len(alerts)


def test_grouping_deterministic_with_ties_and_nonunique_native_ids():
    alerts = [alert("same", host="h", user="u", message=str(i)) for i in range(5)] + transitive_chain()
    expected = [[a["evidence_ref"] for a in g] for g in groups(deduplicate_alerts(alerts))]
    for seed in range(10):
        shuffled = alerts[:]
        random.Random(seed).shuffle(shuffled)
        retained = deduplicate_alerts(shuffled)
        result = groups(retained)
        assert [[a["evidence_ref"] for a in g] for g in result] == expected
        assert evidence_integrity(retained, result)["passed"]


def test_baseline_matches_all_pairs_reference():
    rng = random.Random(12)
    alerts = [alert(str(i), rng.randrange(120), host=rng.choice([None, "h1", "h2"]),
                    user=rng.choice([None, "u1", "u2"]), scenario=rng.choice([None, "s1", "s2"])) for i in range(80)]
    components = [{a["alert_id"]} for a in alerts]
    for a, b in itertools.combinations(alerts, 2):
        if a["scenario"] != b["scenario"]:
            continue
        if abs((_parse_timestamp(a["timestamp"]) - _parse_timestamp(b["timestamp"])).total_seconds()) > 900:
            continue
        if not any(a.get(k) and a.get(k) == b.get(k) for k in ("host", "user", "source_ip", "destination_ip")):
            continue
        left = next(c for c in components if a["alert_id"] in c)
        right = next(c for c in components if b["alert_id"] in c)
        if left is not right:
            left.update(right)
            components.remove(right)
    assert memberships(correlate_alerts(alerts)) == {frozenset(c) for c in components}


def test_summary_evidence_support_and_unambiguous_attack_refs(tmp_path):
    alerts = deduplicate_alerts([alert("same", 5, host="h", event_type="powershell", severity="high"),
                                alert("same", 0, host="h", event_type="registry", severity=None)])
    config = GroupingConfig("bounded", 15)
    card = summarize_incidents(correlate_alerts(alerts, config=config), config=config)[0]
    assert card["duration_seconds"] == 300
    assert "2 observed alerts" in card["summary"]
    assert "user: unknown" in card["summary"]
    assert "registry (1)" in card["summary"] and "powershell (1)" in card["summary"]
    assert card["missing_fields"]["user"] == 2
    assert card["risk_score"] == 32 + 4 + 2 + 20
    refs = {a["evidence_ref"]: a for a in card["evidence"]}
    assert len(refs) == 2
    for annotation in card["attack_mappings"]:
        assert len(annotation["evidence_refs"]) == 1
        supporting = refs[annotation["evidence_refs"][0]]
        assert supporting["event_type"] == {"T1112": "registry", "T1059.001": "powershell"}[annotation["id"]]
    assert card["timeline"] == [a["evidence_ref"] for a in card["evidence"]]
    assert [a["timestamp"] for a in card["evidence"]] == sorted(a["timestamp"] for a in alerts)
    path = tmp_path / "cards.json"
    _write_cards([card], path)
    restored = json.loads(path.read_text())
    assert evidence_integrity(alerts, [c["evidence"] for c in restored])["passed"]
    assert restored[0]["grouping"] == config.as_dict()


def test_unknown_timestamp_is_not_zero_duration_and_dedup_respects_scenarios():
    cards = summarize_incidents(groups([alert("x", timestamp="invalid")]))
    assert cards[0]["duration_seconds"] is None
    assert cards[0]["time_start"] is None
    assert cards[0]["missing_fields"]["invalid_or_missing_timestamp"] == 1
    assert "unknown time range" in cards[0]["summary"]
    raw = {"id": "same"}
    retained = deduplicate_alerts([alert("x", raw=raw), alert("x", raw=raw, scenario="other")])
    assert len(retained) == 2
    assert len({a["evidence_ref"] for a in retained}) == 2


def test_phase_diagnostic_half_open_boundaries_and_unlabeled():
    alerts = [alert("a", 0), alert("b", 1), alert("c", 2)]
    start = _parse_timestamp(alerts[0]["timestamp"]).timestamp()
    result = measure_groups([alerts], {"s": [(start, start + 60, "phase1"), (start + 60, start + 120, "phase2")]})
    assert result["diagnostics"]["proxy_labeled_alerts"] == 2
    assert result["diagnostics"]["unlabeled_alerts"] == 1
    assert result["diagnostics"]["cards_with_multiple_phase_names"] == 1
    assert quantiles([1, 2, 3, 4]) == {"median": 2.5, "p95": 4, "max": 4}


def test_evidence_integrity_detects_substitution_and_duplication():
    retained = deduplicate_alerts([alert("a"), alert("b")])
    assert not evidence_integrity(retained, [[retained[0], retained[0]]])["passed"]
    assert evidence_integrity([], []) == {"missing": 0, "unexpected_or_duplicated": 0, "duplicate_input_refs": 0, "passed": True}


def test_demo_score_and_provenance_unchanged():
    root = Path(__file__).resolve().parents[1]
    loaded, retained, cards = run_pipeline(root / "data/sample_alerts.json", config=GroupingConfig("bounded", 15))
    assert (loaded, retained) == (6, 5)
    assert [c["risk_score"] for c in cards] == [82, 12]
    assert all(e["source_record"] >= 1 and e["raw_fingerprint"] for c in cards for e in c["evidence"])


@pytest.mark.parametrize("kwargs", [{"policy": "bounded"}, {"inactivity_minutes": -1}, {"inactivity_minutes": float("nan")},
                                    {"policy": "baseline", "max_duration_minutes": 15}, {"entity_policy": "other"}])
def test_invalid_configuration(kwargs):
    with pytest.raises(ValueError):
        GroupingConfig(**kwargs)


def test_empty_comparison_and_missing_viewer_fields(tmp_path):
    results = compare_alerts([], experimental_configs())
    assert all(row["evidence_check"]["passed"] for row in results.values())
    path = tmp_path / "empty.json"
    path.write_text("[]")
    assert load_cards(str(path)) == []
    assert filter_cards([{}], ["unknown"], ["unknown"]) == [(0, {})]
    assert filter_cards([{}], ["unknown"], ["unknown"], include_unknown_time=False) == []
    assert filter_cards([{"entities": {"host": ["Workstation"]}}], ["unknown"], ["unknown"], "station")


def test_randomized_bounded_invariants():
    rng = random.Random(37)
    alerts = deduplicate_alerts([alert(str(i), rng.randrange(300), scenario=rng.choice(["s1", "s2"]),
                                      host=rng.choice([None, "h1", "h2"]), user=rng.choice([None, "u1", "u2"]),
                                      source_ip=rng.choice([None, "ip1", "ip2"])) for i in range(300)])
    for config in experimental_configs().values():
        if config.policy == "baseline":
            continue
        result = correlate_alerts(alerts, config=config)
        assert evidence_integrity(alerts, result)["passed"]
        for group in result:
            assert len({a["scenario"] for a in group}) == 1
            times = sorted(_parse_timestamp(a["timestamp"]) for a in group)
            assert (times[-1] - times[0]).total_seconds() <= config.max_duration_minutes * 60
            assert all((b - a).total_seconds() <= config.inactivity_minutes * 60 for a, b in zip(times, times[1:]))


def test_strict_ip_roles_and_timezone_equivalence():
    alerts = [alert("a", host="h", source_ip="192.0.2.1"),
              alert("b", host="h", destination_ip="192.0.2.1")]
    assert len(groups(alerts, entity="two_fields")) == 2
    alerts[1]["source_ip"] = "192.0.2.1"
    alerts[1]["timestamp"] = "2025-12-31T19:00:00-05:00"
    assert len(groups(alerts, span=0, gap=0, entity="two_fields")) == 1
    assert _parse_timestamp("0001-01-01T00:00:00+23:00") is None
