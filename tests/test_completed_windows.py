"""Window semantics, leakage boundaries, and conservation independent of models."""
import copy

import pytest

from triage.completed_windows import aggregate, interval_label
from triage.ml_features import add_alert, empty_features


def row(t, scenario="s", label=None, count=1):
    values = empty_features()
    for _ in range(count):
        add_alert(values, {"source": "wazuh", "severity": "high", "event_type": "failed_login"})
    return {"scenario": scenario, "window_start_epoch": t, "features": values, "label": label}


@pytest.mark.parametrize("duration", [1, 10, 30, 60])
def test_closed_nonoverlapping_bins_and_future_independence(duration):
    rows = [row(0), row(duration - 1)] if duration > 1 else [row(0)]
    rows += [row(duration), row(2 * duration - 1)] if duration > 1 else [row(1)]
    intervals = {"s": [(0, 2 * duration, "a")]}
    out, _ = aggregate(rows, duration, intervals)
    assert len(out) == 2
    assert out[0]["prediction_epoch"] == duration
    assert out[0]["features"][0] == (2 if duration > 1 else 1)
    changed = copy.deepcopy(rows)
    for r in changed:
        if r["window_start_epoch"] >= duration:
            r["features"] = row(0, count=20)["features"]
        r["label"] = "irrelevant"
    modified, _ = aggregate(changed, duration, intervals)
    assert modified[0] == out[0]


def test_gaps_edges_and_phase_boundary_not_majority_label():
    rows = [row(3), row(10, count=9), row(19), row(30), row(40)]
    out, audit = aggregate(rows, 10, {"s": [(0, 15, "a"), (15, 45, "b")]})
    assert [r["eligibility"] for r in out] == [
        "partial_observation_edge", "boundary_or_partial_label", "labeled", "partial_observation_edge"]
    a = audit["s"]
    assert a["empty_complete_bins"] == 1
    assert a["complete_bins"] == 3
    assert a["class_support"] == {"b": 1}
    assert a["intersecting_bins"] == sum(a["nonempty_by_eligibility"].values()) + 1
    assert sum(a["alerts_by_eligibility"].values()) == 13


def test_containment_half_open_gaps_and_fractional_boundaries():
    intervals = [(0, 10, "a"), (10, 20, "b"), (21, 30, "b")]
    assert interval_label(0, 10, intervals) == ("a", "labeled")
    assert interval_label(10, 10, intervals) == ("b", "labeled")
    assert interval_label(20, 10, intervals) == (None, "boundary_or_partial_label")
    assert interval_label(30, 10, intervals) == (None, "outside_labels")
    assert interval_label(0, 10, [(0.1, 10, "a")])[0] is None


def test_sources_scenarios_and_unlabeled_observations_are_preserved():
    rows = [row(i, s, None, i + 1) for s in ("a", "b") for i in range(10)]
    rows[0]["features"][1:4] = [0, 1, 0]  # AMiner in same scenario.
    out, _ = aggregate(list(reversed(rows)), 10, {s: [(0, 10, s)] for s in ("a", "b")})
    assert [r["features"][0] for r in out] == [55, 55]
    assert out[0]["features"][1:4] == [54, 1, 0]
    assert [r["label"] for r in out] == ["a", "b"]
    with pytest.raises(ValueError, match="Duplicate"):
        aggregate(rows + rows[:1], 10, {})
