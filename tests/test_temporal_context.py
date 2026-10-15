"""Temporal causality, elapsed-time boundaries, population and fold contracts."""
import json

import numpy as np
import pytest

from triage import model_comparison as baseline
from triage.temporal_features import (
    HORIZONS, build_temporal_features, feature_names, historical_sums, load_temporal_features,
)
from triage.temporal_comparison import run_temporal_comparison
from triage.ml_features import add_alert, empty_features
from triage.temporal_validation import validate_feature_values, validate_temporal_comparison, transition_context, diagnose_transitions


@pytest.mark.parametrize("horizon", HORIZONS)
def test_exact_left_inclusive_right_exclusive_boundaries(horizon):
    t = 100
    seconds = np.array([t-horizon-1, t-horizon, t-1, t, t+1])
    counts = np.array([[80, 8], [20, 2], [30, 3], [50, 5], [90, 9]])
    values, _ = historical_sums(["a"] * 5, seconds, counts, (horizon,))
    np.testing.assert_array_equal(values[horizon][3], [50, 5])
    # Changing the current and future rows cannot affect current history.
    changed = counts.copy()
    changed[3:] *= 1000
    after, _ = historical_sums(["a"] * 5, seconds, changed, (horizon,))
    np.testing.assert_array_equal(values[horizon][3], after[horizon][3])


def test_irregular_seconds_scenario_isolation_and_partial_start():
    seconds = np.array([100, 0, 10, 99, 100, 105])
    counts = np.array([[1000], [1], [2], [3], [4], [5]])
    scenarios = ["other", "a", "a", "a", "a", "a"]
    history, audit = historical_sums(scenarios, seconds, counts, (10, 30))
    assert history[10][:, 0].tolist() == [0, 0, 1, 0, 3, 7]
    assert history[30][:, 0].tolist() == [0, 0, 1, 0, 3, 7]
    assert audit["scenarios"]["other"]["partial_history_windows"]["10"] == 1
    assert audit["scenarios"]["a"]["partial_history_windows"]["30"] == 2


def test_prefix_history_matches_brute_force_on_sparse_shuffled_rows():
    rng = np.random.default_rng(0)
    rows = [(s, int(t)) for s in ("a", "b", "c") for t in rng.choice(1000, 30, replace=False)]
    rng.shuffle(rows)
    scenarios, seconds = [s for s, _ in rows], np.array([t for _, t in rows])
    counts = rng.integers(0, 100, size=(len(rows), 21))
    actual, _ = historical_sums(scenarios, seconds, counts)
    for h in HORIZONS:
        for i, (s, t) in enumerate(rows):
            expected = counts[[j for j, (ss, tt) in enumerate(rows) if ss == s and t-h <= tt < t]].sum(axis=0)
            np.testing.assert_array_equal(actual[h][i], expected)


def row(scenario, t, label, count):
    features = empty_features()
    for _ in range(count):
        add_alert(features, {"source": "wazuh" if t % 2 else "aminer", "event_type": "failed_login", "severity": "high"})
    return {"scenario": scenario, "window_start_epoch": t, "label": label, "features": features}


@pytest.fixture
def windows(tmp_path):
    path = tmp_path / "windows.jsonl"
    rows = [row(s, t, None if t == 0 else ("a" if t % 2 else "b"), 7 if t == 0 else t + 1)
            for s in ("one", "two", "three") for t in (0, 1, 2, 10, 11, 31, 61)]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


def test_all_history_including_unlabeled_and_exact_current_identity_conservation(windows, tmp_path):
    artifact = tmp_path / "features.npz"
    audit = build_temporal_features(windows, artifact, "fixture")
    data = load_temporal_features(artifact, audit)
    original = baseline.load_windows(windows)
    assert data["labels"].tolist() == original.labels
    assert data["scenarios"].tolist() == original.scenarios
    assert data["window_start_epoch"].tolist() == original.identifiers
    np.testing.assert_array_equal(data["current"], original.x)
    index = original.identifiers.index(1)
    for h in HORIZONS:
        assert data[f"history_{h}"][index, 0] == 7  # Unlabeled t=0 must contribute.
        assert len(feature_names(h)) == 42
    assert len(feature_names(0)) == 21
    assert audit["unlabeled_history_windows"] == 3
    assert audit["current_identity_labels_features_equal_existing_loader"]
    repeated = tmp_path / "repeated.npz"
    repeat_audit = build_temporal_features(windows, repeated, "fixture")
    assert audit["array_sha256"] == repeat_audit["array_sha256"]


def test_future_data_perturbation_leaves_target_features_unchanged(windows, tmp_path):
    before_path, after_path = tmp_path / "before.npz", tmp_path / "after.npz"
    audit = build_temporal_features(windows, before_path, "fixture")
    before = load_temporal_features(before_path, audit)
    rows = [json.loads(line) for line in windows.read_text().splitlines()]
    # Completed target is [10,11); mutate every available row at/after its end.
    for r in rows:
        if r["window_start_epoch"] >= 11:
            r["features"] = [value * 100 for value in r["features"]]
            r["label"] = "changed_future_label"
    rows.append(row("one", 500, None, 300))
    windows.write_text("".join(json.dumps(r) + "\n" for r in rows))
    after_audit = build_temporal_features(windows, after_path, "fixture")
    after = load_temporal_features(after_path, after_audit)
    index = np.flatnonzero((before["scenarios"] == "one") & (before["window_start_epoch"] == 10))[0]
    for key in ("current", "history_10", "history_30", "history_60"):
        np.testing.assert_array_equal(before[key][index], after[key][index])


def test_labels_do_not_define_history_boundaries(windows, tmp_path):
    first = tmp_path / "first.npz"
    first_audit = build_temporal_features(windows, first, "fixture")
    original = load_temporal_features(first, first_audit)
    rows = [json.loads(line) for line in windows.read_text().splitlines()]
    for r in rows:
        if r["label"] is not None:
            r["label"] = "different_phase"
    windows.write_text("".join(json.dumps(r) + "\n" for r in rows))
    second = tmp_path / "second.npz"
    second_audit = build_temporal_features(windows, second, "fixture")
    updated = load_temporal_features(second, second_audit)
    for key in ("current", "history_10", "history_30", "history_60"):
        np.testing.assert_array_equal(original[key], updated[key])


def test_incomplete_input_is_not_assumed_zero(windows, tmp_path):
    with pytest.raises(ValueError, match="Incomplete/truncated"):
        build_temporal_features(windows, tmp_path / "features.npz", "incomplete-export")


def test_duplicate_seconds_rejected():
    with pytest.raises(ValueError, match="Duplicate window"):
        historical_sums(["a", "a"], np.array([1, 1]), np.array([[1], [2]]))


@pytest.fixture
def small_models(monkeypatch):
    factory = baseline.make_model
    def small(name):
        estimator = factory(name)
        if name == "random_forest":
            estimator.set_params(n_estimators=3)
        if name == "hist_gradient_boosting":
            estimator.set_params(max_iter=3, min_samples_leaf=2)
        return estimator
    monkeypatch.setattr(baseline, "make_model", small)


def test_12_combinations_train_only_preprocessing_coverage_and_baseline_match(windows, tmp_path, small_models):
    features, audit_path, predictions = tmp_path / "features.npz", tmp_path / "audit.json", tmp_path / "predictions.jsonl"
    audit = build_temporal_features(windows, features, "fixture")
    audit_path.write_text(json.dumps(audit))
    reference_path = tmp_path / "reference.json"
    reference = baseline.run_comparison(windows, tmp_path / "reference_predictions.jsonl")
    reference_path.write_text(json.dumps(reference))
    result = run_temporal_comparison(features, audit_path, predictions, reference_path)
    assert result["baseline_reproduction"]["all_match"]
    assert len(result["combinations"]) == 13  # 12 candidates + one count-rule reference.
    data = load_temporal_features(features, audit)
    expected = set(zip(data["scenarios"].tolist(), data["window_start_epoch"].tolist(), data["labels"].tolist()))
    rows = [json.loads(line) for line in predictions.read_text().splitlines()]
    for key, entry in result["combinations"].items():
        chosen = [r for r in rows if r["model"] == entry["model"] and r["horizon_seconds"] == entry["horizon_seconds"]]
        assert len(chosen) == len(expected)
        assert {(r["scenario"], r["window_start_epoch"], r["true_proxy_label"]) for r in chosen} == expected
        assert all(r["feature_set"] == entry["feature_set"] for r in chosen)
        if entry["model"] == "logistic_regression":
            h = entry["horizon_seconds"]
            x = np.concatenate([data["current"], data[f"history_{h}"]], axis=1) if h else data["current"]
            for fold in entry["folds"]:
                train = data["scenarios"] != fold["held_out_scenario"]
                np.testing.assert_allclose(fold["scaler"]["mean"], np.log1p(x[train]).mean(axis=0))
                assert fold["scaler"]["n_samples_seen"] == train.sum()
                labels = data["labels"][train].tolist()
                assert fold["class_weights"] == {label: len(labels)/(len(set(labels))*labels.count(label)) for label in set(labels)}
    repeat_path = tmp_path / "repeat.jsonl"
    repeated = run_temporal_comparison(features, audit_path, repeat_path, reference_path)
    assert predictions.read_bytes() == repeat_path.read_bytes()
    assert repeated["prediction_coverage"]["rows"] == len(expected) * 13
    metrics_path = tmp_path / "metrics.json"
    metrics_path.write_text(json.dumps(result))
    validated = validate_temporal_comparison(windows, features, audit_path, metrics_path, predictions,
                                             baseline_predictions_path=tmp_path / "reference_predictions.jsonl")
    assert validated["passed"] and validated["current_predictions_equal_previous_experiment"]
    result["combinations"]["past_10s/random_forest"]["pooled"]["accuracy"] = -1
    metrics_path.write_text(json.dumps(result))
    with pytest.raises(AssertionError):
        validate_temporal_comparison(windows, features, audit_path, metrics_path, predictions)
    # No temporal fitting is allowed after a changed current baseline metric.
    reference["models"]["random_forest"]["pooled"]["correct"] += 1
    reference_path.write_text(json.dumps(reference))
    with pytest.raises(ValueError, match="temporal fits not run"):
        run_temporal_comparison(features, audit_path, tmp_path / "bad.jsonl", reference_path)
    assert not (tmp_path / "bad.jsonl").exists()


def test_independent_feature_validation_catches_corrupted_history(windows, tmp_path):
    from triage.temporal_features import array_digest
    features = tmp_path / "features.npz"
    audit = build_temporal_features(windows, features, "fixture")
    result = validate_feature_values(windows, features, audit)
    assert result["historical_vectors_checked"] == 54
    assert all(n > 0 for n in result["labeled_windows_with_unlabeled_history"].values())
    data = load_temporal_features(features, audit)
    data["history_10"][0, 0] += 1
    # Even a self-consistent artifact/audit cannot pass the independent input check.
    np.savez_compressed(features, **data)
    audit["artifact"]["sha256"] = baseline.sha256(features)
    audit["array_sha256"] = {key: array_digest(value) for key, value in data.items()}
    with pytest.raises(AssertionError):
        validate_feature_values(windows, features, audit)


def test_transition_diagnostics_distinguish_adjacent_phase_and_unknown_gap(tmp_path):
    labels = tmp_path / "labels.csv"
    labels.write_text("scenario,attack,start,end\ns,a,0,10\ns,b,10,20\ns,c,50,60\n")
    identities, actual = [("s", 9), ("s", 10), ("s", 19), ("s", 50)], ["a", "b", "b", "c"]
    contexts = transition_context(identities, actual, labels)
    assert contexts[("s", 10)]["previous_phase"] == "a"
    assert contexts[("s", 50)]["previous_phase"] is None
    assert contexts[("s", 10)]["seconds_since_phase_start"] == 0
    def predictions(h, predicted):
        return [{"model": "logistic_regression", "feature_set": "current" if not h else "past_10s", "horizon_seconds": h,
                 "scenario": s, "window_start_epoch": t, "true_proxy_label": label, "predicted_label": p}
                for (s, t), label, p in zip(identities, actual, predicted)]
    result = diagnose_transitions({"current/logistic_regression": predictions(0, actual),
                                   "past_10s/logistic_regression": predictions(10, ["a", "a", "b", "c"])},
                                  ["a", "b", "c"], contexts)
    transition = result["past_10s/logistic_regression"]["within_history_horizon_after_contiguous_phase_change"]
    assert transition["n"] == 2  # Only the b interval; c follows an unlabeled gap.
    assert transition["baseline_correct"] == 2 and transition["temporal_correct"] == 1
    assert transition["temporal_predicts_previous_phase"] == 1
    assert transition["regressed_windows"] == 1
    assert transition["examples"]["new_previous_phase_errors"][0]["window_start_epoch"] == 10
