"""Comparison contracts: identical populations, isolated fitting, honest metrics."""
import json
import importlib.util
from pathlib import Path

import numpy as np
import pytest
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
from threadpoolctl import threadpool_limits

from triage.ml_features import FEATURE_NAMES, add_alert, empty_features
from triage import model_comparison as comparison


def window(scenario, second, label, count=1):
    values = empty_features()
    for _ in range(count):
        add_alert(values, {"source": "wazuh" if second % 2 else "aminer",
                           "severity": "high", "event_type": "failed_login"})
    return {"scenario": scenario, "window_start_epoch": second, "label": label, "features": values}


@pytest.fixture
def windows(tmp_path):
    path = tmp_path / "windows.jsonl"
    rows = [window(s, i, "rare" if s == "third" and i == 0 else ("a" if i % 3 else "b"), i + 1)
            for s in ("first", "second", "third") for i in range(12)]
    rows += [window(s, 99, None, 500) for s in ("first", "second", "third")]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return path


@pytest.fixture
def small_models(monkeypatch):
    original = comparison.make_model
    def factory(name):
        model = original(name)
        if name == "random_forest":
            model.set_params(n_estimators=3)
        if name == "hist_gradient_boosting":
            model.set_params(max_iter=3, min_samples_leaf=2)
        return model
    monkeypatch.setattr(comparison, "make_model", factory)


def test_population_schema_and_unlabeled_exclusion(windows):
    data = comparison.load_windows(windows)
    assert data.x.shape == (36, 21)
    assert data.population["unlabeled"] == 3
    assert None not in data.labels
    assert max(data.x[:, 0]) == 12
    assert len(set(zip(data.scenarios, data.identifiers))) == 36


@pytest.mark.parametrize("damage", ["width", "order", "negative", "nonfinite", "count_sum", "duplicate", "empty"])
def test_reject_invalid_feature_table(windows, damage):
    rows = [json.loads(line) for line in windows.read_text().splitlines()]
    if damage == "width":
        rows[0]["features"].pop()
    elif damage == "order":
        rows[0]["feature_names"] = list(reversed(FEATURE_NAMES))
    elif damage == "negative":
        rows[0]["features"][0] = -1
    elif damage == "nonfinite":
        rows[0]["features"][0] = float("nan")
    elif damage == "count_sum":
        rows[0]["features"][1] += 1
    elif damage == "empty":
        rows[0]["features"] = [0] * 21
    else:
        rows.append(rows[0])
    windows.write_text("".join(json.dumps(row) + "\n" for row in rows))
    with pytest.raises(ValueError):
        comparison.load_windows(windows)


def test_training_only_scaler_weights_and_no_early_stopping(monkeypatch):
    x = np.array([[0, 1], [2, 4], [10, 20]], dtype=float)
    y = ["a", "a", "b"]
    with threadpool_limits(limits=1):
        _, scaler, audit = comparison.fit_fold("logistic_regression", x, y)
    np.testing.assert_allclose(scaler.mean_, np.log1p(x).mean(axis=0))
    assert audit["class_weights"] == {"a": 0.75, "b": 1.5}
    assert audit["scaler"]["n_samples_seen"] == 3
    before = scaler.mean_.copy()
    scaler.transform(np.log1p([[1000000, 1000000]]))
    np.testing.assert_array_equal(before, scaler.mean_)
    class Spy:
        def fit(self, values, labels, sample_weight):
            np.testing.assert_array_equal(values, x)
            assert labels == y
            np.testing.assert_allclose(sample_weight, [0.75, 0.75, 1.5])
    monkeypatch.setattr(comparison, "make_model", lambda name: Spy())
    _, tree_scaler, tree_audit = comparison.fit_fold("hist_gradient_boosting", x, y)
    assert tree_scaler is None
    assert tree_audit["class_weights"] == audit["class_weights"]


def test_fixed_model_configs_preserve_logistic_and_bound_compute():
    logistic = comparison.make_model("logistic_regression")
    assert logistic.get_params() == comparison.LogisticRegression(
        class_weight="balanced", max_iter=5000, solver="lbfgs", random_state=0).get_params()
    forest = comparison.make_model("random_forest")
    assert forest.n_jobs == 1 and forest.class_weight == "balanced"
    boosted = comparison.make_model("hist_gradient_boosting")
    assert boosted.early_stopping is False and boosted.class_weight is None
    assert all(comparison.make_model(name).random_state == 0
               for name in comparison.MODEL_NAMES if name != "alert_count_rule")


def test_isolation_coverage_absent_class_and_determinism(windows, tmp_path, small_models):
    prediction_path = tmp_path / "predictions.jsonl"
    result = comparison.run_comparison(windows, prediction_path)
    data = comparison.load_windows(windows)
    predictions = [json.loads(line) for line in prediction_path.read_text().splitlines()]
    expected = {(s, i, y) for s, i, y in zip(data.scenarios, data.identifiers, data.labels)}
    for name in comparison.MODEL_NAMES:
        actual = [p for p in predictions if p["model"] == name]
        assert len(actual) == len(expected)
        assert {(p["scenario"], p["window_start_epoch"], p["true_proxy_label"]) for p in actual} == expected
    for fold in result["folds"]:
        held_out = fold["held_out_scenario"]
        assert held_out not in fold["training_scenarios"]
        assert set(fold["training_scenarios"]) == set(data.scenarios) - {held_out}
        assert fold["train_windows"] == 24 and fold["test_windows"] == 12
        assert fold["test_source_alert_counts"]["source_wazuh"] > 0
        assert fold["test_source_alert_counts"]["source_aminer"] > 0
        training_x = data.x[[s != held_out for s in data.scenarios]]
        audit = fold["models"]["logistic_regression"]
        np.testing.assert_allclose(audit["scaler"]["mean"], np.log1p(training_x).mean(axis=0))
        if held_out == "third":
            assert fold["test_only_classes"] == ["rare"]
            assert "rare" not in audit["class_weights"]
            for name in comparison.MODEL_NAMES:
                rare = fold["models"][name]["metrics"]["per_class"]["rare"]
                assert rare["support"] == 1 and rare["f1"] == 0
        else:
            assert fold["missing_test_classes"] == ["rare"]
            assert audit["metrics"]["per_class"]["rare"]["f1"] is None
    repeat_path = tmp_path / "repeat.jsonl"
    repeated = comparison.run_comparison(windows, repeat_path)
    assert prediction_path.read_bytes() == repeat_path.read_bytes()
    assert result["prediction_coverage"]["passed"]
    for name in comparison.MODEL_NAMES:
        assert result["models"][name]["pooled"] == repeated["models"][name]["pooled"]


@pytest.mark.parametrize("name", comparison.MODEL_NAMES)
def test_single_class_training_is_explicit_and_scores_unseen_class(name):
    x = np.ones((3, 21))
    estimator, scaler, audit = comparison.fit_fold(name, x, ["only"] * 3)
    prediction = comparison.predict_fold(name, estimator, scaler, x[:1])
    assert prediction == ["only"]
    if name != "alert_count_rule":
        assert audit["status"] == "single_training_class_constant_fallback"
    scored = comparison.metrics(["unseen"], prediction, ["only", "unseen"])
    assert scored["macro_f1_present_classes"] == 0
    assert scored["per_class"]["only"]["f1"] is None


def test_metrics_match_independent_sklearn_and_pooled_is_not_fold_mean():
    actual, predicted, classes = ["a", "b", "b", "b"], ["a", "a", "a", "absent"], ["a", "absent", "b"]
    result = comparison.metrics(actual, predicted, classes)
    assert result["macro_f1_present_classes"] == round(f1_score(actual, predicted, labels=["a", "b"], average="macro", zero_division=0), 6)
    assert result["confusion_matrix"] == confusion_matrix(actual, predicted, labels=classes).tolist()
    assert result["accuracy"] == accuracy_score(actual, predicted)
    mean = np.mean([comparison.metrics(actual[:1], predicted[:1], classes)["macro_f1_present_classes"],
                    comparison.metrics(actual[1:], predicted[1:], classes)["macro_f1_present_classes"]])
    assert result["macro_f1_present_classes"] != mean
    assert result["per_class"]["absent"]["predicted"] == 1


def test_failed_fold_is_not_silently_dropped(windows, tmp_path, monkeypatch):
    def fail(*args):
        raise ValueError("deliberate fit failure")
    monkeypatch.setattr(comparison, "fit_fold", fail)
    with pytest.raises(RuntimeError, match="Failed fold first, model logistic_regression; no fold omitted"):
        comparison.run_comparison(windows, tmp_path / "predictions.jsonl")
    assert not (tmp_path / "predictions.jsonl").exists()


def test_no_labeled_scenario_cannot_silently_disappear(windows):
    with windows.open("a") as handle:
        handle.write(json.dumps(window("unknown", 0, None)) + "\n")
    with pytest.raises(ValueError, match="no labeled evaluation windows"):
        comparison.load_windows(windows)


def test_saved_results_reconcile_independently_and_detect_corruption(windows, tmp_path, small_models):
    predictions = tmp_path / "predictions.jsonl"
    result = comparison.run_comparison(windows, predictions)
    metrics_path = tmp_path / "metrics.json"
    metrics_path.write_text(json.dumps(result))
    script = Path(__file__).resolve().parents[1] / "scripts" / "validate_model_comparison.py"
    spec = importlib.util.spec_from_file_location("validate_comparison", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    validated = module.validate(windows, metrics_path, predictions, rebuilt_path=windows)
    assert validated["validation_passed"] and validated["prediction_rows"] == 144
    result["models"]["random_forest"]["pooled"]["macro_f1_present_classes"] = 9
    metrics_path.write_text(json.dumps(result))
    with pytest.raises(AssertionError):
        module.validate(windows, metrics_path, predictions)


def test_baseline_reconciliation_reports_mismatch(windows, tmp_path, small_models):
    result = comparison.run_comparison(windows, tmp_path / "predictions.jsonl")
    def old_shape(metrics):
        return {k: v for k, v in metrics.items() if k != "accuracy"}
    reference = {key: result[key] for key in ("classes", "feature_names", "windows_sha256", "window_population", "versions")}
    reference["pooled"] = {old: old_shape(result["models"][new]["pooled"]) for old, new in
                           (("model", "logistic_regression"), ("rule", "alert_count_rule"))}
    reference["folds"] = [{**{key: fold[key] for key in ("held_out_scenario", "train_windows", "test_windows")},
                           "model": old_shape(fold["models"]["logistic_regression"]["metrics"]),
                           "rule": old_shape(fold["models"]["alert_count_rule"]["metrics"])} for fold in result["folds"]]
    assert comparison.baseline_check(result, reference)["all_match"]
    reference["pooled"]["model"]["correct"] += 1
    check = comparison.baseline_check(result, reference)
    assert not check["all_match"] and not check["checks"]["logistic_regression"]
