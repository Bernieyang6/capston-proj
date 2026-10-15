"""Independent rolling history and sklearn prediction checks; post-hoc diagnostics.

Attack intervals are read only by these diagnostics, never by temporal fitting.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict, deque
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from triage.label import load_intervals
from triage.ml_features import FEATURE_NAMES
from triage.model_comparison import sha256
from triage.temporal_features import HORIZONS, load_temporal_features
from triage.temporal_comparison import MODELS, combination_key, feature_set


def validate_feature_values(windows_path: Path, features_path: Path, audit: dict) -> dict:
    """Reconstruct saved histories using deques, not prefix sums/searchsorted."""
    assert sha256(windows_path) == audit["windows_sha256"], "Input hash changed"
    data = load_temporal_features(features_path, audit)
    identities = list(zip(data["scenarios"].tolist(), data["window_start_epoch"].tolist(), strict=True))
    index = {identity: i for i, identity in enumerate(identities)}
    assert len(index) == len(identities)
    by_scenario = defaultdict(list)
    seen, original_labeled_order = set(), []
    population = Counter()
    with windows_path.open() as handle:
        for line in handle:
            row = json.loads(line)
            key = (row["scenario"], row["window_start_epoch"])
            assert key not in seen
            seen.add(key)
            values = np.asarray(row["features"], dtype=np.int64)
            assert values.shape == (21,)
            population[row["label"] or "unlabeled"] += 1
            if row["label"] is not None:
                original_labeled_order.append(key)
                i = index[key]
                assert data["labels"][i] == row["label"]
                np.testing.assert_array_equal(data["current"][i], values)
            by_scenario[key[0]].append((key[1], values, row["label"] is None))
    assert original_labeled_order == identities, "Labeled identities or their order changed"
    assert dict(population) == audit["window_population"]
    assert len(seen) == audit["all_windows"]
    with_unlabeled = {str(h): 0 for h in HORIZONS}
    for scenario, rows in by_scenario.items():
        queues = {h: deque() for h in HORIZONS}
        rolling = {h: np.zeros(21, dtype=np.int64) for h in HORIZONS}
        unknown = {h: 0 for h in HORIZONS}
        for t, values, unlabeled in sorted(rows, key=lambda row: row[0]):
            for h in HORIZONS:
                while queues[h] and queues[h][0][0] < t - h:
                    _, expired, was_unlabeled = queues[h].popleft()
                    rolling[h] -= expired
                    unknown[h] -= int(was_unlabeled)
                if not unlabeled:
                    np.testing.assert_array_equal(data[f"history_{h}"][index[(scenario, t)]], rolling[h])
                    with_unlabeled[str(h)] += int(unknown[h] > 0)
                queues[h].append((t, values, unlabeled))
                rolling[h] += values
                unknown[h] += int(unlabeled)
    return {"passed": True, "labeled_current_vectors_checked": len(index),
            "historical_vectors_checked": len(index) * len(HORIZONS),
            "all_source_windows_used": len(seen), "labeled_windows_with_unlabeled_history": with_unlabeled,
            "method": "Independent per-scenario timestamp-sorted deques; expire t'<t-H, compare before adding current row. Exact identities, labels, input order and all 21 current feature values checked against source JSONL."}


def independent_metrics(actual: list[str], predicted: list[str], classes: list[str]) -> dict:
    if not actual:
        return {"n": 0, "correct": 0, "accuracy": None, "macro_f1_present_classes": None,
                "per_class": {c: {"support": 0, "predicted": 0, "precision": None, "recall": None, "f1": None} for c in classes},
                "confusion_matrix": [[0] * len(classes) for _ in classes]}
    assert len(actual) == len(predicted) and set(actual) | set(predicted) <= set(classes)
    p, r, f, support = precision_recall_fscore_support(actual, predicted, labels=classes, zero_division=0)
    correct = sum(a == b for a, b in zip(actual, predicted, strict=True))
    predicted_counts = Counter(predicted)
    return {
        "n": len(actual), "correct": correct, "accuracy": correct / len(actual),
        "macro_f1_present_classes": round(float(np.mean(f[support > 0])), 6),
        "per_class": {name: {"support": int(support[i]), "predicted": predicted_counts[name],
                             **{field: round(float(values[i]), 6) if support[i] else None
                                for field, values in (("precision", p), ("recall", r), ("f1", f))}}
                      for i, name in enumerate(classes)},
        "confusion_matrix": confusion_matrix(actual, predicted, labels=classes).tolist(),
    }


def transition_context(identities: list[tuple[str, int]], labels: list[str], labels_path: Path) -> dict:
    """Describe time since interval start and the immediately preceding phase.

    A previous phase is named only when its interval abuts the current interval.
    A gap is unknown, not benign. This metadata is never a model input.
    """
    intervals = load_intervals(labels_path)
    contexts = {}
    for identity, actual in zip(identities, labels, strict=True):
        scenario, t = identity
        rows = intervals[scenario]
        position = bisect_right([r[0] for r in rows], t) - 1
        assert position >= 0
        start, end, label = rows[position]
        assert label == actual and start <= t and t + 1 <= end
        age = t - start
        previous = rows[position-1] if position else None
        previous_label = previous[2] if previous and previous[1] == start and previous[2] != actual else None
        band = "0_to_10s" if age < 10 else "10_to_30s" if age < 30 else "30_to_60s" if age < 60 else "60s_or_later"
        contexts[identity] = {"seconds_since_phase_start": age, "band": band, "previous_phase": previous_label}
    return contexts


def diagnose_transitions(predictions: dict, classes: list[str], contexts: dict) -> dict:
    result = {}
    for key, rows in predictions.items():
        metadata = rows[0]
        horizon, model = metadata["horizon_seconds"], metadata["model"]
        base_rows = predictions[combination_key(model, 0)]
        base = {(r["scenario"], r["window_start_epoch"]): r["predicted_label"] for r in base_rows}
        band_metrics = {}
        for band in ("0_to_10s", "10_to_30s", "30_to_60s", "60s_or_later"):
            selected = [r for r in rows if contexts[(r["scenario"], r["window_start_epoch"])]["band"] == band]
            band_metrics[band] = independent_metrics([r["true_proxy_label"] for r in selected], [r["predicted_label"] for r in selected], classes)
        entry = {"fixed_time_since_start_bands": band_metrics}
        if horizon:
            selected = [r for r in rows if (context := contexts[(r["scenario"], r["window_start_epoch"])])["previous_phase"]
                        and context["seconds_since_phase_start"] < horizon]
            counts = Counter()
            examples = {"new_previous_phase_errors": [], "new_correct_predictions": []}
            for r in selected:
                identity = (r["scenario"], r["window_start_epoch"])
                context = contexts[identity]
                old, new, actual = base[identity], r["predicted_label"], r["true_proxy_label"]
                counts["baseline_correct"] += int(old == actual)
                counts["temporal_correct"] += int(new == actual)
                counts["baseline_predicts_previous_phase"] += int(old == context["previous_phase"])
                counts["temporal_predicts_previous_phase"] += int(new == context["previous_phase"])
                counts["improved_windows"] += int(new == actual and old != actual)
                counts["regressed_windows"] += int(old == actual and new != actual)
                example = {**r, "baseline_prediction": old, **context}
                if old == actual and new == context["previous_phase"] and len(examples["new_previous_phase_errors"]) < 3:
                    examples["new_previous_phase_errors"].append(example)
                if old != actual and new == actual and len(examples["new_correct_predictions"]) < 3:
                    examples["new_correct_predictions"].append(example)
            entry["within_history_horizon_after_contiguous_phase_change"] = {"n": len(selected), **dict(counts), "examples": examples}
        result[key] = entry
    return result


def validate_temporal_comparison(windows_path: Path, features_path: Path, audit_path: Path,
                                 metrics_path: Path, predictions_path: Path,
                                 labels_path: Path | None = None,
                                 baseline_predictions_path: Path | None = None) -> dict:
    audit = json.loads(audit_path.read_text())
    report = json.loads(metrics_path.read_text())
    feature_check = validate_feature_values(windows_path, features_path, audit)
    data = load_temporal_features(features_path, audit)
    assert report["windows_sha256"] == audit["windows_sha256"]
    assert report["feature_audit"]["sha256"] == sha256(audit_path)
    assert report["prediction_coverage"]["sha256"] == sha256(predictions_path)
    assert report["feature_sets"]["current"]["names"] == list(FEATURE_NAMES)
    identities = list(zip(data["scenarios"].tolist(), data["window_start_epoch"].tolist(), strict=True))
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    classes = sorted(set(expected.values()))
    assert classes == report["classes"]
    predictions = defaultdict(list)
    with predictions_path.open() as handle:
        for line in handle:
            row = json.loads(line)
            key = combination_key(row["model"], row["horizon_seconds"])
            assert row["feature_set"] == feature_set(row["horizon_seconds"])
            assert row["true_proxy_label"] == expected[(row["scenario"], row["window_start_epoch"])]
            predictions[key].append(row)
    expected_combinations = {combination_key(m, h) for m in MODELS for h in (0, *HORIZONS)} | {combination_key("alert_count_rule", 0)}
    assert set(predictions) == set(report["combinations"]) == expected_combinations
    for fold in report["folds"]:
        held_out = fold["held_out_scenario"]
        assert set(fold["training_scenarios"]) == set(data["scenarios"]) - {held_out}
        train = data["scenarios"] != held_out
        assert fold["train_windows"] == int(train.sum())
        assert fold["test_windows"] == int((~train).sum())
        assert fold["train_class_support"] == dict(Counter(data["labels"][train].tolist()))
        assert fold["test_class_support"] == dict(Counter(data["labels"][~train].tolist()))
    for key, entry in report["combinations"].items():
        rows = predictions[key]
        actual_identities = [(r["scenario"], r["window_start_epoch"]) for r in rows]
        assert len(actual_identities) == len(expected) and set(actual_identities) == set(expected)
        assert entry["pooled"] == independent_metrics([r["true_proxy_label"] for r in rows], [r["predicted_label"] for r in rows], classes)
        h = entry["horizon_seconds"]
        x = np.concatenate([data["current"], data[f"history_{h}"]], axis=1) if h else data["current"]
        assert entry["feature_count"] == x.shape[1] == (42 if h else 21)
        assert {f["held_out_scenario"] for f in entry["folds"]} == set(data["scenarios"])
        assert len(entry["folds"]) == len(set(data["scenarios"]))
        for fold in entry["folds"]:
            scenario = fold["held_out_scenario"]
            selected = [r for r in rows if r["scenario"] == scenario]
            assert fold["metrics"] == independent_metrics([r["true_proxy_label"] for r in selected], [r["predicted_label"] for r in selected], classes)
            train = data["scenarios"] != scenario
            training_labels = data["labels"][train].tolist()
            counts = Counter(training_labels)
            if entry["model"] != "alert_count_rule":
                assert fold["class_weights"] == {c: len(training_labels) / (len(counts) * n) for c, n in counts.items()}
            if "scaler" in fold:
                transformed = np.log1p(x[train])
                np.testing.assert_allclose(fold["scaler"]["mean"], transformed.mean(axis=0))
                scale = transformed.std(axis=0)
                scale[scale < 1e-12] = 1.0
                np.testing.assert_allclose(fold["scaler"]["scale"], scale)
                assert fold["scaler"]["n_samples_seen"] == int(train.sum())
        assert entry["mean_scenario_macro_f1"] == np.mean([f["metrics"]["macro_f1_present_classes"] for f in entry["folds"]])
        for suffix, base_key in (("same_model_current", combination_key(entry["model"], 0)),
                                 ("original_logistic", combination_key("logistic_regression", 0))):
            base = report["combinations"][base_key]
            delta = entry[f"delta_vs_{suffix}"]
            assert delta["pooled_macro_f1"] == entry["pooled"]["macro_f1_present_classes"] - base["pooled"]["macro_f1_present_classes"]
            assert delta["pooled_accuracy"] == entry["pooled"]["accuracy"] - base["pooled"]["accuracy"]
            assert delta["per_class_f1"] == {c: entry["pooled"]["per_class"][c]["f1"] - base["pooled"]["per_class"][c]["f1"] for c in classes}
            assert delta["scenario_macro_f1"] == {f["held_out_scenario"]: f["metrics"]["macro_f1_present_classes"] - b["metrics"]["macro_f1_present_classes"] for f, b in zip(entry["folds"], base["folds"], strict=True)}
    result = {"passed": True, "feature_validation": feature_check,
              "prediction_rows_checked": sum(map(len, predictions.values())),
              "models_and_feature_sets_checked": len(predictions),
              "metrics_sha256": sha256(metrics_path), "predictions_sha256": sha256(predictions_path),
              "checks": ["Complete unique prediction identities and labels", "All pooled/fold confusion matrices, accuracy, precision, recall, F1, support via sklearn", "Training-only class weights and scaler statistics", "Pooled versus mean scenario macro F1", "Deltas versus same model current features and original LR"]}
    if baseline_predictions_path is not None:
        current = {(r["model"], r["scenario"], r["window_start_epoch"]): (r["true_proxy_label"], r["predicted_label"])
                   for key, rows in predictions.items() if key.startswith("current/") for r in rows}
        with baseline_predictions_path.open() as handle:
            old_rows = [json.loads(line) for line in handle]
        old = {(r["model"], r["scenario"], r["window_start_epoch"]): (r["true_proxy_label"], r["predicted_label"]) for r in old_rows}
        assert len(old_rows) == len(old) and current == old
        result["current_predictions_equal_previous_experiment"] = True
    if labels_path is not None:
        contexts = transition_context(identities, data["labels"].tolist(), labels_path)
        result["transition_diagnostics"] = diagnose_transitions(predictions, classes, contexts)
        result["transition_labels_sha256"] = sha256(labels_path)
        result["transition_definition"] = "Diagnostic only: time from current proxy interval start, bands [0,10),[10,30),[30,60),[60,infinity). Previous-phase counts require abutting different-label intervals and t-start < the feature horizon; compare baseline on the identical subset. These labels never enter features or fitting."
    return result
