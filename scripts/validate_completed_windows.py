"""Independent all-row feature reconstruction and sklearn metric reconciliation."""
import argparse
from collections import Counter
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from triage.label import load_intervals
from triage.model_comparison import sha256


def check_metrics(rows, saved, classes):
    actual = [r["true_proxy_label"] for r in rows]
    predicted = [r["predicted_label"] for r in rows]
    matrix = confusion_matrix(actual, predicted, labels=classes)
    assert saved["confusion_matrix"] == matrix.tolist()
    p, r, f, support = precision_recall_fscore_support(actual, predicted, labels=classes, zero_division=0)
    assert saved["n"] == len(rows)
    assert saved["correct"] == int(matrix.trace())
    assert saved["accuracy"] == matrix.trace() / len(rows)
    assert saved["macro_f1_present_classes"] == round(float(f[support > 0].mean()), 6)
    for i, label in enumerate(classes):
        item = saved["per_class"][label]
        assert item["support"] == support[i]
        assert item["predicted"] == int(matrix[:, i].sum())
        for key, value in (("precision", p[i]), ("recall", r[i]), ("f1", f[i])):
            assert item[key] == (round(float(value), 6) if support[i] else None)
    return round(float(f.mean()), 6)


def validate(result_path, original_path, labels_path, baseline_predictions):
    result = json.loads(result_path.read_text())
    assert result["status"] == "complete"
    assert result["feature_audit"]["input_sha256"] == sha256(original_path)
    assert result["feature_audit"]["labels_sha256"] == sha256(labels_path)
    original = [json.loads(line) for line in original_path.open()]
    intervals = load_intervals(labels_path)
    scenarios = sorted(set(r["scenario"] for r in original))
    by_scenario = {}
    for s in scenarios:
        rows = sorted((r for r in original if r["scenario"] == s), key=lambda r: r["window_start_epoch"])
        seconds = np.array([r["window_start_epoch"] for r in rows])
        values = np.array([r["features"] for r in rows], dtype=np.int64)
        by_scenario[s] = (seconds, values, np.vstack([np.zeros((1, 21), dtype=np.int64), values.cumsum(axis=0)]))
    output = {"validation_passed": True, "metrics_sha256": sha256(result_path), "durations": {}}
    for duration_text, run in result["experiment_a"].items():
        duration = int(duration_text)
        feature_info = result["feature_audit"]["durations"][duration_text]
        feature_path, pred_path = Path(feature_info["path"]), Path(run["predictions_path"])
        assert sha256(feature_path) == feature_info["sha256"] == run["windows_sha256"]
        assert sha256(pred_path) == run["predictions_sha256"]
        rows = [json.loads(line) for line in feature_path.open()]
        identities = [(r["scenario"], r["window_start_epoch"]) for r in rows]
        assert len(set(identities)) == len(rows)
        expected_ids = {(s, int(t // duration * duration)) for s, (ts, _, _) in by_scenario.items() for t in ts}
        assert set(identities) == expected_ids
        for row in rows:
            s, start = row["scenario"], row["window_start_epoch"]
            ts, values, prefix = by_scenario[s]
            left, right = np.searchsorted(ts, [start, start + duration], side="left")
            assert row["features"] == (prefix[right] - prefix[left]).tolist()
            assert row["window_end_epoch"] == row["prediction_epoch"] == start + duration
            assert row["window_seconds"] == duration
            label, reason = None, "outside_labels"
            for a, b, name in intervals[s]:
                if a <= start and start + duration <= b:
                    label, reason = name, "labeled"
                    break
                if a < start + duration and b > start:
                    reason = "boundary_or_partial_label"
            if start < ts[0] or start + duration > ts[-1] + 1:
                label, reason = None, "partial_observation_edge"
            assert (row["label"], row["eligibility"]) == (label, reason)
        for s in scenarios:
            subset = [r for r in rows if r["scenario"] == s]
            a = feature_info["scenarios"][s]
            ts, values, _ = by_scenario[s]
            reasons = Counter(r["eligibility"] for r in subset)
            assert dict(reasons) == a["nonempty_by_eligibility"]
            assert dict(Counter(r["label"] for r in subset if r["label"] is not None)) == a["class_support"]
            assert a["total_alerts"] == int(values[:, 0].sum()) == sum(r["features"][0] for r in subset)
            assert a["observed_seconds"] == len(ts)
            assert a["nonempty_bins"] == len(subset)
            assert a["intersecting_bins"] == int(ts[-1] // duration - ts[0] // duration + 1)
            assert a["empty_complete_bins"] == a["intersecting_bins"] - len(subset)
            assert a["complete_bins"] == a["intersecting_bins"] - reasons["partial_observation_edge"]
            assert a["nonempty_complete_bins"] == len(subset) - reasons["partial_observation_edge"]
            for reason in reasons:
                selected = [r for r in subset if r["eligibility"] == reason]
                assert a["alerts_by_eligibility"][reason] == sum(r["features"][0] for r in selected)
                assert a["observed_seconds_by_eligibility"][reason] == sum(
                    int(np.searchsorted(ts, r["window_end_epoch"]) - np.searchsorted(ts, r["window_start_epoch"]))
                    for r in selected)
            labeled_starts = {r["window_start_epoch"] for r in subset if r["label"] is not None}
            wait_sum = sum(int(v[0]) * (int(t) // duration * duration + duration - int(t))
                           for t, v in zip(ts, values) if t // duration * duration in labeled_starts)
            assert a["labeled_alert_wait_seconds_sum"] == wait_sum
        labeled = [r for r in rows if r["label"] is not None]
        expected = {(r["scenario"], r["window_start_epoch"]): r["label"] for r in labeled}
        predictions = [json.loads(line) for line in pred_path.open()]
        assert len(predictions) == len(expected)
        assert {(r["scenario"], r["window_start_epoch"]): r["true_proxy_label"] for r in predictions} == expected
        fixed_macro = check_metrics(predictions, run["pooled"], run["classes"])
        assert run["classes"] == sorted({label for rows in intervals.values() for _, _, label in rows})
        assert [f["held_out_scenario"] for f in run["folds"]] == scenarios
        for fold in run["folds"]:
            held = fold["held_out_scenario"]
            training = [r for r in labeled if r["scenario"] != held]
            testing = [r for r in predictions if r["scenario"] == held]
            assert fold["training_scenarios"] == sorted(set(scenarios) - {held})
            assert fold["train_windows"] == len(training) and fold["test_windows"] == len(testing)
            check_metrics(testing, fold["metrics"], run["classes"])
            x = np.log1p(np.array([r["features"] for r in training], dtype=float))
            np.testing.assert_allclose(fold["scaler"]["mean"], x.mean(axis=0), rtol=1e-12, atol=1e-12)
            std = x.std(axis=0); std[std == 0] = 1
            np.testing.assert_allclose(fold["scaler"]["scale"], std, rtol=1e-12, atol=1e-12)
            counts = Counter(r["label"] for r in training)
            assert fold["class_weights"] == {k: len(training) / (len(counts) * v) for k, v in counts.items()}
            assert fold["train_class_support"] == dict(counts)
            assert fold["test_class_support"] == dict(Counter(r["true_proxy_label"] for r in testing))
            assert fold["test_only_classes"] == sorted(set(r["true_proxy_label"] for r in testing) - set(counts))
        assert run["mean_scenario_macro_f1"] == np.mean([f["metrics"]["macro_f1_present_classes"] for f in run["folds"]])
        if duration == 1:
            baseline = [json.loads(line) for line in baseline_predictions.open()]
            baseline = [{k: v for k, v in r.items() if k != "model"} for r in baseline if r["model"] == "logistic_regression"]
            assert predictions == baseline
        output["durations"][duration_text] = {
            "all_nonempty_feature_rows_checked": len(rows), "predictions_checked": len(predictions),
            "fixed_ten_class_macro_f1_absent_zero": fixed_macro,
            "one_second_predictions_match_historical": True if duration == 1 else None,
            "test_only_classes": {f["held_out_scenario"]: f["test_only_classes"] for f in run["folds"] if f["test_only_classes"]},
        }
    output["checks"] = ["Every nonempty row independently reconstructed by sorted prefix sums and timestamp search",
                        "All labels and exclusion reasons; empty/partial counts; alert and second coverage; observed waiting time",
                        "Complete unique held-out prediction coverage; sklearn pooled and fold matrices and P/R/F1/support",
                        "Whole-scenario folds; training-only scaler and balancing; exact historical 1s predictions"]
    return output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--metrics", type=Path, default=Path("results/completed_window_comparison.json"))
    p.add_argument("--output", type=Path, default=Path("results/completed_window_validation.json"))
    args = p.parse_args()
    result = validate(args.metrics, Path("data/processed/windows_1s.jsonl"),
                      Path("data/raw/ait_ads/labels.csv"), Path("outputs/model_comparison/predictions.jsonl"))
    with args.output.open("x") as handle:
        handle.write(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
