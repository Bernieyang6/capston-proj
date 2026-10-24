"""Completed, non-overlapping observation windows; separate from trailing history."""
from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
import time

import numpy as np
from threadpoolctl import threadpool_limits

from .label import load_intervals
from .ml_features import FEATURE_NAMES
from .ml_evaluation import scenario_split_indices
from .model_comparison import fit_fold, predict_fold, metrics, load_windows, sha256

DURATIONS = (1, 10, 30, 60)


def interval_label(start, duration, intervals):
    """Require containment, never assign a majority or use alert-level labels."""
    for lower, upper, label in intervals:
        if lower <= start and start + duration <= upper:
            return label, "labeled"
    overlaps = any(lower < start + duration and upper > start for lower, upper, _ in intervals)
    return None, "boundary_or_partial_label" if overlaps else "outside_labels"


def aggregate(rows, duration, intervals):
    """Counts use all observations, independently of their original proxy labels.

    The observation envelope is conservatively inferred from the complete export,
    not a sensor-uptime claim. All bins intersecting it are accounted for.
    """
    if duration not in DURATIONS:
        raise ValueError("Expected 1, 10, 30 or 60 seconds")
    grouped = defaultdict(dict)
    for row in rows:
        scenario, second = row["scenario"], row["window_start_epoch"]
        if second in grouped[scenario]:
            raise ValueError("Duplicate scenario/second")
        grouped[scenario][second] = row["features"]
    result, audit = [], {}
    for scenario, observations in sorted(grouped.items()):
        lower, upper = min(observations), max(observations) + 1
        bins = {}
        # Also retain evidence waiting-time totals at the existing second precision.
        waits = Counter()
        for second, counts in observations.items():
            start = second // duration * duration
            values = bins.setdefault(start, [0] * len(FEATURE_NAMES))
            for i, count in enumerate(counts):
                values[i] += count
            waits[start] += counts[0] * (start + duration - second)
        first, last = lower // duration * duration, (upper - 1) // duration * duration
        total = (last - first) // duration + 1
        partial = {t for t in (first, last) if t < lower or t + duration > upper}
        reasons, support = Counter(), Counter()
        alerts_by_reason, seconds_by_reason = Counter(), Counter()
        labeled_wait = 0
        for start, features in sorted(bins.items()):
            label, reason = interval_label(start, duration, intervals.get(scenario, []))
            if start in partial:
                label, reason = None, "partial_observation_edge"
            reasons[reason] += 1
            alerts_by_reason[reason] += features[0]
            seconds_by_reason[reason] += sum(1 for t in range(start, start + duration) if t in observations)
            if label is not None:
                support[label] += 1
                labeled_wait += waits[start]
            result.append({"scenario": scenario, "window_start_epoch": start,
                           "window_end_epoch": start + duration, "window_seconds": duration,
                           "prediction_epoch": start + duration, "label": label,
                           "eligibility": reason, "features": features})
        empty = total - len(bins)
        # Partial edge bins contain the first/last observation by construction.
        assert partial <= set(bins)
        audit[scenario] = {
            "observation_start": lower, "observation_end_exclusive": upper,
            "intersecting_bins": total, "complete_bins": total - len(partial),
            "empty_complete_bins": empty, "nonempty_bins": len(bins),
            "nonempty_complete_bins": len(bins) - len(partial),
            "nonempty_by_eligibility": dict(reasons), "class_support": dict(sorted(support.items())),
            "alerts_by_eligibility": dict(alerts_by_reason),
            "observed_seconds_by_eligibility": dict(seconds_by_reason),
            "total_alerts": sum(v[0] for v in observations.values()),
            "observed_seconds": len(observations),
            "labeled_alert_wait_seconds_sum": labeled_wait,
            "coverage_labeled_of_complete_nonempty": reasons["labeled"] / (len(bins) - len(partial))
            if len(bins) > len(partial) else None,
        }
        assert sum(reasons.values()) + empty == total
        assert sum(alerts_by_reason.values()) == audit[scenario]["total_alerts"]
    return result, audit


def build(windows_path: Path, labels_path: Path, output_dir: Path):
    started = time.perf_counter()
    load_windows(windows_path)  # Validate every original row, including unlabeled.
    rows = [json.loads(line) for line in windows_path.open()]
    intervals = load_intervals(labels_path)
    if set(r["scenario"] for r in rows) != set(intervals):
        raise ValueError("Source scenarios must exactly match label scenarios")
    for row in rows:
        expected, _ = interval_label(row["window_start_epoch"], 1, intervals[row["scenario"]])
        if row["label"] != expected:
            raise ValueError("Original one-second labels disagree with labels.csv")
    audit = {"input_sha256": sha256(windows_path), "labels_sha256": sha256(labels_path),
             "load_validate_seconds": time.perf_counter() - started, "durations": {}}
    output_dir.mkdir(parents=True, exist_ok=True)
    for duration in DURATIONS:
        begin = time.perf_counter()
        aggregated, population = aggregate(rows, duration, intervals)
        construction = time.perf_counter() - begin
        path = output_dir / f"windows_{duration}s.jsonl"
        if path.resolve() == windows_path.resolve():
            raise ValueError("Cannot overwrite original windows")
        with path.open("x") as handle:
            for row in aggregated:
                handle.write(json.dumps(row, separators=(",", ":")) + "\n")
        audit["durations"][str(duration)] = {
            "scenarios": population, "path": str(path), "sha256": sha256(path),
            "construction_seconds": construction,
            "construction_and_serialization_seconds": time.perf_counter() - begin,
        }
    audit["total_seconds"] = time.perf_counter() - started
    return audit


def evaluate(path: Path, predictions_path: Path, classes: list[str]):
    data = load_windows(path)
    pooled_true, pooled_pred, folds = [], [], []
    predictions_path.parent.mkdir(parents=True, exist_ok=True)
    with threadpool_limits(limits=1), predictions_path.open("x") as output:
        for held_out in sorted(set(data.scenarios)):
            train, test = scenario_split_indices(data.scenarios, held_out)
            y_train, y_test = [data.labels[i] for i in train], [data.labels[i] for i in test]
            estimator, scaler, audit = fit_fold("logistic_regression", data.x[train], y_train)
            start = time.perf_counter()
            predicted = predict_fold("logistic_regression", estimator, scaler, data.x[test])
            audit["prediction_seconds"] = time.perf_counter() - start
            audit.update({"held_out_scenario": held_out,
                          "training_scenarios": sorted(set(data.scenarios) - {held_out}),
                          "train_windows": len(train), "test_windows": len(test),
                          "train_class_support": dict(Counter(y_train)),
                          "test_class_support": dict(Counter(y_test)),
                          "test_only_classes": sorted(set(y_test) - set(y_train)),
                          "metrics": metrics(y_test, predicted, classes)})
            for index, prediction in zip(test, predicted, strict=True):
                output.write(json.dumps({"scenario": held_out,
                                         "window_start_epoch": data.identifiers[index],
                                         "true_proxy_label": data.labels[index],
                                         "predicted_label": prediction}) + "\n")
            pooled_true.extend(y_test)
            pooled_pred.extend(predicted)
            folds.append(audit)
            print(f"{path.stem} {held_out}: {audit['metrics']['macro_f1_present_classes']}", flush=True)
    pooled = metrics(pooled_true, pooled_pred, classes)
    return {"classes": classes, "feature_names": list(FEATURE_NAMES), "folds": folds,
            "pooled": pooled,
            "mean_scenario_macro_f1": float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in folds])),
            "training_seconds": sum(f["training_seconds"] for f in folds),
            "prediction_seconds": sum(f["prediction_seconds"] for f in folds),
            "windows_sha256": sha256(path), "predictions_path": str(predictions_path),
            "predictions_sha256": sha256(predictions_path)}
