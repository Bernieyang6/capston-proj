"""Controlled temporal feature experiment using the frozen model procedures."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import time

import numpy as np
from threadpoolctl import threadpool_info, threadpool_limits

from triage import model_comparison as baseline
from triage.ml_evaluation import scenario_split_indices
from triage.temporal_features import HORIZONS, feature_names, load_temporal_features


MODELS = ("logistic_regression", "random_forest", "hist_gradient_boosting")


def feature_set(horizon: int) -> str:
    return f"past_{horizon}s" if horizon else "current"


def combination_key(model: str, horizon: int) -> str:
    return f"{feature_set(horizon)}/{model}"


def reconcile_current(result: dict, reference: dict) -> dict:
    checks = {
        "input_hash": result["windows_sha256"] == reference["windows_sha256"],
        "population": result["window_population"] == reference["window_population"],
        "classes": result["classes"] == reference["classes"],
        "current_feature_names": result["feature_sets"]["current"]["names"] == reference["feature_names"],
        "parameters": result["configuration"] == reference["configuration"],
        "fold_membership": [(f["held_out_scenario"], f["train_windows"], f["test_windows"], f["test_identity_sha256"])
                            for f in result["folds"]] ==
                           [(f["held_out_scenario"], f["train_windows"], f["test_windows"], f["test_identity_sha256"])
                            for f in reference["folds"]],
    }
    for name in (*MODELS, "alert_count_rule"):
        current = result["combinations"][combination_key(name, 0)]
        checks[name + "_pooled"] = current["pooled"] == reference["models"][name]["pooled"]
        checks[name + "_folds"] = len(current["folds"]) == len(reference["folds"]) and all(
            new["held_out_scenario"] == old["held_out_scenario"]
            and new["metrics"] == old["models"][name]["metrics"]
            for new, old in zip(current["folds"], reference["folds"]))
    return {"all_match": all(checks.values()), "checks": checks,
            "reference_versions": reference["versions"],
            "note": "Temporal fits proceed only after all current-feature reference checks match."}


def run_temporal_comparison(features_path: Path, audit_path: Path, predictions_path: Path,
                            reference_path: Path | None = None) -> dict:
    started = time.perf_counter()
    audit = json.loads(audit_path.read_text())
    data = load_temporal_features(features_path, audit)
    scenarios, identifiers, labels = (data[k].tolist() for k in ("scenarios", "window_start_epoch", "labels"))
    classes = sorted(set(labels))
    reference = json.loads(reference_path.read_text()) if reference_path else None
    configuration = {
        name: {"parameters": baseline.make_model(name).get_params(),
               "preprocessing": "log1p -> training-only StandardScaler" if name == "logistic_regression" else "raw count features; no fitted scaling",
               "weighting": "training-only n / (k * class_count); sample_weight" if name == "hist_gradient_boosting" else "training-only class_weight=balanced"}
        for name in MODELS}
    if reference and (configuration != reference["configuration"] or classes != reference["classes"]
                      or audit["windows_sha256"] != reference["windows_sha256"]):
        raise ValueError("Reference parameters, class universe, or full input hash differ; investigate before temporal evaluation")
    result = {
        "experiment": "Fixed 0/10/30/60-second feature comparison; no tuning; comparative development evidence",
        "windows_sha256": audit["windows_sha256"], "window_population": audit["window_population"],
        "feature_audit": {"path": str(audit_path), "sha256": baseline.sha256(audit_path)},
        "classes": classes, "configuration": configuration,
        "feature_sets": {feature_set(h): {"horizon_seconds": h, "names": feature_names(h), "width": len(feature_names(h))}
                         for h in (0, *HORIZONS)},
        "macro_f1_convention": "Mean over classes with positive true support, six-decimal scores; absent true classes null P/R/F1. Mean scenario score averages saved fold scores; pooled uses all predictions.",
        "timing_scope": "Per-fold fit includes estimator creation, training-only preprocessing, weights, fit. Prediction includes test transform and predict. Excludes loading, indexing, scoring, serialization. Feature construction separately in temporal_feature_audit.json.",
        "versions": {"python": baseline.platform.python_version(), "numpy": np.__version__,
                     "scipy": baseline.scipy.__version__, "scikit_learn": baseline.sklearn.__version__,
                     "threadpoolctl": baseline.threadpoolctl.__version__},
        "compute": {"threads": 1, "forest_n_jobs": 1, "folds": "sequential", "seed": 0,
                    "tuning_candidates": 0, "early_stopping": False},
        "folds": [], "combinations": {},
    }
    splits = []
    for held_out in sorted(set(scenarios)):
        train, test = scenario_split_indices(scenarios, held_out)
        y_train, y_test = [labels[i] for i in train], [labels[i] for i in test]
        splits.append((held_out, train, test, y_train, y_test))
        result["folds"].append({
            "held_out_scenario": held_out, "training_scenarios": sorted(set(scenarios) - {held_out}),
            "train_windows": len(train), "test_windows": len(test),
            "train_class_support": dict(sorted(Counter(y_train).items())),
            "test_class_support": dict(sorted(Counter(y_test).items())),
            "missing_training_classes": sorted(set(classes) - set(y_train)),
            "missing_test_classes": sorted(set(classes) - set(y_test)),
            "test_only_classes": sorted(set(y_test) - set(y_train)),
            "test_identity_sha256": hashlib.sha256(json.dumps([(scenarios[i], identifiers[i]) for i in test]).encode()).hexdigest(),
        })
    expected = set(zip(scenarios, identifiers, strict=True))
    if len(expected) != len(labels):
        raise ValueError("Duplicate evaluation identities")
    predictions_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = predictions_path.with_suffix(predictions_path.suffix + ".partial")
    coverage = {}
    with threadpool_limits(limits=1), temporary.open("w", encoding="utf-8") as output:
        result["compute"]["threadpools"] = threadpool_info()
        for horizon in (0, *HORIZONS):
            x = (np.concatenate([data["current"], data[f"history_{horizon}"]], axis=1)
                 if horizon else data["current"]).astype(np.float64)
            for name in (*MODELS, "alert_count_rule") if horizon == 0 else MODELS:
                key = combination_key(name, horizon)
                entry = {"model": name, "feature_set": feature_set(horizon), "horizon_seconds": horizon,
                         "feature_count": x.shape[1], "folds": []}
                pooled_true, pooled_predictions, seen = [], [], set()
                for held_out, train, test, y_train, y_test in splits:
                    try:
                        estimator, scaler, fit_audit = baseline.fit_fold(name, x[train], y_train)
                        x_test = x[test]
                        predict_start = time.perf_counter()
                        predicted = baseline.predict_fold(name, estimator, scaler, x_test)
                        fit_audit["prediction_seconds"] = time.perf_counter() - predict_start
                    except Exception as exc:
                        raise RuntimeError(f"Failed {key}, scenario {held_out}; no fold omitted") from exc
                    fit_audit.update(held_out_scenario=held_out, metrics=baseline.metrics(y_test, predicted, classes))
                    for index, actual, prediction in zip(test, y_test, predicted, strict=True):
                        identity = (scenarios[index], identifiers[index])
                        if identity in seen:
                            raise ValueError(f"Duplicate prediction for {key}: {identity}")
                        seen.add(identity)
                        output.write(json.dumps({"model": name, "feature_set": feature_set(horizon), "horizon_seconds": horizon,
                                                 "scenario": identity[0], "window_start_epoch": identity[1],
                                                 "true_proxy_label": actual, "predicted_label": prediction}, separators=(",", ":")) + "\n")
                    entry["folds"].append(fit_audit)
                    pooled_true.extend(y_test)
                    pooled_predictions.extend(predicted)
                if seen != expected:
                    raise ValueError(f"Incomplete prediction coverage for {key}")
                coverage[key] = len(seen)
                entry.update(pooled=baseline.metrics(pooled_true, pooled_predictions, classes),
                             mean_scenario_macro_f1=float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in entry["folds"]])),
                             training_seconds=sum(f["training_seconds"] for f in entry["folds"]),
                             prediction_seconds=sum(f["prediction_seconds"] for f in entry["folds"]))
                result["combinations"][key] = entry
                print(f"{key}: pooled macro F1={entry['pooled']['macro_f1_present_classes']:.6f}; fit={entry['training_seconds']:.2f}s", flush=True)
            if horizon == 0 and reference:
                result["baseline_reproduction"] = reconcile_current(result, reference)
                result["baseline_reproduction"].update(path=str(reference_path), sha256=baseline.sha256(reference_path))
                if not result["baseline_reproduction"]["all_match"]:
                    raise ValueError(f"Current baseline mismatch; temporal fits not run: {result['baseline_reproduction']}")
                print("All current-feature baselines and fold identities match the saved reference.", flush=True)
    temporary.replace(predictions_path)
    for key, entry in result["combinations"].items():
        own = result["combinations"][combination_key(entry["model"], 0)]
        lr = result["combinations"][combination_key("logistic_regression", 0)]
        for suffix, base in (("same_model_current", own), ("original_logistic", lr)):
            entry[f"delta_vs_{suffix}"] = {
                "pooled_macro_f1": entry["pooled"]["macro_f1_present_classes"] - base["pooled"]["macro_f1_present_classes"],
                "pooled_accuracy": entry["pooled"]["accuracy"] - base["pooled"]["accuracy"],
                "per_class_f1": {c: entry["pooled"]["per_class"][c]["f1"] - base["pooled"]["per_class"][c]["f1"] for c in classes},
                "scenario_macro_f1": {f["held_out_scenario"]: f["metrics"]["macro_f1_present_classes"] - b["metrics"]["macro_f1_present_classes"]
                                      for f, b in zip(entry["folds"], base["folds"], strict=True)},
            }
    result["prediction_coverage"] = {"passed": True, "predictions_per_combination": coverage,
                                     "rows": sum(coverage.values()), "path": str(predictions_path),
                                     "sha256": baseline.sha256(predictions_path), "bytes": predictions_path.stat().st_size}
    result["code_sha256"] = {p.name: baseline.sha256(p) for p in
                             (Path(__file__), Path(__file__).with_name("temporal_features.py"),
                              Path(baseline.__file__), Path(__file__).with_name("ml_evaluation.py"),
                              Path(__file__).with_name("ml_features.py"))}
    result["total_comparison_wall_seconds"] = time.perf_counter() - started
    return result
