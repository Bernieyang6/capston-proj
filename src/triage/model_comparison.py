"""Fixed-configuration, whole-scenario attack-phase proxy comparisons.

Only labeled windows enter fitting/scoring. Model factories and fit_fold never
receive held-out labels or scenarios; early stopping and tuning are disabled.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import platform
import time
import warnings

import numpy as np
import scipy
import sklearn
import threadpoolctl
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_info, threadpool_limits

from triage.ml_evaluation import (
    fit_alert_count_rule, predict_alert_count_rule, scenario_split_indices, score,
)
from triage.ml_features import FEATURE_NAMES


MODEL_NAMES = ("logistic_regression", "alert_count_rule", "random_forest", "hist_gradient_boosting")


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


@dataclass
class Windows:
    scenarios: list[str]
    identifiers: list[int]
    labels: list[str]
    x: np.ndarray
    population: dict
    scenario_population: dict
    path: Path


def load_windows(path: Path) -> Windows:
    """Check the existing positional 21-count schema, including unlabeled rows."""
    scenarios, identifiers, labels, features = [], [], [], []
    population, per_scenario, seen = Counter(), {}, set()
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            row = json.loads(line)
            scenario, identifier, label = row["scenario"], row["window_start_epoch"], row["label"]
            if not isinstance(scenario, str) or not scenario or type(identifier) is not int:
                raise ValueError(f"Invalid window identity at line {line_number}")
            if label is not None and (not isinstance(label, str) or not label or label == "unlabeled"):
                raise ValueError(f"Invalid proxy label at line {line_number}")
            key = (scenario, identifier)
            if key in seen:
                raise ValueError(f"Duplicate scenario/window identity: {key}")
            seen.add(key)
            if row.get("feature_names", list(FEATURE_NAMES)) != list(FEATURE_NAMES):
                raise ValueError("Feature names/order differ from FEATURE_NAMES")
            values = row["features"]
            if (len(values) != len(FEATURE_NAMES)
                    or any(type(v) is not int or v < 0 for v in values)
                    or values[0] == 0):
                raise ValueError(f"Expected 21 nonnegative counts in a nonempty window: {key}")
            if any(sum(values[a:b]) != values[0] for a, b in ((1, 4), (4, 9), (9, 21))):
                raise ValueError(f"Source/severity/event-family counts do not conserve alerts: {key}")
            population[label or "unlabeled"] += 1
            per_scenario.setdefault(scenario, Counter())[label or "unlabeled"] += 1
            if label is None:
                continue
            scenarios.append(scenario)
            identifiers.append(identifier)
            labels.append(label)
            features.append(values)
    if len(set(scenarios)) < 2:
        raise ValueError("Need labeled windows in at least two scenarios")
    missing = set(per_scenario) - set(scenarios)
    if missing:
        raise ValueError(f"Scenarios with no labeled evaluation windows: {sorted(missing)}")
    return Windows(scenarios, identifiers, labels, np.asarray(features, dtype=np.float64),
                   dict(population), {k: dict(v) for k, v in sorted(per_scenario.items())}, path)


def make_model(name: str):
    if name == "logistic_regression":
        # Deliberately identical to scripts/train_baseline.py.
        return LogisticRegression(class_weight="balanced", max_iter=5000, solver="lbfgs", random_state=0)
    if name == "random_forest":
        return RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2,
                                      max_features="sqrt", class_weight="balanced", n_jobs=1, random_state=0)
    if name == "hist_gradient_boosting":
        return HistGradientBoostingClassifier(max_iter=100, max_leaf_nodes=15, learning_rate=0.1,
                                               min_samples_leaf=20, l2_regularization=1.0,
                                               early_stopping=False, random_state=0)
    raise ValueError(f"Unknown model: {name}")


def fit_fold(name: str, x_train: np.ndarray, y_train: list[str]):
    """Fit from training data only; return estimator, transform, and audit info."""
    started = time.perf_counter()
    counts = Counter(y_train)
    if not counts:
        raise ValueError("Empty training fold")
    weights = {label: len(y_train) / (len(counts) * count) for label, count in sorted(counts.items())}
    audit = {"status": "fitted", "class_weights": weights if name != "alert_count_rule" else None}
    scaler = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        if name == "alert_count_rule":
            estimator = fit_alert_count_rule(x_train, y_train)
            audit["rule_definition"] = estimator
        elif len(counts) == 1:
            # LR cannot fit one class. Apply the same explicit fallback to all models.
            estimator = next(iter(counts))
            audit["status"] = "single_training_class_constant_fallback"
        else:
            estimator = make_model(name)
            transformed = x_train
            if name == "logistic_regression":
                scaler = StandardScaler().fit(np.log1p(x_train))
                transformed = scaler.transform(np.log1p(x_train))
                audit["scaler"] = {"mean": scaler.mean_.tolist(), "scale": scaler.scale_.tolist(),
                                    "n_samples_seen": int(scaler.n_samples_seen_)}
            if name == "hist_gradient_boosting":
                estimator.fit(transformed, y_train, sample_weight=compute_sample_weight("balanced", y_train))
            else:
                estimator.fit(transformed, y_train)
            if hasattr(estimator, "n_iter_"):
                audit["iterations"] = int(np.max(estimator.n_iter_))
        audit["warnings"] = [{"category": w.category.__name__, "message": str(w.message)} for w in caught]
    audit["training_seconds"] = time.perf_counter() - started
    return estimator, scaler, audit


def predict_fold(name: str, estimator, scaler, x_test: np.ndarray) -> list[str]:
    if name == "alert_count_rule":
        return predict_alert_count_rule(estimator, x_test)
    if isinstance(estimator, str):
        return [estimator] * len(x_test)
    transformed = scaler.transform(np.log1p(x_test)) if scaler is not None else x_test
    return estimator.predict(transformed).tolist()


def metrics(actual: list[str], predicted: list[str], classes: list[str]) -> dict:
    result = score(actual, predicted, classes)
    result["accuracy"] = result["correct"] / result["n"] if result["n"] else None
    return result


def baseline_check(result: dict, reference: dict) -> dict:
    """Compare every saved fold matrix/metric, schema, population and input hash."""
    checks = {name: result[name] == reference[name] for name in
              ("classes", "feature_names", "windows_sha256", "window_population")}
    checks["fold_membership"] = [
        (f["held_out_scenario"], f["train_windows"], f["test_windows"]) for f in result["folds"]
    ] == [(f["held_out_scenario"], f["train_windows"], f["test_windows"]) for f in reference["folds"]]
    for name, old_name in (("logistic_regression", "model"), ("alert_count_rule", "rule")):
        def old_shape(value):
            return {k: v for k, v in value.items() if k != "accuracy"}
        checks[name] = old_shape(result["models"][name]["pooled"]) == reference["pooled"][old_name]
        checks[name + "_folds"] = checks["fold_membership"] and all(
            old_shape(new["models"][name]["metrics"]) == old[old_name]
            for new, old in zip(result["folds"], reference["folds"], strict=True))
    return {"all_match": all(checks.values()), "checks": checks,
            "reference_versions": reference["versions"],
            "note": "Any mismatch requires investigation before interpreting comparisons."}


def run_comparison(windows_path: Path, predictions_path: Path, reference_path: Path | None = None) -> dict:
    started = time.perf_counter()
    data = load_windows(windows_path)
    classes = sorted(set(data.labels))
    result = {
        "experiment": "fixed configurations; no tuning; leave-one-scenario-out comparative development evidence",
        "feature_names": list(FEATURE_NAMES), "classes": classes,
        "windows_sha256": sha256(windows_path), "window_population": data.population,
        "scenario_population": data.scenario_population,
        "macro_f1_convention": "Mean F1 over classes with positive true support in the scored population; absent true classes have null P/R/F1; their predictions remain in confusion matrices. Pooled uses all held-out windows, not the mean of folds.",
        "labels": "Attack-time interval proxy, not individual maliciousness. Unmatched windows excluded, never benign.",
        "configuration": {
            name: {"parameters": make_model(name).get_params(),
                   "preprocessing": "log1p -> training-only StandardScaler" if name == "logistic_regression" else "raw count features; no fitted scaling",
                   "weighting": "training-only n / (k * class_count); sample_weight" if name == "hist_gradient_boosting" else "training-only class_weight=balanced"}
            for name in MODEL_NAMES if name != "alert_count_rule"
        },
        "rule": "Fixed alert_count threshold 10; training-fold branch majority; alphabetical ties; empty branch uses training global majority",
        "compute": {"thread_limit": 1, "forest_n_jobs": 1, "outer_folds": "sequential",
                    "tuning_candidates_per_model": 0, "early_stopping": False},
        "timing_scope": "perf_counter wall seconds; training includes construction, training-only preprocessing and weights, fit; prediction includes test transform and predict; excludes loading, indexing, scoring, serialization. Totals sum folds; total wall includes all work.",
        "versions": {"python": platform.python_version(), "numpy": np.__version__, "scipy": scipy.__version__,
                     "scikit_learn": sklearn.__version__, "threadpoolctl": threadpoolctl.__version__},
        "platform": platform.platform(),
        "folds": [], "models": {},
    }
    pooled_true = []
    pooled_predictions = {name: [] for name in MODEL_NAMES}
    coverage = {name: set() for name in MODEL_NAMES}
    predictions_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = predictions_path.with_suffix(predictions_path.suffix + ".partial")
    with threadpool_limits(limits=1), temporary.open("w", encoding="utf-8") as output:
        result["compute"]["threadpools"] = threadpool_info()
        for held_out in sorted(set(data.scenarios)):
            train, test = scenario_split_indices(data.scenarios, held_out)
            x_train, x_test = data.x[train], data.x[test]
            y_train, y_test = [data.labels[i] for i in train], [data.labels[i] for i in test]
            fold = {
                "held_out_scenario": held_out,
                "training_scenarios": sorted(set(data.scenarios[i] for i in train)),
                "train_windows": len(train), "test_windows": len(test),
                "train_class_support": dict(sorted(Counter(y_train).items())),
                "test_class_support": dict(sorted(Counter(y_test).items())),
                "missing_training_classes": sorted(set(classes) - set(y_train)),
                "missing_test_classes": sorted(set(classes) - set(y_test)),
                "test_only_classes": sorted(set(y_test) - set(y_train)),
                "train_source_alert_counts": dict(zip(FEATURE_NAMES[1:4], x_train[:, 1:4].sum(axis=0).astype(int).tolist())),
                "test_source_alert_counts": dict(zip(FEATURE_NAMES[1:4], x_test[:, 1:4].sum(axis=0).astype(int).tolist())),
                "test_identity_sha256": hashlib.sha256(json.dumps([(data.scenarios[i], data.identifiers[i]) for i in test]).encode()).hexdigest(),
                "models": {},
            }
            for name in MODEL_NAMES:
                try:
                    estimator, scaler, audit = fit_fold(name, x_train, y_train)
                    prediction_start = time.perf_counter()
                    predicted = predict_fold(name, estimator, scaler, x_test)
                    audit["prediction_seconds"] = time.perf_counter() - prediction_start
                    audit["metrics"] = metrics(y_test, predicted, classes)
                except Exception as exc:
                    raise RuntimeError(f"Failed fold {held_out}, model {name}; no fold omitted") from exc
                for index, actual, prediction in zip(test, y_test, predicted, strict=True):
                    key = (data.scenarios[index], data.identifiers[index])
                    if key in coverage[name]:
                        raise ValueError(f"Repeated prediction identity for {name}: {key}")
                    coverage[name].add(key)
                    output.write(json.dumps({"scenario": key[0], "window_start_epoch": key[1],
                                             "true_proxy_label": actual, "predicted_label": prediction,
                                             "model": name}, separators=(",", ":")) + "\n")
                pooled_predictions[name].extend(predicted)
                fold["models"][name] = audit
                print(f"{held_out} {name}: macro F1={audit['metrics']['macro_f1_present_classes']:.6f}, fit={audit['training_seconds']:.3f}s", flush=True)
            pooled_true.extend(y_test)
            result["folds"].append(fold)
        expected = set(zip(data.scenarios, data.identifiers, strict=True))
        if any(keys != expected for keys in coverage.values()):
            raise ValueError("Prediction coverage differs from labeled window identities")
    temporary.replace(predictions_path)
    for name in MODEL_NAMES:
        audits = [f["models"][name] for f in result["folds"]]
        result["models"][name] = {
            "pooled": metrics(pooled_true, pooled_predictions[name], classes),
            "mean_scenario_macro_f1": float(np.mean([a["metrics"]["macro_f1_present_classes"] for a in audits])),
            "training_seconds": sum(a["training_seconds"] for a in audits),
            "prediction_seconds": sum(a["prediction_seconds"] for a in audits),
        }
    baseline = result["models"]["logistic_regression"]
    for name, entry in result["models"].items():
        entry["delta_pooled_macro_f1_vs_logistic"] = entry["pooled"]["macro_f1_present_classes"] - baseline["pooled"]["macro_f1_present_classes"]
        entry["delta_pooled_accuracy_vs_logistic"] = entry["pooled"]["accuracy"] - baseline["pooled"]["accuracy"]
        entry["delta_per_class_f1_vs_logistic"] = {c: entry["pooled"]["per_class"][c]["f1"] - baseline["pooled"]["per_class"][c]["f1"] for c in classes}
        entry["delta_scenario_macro_f1_vs_logistic"] = {f["held_out_scenario"]: f["models"][name]["metrics"]["macro_f1_present_classes"] - f["models"]["logistic_regression"]["metrics"]["macro_f1_present_classes"] for f in result["folds"]}
    result["prediction_coverage"] = {"passed": True, "labeled_windows": len(data.labels),
                                     "predictions_per_model": {k: len(v) for k, v in coverage.items()},
                                     "path": str(predictions_path), "sha256": sha256(predictions_path),
                                     "bytes": predictions_path.stat().st_size}
    if reference_path is not None:
        result["baseline_reproduction"] = baseline_check(result, json.loads(reference_path.read_text()))
        result["baseline_reproduction"].update(path=str(reference_path), sha256=sha256(reference_path))
    result["code_sha256"] = {str(p): sha256(p) for p in sorted(Path(__file__).parent.glob("ml_*.py"))}
    result["code_sha256"]["model_comparison.py"] = sha256(Path(__file__))
    result["total_wall_seconds"] = time.perf_counter() - started
    return result
