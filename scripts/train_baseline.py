"""Eight-fold scenario-held-out Logistic Regression and alert-count rule baseline."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

import numpy as np
import scipy
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from triage.ml_features import FEATURE_NAMES


def score(y_true: list[str], y_pred: list[str], classes: list[str]) -> dict:
    index = {name: i for i, name in enumerate(classes)}
    matrix = [[0] * len(classes) for _ in classes]
    for actual, predicted in zip(y_true, y_pred, strict=True):
        matrix[index[actual]][index[predicted]] += 1
    support = [sum(row) for row in matrix]
    predicted_counts = [sum(matrix[row][col] for row in range(len(classes))) for col in range(len(classes))]
    metrics = {}
    present_f1: list[float] = []
    for i, name in enumerate(classes):
        if support[i] == 0:
            metrics[name] = {
                "support": 0, "predicted": predicted_counts[i],
                "precision": None, "recall": None, "f1": None,
            }
            continue
        precision = matrix[i][i] / predicted_counts[i] if predicted_counts[i] else 0.0
        recall = matrix[i][i] / support[i]
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        present_f1.append(f1)
        metrics[name] = {
            "support": support[i], "predicted": predicted_counts[i],
            "precision": round(precision, 6), "recall": round(recall, 6), "f1": round(f1, 6),
        }
    return {
        "n": len(y_true),
        "correct": sum(matrix[i][i] for i in range(len(classes))),
        "macro_f1_present_classes": round(sum(present_f1) / len(present_f1), 6) if present_f1 else None,
        "per_class": metrics,
        "confusion_matrix": matrix,
    }


def _majority(labels: list[str], fallback: str) -> str:
    counts = Counter(labels)
    if not counts:
        return fallback
    return sorted(counts, key=lambda name: (-counts[name], name))[0]


def fit_alert_count_rule(x_train: np.ndarray, y_train: list[str]) -> dict:
    """Fixed threshold; each branch predicts its training-fold majority class."""
    threshold = 10
    alert_count_column = FEATURE_NAMES.index("alert_count")
    global_majority = _majority(y_train, "")
    low = [label for row, label in zip(x_train, y_train, strict=True)
           if row[alert_count_column] < threshold]
    high = [label for row, label in zip(x_train, y_train, strict=True)
            if row[alert_count_column] >= threshold]
    return {
        "threshold": threshold,
        "below": _majority(low, global_majority),
        "at_or_above": _majority(high, global_majority),
        "training_branch_support": {"below": len(low), "at_or_above": len(high)},
    }


def predict_alert_count_rule(rule: dict, x: np.ndarray) -> list[str]:
    column = FEATURE_NAMES.index("alert_count")
    return [rule["at_or_above"] if row[column] >= rule["threshold"] else rule["below"] for row in x]


def load_windows(path: Path) -> tuple[list[str], list[str], np.ndarray, dict]:
    scenarios, labels, features = [], [], []
    all_counts: Counter[str] = Counter()
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            all_counts[row["label"] or "unlabeled"] += 1
            if row["label"] is None:
                continue
            if len(row["features"]) != len(FEATURE_NAMES):
                raise ValueError("Window feature width differs from FEATURE_NAMES")
            scenarios.append(row["scenario"])
            labels.append(row["label"])
            features.append(row["features"])
    return scenarios, labels, np.asarray(features, dtype=np.float64), dict(all_counts)


def scenario_split_indices(scenarios: list[str], held_out: str) -> tuple[np.ndarray, np.ndarray]:
    """Keep every unit from a held-out scenario out of model fitting."""
    train_indices = np.asarray([i for i, scenario in enumerate(scenarios) if scenario != held_out])
    test_indices = np.asarray([i for i, scenario in enumerate(scenarios) if scenario == held_out])
    return train_indices, test_indices


def train(windows_path: Path) -> dict:
    scenarios, labels, x, population = load_windows(windows_path)
    classes = sorted(set(labels))
    folds = []
    pooled_true: list[str] = []
    pooled_model: list[str] = []
    pooled_rule: list[str] = []
    for held_out in sorted(set(scenarios)):
        train_indices, test_indices = scenario_split_indices(scenarios, held_out)
        y_train = [labels[i] for i in train_indices]
        y_test = [labels[i] for i in test_indices]
        x_train, x_test = x[train_indices], x[test_indices]
        if set(y_test) - set(y_train):
            raise ValueError(f"Test-only class in {held_out}: {set(y_test) - set(y_train)}")

        # The transform is learned from training scenarios only. Counts are
        # compressed to reduce the impact of dense Dirb bursts.
        scaler = StandardScaler().fit(np.log1p(x_train))
        train_scaled = scaler.transform(np.log1p(x_train))
        test_scaled = scaler.transform(np.log1p(x_test))
        classifier = LogisticRegression(
            class_weight="balanced", max_iter=5000, solver="lbfgs", random_state=0
        )
        classifier.fit(train_scaled, y_train)
        model_predictions = classifier.predict(test_scaled).tolist()
        rule = fit_alert_count_rule(x_train, y_train)
        rule_predictions = predict_alert_count_rule(rule, x_test)
        coefficients = {}
        for name, values in zip(classifier.classes_, classifier.coef_, strict=True):
            order = np.argsort(values)
            coefficients[name] = {
                "positive": [[FEATURE_NAMES[int(i)], round(float(values[i]), 5)] for i in order[-3:][::-1]],
                "negative": [[FEATURE_NAMES[int(i)], round(float(values[i]), 5)] for i in order[:3]],
            }
        folds.append({
            "held_out_scenario": held_out,
            "train_windows": len(train_indices),
            "test_windows": len(test_indices),
            "missing_test_classes": [name for name in classes if name not in set(y_test)],
            "model": score(y_test, model_predictions, classes),
            "rule": score(y_test, rule_predictions, classes),
            "rule_definition": rule,
            "model_iterations": int(max(classifier.n_iter_)),
            "model_top_coefficients": coefficients,
        })
        pooled_true.extend(y_test)
        pooled_model.extend(model_predictions)
        pooled_rule.extend(rule_predictions)
    return {
        "method": "one-second nonempty windows; labels only when window fully inside one attack interval",
        "classes": classes,
        "feature_names": list(FEATURE_NAMES),
        "model": "log1p counts -> train-fold StandardScaler -> balanced multinomial LogisticRegression(C=1, lbfgs, max_iter=5000, random_state=0)",
        "rule": "if alert_count >= 10 then training-fold majority of that branch, else below-10 majority; alphabetical tie break",
        "versions": {"python": sys.version.split()[0], "numpy": np.__version__, "scipy": scipy.__version__, "scikit_learn": sklearn.__version__},
        "windows_sha256": hashlib.sha256(windows_path.read_bytes()).hexdigest(),
        "window_population": population,
        "folds": folds,
        "pooled": {
            "model": score(pooled_true, pooled_model, classes),
            "rule": score(pooled_true, pooled_rule, classes),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=Path, default=Path("data/processed/windows_1s.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("results/ml_baseline.json"))
    args = parser.parse_args()
    result = train(args.windows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for fold in result["folds"]:
        print(fold["held_out_scenario"], "support", fold["test_windows"],
              "model macro F1", fold["model"]["macro_f1_present_classes"],
              "rule macro F1", fold["rule"]["macro_f1_present_classes"])
    print("pooled model macro F1", result["pooled"]["model"]["macro_f1_present_classes"])
    print("pooled rule macro F1", result["pooled"]["rule"]["macro_f1_present_classes"])
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
