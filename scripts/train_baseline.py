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
from triage.ml_evaluation import (
    score, fit_alert_count_rule, predict_alert_count_rule, scenario_split_indices,
)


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
