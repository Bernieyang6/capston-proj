"""Shared baseline metric convention, scenario splits, and alert-count rule."""
from __future__ import annotations

from collections import Counter
import numpy as np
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


def scenario_split_indices(scenarios: list[str], held_out: str) -> tuple[np.ndarray, np.ndarray]:
    """Keep every unit from a held-out scenario out of model fitting."""
    train_indices = np.asarray([i for i, scenario in enumerate(scenarios) if scenario != held_out])
    test_indices = np.asarray([i for i, scenario in enumerate(scenarios) if scenario == held_out])
    return train_indices, test_indices


