"""Independently reconcile saved predictions/metrics and inspect weak phases.

Uses sklearn metrics, not the comparison's score helper. Collision diagnostics
are retrospective across the labeled population, never model inputs or tuning.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

from triage.model_comparison import load_windows, sha256
from triage.ml_features import FEATURE_NAMES


WEAK_CLASSES = ("cracking", "reverse_shell", "webshell", "network_scans")


def validate(windows_path: Path, metrics_path: Path, predictions_path: Path,
             rebuilt_path: Path | None = None, support_path: Path | None = None) -> dict:
    report = json.loads(metrics_path.read_text())
    data = load_windows(windows_path)
    expected = {(s, t): label for s, t, label in zip(data.scenarios, data.identifiers, data.labels, strict=True)}
    assert report["windows_sha256"] == sha256(windows_path)
    assert report["prediction_coverage"]["sha256"] == sha256(predictions_path)
    assert report["feature_names"] == list(FEATURE_NAMES)
    assert report["window_population"] == data.population
    predictions = defaultdict(list)
    with predictions_path.open() as handle:
        for line in handle:
            row = json.loads(line)
            assert row["model"] in report["models"]
            assert expected[(row["scenario"], row["window_start_epoch"])] == row["true_proxy_label"]
            predictions[row["model"]].append(row)
    classes = report["classes"]
    assert classes == sorted(set(data.labels))

    def check(rows, metrics):
        actual = [r["true_proxy_label"] for r in rows]
        predicted = [r["predicted_label"] for r in rows]
        assert set(predicted) <= set(classes)
        assert metrics["n"] == len(rows)
        assert metrics["correct"] == sum(a == p for a, p in zip(actual, predicted, strict=True))
        assert metrics["confusion_matrix"] == confusion_matrix(actual, predicted, labels=classes).tolist()
        p, r, f, support = precision_recall_fscore_support(actual, predicted, labels=classes, zero_division=0)
        assert metrics["accuracy"] == accuracy_score(actual, predicted)
        assert metrics["macro_f1_present_classes"] == round(float(np.mean(f[support > 0])), 6)
        for i, name in enumerate(classes):
            item = metrics["per_class"][name]
            assert item["support"] == support[i]
            assert item["predicted"] == predicted.count(name)
            for field, values in (("precision", p), ("recall", r), ("f1", f)):
                assert item[field] == (round(float(values[i]), 6) if support[i] else None)

    errors = {}
    for name, entry in report["models"].items():
        rows = predictions[name]
        identities = [(r["scenario"], r["window_start_epoch"]) for r in rows]
        assert len(identities) == len(expected) and set(identities) == set(expected)
        check(rows, entry["pooled"])
        assert len(report["folds"]) == len(set(data.scenarios))
        assert {fold["held_out_scenario"] for fold in report["folds"]} == set(data.scenarios)
        for fold in report["folds"]:
            held_out = fold["held_out_scenario"]
            assert set(fold["training_scenarios"]) == set(data.scenarios) - {held_out}
            assert fold["train_windows"] + fold["test_windows"] == len(expected)
            check([r for r in rows if r["scenario"] == held_out], fold["models"][name]["metrics"])
        assert entry["mean_scenario_macro_f1"] == np.mean([
            fold["models"][name]["metrics"]["macro_f1_present_classes"] for fold in report["folds"]])
        errors[name] = {}
        for label in WEAK_CLASSES:
            selected = [r for r in rows if r["true_proxy_label"] == label]
            errors[name][label] = {
                "support": len(selected),
                "predicted_counts": dict(Counter(r["predicted_label"] for r in selected).most_common()),
                "by_scenario": {s: {
                    "support": sum(r["scenario"] == s for r in selected),
                    "predicted_counts": dict(Counter(r["predicted_label"] for r in selected if r["scenario"] == s).most_common()),
                } for s in sorted(set(data.scenarios))},
            }
    by_features = defaultdict(Counter)
    for values, label in zip(data.x, data.labels, strict=True):
        by_features[tuple(values)][label] += 1
    ambiguous = [counts for counts in by_features.values() if len(counts) > 1]
    result = {
        "validation_passed": True,
        "checks": ["input and prediction hashes", "unique full prediction coverage for every model",
                   "true labels and held-out identities", "whole-scenario membership",
                   "all pooled and fold confusion matrices, accuracy, per-class P/R/F1/support",
                   "pooled vs mean-fold macro F1", "feature schema and population"],
        "metrics_sha256": sha256(metrics_path), "windows_sha256": sha256(windows_path),
        "labeled_windows": len(expected), "prediction_rows": sum(map(len, predictions.values())),
        "weak_phase_errors": errors,
        "retrospective_feature_collisions": {
            "unique_labeled_vectors": len(by_features), "vectors_with_multiple_proxy_labels": len(ambiguous),
            "windows_in_conflicting_vectors": sum(sum(counts.values()) for counts in ambiguous),
            "weak_class_windows_in_conflicting_vectors": {label: sum(counts[label] for counts in ambiguous) for label in WEAK_CLASSES},
            "scope": "Exact 21-count vectors across all labeled scenarios; descriptive only, never fitted inputs or a held-out performance bound.",
        },
    }
    if rebuilt_path is not None:
        assert sha256(windows_path) == sha256(rebuilt_path)
        result["rebuilt_features_byte_identical"] = True
    if support_path is not None:
        support = json.loads(support_path.read_text())
        assert {s: item["classes"] for s, item in support.items()} == data.scenario_population
        result["saved_scenario_support_matches"] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=Path, default=Path("data/processed/windows_1s.jsonl"))
    parser.add_argument("--metrics", type=Path, default=Path("results/model_comparison.json"))
    parser.add_argument("--predictions", type=Path, default=Path("outputs/model_comparison/predictions.jsonl"))
    parser.add_argument("--rebuilt-windows", type=Path)
    parser.add_argument("--support", type=Path)
    parser.add_argument("--output", type=Path, default=Path("results/model_comparison_validation.json"))
    args = parser.parse_args()
    result = validate(args.windows, args.metrics, args.predictions, args.rebuilt_windows, args.support)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Validated {result['prediction_rows']} predictions; wrote {args.output}")


if __name__ == "__main__":
    main()
