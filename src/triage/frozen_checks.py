"""Independent recomputation of frozen diagnostics using sklearn and raw JSONL.

Does not call the diagnostic builder, its metric calculation, boundary function,
or paired calculation. No estimators are fitted here.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import time

import numpy as np

from triage.frozen_spec import CANDIDATES, verify_manifest
from triage.label import load_intervals
from triage.model_comparison import sha256
from triage.temporal_validation import independent_metrics, validate_feature_values


def check_metric(saved, actual, predicted, classes):
    recomputed = independent_metrics(actual, predicted, classes)
    for field, value in recomputed.items():
        assert saved[field] == value, f"Metric mismatch: {field}"
    for phase, details in saved["phase_details"].items():
        correct = sum(a == p == phase for a, p in zip(actual, predicted, strict=True))
        wrong = Counter(p for a, p in zip(actual, predicted, strict=True) if a == phase and p != phase)
        assert details == {"correct": correct, **recomputed["per_class"][phase], "wrong_destinations": dict(wrong)}


def check_pairs(saved, actual, left, right):
    same_left = np.asarray(actual) == np.asarray(left)
    same_right = np.asarray(actual) == np.asarray(right)
    assert saved == {"n": len(actual), "both_correct": int(np.sum(same_left & same_right)),
                     "only_10s_correct": int(np.sum(same_left & ~same_right)),
                     "only_30s_correct": int(np.sum(~same_left & same_right)),
                     "both_wrong": int(np.sum(~same_left & ~same_right))}


def validate_diagnostics(root: Path, manifest_path: Path, metrics_path: Path) -> dict:
    started = time.perf_counter()
    manifest = json.loads(manifest_path.read_text())
    verify_manifest(manifest, root)
    report = json.loads(metrics_path.read_text())
    assert report["manifest_sha256"] == sha256(manifest_path)
    assert report["prediction_source"] == manifest["source_identities"]["outputs/temporal_context/predictions.jsonl"]
    assert report["models_refitted"] is False
    assert report["evaluation_kind"] == "development_oof_diagnostics_only"
    assert report["independent_validation"]["performed"] is False
    classes = manifest["class_order"]
    assert report["classes"] == classes
    audit = json.loads((root / "results/temporal_feature_audit.json").read_text())
    feature_check = validate_feature_values(root / "data/processed/windows_1s.jsonl",
                                            root / "data/processed/temporal_context.npz", audit)
    data = np.load(root / "data/processed/temporal_context.npz", allow_pickle=False)
    index = {(str(s), int(t)): i for i, (s, t) in enumerate(zip(data["scenarios"], data["window_start_epoch"], strict=True))}
    actual, all_windows = {}, defaultdict(dict)
    population = Counter()
    with (root / "data/processed/windows_1s.jsonl").open() as handle:
        for line in handle:
            row = json.loads(line)
            key = (row["scenario"], row["window_start_epoch"])
            assert key[1] not in all_windows[key[0]]
            all_windows[key[0]][key[1]] = row["features"]
            population["unlabeled" if row["label"] is None else "labeled"] += 1
            if row["label"] is not None:
                actual[key] = row["label"]
    assert report["population"] == dict(population)
    predictions = {name: {} for name in CANDIDATES}
    with (root / "outputs/temporal_context/predictions.jsonl").open() as handle:
        for line in handle:
            row = json.loads(line)
            for name, (model, horizon, _) in CANDIDATES.items():
                if (row["model"], row["horizon_seconds"]) != (model, horizon):
                    continue
                key = (row["scenario"], row["window_start_epoch"])
                assert key not in predictions[name] and actual[key] == row["true_proxy_label"]
                predictions[name][key] = row["predicted_label"]
    assert all(set(p) == set(actual) for p in predictions.values())
    assert report["coverage"] == {"unique_targets": len(actual), "predictions_per_candidate": {n: len(p) for n, p in predictions.items()},
                                  "scenario_isolation_checked": True}
    intervals = load_intervals(root / "data/raw/ait_ads/labels.csv")
    contexts, groups = {}, {"overall": sorted(actual)}
    for s in manifest["development_scenarios"]:
        groups[f"scenario/{s}"] = sorted(k for k in actual if k[0] == s)
    bands = ("first_10s", "over_10_through_30s", "over_30_through_60s", "over_60s")
    for b in bands:
        groups[f"boundary/{b}"] = []
    interval_coverage = []
    for scenario, rows in sorted(intervals.items()):
        previous = None
        for start, end, label in rows:
            keys = sorted(k for k in actual if k[0] == scenario and start <= k[1] and k[1] + 1 <= end)
            interval_coverage.append({"scenario": scenario, "start": start, "end": end, "phase": label, "eligible_windows": len(keys)})
            for k in keys:
                assert actual[k] == label and k not in contexts
                elapsed = k[1] + 1 - start
                b = next(b for b, upper in zip(bands, (10, 30, 60, float("inf"))) if elapsed <= upper)
                prior = list(previous) if previous and previous[1] == start and previous[2] != label else None
                contexts[k] = {"phase_start": start, "phase_end": end, "elapsed_at_prediction": elapsed,
                               "band": b, "previous_interval": prior}
                groups[f"boundary/{b}"].append(k)
            previous = start, end, label
    assert set(contexts) == set(actual)
    assert report["interval_coverage"] == interval_coverage
    for band in bands:
        assert report["boundary_composition"][band] == dict(Counter(actual[k] for k in groups[f"boundary/{band}"]))
    metric_groups_checked = 0
    prior = json.loads((root / "results/temporal_context_comparison.json").read_text())
    for fold in prior["folds"]:
        s = fold["held_out_scenario"]
        assert set(fold["training_scenarios"]) == set(manifest["development_scenarios"]) - {s}
        assert fold["test_windows"] == len(groups[f"scenario/{s}"])
    for name, (_, horizon, old_key) in CANDIDATES.items():
        for group, keys in groups.items():
            check_metric(report["metrics"][name][group], [actual[k] for k in keys], [predictions[name][k] for k in keys], classes)
            metric_groups_checked += 1
        mean = np.mean([report["metrics"][name][f"scenario/{s}"]["macro_f1_present_classes"] for s in manifest["development_scenarios"]])
        assert report["metrics"][name]["mean_scenario_macro_f1"] == mean
        # Recheck saved training-only audits against the actual training features.
        x = np.concatenate([data["current"], data[f"history_{horizon}"]], axis=1) if horizon else data["current"]
        for fold in prior["combinations"][old_key]["folds"]:
            train = data["scenarios"] != fold["held_out_scenario"]
            y = data["labels"][train].tolist()
            counts = Counter(y)
            assert fold["class_weights"] == {c: len(y) / (len(counts) * n) for c, n in counts.items()}
            if "scaler" in fold:
                values = np.log1p(x[train])
                scale = values.std(axis=0)
                scale[scale < 1e-12] = 1
                np.testing.assert_allclose(fold["scaler"]["mean"], values.mean(axis=0))
                np.testing.assert_allclose(fold["scaler"]["scale"], scale)
                assert fold["scaler"]["n_samples_seen"] == len(y)
    pair_groups = dict(groups)
    for phase in classes:
        pair_groups[f"phase/{phase}"] = [k for k in actual if actual[k] == phase]
    for s in manifest["development_scenarios"]:
        for phase in manifest["diagnostics"]["focus_phases"]:
            pair_groups[f"scenario_phase/{s}/{phase}"] = [k for k in actual if k[0] == s and actual[k] == phase]
    assert set(pair_groups) == set(report["paired"])
    for group, keys in pair_groups.items():
        check_pairs(report["paired"][group], [actual[k] for k in keys],
                    [predictions["forest_10s"][k] for k in keys], [predictions["forest_30s"][k] for k in keys])

    def preceding(k, h):
        interval = contexts[k]["previous_interval"]
        history = [v for t, v in all_windows[k[0]].items() if k[1] - h <= t < k[1]
                   and interval and interval[0] <= t and t + 1 <= interval[1]]
        return {"nonempty_windows": len(history), "alert_count": sum(v[0] for v in history)}

    selected_examples = {}
    for phase in manifest["diagnostics"]["focus_phases"]:
        for winner, loser in (("forest_10s", "forest_30s"), ("forest_30s", "forest_10s")):
            selected_examples[f"{phase}/{winner}_only_correct"] = sorted(k for k in actual if actual[k] == phase
                and predictions[winner][k] == phase and predictions[loser][k] != phase)
    for name, h in (("forest_10s", 10), ("forest_30s", 30)):
        keys = [k for k in actual if contexts[k]["previous_interval"] and contexts[k]["elapsed_at_prediction"] <= h]
        counts = Counter()
        new_errors = []
        for k in keys:
            old, new, truth = predictions["lr_current"][k], predictions[name][k], actual[k]
            previous = contexts[k]["previous_interval"][2]
            observed = preceding(k, h)["alert_count"] > 0
            flags = {"reference_correct": old == truth, "candidate_correct": new == truth,
                     "reference_predicts_previous_phase": old == previous, "candidate_predicts_previous_phase": new == previous,
                     "with_observed_previous_phase_history": observed,
                     "previous_phase_prediction_with_observed_history": observed and new == previous,
                     "regressed_vs_reference": old == truth and new != truth,
                     "improved_vs_reference": old != truth and new == truth}
            for f, v in flags.items():
                counts[f] += int(v)
            if old == truth and new == previous:
                new_errors.append(k)
        assert report["carryover"][name] == {"n": len(keys), **counts}
        selected_examples[f"{name}/new_previous_phase_error_vs_lr"] = sorted(new_errors)
    assert report["example_selection"] == {reason: {"available": len(keys), "shown": min(2, len(keys))} for reason, keys in selected_examples.items()}
    assert [(e["selection_reason"], (e["scenario"], e["window_start_epoch"])) for e in report["examples"]] == [
        (reason, k) for reason, keys in selected_examples.items() for k in keys[:2]]
    for example in report["examples"]:
        k = example["scenario"], example["window_start_epoch"]
        i = index[k]
        assert example["true_proxy_label"] == actual[k]
        assert example["predictions"] == {n: p[k] for n, p in predictions.items()}
        for field in ("current", "history_10", "history_30"):
            assert example[field] == data[field][i].tolist()
        for field, value in contexts[k].items():
            assert example[field] == value
        assert example["preceding_phase_history"] == {str(h): preceding(k, h) for h in (10, 30)}
    return {"passed": True, "manifest_sha256": sha256(manifest_path), "diagnostics_sha256": sha256(metrics_path),
            "prediction_sha256": sha256(root / "outputs/temporal_context/predictions.jsonl"),
            "feature_check": feature_check, "predictions_checked": sum(len(p) for p in predictions.values()),
            "metric_groups_checked": metric_groups_checked, "paired_groups_checked": len(pair_groups),
            "examples_checked": len(report["examples"]), "training_fold_audits_checked": 24,
            "implementation_sha256": {str(p.relative_to(root)): sha256(p) for p in sorted((root / "src/triage").glob("frozen_*.py"))},
            "method": "sklearn metrics; independently parsed predictions, interval traversal, boolean paired counts and direct previous-interval history; no refitting",
            "total_wall_seconds": time.perf_counter() - started}
