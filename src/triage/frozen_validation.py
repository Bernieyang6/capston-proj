"""Frozen candidate diagnostics. No fitting, feature selection, or model search.

Labels are used here only to score saved out-of-fold predictions and describe
transitions. Original alert records and prediction files are never rewritten.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import time

import numpy as np

from triage import model_comparison as models
from triage.frozen_spec import CANDIDATES, FOCUS_PHASES, verify_manifest
from triage.label import load_intervals
from triage.ml_features import FEATURE_NAMES
from triage.temporal_features import load_temporal_features

BANDS = ("first_10s", "over_10_through_30s", "over_30_through_60s", "over_60s")
CELLS = ("both_correct", "only_10s_correct", "only_30s_correct", "both_wrong")


def record_fingerprint(source: str, original_payload: dict) -> str:
    """Hash the unmodified original payload, outside any scenario/file wrapper.

    Native IDs alone are not evidence of overlap. No message normalization,
    timestamp removal, or deletion of original payload fields is allowed.
    """
    return hashlib.sha256(json.dumps([source, original_payload], sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def overlap_audit(development: dict, candidate: dict) -> dict:
    """Conservative overlap checks; a clean result is NOT an admission decision.

    Source spans are [start,end) with stable provenance stream_id, not a renamed
    scenario or detector name. Missing record/spans checks remain 'not_checked'.
    Schema/label/export completeness still require separate provenance review.
    """
    result = {}
    for field in ("scenarios", "file_sha256", "record_sha256"):
        if field not in development or field not in candidate:
            result[field] = {"status": "not_checked"}
        else:
            left, right = set(development[field]), set(candidate[field])
            if field == "scenarios":
                left |= set(development.get("origin_scenarios", []))
                right |= set(candidate.get("origin_scenarios", []))
            common = sorted(left & right)
            result[field] = {"status": "overlap" if common else "no_overlap", "count": len(common),
                             "examples": common[:5]}
    if "source_spans" not in development or "source_spans" not in candidate:
        result["source_spans"] = {"status": "not_checked"}
    else:
        overlaps = []
        for span in development["source_spans"] + candidate["source_spans"]:
            if not span["stream_id"] or span["start"] >= span["end"]:
                raise ValueError("Invalid provenance source span")
        for a in development["source_spans"]:
            for b in candidate["source_spans"]:
                if a["stream_id"] == b["stream_id"] and max(a["start"], b["start"]) < min(a["end"], b["end"]):
                    overlaps.append({"stream_id": a["stream_id"], "start": max(a["start"], b["start"]),
                                     "end": min(a["end"], b["end"])})
        result["source_spans"] = {"status": "overlap" if overlaps else "no_overlap",
                                  "count": len(overlaps), "examples": overlaps[:5]}
    result["overlap_detected"] = any(v.get("status") == "overlap" for v in result.values())
    result["all_overlap_checks_completed"] = all(v.get("status") != "not_checked" for v in result.values() if isinstance(v, dict))
    return result


def score_targets(actual, predicted, training_classes):
    """Keep unknown targets in primary scoring; exclude only explicit None labels."""
    if len(actual) != len(predicted):
        raise ValueError("Prediction coverage differs from targets")
    eligible = [(a, p) for a, p in zip(actual, predicted, strict=True) if a is not None]
    if any(not isinstance(a, str) or not a or not isinstance(p, str) or not p for a, p in eligible):
        raise ValueError("Invalid target or prediction")
    unknown = Counter(a for a, _ in eligible if a not in training_classes)
    classes = list(training_classes) + sorted(set(unknown) - set(training_classes))
    if any(p not in training_classes for _, p in eligible):
        raise ValueError("Prediction outside frozen training class vocabulary")
    a, p = [a for a, _ in eligible], [p for _, p in eligible]
    known = [(a, p) for a, p in eligible if a in training_classes]
    return {"classes": classes, "unlabeled_windows": len(actual) - len(eligible),
            "unknown_target_counts": dict(sorted(unknown.items())),
            "primary": models.metrics(a, p, classes),
            "known_target_subset": models.metrics([a for a, _ in known], [p for _, p in known], list(training_classes))}


def paired(actual, left, right):
    if not (len(actual) == len(left) == len(right)):
        raise ValueError("Paired predictions require identical coverage")
    counts = dict.fromkeys(CELLS, 0)
    for a, l, r in zip(actual, left, right, strict=True):
        cell = ("both_correct" if r == a else "only_10s_correct") if l == a else (
            "only_30s_correct" if r == a else "both_wrong")
        counts[cell] += 1
    return {"n": len(actual), **counts}


def boundary_context(identities, labels, intervals):
    """Completion-time bands; current [t,t+1) must be fully in its interval."""
    for rows in intervals.values():
        if rows != sorted(rows) or any(not np.isfinite(a) or not np.isfinite(b) or a >= b for a, b, _ in rows):
            raise ValueError("Invalid or unsorted intervals")
        if any(a[1] > b[0] for a, b in zip(rows, rows[1:])):
            raise ValueError("Overlapping intervals")
    result = {}
    for key, label in zip(identities, labels, strict=True):
        scenario, t = key
        rows = intervals.get(scenario, [])
        pos = bisect_right([r[0] for r in rows], t) - 1
        if pos < 0 or not (rows[pos][0] <= t and t + 1 <= rows[pos][1]) or rows[pos][2] != label:
            raise ValueError(f"Target window not fully contained in its proxy interval: {key}")
        start, end, _ = rows[pos]
        elapsed = t + 1 - start
        band = BANDS[0 if elapsed <= 10 else 1 if elapsed <= 30 else 2 if elapsed <= 60 else 3]
        previous = rows[pos - 1] if pos and rows[pos - 1][1] == start and rows[pos - 1][2] != label else None
        result[key] = {"phase_start": start, "phase_end": end, "elapsed_at_prediction": elapsed,
                       "band": band, "previous_interval": list(previous) if previous else None}
    return result


def load_oof(path, expected, folds, development_scenarios):
    scenarios = set(development_scenarios)
    if {s for s, _ in expected} != scenarios or len(folds) != len(scenarios):
        raise ValueError("Scenario coverage mismatch")
    seen_folds = set()
    for fold in folds:
        s = fold["held_out_scenario"]
        if (s in seen_folds or s not in scenarios or set(fold["training_scenarios"]) != scenarios - {s}
                or len(fold["training_scenarios"]) != len(scenarios) - 1):
            raise ValueError("Invalid held-out scenario isolation")
        seen_folds.add(s)
        if fold["test_windows"] != sum(key[0] == s for key in expected):
            raise ValueError("Fold target coverage mismatch")
    rows = {name: {} for name in CANDIDATES}
    lookup = {(m, h): name for name, (m, h, _) in CANDIDATES.items()}
    with Path(path).open() as handle:
        for line in handle:
            row = json.loads(line)
            name = lookup.get((row["model"], row["horizon_seconds"]))
            if name is None:
                continue
            key = (row["scenario"], row["window_start_epoch"])
            expected_set = "current" if row["horizon_seconds"] == 0 else f"past_{row['horizon_seconds']}s"
            if row["feature_set"] != expected_set or key not in expected or row["true_proxy_label"] != expected[key]:
                raise ValueError("Prediction identity, label or feature-set mismatch")
            if row["predicted_label"] not in set(expected.values()):
                raise ValueError("Prediction outside development class vocabulary")
            if key in rows[name]:
                raise ValueError("Duplicate prediction identity")
            rows[name][key] = row["predicted_label"]
    if any(set(v) != set(expected) for v in rows.values()):
        raise ValueError("Missing prediction identities")
    return rows


def phase_metrics(metric, classes):
    result = {}
    for i, label in enumerate(classes):
        row = metric["confusion_matrix"][i]
        wrong = [(classes[j], count) for j, count in enumerate(row) if j != i and count]
        result[label] = {"correct": row[i], **metric["per_class"][label],
                         "wrong_destinations": dict(sorted(wrong, key=lambda x: (-x[1], x[0])))}
    return result


def run_diagnostics(root: Path, manifest_path: Path) -> dict:
    started = time.perf_counter()
    manifest = json.loads(manifest_path.read_text())
    verify_manifest(manifest, root)
    prior = json.loads((root / "results/temporal_context_comparison.json").read_text())
    audit = json.loads((root / "results/temporal_feature_audit.json").read_text())
    data = load_temporal_features(root / "data/processed/temporal_context.npz", audit)
    identities = list(zip(data["scenarios"].tolist(), data["window_start_epoch"].tolist(), strict=True))
    if len(set(identities)) != len(identities):
        raise ValueError("Duplicate feature identity")
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    predictions = load_oof(root / "outputs/temporal_context/predictions.jsonl", expected,
                           prior["folds"], manifest["development_scenarios"])
    classes = manifest["class_order"]
    if sorted(set(expected.values())) != classes:
        raise ValueError("Development class vocabulary drift")
    intervals = load_intervals(root / "data/raw/ait_ads/labels.csv")
    contexts = boundary_context(identities, list(expected.values()), intervals)
    keys = sorted(expected)
    groups = {"overall": keys}
    groups.update({f"scenario/{s}": [k for k in keys if k[0] == s] for s in manifest["development_scenarios"]})
    groups.update({f"boundary/{band}": [k for k in keys if contexts[k]["band"] == band] for band in BANDS})
    metrics = {}
    for name in CANDIDATES:
        metrics[name] = {}
        for group, subset in groups.items():
            m = models.metrics([expected[k] for k in subset], [predictions[name][k] for k in subset], classes)
            metrics[name][group] = {**m, "phase_details": phase_metrics(m, classes)}
        metrics[name]["mean_scenario_macro_f1"] = float(np.mean([
            metrics[name][f"scenario/{s}"]["macro_f1_present_classes"] for s in manifest["development_scenarios"]]))
        original = prior["combinations"][CANDIDATES[name][2]]["pooled"]
        if any(metrics[name]["overall"][k] != v for k, v in original.items()):
            raise ValueError("Recomputed metrics disagree with saved experiment")
    pair_groups = dict(groups)
    pair_groups.update({f"phase/{p}": [k for k in keys if expected[k] == p] for p in classes})
    pair_groups.update({f"scenario_phase/{s}/{p}": [k for k in keys if k[0] == s and expected[k] == p]
                        for s in manifest["development_scenarios"] for p in FOCUS_PHASES})
    pairs = {g: paired([expected[k] for k in subset], [predictions["forest_10s"][k] for k in subset],
                       [predictions["forest_30s"][k] for k in subset]) for g, subset in pair_groups.items()}
    # All windows, including unlabeled history. These data never enter fitting here.
    all_windows = defaultdict(dict)
    population = Counter()
    with (root / "data/processed/windows_1s.jsonl").open() as handle:
        for line in handle:
            r = json.loads(line)
            t, s = r["window_start_epoch"], r["scenario"]
            if t in all_windows[s]:
                raise ValueError("Duplicate source window")
            all_windows[s][t] = r["features"]
            population["unlabeled" if r["label"] is None else "labeled"] += 1
    index = {k: i for i, k in enumerate(identities)}

    def previous_counts(key, horizon):
        previous = contexts[key]["previous_interval"]
        t = key[1]
        rows = [all_windows[key[0]][s] for s in range(t - horizon, t)
                if s in all_windows[key[0]] and previous and previous[0] <= s and s + 1 <= previous[1]]
        return {"nonempty_windows": len(rows), "alert_count": sum(r[0] for r in rows)}

    def example(key, reason):
        i = index[key]
        return {"scenario": key[0], "window_start_epoch": key[1], "true_proxy_label": expected[key],
                "selection_reason": reason, "predictions": {name: p[key] for name, p in predictions.items()},
                **contexts[key], "current": data["current"][i].tolist(),
                "history_10": data["history_10"][i].tolist(), "history_30": data["history_30"][i].tolist(),
                "preceding_phase_history": {str(h): previous_counts(key, h) for h in (10, 30)}}

    examples = []
    example_groups = {}
    for phase in FOCUS_PHASES:
        for winner, loser in (("forest_10s", "forest_30s"), ("forest_30s", "forest_10s")):
            selected = [k for k in keys if expected[k] == phase and predictions[winner][k] == expected[k]
                        and predictions[loser][k] != expected[k]]
            reason = f"{phase}/{winner}_only_correct"
            example_groups[reason] = {"available": len(selected), "shown": min(2, len(selected))}
            examples.extend(example(k, reason) for k in selected[:2])
    carryover = {}
    for name, horizon in (("forest_10s", 10), ("forest_30s", 30)):
        subset = [k for k in keys if contexts[k]["previous_interval"] and contexts[k]["elapsed_at_prediction"] <= horizon]
        counts = Counter()
        new_errors = []
        for k in subset:
            previous_label = contexts[k]["previous_interval"][2]
            old, new, actual = predictions["lr_current"][k], predictions[name][k], expected[k]
            observed = previous_counts(k, horizon)
            counts["reference_correct"] += old == actual
            counts["candidate_correct"] += new == actual
            counts["reference_predicts_previous_phase"] += old == previous_label
            counts["candidate_predicts_previous_phase"] += new == previous_label
            counts["with_observed_previous_phase_history"] += observed["alert_count"] > 0
            counts["previous_phase_prediction_with_observed_history"] += new == previous_label and observed["alert_count"] > 0
            counts["regressed_vs_reference"] += old == actual and new != actual
            counts["improved_vs_reference"] += old != actual and new == actual
            if old == actual and new == previous_label:
                new_errors.append(k)
        reason = f"{name}/new_previous_phase_error_vs_lr"
        example_groups[reason] = {"available": len(new_errors), "shown": min(2, len(new_errors))}
        examples.extend(example(k, reason) for k in new_errors[:2])
        carryover[name] = {"n": len(subset), **dict(counts)}
    interval_coverage = []
    for s, rows in sorted(intervals.items()):
        for a, b, label in rows:
            n = sum(k[0] == s and a <= k[1] and k[1] + 1 <= b for k in keys)
            interval_coverage.append({"scenario": s, "start": a, "end": b, "phase": label, "eligible_windows": n})
    return {"schema_version": 1, "evaluation_kind": "development_oof_diagnostics_only",
            "independent_validation": {"performed": False, "reason": "No verified compatible unused scenario found; see frozen_data_availability.json"},
            "manifest_sha256": models.sha256(manifest_path), "classes": classes,
            "prediction_source": manifest["source_identities"]["outputs/temporal_context/predictions.jsonl"],
            "feature_names": list(FEATURE_NAMES), "population": dict(population),
            "coverage": {"unique_targets": len(keys), "predictions_per_candidate": {n: len(p) for n, p in predictions.items()},
                         "scenario_isolation_checked": True},
            "metrics": metrics, "paired": pairs, "carryover": carryover,
            "example_selection": example_groups, "examples": examples, "interval_coverage": interval_coverage,
            "boundary_composition": {band: dict(sorted(Counter(expected[k] for k in groups[f"boundary/{band}"]).items())) for band in BANDS},
            "models_refitted": False, "total_wall_seconds": time.perf_counter() - started}
