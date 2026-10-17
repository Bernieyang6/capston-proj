"""Frozen protocol, overlap safeguards, OOF coverage and diagnostic edge cases."""
from copy import deepcopy
import json
from pathlib import Path

import numpy as np
import pytest

from triage import model_comparison as models
from triage.frozen_checks import check_metric, check_pairs
from triage.frozen_spec import CANDIDATES, verify_manifest
from triage.frozen_validation import (
    boundary_context, load_oof, overlap_audit, paired, phase_metrics,
    record_fingerprint, score_targets,
)
from triage.temporal_features import historical_sums

ROOT = Path(__file__).resolve().parents[1]


def test_frozen_configuration_matches_prior_experiment_and_code():
    manifest = json.loads((ROOT / "results/frozen_candidates_v1.json").read_text())
    verify_manifest(manifest, ROOT, check_sources=False)
    for candidate in manifest["candidates"].values():
        assert len(candidate["feature_names"]) == (42 if candidate["horizon_seconds"] else 21)


@pytest.mark.parametrize("change", ["parameters", "preprocessing", "feature_names", "label_mapping", "versions", "development_scenarios", "source_identities", "implementation_identities"])
def test_frozen_manifest_drift_rejected(change):
    manifest = json.loads((ROOT / "results/frozen_candidates_v1.json").read_text())
    if change in ("parameters", "preprocessing", "feature_names"):
        manifest["candidates"]["forest_10s"][change] = "drift"
    else:
        manifest[change] = {}
    with pytest.raises(ValueError):
        verify_manifest(manifest, ROOT, check_sources=False)


def test_overlap_renames_files_records_and_provenance_spans():
    payload = {"id": "native-repeated", "timestamp": 100, "message": "user 12 failed", "host": "a"}
    fingerprint = record_fingerprint("wazuh", payload)
    dev = {"scenarios": ["a"], "file_sha256": ["same-file"], "record_sha256": [fingerprint],
           "source_spans": [{"stream_id": "export-a", "start": 100, "end": 200}]}
    candidate = {"scenarios": ["renamed"], "origin_scenarios": ["a"], "file_sha256": ["same-file"],
                 "record_sha256": [record_fingerprint("wazuh", dict(reversed(list(payload.items()))))],
                 "source_spans": [{"stream_id": "export-a", "start": 150, "end": 250}]}
    result = overlap_audit(dev, candidate)
    assert result["overlap_detected"] and result["all_overlap_checks_completed"]
    assert all(result[f]["count"] == 1 for f in dev)
    candidate["origin_scenarios"] = []
    candidate["file_sha256"] = ["new-file"]
    candidate["record_sha256"] = [record_fingerprint("wazuh", payload | {"timestamp": 101, "message": "user 13 failed"})]
    candidate["source_spans"][0]["start"] = 200
    assert not overlap_audit(dev, candidate)["overlap_detected"]
    assert not overlap_audit(dev, {"scenarios": ["new"]})["all_overlap_checks_completed"]
    candidate["source_spans"][0]["end"] = 199
    with pytest.raises(ValueError, match="span"):
        overlap_audit(dev, candidate)


@pytest.mark.parametrize("second,band", [(100, "first_10s"), (109, "first_10s"),
    (110, "over_10_through_30s"), (129, "over_10_through_30s"),
    (130, "over_30_through_60s"), (159, "over_30_through_60s"), (160, "over_60s")])
def test_exact_completion_time_boundaries(second, band):
    context = boundary_context([("s", second)], ["b"], {"s": [(90, 100, "a"), (100, 200, "b")]})
    assert context["s", second]["band"] == band
    assert context["s", second]["elapsed_at_prediction"] == second + 1 - 100
    assert context["s", second]["previous_interval"] == [90, 100, "a"]


def test_short_fractional_intervals_gaps_and_overlaps():
    intervals = {"s": [(90, 95, "a"), (100.5, 102.5, "b"), (110, 170, "c")]}
    contexts = boundary_context([("s", 101), ("s", 150)], ["b", "c"], intervals)
    assert contexts["s", 101]["previous_interval"] is None
    assert contexts["s", 150]["band"] == "over_30_through_60s"  # Not the second nonempty row.
    assert boundary_context([], [], {"s": [(100.2, 100.9, "short")]}) == {}
    with pytest.raises(ValueError, match="fully contained"):
        boundary_context([("s", 100)], ["b"], intervals)
    with pytest.raises(ValueError, match="Overlapping"):
        boundary_context([], [], {"s": [(90, 101, "a"), (100, 110, "b")]})


def test_unknown_targets_are_preserved_unlabeled_history_is_used():
    history, _ = historical_sums(["a", "a", "b"], np.array([0, 1, 1]), np.array([[5], [2], [90]]), (10,))
    assert history[10][:, 0].tolist() == [0, 5, 0]
    report = score_targets([None, "novel", "known"], ["known"] * 3, ["known"])
    assert report["unlabeled_windows"] == 1
    assert report["unknown_target_counts"] == {"novel": 1}
    assert report["classes"] == ["known", "novel"]
    assert report["primary"]["n"] == 2 and report["primary"]["correct"] == 1
    assert report["primary"]["macro_f1_present_classes"] == .333333
    assert report["known_target_subset"]["accuracy"] == 1
    assert score_targets([None], ["known"], ["known"])["primary"]["accuracy"] is None
    with pytest.raises(ValueError):
        score_targets(["known"], ["invented-prediction"], ["known"])


def oof_fixture(tmp_path):
    expected = {("a", 10): "x", ("b", 50): "y"}
    folds = [{"held_out_scenario": "a", "training_scenarios": ["b"], "test_windows": 1},
             {"held_out_scenario": "b", "training_scenarios": ["a"], "test_windows": 1}]
    rows = [{"model": m, "horizon_seconds": h, "feature_set": "current" if h == 0 else f"past_{h}s",
             "scenario": s, "window_start_epoch": t, "true_proxy_label": y, "predicted_label": y}
            for m, h, _ in CANDIDATES.values() for (s, t), y in expected.items()]
    path = tmp_path / "predictions.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in reversed(rows)))
    return path, expected, folds, rows


def test_oof_identical_coverage_and_scenario_isolation(tmp_path):
    path, expected, folds, rows = oof_fixture(tmp_path)
    result = load_oof(path, expected, folds, ["a", "b"])
    assert all(r == expected for r in result.values())
    folds[0]["training_scenarios"].append("a")
    with pytest.raises(ValueError, match="isolation"):
        load_oof(path, expected, folds, ["a", "b"])


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "label", "scenario", "feature_set"])
def test_prediction_corruption_fails(tmp_path, mutation):
    path, expected, folds, rows = oof_fixture(tmp_path)
    if mutation == "missing":
        rows.pop()
    elif mutation == "duplicate":
        rows.append(rows[0])
    else:
        rows[0][{"label": "true_proxy_label", "scenario": "scenario", "feature_set": "feature_set"}[mutation]] = "bad"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(ValueError):
        load_oof(path, expected, folds, ["a", "b"])


@pytest.mark.parametrize("candidate", list(CANDIDATES))
def test_frozen_candidates_fit_weights_and_transform_only_training(candidate):
    model, horizon, _ = CANDIDATES[candidate]
    width = 42 if horizon else 21
    x = np.tile(np.arange(6).reshape(-1, 1), (1, width)).astype(float)
    y = ["a"] * 4 + ["b"] * 2
    estimator, scaler, audit = models.fit_fold(model, x, y)
    assert audit["class_weights"] == {"a": .75, "b": 1.5}
    assert estimator.get_params() == models.make_model(model).get_params()
    frozen_audit = deepcopy(audit)
    assert len(models.predict_fold(model, estimator, scaler, np.full((3, width), 1e6))) == 3
    assert audit == frozen_audit
    if scaler is not None:
        np.testing.assert_allclose(scaler.mean_, np.log1p(x).mean(axis=0))
        assert scaler.n_samples_seen_ == 6
    else:
        assert "scaler" not in audit


def test_pair_counts_correct_counts_and_independent_corruption_detection():
    actual = ["a", "b", "a", "b"]
    left = ["a", "b", "b", "a"]
    right = ["a", "a", "a", "a"]
    counts = paired(actual, left, right)
    assert counts == {"n": 4, "both_correct": 1, "only_10s_correct": 1, "only_30s_correct": 1, "both_wrong": 1}
    check_pairs(counts, actual, left, right)
    metric = models.metrics(actual, left, ["a", "b"])
    metric["phase_details"] = phase_metrics(metric, ["a", "b"])
    check_metric(metric, actual, left, ["a", "b"])
    assert metric["correct"] == 2
    assert metric["phase_details"]["a"]["wrong_destinations"] == {"b": 1}
    metric["correct"] = 3
    with pytest.raises(AssertionError):
        check_metric(metric, actual, left, ["a", "b"])
    counts["both_correct"] = 2
    with pytest.raises(AssertionError):
        check_pairs(counts, actual, left, right)
    assert paired([], [], [])["n"] == 0
    with pytest.raises(ValueError):
        paired(actual, left[:1], right)
