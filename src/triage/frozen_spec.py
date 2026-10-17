"""Versioned, no-search candidate protocol and immutable manifest checks."""
from __future__ import annotations

import json
from pathlib import Path

from triage import model_comparison as models
from triage.temporal_features import feature_names


CANDIDATES = {
    "lr_current": ("logistic_regression", 0, "current/logistic_regression"),
    "forest_10s": ("random_forest", 10, "past_10s/random_forest"),
    "forest_30s": ("random_forest", 30, "past_30s/random_forest"),
}
FOCUS_PHASES = ("cracking", "reverse_shell", "network_scans", "webshell")
FOCUS_SCENARIOS = ("harrison", "santos", "shaw")
SOURCE_PATHS = ("data/processed/windows_1s.jsonl", "data/processed/temporal_context.npz",
                "data/raw/ait_ads/labels.csv", "outputs/temporal_context/predictions.jsonl",
                "results/temporal_context_comparison.json", "results/temporal_feature_audit.json",
                "results/model_comparison.json", "requirements.txt")
CODE_PATHS = tuple("src/triage/" + name for name in (
    "ml_features.py", "ml_evaluation.py", "model_comparison.py", "temporal_features.py",
    "temporal_comparison.py", "label.py", "normalize.py"))


def file_identity(path: Path) -> dict:
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": models.sha256(path)}


def create_manifest(root: Path, date: str) -> dict:
    prior = json.loads((root / "results/temporal_context_comparison.json").read_text())
    scenarios = sorted(f["held_out_scenario"] for f in prior["folds"])
    paths = list(SOURCE_PATHS)
    paths += [f"data/raw/ait_ads/{scenario}_{source}.json" for scenario in scenarios for source in ("wazuh", "aminer")]
    candidates = {}
    for name, (model, horizon, previous_key) in CANDIDATES.items():
        config = prior["configuration"][model]
        if models.make_model(model).get_params() != config["parameters"]:
            raise ValueError(f"Implementation no longer matches previous frozen configuration: {model}")
        candidates[name] = {"model": model, "horizon_seconds": horizon, "previous_prediction_key": previous_key,
                            "feature_names": feature_names(horizon), **config}
    return {
        "schema_version": 1, "protocol_id": "frozen_candidates_v1", "frozen_date": date,
        "frozen_before_new_data_discovery": True,
        "selection_disclosure": "These candidates were selected using all eight development scenarios, their temporal results and prior error analysis. They are not independent validation data.",
        "development_scenarios": scenarios, "candidates": candidates,
        "class_order": prior["classes"], "label_mapping": {name: name for name in prior["classes"]},
        "label_semantics": "Exact scenario-specific attack-time phase names; current [t,t+1) must lie entirely in a non-overlapping interval. Unmatched windows stay unlabeled, never benign; no invented equivalences.",
        "features": {"current": "[t,t+1), prediction at t+1", "history": "[t-H,t), same scenario, include t-H and exclude t",
                     "history_population": "All retained-alert nonempty windows, including unlabeled windows",
                     "missing_seconds": "Zero counts only with complete alert-export provenance; reject incomplete/truncated exports",
                     "partial_history": "Available prior history only; no cross-scenario borrowing or rescaling"},
        "independent_protocol": {
            "training": "Fit once on all eight development scenarios only; train-only transforms and balanced weights n/(k*class_count)",
            "evaluation": "Previously unused compatible complete scenarios; no tuning/refitting on their features or labels",
            "admission": ["author provenance and unused scenario identity", "no renamed/source-split/development reuse",
                          "no duplicate files or original records or overlapping source-time identities",
                          "compatible detector schemas and exact feature mapping", "compatible interval proxy labels",
                          "documented complete export"],
            "unknown_target_classes": "Preserve and report exact unknown names/counts. Append sorted unknown labels to matrix order; primary supported-class macro F1 includes them. Also report known-target subset separately, never as a replacement.",
            "unlabeled": "History input only; excluded from label scoring with counts reported"},
        "metrics": ["correct/total", "accuracy", "pooled supported-class macro F1", "mean scenario macro F1",
                    "per-class correct, true support, predicted count, precision, recall, F1", "confusion matrices",
                    "incorrect destination labels", "candidate paired correctness on identical windows"],
        "macro_f1": "Mean unrounded class F1 over positive true support, rounded to six decimals. Absent true class P/R/F1=null; its predictions remain errors. Pooled is not mean scenario F1.",
        "diagnostics": {
            "focus_phases": list(FOCUS_PHASES), "focus_scenarios": list(FOCUS_SCENARIOS),
            "boundary_clock": "Elapsed seconds at prediction time: (window_start+1)-phase_start",
            "boundary_subsets": {"first_10s": "0 < elapsed <= 10", "over_10_through_30s": "10 < elapsed <= 30",
                                 "over_30_through_60s": "30 < elapsed <= 60", "over_60s": "elapsed > 60"},
            "short_intervals": "Use only complete eligible windows; empty subsets remain empty, no padding",
            "gaps": "Unknown; previous phase exists only for abutting differently labeled intervals",
            "overlaps": "Reject ambiguous overlapping intervals, do not silently prioritize a label",
            "paired_cells": ["both_correct", "only_10s_correct", "only_30s_correct", "both_wrong"],
            "examples": "For each weak phase and each one-candidate-correct direction, first two identities in scenario/time order; also first two new previous-phase errors per candidate. Report observed current/10s/30s counts, not causal explanations.",
            "carryover": "Among complete current windows within H seconds (at prediction time) of an abutting phase change, compare previous-phase predictions and actually observed historical count contributions from the preceding interval. Association only."},
        "compute": {"seed": 0, "threads": 1, "forest_n_jobs": 1, "tuning": False},
        "versions": {"python": models.platform.python_version(), "numpy": models.np.__version__,
                     "scipy": models.scipy.__version__, "scikit_learn": models.sklearn.__version__,
                     "threadpoolctl": models.threadpoolctl.__version__},
        "source_identities": {p: file_identity(root / p) | {"path": p} for p in paths},
        "implementation_identities": {p: file_identity(root / p) | {"path": p} for p in CODE_PATHS},
    }


def verify_manifest(manifest: dict, root: Path, *, check_sources: bool = True) -> None:
    if manifest["schema_version"] != 1 or manifest["protocol_id"] != "frozen_candidates_v1":
        raise ValueError("Unsupported frozen protocol")
    if set(manifest["candidates"]) != set(CANDIDATES):
        raise ValueError("Frozen candidate set changed")
    previous = json.loads((root / "results/temporal_context_comparison.json").read_text())
    if (manifest["class_order"] != previous["classes"]
            or manifest["label_mapping"] != {c: c for c in previous["classes"]}
            or manifest["development_scenarios"] != sorted(f["held_out_scenario"] for f in previous["folds"])):
        raise ValueError("Frozen class mapping or development scenarios changed")
    versions = {"python": models.platform.python_version(), "numpy": models.np.__version__,
                "scipy": models.scipy.__version__, "scikit_learn": models.sklearn.__version__,
                "threadpoolctl": models.threadpoolctl.__version__}
    if manifest["versions"] != versions:
        raise ValueError("Dependency versions differ from the frozen environment")
    expected_paths = set(SOURCE_PATHS) | {f"data/raw/ait_ads/{s}_{source}.json"
        for s in manifest["development_scenarios"] for source in ("wazuh", "aminer")}
    if (set(manifest["source_identities"]) != expected_paths
            or set(manifest["implementation_identities"]) != set(CODE_PATHS)):
        raise ValueError("Frozen source or implementation identity inventory changed")
    for name, (model, horizon, prediction_key) in CANDIDATES.items():
        candidate = manifest["candidates"][name]
        expected = {"model": model, "horizon_seconds": horizon, "previous_prediction_key": prediction_key,
                    "feature_names": feature_names(horizon), **previous["configuration"][model]}
        if candidate != expected or candidate["parameters"] != models.make_model(model).get_params():
            raise ValueError(f"Frozen configuration drift: {name}")
    groups = [manifest["implementation_identities"]]
    if check_sources:
        groups.append(manifest["source_identities"])
    for group in groups:
        for path, identity in group.items():
            if models.sha256(root / path) != identity["sha256"]:
                raise ValueError(f"Frozen source or implementation changed: {path}")
