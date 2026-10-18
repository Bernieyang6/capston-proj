"""Six fixed comparisons: original models versus richer CURRENT observations."""
from collections import Counter
import json
from pathlib import Path
import time

import numpy as np
from threadpoolctl import threadpool_limits

from triage import model_comparison as baseline
from triage.frozen_spec import CANDIDATES, verify_manifest, FOCUS_PHASES
from triage.frozen_validation import load_oof, phase_metrics
from triage.rich_features import DetectorVocabulary, window_tokens
from triage.temporal_features import load_temporal_features

CONFIGURATIONS = {"A": ("lr_current", False), "B": ("lr_current", True),
                  "C": ("forest_10s", False), "D": ("forest_10s", True),
                  "E": ("forest_30s", False), "F": ("forest_30s", True)}
PAIRS = (("A", "B"), ("C", "D"), ("E", "F"))


def change_counts(actual, old, new, classes):
    result = {}
    for phase in classes:
        counts = Counter()
        fixed_from, regressed_to = Counter(), Counter()
        for a, b, c in zip(actual, old, new, strict=True):
            if a == phase:
                counts["support"] += 1
                counts["both_correct"] += b == a and c == a
                counts["corrected"] += b != a and c == a
                counts["regressed"] += b == a and c != a
                counts["both_wrong"] += b != a and c != a
                if b != a and c == a:
                    fixed_from[b] += 1
                if b == a and c != a:
                    regressed_to[c] += 1
            else:
                counts["old_wrong_assignments_into_phase"] += b == phase
                counts["new_wrong_assignments_into_phase"] += c == phase
        result[phase] = {**{k: counts[k] for k in ("support", "both_correct", "corrected", "regressed", "both_wrong",
            "old_wrong_assignments_into_phase", "new_wrong_assignments_into_phase")},
            "corrected_from": dict(sorted(fixed_from.items())), "regressed_to": dict(sorted(regressed_to.items()))}
    return result


def load_inputs(root):
    manifest_path = root / "results/frozen_candidates_v1.json"
    manifest = json.loads(manifest_path.read_text())
    verify_manifest(manifest, root)
    protocol_path = root / "results/rich_feature_protocol.json"
    protocol = json.loads(protocol_path.read_text())
    inspection = root / "results/RICH_FEATURE_ERROR_ANALYSIS.md"
    if baseline.sha256(inspection) != protocol["initial_error_analysis_sha256"]:
        raise ValueError("Initial diagnosis changed after representation freeze")
    if protocol["family"] != "structured_detector_identity_v1" or protocol["vocabulary"] != {"max_features": 128, "min_windows": 2}:
        raise ValueError("Representation changed; no variant search permitted")
    evidence_audit = json.loads((root / "results/rich_evidence_audit.json").read_text())
    audit = json.loads((root / "results/temporal_feature_audit.json").read_text())
    data = load_temporal_features(root / "data/processed/temporal_context.npz", audit)
    identities = list(zip(data["scenarios"].tolist(), data["window_start_epoch"].tolist(), strict=True))
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    prior = json.loads((root / "results/temporal_context_comparison.json").read_text())
    reference = load_oof(root / "outputs/temporal_context/predictions.jsonl", expected, prior["folds"], manifest["development_scenarios"])
    path = root / "outputs/rich_features/current_detector_observations.jsonl"
    if baseline.sha256(path) != evidence_audit["artifacts"][str(path.relative_to(root))]["sha256"]:
        raise ValueError("Joined detector observations changed")
    observations = {}
    with path.open() as handle:
        for line in handle:
            row = json.loads(line)
            key = row["scenario"], row["window_start_epoch"]
            if key in observations:
                raise ValueError("Duplicate joined current window")
            observations[key] = window_tokens(row)
    if set(observations) != set(expected) or len(identities) != len(expected):
        raise ValueError("Joined detector population differs from labeled targets")
    rows = [observations[k] for k in identities]
    if any(sum(r.values()) != int(data["current"][i, 0]) for i, r in enumerate(rows)):
        raise ValueError("Detector identities do not conserve current alerts")
    return manifest, protocol, prior, data, identities, rows, reference


def compare(root: Path):
    started = time.perf_counter()
    manifest, protocol, prior, data, identities, rows, reference = load_inputs(root)
    scenarios, labels = data["scenarios"], data["labels"].tolist()
    classes = manifest["class_order"]
    output = root / "outputs/rich_features/predictions.jsonl"
    output.parent.mkdir(parents=True, exist_ok=True)
    pending = output.with_suffix(".partial")
    result = {"schema_version": 1, "development_only": True, "classes": classes,
        "protocol_sha256": baseline.sha256(root / "results/rich_feature_protocol.json"),
        "frozen_reference_manifest_sha256": baseline.sha256(root / "results/frozen_candidates_v1.json"),
        "evidence_audit_sha256": baseline.sha256(root / "results/rich_evidence_audit.json"),
        "configuration": manifest["candidates"], "versions": manifest["versions"],
        "outer_folds": prior["folds"], "vocabulary_folds": [], "configurations": {}, "changes": {}}
    predictions = {c: {} for c in CONFIGURATIONS}
    for c, (candidate, enriched) in CONFIGURATIONS.items():
        result["configurations"][c] = {"candidate": candidate, "enriched": enriched, "folds": []}
    with threadpool_limits(limits=1), pending.open("w") as handle:
        for scenario in manifest["development_scenarios"]:
            train = np.flatnonzero(scenarios != scenario)
            test = np.flatnonzero(scenarios == scenario)
            y_train, y_test = [labels[i] for i in train], [labels[i] for i in test]
            started_vocab = time.perf_counter()
            vocabulary = DetectorVocabulary(**protocol["vocabulary"]).fit([rows[i] for i in train])
            extra_train, train_counts = vocabulary.transform([rows[i] for i in train])
            extra_test, test_counts = vocabulary.transform([rows[i] for i in test])
            result["vocabulary_folds"].append({"held_out_scenario": scenario,
                "training_scenarios": sorted(set(scenarios[train].tolist())), "names": vocabulary.names,
                "training_document_frequency": vocabulary.document_frequency,
                "training": train_counts, "held_out": test_counts,
                "build_seconds": time.perf_counter() - started_vocab})
            for c, (candidate, enriched) in CONFIGURATIONS.items():
                model, h, old_key = CANDIDATES[candidate]
                x = np.column_stack((data["current"], data[f"history_{h}"])) if h else data["current"]
                x_train, x_test = x[train].astype(float), x[test].astype(float)
                if enriched:
                    x_train = np.column_stack((x_train, extra_train))
                    x_test = np.column_stack((x_test, extra_test))
                estimator, scaler, audit = baseline.fit_fold(model, x_train, y_train)
                prediction_start = time.perf_counter()
                predicted = baseline.predict_fold(model, estimator, scaler, x_test)
                audit["prediction_seconds"] = time.perf_counter() - prediction_start
                if model == "logistic_regression":
                    original_fold = next(f for f in prior["combinations"][old_key]["folds"] if f["held_out_scenario"] == scenario)
                    # Independent column scaling leaves the old transformed values intact.
                    np.testing.assert_allclose(audit["scaler"]["mean"][:21], original_fold["scaler"]["mean"], rtol=1e-12, atol=1e-12)
                    np.testing.assert_allclose(audit["scaler"]["scale"][:21], original_fold["scaler"]["scale"], rtol=1e-12, atol=1e-12)
                for i, prediction in zip(test, predicted, strict=True):
                    key = identities[i]
                    if key in predictions[c]:
                        raise ValueError("Duplicate prediction")
                    if not enriched and prediction != reference[candidate][key]:
                        raise ValueError(f"Original reference prediction changed: {c}/{key}")
                    predictions[c][key] = prediction
                    handle.write(json.dumps({"configuration": c, "scenario": key[0], "window_start_epoch": key[1],
                        "true_proxy_label": labels[i], "predicted_label": prediction}, separators=(",", ":")) + "\n")
                audit.update(held_out_scenario=scenario, feature_count=x_train.shape[1],
                             metrics=baseline.metrics(y_test, predicted, classes))
                result["configurations"][c]["folds"].append(audit)
            print(f"Completed all six configurations: {scenario}; {len(vocabulary.names)} new columns", flush=True)
    if any(set(p) != set(identities) for p in predictions.values()):
        raise ValueError("Incomplete prediction coverage")
    pending.replace(output)
    for c, entry in result["configurations"].items():
        predicted = [predictions[c][k] for k in identities]
        entry["pooled"] = baseline.metrics(labels, predicted, classes)
        entry["phase_details"] = phase_metrics(entry["pooled"], classes)
        entry["mean_scenario_macro_f1"] = float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in entry["folds"]]))
        entry["training_seconds"] = sum(f["training_seconds"] for f in entry["folds"])
        entry["prediction_seconds"] = sum(f["prediction_seconds"] for f in entry["folds"])
        print(c, entry["pooled"]["correct"], entry["pooled"]["macro_f1_present_classes"], flush=True)
    for old, new in PAIRS:
        subsets = {"overall": list(range(len(labels)))}
        subsets.update({s: np.flatnonzero(scenarios == s).tolist() for s in manifest["development_scenarios"]})
        result["changes"][f"{old}->{new}"] = {s: change_counts([labels[i] for i in ix],
            [predictions[old][identities[i]] for i in ix], [predictions[new][identities[i]] for i in ix], classes) for s, ix in subsets.items()}
        result["configurations"][new]["delta_vs_original"] = {k: result["configurations"][new]["pooled"][k] - result["configurations"][old]["pooled"][k]
                                                               for k in ("correct", "accuracy", "macro_f1_present_classes")}
    result["prediction_coverage"] = {"per_configuration": {c: len(p) for c, p in predictions.items()},
        "sha256": baseline.sha256(output), "bytes": output.stat().st_size, "reference_predictions_identical": True}
    result["implementation_sha256"] = {p.name: baseline.sha256(p) for p in (Path(__file__), Path(__file__).with_name("rich_features.py"))}
    result["wall_seconds"] = time.perf_counter() - started
    (root / "results/rich_feature_comparison.json").write_text(json.dumps(result, separators=(",", ":")) + "\n")
    return result
