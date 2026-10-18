"""Add semantic context to verified rich references; fit only three new models."""
from collections import Counter
import copy
import json
from pathlib import Path
import time

import numpy as np
from threadpoolctl import threadpool_limits

from triage import model_comparison as baseline
from triage.aminer_context import ContextVocabulary, context_counts, UNRESOLVED
from triage.frozen_spec import CANDIDATES, FOCUS_PHASES
from triage.frozen_validation import phase_metrics
from triage.rich_checks import read_predictions
from triage.rich_comparison import load_inputs, change_counts
from triage.rich_features import DetectorVocabulary
from triage.rich_evidence import digest
from triage.temporal_features import array_digest

PAIRS = (("B", "B_context"), ("D", "D_context"), ("F", "F_context"))
CANDIDATE = {"B": "lr_current", "D": "forest_10s", "F": "forest_30s"}
PROTOCOL = "results/aminer_context_protocol.json"
METRICS = "results/aminer_context_comparison.json"
PREDICTIONS = "outputs/aminer_context/predictions.jsonl"
IMPLEMENTATION = ("src/triage/aminer_context.py", "src/triage/aminer_experiment.py")


def check_hash(root, path, expected):
    if baseline.sha256(root / path) != expected:
        raise ValueError(f"Artifact identity changed: {path}")


def load_reused(root):
    """Verify the original full manifest and chained rich validation receipt.

    Re-hash inputs, but never rebuild raw evidence, temporal arrays or old fits.
    """
    manifest, rich_protocol, prior, data, identities, rich_rows, _ = load_inputs(root)
    rich = json.loads((root / "results/rich_feature_comparison.json").read_text())
    receipt = json.loads((root / "results/rich_feature_validation.json").read_text())
    if not receipt["passed"] or not receipt["original_predictions_identical"]:
        raise ValueError("Rich validation was not successful")
    for key, path in (("metrics_sha256", "results/rich_feature_comparison.json"),
                      ("predictions_sha256", "outputs/rich_features/predictions.jsonl"),
                      ("checker_sha256", "src/triage/rich_checks.py")):
        check_hash(root, path, receipt[key])
    check_hash(root, "results/rich_feature_protocol.json", rich["protocol_sha256"])
    check_hash(root, "results/rich_evidence_audit.json", rich["evidence_audit_sha256"])
    check_hash(root, "results/frozen_candidates_v1.json", rich["frozen_reference_manifest_sha256"])
    for name, checksum in rich["implementation_sha256"].items():
        check_hash(root, "src/triage/" + name, checksum)
    if rich["outer_folds"] != prior["folds"] or rich["configuration"] != manifest["candidates"] or rich["versions"] != manifest["versions"]:
        raise ValueError("Rich folds, parameters or dependencies changed")
    evidence_audit = json.loads((root / "results/rich_evidence_audit.json").read_text())
    for path, identity in evidence_audit["artifacts"].items():
        check_hash(root, path, identity["sha256"])
    observations = {}
    for line in (root / "outputs/rich_features/current_detector_observations.jsonl").read_text().splitlines():
        row = json.loads(line)
        observations[(row["scenario"], row["window_start_epoch"])] = row
    contexts = [context_counts(observations[k]) for k in identities]
    np.testing.assert_array_equal([sum(r.values()) for r in contexts], data["current"][:, 2])
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    predictions = read_predictions(root / "outputs/rich_features/predictions.jsonl", expected)
    if len(expected) != 8020:
        raise ValueError("Target population changed")
    return manifest, rich, data, identities, rich_rows, contexts, predictions


def load_protocol(root):
    protocol = json.loads((root / PROTOCOL).read_text())
    if protocol["family"] != "aminer_class_x_semantic_context_v1" or protocol["vocabulary"] != {"max_features": 64, "min_windows": 2}:
        raise ValueError("Semantic protocol changed")
    for path, checksum in protocol["identities"].items():
        check_hash(root, path, checksum)
    return protocol


def subset_indices(scenarios, rows):
    groups = {"overall": list(range(len(rows)))}
    groups.update({"scenario:" + s: np.flatnonzero(scenarios == s).tolist() for s in sorted(set(scenarios))})
    groups.update({k: [] for k in ("with_aminer", "without_aminer", "recognized_only", "unresolved_only", "mixed_context")})
    for i, row in enumerate(rows):
        if not row:
            groups["without_aminer"].append(i)
            continue
        groups["with_aminer"].append(i)
        unresolved = any(k.split("|")[1] in UNRESOLVED for k in row)
        recognized = any(k.split("|")[1] not in UNRESOLVED for k in row)
        groups["mixed_context" if unresolved and recognized else "unresolved_only" if unresolved else "recognized_only"].append(i)
    return groups


def paired_counts(actual, old, new):
    counts = dict.fromkeys(("both_correct", "corrected", "regressed", "both_wrong"), 0)
    for a, b, c in zip(actual, old, new, strict=True):
        counts["both_correct" if b == a and c == a else "corrected" if c == a else "regressed" if b == a else "both_wrong"] += 1
    return counts


def prediction_file(path, expected, classes):
    """Strict coverage of new variants; references remain in their old file."""
    result = {new: {} for _, new in PAIRS}
    for line in path.read_text().splitlines():
        row = json.loads(line)
        c, key = row["configuration"], (row["scenario"], row["window_start_epoch"])
        if (c not in result or key in result[c] or key not in expected
                or row["true_proxy_label"] != expected[key] or row["predicted_label"] not in classes):
            raise ValueError("Prediction identity, label, configuration or duplicate mismatch")
        result[c][key] = row["predicted_label"]
    if any(set(p) != set(expected) for p in result.values()):
        raise ValueError("Incomplete prediction coverage")
    return result


def compare(root):
    started = time.perf_counter()
    protocol = load_protocol(root)
    manifest, rich, data, identities, rich_rows, rows, references = load_reused(root)
    scenarios, labels, classes = data["scenarios"], data["labels"].tolist(), manifest["class_order"]
    result = {"development_only": True, "schema_version": 1, "classes": classes,
        "protocol_sha256": baseline.sha256(root / PROTOCOL), "reference_metrics_sha256": baseline.sha256(root / "results/rich_feature_comparison.json"),
        "outer_folds": rich["outer_folds"], "configuration": manifest["candidates"], "versions": manifest["versions"],
        "vocabulary_folds": [], "configurations": {}, "subsets": {}, "examples": []}
    for old, new in PAIRS:
        result["configurations"][old] = copy.deepcopy(rich["configurations"][old]) | {"reused_reference": True}
        result["configurations"][new] = {"candidate": CANDIDATE[old], "reused_reference": False, "folds": []}
    predictions = {new: {} for _, new in PAIRS}
    output = root / PREDICTIONS
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() or (root / METRICS).exists():
        raise ValueError("Experiment outputs already exist; preserve them and choose an isolated reproduction checkout")
    pending = output.with_suffix(".partial")
    with threadpool_limits(limits=1), pending.open("w") as handle:
        for scenario in manifest["development_scenarios"]:
            train, test = np.flatnonzero(scenarios != scenario), np.flatnonzero(scenarios == scenario)
            vstart = time.perf_counter()
            original_vocab = DetectorVocabulary().fit([rich_rows[i] for i in train])
            saved = next(v for v in rich["vocabulary_folds"] if v["held_out_scenario"] == scenario)
            if original_vocab.names != saved["names"] or original_vocab.document_frequency != saved["training_document_frequency"]:
                raise ValueError("Preexisting rich vocabulary changed")
            rich_train, a = original_vocab.transform([rich_rows[i] for i in train])
            rich_test, b = original_vocab.transform([rich_rows[i] for i in test])
            if a != saved["training"] or b != saved["held_out"]:
                raise ValueError("Preexisting rich representation changed")
            vocabulary = ContextVocabulary(**protocol["vocabulary"]).fit([rows[i] for i in train])
            extra_train, train_stats = vocabulary.transform([rows[i] for i in train])
            extra_test, test_stats = vocabulary.transform([rows[i] for i in test])
            np.testing.assert_array_equal(extra_train.sum(axis=1), data["current"][train, 2])
            np.testing.assert_array_equal(extra_test.sum(axis=1), data["current"][test, 2])
            result["vocabulary_folds"].append({"held_out_scenario": scenario, "names": vocabulary.names,
                "training_document_frequency": vocabulary.document_frequency, "training": train_stats, "held_out": test_stats,
                "build_seconds": time.perf_counter() - vstart,
                "train_array_sha256": array_digest(extra_train), "test_array_sha256": array_digest(extra_test)})
            for old, new in PAIRS:
                model, horizon, _ = CANDIDATES[CANDIDATE[old]]
                original = np.column_stack((data["current"], data[f"history_{horizon}"])) if horizon else data["current"]
                old_train = np.column_stack((original[train], rich_train))
                old_test = np.column_stack((original[test], rich_test))
                x_train, x_test = np.column_stack((old_train, extra_train)), np.column_stack((old_test, extra_test))
                np.testing.assert_array_equal(x_train[:, :old_train.shape[1]], old_train)
                np.testing.assert_array_equal(x_test[:, :old_test.shape[1]], old_test)
                estimator, scaler, audit = baseline.fit_fold(model, x_train, [labels[i] for i in train])
                old_fold = next(f for f in rich["configurations"][old]["folds"] if f["held_out_scenario"] == scenario)
                assert audit["class_weights"] == old_fold["class_weights"]
                if scaler is not None:
                    for stat in ("mean", "scale"):
                        np.testing.assert_allclose(audit["scaler"][stat][:old_train.shape[1]], old_fold["scaler"][stat], rtol=1e-12, atol=1e-12)
                pstart = time.perf_counter()
                predicted = baseline.predict_fold(model, estimator, scaler, x_test)
                audit["prediction_seconds"] = time.perf_counter() - pstart
                for i, prediction in zip(test, predicted, strict=True):
                    key = identities[i]
                    predictions[new][key] = prediction
                    handle.write(json.dumps({"configuration": new, "scenario": key[0], "window_start_epoch": key[1],
                        "true_proxy_label": labels[i], "predicted_label": prediction}, separators=(",", ":")) + "\n")
                audit.update(held_out_scenario=scenario, feature_count=x_train.shape[1], old_feature_count=old_train.shape[1],
                    old_train_array_sha256=array_digest(old_train), old_test_array_sha256=array_digest(old_test),
                    metrics=baseline.metrics([labels[i] for i in test], predicted, classes))
                result["configurations"][new]["folds"].append(audit)
            print(f"Completed three new fits: {scenario}; {len(vocabulary.names)} appended columns", flush=True)
    pending.replace(output)
    prediction_file(output, dict(zip(identities, labels, strict=True)), classes)
    predictions.update({old: references[old] for old, _ in PAIRS})
    for old, new in PAIRS:
        entry = result["configurations"][new]
        entry["pooled"] = baseline.metrics(labels, [predictions[new][k] for k in identities], classes)
        entry["phase_details"] = phase_metrics(entry["pooled"], classes)
        entry["mean_scenario_macro_f1"] = float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in entry["folds"]]))
        for field in ("training_seconds", "prediction_seconds"):
            entry[field] = sum(f[field] for f in entry["folds"])
        entry["delta"] = {k: entry["pooled"][k] - rich["configurations"][old]["pooled"][k] for k in ("correct", "accuracy", "macro_f1_present_classes")}
    for name, ix in subset_indices(scenarios, rows).items():
        actual = [labels[i] for i in ix]
        subset = {"n": len(ix), "metrics": {}, "pairs": {}}
        for c in predictions:
            subset["metrics"][c] = baseline.metrics(actual, [predictions[c][identities[i]] for i in ix], classes)
        for old, new in PAIRS:
            before, after = [[predictions[c][identities[i]] for i in ix] for c in (old, new)]
            subset["pairs"][new] = {"overall": paired_counts(actual, before, after), "phases": change_counts(actual, before, after, classes)}
        result["subsets"][name] = subset
    # Predeclared, deterministic examples: each weak phase and error direction,
    # one minimum-hash eligible AMiner window per model. No favorable hand-picking.
    for old, new in PAIRS:
        for phase in FOCUS_PHASES:
            for direction in ("corrected", "regressed"):
                eligible = [i for i, k in enumerate(identities) if rows[i] and labels[i] == phase
                    and (references[old][k] != phase and predictions[new][k] == phase if direction == "corrected"
                         else references[old][k] == phase and predictions[new][k] != phase)]
                record = {"configuration": new, "phase": phase, "direction": direction, "available": len(eligible)}
                if eligible:
                    i = min(eligible, key=lambda i: digest(["aminer-context-v1", *identities[i]]))
                    k = identities[i]
                    record.update(scenario=k[0], window_start_epoch=k[1], context_counts=rows[i],
                                  previous_prediction=references[old][k], new_prediction=predictions[new][k])
                result["examples"].append(record)
    result["prediction_coverage"] = {"per_configuration": {new: len(predictions[new]) for _, new in PAIRS},
        "sha256": baseline.sha256(output), "bytes": output.stat().st_size}
    result["wall_seconds"] = time.perf_counter() - started
    (root / METRICS).write_text(json.dumps(result, separators=(",", ":")) + "\n")
    for old, new in PAIRS:
        print(new, result["configurations"][new]["pooled"]["correct"], result["configurations"][new]["pooled"]["macro_f1_present_classes"], flush=True)
    return result
