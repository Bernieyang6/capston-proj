"""Fit only the class-only controls; reuse both earlier prediction sets."""
import copy
import json
import math
from pathlib import Path
import time

import numpy as np
from threadpoolctl import threadpool_limits

from triage import model_comparison as baseline
from triage import aminer_experiment as semantic
from triage.aminer_control import ClassOnlyAllocation, class_totals
from triage.aminer_checks import independent_context_array
from triage.frozen_spec import CANDIDATES, FOCUS_PHASES
from triage.frozen_validation import phase_metrics
from triage.rich_features import DetectorVocabulary
from triage.rich_comparison import change_counts
from triage.rich_evidence import digest
from triage.temporal_features import array_digest

TRIPLES = tuple((old, actual, old + "_control") for old, actual in semantic.PAIRS)
PROTOCOL = "results/aminer_control_protocol.json"
METRICS = "results/aminer_control_comparison.json"
ALLOCATIONS = "results/aminer_control_allocations.json"
PREDICTIONS = "outputs/aminer_control/predictions.jsonl"
IMPLEMENTATION = ("src/triage/aminer_control.py", "src/triage/aminer_control_experiment.py")


def load_reused(root):
    semantic.load_protocol(root)
    manifest, rich, data, identities, rich_rows, contexts, predictions = semantic.load_reused(root)
    actual = json.loads((root / semantic.METRICS).read_text())
    receipt = json.loads((root / "results/aminer_context_validation.json").read_text())
    if not receipt["passed"]:
        raise ValueError("Semantic reference has no passing validation")
    for field, path in (("metrics_sha256", semantic.METRICS), ("predictions_sha256", semantic.PREDICTIONS),
                        ("protocol_sha256", semantic.PROTOCOL), ("checker_sha256", "src/triage/aminer_checks.py"),
                        ("example_audit_sha256", "results/aminer_context_example_audit.json")):
        semantic.check_hash(root, path, receipt[field])
    assert actual["protocol_sha256"] == baseline.sha256(root / semantic.PROTOCOL)
    assert actual["reference_metrics_sha256"] == baseline.sha256(root / "results/rich_feature_comparison.json")
    assert actual["outer_folds"] == rich["outer_folds"] and actual["configuration"] == manifest["candidates"]
    assert actual["versions"] == manifest["versions"]
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    predictions.update(semantic.prediction_file(root / semantic.PREDICTIONS, expected, manifest["class_order"]))
    totals = [class_totals(r) for r in rich_rows]
    np.testing.assert_array_equal([sum(r.values()) for r in totals], data["current"][:, 2])
    for context_row, class_row in zip(contexts, totals, strict=True):
        summed = {}
        for token, n in context_row.items():
            c = token.split("|", 1)[0]
            summed[c] = summed.get(c, 0) + n
        assert summed == class_row
    # Stronger than dimension matching: actual class totals must already be
    # available separately in the reference. No resolving an old UNKNOWN bin.
    all_classes = set(c for row in totals for c in row)
    for v in rich["vocabulary_folds"]:
        required = {"aminer:MISSING" if c == "MISSING" else "aminer:type=" + c for c in all_classes}
        if not required <= set(v["names"]):
            raise ValueError("A control class total is not separately represented in the enriched reference")
    return manifest, rich, actual, data, identities, rich_rows, contexts, totals, predictions


def load_protocol(root):
    p = json.loads((root / PROTOCOL).read_text())
    if p["control"] != "training_alert_weighted_class_allocation_v1":
        raise ValueError("Control definition changed")
    for path, checksum in p["identities"].items():
        semantic.check_hash(root, path, checksum)
    return p


def saved_rich_arrays(rich, scenario, rich_rows, train, test):
    v = next(v for v in rich["vocabulary_folds"] if v["held_out_scenario"] == scenario)
    encoder = DetectorVocabulary()
    encoder.names = list(v["names"])
    encoder.index = {k: j for j, k in enumerate(encoder.names)}
    encoder.document_frequency = dict(v["training_document_frequency"])
    encoder.known = set(encoder.document_frequency)
    a, sa = encoder.transform([rich_rows[i] for i in train])
    b, sb = encoder.transform([rich_rows[i] for i in test])
    assert sa == v["training"] and sb == v["held_out"]
    return a, b


def read_predictions(path, expected, classes):
    result = {c: {} for _, _, c in TRIPLES}
    for line in path.read_text().splitlines():
        r = json.loads(line)
        c, key = r["configuration"], (r["scenario"], r["window_start_epoch"])
        if (c not in result or key not in expected or key in result[c] or r["true_proxy_label"] != expected[key]
                or r["predicted_label"] not in classes):
            raise ValueError("Control prediction identity/label/duplicate mismatch")
        result[c][key] = r["predicted_label"]
    if any(set(p) != set(expected) for p in result.values()):
        raise ValueError("Incomplete control prediction coverage")
    return result


def primary_pair(actual, semantic_predictions, control_predictions):
    p = semantic.paired_counts(actual, control_predictions, semantic_predictions)
    return dict(both_correct=p["both_correct"], semantic_only_correct=p["corrected"],
                control_only_correct=p["regressed"], both_wrong=p["both_wrong"])


def evidence_ledger(root):
    ledger = {}
    for line in (root / "outputs/rich_features/inspection_examples.jsonl").read_text().splitlines():
        row = json.loads(line)
        refs = [{k: e[k] for k in ("source_file", "source_record", "raw_fingerprint")}
                for p in row["profiles"] for e in p["examples"]]
        ledger[(row["scenario"], row["window_start_epoch"])] = refs
    for row in json.loads((root / "results/aminer_context_example_audit.json").read_text()):
        ledger.setdefault((row["scenario"], row["window_start_epoch"]), row["representatives"])
    return ledger


def selected_disagreements(identities, labels, predictions, ledger):
    selected = []
    for old, actual, control in TRIPLES:
        for phase in FOCUS_PHASES:
            for direction in ("semantic_only", "control_only"):
                eligible = [i for i, k in enumerate(identities) if labels[i] == phase and
                    (predictions[actual][k] == phase and predictions[control][k] != phase if direction == "semantic_only"
                     else predictions[control][k] == phase and predictions[actual][k] != phase)]
                available = [i for i in eligible if identities[i] in ledger]
                record = {"model": old, "phase": phase, "direction": direction,
                          "all_eligible": len(eligible), "existing_evidence_eligible": len(available)}
                if available:
                    i = min(available, key=lambda i: digest(["aminer-control-v1", *identities[i]]))
                    k = identities[i]
                    record.update(scenario=k[0], window_start_epoch=k[1],
                        reference_prediction=predictions[old][k], semantic_prediction=predictions[actual][k],
                        control_prediction=predictions[control][k], evidence_references=ledger[k][:3])
                selected.append(record)
    return selected


def compare(root):
    started = time.perf_counter()
    load_protocol(root)
    manifest, rich, actual, data, identities, rich_rows, contexts, totals, references = load_reused(root)
    y, scenarios, classes = data["labels"].tolist(), data["scenarios"], manifest["class_order"]
    path = root / PREDICTIONS
    if path.exists() or (root / METRICS).exists() or (root / ALLOCATIONS).exists():
        raise ValueError("Control outputs exist; use a new reproduction workspace")
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".partial")
    predictions = {c: {} for _, _, c in TRIPLES}
    result = {"schema_version": 1, "development_only": True, "classes": classes,
        "protocol_sha256": baseline.sha256(root / PROTOCOL), "outer_folds": actual["outer_folds"],
        "configuration": manifest["candidates"], "versions": manifest["versions"], "configurations": {}, "subsets": {}}
    allocations, encoded = [], {}
    for old, sem, control in TRIPLES:
        for c in (old, sem):
            result["configurations"][c] = copy.deepcopy(actual["configurations"][c]) | {"fit_in_this_experiment": False}
        result["configurations"][control] = {"candidate": semantic.CANDIDATE[old], "fit_in_this_experiment": True, "folds": []}
    with threadpool_limits(limits=1), pending.open("w") as out:
        for scenario in manifest["development_scenarios"]:
            train, test = np.flatnonzero(scenarios != scenario), np.flatnonzero(scenarios == scenario)
            begin = time.perf_counter()
            saved = next(v for v in actual["vocabulary_folds"] if v["held_out_scenario"] == scenario)
            # Reconstruct the saved encoder arrays to check their exact identities,
            # without refitting either vocabulary or any reference model.
            for ix, prefix in ((train, "train"), (test, "test")):
                original, _ = independent_context_array([contexts[i] for i in ix], saved["names"], saved["training_document_frequency"])
                assert array_digest(original) == saved[prefix + "_array_sha256"]
            allocator = ClassOnlyAllocation().fit([contexts[i] for i in train], saved["names"])
            train_extra = allocator.transform([totals[i] for i in train])
            test_extra = allocator.transform([totals[i] for i in test])
            for i, row in zip(test, test_extra, strict=True):
                encoded[identities[i]] = row
            audit = allocator.audit() | {"held_out_scenario": scenario, "training_scenarios": sorted(set(scenarios[train])),
                "train_windows": len(train), "held_out_windows": len(test),
                "train_array_sha256": array_digest(train_extra), "test_array_sha256": array_digest(test_extra),
                "build_seconds": time.perf_counter() - begin,
                "max_train_conservation_error": float(np.max(np.abs(train_extra.sum(axis=1) - data["current"][train, 2]))),
                "max_test_conservation_error": float(np.max(np.abs(test_extra.sum(axis=1) - data["current"][test, 2])))}
            allocations.append(audit)
            rich_train, rich_test = saved_rich_arrays(rich, scenario, rich_rows, train, test)
            for old, sem, control in TRIPLES:
                model, horizon, _ = CANDIDATES[semantic.CANDIDATE[old]]
                broad = np.column_stack((data["current"], data[f"history_{horizon}"])) if horizon else data["current"]
                old_train, old_test = np.column_stack((broad[train], rich_train)), np.column_stack((broad[test], rich_test))
                prior_fold = next(f for f in actual["configurations"][sem]["folds"] if f["held_out_scenario"] == scenario)
                assert array_digest(old_train) == prior_fold["old_train_array_sha256"]
                assert array_digest(old_test) == prior_fold["old_test_array_sha256"]
                x_train, x_test = np.column_stack((old_train, train_extra)), np.column_stack((old_test, test_extra))
                assert x_train.shape[1] == x_test.shape[1] == prior_fold["feature_count"]
                estimator, scaler, fit = baseline.fit_fold(model, x_train, [y[i] for i in train])
                assert fit["class_weights"] == prior_fold["class_weights"]
                if scaler is not None:
                    for stat in ("mean", "scale"):
                        np.testing.assert_allclose(fit["scaler"][stat][:old_train.shape[1]], prior_fold["scaler"][stat][:old_train.shape[1]], rtol=1e-12, atol=1e-12)
                else:
                    assert all(t.max_features_ == math.isqrt(prior_fold["feature_count"]) for t in estimator.estimators_)
                begin = time.perf_counter()
                predicted = baseline.predict_fold(model, estimator, scaler, x_test)
                fit["prediction_seconds"] = time.perf_counter() - begin
                for i, p in zip(test, predicted, strict=True):
                    k = identities[i]
                    predictions[control][k] = p
                    out.write(json.dumps({"configuration": control, "scenario": k[0], "window_start_epoch": k[1],
                        "true_proxy_label": y[i], "predicted_label": p}, separators=(",", ":")) + "\n")
                fit.update(held_out_scenario=scenario, feature_count=x_train.shape[1], old_feature_count=old_train.shape[1],
                    old_train_array_sha256=array_digest(old_train), old_test_array_sha256=array_digest(old_test),
                    nominal_forest_sampling_width=math.isqrt(x_train.shape[1]) if model == "random_forest" else None,
                    metrics=baseline.metrics([y[i] for i in test], predicted, classes))
                result["configurations"][control]["folds"].append(fit)
            print("Completed three control fits:", scenario, flush=True)
    pending.replace(path)
    read_predictions(path, dict(zip(identities, y, strict=True)), classes)
    predictions.update({c: references[c] for old, sem, _ in TRIPLES for c in (old, sem)})
    for _, _, c in TRIPLES:
        e = result["configurations"][c]
        e["pooled"] = baseline.metrics(y, [predictions[c][k] for k in identities], classes)
        e["phase_details"] = phase_metrics(e["pooled"], classes)
        e["mean_scenario_macro_f1"] = float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in e["folds"]]))
        for field in ("training_seconds", "prediction_seconds"):
            e[field] = sum(f[field] for f in e["folds"])
    for name, ix in semantic.subset_indices(scenarios, contexts).items():
        target = [y[i] for i in ix]
        p = {c: [predictions[c][identities[i]] for i in ix] for c in predictions}
        subset = {"n": len(ix), "metrics": {c: baseline.metrics(target, v, classes) for c, v in p.items()}, "comparisons": {}}
        for old, sem, control in TRIPLES:
            subset["comparisons"][old] = {"primary": primary_pair(target, p[sem], p[control]),
                "primary_phases": change_counts(target, p[control], p[sem], classes),
                "reference_to_semantic": semantic.paired_counts(target, p[old], p[sem]),
                "reference_to_control": semantic.paired_counts(target, p[old], p[control])}
        result["subsets"][name] = subset
    result["examples"] = selected_disagreements(identities, y, predictions, evidence_ledger(root))
    for example in result["examples"]:
        if "scenario" not in example:
            continue
        k = example["scenario"], example["window_start_epoch"]
        i = identities.index(k)
        names = next(v["names"] for v in allocations if v["held_out_scenario"] == k[0])
        example.update(class_totals=totals[i], actual_context_counts=contexts[i],
            fractional_control_allocations={name: float(value) for name, value in zip(names, encoded[k], strict=True) if value})
    (root / ALLOCATIONS).write_text(json.dumps(allocations, indent=2) + "\n")
    result["allocation_audit_sha256"] = baseline.sha256(root / ALLOCATIONS)
    result["prediction_coverage"] = {"per_control": 8020, "total": 24060, "sha256": baseline.sha256(path), "bytes": path.stat().st_size}
    result["wall_seconds"] = time.perf_counter() - started
    (root / METRICS).write_text(json.dumps(result, separators=(",", ":")) + "\n")
    for _, _, c in TRIPLES:
        print(c, result["configurations"][c]["pooled"]["correct"], result["configurations"][c]["pooled"]["macro_f1_present_classes"], flush=True)
    return result
