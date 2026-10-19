"""Independently audit allocation arithmetic, metrics and paired predictions."""
from collections import Counter
import json
import math
from pathlib import Path

import numpy as np

from triage.aminer_control import CLASS_ORDER
from triage.aminer_control_experiment import (load_protocol, load_reused, read_predictions, evidence_ledger,
                                            TRIPLES, PROTOCOL, METRICS, ALLOCATIONS, PREDICTIONS)
from triage.aminer_checks import independently_paired
from triage.rich_checks import independently_vectorize
from triage.temporal_validation import independent_metrics
from triage.temporal_features import array_digest
from triage.model_comparison import sha256
from triage.rich_evidence import digest


def independent_allocation(context_rows, class_rows, names):
    """Rebuild integer mass and linear projection without production allocator."""
    mass = {c: Counter() for c in CLASS_ORDER}
    for row in context_rows:
        for token, n in row.items():
            mass[token.split("|")[0]][token if token in names else "UNSEEN"] += n
    proportions = {}
    for c in CLASS_ORDER:
        total = sum(mass[c].values())
        proportions[c] = {k: n / total for k, n in mass[c].items()} if total else {"UNSEEN": 1.0}
    projection = np.array([[proportions[c].get(k, 0) for k in names] for c in CLASS_ORDER], dtype=float)
    inputs = np.array([[row.get(c, 0) for c in CLASS_ORDER] for row in class_rows], dtype=float).reshape(len(class_rows), len(CLASS_ORDER))
    return inputs @ projection, mass, proportions


def validate(root):
    protocol = load_protocol(root)
    manifest, rich, actual, data, identities, rich_rows, contexts, totals, reused = load_reused(root)
    result = json.loads((root / METRICS).read_text())
    allocation = json.loads((root / ALLOCATIONS).read_text())
    assert result["protocol_sha256"] == sha256(root / PROTOCOL)
    assert result["allocation_audit_sha256"] == sha256(root / ALLOCATIONS)
    assert result["prediction_coverage"]["sha256"] == sha256(root / PREDICTIONS)
    assert result["outer_folds"] == actual["outer_folds"] == protocol["folds"]
    assert result["configuration"] == manifest["candidates"] and result["versions"] == manifest["versions"]
    labels, scenarios, classes = data["labels"].tolist(), data["scenarios"], manifest["class_order"]
    expected = dict(zip(identities, labels, strict=True))
    predictions = read_predictions(root / PREDICTIONS, expected, classes)
    assert sum(map(len, predictions.values())) == result["prediction_coverage"]["total"] == 24060
    predictions.update({c: reused[c] for old, sem, _ in TRIPLES for c in (old, sem)})
    encoded = {}
    for old, sem, control in TRIPLES:
        for c in (old, sem):
            assert result["configurations"][c] == actual["configurations"][c] | {"fit_in_this_experiment": False}
        for c in (old, sem, control):
            e = result["configurations"][c]
            m = independent_metrics(labels, [predictions[c][k] for k in identities], classes)
            assert m == e["pooled"]
            assert e["mean_scenario_macro_f1"] == float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in e["folds"]]))
            for j, phase in enumerate(classes):
                assert e["phase_details"][phase] == {"correct": m["confusion_matrix"][j][j], **m["per_class"][phase],
                    "wrong_destinations": {classes[k]: n for k, n in enumerate(m["confusion_matrix"][j]) if n and j != k}}
    assert len(allocation) == 8 and {a["held_out_scenario"] for a in allocation} == set(manifest["development_scenarios"])
    for audit in allocation:
        scenario = audit["held_out_scenario"]
        train, test = np.flatnonzero(scenarios != scenario), np.flatnonzero(scenarios == scenario)
        names = next(v["names"] for v in actual["vocabulary_folds"] if v["held_out_scenario"] == scenario)
        assert audit["names"] == names and audit["class_order"] == list(CLASS_ORDER)
        assert audit["training_scenarios"] == sorted(set(scenarios[train]))
        assert audit["train_windows"] == len(train) and audit["held_out_windows"] == len(test)
        train_extra, mass, proportions = independent_allocation([contexts[i] for i in train], [totals[i] for i in train], names)
        test_extra, _, _ = independent_allocation([contexts[i] for i in train], [totals[i] for i in test], names)
        assert audit["training_mass"] == mass and audit["proportions"] == proportions
        assert audit["training_alerts_by_class"] == {c: sum(mass[c].values()) for c in CLASS_ORDER}
        assert audit["absent_training_classes"] == [c for c in CLASS_ORDER if not mass[c]]
        for ix, x, prefix in ((train, train_extra, "train"), (test, test_extra, "test")):
            assert array_digest(x) == audit[prefix + "_array_sha256"]
            np.testing.assert_allclose(x.sum(axis=1), data["current"][ix, 2], rtol=1e-12, atol=1e-9)
            assert float(np.max(np.abs(x.sum(axis=1) - data["current"][ix, 2]))) == audit["max_" + prefix + "_conservation_error"]
        for i, row in zip(test, test_extra, strict=True):
            encoded[identities[i]] = dict(zip(names, row.tolist(), strict=True))
        v = next(v for v in rich["vocabulary_folds"] if v["held_out_scenario"] == scenario)
        old_extra, stats = independently_vectorize([rich_rows[i] for i in train], v["names"], set(v["training_document_frequency"]))
        old_test_extra, test_stats = independently_vectorize([rich_rows[i] for i in test], v["names"], set(v["training_document_frequency"]))
        assert stats == v["training"] and test_stats == v["held_out"]
        for old, sem, control in TRIPLES:
            e = result["configurations"][control]
            h = manifest["candidates"][e["candidate"]]["horizon_seconds"]
            broad = np.column_stack((data["current"], data[f"history_{h}"])) if h else data["current"]
            old_train, old_test = np.column_stack((broad[train], old_extra)), np.column_stack((broad[test], old_test_extra))
            x = np.column_stack((old_train, train_extra))
            f = next(f for f in e["folds"] if f["held_out_scenario"] == scenario)
            sf = next(f for f in actual["configurations"][sem]["folds"] if f["held_out_scenario"] == scenario)
            assert f["feature_count"] == sf["feature_count"] == x.shape[1]
            assert f["old_feature_count"] == old_train.shape[1]
            assert f["old_train_array_sha256"] == sf["old_train_array_sha256"] == array_digest(old_train)
            assert f["old_test_array_sha256"] == sf["old_test_array_sha256"] == array_digest(old_test)
            counts = Counter(labels[i] for i in train)
            assert f["class_weights"] == {k: len(train) / (len(counts) * n) for k, n in counts.items()}
            if "scaler" in f:
                logged = np.log1p(x)
                scale = logged.std(axis=0); scale[scale < 1e-12] = 1
                np.testing.assert_allclose(f["scaler"]["mean"], logged.mean(axis=0), rtol=1e-12, atol=1e-12)
                np.testing.assert_allclose(f["scaler"]["scale"], scale, rtol=1e-12, atol=1e-12)
                for stat in ("mean", "scale"):
                    np.testing.assert_allclose(f["scaler"][stat][:old_train.shape[1]], sf["scaler"][stat][:old_train.shape[1]], rtol=1e-12, atol=1e-12)
                assert f["scaler"]["n_samples_seen"] == len(train)
            else:
                assert f["nominal_forest_sampling_width"] == math.isqrt(sf["feature_count"])
    # Independent slice predicates. Real context is used for reporting only.
    subsets = {"overall": list(range(len(identities))), **{"scenario:" + s: [i for i, k in enumerate(identities) if k[0] == s] for s in manifest["development_scenarios"]}}
    for name in ("with_aminer", "without_aminer", "recognized_only", "unresolved_only", "mixed_context"):
        subsets[name] = []
    for i, row in enumerate(contexts):
        subsets["with_aminer" if sum(totals[i].values()) else "without_aminer"].append(i)
        if row:
            states = {k.split("|")[1] for k in row}
            recognized, unresolved = bool(states & {"web", "dns", "audit", "system_cpu"}), bool(states & {"missing", "unknown", "ambiguous"})
            subsets["mixed_context" if recognized and unresolved else "recognized_only" if recognized else "unresolved_only"].append(i)
    assert set(subsets) == set(result["subsets"])
    for name, ix in subsets.items():
        saved = result["subsets"][name]
        target = [labels[i] for i in ix]
        p = {c: [predictions[c][identities[i]] for i in ix] for c in predictions}
        assert saved["n"] == len(ix)
        for c in predictions:
            assert saved["metrics"][c] == independent_metrics(target, p[c], classes)
            if name.startswith("scenario:"):
                f = next(f for f in result["configurations"][c]["folds"] if f["held_out_scenario"] == name.split(":", 1)[1])
                assert f["metrics"] == saved["metrics"][c]
        for old, sem, control in TRIPLES:
            pair = saved["comparisons"][old]
            booleans = independently_paired(target, p[control], p[sem])
            assert pair["primary"] == {"both_correct": booleans["both_correct"], "semantic_only_correct": booleans["corrected"],
                "control_only_correct": booleans["regressed"], "both_wrong": booleans["both_wrong"]}
            for phase, m in pair["primary_phases"].items():
                assert {k: m[k] for k in booleans} == independently_paired(target, p[control], p[sem], phase)
                assert m["support"] == target.count(phase)
                assert m["old_wrong_assignments_into_phase"] == sum(a != phase and b == phase for a, b in zip(target, p[control], strict=True))
                assert m["new_wrong_assignments_into_phase"] == sum(a != phase and b == phase for a, b in zip(target, p[sem], strict=True))
                assert m["corrected_from"] == dict(Counter(b for a, b, c in zip(target, p[control], p[sem], strict=True) if a == phase and b != a and c == a))
                assert m["regressed_to"] == dict(Counter(c for a, b, c in zip(target, p[control], p[sem], strict=True) if a == phase and b == a and c != a))
            assert pair["reference_to_semantic"] == independently_paired(target, p[old], p[sem])
            assert pair["reference_to_control"] == independently_paired(target, p[old], p[control])
    ledger = evidence_ledger(root)
    for e in result["examples"]:
        old, phase = e["model"], e["phase"]
        sem, control = old + "_context", old + "_control"
        eligible = [k for k in identities if expected[k] == phase and
            (predictions[sem][k] == phase and predictions[control][k] != phase if e["direction"] == "semantic_only"
             else predictions[control][k] == phase and predictions[sem][k] != phase)]
        available = [k for k in eligible if k in ledger]
        assert e["all_eligible"] == len(eligible) and e["existing_evidence_eligible"] == len(available)
        if available:
            key = min(available, key=lambda k: digest(["aminer-control-v1", *k]))
            assert key == (e["scenario"], e["window_start_epoch"])
            i = identities.index(key)
            assert e["class_totals"] == totals[i] and e["actual_context_counts"] == contexts[i]
            assert e["fractional_control_allocations"] == {k: n for k, n in encoded[key].items() if n}
            assert e["evidence_references"] == ledger[key][:3]
            assert [e[k] for k in ("reference_prediction", "semantic_prediction", "control_prediction")] == [predictions[c][key] for c in (old, sem, control)]
    receipt = {"passed": True, "new_control_predictions": 24060, "reused_predictions": 48120,
        "metric_populations": len(subsets) * 9, "allocation_folds": 8, "new_fold_preprocessing_checks": 24,
        "matched_dimensions_and_column_order": True, "existing_columns_and_identities_unchanged": True,
        "aminer_alerts_conserved": int(data["current"][:, 2].sum()), "reference_or_semantic_refits": 0,
        "new_raw_records_extracted": 0, "selected_existing_evidence_examples": sum("scenario" in e for e in result["examples"]),
        "metrics_sha256": sha256(root / METRICS), "allocation_sha256": sha256(root / ALLOCATIONS),
        "predictions_sha256": sha256(root / PREDICTIONS), "protocol_sha256": sha256(root / PROTOCOL),
        "checker_sha256": sha256(Path(__file__)),
        "method": "Independent training-mass arithmetic and class-only projection, saved-array digests, sklearn metrics, boolean paired outcomes, diagnostic predicates and deterministic existing-evidence selection; verified reused artifact hashes"}
    (root / "results/aminer_control_validation.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt
