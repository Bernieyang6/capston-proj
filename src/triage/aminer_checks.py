"""Independent scoring/encoding checks; no fits or historical artifact writes."""
from collections import Counter, defaultdict
import json
import math
from pathlib import Path

import numpy as np

from triage.aminer_experiment import load_protocol, load_reused, prediction_file, PAIRS, METRICS, PREDICTIONS, PROTOCOL
from triage.model_comparison import sha256
from triage.temporal_validation import independent_metrics
from triage.temporal_features import array_digest
from triage.rich_checks import independently_vectorize
from triage.rich_evidence import digest
from triage.frozen_spec import FOCUS_PHASES
from triage.load_data import iter_raw_records
from triage.deduplicate import alert_fingerprint


def independent_token(a, protocol):
    """Interpret the frozen rule table, without importing production mapping."""
    name, persistence, detector = a.get("AnalysisComponentName"), a.get("PersistenceFileName"), a.get("AnalysisComponentType")
    matching = [r for r in protocol["mapping_rules"] if r["description"] == name]
    if not name:
        context = "missing"
    elif not matching or not isinstance(detector, str):
        context = "unknown"
    else:
        r = matching[0]
        contradicts = any(other["persistence"] != "Default" and other["persistence"] == persistence
            and (other["context"] != r["context"] or other["detector"] != detector) for other in protocol["mapping_rules"])
        if detector != r["detector"] or contradicts:
            context = "ambiguous"
        elif persistence not in (None, "", r["persistence"]):
            context = "unknown"
        else:
            context = r["context"]
    return f"{detector if detector in protocol['classes'] else 'MISSING'}|{context}"


def independent_context_array(rows, names, df):
    result = np.zeros((len(rows), len(names)))
    stats = dict.fromkeys(("alerts", "missing", "unknown", "ambiguous", "recognized", "unseen_alerts", "filtered_alerts", "oov_windows"), 0)
    for i, row in enumerate(rows):
        stats["oov_windows"] += int(bool(set(row) - set(names)))
        for token, n in row.items():
            context = token.split("|")[1]
            stats["alerts"] += n
            stats[context if context in ("missing", "unknown", "ambiguous") else "recognized"] += n
            if token not in names:
                stats["filtered_alerts" if token in df else "unseen_alerts"] += n
            result[i, names.index(token if token in names else "UNSEEN")] += n
    return result, stats


def independently_paired(actual, before, after, phase=None):
    a, b, c = map(np.asarray, (actual, before, after))
    mask = a == phase if phase is not None else np.ones(len(a), dtype=bool)
    return {"both_correct": int(np.sum(mask & (a == b) & (a == c))),
        "corrected": int(np.sum(mask & (a != b) & (a == c))),
        "regressed": int(np.sum(mask & (a == b) & (a != c))),
        "both_wrong": int(np.sum(mask & (a != b) & (a != c)))}


def validate(root):
    protocol = load_protocol(root)
    manifest, rich, data, identities, rich_rows, rows, references = load_reused(root)
    result = json.loads((root / METRICS).read_text())
    assert result["protocol_sha256"] == sha256(root / PROTOCOL)
    assert result["reference_metrics_sha256"] == sha256(root / "results/rich_feature_comparison.json")
    assert result["prediction_coverage"]["sha256"] == sha256(root / PREDICTIONS)
    assert result["outer_folds"] == rich["outer_folds"]
    assert result["configuration"] == manifest["candidates"] and result["versions"] == manifest["versions"]
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    classes, scenarios = manifest["class_order"], data["scenarios"]
    predictions = prediction_file(root / PREDICTIONS, expected, classes)
    assert result["prediction_coverage"]["per_configuration"] == {c: len(p) for c, p in predictions.items()}
    predictions.update({c: references[c] for c, _ in PAIRS})
    independently_mapped, observation_lines = {}, {}
    for position, line in enumerate((root / "outputs/rich_features/current_detector_observations.jsonl").read_text().splitlines(), 1):
        r = json.loads(line)
        key = r["scenario"], r["window_start_epoch"]
        counts = Counter()
        for item in r["detectors"]:
            if item["source"] == "aminer":
                counts[independent_token(item["fields"]["aminer"], protocol)] += item["count"]
        independently_mapped[key] = dict(counts)
        observation_lines[key] = position
    assert rows == [independently_mapped[k] for k in identities]
    np.testing.assert_array_equal([sum(r.values()) for r in rows], data["current"][:, 2])
    labels = data["labels"].tolist()
    for old, new in PAIRS:
        assert result["configurations"][old] == rich["configurations"][old] | {"reused_reference": True}
        for c in (old, new):
            e = result["configurations"][c]
            metrics = independent_metrics(labels, [predictions[c][k] for k in identities], classes)
            assert metrics == e["pooled"]
            for j, phase in enumerate(classes):
                assert e["phase_details"][phase] == {"correct": metrics["confusion_matrix"][j][j], **metrics["per_class"][phase],
                    "wrong_destinations": {classes[k]: n for k, n in enumerate(metrics["confusion_matrix"][j]) if n and j != k}}
            assert len(e["folds"]) == 8
            assert e["mean_scenario_macro_f1"] == float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in e["folds"]]))
        assert result["configurations"][new]["delta"] == {k: result["configurations"][new]["pooled"][k] - rich["configurations"][old]["pooled"][k]
            for k in ("correct", "accuracy", "macro_f1_present_classes")}
    for scenario in manifest["development_scenarios"]:
        train, test = np.flatnonzero(scenarios != scenario), np.flatnonzero(scenarios == scenario)
        v = next(v for v in result["vocabulary_folds"] if v["held_out_scenario"] == scenario)
        df = Counter(k for i in train for k in rows[i] if k not in protocol["fixed_names"])
        selected = sorted((k for k, n in df.items() if n >= 2), key=lambda k: (-df[k], k))[:64]
        names = protocol["fixed_names"] + sorted(selected)
        assert names == v["names"] and df == v["training_document_frequency"]
        new_train, stats = independent_context_array([rows[i] for i in train], names, df)
        new_test, held = independent_context_array([rows[i] for i in test], names, df)
        assert stats == v["training"] and held == v["held_out"]
        assert array_digest(new_train) == v["train_array_sha256"] and array_digest(new_test) == v["test_array_sha256"]
        old_v = next(v for v in rich["vocabulary_folds"] if v["held_out_scenario"] == scenario)
        extra, stats = independently_vectorize([rich_rows[i] for i in train], old_v["names"], set(old_v["training_document_frequency"]))
        extra_test, held = independently_vectorize([rich_rows[i] for i in test], old_v["names"], set(old_v["training_document_frequency"]))
        assert stats == old_v["training"] and held == old_v["held_out"]
        for old, new in PAIRS:
            entry = result["configurations"][new]
            fold = next(f for f in entry["folds"] if f["held_out_scenario"] == scenario)
            horizon = manifest["candidates"][entry["candidate"]]["horizon_seconds"]
            current = np.column_stack((data["current"], data[f"history_{horizon}"])) if horizon else data["current"]
            before_train = np.column_stack((current[train], extra))
            before_test = np.column_stack((current[test], extra_test))
            assert array_digest(before_train) == fold["old_train_array_sha256"]
            assert array_digest(before_test) == fold["old_test_array_sha256"]
            x = np.column_stack((before_train, new_train))
            assert x.shape[1] == fold["feature_count"] and before_train.shape[1] == fold["old_feature_count"]
            train_labels = [labels[i] for i in train]
            counts = Counter(train_labels)
            assert fold["class_weights"] == {k: len(train) / (len(counts) * n) for k, n in counts.items()}
            if "scaler" in fold:
                logged = np.log1p(x)
                scale = logged.std(axis=0)
                scale[scale < 1e-12] = 1
                np.testing.assert_allclose(fold["scaler"]["mean"], logged.mean(axis=0), rtol=1e-12, atol=1e-12)
                np.testing.assert_allclose(fold["scaler"]["scale"], scale, rtol=1e-12, atol=1e-12)
                assert fold["scaler"]["n_samples_seen"] == len(train)
            for c in (old, new):
                f = next(f for f in result["configurations"][c]["folds"] if f["held_out_scenario"] == scenario)
                assert f["metrics"] == independent_metrics([labels[i] for i in test], [predictions[c][identities[i]] for i in test], classes)
    # Reconstruct populations independently rather than reusing the slicing code.
    subsets = {"overall": list(range(len(rows))), **{"scenario:" + s: [i for i, k in enumerate(identities) if k[0] == s] for s in manifest["development_scenarios"]}}
    subsets.update({name: [] for name in protocol["slices"]})
    for i, row in enumerate(rows):
        subsets["with_aminer" if row else "without_aminer"].append(i)
        if row:
            states = {k.split("|")[1] for k in row}
            known = bool(states & {"web", "dns", "audit", "system_cpu"})
            unknown = bool(states & {"unknown", "missing", "ambiguous"})
            subsets["mixed_context" if known and unknown else "recognized_only" if known else "unresolved_only"].append(i)
    assert set(subsets) == set(result["subsets"])
    for name, ix in subsets.items():
        saved = result["subsets"][name]
        assert saved["n"] == len(ix)
        actual = [labels[i] for i in ix]
        for c in predictions:
            assert saved["metrics"][c] == independent_metrics(actual, [predictions[c][identities[i]] for i in ix], classes)
        for old, new in PAIRS:
            before, after = [[predictions[c][identities[i]] for i in ix] for c in (old, new)]
            pair = saved["pairs"][new]
            assert pair["overall"] == independently_paired(actual, before, after)
            for phase, p in pair["phases"].items():
                assert {k: p[k] for k in pair["overall"]} == independently_paired(actual, before, after, phase)
                assert p["support"] == actual.count(phase)
                assert p["old_wrong_assignments_into_phase"] == sum(a != phase and b == phase for a, b in zip(actual, before, strict=True))
                assert p["new_wrong_assignments_into_phase"] == sum(a != phase and b == phase for a, b in zip(actual, after, strict=True))
                assert p["corrected_from"] == dict(Counter(b for a, b, c in zip(actual, before, after, strict=True) if a == phase and b != a and c == a))
                assert p["regressed_to"] == dict(Counter(c for a, b, c in zip(actual, before, after, strict=True) if a == phase and b == a and c != a))
    # Verify predeclared example selection, then fetch only needed raw populations
    # to attach original locators to the newly selected corrected/regressed cases.
    wanted = {}
    for record in result["examples"]:
        new, phase, direction = record["configuration"], record["phase"], record["direction"]
        old = next(old for old, n in PAIRS if n == new)
        eligible = [i for i, k in enumerate(identities) if rows[i] and labels[i] == phase
            and (predictions[old][k] != phase and predictions[new][k] == phase if direction == "corrected"
                 else predictions[old][k] == phase and predictions[new][k] != phase)]
        assert record["available"] == len(eligible)
        if eligible:
            i = min(eligible, key=lambda i: digest(["aminer-context-v1", *identities[i]]))
            key = identities[i]
            assert key == (record["scenario"], record["window_start_epoch"])
            assert rows[i] == record["context_counts"]
            assert record["previous_prediction"] == predictions[old][key] and record["new_prediction"] == predictions[new][key]
            wanted[key] = rows[i]
    found, locators = defaultdict(Counter), defaultdict(list)
    for scenario in sorted({k[0] for k in wanted}):
        seen = set()
        source = f"data/raw/ait_ads/{scenario}_aminer.json"
        for position, raw in enumerate(iter_raw_records(root / source), 1):
            second = math.floor(float(raw["LogData"]["Timestamps"][0]))
            key = scenario, second
            if key not in wanted:
                continue
            fingerprint = alert_fingerprint({"raw": raw})
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            token = independent_token(raw["AnalysisComponent"], protocol)
            found[key][token] += 1
            if found[key][token] <= 2:
                locators[key].append({"source_file": source, "source_record": position,
                                      "raw_fingerprint": fingerprint, "context_token": token})
    assert dict(found) == wanted
    trace = [{"scenario": k[0], "window_start_epoch": k[1], "context_counts": v,
              "observation_record": observation_lines[k], "representatives": locators[k]} for k, v in sorted(wanted.items())]
    trace_path = root / "results/aminer_context_example_audit.json"
    trace_path.write_text(json.dumps(trace, indent=2) + "\n")
    receipt = {"passed": True, "new_predictions_checked": 24060, "reused_predictions_checked": 24060,
        "metric_populations_checked": len(subsets) * 6, "new_fold_preprocessing_checks": 24,
        "training_only_context_vocabularies_checked": 8, "current_aminer_alerts_conserved": int(data["current"][:, 2].sum()),
        "target_windows": len(identities), "new_example_windows_reconciled_to_raw": len(wanted),
        "new_example_raw_representatives": sum(map(len, locators.values())), "old_fits_rerun": 0,
        "metrics_sha256": sha256(root / METRICS), "predictions_sha256": sha256(root / PREDICTIONS),
        "protocol_sha256": sha256(root / PROTOCOL), "example_audit_sha256": sha256(trace_path),
        "checker_sha256": sha256(Path(__file__)),
        "method": "Independent sklearn scoring, rule-table mapping, frequency/encoding reconstruction, scaler/weights, boolean paired outcomes and diagnostic populations; original raw examples joined by scenario/second"}
    (root / "results/aminer_context_validation.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt
