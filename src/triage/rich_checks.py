"""Independent checks of richer-feature metrics, fold vocabularies and inputs."""
from collections import Counter
import json
from pathlib import Path
import math

import numpy as np

from triage.model_comparison import sha256
from triage.rich_comparison import CONFIGURATIONS, PAIRS, load_inputs
from triage.rich_features import MISSING, UNKNOWN
from triage.temporal_validation import independent_metrics
from triage.load_data import iter_raw_records
from triage.normalize import normalize_alert
from triage.deduplicate import alert_fingerprint
from triage.rich_evidence import CANONICAL, canonical_key, detector_fields, digest
from triage.ml_features import empty_features, add_alert, timestamp_second


def check_aminer_availability(raw):
    """Reject detector observations dated beyond the current completed second."""
    data = raw.get("LogData") or {}
    events, detections = data.get("Timestamps"), data.get("DetectionTimestamp")
    if not isinstance(events, list) or not events or not isinstance(detections, list) or not detections:
        raise ValueError("AMiner event/detection timestamp unavailable")
    values = [float(t) for t in events + detections]
    if not all(math.isfinite(t) for t in values):
        raise ValueError("Nonfinite detector timestamp")
    end = math.floor(float(events[0])) + 1
    if any(t >= end for t in values):
        raise ValueError("Detector observation uses future information")


def read_predictions(path, expected):
    predictions = {c: {} for c in CONFIGURATIONS}
    with path.open() as handle:
        for line in handle:
            row = json.loads(line)
            c, key = row["configuration"], (row["scenario"], row["window_start_epoch"])
            if c not in predictions or key in predictions[c] or key not in expected or expected[key] != row["true_proxy_label"]:
                raise ValueError("Prediction identity, label, configuration or duplicate mismatch")
            predictions[c][key] = row["predicted_label"]
    if any(set(p) != set(expected) for p in predictions.values()):
        raise ValueError("Incomplete prediction coverage")
    return predictions


def independently_vectorize(rows, names, known):
    index = {name: j for j, name in enumerate(names)}
    x = np.zeros((len(rows), len(names)))
    stats = {k: 0 for k in ("alerts", "missing_alerts", "out_of_vocabulary_alerts", "unseen_alerts",
        "training_seen_but_filtered_alerts", "windows_with_unseen", "windows_with_out_of_vocabulary")}
    for i, row in enumerate(rows):
        unseen = set(row) - known - set(MISSING)
        filtered = set(row) - set(names)
        stats["windows_with_unseen"] += bool(unseen)
        stats["windows_with_out_of_vocabulary"] += bool(filtered)
        for key, count in row.items():
            stats["alerts"] += count
            stats["missing_alerts"] += count if key in MISSING else 0
            stats["unseen_alerts"] += count if key in unseen else 0
            stats["out_of_vocabulary_alerts"] += count if key in filtered else 0
            stats["training_seen_but_filtered_alerts"] += count if key in filtered and key not in unseen else 0
            j = index[key] if key in index else index[key.split(":")[0] + ":UNKNOWN"]
            x[i, j] += count
    return x, stats


def validate(root):
    manifest, protocol, prior, data, identities, rows, reference = load_inputs(root)
    expected = dict(zip(identities, data["labels"].tolist(), strict=True))
    metric_path = root / "results/rich_feature_comparison.json"
    result = json.loads(metric_path.read_text())
    path = root / "outputs/rich_features/predictions.jsonl"
    assert result["prediction_coverage"]["sha256"] == sha256(path)
    assert result["protocol_sha256"] == sha256(root / "results/rich_feature_protocol.json")
    assert result["evidence_audit_sha256"] == sha256(root / "results/rich_evidence_audit.json")
    assert result["outer_folds"] == prior["folds"]
    for name, digest in result["implementation_sha256"].items():
        assert sha256(root / "src/triage" / name) == digest
    predictions = read_predictions(path, expected)
    classes = manifest["class_order"]
    scenarios = data["scenarios"]
    y = data["labels"]
    for c, (candidate, enriched) in CONFIGURATIONS.items():
        entry = result["configurations"][c]
        p = [predictions[c][k] for k in identities]
        m = independent_metrics(y.tolist(), p, classes)
        assert entry["pooled"] == m
        for j, phase in enumerate(classes):
            assert entry["phase_details"][phase] == {"correct": m["confusion_matrix"][j][j], **m["per_class"][phase],
                "wrong_destinations": {classes[k]: n for k, n in enumerate(m["confusion_matrix"][j]) if n and k != j}}
        if not enriched:
            assert predictions[c] == reference[candidate]
        assert len(entry["folds"]) == len(manifest["development_scenarios"])
        assert entry["mean_scenario_macro_f1"] == float(np.mean([f["metrics"]["macro_f1_present_classes"] for f in entry["folds"]]))
    vocab = {v["held_out_scenario"]: v for v in result["vocabulary_folds"]}
    for scenario in manifest["development_scenarios"]:
        train, test = np.flatnonzero(scenarios != scenario), np.flatnonzero(scenarios == scenario)
        v = vocab[scenario]
        df = Counter(k for i in train for k in rows[i] if k not in MISSING)
        names = list(MISSING + UNKNOWN) + sorted(sorted((k for k, n in df.items() if n >= 2), key=lambda k: (-df[k], k))[:128])
        assert names == v["names"] and dict(df) == v["training_document_frequency"]
        assert v["training_scenarios"] == sorted(set(scenarios[train].tolist()))
        extra, stats = independently_vectorize([rows[i] for i in train], names, set(df))
        _, test_stats = independently_vectorize([rows[i] for i in test], names, set(df))
        assert stats == v["training"] and test_stats == v["held_out"]
        for c, (candidate, enriched) in CONFIGURATIONS.items():
            h = manifest["candidates"][candidate]["horizon_seconds"]
            x = np.column_stack((data["current"], data[f"history_{h}"]))[train] if h else data["current"][train]
            if enriched:
                x = np.column_stack((x, extra))
            fold = next(f for f in result["configurations"][c]["folds"] if f["held_out_scenario"] == scenario)
            assert fold["feature_count"] == x.shape[1]
            counts = Counter(y[train].tolist())
            assert fold["class_weights"] == {k: len(train) / (len(counts) * n) for k, n in counts.items()}
            assert fold["metrics"] == independent_metrics(y[test].tolist(), [predictions[c][identities[i]] for i in test], classes)
            if "scaler" in fold:
                logged = np.log1p(x)
                scale = logged.std(axis=0)
                scale[scale < 1e-12] = 1
                np.testing.assert_allclose(fold["scaler"]["mean"], logged.mean(axis=0), rtol=1e-12, atol=1e-12)
                np.testing.assert_allclose(fold["scaler"]["scale"], scale, rtol=1e-12, atol=1e-12)
                assert fold["scaler"]["n_samples_seen"] == len(train)
    for old, new in PAIRS:
        for subset, changes in result["changes"][f"{old}->{new}"].items():
            keys = [k for k in identities if subset == "overall" or k[0] == subset]
            a = np.array([expected[k] for k in keys]); b = np.array([predictions[old][k] for k in keys]); c = np.array([predictions[new][k] for k in keys])
            for phase, saved in changes.items():
                fixed = (a == phase) & (b != a) & (c == a)
                regressed = (a == phase) & (b == a) & (c != a)
                assert saved == {"support": int(sum(a == phase)), "both_correct": int(sum((a == phase) & (b == a) & (c == a))),
                    "corrected": int(sum(fixed)), "regressed": int(sum(regressed)),
                    "both_wrong": int(sum((a == phase) & (b != a) & (c != a))),
                    "old_wrong_assignments_into_phase": int(sum((a != phase) & (b == phase))),
                    "new_wrong_assignments_into_phase": int(sum((a != phase) & (c == phase))),
                    "corrected_from": dict(Counter(b[fixed])), "regressed_to": dict(Counter(c[regressed]))}
        assert result["configurations"][new]["delta_vs_original"] == {
            k: result["configurations"][new]["pooled"][k] - result["configurations"][old]["pooled"][k]
            for k in ("correct", "accuracy", "macro_f1_present_classes")}
    availability = {}
    for scenario in manifest["development_scenarios"]:
        count = 0
        for raw in iter_raw_records(root / f"data/raw/ait_ads/{scenario}_aminer.json"):
            check_aminer_availability(raw)
            count += 1
        availability[scenario] = count
    # Re-fetch bounded sample payloads by immutable source-file/object position.
    # Native IDs are never used to pick an original record.
    requested = {}
    sample_path = root / "outputs/rich_features/inspection_examples.jsonl"
    source_audit = json.loads((root / "results/rich_evidence_audit.json").read_text())
    assert sha256(sample_path) == source_audit["artifacts"][str(sample_path.relative_to(root))]["sha256"]
    with sample_path.open() as handle:
        for line in handle:
            row = json.loads(line)
            identity = row["scenario"], row["window_start_epoch"]
            assert expected[identity] == row["label"]
            counts = empty_features()
            for profile in row["profiles"]:
                for _ in range(profile["count"]):
                    add_alert(counts, profile["profile"])
                for example in profile["examples"]:
                    canonical = normalize_alert(example["raw"], profile["profile"]["source"], identity[0])
                    assert timestamp_second(canonical["timestamp"]) == identity[1]
                    assert example["canonical"] == {k: canonical[k] for k in CANONICAL}
                    assert canonical_key(canonical) == example["canonical_key"]
                    assert alert_fingerprint(canonical) == example["raw_fingerprint"]
                    assert detector_fields(example["raw"]) == profile["profile"]["detector_fields"]
                    requested.setdefault(example["source_file"], {})[example["source_record"]] = example["raw"]
            np.testing.assert_array_equal(counts, data["current"][identities.index(identity)])
    refetched = 0
    for source, wanted in requested.items():
        for position, raw in enumerate(iter_raw_records(root / source), 1):
            if position in wanted:
                assert raw == wanted[position]
                refetched += 1
            if position >= max(wanted):
                break
    assert refetched == sum(map(len, requested.values()))
    receipt = {"passed": True, "predictions_checked": sum(len(p) for p in predictions.values()),
        "metric_populations_checked": 6 * 9, "vocabularies_checked": len(vocab),
        "original_predictions_identical": True, "aminer_event_and_detection_time_checks": availability,
        "original_sample_records_refetched": refetched, "sampled_windows_reconciled": source_audit["unique_inspected_windows"],
        "metrics_sha256": sha256(metric_path), "predictions_sha256": sha256(path),
        "checker_sha256": sha256(Path(__file__)),
        "method": "Independent sklearn scoring, boolean error changes, train-only document-frequency reconstruction, independent count encoding and scaler/weight calculations; exact saved original predictions; raw AMiner availability times"}
    (root / "results/rich_feature_validation.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt
