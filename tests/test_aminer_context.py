import copy
import json

import numpy as np
import pytest
from sklearn.preprocessing import StandardScaler

from triage.aminer_context import (RULES, CLASSES, FIXED, semantic_context, context_token,
                                  context_counts, ContextVocabulary)
from triage.aminer_checks import independent_token, independently_paired, independent_context_array
from triage.aminer_experiment import PAIRS, paired_counts, prediction_file, subset_indices, check_hash
from triage.model_comparison import sha256
from triage.rich_evidence import detector_fields
from triage.rich_features import window_tokens
from triage.normalize import normalize_alert
from triage.ml_features import timestamp_second


def fields(description="High entropy in Apache Access request.", persistence="entropy_request", detector="EntropyDetector"):
    return detector_fields({"AnalysisComponent": {"AnalysisComponentType": detector,
        "AnalysisComponentName": "AMiner: " + description, "PersistenceFileName": persistence}})


def observation(*entries):
    return {"detectors": [{"source": "aminer", "count": count, "fields": f} for f, count in entries]}


def test_same_detector_has_distinct_legitimate_contexts():
    web, dns = fields(), fields("High entropy in DNS domain.", "entropy_dns_domain")
    assert context_token(web) == "EntropyDetector|web"
    assert context_token(dns) == "EntropyDetector|dns"
    assert window_tokens(observation((web, 2), (dns, 3))) == {"aminer:type=EntropyDetector": 5}
    assert context_counts(observation((web, 2), (dns, 3))) == {"EntropyDetector|web": 2, "EntropyDetector|dns": 3}


def test_missing_unknown_ambiguous_and_conflicting_metadata():
    assert semantic_context({}) == "missing"
    assert semantic_context(fields("High entropy in DNS domain.", "entropy_request")) == "ambiguous"
    assert semantic_context(fields(detector="CharsetDetector")) == "ambiguous"
    assert semantic_context(fields(persistence="/home/person/entropy_request")) == "unknown"
    assert semantic_context(fields(persistence=None)) == "web"
    assert semantic_context(fields("New event type.", "nmpd", "NewMatchPathDetector")) == "unknown"
    assert semantic_context(fields("unrecognized", "entropy_request")) == "unknown"
    assert semantic_context(fields(persistence=["entropy_request"])) == "unknown"
    a = fields(); a["aminer"]["AnalysisComponentName"] = {"host": "dns"}
    assert semantic_context(a) == "unknown"


def test_component_ids_and_prohibited_values_never_become_features():
    a = fields()
    token = context_token(a)
    for number in (6, 30, 9999):
        a["aminer"].update(AnalysisComponentIdentifier=number, Message="reverse_shell alice 192.0.2.1 /home/fox",
                           AffectedLogAtomValues=["cracking"], scenario="fox", timestamp=12345)
        assert context_token(a) == token
    a["aminer"]["AnalysisComponentName"] += " /home/fox/alice 192.0.2.1 reverse_shell"
    assert context_token(a) == "EntropyDetector|unknown"
    a["aminer"]["AnalysisComponentType"] = "PrivateHostnameDetector"
    assert context_token(a) == "MISSING|unknown"
    vocabulary = ContextVocabulary(min_windows=1).fit([context_counts(observation((a, 3)))])
    assert all(word not in " ".join(vocabulary.names) for word in ("alice", "fox", "192.0.2.1", "reverse_shell", "PrivateHostname"))
    with pytest.raises(ValueError, match="category"):
        ContextVocabulary().fit([{"AliceDetector|web": 1}])


def test_audit_phase_named_subtype_collapses_to_general_context():
    for subtype in ("service_start", "service_stop", "user_auth"):
        f = fields(f"New {subtype} parameter combination in Audit logs.", "nmpvcd_" + subtype, "NewMatchPathValueComboDetector")
        assert context_token(f) == "NewMatchPathValueComboDetector|audit"


def test_exact_aminer_conservation_with_other_sources_and_repeated_native_ids():
    row = observation((fields(), 3), (fields(), 2), ({}, 7))
    row["detectors"].append({"source": "wazuh", "fields": fields(), "count": 1000})
    row["alert_id"] = "repeated-native-id"
    counts = context_counts(row)
    assert counts == {"EntropyDetector|web": 5, "MISSING|missing": 7}
    v = ContextVocabulary(min_windows=2).fit([counts])
    x, stats = v.transform([counts, {}])
    assert x.sum(axis=1).tolist() == [12, 0]
    assert stats["missing"] == 7 and stats["filtered_alerts"] == 5
    assert context_counts({"detectors": []}) == {}


def test_training_only_frequency_order_unseen_and_fixed_missing_bins():
    train = [{"EntropyDetector|web": 50, "EntropyDetector|dns": 1}, {"EntropyDetector|dns": 2}, {"MISSING|missing": 1}]
    v = ContextVocabulary(max_features=1, min_windows=2).fit(train)
    assert v.names == list(FIXED) + ["EntropyDetector|dns"]
    before = copy.deepcopy(v.__dict__)
    test = [{"CharsetDetector|web": 7, "EntropyDetector|web": 9, "EntropyDetector|unknown": 2}]
    x, stats = v.transform(test)
    assert v.__dict__ == before
    assert stats["unseen_alerts"] == 7 and stats["filtered_alerts"] == 9 and stats["unknown"] == 2
    assert x.sum() == 18 and stats["oov_windows"] == 1
    assert ContextVocabulary(max_features=1, min_windows=2).fit(train[::-1]).names == v.names
    assert independent_context_array(test, v.names, v.document_frequency)[1] == stats
    assert ContextVocabulary(max_features=1, min_windows=1).fit([{"EntropyDetector|web": 1, "EntropyDetector|dns": 1}]).names[-1] == "EntropyDetector|dns"


def test_current_second_and_scenario_boundaries_with_no_history_or_labels():
    a = {"AnalysisComponent": {"AnalysisComponentType": "EntropyDetector", "AnalysisComponentName": "AMiner: High entropy in Apache Access request.", "PersistenceFileName": "entropy_request"},
         "LogData": {"Timestamps": [100.999], "RawLogData": ["example"]}}
    b = copy.deepcopy(a); b["LogData"]["Timestamps"] = [101.0]
    by_window = {}
    for raw, scenario in ((a, "one"), (b, "one"), (a, "two")):
        normalized = normalize_alert(raw, "aminer", scenario)
        key = scenario, timestamp_second(normalized["timestamp"])
        by_window[key] = context_counts(observation((detector_fields(raw), 1)))
    assert set(by_window) == {("one", 100), ("one", 101), ("two", 100)}
    row = observation((fields(), 1))
    assert context_counts(row | {"history": [100], "future": observation((fields(), 100)), "label": "cracking"}) == context_counts(row)


def test_append_preserves_all_old_rich_columns_and_train_only_scaling():
    old = np.arange(60, dtype=float).reshape(10, 6)
    extra = np.array([[i % 3, i % 2] for i in range(10)])
    joined = np.column_stack((old, extra))
    original = StandardScaler().fit(np.log1p(old[:7]))
    enriched = StandardScaler().fit(np.log1p(joined[:7]))
    np.testing.assert_array_equal(joined[:, :6], old)
    np.testing.assert_allclose(enriched.mean_[:6], original.mean_)
    np.testing.assert_allclose(enriched.transform(np.log1p(joined[7:]))[:, :6], original.transform(np.log1p(old[7:])))
    saved = enriched.mean_.copy()
    enriched.transform(np.log1p(np.full((1, 8), 1e12)))
    np.testing.assert_array_equal(saved, enriched.mean_)


def test_diagnostic_populations_partition_and_pairing_counts():
    rows = [{}, {"EntropyDetector|web": 1}, {"EntropyDetector|unknown": 1}, {"EntropyDetector|web": 1, "EntropyDetector|unknown": 1}]
    subsets = subset_indices(np.array(["a", "a", "b", "b"]), rows)
    assert subsets["with_aminer"] == [1, 2, 3] and subsets["without_aminer"] == [0]
    assert subsets["recognized_only"] == [1] and subsets["unresolved_only"] == [2] and subsets["mixed_context"] == [3]
    actual, old, new = ["a"] * 4, ["a", "b", "a", "b"], ["a", "a", "b", "b"]
    assert paired_counts(actual, old, new) == dict.fromkeys(("both_correct", "corrected", "regressed", "both_wrong"), 1)
    assert paired_counts(actual, old, new) == independently_paired(actual, old, new)


@pytest.mark.parametrize("damage", ["missing", "duplicate", "label", "scenario", "prediction"])
def test_complete_prediction_coverage_and_identity(tmp_path, damage):
    p = tmp_path / "predictions.jsonl"
    rows = [{"configuration": new, "scenario": "s", "window_start_epoch": 1, "true_proxy_label": "a", "predicted_label": "a"} for _, new in PAIRS]
    p.write_text("\n".join(map(json.dumps, rows)))
    assert len(prediction_file(p, {("s", 1): "a"}, ["a", "b"])) == 3
    if damage == "missing": rows.pop()
    elif damage == "duplicate": rows.append(rows[0].copy())
    elif damage == "label": rows[0]["true_proxy_label"] = "b"
    elif damage == "scenario": rows[0]["scenario"] = "other"
    else: rows[0]["predicted_label"] = "not-a-class"
    p.write_text("\n".join(map(json.dumps, rows)))
    with pytest.raises(ValueError):
        prediction_file(p, {("s", 1): "a"}, ["a", "b"])


def test_mapping_is_bounded_deterministic_and_independently_agrees():
    protocol = {"mapping_rules": RULES, "classes": CLASSES}
    for rule in RULES:
        a = dict(AnalysisComponentType=rule["detector"], AnalysisComponentName=rule["description"], PersistenceFileName=rule["persistence"])
        assert context_token({"aminer": a}) == independent_token(a, protocol) == f'{rule["detector"]}|{rule["context"]}'
    a, b = observation((fields(), 2), ({}, 1)), observation(({}, 1), (fields(), 2))
    assert context_counts(a) == context_counts(b)
    assert len(ContextVocabulary().fit([context_counts(a)]).names) <= 95


def test_provenance_tampering_is_not_silently_accepted(tmp_path):
    path = tmp_path / "reference.json"
    path.write_text('{"frozen": true}')
    checksum = sha256(path)
    check_hash(tmp_path, "reference.json", checksum)
    path.write_text('{"frozen": false}')
    with pytest.raises(ValueError, match="identity changed"):
        check_hash(tmp_path, "reference.json", checksum)
