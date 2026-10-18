"""Evidence joins and the single richer-current-feature experiment contracts."""
from collections import Counter
import json
from pathlib import Path

import numpy as np
import pytest

from triage.rich_evidence import canonical_key, consume_legacy, detector_fields, select_windows, ambiguity
from triage.deduplicate import deduplicate_alerts
from triage.normalize import normalize_alert
from triage.ml_features import timestamp_second
from triage.rich_features import DetectorVocabulary, detector_token, window_tokens
from triage.rich_comparison import change_counts
from triage import model_comparison as baseline
from triage.rich_checks import check_aminer_availability, read_predictions
from triage.rich_comparison import CONFIGURATIONS


def test_multiset_join_preserves_repeated_native_ids_and_multiple_alerts():
    raw = {"id": "reused", "@timestamp": "2022-01-01T00:00:00.999Z",
           "rule": {"id": "1", "description": "same", "level": 3}}
    a = normalize_alert(raw, "wazuh", "a")
    b = normalize_alert(raw | {"rule": {"id": "2", "description": "same", "level": 3}}, "wazuh", "a")
    assert canonical_key(a) == canonical_key(b)  # Raw detector IDs were absent in legacy evidence.
    retained = deduplicate_alerts([a, a, b])
    assert len(retained) == 2 and retained[0]["evidence_ref"] != retained[1]["evidence_ref"]
    legacy = Counter(canonical_key(e) for e in retained)
    consume_legacy(legacy, a)
    consume_legacy(legacy, b)
    assert not any(legacy.values())
    with pytest.raises(ValueError, match="mismatch"):
        consume_legacy(legacy, a)
    changed = dict(a, message="different")
    with pytest.raises(ValueError):
        consume_legacy(Counter({canonical_key(a): 1}), changed)


def test_current_window_boundaries_do_not_pull_future_records():
    base = {"id": "id", "rule": {"id": "1"}}
    a = normalize_alert(base | {"@timestamp": "2022-01-01T00:00:00.999Z"}, "wazuh", "a")
    b = normalize_alert(base | {"@timestamp": "2022-01-01T00:00:01.000Z"}, "wazuh", "a")
    assert timestamp_second(b["timestamp"]) == timestamp_second(a["timestamp"]) + 1
    # Scenario is a join key, never a feature; same seconds in two scenarios stay separate.
    windows = Counter((e["scenario"], timestamp_second(e["timestamp"])) for e in (a, b, dict(a, scenario="b")))
    assert len(windows) == 3


def test_inspection_sampling_is_fixed_and_records_unsampled_scenarios():
    protocol = {"phases": ["cracking"], "categories": ["forest30_missed"]}
    expected = {(s, t): "cracking" for s in ("fox", "harrison", "santos", "shaw") for t in (1, 2)}
    predictions = {name: {key: "dnsteal" for key in expected} for name in ("forest_10s", "forest_30s")}
    selection, strata = select_windows(expected, predictions, protocol)
    reversed_selection, _ = select_windows(dict(reversed(list(expected.items()))), predictions, protocol)
    assert selection == reversed_selection
    assert {s for s, _ in selection} == {"harrison", "santos", "shaw"}
    assert strata[0]["available"] == 8 and strata[0]["inspected"] == 3
    assert strata[0]["available_by_scenario"]["fox"] == 2


def test_missing_detector_fields_and_exact_vector_label_ambiguity():
    fields = detector_fields({})
    assert all(value is None for family in fields.values() for value in family.values())
    data = {"current": np.array([[1, 0], [1, 0], [2, 0]]), "history_10": np.zeros((3, 2)),
            "history_30": np.zeros((3, 2)), "labels": np.array(["a", "b", "b"])}
    result = ambiguity(data)["0"]
    assert result["mixed_label_vectors"] == 1
    assert result["windows_in_mixed_vectors"] == 2
    assert result["majority_label_correct_upper_bound"] == 2


def test_training_only_vocabulary_order_cap_and_unseen_counts():
    rows = [{"wazuh:rule=2": 100, "wazuh:rule=1": 1}, {"wazuh:rule=1": 1},
            {"aminer:MISSING": 3}]
    vocabulary = DetectorVocabulary(max_features=1, min_windows=2).fit(rows)
    assert vocabulary.names[-1] == "wazuh:rule=1"
    assert "wazuh:rule=2" not in vocabulary.names  # Window frequency, not volume.
    original = list(vocabulary.names)
    x, audit = vocabulary.transform([{"wazuh:rule=999": 7, "wazuh:rule=2": 5, "aminer:MISSING": 3}])
    assert vocabulary.names == original
    assert audit["unseen_alerts"] == 7 and audit["training_seen_but_filtered_alerts"] == 5
    assert audit["missing_alerts"] == 3 and x.sum() == 15
    assert audit["windows_with_unseen"] == 1
    assert DetectorVocabulary(max_features=1, min_windows=2).fit(list(reversed(rows))).names == original
    # All-frequency ties are resolved lexically before a cap, regardless of input order.
    tied = DetectorVocabulary(max_features=1, min_windows=1).fit([{"wazuh:z": 1, "wazuh:a": 1}])
    assert tied.names[-1] == "wazuh:a"


def test_structured_extractor_ignores_prohibited_fields_and_local_component_id():
    raw = {"rule": {"id": "86601", "description": "host alice 192.0.2.1 /home/fox 2022-01-01"},
           "data": {"alert": {"signature_id": "2230003", "gid": "1", "rev": "2"}},
           "id": "native-id", "@timestamp": "2022-01-01", "scenario": "fox"}
    token = detector_token("wazuh", detector_fields(raw))
    assert token == "wazuh:rule=86601|suricata=1:2230003:2"
    raw.update(id="other", scenario="other", full_log="another user host 192.0.2.9")
    assert detector_token("wazuh", detector_fields(raw)) == token
    a = {"AnalysisComponent": {"AnalysisComponentType": "EntropyDetector", "AnalysisComponentIdentifier": 6,
                              "AnalysisComponentName": "path /home/alice/fox", "Message": "user alice"}}
    assert detector_token("aminer", detector_fields(a)) == "aminer:type=EntropyDetector"
    a["AnalysisComponent"]["AnalysisComponentIdentifier"] = 999
    assert detector_token("aminer", detector_fields(a)) == "aminer:type=EntropyDetector"
    assert detector_token("wazuh", detector_fields({"rule": {"id": "192.0.2.1"}})) == "wazuh:MISSING"
    assert detector_token("aminer", detector_fields({})) == "aminer:MISSING"
    assert detector_token("untrusted-host", detector_fields({})) == "other:MISSING"


def test_current_detector_count_conservation_and_no_history_inputs():
    observation = {"detectors": [{"source": "wazuh", "fields": detector_fields({"rule": {"id": "1"}}), "count": 3},
                                 {"source": "aminer", "fields": detector_fields({}), "count": 2}]}
    assert window_tokens(observation) == {"wazuh:rule=1": 3, "aminer:MISSING": 2}
    assert window_tokens(observation | {"future": ["attack"], "label": "cracking", "history": [500]}) == window_tokens(observation)


def test_lr_preprocessing_retains_old_columns_and_uses_only_training():
    old = np.tile(np.arange(1, 7).reshape(-1, 1), (1, 21)).astype(float)
    new = np.array([[0, 1], [2, 0], [1, 1], [0, 0], [2, 1], [1, 0]])
    labels = ["a"] * 4 + ["b"] * 2
    _, original_scaler, original_audit = baseline.fit_fold("logistic_regression", old, labels)
    model, scaler, audit = baseline.fit_fold("logistic_regression", np.column_stack((old, new)), labels)
    np.testing.assert_allclose(scaler.transform(np.log1p(np.column_stack((old, new))))[:, :21],
                               original_scaler.transform(np.log1p(old)), rtol=1e-12, atol=1e-12)
    assert audit["class_weights"] == original_audit["class_weights"] == {"a": .75, "b": 1.5}
    means = scaler.mean_.copy()
    baseline.predict_fold("logistic_regression", model, scaler, np.full((3, 23), 100000))
    np.testing.assert_array_equal(scaler.mean_, means)
    assert scaler.n_samples_seen_ == 6


def test_error_corrections_regressions_and_wrong_assignments():
    counts = change_counts(["a", "a", "b", "b"], ["b", "a", "a", "b"], ["a", "b", "b", "a"], ["a", "b"])
    assert counts["a"]["corrected"] == counts["a"]["regressed"] == 1
    assert counts["a"]["corrected_from"] == {"b": 1}
    assert counts["a"]["regressed_to"] == {"b": 1}
    assert counts["a"]["old_wrong_assignments_into_phase"] == counts["a"]["new_wrong_assignments_into_phase"] == 1


def test_aminer_future_detection_or_future_batch_is_rejected():
    check_aminer_availability({"LogData": {"Timestamps": [100.1, 100.9], "DetectionTimestamp": [100.99]}})
    for log in ({"Timestamps": [100], "DetectionTimestamp": [101]},
                {"Timestamps": [100, 101], "DetectionTimestamp": [100]},
                {"Timestamps": [100]}, {"Timestamps": [float("nan")], "DetectionTimestamp": [100]}):
        with pytest.raises(ValueError):
            check_aminer_availability({"LogData": log})


@pytest.mark.parametrize("corrupt", [None, "missing", "duplicate", "wrong_label", "wrong_scenario"])
def test_six_configuration_prediction_coverage(tmp_path, corrupt):
    expected = {("a", 1): "x", ("b", 1): "y"}
    rows = [{"configuration": c, "scenario": s, "window_start_epoch": t, "true_proxy_label": label, "predicted_label": label}
            for c in CONFIGURATIONS for (s, t), label in expected.items()]
    if corrupt == "missing":
        rows.pop()
    elif corrupt == "duplicate":
        rows.append(rows[0])
    elif corrupt == "wrong_label":
        rows[0]["true_proxy_label"] = "z"
    elif corrupt == "wrong_scenario":
        rows[0]["scenario"] = "new"
    path = tmp_path / "predictions.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in reversed(rows)))
    if corrupt:
        with pytest.raises(ValueError):
            read_predictions(path, expected)
    else:
        result = read_predictions(path, expected)
        assert all(p == expected for p in result.values())
