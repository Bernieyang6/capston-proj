import copy
import inspect
import json

import numpy as np
import pytest
from sklearn.preprocessing import StandardScaler

from triage.aminer_context import ContextVocabulary
from triage.aminer_control import ClassOnlyAllocation, class_totals, CLASS_ORDER
from triage.aminer_control_experiment import read_predictions, TRIPLES, primary_pair, selected_disagreements
from triage.aminer_experiment import subset_indices


def fitted(rows, min_windows=1):
    v = ContextVocabulary(min_windows=min_windows).fit(rows)
    return ClassOnlyAllocation().fit(rows, v.names), v


def test_same_class_totals_have_identical_controls_despite_distinct_contexts():
    a, v = fitted([{"EntropyDetector|web": 8, "EntropyDetector|dns": 2}])
    # Equal class totals, opposite actual contexts. Transform never receives them.
    window1 = {"actual": {"EntropyDetector|web": 5}, "rich": {"aminer:type=EntropyDetector": 5}}
    window2 = {"actual": {"EntropyDetector|dns": 5}, "rich": {"aminer:type=EntropyDetector": 5}}
    result = a.transform([class_totals(window1["rich"]), class_totals(window2["rich"])])
    np.testing.assert_array_equal(result[0], result[1])
    assert result[0, v.names.index("EntropyDetector|web")] == 4
    assert result[0, v.names.index("EntropyDetector|dns")] == 1


def test_held_out_metadata_and_labels_cannot_change_transform_or_fit():
    train = [{"EntropyDetector|web": 3}, {"EntropyDetector|dns": 1}]
    held = {"context": "web", "label": "cracking", "scenario": "held", "description": "sensitive", "totals": {"EntropyDetector": 8}}
    a, _ = fitted(train)
    audit = copy.deepcopy(a.audit())
    before = a.transform([held["totals"]])
    held.update(context="dns", label="webshell", scenario="other", description="altered", future=[10000])
    np.testing.assert_array_equal(before, a.transform([held["totals"]]))
    assert audit == a.audit() == fitted(train)[0].audit()
    assert list(inspect.signature(a.transform).parameters) == ["current_class_totals"]
    assert list(inspect.signature(a.fit).parameters) == ["training_context_rows", "semantic_names"]
    with pytest.raises(ValueError):
        a.transform([held])
    with pytest.raises(ValueError):
        a.proportions[0, 0] = 123


def test_fold_training_only_alert_weighted_proportions():
    by_scenario = {"train_a": [{"EntropyDetector|web": 80}], "train_b": [{"EntropyDetector|dns": 1}] * 20,
                   "held": [{"EntropyDetector|dns": 99999}]}
    train = by_scenario["train_a"] + by_scenario["train_b"]
    a, _ = fitted(train)
    assert a.audit()["proportions"]["EntropyDetector"] == {"EntropyDetector|dns": .2, "EntropyDetector|web": .8}
    by_scenario["held"] = [{"EntropyDetector|web": 9999999}]
    assert a.audit() == fitted(train)[0].audit()
    assert a.audit() == fitted(train[::-1])[0].audit()


def test_filtered_unresolved_missing_and_absent_classes_match_semantic_columns():
    rows = [{"EntropyDetector|web": 3, "EntropyDetector|dns": 2, "EntropyDetector|unknown": 1,
             "EntropyDetector|ambiguous": 2, "MISSING|missing": 4}, {"EntropyDetector|web": 3}]
    a, v = fitted(rows, min_windows=2)
    assert list(a.names) == v.names
    assert a.audit()["training_mass"]["EntropyDetector"] == {"EntropyDetector|unknown": 1,
        "EntropyDetector|ambiguous": 2, "UNSEEN": 2, "EntropyDetector|web": 6}
    semantic_train, _ = v.transform(rows)
    control = a.transform([{"EntropyDetector": 8, "MISSING": 4}, {"EntropyDetector": 3}])
    np.testing.assert_allclose(semantic_train.sum(axis=0), control.sum(axis=0), atol=1e-12)
    absent = a.transform([{"CharsetDetector": 7}])
    assert absent[0, v.names.index("UNSEEN")] == 7 and absent.sum() == 7
    missing = a.transform([{"MISSING": 3}])
    assert missing[0, v.names.index("MISSING|missing")] == 3


def test_empty_training_fixed_fallback_and_no_aminer_zero_rows():
    a, v = fitted([])
    assert a.transform([{}]).shape == (1, len(v.names))
    assert not a.transform([{}]).any()
    assert a.transform([{"MISSING": 2}])[0, v.names.index("UNSEEN")] == 2
    assert a.transform([]).shape == (0, len(v.names))


def test_fractional_count_conservation_multiple_classes_and_reordered_inputs():
    rows = [{"EntropyDetector|web": 1, "EntropyDetector|dns": 2, "CharsetDetector|web": 1, "CharsetDetector|dns": 6}]
    a, _ = fitted(rows)
    inputs = [{"EntropyDetector": 17, "CharsetDetector": 20}, {}, {"NewMatchPathDetector": 3}]
    x = a.transform(inputs)
    np.testing.assert_allclose(x.sum(axis=1), [37, 0, 3], rtol=1e-12, atol=1e-9)
    np.testing.assert_array_equal(x, a.transform([dict(reversed(list(r.items()))) for r in inputs]))
    assert np.any(x != x.astype(int))


def test_class_identity_extraction_never_uses_other_sources_or_metadata():
    assert class_totals({"wazuh:rule=1": 100, "aminer:type=EntropyDetector": 3, "aminer:MISSING": 2}) == {"EntropyDetector": 3, "MISSING": 2}
    with pytest.raises(ValueError):
        class_totals({"aminer:type=UnrepresentedDetector": 1})
    a, _ = fitted([])
    for invalid in ({"phase": "cracking"}, {"EntropyDetector": -1}, {"EntropyDetector": 1.5}, {"EntropyDetector": True}):
        with pytest.raises(ValueError):
            a.transform([invalid])


def test_old_columns_and_scaling_preserved_under_fractional_append():
    old = np.arange(50, dtype=float).reshape(10, 5)
    a, _ = fitted([{"EntropyDetector|web": 3, "EntropyDetector|dns": 2}])
    extra = a.transform([{"EntropyDetector": i} for i in range(10)])
    joined = np.column_stack((old, extra))
    original = StandardScaler().fit(np.log1p(old[:7]))
    control = StandardScaler().fit(np.log1p(joined[:7]))
    np.testing.assert_array_equal(joined[:, :5], old)
    np.testing.assert_allclose(original.mean_, control.mean_[:5])
    np.testing.assert_allclose(original.scale_, control.scale_[:5])
    np.testing.assert_allclose(original.transform(np.log1p(old[7:])), control.transform(np.log1p(joined[7:]))[:, :5])


def test_primary_pairs_and_diagnostic_populations_keep_identities():
    truth = ["a"] * 4
    assert primary_pair(truth, ["a", "a", "b", "b"], ["a", "b", "a", "b"]) == {
        "both_correct": 1, "semantic_only_correct": 1, "control_only_correct": 1, "both_wrong": 1}
    contexts = [{}, {"EntropyDetector|web": 1}, {"EntropyDetector|unknown": 1}, {"EntropyDetector|web": 1, "EntropyDetector|unknown": 1}]
    subsets = subset_indices(np.array(["a", "a", "b", "b"]), contexts)
    assert subsets["with_aminer"] == [1, 2, 3]
    assert [subsets[k] for k in ("recognized_only", "unresolved_only", "mixed_context")] == [[1], [2], [3]]


@pytest.mark.parametrize("damage", ["missing", "duplicate", "label", "scenario", "prediction"])
def test_control_prediction_coverage(tmp_path, damage):
    p = tmp_path / "predictions.jsonl"
    rows = [{"configuration": c, "scenario": "held", "window_start_epoch": 1, "true_proxy_label": "a", "predicted_label": "a"} for _, _, c in TRIPLES]
    p.write_text("\n".join(map(json.dumps, rows)))
    assert len(read_predictions(p, {("held", 1): "a"}, ["a", "b"])) == 3
    if damage == "missing": rows.pop()
    elif damage == "duplicate": rows.append(rows[0].copy())
    elif damage == "label": rows[0]["true_proxy_label"] = "b"
    elif damage == "scenario": rows[0]["scenario"] = "other"
    else: rows[0]["predicted_label"] = "invalid"
    p.write_text("\n".join(map(json.dumps, rows)))
    with pytest.raises(ValueError):
        read_predictions(p, {("held", 1): "a"}, ["a", "b"])


def test_predefined_sample_uses_only_existing_evidence_and_is_deterministic():
    ids = [("a", 1), ("b", 1), ("b", 2)]
    predictions = {c: {k: "cracking" if c.endswith("_context") else "dnsteal" for k in ids} for triple in TRIPLES for c in triple}
    ledger = {ids[0]: [{"source_record": 1}], ids[2]: [{"source_record": 2}]}
    selected = selected_disagreements(ids, ["cracking"] * 3, predictions, ledger)
    for row in selected:
        if row["all_eligible"]:
            assert row["all_eligible"] == 3 and row["existing_evidence_eligible"] == 2
            assert (row["scenario"], row["window_start_epoch"]) in ledger
    assert selected == selected_disagreements(ids[::-1], ["cracking"] * 3, predictions, ledger)
