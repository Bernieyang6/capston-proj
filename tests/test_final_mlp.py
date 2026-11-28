"""Inference contract tests; artifact tests use the delivered full-data model."""
import copy
import json
from pathlib import Path

import numpy as np
import pytest

from triage.final_mlp import (assemble_features, build_context, context_rows,
    load_model, model_scores, ordered_features, predict_context, predict_records)
from triage.rich_features import DetectorVocabulary


def alert(second, scenario='a', source='wazuh', **raw):
    return dict(scenario=scenario, source=source, raw=dict(timestamp=second, **raw))


def cpu(value):
    return json.dumps({'system': {'cpu': {'total': {'norm': {'pct': value}},
                                         'user': {'norm': {'pct': value}}}},
                       'metricset': {'period': 45000}})


def test_boundaries_future_invariance_and_scenario_isolation():
    target = [dict(scenario='a', second=100)]
    records = [alert('1970-01-01T00:01:30Z', full_log=cpu(.4)),  # exactly t-10
               alert('1970-01-01T00:01:39.999Z', full_log=cpu(.6)),
               alert('1970-01-01T00:01:40.999Z', full_log=cpu(.2))]
    original = context_rows(build_context(records, input_kind='fixture'), target)
    current, history, tokens, extra, _ = original
    assert current[0, 0] == 1 and history[0, 0] == 2
    assert extra[0, 4] == .2 and extra[0, 10] == .6
    # Earlier/future/other-scenario perturbations must not enter either scope.
    more = [alert(89, full_log=cpu(1)), alert(101, full_log=cpu(1)), alert(99, scenario='b', full_log=cpu(1))]
    changed = context_rows(build_context(records + more, input_kind='fixture'), target)
    for i in (0, 1, 3):
        np.testing.assert_array_equal(original[i], changed[i])
    assert changed[2] == tokens


def test_unknown_and_cross_phase_history_ignores_label_and_canonical_overrides():
    records = [alert(90), alert(100)]
    records[0].update(label='unknown', canonical={'event_type': 'fake', 'timestamp': 1000})
    records[1]['label'] = 'different_phase'
    targets = [dict(scenario='a', second=100)]
    a = context_rows(build_context(records, input_kind='fixture'), targets)
    for r in records:
        r.pop('label')
        r.pop('canonical', None)
    b = context_rows(build_context(records, input_kind='fixture'), targets)
    for i in (0, 1, 3):
        np.testing.assert_array_equal(a[i], b[i])
    assert a[1][0, 0] == 1


def test_missing_observed_zero_and_unseen_detectors():
    records = [alert(100), alert(100, source='aminer', AnalysisComponent={'AnalysisComponentType': 'UnseenDetector'})]
    targets = [dict(scenario='a', second=100)]
    current, history, tokens, extra, _ = context_rows(build_context(records, input_kind='fixture'), targets)
    assert not extra.any()
    vocabulary = DetectorVocabulary().fit([{'wazuh:rule=1': 1}] * 2)
    x = assemble_features(current, history, tokens, extra, vocabulary)
    names = ordered_features(vocabulary)
    assert x[0, names.index('current_detector_wazuh:MISSING')] == 1
    assert x[0, names.index('current_detector_aminer:UNKNOWN')] == 1
    zero = context_rows(build_context([alert(100, full_log=cpu(0))], input_kind='fixture'), targets)[3]
    assert zero[0, 3] == 1 and zero[0, 4] == zero[0, 5] == 0


def test_dedup_is_exact_and_scoped_to_scenario():
    a = alert(100)
    b = copy.deepcopy(a)
    b['scenario'] = 'b'
    context = build_context([a, a, b], input_kind='fixture')
    assert context['audit']['retained_records'] == 2
    assert context['audit']['duplicates_removed'] == 1
    assert context['seconds']['a', 100]['counts'][0] == context['seconds']['b', 100]['counts'][0] == 1


@pytest.mark.parametrize('record', [dict(scenario='a', source='wazuh', raw={}), alert(100, full_log=None),
    alert(100, LogData=None), alert(100, LogData={'RawLogData': 'bad'}), alert(100, data={'alert': []})])
def test_invalid_required_fields_fail_explicitly(record):
    with pytest.raises(ValueError):
        build_context([record], input_kind='fixture')


def test_incomplete_empty_and_duplicate_targets_rejected():
    with pytest.raises(ValueError, match='Incomplete'):
        build_context([], input_kind='truncated')
    context = build_context([alert(100)], input_kind='fixture')
    with pytest.raises(ValueError, match='No current'):
        context_rows(context, [dict(scenario='a', second=101)])
    with pytest.raises(ValueError, match='unique'):
        context_rows(context, [dict(scenario='a', second=100)] * 2)
    with pytest.raises(ValueError, match='integer'):
        context_rows(context, [dict(scenario='a', second=100.5)])


@pytest.fixture(scope='module')
def model():
    directory = Path(__file__).resolve().parents[1] / 'models/final_mlp_v1'
    if not directory.exists():
        pytest.skip('Build the final artifact for integration checks')
    return load_model(directory)


def test_batch_individual_mapping_and_evidence(model):
    records = [alert(90), alert(100, full_log=cpu(.7)), alert(101)]
    targets = [dict(scenario='a', second=t) for t in (100, 101)]
    batch = predict_records(model, records, targets, input_kind='fixture')
    single = [predict_records(model, records, [t], input_kind='fixture')[0] for t in targets]
    for a, b in zip(batch, single):
        assert a['predicted_phase'] == b['predicted_phase']
        assert list(a['model_scores']) == model['estimator'].classes_.tolist()
        np.testing.assert_allclose(list(a['model_scores'].values()), list(b['model_scores'].values()), rtol=1e-12, atol=1e-14)
        assert abs(sum(a['model_scores'].values()) - 1) < 1e-12
        assert a['target_end'] == a['prediction_time'] == a['target_start'] + 1
        assert a['predicted_phase'] == max(a['model_scores'], key=a['model_scores'].get)
        assert all(r['scenario'] == 'a' and a['target_start'] - 10 <= r['second'] < a['target_end'] for r in a['evidence_references'])
        assert a['feature_availability'] == b['feature_availability']
    assert predict_context(model, build_context(records, input_kind='fixture'), iter(targets)) == batch


def test_feature_order_and_invalid_values_rejected(model):
    names = model['feature_names']
    with pytest.raises(ValueError, match='order'):
        model_scores(model, np.zeros((1, len(names))), list(reversed(names)))
    for value in (-1, float('nan'), float('inf')):
        with pytest.raises(ValueError, match='Invalid'):
            model_scores(model, np.full((1, len(names)), value), names)


def test_corrupt_artifact_mapping_rejected(tmp_path, model):
    import shutil
    directory = Path(__file__).resolve().parents[1] / 'models/final_mlp_v1'
    shutil.copytree(directory, tmp_path / 'model')
    (tmp_path / 'model/class_labels.json').write_text('["benign"]')
    with pytest.raises(ValueError, match='checksum'):
        load_model(tmp_path / 'model')
