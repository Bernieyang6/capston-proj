import copy
import json

import numpy as np
import pytest

from triage import feature_simplification as experiment
from triage.model_comparison import metrics


@pytest.mark.parametrize('seed', experiment.SEEDS)
def test_seed_propagation_and_only_random_state_changes(monkeypatch, seed):
    original = experiment.baseline.make_model('random_forest').get_params()
    observed = {}

    class Forest:
        def set_params(self, **params):
            observed.update(params)
            return self

        def fit(self, x, y):
            observed['fit'] = (x, y)

    def factory(name):
        assert name == 'random_forest'
        return Forest()

    monkeypatch.setattr(experiment.baseline, 'make_model', factory)
    x = np.array([[1.], [2.], [3.]])
    _, audit = experiment.fit_seed(x, ['a', 'a', 'b'], seed)
    assert observed['random_state'] == seed and observed['fit'][0] is x
    assert audit['class_weights'] == {'a': .75, 'b': 1.5}
    assert audit['random_state'] == seed and audit['warnings'] == []
    assert original['class_weight'] == 'balanced' and original['n_jobs'] == 1
    assert original['max_features'] == 'sqrt'
    assert set(observed) == {'random_state', 'fit'}


def prediction_rows():
    return [{'configuration': experiment.key(*c), 'scenario': sc, 'window_start_epoch': t,
             'true_proxy_label': y, 'predicted_label': y}
            for c in experiment.combinations() for sc, t, y in [('x', 1, 'a'), ('y', 2, 'b')]]


@pytest.mark.parametrize('corruption', ['missing_combination', 'missing_identity', 'duplicate', 'wrong_identity', 'wrong_label', 'extra_combination'])
def test_complete_coverage_and_exact_pair_identities(tmp_path, corruption):
    rows = prediction_rows()
    path = tmp_path / 'predictions.jsonl'
    expected = {('x', 1): 'a', ('y', 2): 'b'}

    def save():
        path.write_text(''.join(json.dumps(r) + '\n' for r in rows))

    save()
    valid = experiment.read_predictions(path, expected, ['a', 'b'])
    assert len(valid) == 40 and all(set(p) == set(expected) for p in valid.values())
    if corruption == 'missing_combination':
        rows = rows[2:]
    elif corruption == 'missing_identity':
        rows.pop()
    elif corruption == 'duplicate':
        rows.append(rows[0])
    elif corruption == 'wrong_identity':
        rows[0]['window_start_epoch'] = 9
    elif corruption == 'wrong_label':
        rows[0]['true_proxy_label'] = 'b'
    else:
        rows[0]['configuration'] = '10/A/5'
    save()
    with pytest.raises(ValueError):
        experiment.read_predictions(path, expected, ['a', 'b'])


def test_compatible_seed_zero_source_mapping_rejects_changed_predictions():
    refs = {old: {('x', 1): old} for mapping in experiment.SOURCE_KEYS.values() for old in mapping.values()}
    p = {experiment.key(h, r, 0): dict(refs[old]) for h, mapping in experiment.SOURCE_KEYS.items() for r, old in mapping.items()}
    experiment.verify_seed_zero(p, refs)
    assert experiment.SOURCE_KEYS[10] == {'A': 'C', 'B': 'D', 'C': 'D_context', 'D': 'D_control'}
    assert experiment.SOURCE_KEYS[30]['A'] == 'E'
    p['10/C/0'][('x', 1)] = 'different'
    with pytest.raises(ValueError, match='Incompatible'):
        experiment.verify_seed_zero(p, refs)


def test_arrays_readonly_same_order_and_values_across_seeds():
    x, y = np.arange(12.).reshape(4, 3), np.arange(6.).reshape(2, 3)
    arrays, audit = experiment.frozen_arrays(x, y, ['one', 'two', 'three'])
    for _ in experiment.SEEDS:
        experiment.assert_unchanged(arrays, audit)
        assert arrays[0] is x and arrays[1] is y
        with pytest.raises(ValueError):
            x[0, 0] = 99
    swapped = x[:, [1, 0, 2]].copy()
    swapped.setflags(write=False)
    with pytest.raises(ValueError, match='changed'):
        experiment.assert_unchanged((swapped, y), audit)
    x.setflags(write=True)
    x[0, 0] = 999
    x.setflags(write=False)
    with pytest.raises(ValueError, match='changed'):
        experiment.assert_unchanged(arrays, audit)


def test_training_diagnostics_include_constant_and_nonconstant_duplicates():
    x = np.array([[0., 0., 1., 1., 9.], [0., 0., 2., 2., 9.]])
    d = experiment.training_diagnostics(x, ['zero1', 'zero2', 'vary1', 'vary2', 'nine'])
    assert d['constant_training_columns'] == ['zero1', 'zero2', 'nine']
    assert d['exact_duplicate_training_groups'] == [['zero1', 'zero2'], ['vary1', 'vary2']]
    assert d['duplicate_excess_columns'] == 2 and d['nonconstant_duplicate_excess_columns'] == 1
    assert d['nominal_sqrt_width'] == 2


def test_aggregation_and_matched_differences_keep_all_seeds_and_scenarios():
    classes = ['cracking', 'webshell']
    truth = ['cracking', 'webshell']
    entries = {}
    for h, r, s in experiment.combinations():
        # Paired benefit reverses for odd seeds; scenario two reverses it again.
        good = r in ('B', 'D') if s % 2 == 0 else r in ('A', 'C')
        p = truth if good else truth[::-1]
        m1, m2 = metrics(truth, p, classes), metrics(truth, p[::-1], classes)
        entries[experiment.key(h, r, s)] = {'pooled': metrics(truth * 2, p + p, classes),
            'folds': {'first': {'metrics': m1}, 'second': {'metrics': m2}},
            'training_seconds': s + 1, 'prediction_seconds': .1, 'mean_scenario_macro_f1': .5}
    summary, paired = experiment.summarize(entries, classes, ['first', 'second'])
    assert summary['10/B']['accuracy'] == {'n': 5, 'mean': .6, 'std': np.std([1, 0, 1, 0, 1]), 'min': 0., 'max': 1.}
    p = paired['10/B-A']
    assert p['differences']['0/first']['correct'] == 2
    assert p['differences']['1/first']['correct'] == -2
    assert p['differences']['0/second']['correct'] == -2
    signs = p['summaries']['pooled']['accuracy']
    assert (signs['positive'], signs['negative'], signs['zero'], signs['pattern']) == (3, 2, 0, 'changes sign')
    assert signs['mean'] == .2
    assert paired['10/C-D']['differences']['0/first']['correct'] == -2
    assert paired['10/D-B']['summaries']['pooled']['accuracy']['pattern'] == 'all tied'
    assert set(p['differences']) == {f'{s}/{sc}' for s in experiment.SEEDS for sc in ['pooled', 'first', 'second']}


def test_absent_phases_are_not_converted_to_zero_and_no_unlisted_seed():
    assert experiment.distribution([None, None])['n'] == 0
    assert experiment.sign_summary([None, 0]) == dict(positive=0, negative=0, zero=1, missing=1, pattern='all tied')
    with pytest.raises(ValueError, match='Seed'):
        experiment.fit_seed(np.array([[1], [2]]), ['a', 'b'], 5)
    assert len(experiment.combinations()) * 8 == 320
    assert sum(s != 0 for _, _, s in experiment.combinations()) * 8 == 256


def test_independent_metric_rounding_tie_preserves_exact_counts():
    from triage.temporal_validation import independent_metrics
    # TP=63, true support=154, predicted=102: F1=126/256=.4921875.
    actual = ['a'] * 154 + ['b'] * 100
    predicted = ['a'] * 63 + ['b'] * 91 + ['a'] * 39 + ['b'] * 61
    historical = metrics(actual, predicted, ['a', 'b'])
    independent = independent_metrics(actual, predicted, ['a', 'b'])
    assert historical['per_class']['a']['f1'] == .492187
    assert independent['per_class']['a']['f1'] == .492188
    experiment.assert_metrics_match(independent, historical)
    bad = copy.deepcopy(historical)
    bad['per_class']['a']['f1'] -= .00001
    with pytest.raises(AssertionError):
        experiment.assert_metrics_match(independent, bad)
    for field in ('support', 'predicted'):
        bad = copy.deepcopy(historical)
        bad['per_class']['a'][field] += 1
        with pytest.raises(AssertionError):
            experiment.assert_metrics_match(independent, bad)
    bad = copy.deepcopy(historical)
    bad['confusion_matrix'][0][0] += 1
    with pytest.raises(AssertionError):
        experiment.assert_metrics_match(independent, bad)
