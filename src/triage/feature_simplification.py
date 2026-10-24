"""Fixed five-seed comparison of existing forest representations, without tuning."""
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import time
import warnings

import numpy as np
from threadpoolctl import threadpool_limits

from triage import model_comparison as baseline
from triage import aminer_control_experiment as control
from triage.aminer_control import ClassOnlyAllocation, CLASS_ORDER
from triage.aminer_checks import independent_context_array
from triage.aminer_experiment import check_hash
from triage.frozen_spec import FOCUS_PHASES
from triage.rich_evidence import digest
from triage.temporal_features import array_digest, feature_names
from triage.temporal_validation import independent_metrics

SEEDS = (0, 1, 2, 3, 4)
HORIZONS = (10, 30)
REPRESENTATIONS = ('A', 'B', 'C', 'D')
PAIRS = (('B', 'A'), ('C', 'B'), ('D', 'B'), ('C', 'D'))
SOURCE_KEYS = {10: dict(zip(REPRESENTATIONS, ('C', 'D', 'D_context', 'D_control'))),
               30: dict(zip(REPRESENTATIONS, ('E', 'F', 'F_context', 'F_control')))}
CONFIG = 'results/feature_simplification_config.json'
METRICS = 'results/feature_simplification_metrics.json'
PREDICTIONS = 'outputs/feature_simplification/predictions.jsonl'
RECEIPT = 'results/feature_simplification_validation.json'
IMPLEMENTATION = 'src/triage/feature_simplification.py'


def combinations():
    return [(h, r, seed) for h in HORIZONS for r in REPRESENTATIONS for seed in SEEDS]


def key(h, r, seed):
    return f'{h}/{r}/{seed}'


def load_references(root):
    control.load_protocol(root)
    loaded = control.load_reused(root)
    manifest, rich, semantic, data, identities, rows, contexts, totals, predictions = loaded
    receipt = json.loads((root / 'results/aminer_control_validation.json').read_text())
    if not receipt['passed']:
        raise ValueError('Control reference has no passing validation')
    for field, path in (('metrics_sha256', control.METRICS), ('allocation_sha256', control.ALLOCATIONS),
                        ('predictions_sha256', control.PREDICTIONS), ('protocol_sha256', control.PROTOCOL),
                        ('checker_sha256', 'src/triage/aminer_control_checks.py')):
        check_hash(root, path, receipt[field])
    controls = json.loads((root / control.METRICS).read_text())
    assert controls['configuration'] == rich['configuration'] == manifest['candidates']
    assert controls['outer_folds'] == rich['outer_folds']
    assert controls['versions'] == manifest['versions']
    expected = dict(zip(identities, data['labels'].tolist(), strict=True))
    predictions.update(control.read_predictions(root / control.PREDICTIONS, expected, manifest['class_order']))
    sources = {**rich['configurations'], **semantic['configurations'], **controls['configurations']}
    allocations = json.loads((root / control.ALLOCATIONS).read_text())
    return loaded, sources, allocations, expected


def configuration(root, loaded):
    manifest, _, _, data, identities, *_ = loaded
    paths = [IMPLEMENTATION, 'scripts/feature_simplification.py', control.PROTOCOL, control.METRICS,
             control.ALLOCATIONS, control.PREDICTIONS, 'results/aminer_control_validation.json',
             'results/rich_feature_comparison.json', 'results/aminer_context_comparison.json',
             'outputs/rich_features/predictions.jsonl', 'outputs/aminer_context/predictions.jsonl']
    return dict(schema_version=1, development_only=True, seeds=list(SEEDS), horizons=list(HORIZONS),
        representations={'A': 'current + historical broad counts', 'B': 'A + current detector identities',
                         'C': 'B + actual AMiner semantic counts', 'D': 'B + saved class-only allocations'},
        source_keys={str(h): v for h, v in SOURCE_KEYS.items()}, expected_new_fits=256, reused_seed_zero_folds=64,
        expected_predictions=320800, labeled_windows=8020, scenarios=manifest['development_scenarios'],
        classes=manifest['class_order'], model_parameters=baseline.make_model('random_forest').get_params(),
        versions=manifest['versions'], thread_limit=1, seed_zero='reuse exact compatible historical predictions',
        input_identity_labels_sha256=digest(list(zip(identities, data['labels'].tolist(), strict=True))),
        identities={p: baseline.sha256(root / p) for p in paths},
        statistics='population standard deviation (ddof=0), min/max; fixed datasets, not independent replications',
        metrics='Existing present-true-class macro F1; pooled and equally weighted scenario means kept separate',
        preprocessing='Frozen training-only vocabularies and saved allocation proportions; no scaling or column removal')


def training_diagnostics(x, names):
    """Only training columns enter these diagnostics; no feature selection."""
    constant = np.all(x == x[0], axis=0)
    buckets = defaultdict(list)
    for j in range(x.shape[1]):
        buckets[array_digest(x[:, j])].append(j)
    groups = [v for v in buckets.values() if len(v) > 1]
    for group in groups:
        for j in group[1:]:
            np.testing.assert_array_equal(x[:, group[0]], x[:, j])
    return {'columns': len(names), 'constant_training_columns': [names[j] for j in np.flatnonzero(constant)],
            'exact_duplicate_training_groups': [[names[j] for j in g] for g in groups],
            'duplicate_excess_columns': sum(len(g) - 1 for g in groups),
            'nonconstant_duplicate_excess_columns': sum(len(g) - 1 for g in groups if not constant[g[0]]),
            'nominal_sqrt_width': math.isqrt(len(names))}


def frozen_arrays(a, b, names):
    a.setflags(write=False)
    b.setflags(write=False)
    return (a, b), {'names': names, 'train_array_sha256': array_digest(a),
                    'test_array_sha256': array_digest(b), **training_diagnostics(a, names)}


def assert_unchanged(arrays, audit):
    for x, prefix in zip(arrays, ('train', 'test'), strict=True):
        if x.flags.writeable or array_digest(x) != audit[prefix + '_array_sha256']:
            raise ValueError('Feature array changed across seeds')


def build_fold(loaded, allocations, scenario):
    manifest, rich, semantic, data, identities, rows, contexts, totals, _ = loaded
    train = np.flatnonzero(data['scenarios'] != scenario)
    test = np.flatnonzero(data['scenarios'] == scenario)
    saved = next(v for v in semantic['vocabulary_folds'] if v['held_out_scenario'] == scenario)
    alloc = next(v for v in allocations if v['held_out_scenario'] == scenario)
    assert alloc['training_scenarios'] == sorted(set(data['scenarios'][train]))
    assert alloc['train_windows'] == len(train) and alloc['held_out_windows'] == len(test)
    assert alloc['names'] == saved['names'] and alloc['class_order'] == list(CLASS_ORDER)
    # Restore the exact saved training proportions, never recompute per seed.
    encoder = ClassOnlyAllocation()
    encoder.names, encoder.class_order = tuple(alloc['names']), CLASS_ORDER
    encoder.proportions = np.array([[alloc['proportions'][c].get(n, 0) for n in encoder.names]
                                   for c in CLASS_ORDER], dtype=np.float64)
    encoder.proportions.setflags(write=False)
    identity_arrays = control.saved_rich_arrays(rich, scenario, rows, train, test)
    extras, controls = [], []
    for ix, prefix in ((train, 'train'), (test, 'test')):
        semantic_array, _ = independent_context_array([contexts[i] for i in ix], saved['names'], saved['training_document_frequency'])
        control_array = encoder.transform([totals[i] for i in ix])
        assert array_digest(semantic_array) == saved[prefix + '_array_sha256']
        assert array_digest(control_array) == alloc[prefix + '_array_sha256']
        extras.append(semantic_array)
        controls.append(control_array)
    rich_names = next(v['names'] for v in rich['vocabulary_folds'] if v['held_out_scenario'] == scenario)
    arrays, audits = {}, {}
    for h in HORIZONS:
        broad = np.column_stack((data['current'], data[f'history_{h}']))
        base = (broad[train], broad[test])
        enriched = tuple(np.column_stack((b, r)) for b, r in zip(base, identity_arrays, strict=True))
        prior = next(f for f in semantic['configurations'][SOURCE_KEYS[h]['C']]['folds'] if f['held_out_scenario'] == scenario)
        for x, prefix in zip(enriched, ('train', 'test'), strict=True):
            assert array_digest(x) == prior['old_' + prefix + '_array_sha256']
        names = feature_names(h)
        rich_order = names + ['detector:' + n for n in rich_names]
        context_order = rich_order + ['context:' + n for n in saved['names']]
        variants = {'A': (base, names), 'B': (enriched, rich_order),
                    'C': (tuple(np.column_stack((b, e)) for b, e in zip(enriched, extras, strict=True)), context_order),
                    'D': (tuple(np.column_stack((b, e)) for b, e in zip(enriched, controls, strict=True)), context_order)}
        for r, (values, order) in variants.items():
            arrays[f'{h}/{r}'], audits[f'{h}/{r}'] = frozen_arrays(*values, order)
    audit = {'scenario': scenario, 'train_windows': len(train), 'test_windows': len(test),
             'test_identity_sha256': digest([identities[i] for i in test]), 'representations': audits}
    return train, test, arrays, audit


def fit_seed(x, y, seed):
    """Use the historical RF factory; change only its random_state."""
    if seed not in SEEDS:
        raise ValueError('Seed outside fixed protocol')
    counts = Counter(y)
    if len(counts) < 2:
        raise ValueError('Unexpected single-class training fold')
    started = time.perf_counter()
    model = baseline.make_model('random_forest').set_params(random_state=seed)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        model.fit(x, y)  # Factory class_weight=balanced; never double-weight samples.
    return model, {'training_seconds': time.perf_counter() - started, 'random_state': seed,
        'class_weights': {c: len(y) / (len(counts) * n) for c, n in sorted(counts.items())},
        'warnings': [{'category': w.category.__name__, 'message': str(w.message)} for w in caught]}


def read_predictions(path, expected, classes):
    result = {key(*c): {} for c in combinations()}
    with path.open() as handle:
        for line in handle:
            r = json.loads(line)
            k, identity = r['configuration'], (r['scenario'], r['window_start_epoch'])
            if (k not in result or identity not in expected or identity in result[k]
                    or r['true_proxy_label'] != expected[identity] or r['predicted_label'] not in classes):
                raise ValueError('Prediction combination/identity/label/duplicate mismatch')
            result[k][identity] = r['predicted_label']
    if any(set(v) != set(expected) for v in result.values()):
        raise ValueError('Incomplete combination coverage or paired identity mismatch')
    return result


def verify_seed_zero(predictions, references):
    for h in HORIZONS:
        for r in REPRESENTATIONS:
            if predictions[key(h, r, 0)] != references[SOURCE_KEYS[h][r]]:
                raise ValueError('Incompatible historical seed-0 predictions')


def flat_metrics(m, classes, weak_only=False):
    out = {k: m[k] for k in ('correct', 'accuracy', 'macro_f1_present_classes')}
    for i, c in enumerate(classes):
        if weak_only and c not in FOCUS_PHASES:
            continue
        out[c + '/correct'] = m['confusion_matrix'][i][i]
        for field in ('predicted', 'precision', 'recall', 'f1'):
            out[c + '/' + field] = m['per_class'][c][field]
    return out


def distribution(values):
    x = np.asarray([v for v in values if v is not None], dtype=float)
    if not len(x):
        return {'n': 0, 'mean': None, 'std': None, 'min': None, 'max': None}
    return dict(n=len(x), mean=float(x.mean()), std=float(x.std(ddof=0)), min=float(x.min()), max=float(x.max()))


def sign_summary(values):
    valid = [v for v in values if v is not None]
    positive, negative = sum(v > 1e-12 for v in valid), sum(v < -1e-12 for v in valid)
    return {'positive': positive, 'negative': negative, 'zero': len(valid) - positive - negative,
            'missing': len(values) - len(valid), 'pattern': 'changes sign' if positive and negative else
            'positive or tied' if positive else 'negative or tied' if negative else 'all tied' if valid else 'no support'}


def summarize(entries, classes, scenarios):
    summaries, paired = {}, {}
    for h in HORIZONS:
        for r in REPRESENTATIONS:
            values = [flat_metrics(entries[key(h, r, s)]['pooled'], classes) for s in SEEDS]
            summary = {f: distribution([v[f] for v in values]) for f in values[0]}
            for f in ('training_seconds', 'prediction_seconds', 'mean_scenario_macro_f1'):
                summary[f] = distribution([entries[key(h, r, s)][f] for s in SEEDS])
            summary['scenarios'] = {sc: {f: distribution([entries[key(h, r, s)]['folds'][sc]['metrics'][f]
                for s in SEEDS]) for f in ('correct', 'accuracy', 'macro_f1_present_classes')} for sc in scenarios}
            summaries[f'{h}/{r}'] = summary
        for after, before in PAIRS:
            rows = {}
            for seed in SEEDS:
                for sc in ('pooled', *scenarios):
                    e = [entries[key(h, r, seed)] for r in (after, before)]
                    v = [flat_metrics(a['pooled'] if sc == 'pooled' else a['folds'][sc]['metrics'], classes, True) for a in e]
                    rows[f'{seed}/{sc}'] = {f: v[0][f] - v[1][f] if v[0][f] is not None and v[1][f] is not None else None for f in v[0]}
            groups = {'pooled': [rows[f'{s}/pooled'] for s in SEEDS],
                      'all_scenario_seed_pairs': [rows[f'{s}/{sc}'] for s in SEEDS for sc in scenarios],
                      **{sc: [rows[f'{s}/{sc}'] for s in SEEDS] for sc in scenarios}}
            paired[f'{h}/{after}-{before}'] = {'differences': rows, 'summaries': {
                g: {f: {**distribution([v[f] for v in values]), **sign_summary([v[f] for v in values])}
                    for f in values[0]} for g, values in groups.items()}}
    return summaries, paired


def run(root, destination):
    started = time.perf_counter()
    for p in (CONFIG, METRICS, PREDICTIONS, str(Path(PREDICTIONS).with_suffix('.partial')), RECEIPT):
        if (destination / p).exists():
            raise ValueError('Outputs exist; use a fresh --destination (historical artifacts are never overwritten)')
    loaded, sources, allocations, expected = load_references(root)
    manifest, _, _, data, identities, *_, references = loaded
    config = configuration(root, loaded)
    (destination / CONFIG).parent.mkdir(parents=True, exist_ok=True)
    (destination / CONFIG).write_text(json.dumps(config, indent=2) + '\n')  # Before any scoring/fits.
    print('Frozen seeds [0,1,2,3,4]; 64 reused folds; exactly 256 new fits; one thread', flush=True)
    y, classes = data['labels'].tolist(), manifest['class_order']
    path = destination / PREDICTIONS
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix('.partial')
    result = {'config_sha256': baseline.sha256(destination / CONFIG), 'classes': classes,
              'entries': {key(*c): {'folds': {}} for c in combinations()}, 'feature_audits': []}
    new_fits, build_seconds = 0, 0
    with threadpool_limits(limits=1), pending.open('w') as output:
        for sc in manifest['development_scenarios']:
            begin = time.perf_counter()
            train, test, matrices, audit = build_fold(loaded, allocations, sc)
            build_seconds += time.perf_counter() - begin
            result['feature_audits'].append(audit)
            for h in HORIZONS:
                for r in REPRESENTATIONS:
                    a, b = matrices[f'{h}/{r}']
                    feature_audit = audit['representations'][f'{h}/{r}']
                    old = next(f for f in sources[SOURCE_KEYS[h][r]]['folds'] if f['held_out_scenario'] == sc)
                    assert old['feature_count'] == a.shape[1]
                    for seed in SEEDS:
                        assert_unchanged((a, b), feature_audit)
                        if seed == 0:
                            predicted = [references[SOURCE_KEYS[h][r]][identities[i]] for i in test]
                            fit = {f: old[f] for f in ('training_seconds', 'prediction_seconds', 'class_weights', 'warnings')}
                            fit['random_state'] = 0
                        else:
                            model, fit = fit_seed(a, [y[i] for i in train], seed)
                            assert fit['class_weights'] == old['class_weights']
                            assert all(t.max_features_ == math.isqrt(a.shape[1]) for t in model.estimators_)
                            begin = time.perf_counter()
                            predicted = baseline.predict_fold('random_forest', model, None, b)
                            fit['prediction_seconds'] = time.perf_counter() - begin
                            new_fits += 1
                        assert_unchanged((a, b), feature_audit)
                        m = baseline.metrics([y[i] for i in test], predicted, classes)
                        if seed == 0:
                            assert m == old['metrics']
                        fit.update(metrics=m, reused=seed == 0, feature_audit_sha256=digest(feature_audit))
                        result['entries'][key(h, r, seed)]['folds'][sc] = fit
                        for i, p in zip(test, predicted, strict=True):
                            identity = identities[i]
                            output.write(json.dumps({'configuration': key(h, r, seed), 'scenario': identity[0],
                                'window_start_epoch': identity[1], 'true_proxy_label': y[i], 'predicted_label': p}, separators=(',', ':')) + '\n')
            print(f'{sc}: completed {new_fits}/256 new fits; arrays unchanged for all seeds', flush=True)
    assert new_fits == config['expected_new_fits']
    pending.replace(path)
    predictions = read_predictions(path, expected, classes)
    verify_seed_zero(predictions, references)
    for k, e in result['entries'].items():
        e['pooled'] = baseline.metrics(y, [predictions[k][i] for i in identities], classes)
        e['mean_scenario_macro_f1'] = float(np.mean([f['metrics']['macro_f1_present_classes'] for f in e['folds'].values()]))
        for f in ('training_seconds', 'prediction_seconds'):
            e[f] = sum(v[f] for v in e['folds'].values())
    result['summaries'], result['paired'] = summarize(result['entries'], classes, manifest['development_scenarios'])
    result.update(new_fits=new_fits, reused_folds=64, build_seconds=build_seconds,
                  prediction_count=sum(map(len, predictions.values())), predictions_sha256=baseline.sha256(path),
                  prediction_bytes=path.stat().st_size, wall_seconds=time.perf_counter() - started)
    (destination / METRICS).write_text(json.dumps(result, separators=(',', ':')) + '\n')
    return {k: result[k] for k in ('new_fits', 'reused_folds', 'prediction_count', 'wall_seconds')}


def validate(root, destination):
    config = json.loads((destination / CONFIG).read_text())
    loaded, sources, allocations, expected = load_references(root)
    current = dict(config)
    revision = current.pop('validation_revision', None)
    assert current == configuration(root, loaded)
    frozen_config_hash = baseline.sha256(destination / CONFIG)
    if revision:
        # A checker-only fix must not silently rewrite the pre-fit specification.
        prefit_path = destination / revision['prefit_config_path']
        assert baseline.sha256(prefit_path) == revision['prefit_config_sha256']
        prefit = json.loads(prefit_path.read_text())
        assert prefit['identities'][IMPLEMENTATION] == revision['original_implementation_sha256']
        prefit['identities'][IMPLEMENTATION] = current['identities'][IMPLEMENTATION]
        assert prefit == current  # Seeds, data, parameters and every other identity unchanged.
        import hashlib
        fitting_code = (root / IMPLEMENTATION).read_text().split('\ndef validate(', 1)[0]
        assert hashlib.sha256(fitting_code.encode()).hexdigest() == revision['unchanged_fitting_code_sha256']
        frozen_config_hash = revision['prefit_config_sha256']
    manifest, _, _, data, identities, *_, references = loaded
    result = json.loads((destination / METRICS).read_text())
    assert result['config_sha256'] == frozen_config_hash
    assert result['predictions_sha256'] == baseline.sha256(destination / PREDICTIONS)
    predictions = read_predictions(destination / PREDICTIONS, expected, manifest['class_order'])
    verify_seed_zero(predictions, references)
    assert set(result['entries']) == set(predictions)
    checked = 0
    for h, r, seed in combinations():
        k, e = key(h, r, seed), result['entries'][key(h, r, seed)]
        assert set(e['folds']) == set(manifest['development_scenarios'])
        for sc in ('pooled', *manifest['development_scenarios']):
            ids = [i for i in identities if sc == 'pooled' or i[0] == sc]
            m = independent_metrics([expected[i] for i in ids], [predictions[k][i] for i in ids], manifest['class_order'])
            assert_metrics_match(m, e['pooled'] if sc == 'pooled' else e['folds'][sc]['metrics'])
            checked += 1
        if seed == 0:
            assert e['pooled'] == sources[SOURCE_KEYS[h][r]]['pooled']
        assert e['mean_scenario_macro_f1'] == float(np.mean([f['metrics']['macro_f1_present_classes'] for f in e['folds'].values()]))
        for f in ('training_seconds', 'prediction_seconds'):
            assert e[f] == sum(v[f] for v in e['folds'].values())
    audits = []
    for sc in manifest['development_scenarios']:
        _, _, arrays, audit = build_fold(loaded, allocations, sc)
        audits.append(audit)
        for h, r, seed in combinations():
            f = result['entries'][key(h, r, seed)]['folds'][sc]
            assert f['random_state'] == seed and f['reused'] == (seed == 0)
            assert f['feature_audit_sha256'] == digest(audit['representations'][f'{h}/{r}'])
            old = next(f for f in sources[SOURCE_KEYS[h][r]]['folds'] if f['held_out_scenario'] == sc)
            assert f['class_weights'] == old['class_weights']
            if seed == 0:
                assert all(f[field] == old[field] for field in ('training_seconds', 'prediction_seconds', 'warnings'))
        print('Verified arrays and seeds:', sc, flush=True)
    assert audits == result['feature_audits']
    summary, paired = summarize(result['entries'], manifest['class_order'], manifest['development_scenarios'])
    assert summary == result['summaries'] and paired == result['paired']
    assert result['prediction_count'] == sum(map(len, predictions.values())) == 320800
    assert result['prediction_bytes'] == (destination / PREDICTIONS).stat().st_size
    assert result['new_fits'] == 256 and result['reused_folds'] == 64
    receipt = dict(passed=True, independently_recomputed_metric_populations=checked, predictions=320800,
        reused_predictions=64160, new_predictions=256640, seed_zero_exact=True, feature_matrices_verified=64,
        per_seed_array_digest_checks=320, new_fits=256, reused_folds=64,
        metrics_sha256=baseline.sha256(destination / METRICS), config_sha256=baseline.sha256(destination / CONFIG),
        predictions_sha256=result['predictions_sha256'], checker_sha256=baseline.sha256(root / IMPLEMENTATION),
        method='Existing strict source/receipt/prediction validators; independent sklearn metrics for every pool/fold; reconstructed frozen arrays; exact seed-0 equality; recomputed summaries and paired differences')
    (destination / RECEIPT).write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


def assert_metrics_match(independent, saved):
    """Require exact counts, allowing only last-place rounding of six-decimal metrics.

    sklearn uses 2*TP/(support+predicted); the historical scorer computes the
    harmonic mean of unrounded precision/recall. A binary floating-point tie
    can land on either side of the sixth decimal. No count or identity is fuzzy.
    """
    assert set(independent) == set(saved)
    for field in ('n', 'correct', 'accuracy', 'confusion_matrix'):
        assert independent[field] == saved[field]
    def rounded_equal(a, b):
        if a is None or b is None:
            return a is None and b is None
        return abs(a - b) <= 1.000000001e-6
    assert rounded_equal(independent['macro_f1_present_classes'], saved['macro_f1_present_classes'])
    assert set(independent['per_class']) == set(saved['per_class'])
    for phase, value in independent['per_class'].items():
        other = saved['per_class'][phase]
        assert set(value) == set(other)
        assert value['support'] == other['support'] and value['predicted'] == other['predicted']
        assert all(rounded_equal(value[f], other[f]) for f in ('precision', 'recall', 'f1'))
