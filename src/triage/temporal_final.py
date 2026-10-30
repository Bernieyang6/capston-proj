"""Final bounded aggregated-context experiment; historical fitting code reused."""
from collections import Counter, defaultdict
import gzip
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import time

import numpy as np
from threadpoolctl import threadpool_limits

from . import model_only as models
from . import model_comparison as reference
from .label import load_intervals
from .ml_features import window_label
from .ml_evaluation import scenario_split_indices
from .temporal_features import historical_sums, array_digest, feature_names

WINDOWS = Path('data/processed/windows_1s.jsonl')
PRIOR = Path('results/model_only')
OUT = Path('results/temporal_final')
HORIZONS = (0, 10, 30, 60)
CONFIG = {'mlp': [0, 1, 2], 'rbf_svm': [0]}


def atomic_json(path, value, compressed=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name+'.partial')
    payload = (json.dumps(value, sort_keys=True, allow_nan=False, separators=(',', ':'))+'\n').encode()
    with temporary.open('wb') as f:
        f.write(gzip.compress(payload, mtime=0) if compressed else payload)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)


def read_json(path):
    with (gzip.open(path, 'rt') if str(path).endswith('.gz') else path.open()) as f:
        return json.load(f)


def environment():
    return {'python': platform.python_version(), 'platform': platform.platform(),
            'packages': dict(sorted((d.metadata['Name'], d.version) for d in importlib.metadata.distributions()))}


def features():
    started = time.perf_counter()
    data = reference.load_windows(WINDOWS)  # validates ALL rows before target selection
    rows = [json.loads(line) for line in WINDOWS.open()]
    scenarios = [r['scenario'] for r in rows]
    seconds = np.asarray([r['window_start_epoch'] for r in rows], dtype=np.int64)
    counts = np.asarray([r['features'] for r in rows], dtype=np.int64)
    selected = np.asarray([i for i,r in enumerate(rows) if r['label'] is not None])
    history, audit = historical_sums(scenarios, seconds, counts)
    arrays = {0: counts[selected].astype(float)}
    arrays.update({h: np.column_stack([counts[selected], history[h][selected]]).astype(float) for h in HORIZONS[1:]})
    assert np.array_equal(arrays[0], data.x)
    assert [(rows[i]['scenario'], rows[i]['window_start_epoch'], rows[i]['label']) for i in selected] == list(zip(data.scenarios, data.identifiers, data.labels))
    assert len(selected) == 8020 and len(rows)-len(selected) == 150005
    for scenario, item in audit['scenarios'].items():
        ts = np.asarray([t for s,t in zip(data.scenarios, data.identifiers) if s == scenario])
        item['partial_history_labeled_windows'] = {str(h): int(np.sum(ts-h < item['first_observed_second'])) for h in HORIZONS[1:]}
    audit.update(all_windows=len(rows), labeled_windows=len(selected), unlabeled_windows=len(rows)-len(selected),
                 feature_hashes={str(h): array_digest(x) for h,x in arrays.items()},
                 build_seconds=time.perf_counter()-started)
    return data, arrays, audit


def reference_predictions(data):
    expected = dict(zip(zip(data.scenarios, data.identifiers), data.labels))
    rows = defaultdict(dict)
    with gzip.open(PRIOR/'predictions.jsonl.gz', 'rt') as f:
        for line in f:
            row = json.loads(line)
            if row['model'] not in CONFIG:
                continue
            key = row['model'], row['seed']
            identity = row['scenario'], row['window_start_epoch']
            if key not in {(m,s) for m,seeds in CONFIG.items() for s in seeds} or identity in rows[key]:
                raise ValueError('Unknown or duplicate reference run/identity')
            if expected.get(identity) != row['true_proxy_label']:
                raise ValueError('Reference target mismatch')
            rows[key][identity] = row
    if set(rows) != {(m,s) for m,seeds in CONFIG.items() for s in seeds} or any(set(r) != set(expected) for r in rows.values()):
        raise ValueError('Reference coverage mismatch')
    return rows


def freeze():
    if (OUT/'protocol.json').exists():
        raise ValueError('Protocol already frozen; use run to resume')
    prior = read_json(PRIOR/'protocol.json')
    metrics = read_json(PRIOR/'metrics.json')
    audit = read_json(PRIOR/'input_audit.json')
    current_env = environment()
    assert current_env == {k:prior['environment'][k] for k in current_env}, 'Reference environment mismatch'
    assert reference.sha256(WINDOWS) == prior['windows_sha256'] == audit['rebuilt_sha256']
    assert reference.sha256(PRIOR/'protocol.json') == metrics['protocol_sha256']
    assert reference.sha256(PRIOR/'metrics.json') == read_json(PRIOR/'validation.json')['metrics_sha256']
    assert reference.sha256(PRIOR/'input_audit.json') == prior['input_audit_sha256']
    with gzip.open(PRIOR/'predictions.jsonl.gz', 'rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == metrics['predictions_sha256']
    for p,h in prior['code_sha256'].items():
        assert reference.sha256(Path(p)) == h, p
    for p,h in audit['input_sha256'].items():
        assert reference.sha256(Path(p)) == h, p
    for model, seeds in CONFIG.items():
        assert seeds == prior['models'][model]['seeds']
        assert json.loads(json.dumps(models.make_model(model,0).get_params())) == prior['models'][model]['parameters']
    assert models.EPOCHS == prior['mlp_exact_epochs'] == 150
    data, arrays, feature_audit = features()
    assert data.population == prior['window_population']
    intervals = load_intervals('data/raw/ait_ads/labels.csv')
    for line in WINDOWS.open():
        row = json.loads(line)
        assert row['label'] == window_label(row['scenario'], row['window_start_epoch'], intervals)
    references = reference_predictions(data)
    # Independent sklearn recomputation before reuse; no reference refitting.
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
    for (model,seed), values in references.items():
        run = metrics['runs'][f'{model}/{seed}']
        for scenario in [None, *prior['scenarios']]:
            subset = [r for (s,t),r in values.items() if scenario is None or s == scenario]
            actual = [r['true_proxy_label'] for r in subset]
            predicted = [r['predicted_label'] for r in subset]
            saved = run['pooled'] if scenario is None else next(f['metrics'] for f in run['folds'] if f['held_out_scenario'] == scenario)
            matrix = confusion_matrix(actual, predicted, labels=prior['classes'])
            assert matrix.tolist() == saved['confusion_matrix']
            p,r,f,support = precision_recall_fscore_support(actual,predicted,labels=prior['classes'],zero_division=0)
            assert round(float(f[support>0].mean()),6) == saved['macro_f1_present_classes']
    code = [Path(__file__), Path(models.__file__), Path(reference.__file__),
            Path('src/triage/temporal_features.py'), Path('src/triage/ml_features.py'),
            Path('src/triage/ml_evaluation.py'), Path('src/triage/label.py'), Path('scripts/compare_temporal_final.py')]
    protocol = {'schema_version': 1, 'development_only': True,
        'question': 'Does preceding temporal alert context improve classification of the same completed one-second attack-phase targets across held-out scenarios?',
        'target': '[t,t+1), prediction at t+1; history [t-H,t), current-phase classification, not forecasting',
        'horizons': list(HORIZONS), 'models': {m:prior['models'][m] for m in CONFIG},
        'new_folds': {'mlp':72, 'rbf_svm':24}, 'reference_folds_reused':32,
        'scenarios': prior['scenarios'], 'classes': prior['classes'], 'population': data.population,
        'feature_names': {str(h):feature_names(h) for h in HORIZONS},
        'feature_hashes': feature_audit['feature_hashes'],
        'feature_contract': 'Original 21 current counts; append 21 historical sums. All 158025 observed rows build history before selecting 8020 labeled targets. No boundary resets. No timestamps, labels, scenario identifiers, enrichment or other features enter fit.',
        'export_assumption': 'The exact audited complete retained-alert export is reused; missing seconds contribute zero under that declared assumption. Completeness of sensor collection and uptime cannot be proven from these files.',
        'partial_history': 'Use available prior evidence only; flag coverage relative to earliest observed second, not verified sensor start.',
        'metric_convention': prior['metric_convention'], 'evaluation': prior['evaluation'],
        'mlp_exact_epochs':150, 'seed_summary': 'All seeds, arithmetic mean, sample SD and range; seed variability is not uncertainty about new scenarios.',
        'boundary_groups': 'Elapsed at prediction = t+1-phase_start: (0,10], (10,30], (30,60], >60 seconds. Analysis only; disclose support and class mix.',
        'examples': 'Seed 0, first two identities sorted scenario/time for every model/horizon/true-phase/outcome (correction, regression, shared failure); retain full stratum counts.',
        'latency': 'Prebuilt 1x42 array and preloaded estimator; log1p/scaler/predict only; warmup then 32 evenly spaced held-out rows x3. Batch inference separate. Excludes collection wait, parsing, feature building, I/O, model loading and incident scoring. Historical H0 costs reused; host load differs.',
        'input_hashes': audit['input_sha256'],
        'reference_hashes': {str(PRIOR/p):reference.sha256(PRIOR/p) for p in ['protocol.json','metrics.json','predictions.jsonl.gz','input_audit.json','validation.json']},
        'code_sha256': {str(p):reference.sha256(p) for p in code}, 'environment':current_env,
        'git_head':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()}
    atomic_json(OUT/'input_audit.json', {'passed':True, 'prior_raw_reconciliation_reused_after_all_input_hashes_match':True,
                'prior_input_audit_sha256':reference.sha256(PRIOR/'input_audit.json'),
                'current_features_targets_identities_equal_reference':True, 'all_labels_rechecked':True,
                'reference_metrics_independently_recomputed':True, 'feature_build':feature_audit})
    atomic_json(OUT/'protocol.json', protocol)
    (OUT/'requirements.lock.txt').write_text((PRIOR/'requirements.lock.txt').read_text())
    print('Frozen protocol: 72 MLP + 24 SVM new folds; 32 reference folds reused.', flush=True)


def check_protocol(protocol, arrays):
    if environment() != protocol['environment']:
        raise ValueError('Environment changed')
    for group in ['input_hashes','reference_hashes','code_sha256']:
        for p,h in protocol[group].items():
            if reference.sha256(Path(p)) != h:
                raise ValueError(f'Frozen {group} mismatch: {p}')
    if {str(h):array_digest(x) for h,x in arrays.items()} != protocol['feature_hashes']:
        raise ValueError('Feature arrays changed')


def fold_record(model, seed, horizon, scenario, data, x, classes, protocol_hash):
    train,test = scenario_split_indices(data.scenarios, scenario)
    y_train, y_test = [data.labels[i] for i in train], [data.labels[i] for i in test]
    estimator,scaler,audit = models.fit(model,seed,x[train],y_train)
    start = time.perf_counter()
    predicted = models.predict(model,estimator,scaler,x[test])
    audit['prediction_seconds'] = time.perf_counter()-start
    audit['metrics'] = reference.metrics(y_test,predicted,classes)
    audit['training_metrics'] = reference.metrics(y_train,models.predict(model,estimator,scaler,x[train]),classes)
    timings = []
    x_test = x[test]
    models.predict(model,estimator,scaler,x_test[:1])
    for _ in range(3):
        for i in np.linspace(0,len(test)-1,min(32,len(test)),dtype=int):
            row = x_test[i:i+1]
            start = time.perf_counter_ns()
            models.predict(model,estimator,scaler,row)
            timings.append((time.perf_counter_ns()-start)/1e6)
    audit.update(held_out_scenario=scenario, training_scenarios=sorted(set(data.scenarios)-{scenario}),
        train_windows=len(train), test_windows=len(test), train_class_support=dict(Counter(y_train)),
        test_class_support=dict(Counter(y_test)),
        train_identity_sha256=models.digest([(data.scenarios[i],data.identifiers[i]) for i in train]),
        test_identity_sha256=models.digest([(data.scenarios[i],data.identifiers[i]) for i in test]),
        single_window_ms={'n':len(timings),'median':float(np.median(timings)), 'p95':float(np.percentile(timings,95)), 'samples':timings})
    rows = [dict(model=model, seed=seed, horizon=horizon, scenario=scenario, window_start_epoch=data.identifiers[i],
                 true_proxy_label=data.labels[i], predicted_label=p) for i,p in zip(test,predicted,strict=True)]
    record = dict(protocol_sha256=protocol_hash, model=model, seed=seed, horizon=horizon, scenario=scenario,
                  audit=audit, predictions=rows, predictions_digest=models.digest(rows), complete=True)
    record['record_digest'] = models.digest(record)
    return record


def check_fold(record, model, seed, horizon, scenario, data, classes, protocol_hash):
    if record.get('record_digest') != models.digest({k:v for k,v in record.items() if k != 'record_digest'}):
        raise ValueError('Fold content digest mismatch')
    if any(record[k] != v for k,v in dict(model=model,seed=seed,horizon=horizon,scenario=scenario,protocol_sha256=protocol_hash,complete=True).items()):
        raise ValueError('Fold protocol/identity mismatch')
    rows = record['predictions']
    expected = [(s,t,y) for s,t,y in zip(data.scenarios,data.identifiers,data.labels) if s == scenario]
    if [(r['scenario'],r['window_start_epoch'],r['true_proxy_label']) for r in rows] != expected:
        raise ValueError('Fold target coverage mismatch')
    if any((r['model'],r['seed'],r['horizon']) != (model,seed,horizon) or r['predicted_label'] not in classes for r in rows):
        raise ValueError('Fold prediction metadata mismatch')
    if models.digest(rows) != record['predictions_digest']:
        raise ValueError('Fold prediction digest mismatch')
    recomputed = reference.metrics([r['true_proxy_label'] for r in rows],[r['predicted_label'] for r in rows],classes)
    if record['audit']['metrics'] != recomputed:
        raise ValueError('Fold metrics mismatch')


def run():
    protocol = read_json(OUT/'protocol.json')
    data, arrays, _ = features()
    check_protocol(protocol,arrays)
    protocol_hash = reference.sha256(OUT/'protocol.json')
    prior = read_json(PRIOR/'metrics.json')
    references = reference_predictions(data)
    runs, all_rows = {}, []
    with threadpool_limits(limits=1):
        for model,seeds in CONFIG.items():
            for horizon in HORIZONS:
                for seed in seeds:
                    folds, rows = [], []
                    if horizon == 0:
                        old = prior['runs'][f'{model}/{seed}']
                        folds = old['folds']
                        rows = [dict(r,horizon=0) for r in references[model,seed].values()]
                    else:
                        for scenario in protocol['scenarios']:
                            path = OUT/'folds'/f'{model}_h{horizon}_s{seed}_{scenario}.json.gz'
                            if path.exists():
                                record = read_json(path)
                                check_fold(record,model,seed,horizon,scenario,data,protocol['classes'],protocol_hash)
                                print(f'Reused {path.name}', flush=True)
                            else:
                                record = fold_record(model,seed,horizon,scenario,data,arrays[horizon],protocol['classes'],protocol_hash)
                                atomic_json(path,record,compressed=True)
                                print(f'{model} H={horizon} seed={seed} {scenario}: F1={record["audit"]["metrics"]["macro_f1_present_classes"]:.6f} fit={record["audit"]["training_seconds"]:.2f}s',flush=True)
                            folds.append(record['audit'])
                            rows.extend(record['predictions'])
                    pooled = reference.metrics([r['true_proxy_label'] for r in rows],[r['predicted_label'] for r in rows],protocol['classes'])
                    runs[f'{model}/{horizon}/{seed}'] = dict(model=model,horizon=horizon,seed=seed,folds=folds,pooled=pooled,
                        mean_scenario_macro_f1=float(np.mean([f['metrics']['macro_f1_present_classes'] for f in folds])),
                        training_seconds=sum(f['training_seconds'] for f in folds),
                        prediction_seconds=sum(f['prediction_seconds'] for f in folds), reference_reused=horizon==0)
                    all_rows.extend(rows)
    path = OUT/'predictions.jsonl.gz'
    temporary = path.with_suffix('.gz.partial')
    with temporary.open('wb') as target:
        with gzip.GzipFile(filename='',fileobj=target,mode='wb',mtime=0) as f:
            for row in all_rows:
                f.write((json.dumps(row,separators=(',',':'))+'\n').encode())
        target.flush()
        os.fsync(target.fileno())
    temporary.replace(path)
    atomic_json(OUT/'metrics.json', dict(complete=True, protocol_sha256=protocol_hash,
        predictions_sha256=reference.sha256(path), classes=protocol['classes'], runs=runs,
        new_folds=96, reused_reference_folds=32))

