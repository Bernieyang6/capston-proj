"""Bounded model-family experiment on the original 21 completed-second counts.

No context, representation search, test-fold tuning, or incident scoring.
"""
from collections import Counter
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import subprocess
import time
import warnings

import numpy as np
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_limits, threadpool_info

from . import model_comparison as reference
from .ml_evaluation import scenario_split_indices
from .ml_features import FEATURE_NAMES

SEEDS = (0, 1, 2)
MODELS = (*reference.MODEL_NAMES, 'catboost', 'lightgbm', 'rbf_svm', 'mlp')
STOCHASTIC = {'random_forest', 'hist_gradient_boosting', 'catboost', 'lightgbm', 'mlp'}
SCALED = {'logistic_regression', 'rbf_svm', 'mlp'}
EPOCHS = 150
RATIONALE = {
    'logistic_regression': 'Historical linear boundary on log-scaled counts.',
    'alert_count_rule': 'Historical training-majority branches at alert count 10; no balancing.',
    'random_forest': 'Bagged nonlinear trees and count interactions; retain historical capacity.',
    'hist_gradient_boosting': 'Historical sequential residual fitting with histogram splits.',
    'catboost': 'Regularized symmetric trees with ordered boosting; numeric counts only, no categorical encoding or temporal sequence.',
    'lightgbm': 'Leaf-wise histogram boosting with bounded leaves and stochastic row/column sampling; standard GBDT, not GOSS.',
    'rbf_svm': 'Smooth nonlinear kernel boundaries with balanced training penalties; no probability calibration.',
    'mlp': 'Small two-hidden-layer feed-forward network learns nonlinear count interactions; fixed epochs, no validation selection.',
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def make_model(name, seed):
    if name in reference.MODEL_NAMES and name != 'alert_count_rule':
        return reference.make_model(name).set_params(random_state=seed)
    if name == 'catboost':
        from catboost import CatBoostClassifier
        return CatBoostClassifier(iterations=200, depth=6, learning_rate=0.05,
            loss_function='MultiClass', l2_leaf_reg=3.0, boosting_type='Ordered',
            random_seed=seed, thread_count=1, verbose=False, allow_writing_files=False,
            use_best_model=False, bootstrap_type='Bayesian', bagging_temperature=1.0)
    if name == 'lightgbm':
        from lightgbm import LGBMClassifier
        return LGBMClassifier(n_estimators=200, learning_rate=0.05, num_leaves=15,
            max_depth=-1, min_child_samples=20, reg_lambda=1.0, colsample_bytree=0.8,
            subsample=0.8, subsample_freq=1, random_state=seed, n_jobs=1,
            deterministic=True, force_col_wise=True, verbosity=-1)
    if name == 'rbf_svm':
        return SVC(C=1.0, kernel='rbf', gamma='scale', class_weight='balanced',
                   probability=False, cache_size=512, max_iter=-1)
    if name == 'mlp':
        return MLPClassifier(hidden_layer_sizes=(64, 32), activation='relu', solver='adam',
            alpha=0.001, batch_size=256, learning_rate_init=0.001, max_iter=EPOCHS,
            early_stopping=False, shuffle=True, random_state=seed)
    raise ValueError(name)


def fit(name, seed, x, y):
    # Shared historical paths are deliberately reused without modification.
    if name in reference.MODEL_NAMES and (seed == 0 or name == 'alert_count_rule'):
        return reference.fit_fold(name, x, y)
    started = time.perf_counter()
    counts = Counter(y)
    if not counts:
        raise ValueError('Empty training fold')
    weights = {c: len(y)/(len(counts)*n) for c, n in sorted(counts.items())}
    audit = {'class_weights': weights, 'status': 'fitted'}
    scaler = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        if len(counts) == 1:
            estimator = next(iter(counts))
            audit['status'] = 'single_training_class_constant_fallback'
        else:
            estimator = make_model(name, seed)
            transformed = x
            if name in SCALED:
                scaler = StandardScaler().fit(np.log1p(x))
                transformed = scaler.transform(np.log1p(x))
                audit['scaler'] = {'mean': scaler.mean_.tolist(), 'scale': scaler.scale_.tolist(),
                                   'n_samples_seen': int(scaler.n_samples_seen_)}
            sample_weight = compute_sample_weight('balanced', y)
            if name == 'mlp':
                # Each partial_fit is exactly one epoch. No tolerance-based stop.
                for _ in range(EPOCHS):
                    estimator.partial_fit(transformed, y, classes=sorted(counts), sample_weight=sample_weight)
                audit['epochs'] = EPOCHS
                audit['training_loss_curve'] = [float(v) for v in estimator.loss_curve_]
            elif name in {'catboost', 'lightgbm', 'hist_gradient_boosting'}:
                estimator.fit(transformed, y, sample_weight=sample_weight)
            else:
                estimator.fit(transformed, y)
            if hasattr(estimator, 'n_iter_'):
                audit['iterations'] = int(np.max(estimator.n_iter_))
        audit['warnings'] = [{'category': w.category.__name__, 'message': str(w.message)} for w in caught]
    audit['training_seconds'] = time.perf_counter()-started
    return estimator, scaler, audit


def predict(name, estimator, scaler, x):
    if name in reference.MODEL_NAMES or isinstance(estimator, str):
        return reference.predict_fold(name, estimator, scaler, x)
    transformed = scaler.transform(np.log1p(x)) if scaler is not None else x
    # LightGBM's estimator prediction validates named training columns even for
    # ndarray fits; booster prediction avoids a spurious feature-name warning.
    if name == 'lightgbm':
        return estimator.classes_[np.argmax(estimator.booster_.predict(transformed, num_threads=1), axis=1)].tolist()
    if name == 'catboost':
        return np.asarray(estimator.predict(transformed, thread_count=1)).reshape(-1).tolist()
    return np.asarray(estimator.predict(transformed)).reshape(-1).tolist()


def protocol(windows, audit_path):
    data = reference.load_windows(windows)
    if len(set(data.scenarios)) != 8:
        raise ValueError('This study requires all eight scenarios')
    audit = json.loads(audit_path.read_text())
    if not audit['passed'] or audit['rebuilt_sha256'] != reference.sha256(windows):
        raise ValueError('Input audit does not certify these windows')
    configs = {}
    for name in MODELS:
        configs[name] = {'seeds': list(SEEDS) if name in STOCHASTIC else [0],
            'parameters': make_model(name, 0).get_params() if name != 'alert_count_rule' else {'threshold': 10},
            'preprocessing': 'log1p then training-only StandardScaler' if name in SCALED else 'raw counts',
            'imbalance': ('none; training-only majority in each branch' if name == 'alert_count_rule' else
                          'training-only n/(k*count); class_weight=balanced' if name in {'logistic_regression','random_forest','rbf_svm'} else
                          'training-only n/(k*count); sample_weight, no resampling'),
            'rationale': RATIONALE[name]}
    return {'schema_version': 1, 'research_question': 'Does model choice improve cross-scenario phase classification with fixed one-second inputs and targets?',
        'target': 'Completed nonempty [t,t+1); only current alerts; full phase-interval containment; unlabeled unknown and excluded.',
        'feature_names': list(FEATURE_NAMES), 'windows_sha256': reference.sha256(windows),
        'input_audit_sha256': reference.sha256(audit_path), 'window_population': data.population,
        'scenarios': sorted(set(data.scenarios)), 'classes': sorted(set(data.labels)),
        'models': configs, 'mlp_exact_epochs': EPOCHS,
        'evaluation': 'Eight leave-one-scenario-out folds; all sources together; sequential fits, one thread; no tuning, calibration, threshold selection or validation-based stopping.',
        'metric_convention': 'Mean unrounded F1 over positive true support, round to six decimals. Absent class P/R/F1=null; retain predictions in full confusion matrix.',
        'seed_summary': 'Arithmetic mean, sample SD and min/max across complete seeded runs; never choose best seed. Deterministic references one run. Seed 0 examples fixed in advance.',
        'examples': 'For each model/true phase/correction-regression-shared failure vs LR, first two identities in scenario then epoch order; report full available counts.',
        'latency': 'Preloaded model and prebuilt 1x21 ndarray; transform+predict only; one warmup, first 32 evenly spaced held-out windows, 3 repetitions each. Excludes interval wait, parsing, feature creation, I/O, model load and scoring.',
        'development_only': True,
        'environment': {'python': platform.python_version(), 'platform': platform.platform(),
                        'packages': dict(sorted((d.metadata['Name'], d.version) for d in importlib.metadata.distributions())),
                        'threadpools': threadpool_info()},
        'code_sha256': {str(p): reference.sha256(p) for p in [Path(__file__), Path(reference.__file__),
            Path('src/triage/ml_evaluation.py'), Path('src/triage/ml_features.py'), Path('scripts/compare_model_only.py')]},
        'git_head': subprocess.check_output(['git','rev-parse','HEAD'], text=True).strip()}


def run(windows, out):
    frozen = json.loads((out/'protocol.json').read_text())
    current = json.loads(json.dumps(protocol(windows, out/'input_audit.json')))
    # Threadpool introspection is runtime state; versions/config/data/code are immutable.
    for p in (frozen, current):
        p['environment'].pop('threadpools', None)
    if frozen != current:
        raise ValueError('Saved prefit protocol differs from current inputs/configuration/environment/code')
    data = reference.load_windows(windows)
    classes = frozen['classes']
    result = {'protocol_sha256': reference.sha256(out/'protocol.json'), 'classes': classes,
              'windows_sha256': frozen['windows_sha256'], 'runs': {}, 'complete': False}
    started = time.perf_counter()
    with threadpool_limits(limits=1), (out/'predictions.jsonl.partial').open('x') as predictions:
        for name, config in frozen['models'].items():
            for seed in config['seeds']:
                folds, actual_all, predicted_all = [], [], []
                for scenario in frozen['scenarios']:
                    train, test = scenario_split_indices(data.scenarios, scenario)
                    y_train = [data.labels[i] for i in train]
                    y_test = [data.labels[i] for i in test]
                    x_train, x_test = data.x[train], data.x[test]
                    estimator, scaler, audit = fit(name, seed, x_train, y_train)
                    begin = time.perf_counter()
                    predicted = predict(name, estimator, scaler, x_test)
                    audit['prediction_seconds'] = time.perf_counter()-begin
                    audit['metrics'] = reference.metrics(y_test, predicted, classes)
                    audit['training_metrics'] = reference.metrics(y_train, predict(name, estimator, scaler, x_train), classes)
                    timings = []
                    indices = np.linspace(0, len(test)-1, min(32,len(test)), dtype=int)
                    predict(name, estimator, scaler, x_test[:1])
                    for _ in range(3):
                        for i in indices:
                            row = x_test[i:i+1]
                            begin = time.perf_counter_ns()
                            predict(name, estimator, scaler, row)
                            timings.append((time.perf_counter_ns()-begin)/1e6)
                    audit['single_window_ms'] = {'n': len(timings), 'median': float(np.median(timings)),
                                                'p95': float(np.percentile(timings,95)), 'samples': timings}
                    audit.update(held_out_scenario=scenario, training_scenarios=sorted(set(data.scenarios)-{scenario}),
                        train_windows=len(train), test_windows=len(test), train_class_support=dict(Counter(y_train)),
                        test_class_support=dict(Counter(y_test)),
                        train_identity_sha256=digest([(data.scenarios[i], data.identifiers[i]) for i in train]),
                        test_identity_sha256=digest([(scenario, data.identifiers[i]) for i in test]))
                    for i, prediction in zip(test, predicted, strict=True):
                        predictions.write(json.dumps({'model': name,'seed': seed,'scenario': scenario,
                            'window_start_epoch': data.identifiers[i], 'true_proxy_label': data.labels[i],
                            'predicted_label': prediction}, separators=(',',':'))+'\n')
                    predictions.flush()
                    actual_all.extend(y_test)
                    predicted_all.extend(predicted)
                    folds.append(audit)
                    print(f'{name} seed={seed} {scenario}: F1={audit["metrics"]["macro_f1_present_classes"]:.6f} fit={audit["training_seconds"]:.2f}s', flush=True)
                key = f'{name}/{seed}'
                result['runs'][key] = {'model': name, 'seed': seed, 'folds': folds,
                    'pooled': reference.metrics(actual_all,predicted_all,classes),
                    'mean_scenario_macro_f1': float(np.mean([f['metrics']['macro_f1_present_classes'] for f in folds])),
                    'mean_training_macro_f1': float(np.mean([f['training_metrics']['macro_f1_present_classes'] for f in folds])),
                    'training_seconds': sum(f['training_seconds'] for f in folds),
                    'prediction_seconds': sum(f['prediction_seconds'] for f in folds)}
                (out/'progress.json').write_text(json.dumps(result,indent=2)+'\n')
    (out/'predictions.jsonl.partial').rename(out/'predictions.jsonl')
    result.update(complete=True, total_wall_seconds=time.perf_counter()-started,
                  predictions_sha256=reference.sha256(out/'predictions.jsonl'))
    (out/'metrics.json').write_text(json.dumps(result,indent=2)+'\n')
    return result
