"""Resume complete model/seed checkpoints without altering the frozen fitting code.

The historical runner checkpoints only at seed boundaries. Uncheckpointed
predictions cannot recover training/timing audits and must be refitted. Original
partial files remain untouched. This recovery itself exclusively creates output.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import time
import numpy as np
from threadpoolctl import threadpool_limits
from triage.model_only import protocol, fit, predict, digest
from triage import model_comparison as reference
from triage.ml_evaluation import scenario_split_indices
from validate_model_only import load_prediction_rows, check_metrics


def recover(out, data, frozen):
    if (out/'metrics.json').exists() or (out/'predictions.jsonl').exists():
        raise ValueError('Completed output already exists; do not refit')
    result = json.loads((out/'progress.json').read_text())
    if result['complete'] or result['protocol_sha256'] != reference.sha256(out/'protocol.json'):
        raise ValueError('Checkpoint protocol mismatch')
    if result['windows_sha256'] != frozen['windows_sha256'] or result['classes'] != frozen['classes']:
        raise ValueError('Checkpoint input/classes mismatch')
    expected_runs = [f'{name}/{seed}' for name,c in frozen['models'].items() for seed in c['seeds']]
    completed = list(result['runs'])
    if not completed or completed != expected_runs[:len(completed)]:
        raise ValueError('Checkpoint must be a complete prefix of configured runs')
    expected = {(s,t):y for s,t,y in zip(data.scenarios,data.identifiers,data.labels,strict=True)}
    retained, orphan = [], []
    seen = set()
    for line in (out/'predictions.jsonl.partial').open():
        row = json.loads(line)
        key = f"{row['model']}/{row['seed']}"
        identity = row['scenario'],row['window_start_epoch']
        if key not in expected_runs or identity not in expected or (key,identity) in seen:
            raise ValueError('Invalid/duplicate partial prediction identity')
        if row['true_proxy_label'] != expected[identity] or row['predicted_label'] not in frozen['classes']:
            raise ValueError('Invalid partial prediction label')
        seen.add((key,identity))
        (retained if key in completed else orphan).append(line)
    # Validate coverage and independently recompute all reusable test metrics.
    import tempfile
    with tempfile.TemporaryDirectory() as temporary:
        path=Path(temporary)/'retained.jsonl'
        path.write_text(''.join(retained))
        rows=load_prediction_rows(path,set(completed),expected)
    for key,record in result['runs'].items():
        if key != f"{record['model']}/{record['seed']}":
            raise ValueError('Checkpoint run identity mismatch')
        if [f['held_out_scenario'] for f in record['folds']] != frozen['scenarios']:
            raise ValueError('Incomplete checkpoint folds')
        check_metrics(list(rows[key].values()),record['pooled'],frozen['classes'])
        for fold in record['folds']:
            check_metrics([r for (s,t),r in rows[key].items() if s==fold['held_out_scenario']],fold['metrics'],frozen['classes'])
    receipt={'source_progress_sha256':reference.sha256(out/'progress.json'),
        'source_partial_sha256':reference.sha256(out/'predictions.jsonl.partial'),
        'recovery_script_sha256':reference.sha256(Path(__file__)),
        'reused_complete_runs':completed,'reused_folds':sum(len(r['folds']) for r in result['runs'].values()),
        'retained_prediction_rows':len(retained),'uncheckpointed_prediction_rows':len(orphan),
        'reason_for_refitting_orphans':'Original runner saved training and timing audits only after all eight scenarios of a seed; orphan rows alone cannot recover those audits.',
        'original_files_preserved':True,'frozen_fitting_code_unchanged':True,
        'timing_caveat':'Reused fits ran October 28; remaining MLP fits ran October 29 on the same recorded platform/environment. Host load differs. No uninterrupted total wall time is claimed.'}
    (out/'recovery_prefit.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f"Reusing {receipt['reused_folds']} audited fits; preserving {len(orphan)} uncheckpointed rows separately",flush=True)
    return result,retained,receipt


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
    result, retained, receipt = recover(out, data, frozen)
    started = time.perf_counter()
    with threadpool_limits(limits=1), (out/'predictions.resumed.jsonl.partial').open('x') as predictions:
        predictions.writelines(retained)
        predictions.flush()
        for name, config in frozen['models'].items():
            for seed in config['seeds']:
                if f'{name}/{seed}' in result['runs']:
                    continue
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
                (out/'resume_progress.json').write_text(json.dumps(result,indent=2)+'\n')
    (out/'predictions.resumed.jsonl.partial').rename(out/'predictions.jsonl')
    result.update(complete=True, resumed_execution=True, resume_wall_seconds=time.perf_counter()-started,
                  predictions_sha256=reference.sha256(out/'predictions.jsonl'))
    (out/'metrics.json').write_text(json.dumps(result,indent=2)+'\n')
    receipt['final_predictions_sha256'] = result['predictions_sha256']
    (out/'recovery.json').write_text(json.dumps(receipt, indent=2)+'\n')
    return result

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path,default=Path('outputs/model_only'))
    parser.add_argument('--windows',type=Path,default=Path('data/processed/windows_1s.jsonl'))
    args=parser.parse_args()
    run(args.windows,args.output_dir)
