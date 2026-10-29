"""Independent sklearn recomputation from saved per-window predictions."""
from collections import Counter, defaultdict
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from triage.model_comparison import load_windows, sha256
from triage.model_only import digest
from triage.ml_evaluation import scenario_split_indices


def check_metrics(rows, saved, classes):
    actual = [r['true_proxy_label'] for r in rows]
    pred = [r['predicted_label'] for r in rows]
    if not set(pred) <= set(classes):
        raise ValueError('Prediction outside class vocabulary')
    matrix = confusion_matrix(actual, pred, labels=classes)
    p, r, f, support = precision_recall_fscore_support(actual,pred,labels=classes,zero_division=0)
    assert saved['confusion_matrix'] == matrix.tolist()
    assert saved['n'] == len(rows)
    assert saved['correct'] == int(np.trace(matrix))
    assert saved['accuracy'] == np.trace(matrix)/len(rows)
    assert saved['macro_f1_present_classes'] == round(float(f[support>0].mean()),6)
    for i, label in enumerate(classes):
        item = saved['per_class'][label]
        assert item['support'] == support[i]
        assert item['predicted'] == int(matrix[:,i].sum())
        for key, values in [('precision',p),('recall',r),('f1',f)]:
            assert item[key] == (round(float(values[i]),6) if support[i] else None)


def load_prediction_rows(path, expected_runs, expected):
    rows = defaultdict(dict)
    for line in path.open():
        row = json.loads(line)
        key = f'{row["model"]}/{row["seed"]}'
        identity = row['scenario'], row['window_start_epoch']
        if key not in expected_runs or identity in rows[key] or identity not in expected:
            raise ValueError('Unknown/duplicate prediction identity or run')
        if row['true_proxy_label'] != expected[identity]:
            raise ValueError('Target label differs from input')
        rows[key][identity] = row
    if set(rows) != expected_runs or any(set(v) != set(expected) for v in rows.values()):
        raise ValueError('Incomplete model/seed/window coverage')
    return rows


def validate(out, windows):
    data = load_windows(windows)
    report = json.loads((out/'metrics.json').read_text())
    protocol = json.loads((out/'protocol.json').read_text())
    assert report['complete']
    assert report['protocol_sha256'] == sha256(out/'protocol.json')
    assert report['windows_sha256'] == protocol['windows_sha256'] == sha256(windows)
    assert report['predictions_sha256'] == sha256(out/'predictions.jsonl')
    for path, expected_hash in protocol['code_sha256'].items():
        assert sha256(Path(path)) == expected_hash
    expected = {(s,t):y for s,t,y in zip(data.scenarios,data.identifiers,data.labels,strict=True)}
    expected_runs = {f'{name}/{seed}' for name,c in protocol['models'].items() for seed in c['seeds']}
    assert set(report['runs']) == expected_runs
    rows = load_prediction_rows(out/'predictions.jsonl', expected_runs, expected)
    classes = report['classes']
    assert classes == sorted(set(data.labels))
    for key, run in report['runs'].items():
        assert set(rows[key]) == set(expected)
        check_metrics(list(rows[key].values()),run['pooled'],classes)
        assert len(run['folds']) == 8
        assert sorted(f['held_out_scenario'] for f in run['folds']) == protocol['scenarios']
        for fold in run['folds']:
            scenario = fold['held_out_scenario']
            train,test = scenario_split_indices(data.scenarios,scenario)
            assert fold['training_scenarios'] == sorted(set(data.scenarios)-{scenario})
            assert fold['train_windows'] == len(train) and fold['test_windows'] == len(test)
            assert fold['train_identity_sha256'] == digest([(data.scenarios[i],data.identifiers[i]) for i in train])
            assert fold['test_identity_sha256'] == digest([(data.scenarios[i],data.identifiers[i]) for i in test])
            counts = Counter(data.labels[i] for i in train)
            assert fold['train_class_support'] == counts
            assert fold['test_class_support'] == Counter(data.labels[i] for i in test)
            if run['model'] != 'alert_count_rule':
                assert fold['class_weights'] == {c: len(train)/(len(counts)*n) for c,n in counts.items()}
            if 'scaler' in fold:
                assert fold['scaler']['n_samples_seen'] == len(train)
                np.testing.assert_allclose(fold['scaler']['mean'],np.log1p(data.x[train]).mean(axis=0),rtol=1e-12,atol=1e-12)
                scale = np.log1p(data.x[train]).std(axis=0)
                scale[scale == 0] = 1
                np.testing.assert_allclose(fold['scaler']['scale'],scale,rtol=1e-10,atol=1e-10)
            if run['model'] == 'mlp':
                assert fold['epochs'] == protocol['mlp_exact_epochs']
            check_metrics([v for (s,t),v in rows[key].items() if s == scenario],fold['metrics'],classes)
        assert run['mean_scenario_macro_f1'] == np.mean([f['metrics']['macro_f1_present_classes'] for f in run['folds']])
    old = defaultdict(dict)
    for line in Path('outputs/model_comparison/predictions.jsonl').open():
        row=json.loads(line)
        old[row['model']][row['scenario'],row['window_start_epoch']] = row['predicted_label']
    history = {name: {'changed_predictions': sum(rows[name+'/0'][k]['predicted_label'] != p for k,p in values.items()),
                       'total': len(values)} for name,values in old.items()}
    by_vector = defaultdict(Counter)
    within = defaultdict(Counter)
    for s,x,y in zip(data.scenarios,data.x,data.labels,strict=True):
        by_vector[tuple(x)][y] += 1
        within[s,tuple(x)][y] += 1
    mixed = [c for c in by_vector.values() if len(c)>1]
    collisions = {'unique_vectors':len(by_vector),'mixed_label_vectors':len(mixed),
        'windows_in_mixed_vectors':sum(sum(c.values()) for c in mixed),
        'mixed_window_class_support':dict(sum(mixed,Counter())),
        'within_scenario_mixed_vectors':sum(len(c)>1 for c in within.values()),
        'within_scenario_conflicting_windows':sum(sum(c.values()) for c in within.values() if len(c)>1),
        'largest_conflicting_vectors':[{'features':[int(v) for v in vector],
            'label_counts':dict(counts),'windows':sum(counts.values())}
            for vector,counts in sorted(((v,c) for v,c in by_vector.items() if len(c)>1),
                key=lambda pair:(-sum(pair[1].values()),pair[0]))[:10]],
        'scope':'Descriptive full-population collisions, not a generalization ceiling: each held-out fold has a different fitted mapping.'}
    result = {'passed':True,'prediction_rows':sum(len(r) for r in rows.values()),'runs':len(rows),
        'checks':['input, prediction, protocol and fitting-code hashes','all model/seed/fold identities','unknown exclusion','training weights and scalers',
                  'all pooled/fold confusion matrices and P/R/F1/support','mean scenario macro F1','fixed MLP epochs'],
        'historical_seed0_comparison':history,'collisions':collisions,
        'metrics_sha256':sha256(out/'metrics.json'),'predictions_sha256':sha256(out/'predictions.jsonl')}
    if report.get('resumed_execution'):
        recovery = json.loads((out/'recovery.json').read_text())
        assert recovery['source_progress_sha256'] == sha256(out/'progress.json')
        assert recovery['source_partial_sha256'] == sha256(out/'predictions.jsonl.partial')
        assert recovery['recovery_script_sha256'] == sha256(Path('scripts/resume_model_only.py'))
        assert recovery['final_predictions_sha256'] == report['predictions_sha256']
        previous = json.loads((out/'progress.json').read_text())
        assert all(report['runs'][key] == record for key,record in previous['runs'].items())
        retained = orphans = changed_orphans = 0
        for line in (out/'predictions.jsonl.partial').open():
            row = json.loads(line)
            key = f'{row["model"]}/{row["seed"]}'
            final = rows[key][row['scenario'],row['window_start_epoch']]
            if key in previous['runs']:
                assert row == final
                retained += 1
            else:
                orphans += 1
                changed_orphans += row != final
        assert retained == recovery['retained_prediction_rows']
        assert orphans == recovery['uncheckpointed_prediction_rows']
        result['recovery_validation'] = {'reused_runs_and_rows_unchanged': True,
            'retained_rows': retained, 'refitted_orphan_rows': orphans,
            'changed_refitted_orphan_predictions': changed_orphans,
            'recovery_sha256': sha256(out/'recovery.json')}
    (out/'validation.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    return result


if __name__ == '__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output-dir',type=Path,default=Path('outputs/model_only'))
    p.add_argument('--windows',type=Path,default=Path('data/processed/windows_1s.jsonl'))
    a=p.parse_args()
    validate(a.output_dir,a.windows)
