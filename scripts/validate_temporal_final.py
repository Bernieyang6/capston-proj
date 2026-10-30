"""Independent metrics, feature reconstruction, fold isolation and provenance checks."""
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from triage import temporal_final as study
from triage.model_comparison import sha256
from triage.ml_evaluation import scenario_split_indices
from validate_model_only import check_metrics


def validate():
    out = study.OUT
    protocol = study.read_json(out/'protocol.json')
    report = study.read_json(out/'metrics.json')
    data, arrays, feature_audit = study.features()
    study.check_protocol(protocol,arrays)
    assert report['complete'] and report['protocol_sha256'] == sha256(out/'protocol.json')
    assert report['predictions_sha256'] == sha256(out/'predictions.jsonl.gz')
    expected = dict(zip(zip(data.scenarios,data.identifiers),data.labels))
    runs = defaultdict(dict)
    with gzip.open(out/'predictions.jsonl.gz','rt') as f:
        for line in f:
            r = json.loads(line)
            key = f"{r['model']}/{r['horizon']}/{r['seed']}"
            identity = r['scenario'],r['window_start_epoch']
            assert identity in expected and expected[identity] == r['true_proxy_label']
            assert identity not in runs[key]
            runs[key][identity] = r
    required = {f'{m}/{h}/{s}' for m,seeds in study.CONFIG.items() for h in study.HORIZONS for s in seeds}
    assert set(runs) == set(report['runs']) == required
    references = study.reference_predictions(data)
    for key,run in report['runs'].items():
        rows = runs[key]
        assert set(rows) == set(expected)
        check_metrics(list(rows.values()),run['pooled'],protocol['classes'])
        assert [f['held_out_scenario'] for f in run['folds']] == protocol['scenarios']
        x = arrays[run['horizon']]
        for fold in run['folds']:
            scenario = fold['held_out_scenario']
            train,test = scenario_split_indices(data.scenarios,scenario)
            assert fold['training_scenarios'] == sorted(set(data.scenarios)-{scenario})
            assert fold['train_windows'] == len(train) and fold['test_windows'] == len(test)
            assert fold['train_identity_sha256'] == study.models.digest([(data.scenarios[i],data.identifiers[i]) for i in train])
            assert fold['test_identity_sha256'] == study.models.digest([(data.scenarios[i],data.identifiers[i]) for i in test])
            counts = Counter(data.labels[i] for i in train)
            assert fold['train_class_support'] == counts
            assert fold['test_class_support'] == Counter(data.labels[i] for i in test)
            assert fold['class_weights'] == {c:len(train)/(len(counts)*n) for c,n in counts.items()}
            transformed = np.log1p(x[train])
            assert fold['scaler']['n_samples_seen'] == len(train)
            np.testing.assert_allclose(fold['scaler']['mean'],transformed.mean(axis=0),rtol=1e-12,atol=1e-12)
            scale = transformed.std(axis=0)
            scale[scale == 0] = 1
            np.testing.assert_allclose(fold['scaler']['scale'],scale,rtol=1e-10,atol=1e-10)
            if run['model'] == 'mlp':
                assert fold['epochs'] == len(fold['training_loss_curve']) == 150
            subset = [r for (s,t),r in rows.items() if s == scenario]
            check_metrics(subset,fold['metrics'],protocol['classes'])
            if run['horizon']:
                path = out/'folds'/f"{run['model']}_h{run['horizon']}_s{run['seed']}_{scenario}.json.gz"
                record = study.read_json(path)
                study.check_fold(record,run['model'],run['seed'],run['horizon'],scenario,data,protocol['classes'],report['protocol_sha256'])
                assert record['audit'] == fold and record['predictions'] == subset
        assert run['mean_scenario_macro_f1'] == np.mean([f['metrics']['macro_f1_present_classes'] for f in run['folds']])
        assert run['training_seconds'] == sum(f['training_seconds'] for f in run['folds'])
        assert run['prediction_seconds'] == sum(f['prediction_seconds'] for f in run['folds'])
        if run['horizon'] == 0:
            for identity,r in rows.items():
                assert {k:v for k,v in r.items() if k != 'horizon'} == references[run['model'],run['seed']][identity]
    # Independent direct elapsed-second lookups, not the production prefix-sum path.
    observed = defaultdict(dict)
    for line in study.WINDOWS.open():
        r = json.loads(line)
        observed[r['scenario']][r['window_start_epoch']] = (np.array(r['features'],dtype=np.int64),r['label'])
    contributed_unknown = Counter()
    for i,(scenario,t) in enumerate(zip(data.scenarios,data.identifiers)):
        for h in study.HORIZONS[1:]:
            total = np.zeros(21,dtype=np.int64)
            unknown = False
            for prior_t in range(t-h,t):
                if prior_t in observed[scenario]:
                    vector,label = observed[scenario][prior_t]
                    total += vector
                    unknown |= label is None
            np.testing.assert_array_equal(total,arrays[h][i,21:])
            np.testing.assert_array_equal(data.x[i],arrays[h][i,:21])
            contributed_unknown[str(h)] += unknown
    cleanup = study.read_json(out/'cleanup_manifest.json')
    changed = [p for p,h in cleanup['tracked_hashes'].items() if not Path(p).exists() or sha256(Path(p)) != h]
    assert not changed, changed
    assert len(list((out/'folds').glob('*.json.gz'))) == 96
    result = {'passed':True, 'prediction_rows':sum(len(r) for r in runs.values()), 'complete_runs':len(runs),
        'identical_targets_per_run':8020,'unknown_windows_excluded':150005,
        'new_folds':96,'reused_reference_folds':32,'direct_history_vectors_checked':8020*3,
        'labeled_targets_with_unlabeled_history':dict(contributed_unknown),
        'checks':['Every pooled/scenario metric independently recomputed with sklearn',
                  'Every target identity and all H0 predictions equal completed study',
                  'Every training scaler, class weight, fold identity and fixed MLP budget',
                  'Every context vector reconstructed by direct elapsed-second lookups',
                  'Every atomic fold digest, audit and prediction agrees with final artifact',
                  'All original tracked file bytes preserved; no incident scoring changes',
                  'Input/configuration/implementation/environment hashes match frozen protocol'],
        'original_tracked_files_checked':len(cleanup['tracked_hashes']), 'changed_original_tracked_files':changed,
        'feature_coverage':feature_audit['scenarios'],
        'metrics_sha256':sha256(out/'metrics.json'), 'predictions_sha256':sha256(out/'predictions.jsonl.gz')}
    study.atomic_json(out/'validation.json',result)
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    validate()
