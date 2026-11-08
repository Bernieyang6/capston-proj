"""One fixed detector-count addition to the original current-second MLP.

The historical configuration and fitter are imported unchanged. Each fold fits
its vocabulary and scaler on labeled training scenarios only. No tuning.
"""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import importlib.metadata
import json
from pathlib import Path
import platform

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from triage import model_only
from triage.ml_features import FEATURE_NAMES
from triage.ml_evaluation import scenario_split_indices
from triage.model_comparison import load_windows, sha256
from triage.rich_features import DetectorVocabulary
from audit_mlp_conflicts import OUT, OBS, load_observations, write_json


def metrics(y, pred, classes):
    p,r,f,s = precision_recall_fscore_support(y,pred,labels=classes,zero_division=0)
    cm = confusion_matrix(y,pred,labels=classes)
    return dict(n=len(y), correct=int(np.trace(cm)), macro_f1=float(f[s>0].mean()),
        confusion_matrix=cm.tolist(), per_phase={c:dict(precision=float(p[i]) if s[i] else None,
        recall=float(r[i]) if s[i] else None,f1=float(f[i]) if s[i] else None,support=int(s[i]),
        predicted=int(cm[:,i].sum())) for i,c in enumerate(classes)})


def conflicts(keys, labels, scenarios):
    """A target conflicts iff its EXACT vector has >1 true phase in scope."""
    def one(indices):
        groups=defaultdict(list)
        for i in indices:
            groups[keys[i]].append(i)
        mixed=[v for v in groups.values() if len({labels[i] for i in v})>1]
        support=Counter(labels[i] for v in mixed for i in v)
        return dict(targets=sum(support.values()),mixed_vectors=len(mixed),unique_vectors=len(groups),
                    by_phase={p:support[p] for p in sorted(set(labels))})
    overall=one(range(len(keys)))
    within={s:one([i for i,v in enumerate(scenarios) if s==v]) for s in sorted(set(scenarios))}
    overall['within_scenario_targets']=sum(v['targets'] for v in within.values())
    overall['within_scenarios']=within
    return overall


def baselines(data):
    saved=json.loads(Path('results/model_only/metrics.json').read_text())
    classes=sorted(set(data.labels))
    indices={k:i for i,k in enumerate(zip(data.scenarios,data.identifiers))}
    predictions={seed:np.full(len(indices),'',dtype=object) for seed in (0,1,2)}
    for line in gzip.open('results/model_only/predictions.jsonl.gz','rt'):
        r=json.loads(line)
        if r['model']!='mlp':
            continue
        i=indices[(r['scenario'],r['window_start_epoch'])]
        assert r['true_proxy_label']==data.labels[i]
        assert predictions[r['seed']][i]==''
        predictions[r['seed']][i]=r['predicted_label']
    for seed,pred in predictions.items():
        assert all(pred!='')
        run=saved['runs'][f'mlp/{seed}']
        m=metrics(data.labels,pred,classes)
        assert m['confusion_matrix']==run['pooled']['confusion_matrix']
        assert abs(m['macro_f1']-run['pooled']['macro_f1_present_classes'])<5.01e-7
        for fold in run['folds']:
            train,test=scenario_split_indices(data.scenarios,fold['held_out_scenario'])
            assert fold['training_scenarios']==sorted(set(data.scenarios)-{fold['held_out_scenario']})
            assert fold['epochs']==150 and len(fold['training_loss_curve'])==150
            assert fold['test_identity_sha256']==model_only.digest([(data.scenarios[i],data.identifiers[i]) for i in test])
            assert fold['train_identity_sha256']==model_only.digest([(data.scenarios[i],data.identifiers[i]) for i in train])
            scaler=StandardScaler().fit(np.log1p(data.x[train]))
            np.testing.assert_array_equal(scaler.mean_,fold['scaler']['mean'])
            np.testing.assert_array_equal(scaler.scale_,fold['scaler']['scale'])
            counts=Counter(data.labels[i] for i in train)
            assert fold['class_weights']=={k:len(train)/(len(counts)*v) for k,v in counts.items()}
            assert metrics([data.labels[i] for i in test],pred[test],classes)['confusion_matrix']==fold['metrics']['confusion_matrix']
    return predictions


def csv_write(path, rows):
    with path.open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)


def run(out):
    assert json.loads((out/'audit_validation.json').read_text())['passed']
    provenance=json.loads((out/'provenance.json').read_text())
    for path,expected in provenance['verified_files'].items():
        assert sha256(Path(path))==expected,path
    data=load_windows(Path('data/processed/windows_1s.jsonl'))
    rows=load_observations(data)
    classes=sorted(set(data.labels)); scenarios=sorted(set(data.scenarios))
    baseline=baselines(data)
    saved_protocol=json.loads(Path('results/model_only/protocol.json').read_text())
    params=json.loads(json.dumps(model_only.make_model('mlp',0).get_params()))
    assert params==saved_protocol['models']['mlp']['parameters']
    assert model_only.EPOCHS==150
    config=dict(question='Do structured current-second detector counts improve the unchanged MLP on the same LOSO development targets?',
        candidate='Original 21 counts + source-qualified Wazuh rule ID and wrapped Suricata gid/signature/revision; AMiner detector class counts.',
        rationale='Raw audit shows distinct signatures inside some identical broad vectors, while the large Dovecot vector remains indistinguishable by detector. Test a bounded addition, without assuming a large gain.',
        variants=['original','original_plus_detector'],candidate_families=1,seeds=[0,1,2],history_seconds=0,
        parameters=params,epochs=150,weighting='training-only balanced sample weights n/(k*n_class)',
        preprocessing='log1p, training-only StandardScaler; no imputation needed for nonnegative counts',
        vocabulary=dict(max_features=128,min_training_windows=2,fit_scope='Labeled training scenarios only',
                        ordering='Frequency descending, lexical tie-break; selected names lexical; six fixed missing/unknown columns'),
        prohibited='No labels, scenario identifiers, absolute timestamps, source filenames, literal entities, component numbers or free text as predictors.',
        evaluation='Same 8020 targets, unchanged labels and eight leave-one-scenario-out folds. No tuning/early stopping; exploratory repeatedly examined development data.',
        metric='Pooled macro F1 over positive true support, unrounded; seed arithmetic mean and sample SD (ddof=1). Scenario metrics use supported classes; confusion matrices retain all classes.',
        python=platform.python_version(),packages={p:importlib.metadata.version(p) for p in ('numpy','scipy','scikit-learn','threadpoolctl')},
        source_sha256={str(p):sha256(p) for p in [Path(__file__),Path('scripts/audit_mlp_conflicts.py'),
            Path('src/triage/model_only.py'),Path('src/triage/rich_features.py'),OBS,
            Path('data/processed/windows_1s.jsonl'),out/'audit_examples.json',out/'selection.json']})
    config_path=out/'config.json'
    if config_path.exists():
        assert json.loads(config_path.read_text())==config,'Configuration changed; use a fresh output directory.'
    else:
        write_json(config_path,config)
    folds_dir=out/'folds';folds_dir.mkdir(exist_ok=True)
    enriched={seed:np.full(len(data.labels),'',dtype=object) for seed in (0,1,2)}
    vocab_audits=[]
    with threadpool_limits(limits=1):
        for scenario in scenarios:
            train,test=scenario_split_indices(data.scenarios,scenario)
            vocab=DetectorVocabulary(max_features=128,min_windows=2).fit([rows[i] for i in train])
            d_train,train_unknown=vocab.transform([rows[i] for i in train])
            d_test,test_unknown=vocab.transform([rows[i] for i in test])
            x_train=np.column_stack((data.x[train],d_train))
            x_test=np.column_stack((data.x[test],d_test))
            np.testing.assert_array_equal(x_train[:,:21],data.x[train])
            np.testing.assert_array_equal(d_train.sum(axis=1),data.x[train,0])
            np.testing.assert_array_equal(d_test.sum(axis=1),data.x[test,0])
            all_d,_=vocab.transform(rows) # transformation only, for collision diagnostics
            folded_keys=[tuple(x) for x in np.column_stack((data.x,all_d))]
            fold_audit=dict(held_out=scenario,training_scenarios=[s for s in scenarios if s!=scenario],
                feature_names=list(FEATURE_NAMES)+vocab.names,document_frequency=vocab.document_frequency,
                train_unknown=train_unknown,test_unknown=test_unknown,
                train_indices=train.tolist(),test_indices=test.tolist(),
                encoded_conflicts=conflicts(folded_keys,data.labels,data.scenarios))
            vocab_audits.append(fold_audit)
            np.savez_compressed(folds_dir/f'{scenario}_features.npz',train_indices=train,test_indices=test,
                                x_train=x_train,x_test=x_test,feature_names=np.asarray(fold_audit['feature_names']))
            for seed in (0,1,2):
                path=folds_dir/f'seed{seed}_{scenario}.json'
                if path.exists():
                    result=json.loads(path.read_text())
                    assert result['config_sha256']==sha256(config_path)
                    assert result['test_indices']==test.tolist()
                else:
                    estimator,scaler,fit_audit=model_only.fit('mlp',seed,x_train,[data.labels[i] for i in train])
                    pred=model_only.predict('mlp',estimator,scaler,x_test)
                    old_scaler=StandardScaler().fit(np.log1p(data.x[train]))
                    np.testing.assert_allclose(scaler.mean_[:21],old_scaler.mean_,rtol=0,atol=1e-12)
                    np.testing.assert_allclose(scaler.scale_[:21],old_scaler.scale_,rtol=0,atol=1e-12)
                    assert fit_audit['epochs']==150 and len(fit_audit['training_loss_curve'])==150
                    result=dict(config_sha256=sha256(config_path),scenario=scenario,seed=seed,
                        train_indices=train.tolist(),test_indices=test.tolist(),predictions=pred,fit=fit_audit)
                    write_json(path,result)
                enriched[seed][test]=result['predictions']
                print(f'Enriched seed={seed} {scenario}: F1={metrics([data.labels[i] for i in test],result["predictions"],classes)["macro_f1"]:.6f}',flush=True)
    write_json(out/'fold_preprocessing.json',vocab_audits)
    original_keys=[tuple(x) for x in data.x]
    # Symbolic diagnostics are vocabulary-free exact equality, NOT a globally fitted model representation.
    enriched_keys=[(tuple(x),tuple(sorted(r.items()))) for x,r in zip(data.x,rows)]
    collisions=dict(original=conflicts(original_keys,data.labels,data.scenarios),
                    original_plus_symbolic_detector=conflicts(enriched_keys,data.labels,data.scenarios),
                    note='Symbolic detector identity counts do not fit a global vocabulary. Actual per-fold encoded counts are also saved in fold_preprocessing.json; do not pool different coordinate systems.')
    assert collisions['original']['targets']==2746 and collisions['original']['within_scenario_targets']==2461
    write_json(out/'conflicts.json',collisions)
    results={}; phase_rows=[]; scenario_rows=[]; paired_rows=[]; seed_rows=[]
    with gzip.open(out/'predictions.jsonl.gz','wt') as sink:
        for name,collection in [('original',baseline),('original_plus_detector',enriched)]:
            for seed,pred in collection.items():
                assert all(pred!='')
                m=metrics(data.labels,pred,classes)
                results[f'{name}/{seed}']=dict(pooled=m,scenarios={})
                seed_rows.append(dict(variant=name,seed=seed,macro_f1=m['macro_f1'],correct=m['correct'],n=m['n']))
                for phase,values in m['per_phase'].items():
                    phase_rows.append(dict(variant=name,seed=seed,phase=phase,**values))
                for s in scenarios:
                    ix=[i for i,v in enumerate(data.scenarios) if v==s]
                    fm=metrics([data.labels[i] for i in ix],pred[ix],classes)
                    results[f'{name}/{seed}']['scenarios'][s]=fm
                    scenario_rows.append(dict(variant=name,seed=seed,scenario=s,macro_f1=fm['macro_f1'],support=len(ix)))
                for i,p in enumerate(pred):
                    sink.write(json.dumps(dict(variant=name,seed=seed,scenario=data.scenarios[i],window_start_epoch=data.identifiers[i],
                                               true_proxy_label=data.labels[i],predicted_label=p),separators=(',',':'))+'\n')
        for seed in (0,1,2):
            for i,y in enumerate(data.labels):
                b,e=baseline[seed][i],enriched[seed][i]
                outcome=('both_correct' if b==y and e==y else 'correction' if e==y else 'new_error' if b==y else 'both_wrong')
                paired_rows.append(dict(seed=seed,scenario=data.scenarios[i],second=data.identifiers[i],phase=y,
                                        original=b,enriched=e,outcome=outcome))
    csv_write(out/'per_seed.csv',seed_rows);csv_write(out/'per_phase.csv',phase_rows)
    csv_write(out/'per_scenario.csv',scenario_rows);csv_write(out/'paired_targets.csv',paired_rows)
    paired_summary=[]
    for seed in (0,1,2):
        for field,values in [('overall',['all']),('phase',classes),('scenario',scenarios)]:
            for value in values:
                rs=[r for r in paired_rows if r['seed']==seed and (field=='overall' or r[field]==value)]
                counts=Counter(r['outcome'] for r in rs)
                paired_summary.append(dict(seed=seed,scope=field,value=value,n=len(rs),**{k:counts[k] for k in ['both_correct','both_wrong','correction','new_error']}))
    csv_write(out/'paired_summary.csv',paired_summary)
    summary={}
    for variant in ('original','original_plus_detector'):
        vals=[results[f'{variant}/{seed}']['pooled']['macro_f1'] for seed in (0,1,2)]
        summary[variant]=dict(seeds=vals,mean=float(np.mean(vals)),sample_sd=float(np.std(vals,ddof=1)))
    delta=[summary['original_plus_detector']['seeds'][s]-summary['original']['seeds'][s] for s in (0,1,2)]
    summary['paired_delta']=dict(seeds=delta,mean=float(np.mean(delta)),sample_sd=float(np.std(delta,ddof=1)))
    write_json(out/'metrics.json',dict(classes=classes,runs=results,summary=summary))
    print(json.dumps(summary,indent=2),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,default=OUT)
    run(parser.parse_args().out)
