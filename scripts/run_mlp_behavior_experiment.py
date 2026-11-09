"""Fixed H=10, 1-second-target, five-condition MLP experiment; no tuning."""
import argparse
from collections import Counter
import gzip
import importlib.metadata
import json
from pathlib import Path
import platform
import time
import numpy as np
from threadpoolctl import threadpool_limits
from triage import model_only
from triage.model_comparison import load_windows, sha256
from triage.ml_evaluation import scenario_split_indices
from triage.rich_features import DetectorVocabulary
from triage.temporal_final import atomic_json
from run_mlp_detector_experiment import metrics, conflicts, csv_write

OUT=Path('results/mlp_behavior_history10_experiment')
CONDITIONS={'baseline':[], 'plus_auth':['auth'], 'plus_network':['network'], 'plus_dynamics':['dynamics'], 'combined':['auth','network','dynamics']}


def load_inputs(out):
    data=load_windows(Path('data/processed/windows_1s.jsonl'))
    z=np.load(out/'features.npz',allow_pickle=False)
    assert z['scenario'].tolist()==data.scenarios and z['second'].tolist()==data.identifiers
    assert z['label'].tolist()==data.labels and len(data.labels)==8020
    np.testing.assert_array_equal(z['current'],data.x)
    tokens=[json.loads(x) for x in gzip.open(out/'target_detector_counts.jsonl.gz','rt')]
    assert [(r['scenario'],r['second']) for r in tokens]==list(zip(data.scenarios,data.identifiers))
    return data,z,tokens


def freeze(out):
    assert not (out/'config.json').exists()
    data,z,tokens=load_inputs(out)
    old=json.loads(Path('results/mlp_detector_experiment/config.json').read_text())
    params=json.loads(json.dumps(model_only.make_model('mlp',0).get_params()))
    assert params==old['parameters'] and model_only.EPOCHS==old['epochs']==150
    packages={p:importlib.metadata.version(p) for p in old['packages']}
    assert packages==old['packages']
    paths=['scripts/audit_mlp_behavior.py','scripts/run_mlp_behavior_experiment.py','src/triage/behavior_features.py','src/triage/behavior_evidence.py','src/triage/normalize.py','src/triage/deduplicate.py','src/triage/ml_features.py','scripts/build_mlp_behavior_features.py','src/triage/model_only.py','src/triage/rich_features.py','src/triage/temporal_features.py','data/processed/windows_1s.jsonl','data/raw/ait_ads/labels.csv',str(out/'FEATURE_DEFINITIONS.md'),str(out/'AVAILABILITY.md'),str(out/'features.npz'),str(out/'target_detector_counts.jsonl.gz'),str(out/'context_evidence.jsonl.gz')]
    config=dict(target_seconds=1,history_seconds=10,seeds=[0,1,2],conditions=CONDITIONS,epochs=150,parameters=params,python=platform.python_version(),packages=packages,classes=sorted(set(data.labels)),scenarios=sorted(set(data.scenarios)),targets=len(data.labels),vocabulary=dict(max_features=128,min_windows=2,fit_scope='One document per labeled training target: union of current and preceding 10s tokens; unknown-label history can supply observations. No held-out scenarios.'),preprocessing='Nonnegative fixed features: log1p then training-only StandardScaler. No learned imputation: missing counts/ratios/ages use zero with explicit availability/observed indicators.',source_sha256={p:sha256(Path(p)) for p in paths},example_selection='seed 0; first target in scenario/second order for every condition/phase/correction or new error; all stratum sizes saved',development_only=True)
    atomic_json(out/'config.json',config)
    print('Frozen five conditions, 120 fits, one thread per fit',flush=True)


def run(out):
    cfg=json.loads((out/'config.json').read_text())
    for p,h in cfg['source_sha256'].items(): assert sha256(Path(p))==h,p
    assert {p:importlib.metadata.version(p) for p in cfg['packages']}==cfg['packages']
    data,z,tokens=load_inputs(out);classes=cfg['classes'];scenarios=cfg['scenarios']
    vocab_rows=[dict(Counter(r['current'])+Counter(r['history'])) for r in tokens]
    prediction={(c,s):np.full(len(data.labels),'',dtype=object) for c in CONDITIONS for s in cfg['seeds']}
    audits=[]; collision={c:{} for c in CONDITIONS}; (out/'folds').mkdir(exist_ok=True)
    with threadpool_limits(limits=1):
        for scenario in scenarios:
            train,test=scenario_split_indices(data.scenarios,scenario)
            vocab=DetectorVocabulary(max_features=128,min_windows=2).fit([vocab_rows[i] for i in train])
            dc,ac=vocab.transform([r['current'] for r in tokens]);dh,ah=vocab.transform([r['history'] for r in tokens])
            np.testing.assert_array_equal(dc.sum(1),z['current'][:,0]);np.testing.assert_array_equal(dh.sum(1),z['history'][:,0])
            base=np.column_stack([z['current'],dc,z['history'],dh])
            names=['current_'+str(n) for n in z['original_names']]+['current_detector_'+n for n in vocab.names]+['history_'+str(n) for n in z['original_names']]+['history_detector_'+n for n in vocab.names]
            audit=dict(held_out=scenario,training_scenarios=[s for s in scenarios if s!=scenario],train_indices=train.tolist(),test_indices=test.tolist(),vocabulary=vocab.names,document_frequency=vocab.document_frequency,current_transform=ac,history_transform=ah)
            for subset,ix in [('train',train),('test',test)]:
                for scope in ('current','history'):
                    _,a=vocab.transform([tokens[i][scope] for i in ix]);audit[f'{subset}_{scope}']=a
            matrices={'train_indices':train,'test_indices':test}
            for condition,groups in CONDITIONS.items():
                x=np.column_stack([base]+[z[g] for g in groups]) if groups else base
                fn=names+[str(n) for g in groups for n in z[g+'_names']]
                assert x.shape[1]==len(fn) and np.all(np.isfinite(x)) and np.all(x>=0)
                assert len(fn)==len(set(fn))
                matrices[condition]=x;matrices[condition+'_names']=np.array(fn)
                collision[condition][scenario]=conflicts([tuple(row) for row in x],data.labels,data.scenarios)
                for seed in cfg['seeds']:
                    path=out/'folds'/f'{condition}_s{seed}_{scenario}.json.gz'
                    if path.exists():
                        with gzip.open(path,'rt') as f: result=json.load(f)
                        assert result['config_sha256']==sha256(out/'config.json')
                        assert result['test_indices']==test.tolist()
                    else:
                        estimator,scaler,fit=model_only.fit('mlp',seed,x[train],[data.labels[i] for i in train])
                        pred=model_only.predict('mlp',estimator,scaler,x[test])
                        nparams=sum(a.size for a in estimator.coefs_)+sum(a.size for a in estimator.intercepts_)
                        assert nparams==(x.shape[1]+1)*64+65*32+33*len(set(data.labels[i] for i in train))
                        result=dict(config_sha256=sha256(out/'config.json'),condition=condition,seed=seed,held_out=scenario,train_indices=train.tolist(),test_indices=test.tolist(),predictions=pred,fit=fit,input_dimensions=x.shape[1],parameters=nparams)
                        atomic_json(path,result,compressed=True)
                    prediction[(condition,seed)][test]=result['predictions']
                    print(f'{scenario} {condition} seed {seed}: {result["fit"]["training_seconds"]:.1f}s',flush=True)
            np.savez_compressed(out/'folds'/f'{scenario}_features.npz',**matrices)
            audits.append(audit)
    atomic_json(out/'fold_preprocessing.json',audits);atomic_json(out/'conflicts.json',collision)
    results={};phase_rows=[];scenario_rows=[];seed_rows=[];paired=[];summary={}
    with gzip.open(out/'predictions.jsonl.gz','wt') as sink:
        for (c,seed),pred in prediction.items():
            assert all(pred!='');m=metrics(data.labels,pred,classes);m['accuracy']=m['correct']/m['n']
            results[f'{c}/{seed}']=dict(pooled=m,scenarios={})
            seed_rows.append(dict(condition=c,seed=seed,macro_f1=m['macro_f1'],accuracy=m['accuracy'],correct=m['correct'],n=m['n']))
            csv_write(out/f'confusion_{c}_{seed}.csv',[dict(true_phase=phase,**dict(zip(classes,row))) for phase,row in zip(classes,m['confusion_matrix'])])
            for phase,values in m['per_phase'].items():phase_rows.append(dict(condition=c,seed=seed,phase=phase,**values))
            for scenario in scenarios:
                ix=[i for i,s in enumerate(data.scenarios) if s==scenario];fm=metrics([data.labels[i] for i in ix],pred[ix],classes);fm['accuracy']=fm['correct']/fm['n']
                results[f'{c}/{seed}']['scenarios'][scenario]=fm
                scenario_rows.append(dict(condition=c,seed=seed,scenario=scenario,macro_f1=fm['macro_f1'],accuracy=fm['accuracy'],support=len(ix)))
            for i,p in enumerate(pred):
                sink.write(json.dumps(dict(condition=c,seed=seed,index=i,scenario=data.scenarios[i],second=data.identifiers[i],label=data.labels[i],prediction=p))+'\n')
                if c!='baseline':
                    y=data.labels[i];b=prediction[('baseline',seed)][i]
                    outcome='both_correct' if b==y and p==y else 'correction' if p==y else 'new_error' if b==y else 'both_wrong'
                    paired.append(dict(condition=c,seed=seed,index=i,scenario=data.scenarios[i],second=data.identifiers[i],phase=y,baseline=b,candidate=p,outcome=outcome))
    for c in CONDITIONS:
        vals=[results[f'{c}/{s}']['pooled']['macro_f1'] for s in cfg['seeds']]
        acc=[results[f'{c}/{s}']['pooled']['accuracy'] for s in cfg['seeds']]
        delta=[vals[s]-results[f'baseline/{s}']['pooled']['macro_f1'] for s in cfg['seeds']]
        summary[c]=dict(mean=float(np.mean(vals)),sample_sd=float(np.std(vals,ddof=1)),seeds=vals,accuracy_mean=float(np.mean(acc)),accuracy_sample_sd=float(np.std(acc,ddof=1)),paired_delta_mean=float(np.mean(delta)),paired_delta_sample_sd=float(np.std(delta,ddof=1)))
    paired_summary=[]
    for c in CONDITIONS:
        if c=='baseline':continue
        for seed in cfg['seeds']:
            for scope,values in [('overall',['all']),('phase',classes),('scenario',scenarios)]:
                for value in values:
                    rows=[r for r in paired if r['condition']==c and r['seed']==seed and (scope=='overall' or r[scope]==value)];counts=Counter(r['outcome'] for r in rows)
                    paired_summary.append(dict(condition=c,seed=seed,scope=scope,value=value,n=len(rows),**{k:counts[k] for k in ['both_correct','both_wrong','correction','new_error']}))
    for name,rows in [('per_seed',seed_rows),('per_phase',phase_rows),('per_scenario',scenario_rows),('paired_targets',paired),('paired_summary',paired_summary)]:csv_write(out/f'{name}.csv',rows)
    atomic_json(out/'metrics.json',dict(classes=classes,runs=results,summary=summary))
    print(json.dumps(summary,indent=2),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['freeze','run']);p.add_argument('--out',type=Path,default=OUT);a=p.parse_args();globals()[a.action](a.out)
