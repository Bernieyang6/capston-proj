"""Frozen 12-column, two-mechanism experiment with an arithmetic width control."""
import argparse
from collections import Counter
import gzip
import importlib.metadata
import json
from pathlib import Path
import platform
import time
import warnings
import numpy as np
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_limits
from triage import model_only
from triage.model_comparison import load_windows, sha256
from triage.ml_evaluation import scenario_split_indices
from triage.rich_features import DetectorVocabulary
from triage.temporal_final import atomic_json
from triage.targeted_behavior import NAMES
from run_mlp_detector_experiment import metrics, conflicts, csv_write
from run_mlp_behavior_experiment import load_inputs
from audit_mlp_targeted_behavior import OUT, OLD

CONDITIONS={'baseline':[], 'targeted':['candidate'], 'targeted_capacity':['candidate']}


def width(d, extra=12):
    # Nearest integer; ties toward larger integer. No score-dependent choices.
    return max(1, int(np.floor(64*(d+33)/(d+extra+33)+0.5)))


def freeze(out):
    assert not (out/'config.json').exists()
    old=json.loads((OLD/'config.json').read_text())
    assert json.loads((out/'audit.json').read_text())['passed']
    paths=[Path('scripts/run_mlp_targeted_behavior.py'),Path('scripts/audit_mlp_targeted_behavior.py'),Path('src/triage/targeted_behavior.py'),out/'FEATURE_DEFINITIONS.md',out/'EVIDENCE_AUDIT.md',out/'features.npz',out/'target_detector_counts.jsonl.gz',out/'audit.json',OLD/'config.json',OLD/'features.npz',Path('data/processed/windows_1s.jsonl'),Path('data/raw/ait_ads/labels.csv')]
    paths += [Path(p) for p in old['source_sha256'] if Path(p).is_file() and p.startswith('src/')]
    paths += list((OLD/'folds').glob('baseline_*.json.gz'))+list((OLD/'folds').glob('*_features.npz'))
    paths += [Path(p) for p in ['scripts/run_mlp_behavior_experiment.py','scripts/run_mlp_detector_experiment.py','scripts/report_mlp_targeted_evidence.py','tests/test_mlp_targeted_behavior.py','src/triage/ml_evaluation.py','src/triage/model_comparison.py']]
    paths += [out/'source_manifest.json',out/'extraction_coverage.csv',out/'phase_coverage.csv']
    paths += list((out/'sources').glob('*'))
    for p,h in old['source_sha256'].items():
        if Path(p).exists(): assert sha256(Path(p))==h,p
    assert {p:importlib.metadata.version(p) for p in old['packages']}==old['packages']
    cfg={k:old[k] for k in ['classes','epochs','history_seconds','target_seconds','targets','scenarios','seeds','parameters','packages','vocabulary','preprocessing']}
    cfg.update(conditions=CONDITIONS,additional_features=NAMES,additional_dimensions=12,constant_filtering='none; retain all 12 fixed columns in every fold',capacity_rule='h1=max(1,floor(64*(D+33)/(D+12+33)+0.5)); h2=32; D=training-vocabulary baseline width',capacity_caveat='Width change changes architecture and initialization; parameter count is not perfect effective capacity isolation.',baseline='All 24 fits rerun; require exact historical held-out predictions and loss curves.',development_only=True,python=platform.python_version(),example_selection='Seed 0; first scenario/second for each candidate, difficult phase, correction/new_error; also first supported example if present',source_sha256={str(p):sha256(p) for p in paths})
    atomic_json(out/'config.json',cfg)
    print('Frozen: 72 fits, 12 added columns, two mechanisms, no tuning',flush=True)


def fit(seed,x,y,h):
    started=time.perf_counter()
    scaler=StandardScaler().fit(np.log1p(x)); tx=scaler.transform(np.log1p(x))
    model=model_only.make_model('mlp',seed).set_params(hidden_layer_sizes=(h,32))
    weights=compute_sample_weight('balanced',y);counts=Counter(y)
    with warnings.catch_warnings(record=True) as caught:
        for _ in range(150):model.partial_fit(tx,y,classes=sorted(counts),sample_weight=weights)
    pred=model.predict(tx).tolist()
    audit=dict(epochs=150,training_loss_curve=list(map(float,model.loss_curve_)),training_seconds=time.perf_counter()-started,scaler=dict(mean=scaler.mean_.tolist(),scale=scaler.scale_.tolist(),n_samples_seen=int(scaler.n_samples_seen_)),class_weights={k:len(y)/(len(counts)*n) for k,n in counts.items()},training_metrics=metrics(y,pred,sorted(counts)),warnings=[str(w.message) for w in caught])
    audit['training_metrics']['accuracy']=audit['training_metrics']['correct']/len(y)
    return model,scaler,audit,pred


def run(out):
    cfg=json.loads((out/'config.json').read_text())
    for p,h in cfg['source_sha256'].items(): assert sha256(Path(p))==h,p
    assert {p:importlib.metadata.version(p) for p in cfg['packages']}==cfg['packages']
    data,z,tokens=load_inputs(OLD);extra=np.load(out/'features.npz',allow_pickle=False)
    for k in ('scenario','second','label'):np.testing.assert_array_equal(z[k],extra[k])
    assert extra['names'].tolist()==NAMES
    classes=cfg['classes'];scenarios=cfg['scenarios']
    vocab_rows=[dict(Counter(r['current'])+Counter(r['history'])) for r in tokens]
    prediction={(c,s):np.full(len(data.labels),'',dtype=object) for c in CONDITIONS for s in cfg['seeds']}
    audits=[];collision={c:{} for c in CONDITIONS}; dimensions=[]
    (out/'folds').mkdir(exist_ok=True)
    with threadpool_limits(limits=1):
        for scenario in scenarios:
            train,test=scenario_split_indices(data.scenarios,scenario)
            vocab=DetectorVocabulary(max_features=128,min_windows=2).fit([vocab_rows[i] for i in train])
            dc,ac=vocab.transform([r['current'] for r in tokens]);dh,ah=vocab.transform([r['history'] for r in tokens])
            base=np.column_stack([z['current'],dc,z['history'],dh]);d=base.shape[1]
            historical=np.load(OLD/'folds'/f'{scenario}_features.npz',allow_pickle=False)
            np.testing.assert_array_equal(base,historical['baseline'])
            audit=dict(held_out=scenario,training_scenarios=[s for s in scenarios if s!=scenario],train_indices=train.tolist(),test_indices=test.tolist(),vocabulary=vocab.names,document_frequency=vocab.document_frequency,current_transform=ac,history_transform=ah)
            names=historical['baseline_names'].tolist()
            matrices={'train_indices':train,'test_indices':test}
            for condition,groups in CONDITIONS.items():
                x=np.column_stack([base,extra['candidate']]) if groups else base
                h=width(d) if condition=='targeted_capacity' else 64
                fn=names+(NAMES if groups else [])
                assert x.shape[1]==len(fn) and np.all(np.isfinite(x)) and np.all(x>=0)
                matrices[condition]=x;matrices[condition+'_names']=np.array(fn)
                collision[condition][scenario]=conflicts([tuple(row) for row in x],data.labels,data.scenarios)
                for seed in cfg['seeds']:
                    path=out/'folds'/f'{condition}_s{seed}_{scenario}.json.gz'
                    if path.exists():
                        result=json.load(gzip.open(path,'rt'));assert result['config_sha256']==sha256(out/'config.json')
                    else:
                        estimator,scaler,fa,trainpred=fit(seed,x[train],[data.labels[i] for i in train],h)
                        pred=estimator.predict(scaler.transform(np.log1p(x[test]))).tolist()
                        nparams=sum(a.size for a in estimator.coefs_)+sum(a.size for a in estimator.intercepts_)
                        assert nparams==(x.shape[1]+33)*h+32+33*len(classes)
                        result=dict(config_sha256=sha256(out/'config.json'),condition=condition,seed=seed,held_out=scenario,train_indices=train.tolist(),test_indices=test.tolist(),predictions=pred,training_predictions=trainpred,fit=fa,input_dimensions=x.shape[1],hidden_layers=[h,32],parameters=nparams)
                        if condition=='baseline':
                            historical_run=json.load(gzip.open(OLD/'folds'/f'baseline_s{seed}_{scenario}.json.gz','rt'))
                            assert result['predictions']==historical_run['predictions']
                            np.testing.assert_array_equal(fa['training_loss_curve'],historical_run['fit']['training_loss_curve'])
                            np.testing.assert_array_equal(fa['scaler']['mean'],historical_run['fit']['scaler']['mean'])
                            result['historical_exact_match']=True
                        atomic_json(path,result,compressed=True)
                    assert result['test_indices']==test.tolist()
                    prediction[condition,seed][test]=result['predictions']
                    dimensions.append(dict(condition=condition,scenario=scenario,seed=seed,input_dimensions=result['input_dimensions'],h1=h,h2=32,parameters=result['parameters'],baseline_parameters=(d+33)*64+362))
                    print(f'{scenario} {condition} seed {seed}: {result["fit"]["training_seconds"]:.1f}s',flush=True)
            np.savez_compressed(out/'folds'/f'{scenario}_features.npz',**matrices);audits.append(audit)
    atomic_json(out/'fold_preprocessing.json',audits);atomic_json(out/'conflicts.json',collision)
    csv_write(out/'dimensions.csv',dimensions)
    summarize(out,data,prediction,cfg)


def summarize(out,data,prediction,cfg):
    classes=cfg['classes'];scenarios=cfg['scenarios'];results={};phase_rows=[];scenario_rows=[];seed_rows=[];paired=[];summary={}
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
                    y=data.labels[i];b=prediction['baseline',seed][i]
                    outcome='both_correct' if b==y and p==y else 'correction' if p==y else 'new_error' if b==y else 'both_wrong'
                    paired.append(dict(condition=c,seed=seed,index=i,scenario=data.scenarios[i],second=data.identifiers[i],phase=y,baseline=b,candidate=p,outcome=outcome))
    for c in CONDITIONS:
        vals=[results[f'{c}/{s}']['pooled']['macro_f1'] for s in cfg['seeds']];acc=[results[f'{c}/{s}']['pooled']['accuracy'] for s in cfg['seeds']]
        delta=[vals[s]-results[f'baseline/{s}']['pooled']['macro_f1'] for s in cfg['seeds']]
        summary[c]=dict(mean=float(np.mean(vals)),sample_sd=float(np.std(vals,ddof=1)),seeds=vals,accuracy_mean=float(np.mean(acc)),accuracy_sample_sd=float(np.std(acc,ddof=1)),paired_delta_mean=float(np.mean(delta)),paired_delta_sample_sd=float(np.std(delta,ddof=1)))
    paired_summary=[]
    for c in list(CONDITIONS)[1:]:
        for seed in cfg['seeds']:
            for scope,values in [('overall',['all']),('phase',classes),('scenario',scenarios)]:
                for value in values:
                    rows=[r for r in paired if r['condition']==c and r['seed']==seed and (scope=='overall' or r[scope]==value)];counts=Counter(r['outcome'] for r in rows)
                    paired_summary.append(dict(condition=c,seed=seed,scope=scope,value=value,n=len(rows),**{k:counts[k] for k in ['both_correct','both_wrong','correction','new_error']}))
    for name,rows in [('per_seed',seed_rows),('per_phase',phase_rows),('per_scenario',scenario_rows),('paired_targets',paired),('paired_summary',paired_summary)]:csv_write(out/f'{name}.csv',rows)
    atomic_json(out/'metrics.json',dict(classes=classes,runs=results,summary=summary));print(json.dumps(summary,indent=2),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=['freeze','run']);p.add_argument('--out',type=Path,default=OUT);a=p.parse_args();globals()[a.action](a.out)
