"""Independent confusion arithmetic, fitted preprocessing and provenance checks."""
import argparse
from collections import Counter,defaultdict
import csv
import gzip
import json
from pathlib import Path
import numpy as np
from sklearn.preprocessing import StandardScaler
from triage.model_comparison import load_windows,sha256
from triage.deduplicate import alert_fingerprint
from triage.targeted_behavior import extract,NAMES
from triage.temporal_final import atomic_json
from audit_mlp_targeted_behavior import OUT,OLD


def independent_metrics(y,pred,classes):
    index={c:i for i,c in enumerate(classes)};cm=np.zeros((len(classes),len(classes)),dtype=int)
    for a,b in zip(y,pred):cm[index[a],index[b]]+=1
    supports=cm.sum(1);pp=cm.sum(0);tp=cm.diagonal()
    p=np.divide(tp,pp,out=np.zeros(len(classes)),where=pp>0)
    r=np.divide(tp,supports,out=np.zeros(len(classes)),where=supports>0)
    f=np.divide(2*tp,supports+pp,out=np.zeros(len(classes)),where=(supports+pp)>0)
    return cm,supports,p,r,f,float(f[supports>0].mean()),float(tp.sum()/cm.sum())


def validate(out):
    cfg=json.loads((out/'config.json').read_text());data=load_windows(Path('data/processed/windows_1s.jsonl'))
    for p,h in cfg['source_sha256'].items():assert sha256(Path(p))==h,p
    historical=json.loads((out/'historical_hashes.json').read_text())
    for p,h in historical.items():assert sha256(Path(p))==h,p
    z=np.load(out/'features.npz',allow_pickle=False);assert z['names'].tolist()==NAMES
    assert z['scenario'].tolist()==data.scenarios and z['second'].tolist()==data.identifiers and z['label'].tolist()==data.labels
    assert len(data.labels)==8020
    # Re-aggregate every feature-supporting original observation by explicit inequalities.
    evidence=[json.loads(l) for l in gzip.open(out/'relevant_evidence.jsonl.gz','rt')]
    byscenario=defaultdict(list)
    for r in evidence:
        assert alert_fingerprint({'raw':r['raw']})==r['raw_sha256']
        v,a=extract(r['raw'],r['source']);assert v==r['values'] and a==r['parsed']
        byscenario[r['scenario']].append(r)
    x=np.zeros_like(z['candidate'])
    for i,(s,t) in enumerate(zip(data.scenarios,data.identifiers)):
        for r in byscenario[s]:
            u=r['second'];scope=0 if t<=u<t+1 else 1 if t-10<=u<t else None
            if scope is None:continue
            for j,key in enumerate(NAMES[scope*6:(scope+1)*6]):
                suffix=key.split('_',1)[1];x[i,scope*6+j]=max(x[i,scope*6+j],r['values'][suffix])
    np.testing.assert_array_equal(x,z['candidate'])
    tokens=[json.loads(l) for l in gzip.open(out/'target_detector_counts.jsonl.gz','rt')]
    predictions=defaultdict(dict)
    for line in gzip.open(out/'predictions.jsonl.gz','rt'):
        r=json.loads(line);i=r['index'];key=(r['condition'],r['seed'])
        assert i not in predictions[key]
        assert (r['scenario'],r['second'],r['label'])==(data.scenarios[i],data.identifiers[i],data.labels[i])
        predictions[key][i]=r['prediction']
    metric=json.loads((out/'metrics.json').read_text());classes=cfg['classes'];audits=json.loads((out/'fold_preprocessing.json').read_text())
    folds=0;baseline_matches=0
    for a in audits:
        s=a['held_out'];train=np.array([i for i,v in enumerate(data.scenarios) if v!=s]);test=np.array([i for i,v in enumerate(data.scenarios) if v==s])
        assert a['train_indices']==train.tolist() and a['test_indices']==test.tolist()
        df=Counter(k for i in train for k in set(tokens[i]['current'])|set(tokens[i]['history']) if not k.endswith(':MISSING'))
        assert dict(sorted(df.items()))==a['document_frequency']
        selected=sorted(sorted((k for k,n in df.items() if n>=2),key=lambda k:(-df[k],k))[:128])
        assert a['vocabulary'][6:]==selected
        mats=np.load(out/'folds'/f'{s}_features.npz',allow_pickle=False)
        old=np.load(OLD/'folds'/f'{s}_features.npz',allow_pickle=False)
        np.testing.assert_array_equal(mats['baseline'],old['baseline'])
        for c in cfg['conditions']:
            xx=mats[c];np.testing.assert_array_equal(xx[:,:mats['baseline'].shape[1]],mats['baseline'])
            if c!='baseline':np.testing.assert_array_equal(xx[:,-12:],x)
            scaler=StandardScaler().fit(np.log1p(xx[train]));counts=Counter(data.labels[i] for i in train)
            for seed in cfg['seeds']:
                r=json.load(gzip.open(out/'folds'/f'{c}_s{seed}_{s}.json.gz','rt'));folds+=1
                assert r['config_sha256']==sha256(out/'config.json')
                assert r['train_indices']==train.tolist() and r['test_indices']==test.tolist()
                np.testing.assert_array_equal(r['fit']['scaler']['mean'],scaler.mean_)
                np.testing.assert_array_equal(r['fit']['scaler']['scale'],scaler.scale_)
                assert r['fit']['scaler']['n_samples_seen']==len(train)
                assert r['fit']['class_weights']=={k:len(train)/(len(counts)*n) for k,n in counts.items()}
                assert len(r['fit']['training_loss_curve'])==r['fit']['epochs']==150
                d=mats['baseline'].shape[1];h=60 if c=='targeted_capacity' else 64
                assert r['hidden_layers']==[h,32] and r['parameters']==(xx.shape[1]+33)*h+362
                if c=='targeted_capacity':assert abs(r['parameters']-((d+33)*64+362))<=4
                assert r['predictions']==[predictions[c,seed][int(i)] for i in test]
                tr=independent_metrics([data.labels[i] for i in train],r['training_predictions'],classes)
                saved=r['fit']['training_metrics'];assert saved['confusion_matrix']==tr[0].tolist()
                assert abs(saved['macro_f1']-tr[5])<1e-12 and abs(saved['accuracy']-tr[6])<1e-12
                if c=='baseline':
                    prior=json.load(gzip.open(OLD/'folds'/f'baseline_s{seed}_{s}.json.gz','rt'))
                    assert r['predictions']==prior['predictions']
                    np.testing.assert_array_equal(r['fit']['training_loss_curve'],prior['fit']['training_loss_curve']);baseline_matches+=1
    for (c,seed),rs in predictions.items():
        assert set(rs)==set(range(8020));pred=[rs[i] for i in range(8020)]
        for scope,ix in [('pooled',list(range(8020)))]+[(s,[i for i,v in enumerate(data.scenarios) if v==s]) for s in cfg['scenarios']]:
            m=independent_metrics([data.labels[i] for i in ix],[pred[i] for i in ix],classes)
            saved=metric['runs'][f'{c}/{seed}']['pooled'] if scope=='pooled' else metric['runs'][f'{c}/{seed}']['scenarios'][scope]
            assert saved['confusion_matrix']==m[0].tolist()
            assert abs(saved['macro_f1']-m[5])<1e-12 and abs(saved['accuracy']-m[6])<1e-12
            for j,p in enumerate(classes):
                q=saved['per_phase'][p];assert q['support']==int(m[1][j])
                if q['support']:
                    for k,v in zip(('precision','recall','f1'),(m[2][j],m[3][j],m[4][j])):assert abs(q[k]-v)<1e-12
        summary=metric['summary'][c];vals=[metric['runs'][f'{c}/{s}']['pooled']['macro_f1'] for s in cfg['seeds']]
        assert abs(summary['mean']-np.mean(vals))<1e-12 and abs(summary['sample_sd']-np.std(vals,ddof=1))<1e-12
    pairs=list(csv.DictReader((out/'paired_targets.csv').open()))
    for r in pairs:
        i=int(r['index']);seed=int(r['seed']);c=r['condition'];y=data.labels[i]
        b=predictions['baseline',seed][i];p=predictions[c,seed][i]
        outcome='both_correct' if b==y and p==y else 'correction' if p==y else 'new_error' if b==y else 'both_wrong'
        assert (r['baseline'],r['candidate'],r['outcome'])==(b,p,outcome)
    assert len(pairs)==48120
    atomic_json(out/'validation.json',dict(passed=True,targets=8020,folds=folds,historical_baselines_exact=baseline_matches,predictions=sum(map(len,predictions.values())),paired_targets=len(pairs),original_evidence_hashes_verified=len(evidence),feature_cells_reaggregated=x.size,historical_files_unchanged=len(historical),checks=['target identity and labels','same scenario strict current/history bounds','unknown and cross-phase history audited','training-only vocabulary and scaler and class weights','arithmetic capacity count','all training and held-out metric reconstruction','all paired target outcomes','code/input hashes and historical preservation']))
    print('Validation passed:',folds,'fits,',sum(map(len,predictions.values())),'held-out predictions')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);validate(p.parse_args().out)
