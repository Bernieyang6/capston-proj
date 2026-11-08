"""Independently check saved evidence, matrices, folds, predictions and metrics."""
import argparse
from collections import Counter,defaultdict
import csv
import gzip
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.preprocessing import StandardScaler

from audit_mlp_conflicts import OUT, load_observations, write_json
from triage.deduplicate import alert_fingerprint
from triage.model_comparison import load_windows, sha256
from triage.ml_features import timestamp_second
from triage.rich_features import DetectorVocabulary, detector_token
from triage.rich_evidence import detector_fields, canonical_key
from triage.normalize import normalize_alert


def check_conflicts(keys, labels, scenarios, saved):
    # Independent implementation: count label sets per vector, then flag rows.
    label_sets=defaultdict(set)
    for k,y in zip(keys,labels,strict=True):
        label_sets[k].add(y)
    flags=[len(label_sets[k])>1 for k in keys]
    assert sum(flags)==saved['targets']
    assert sum(len(v)>1 for v in label_sets.values())==saved['mixed_vectors']
    assert len(label_sets)==saved['unique_vectors']
    for phase in set(labels):
        assert sum(flag and y==phase for flag,y in zip(flags,labels))==saved['by_phase'][phase]
    if 'within_scenarios' in saved:
        for scenario in set(scenarios):
            ix=[i for i,s in enumerate(scenarios) if s==scenario]
            check_conflicts([keys[i] for i in ix],[labels[i] for i in ix],[],saved['within_scenarios'][scenario])
        assert sum(v['targets'] for v in saved['within_scenarios'].values())==saved['within_scenario_targets']


def validate(out):
    config=json.loads((out/'config.json').read_text())
    for path,expected in config['source_sha256'].items():
        assert sha256(Path(path))==expected,path
    data=load_windows(Path('data/processed/windows_1s.jsonl'))
    rows=load_observations(data)
    expected={(s,t):y for s,t,y in zip(data.scenarios,data.identifiers,data.labels)}
    assert len(expected)==8020
    metrics=json.loads((out/'metrics.json').read_text())
    pred=defaultdict(dict)
    for line in gzip.open(out/'predictions.jsonl.gz','rt'):
        r=json.loads(line);key=(r['scenario'],r['window_start_epoch']);run=f'{r["variant"]}/{r["seed"]}'
        assert r['true_proxy_label']==expected[key] and key not in pred[run]
        pred[run][key]=r['predicted_label']
    assert len(pred)==6
    for run,ps in pred.items():
        assert ps.keys()==expected.keys()
        y=list(expected.values());p=[ps[k] for k in expected]
        saved=metrics['runs'][run]
        assert confusion_matrix(y,p,labels=metrics['classes']).tolist()==saved['pooled']['confusion_matrix']
        assert abs(f1_score(y,p,average='macro')-saved['pooled']['macro_f1'])<1e-12
        cm=np.asarray(saved['pooled']['confusion_matrix'])
        for i,phase in enumerate(metrics['classes']):
            values=saved['pooled']['per_phase'][phase]
            support=int(cm[i].sum());assigned=int(cm[:,i].sum());tp=int(cm[i,i])
            assert values['support']==support and values['predicted']==assigned
            assert abs(values['precision']-(tp/assigned if assigned else 0))<1e-12
            assert abs(values['recall']-tp/support)<1e-12
            assert abs(values['f1']-2*tp/(support+assigned))<1e-12
        for s in set(data.scenarios):
            keys=[k for k in expected if k[0]==s]
            ys=[expected[k] for k in keys];prs=[ps[k] for k in keys]
            assert abs(f1_score(ys,prs,labels=sorted(set(ys)),average='macro')-saved['scenarios'][s]['macro_f1'])<1e-12
    for variant in ('original','original_plus_detector'):
        vals=[metrics['runs'][f'{variant}/{seed}']['pooled']['macro_f1'] for seed in (0,1,2)]
        summary=metrics['summary'][variant]
        assert abs(np.mean(vals)-summary['mean'])<1e-12
        assert abs(np.std(vals,ddof=1)-summary['sample_sd'])<1e-12
    audits=json.loads((out/'fold_preprocessing.json').read_text())
    for fold in audits:
        s=fold['held_out'];tr=np.array(fold['train_indices']);te=np.array(fold['test_indices'])
        assert not set(tr)&set(te) and set(tr)|set(te)==set(range(8020))
        assert all(data.scenarios[i]!=s for i in tr) and all(data.scenarios[i]==s for i in te)
        v=DetectorVocabulary().fit([rows[i] for i in tr])
        assert fold['feature_names'][21:]==v.names and fold['document_frequency']==v.document_frequency
        stored=np.load(out/'folds'/f'{s}_features.npz',allow_pickle=False)
        for split,ix in [('train',tr),('test',te)]:
            np.testing.assert_array_equal(stored['x_'+split][:,:21],data.x[ix])
            np.testing.assert_array_equal(stored['x_'+split][:,21:],v.transform([rows[i] for i in ix])[0])
        all_x=np.column_stack((data.x,v.transform(rows)[0]))
        check_conflicts([tuple(x) for x in all_x],data.labels,data.scenarios,fold['encoded_conflicts'])
        scaler=StandardScaler().fit(np.log1p(stored['x_train']))
        for seed in (0,1,2):
            r=json.loads((out/'folds'/f'seed{seed}_{s}.json').read_text())
            assert r['config_sha256']==sha256(out/'config.json')
            assert r['train_indices']==tr.tolist() and r['test_indices']==te.tolist()
            assert r['fit']['epochs']==150 and len(r['fit']['training_loss_curve'])==150
            np.testing.assert_array_equal(r['fit']['scaler']['mean'],scaler.mean_)
            np.testing.assert_array_equal(r['fit']['scaler']['scale'],scaler.scale_)
            counts=Counter(data.labels[i] for i in tr)
            assert r['fit']['class_weights']=={k:len(tr)/(len(counts)*n) for k,n in counts.items()}
            for i,p in zip(te,r['predictions'],strict=True):
                assert pred[f'original_plus_detector/{seed}'][(data.scenarios[i],data.identifiers[i])]==p
    evidence={}
    for line in gzip.open(out/'source_evidence.jsonl.gz','rt'):
        r=json.loads(line)
        assert r['ref'] not in evidence
        evidence[r['ref']]=r
        assert alert_fingerprint({'raw':r['raw']})==r['raw_sha256']
        a=normalize_alert(r['raw'],r['source'],r['scenario'])
        assert canonical_key(a)==r['canonical_sha256'] and timestamp_second(a['timestamp'])==r['second']
        assert detector_token(r['source'],detector_fields(r['raw']))==r['detector']
        assert r['card_locators']
    examples=json.loads((out/'audit_examples.json').read_text())
    for r in examples:
        assert expected[(r['scenario'],r['second'])]==r['label']
        a,b,p=r['label_interval'];assert a<=r['second'] and r['second']+1<=b and p==r['label']
        ev=[evidence[item['ref']] for item in r['timeline']]
        assert all(e['scenario']==r['scenario'] and r['second']-10<=e['second']<=r['second'] for e in ev)
        current=[e for e in ev if e['second']==r['second']]
        history=[e for e in ev if e['second']<r['second']]
        assert len(current)==r['current']['alerts'] and len(history)==r['preceding_10s']['alerts']
        assert dict(Counter(e['detector'] for e in current))==r['current']['detectors']
    paired=list(csv.DictReader((out/'paired_targets.csv').open()))
    assert len(paired)==24060
    for r in paired:
        k=(r['scenario'],int(r['second']));seed=int(r['seed']);y=expected[k]
        b=pred[f'original/{seed}'][k];e=pred[f'original_plus_detector/{seed}'][k]
        assert b==r['original'] and e==r['enriched'] and y==r['phase']
        status='both_correct' if b==y and e==y else 'correction' if e==y else 'new_error' if b==y else 'both_wrong'
        assert status==r['outcome']
    for r in csv.DictReader((out/'paired_summary.csv').open()):
        subset=[p for p in paired if p['seed']==r['seed'] and (r['scope']=='overall' or p[r['scope']]==r['value'])]
        assert len(subset)==int(r['n'])
        c=Counter(p['outcome'] for p in subset)
        assert all(c[k]==int(r[k]) for k in ('both_correct','both_wrong','correction','new_error'))
    collisions=json.loads((out/'conflicts.json').read_text())
    check_conflicts([tuple(x) for x in data.x],data.labels,data.scenarios,collisions['original'])
    check_conflicts([(tuple(x),tuple(sorted(r.items()))) for x,r in zip(data.x,rows)],
                   data.labels,data.scenarios,collisions['original_plus_symbolic_detector'])
    write_json(out/'validation.json',dict(passed=True,predictions_checked=48120,paired_targets_checked=24060,
        folds_checked=24,examples_checked=len(examples),raw_records_rehashed=len(evidence),
        checks=['Target identity and label equality','Complete scenario exclusion','Train-only vocabulary and scaler reconstruction',
                'Frozen code/input hashes','150 epochs and training-only class weights','Prediction-derived matrices and metrics',
                'Seed mean and sample SD','Paired correction/error reconstruction','Exact global/within-scenario/by-phase conflicts, including actual fold encodings',
                'Raw fingerprints, canonical joins, locators and past-only audit boundaries']))
    print('Validated 48,120 predictions, 24 fits, all selected evidence and leakage controls.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=OUT)
    validate(p.parse_args().out)
