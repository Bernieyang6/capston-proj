"""Independent arithmetic reconstruction of saved experiment metrics and boundaries."""
import argparse
from collections import Counter,defaultdict
import gzip
import json
from pathlib import Path
import numpy as np
from sklearn.preprocessing import StandardScaler
from triage.model_comparison import load_windows,sha256
from triage.ml_features import add_alert,empty_features,window_label
from triage.label import load_intervals
from triage.rich_features import DetectorVocabulary
from triage.temporal_final import atomic_json
from triage.deduplicate import alert_fingerprint
from run_mlp_behavior_experiment import OUT,CONDITIONS,load_inputs


def manual_metrics(y,pred,classes):
    cm=np.zeros((len(classes),len(classes)),dtype=int);index={c:i for i,c in enumerate(classes)}
    for a,b in zip(y,pred,strict=True):cm[index[a],index[b]]+=1
    support=cm.sum(1); predicted=cm.sum(0);tp=np.diag(cm)
    p=np.divide(tp,predicted,out=np.zeros(len(classes)),where=predicted>0)
    r=np.divide(tp,support,out=np.zeros(len(classes)),where=support>0)
    f=np.divide(2*tp,support+predicted,out=np.zeros(len(classes)),where=support+predicted>0)
    return cm,support,p,r,f


def manual_conflicts(x,labels,scenarios):
    def one(ix):
        groups=defaultdict(list)
        for i in ix:groups[tuple(x[i])].append(i)
        mixed=[v for v in groups.values() if len(set(labels[i] for i in v))>1]
        by=Counter(labels[i] for v in mixed for i in v)
        return dict(targets=sum(by.values()),mixed_vectors=len(mixed),unique_vectors=len(groups),by_phase={c:by[c] for c in sorted(set(labels))})
    a=one(range(len(labels)));b={s:one([i for i,v in enumerate(scenarios) if s==v]) for s in sorted(set(scenarios))}
    a.update(within_scenario_targets=sum(v['targets'] for v in b.values()),within_scenarios=b);return a


def validate_inputs(out,data,z,tokens):
    windows={};intervals=load_intervals('data/raw/ait_ads/labels.csv')
    for line in Path('data/processed/windows_1s.jsonl').open():
        r=json.loads(line);assert window_label(r['scenario'],r['window_start_epoch'],intervals)==r['label'];windows[(r['scenario'],r['window_start_epoch'])]=r
    matches=json.loads((out/'mail_matches.json').read_text())
    match_refs={ref for group in matches['groups'] for ref in group['refs']};matched_raw={}
    assert len(match_refs)==3*len(matches['groups'])
    rebuilt=defaultdict(empty_features);det=defaultdict(Counter);raw_n=0;seen=set();observed=set();labels_unknown=set()
    for line in gzip.open(out/'context_evidence.jsonl.gz','rt'):
        r=json.loads(line);raw_n+=1
        ref=r['member']+':object='+str(r['object_position'])
        if ref in match_refs:matched_raw[ref]=r
        assert alert_fingerprint({'raw':r['raw']})==r['raw_sha256']
        identity=(r['scenario'],r['raw_sha256']);assert identity not in seen;seen.add(identity)
        key=(r['scenario'],r['second']);observed.add(key);add_alert(rebuilt[key],r['canonical']);det[key][r['detector']]+=1
    import re
    for group in matches['groups']:
        rs=[matched_raw[ref] for ref in group['refs']]
        assert {r['scenario'] for r in rs}=={group['scenario']}
        assert {r['second'] for r in rs}=={group['second']}
        assert all(r['source']=='wazuh' for r in rs)
        assert {r['raw']['location'] for r in rs}=={'/var/log/mail.info','/var/log/mail.log','/var/log/syslog'}
        assert len({r['raw']['full_log'] for r in rs})==1
        assert len({r['raw']['@timestamp'] for r in rs})==1
        assert len({r['raw'].get('agent',{}).get('ip') or r['canonical'].get('host') for r in rs})==1
        assert re.search(r'session=<[^>]+>',rs[0]['raw']['full_log'])
        assert re.search(r'user=<[^>]+>',rs[0]['raw']['full_log'])
        assert sorted(r['raw_sha256'] for r in rs)==group['fingerprints']
    assert matches['collapsed_observations']==2*len(matches['groups'])
    from triage.behavior_features import target_features
    summaries={}
    for line in gzip.open(out/'context_summaries.jsonl.gz','rt'):
        r=json.loads(line);summaries[r['scenario'],r['second']]=r
    for i,(s,t) in enumerate(zip(data.scenarios,data.identifiers)):
        reconstructed=target_features(summaries,s,t,z['current'][i],z['history'][i])
        for g,values in reconstructed.items():
            assert list(values)==z[g+'_names'].tolist()
            np.testing.assert_array_equal(list(values.values()),z[g][i])
    wanted=set()
    for i,(s,t) in enumerate(zip(data.scenarios,data.identifiers)):
        history=np.zeros(21,dtype=int);hdet=Counter()
        for u in range(t-10,t):
            key=(s,u);wanted.add(key);history+=rebuilt.get(key,empty_features());hdet.update(det[key])
            if key in windows and windows[key]['label'] is None:labels_unknown.add(key)
        wanted.add((s,t))
        np.testing.assert_array_equal(rebuilt[(s,t)],z['current'][i]);np.testing.assert_array_equal(history,z['history'][i])
        assert dict(hdet)==tokens[i]['history'] and dict(det[(s,t)])==tokens[i]['current']
    assert observed<=wanted
    for key,value in rebuilt.items():assert value==windows[key]['features']
    available=json.loads((out/'availability_audit.json').read_text());frozen=json.loads(Path('results/mlp_detector_experiment/audit_validation.json').read_text())
    for name,values in available['members'].items():assert values['sha256']==frozen['member_sha256'][name]
    assert available['context_evidence_sha256']==sha256(out/'context_evidence.jsonl.gz')
    return dict(raw_records_rehashed=raw_n,unknown_label_history_seconds=len(labels_unknown),mail_triplets_validated=len(matches["groups"]),behavior_vectors_reconstructed=8020*3)


def validate(out,input_only=False):
    cfg=json.loads((out/'config.json').read_text());data,z,tokens=load_inputs(out);classes=cfg['classes']
    for p,h in cfg['source_sha256'].items():assert sha256(Path(p))==h,p
    hist=json.loads((out/'historical_hashes.json').read_text()) if (out/'historical_hashes.json').exists() else {}
    for p,h in hist.items():assert sha256(Path(p))==h,p
    paths=[out/'context_evidence.jsonl.gz',out/'context_summaries.jsonl.gz',out/'mail_matches.json',out/'features.npz',out/'target_detector_counts.jsonl.gz',Path(__file__)]
    hashes={str(p):sha256(p) for p in paths}
    cache=out/'input_validation.json'
    if cache.exists():
        input_report=json.loads(cache.read_text());assert input_report['source_sha256']==hashes
    else:
        input_report=validate_inputs(out,data,z,tokens)
        input_report.update(passed=True,source_sha256=hashes)
        atomic_json(cache,input_report)
    if input_only:
        print('Input validation passed:',input_report['raw_records_rehashed'],'raw records,',input_report['mail_triplets_validated'],'mail matches',flush=True)
        return
    predictions={};n_predictions=0
    for line in gzip.open(out/'predictions.jsonl.gz','rt'):
        r=json.loads(line);i=r['index'];assert (r['scenario'],r['second'],r['label'])==(data.scenarios[i],data.identifiers[i],data.labels[i])
        key=(r['condition'],r['seed']);predictions.setdefault(key,{})
        assert i not in predictions[key];predictions[key][i]=r['prediction'];n_predictions+=1
    assert set(predictions)=={(c,s) for c in CONDITIONS for s in (0,1,2)}
    results=json.loads((out/'metrics.json').read_text());coll=json.loads((out/'conflicts.json').read_text());audits=json.loads((out/'fold_preprocessing.json').read_text())
    vocab_rows=[dict(Counter(r['current'])+Counter(r['history'])) for r in tokens]
    nfolds=0
    for audit in audits:
        s=audit['held_out'];train=np.flatnonzero(np.array(data.scenarios)!=s);test=np.flatnonzero(np.array(data.scenarios)==s)
        assert audit['train_indices']==train.tolist() and audit['test_indices']==test.tolist()
        assert audit['training_scenarios']==sorted(set(data.scenarios)-{s})
        vocab=DetectorVocabulary(max_features=128,min_windows=2).fit([vocab_rows[i] for i in train])
        assert vocab.names==audit['vocabulary'] and vocab.document_frequency==audit['document_frequency']
        dc,_=vocab.transform([r['current'] for r in tokens]);dh,_=vocab.transform([r['history'] for r in tokens]);base=np.column_stack([z['current'],dc,z['history'],dh])
        matrices=np.load(out/'folds'/f'{s}_features.npz',allow_pickle=False)
        for c,groups in CONDITIONS.items():
            x=np.column_stack([base]+[z[g] for g in groups]) if groups else base
            np.testing.assert_array_equal(x,matrices[c]);assert np.all(np.isfinite(x)) and np.all(x>=0)
            assert manual_conflicts(x,data.labels,data.scenarios)==coll[c][s]
            scaler=StandardScaler().fit(np.log1p(x[train]));counts=Counter(data.labels[i] for i in train)
            for seed in (0,1,2):
                with gzip.open(out/'folds'/f'{c}_s{seed}_{s}.json.gz','rt') as f:fold=json.load(f)
                assert fold['config_sha256']==sha256(out/'config.json') and fold['train_indices']==train.tolist() and fold['test_indices']==test.tolist()
                assert fold['fit']['epochs']==150 and len(fold['fit']['training_loss_curve'])==150
                assert fold['fit']['class_weights']=={k:len(train)/(len(counts)*v) for k,v in counts.items()}
                np.testing.assert_array_equal(scaler.mean_,fold['fit']['scaler']['mean']);np.testing.assert_array_equal(scaler.scale_,fold['fit']['scaler']['scale'])
                assert fold['fit']['scaler']['n_samples_seen']==len(train)
                assert fold['parameters']==(x.shape[1]+1)*64+65*32+33*len(counts)
                assert [predictions[c,seed][i] for i in test]==fold['predictions'];nfolds+=1
    for (c,seed),pr in predictions.items():
        assert set(pr)==set(range(8020))
        for scenario in [None,*cfg['scenarios']]:
            ix=[i for i,s in enumerate(data.scenarios) if scenario is None or s==scenario];m=results['runs'][f'{c}/{seed}'];m=m['pooled'] if scenario is None else m['scenarios'][scenario]
            cm,support,p,r,f=manual_metrics([data.labels[i] for i in ix],[pr[i] for i in ix],classes)
            assert cm.tolist()==m['confusion_matrix'];assert abs(float(f[support>0].mean())-m['macro_f1'])<1e-14
            assert m['accuracy']==np.trace(cm)/len(ix)
            for j,phase in enumerate(classes):
                a=m['per_phase'][phase];assert a['support']==support[j] and a['predicted']==cm[:,j].sum()
                for name,values in [('precision',p),('recall',r),('f1',f)]:
                    if support[j]:assert abs(a[name]-values[j])<1e-14
                    else:assert a[name] is None
    for c in CONDITIONS:
        vals=[results['runs'][f'{c}/{s}']['pooled']['macro_f1'] for s in (0,1,2)];summary=results['summary'][c]
        assert summary['mean']==np.mean(vals) and summary['sample_sd']==np.std(vals,ddof=1)
        d=[vals[s]-results['runs'][f'baseline/{s}']['pooled']['macro_f1'] for s in (0,1,2)]
        assert summary['paired_delta_mean']==np.mean(d) and summary['paired_delta_sample_sd']==np.std(d,ddof=1)
    import csv
    pairs=list(csv.DictReader((out/'paired_targets.csv').open()));assert len(pairs)==8020*3*4
    pair_counts=Counter()
    for r in pairs:
        c=r['condition'];seed=int(r['seed']);i=int(r['index']);y=data.labels[i];b=predictions['baseline',seed][i];p=predictions[c,seed][i]
        assert r['baseline']==b and r['candidate']==p and r['phase']==y
        outcome='both_correct' if b==y and p==y else 'correction' if p==y else 'new_error' if b==y else 'both_wrong'
        assert outcome==r['outcome']
        for scope,value in [('overall','all'),('phase',y),('scenario',data.scenarios[i])]:pair_counts[c,seed,scope,value,outcome]+=1
    for r in csv.DictReader((out/'paired_summary.csv').open()):
        counts=[pair_counts[r['condition'],int(r['seed']),r['scope'],r['value'],o] for o in ['both_correct','both_wrong','correction','new_error']]
        assert sum(counts)==int(r['n'])
        for o,n in zip(['both_correct','both_wrong','correction','new_error'],counts):assert int(r[o])==n
    atomic_json(out/'validation.json',dict(passed=True,folds=nfolds,predictions=n_predictions,paired_targets=len(pairs),raw_records_rehashed=input_report['raw_records_rehashed'],unknown_label_history_seconds=input_report['unknown_label_history_seconds'],historical_files_unchanged=len(hist),mail_triplets_validated=input_report['mail_triplets_validated'],behavior_vectors_reconstructed=input_report['behavior_vectors_reconstructed'],checks=['Targets and all original labels','Raw hashes and original count preservation','Same-scenario inclusive t-10 / exclusive t history reconstructed from raw observations','Unknown-label history retained','Train-only vocabularies, scalers and class weights','All conditions finite nonnegative with saved missingness indicators','Every declared mail match checked against original records; all behavior vectors reconstructed','Fixed model parameters, 150 epochs and dimensions','Independent confusion arithmetic, phase and scenario metrics','Seed means and sample SD; paired errors','Exact conflicts overall, by phase, within scenarios for every fold encoding']))
    print('Validation passed',nfolds,'folds;',n_predictions,'predictions',flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);p.add_argument('--inputs-only',action='store_true');a=p.parse_args();validate(a.out,a.inputs_only)
