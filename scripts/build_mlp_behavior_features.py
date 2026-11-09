"""Build fixed features after raw availability audit; never uses targets as inputs."""
import argparse
from collections import Counter,defaultdict
import gzip
import json
from pathlib import Path
import numpy as np
from triage.behavior_evidence import extract
from triage.behavior_features import summarize_second,target_features
from triage.ml_features import FEATURE_NAMES
from triage.model_comparison import load_windows,sha256
from triage.temporal_features import historical_sums
from triage.temporal_final import atomic_json
from run_mlp_detector_experiment import csv_write
from run_mlp_behavior_experiment import OUT


def build(out):
    assert (out/'AVAILABILITY.md').exists() and (out/'FEATURE_DEFINITIONS.md').exists()
    audit=json.loads((out/'availability_audit.json').read_text());assert audit['passed']
    data=load_windows(Path('data/processed/windows_1s.jsonl'))
    windows=[json.loads(line) for line in Path('data/processed/windows_1s.jsonl').open()]
    counts=np.array([r['features'] for r in windows],dtype=np.int64);seconds=np.array([r['window_start_epoch'] for r in windows],dtype=np.int64)
    hist,_=historical_sums([r['scenario'] for r in windows],seconds,counts,(10,))
    selected=[i for i,r in enumerate(windows) if r['label'] is not None]
    arrays=dict(current=counts[selected],history=hist[10][selected],scenario=np.array(data.scenarios),second=np.array(data.identifiers),label=np.array(data.labels),original_names=np.array(FEATURE_NAMES))
    bysecond=defaultdict(list);hosts=defaultdict(Counter);missing=Counter();categories=defaultdict(set);coverage=defaultdict(Counter);totals=Counter()
    extraction_examples={}
    with gzip.open(out/'context_evidence.jsonl.gz','rt') as f:
        for n,line in enumerate(f,1):
            r=json.loads(line);e=extract(r);key=(r['scenario'],r['second']);scope=(r['scenario'],r['source']);totals[scope]+=1
            for k in ('host','account','src','dst','sport','dport','protocol','session'):
                coverage[scope][k]+=e[k] is not None
            for k in ('auth','network','process','command','sudo','mail','session_open'):coverage[scope][k]+=e[k]
            coverage[scope]['auth_success']+=e['auth'] and e['outcome']=='success';coverage[scope]['auth_failure']+=e['auth'] and e['outcome']=='failure'
            if e['auth'] or e['network']:bysecond[key].append(e)
            if e['host'] is None:missing[key]+=1
            else:hosts[key][e['host']]+=1
            categories[key].add('any')
            for category,condition in [('auth_success',e['auth'] and e['outcome']=='success'),('auth_failure',e['auth'] and e['outcome']=='failure'),('network',e['network']),('web',e['web'])]:
                if condition:categories[key].add(category)
            for kind in ('auth','network','command'):
                if e[kind]:extraction_examples.setdefault((r['scenario'],r['source'],kind),dict(ref=e['ref'],raw_sha256=e['raw_sha256'],parsed=e))
            if n%250000==0:print(f'Parsed {n} context records',flush=True)
    summary={};matches=[]
    for s,t in sorted(categories):
        v=summarize_second(bysecond[s,t],hosts[s,t],missing[s,t],categories[s,t]);v['second']=t;summary[s,t]=v
        matches.extend(dict(scenario=s,**m) for m in v['matches'])
    atomic_json(out/'mail_matches.json',dict(rule='Exactly one matching Wazuh Dovecot record from each of mail.info, mail.log and syslog; full definition in FEATURE_DEFINITIONS.md',groups=matches,raw_observations=3*len(matches),matched_events=len(matches),collapsed_observations=2*len(matches)))
    rows=[]
    for (s,src),n in sorted(totals.items()):
        for field in ('host','account','src','dst','sport','dport','protocol','session','auth','auth_success','auth_failure','network','process','command','sudo','mail','session_open'):
            v=coverage[s,src][field];rows.append(dict(scenario=s,source=src,scope='target_context_retained',field=field,records=n,present=v,missing_or_not_applicable=n-v,coverage=v/n))
    csv_write(out/'extracted_field_coverage.csv',rows)
    atomic_json(out/'extraction_examples.json',{'/'.join(k):v for k,v in extraction_examples.items()})
    feature_rows=defaultdict(list);names={}
    for i,(s,t) in enumerate(zip(data.scenarios,data.identifiers)):
        groups=target_features(summary,s,t,arrays['current'][i],arrays['history'][i])
        for g,values in groups.items():
            names.setdefault(g,list(values));assert list(values)==names[g]
            feature_rows[g].append(list(values.values()))
    for g,rows in feature_rows.items():
        arrays[g]=np.array(rows,dtype=float);arrays[g+'_names']=np.array(names[g]);assert np.isfinite(arrays[g]).all() and (arrays[g]>=0).all()
    assert {g:len(n) for g,n in names.items()}==dict(auth=40,network=38,dynamics=63)
    np.savez_compressed(out/'features.npz',**arrays)
    det={}
    for line in gzip.open(out/'context_detector_counts.jsonl.gz','rt'):
        r=json.loads(line);det[r['scenario'],r['second']]=r['counts']
    with gzip.open(out/'target_detector_counts.jsonl.gz','wt') as f:
        for s,t in zip(data.scenarios,data.identifiers):
            h=Counter()
            for u in range(t-10,t):h.update(det.get((s,u),{}))
            f.write(json.dumps(dict(scenario=s,second=t,current=det[s,t],history=h))+'\n')
    # Compact deterministic summaries support independent relationship/timing checks.
    with gzip.open(out/'context_summaries.jsonl.gz','wt') as f:
        for (s,t),v in sorted(summary.items()):
            f.write(json.dumps(dict(scenario=s,second=t,hosts=v['hosts'],host_missing=v['host_missing'],categories=sorted(v['categories']),auth=v['auth'],matched_auth=v['matched_auth'],network=v['network'],matches=v['matches']))+'\n')
    atomic_json(out/'feature_build.json',dict(targets=len(data.labels),context_records=sum(totals.values()),context_seconds=len(summary),mail_triplets=len(matches),groups={g:dict(dimensions=len(n),names=n,all_zero_columns=[name for j,name in enumerate(n) if np.all(arrays[g][:,j]==0)]) for g,n in names.items()},feature_sha256=sha256(out/'features.npz'),scope='No fitting, labels never passed to target_features; labels retained only for alignment/evaluation'))
    print('Built', {g:len(n) for g,n in names.items()},'matched triplets',len(matches),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);build(p.parse_args().out)
