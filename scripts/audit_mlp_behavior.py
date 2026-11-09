"""Audit full original exports and preserve every retained record in target contexts."""
import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
import tarfile

from triage.deduplicate import alert_fingerprint
from triage.normalize import normalize_alert
from triage.ml_features import timestamp_second, add_alert, empty_features
from triage.model_comparison import load_windows, sha256
from triage.rich_evidence import detector_fields
from triage.rich_features import detector_token
from audit_mlp_conflicts import write_json, ARCHIVE, load_observations
from run_mlp_detector_experiment import csv_write

OUT = Path('results/mlp_behavior_history10_experiment')


def flatten(d, prefix=''):
    if isinstance(d, dict):
        for k,v in d.items():
            yield from flatten(v, prefix+'.'+k if prefix else k)
    elif d not in (None, '', [], {}):
        yield prefix


def audit(out):
    out.mkdir(parents=True, exist_ok=True)
    data=load_windows(Path('data/processed/windows_1s.jsonl'))
    expected={}
    for line in Path('data/processed/windows_1s.jsonl').open():
        r=json.loads(line); expected[(r['scenario'], r['window_start_epoch'])]=r['features']
    wanted={(s,u) for s,t in zip(data.scenarios,data.identifiers) for u in range(t-10,t+1)}
    rebuilt=defaultdict(empty_features); tokens=defaultdict(Counter)
    coverage=defaultdict(Counter); totals=Counter(); duplicates=Counter(); samples={}; members={}; context=Counter()
    seen=set()
    with tarfile.open(ARCHIVE,'r|gz') as tar, gzip.open(out/'context_evidence.jsonl.gz','wt') as sink:
        for member in tar:
            if not member.isfile(): continue
            name=member.name.removeprefix('./'); scenario,source=Path(name).stem.rsplit('_',1)
            h=hashlib.sha256(); n=0
            with tar.extractfile(member) as handle:
                for n,line in enumerate(handle,1):
                    h.update(line); raw=json.loads(line)
                    fp=alert_fingerprint({'raw':raw})
                    if (scenario,fp) in seen:
                        duplicates[(scenario,source)]+=1; continue
                    seen.add((scenario,fp))
                    a=normalize_alert(raw,source,scenario)
                    assert a['timestamp'] is not None
                    t=timestamp_second(a['timestamp']); key=(scenario,t)
                    add_alert(rebuilt[key],a)
                    fields=set(flatten(raw))
                    fields.update('canonical.'+k for k in ('host','user','source_ip','destination_ip','timestamp') if a.get(k))
                    scope=(scenario,source,'all_retained'); totals[scope]+=1; coverage[scope].update(fields)
                    token=detector_token(source,detector_fields(raw))
                    samplekey=source+':'+str(raw.get('rule',{}).get('id') or raw.get('AnalysisComponent',{}).get('AnalysisComponentName'))
                    if samplekey not in samples:
                        samples[samplekey]=dict(scenario=scenario,member=name,object_position=n,raw=raw)
                    if key in wanted:
                        scope=(scenario,source,'target_context'); totals[scope]+=1; coverage[scope].update(fields)
                        tokens[key][token]+=1;context[(scenario,source)]+=1
                        sink.write(json.dumps(dict(scenario=scenario,second=t,source=source,member=name,object_position=n,raw_sha256=fp,detector=token,canonical={k:v for k,v in a.items() if k!='raw'},raw=raw),separators=(',',':'))+'\n')
            members[name]=dict(sha256=h.hexdigest(),raw_records=n)
            print(f'Audited {name}: {n} records',flush=True)
    assert dict(rebuilt)==expected, 'Full original-count reconstruction mismatch'
    previous=load_observations(data)
    assert all(dict(tokens[(s,t)])==p for s,t,p in zip(data.scenarios,data.identifiers,previous))
    frozen=json.loads(Path('results/mlp_detector_experiment/audit_validation.json').read_text())
    print('Prior audit keys:',list(frozen),flush=True)
    rows=[]
    allfields=sorted(set().union(*(set(c) for c in coverage.values())))
    for (s,src,scope),n in sorted(totals.items()):
        for field in allfields:
            present=coverage[(s,src,scope)][field]
            rows.append(dict(scenario=s,source=src,scope=scope,field=field,records=n,present=present,missing=n-present,coverage=present/n))
    csv_write(out/'raw_field_coverage.csv',rows)
    write_json(out/'raw_schema_examples.json',samples)
    with gzip.open(out/'context_detector_counts.jsonl.gz','wt') as f:
        for (s,t),counts in sorted(tokens.items()):
            f.write(json.dumps(dict(scenario=s,second=t,counts=counts))+'\n')
    write_json(out/'availability_audit.json',dict(passed=True,all_original_windows_rebuilt=len(expected),targets=len(data.labels),context_seconds=len(tokens),context_records={f'{s}/{src}':n for (s,src),n in context.items()},exact_raw_duplicates={f'{s}/{src}':n for (s,src),n in duplicates.items()},members=members,archive_sha256=sha256(ARCHIVE),windows_sha256=sha256(Path('data/processed/windows_1s.jsonl')),current_detector_counts_match=True,context_evidence_sha256=sha256(out/'context_evidence.jsonl.gz')))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);audit(p.parse_args().out)
