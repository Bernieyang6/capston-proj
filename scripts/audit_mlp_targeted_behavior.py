"""Reconstruct original counts and inspect source evidence before model scoring."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import json
from pathlib import Path
import tarfile
import numpy as np
from triage.targeted_behavior import extract, target_features, FIELDS, NAMES
from triage.behavior_evidence import extract as relationships
from triage.normalize import normalize_alert
from triage.deduplicate import alert_fingerprint
from triage.ml_features import timestamp_second, add_alert, empty_features
from triage.model_comparison import load_windows, sha256
from triage.rich_evidence import detector_fields
from triage.rich_features import detector_token
from triage.temporal_features import historical_sums
from triage.temporal_final import atomic_json
from run_mlp_detector_experiment import csv_write

OUT = Path('results/mlp_targeted_behavior_experiment')
OLD = Path('results/mlp_behavior_history10_experiment')
ARCHIVE = Path('data/raw/ait_ads_original_exports.tar.gz')


def audit(out):
    out.mkdir(parents=True, exist_ok=True)
    if not (out/'historical_hashes.json').exists():
        paths = [p for p in OLD.rglob('*') if p.is_file()]
        atomic_json(out/'historical_hashes.json', {str(p):sha256(p) for p in paths})
    old_audit = json.loads((OLD/'availability_audit.json').read_text())
    assert sha256(ARCHIVE) == old_audit['archive_sha256']
    data = load_windows(Path('data/processed/windows_1s.jsonl'))
    windows = [json.loads(l) for l in Path('data/processed/windows_1s.jsonl').open()]
    expected = {(r['scenario'],r['window_start_epoch']):r['features'] for r in windows}
    labels = {(r['scenario'],r['window_start_epoch']):r['label'] for r in windows}
    wanted = {(s,u) for s,t in zip(data.scenarios,data.identifiers) for u in range(t-10,t+1)}
    retained = set(); rebuilt = defaultdict(empty_features); seconds = {}; tokens = defaultdict(Counter)
    totals = Counter(); coverage = defaultdict(Counter); examples = {}; network = defaultdict(list)
    relevant = []; all_commands = []; raw_counts = Counter(); duplicates = Counter()
    with tarfile.open(ARCHIVE, 'r|gz') as tar:
        for member in tar:
            if not member.isfile(): continue
            name = member.name.removeprefix('./'); s,source = Path(name).stem.rsplit('_',1)
            for pos,line in enumerate(tar.extractfile(member),1):
                raw = json.loads(line); raw_counts[s,source] += 1
                fp = alert_fingerprint({'raw':raw})
                if (s,fp) in retained:
                    duplicates[s,source] += 1; continue
                retained.add((s,fp))
                a = normalize_alert(raw,source,s); t = timestamp_second(a['timestamp']); key = (s,t)
                add_alert(rebuilt[key],a)
                values,parsed = extract(raw,source)
                scopes = ['all_retained'] + (['target_context'] if key in wanted else [])
                for scope in scopes:
                    q=(s,source,scope); totals[q]+=1
                    for k in ('request','query_values','cpu_record','invalid_cpu','ambiguous_logs'):
                        coverage[q][k] += parsed[k]
                    for k in ('decoded_request_seen','hash_crack_request','shell_tcp_request','cpu_seen'):
                        coverage[q][k] += int(values[k])
                r=dict(scenario=s,second=t,source=source,member=name,object_position=pos,
                       raw_sha256=fp,canonical={k:v for k,v in a.items() if k!='raw'},raw=raw)
                if parsed['decoded']: all_commands.append(dict(**r,parsed=parsed,values=values))
                if key not in wanted: continue
                token=detector_token(source,detector_fields(raw)); tokens[key][token]+=1
                if any(values.values()):
                    sec=seconds.setdefault(key,dict.fromkeys(FIELDS,0.0))
                    for k,v in values.items(): sec[k]=max(sec[k],v)
                    relevant.append(dict(**r,parsed=parsed,values=values))
                phase=labels.get(key) or 'unknown'
                e=relationships(r)
                if e['network']:
                    network[key].append(e)
                # Representative observations, including background; labels only select audit examples.
                kinds=[k for k in ('decoded_request_seen','hash_crack_request','shell_tcp_request','cpu_seen') if values[k]]
                if e['network']: kinds+=['network']
                if e['command']: kinds+=['process_command']
                if e['auth']: kinds+=['auth_'+e['outcome']]
                for kind in kinds:
                    examples.setdefault((s,phase,kind), dict(**r,parsed=parsed,values=values))
            print(f'Audited {name}: {pos}',flush=True)
    assert dict(rebuilt)==expected, 'Original count reconstruction failed'
    old=np.load(OLD/'features.npz',allow_pickle=False)
    history,_=historical_sums([r['scenario'] for r in windows],np.array([r['window_start_epoch'] for r in windows]),np.array([r['features'] for r in windows]),(10,))
    selected=[i for i,r in enumerate(windows) if r['label'] is not None]
    np.testing.assert_array_equal(old['current'],data.x)
    np.testing.assert_array_equal(old['history'],history[10][selected])
    x=np.array([target_features(seconds,s,t) for s,t in zip(data.scenarios,data.identifiers)])
    np.savez_compressed(out/'features.npz',candidate=x,names=np.array(NAMES),scenario=np.array(data.scenarios),second=np.array(data.identifiers),label=np.array(data.labels))
    rows=[]
    for (s,src,scope),n in sorted(totals.items()):
        for k in ('request','cpu_record','invalid_cpu','ambiguous_logs','decoded_request_seen','hash_crack_request','shell_tcp_request','cpu_seen'):
            v=coverage[s,src,scope][k];rows.append(dict(scenario=s,source=src,scope=scope,field=k,records=n,present=v,missing_or_not_applicable=n-v,coverage=v/n))
    csv_write(out/'extraction_coverage.csv',rows)
    rows=[]
    for phase in sorted(set(data.labels)):
        ix=np.array([i for i,y in enumerate(data.labels) if y==phase])
        for j,n in enumerate(NAMES):
            rows.append(dict(phase=phase,feature=n,targets=len(ix),nonzero=int(np.count_nonzero(x[ix,j])),maximum=float(x[ix,j].max())))
    csv_write(out/'phase_coverage.csv',rows)
    for filename,rs in [('relevant_evidence',relevant),('all_command_evidence',all_commands),('audit_examples',list(examples.values()))]:
        with gzip.open(out/(filename+'.jsonl.gz'),'wt') as f:
            for r in rs: f.write(json.dumps(r,separators=(',',':'))+'\n')
    atomic_json(out/'second_features.json', [dict(scenario=s,second=t,values=v) for (s,t),v in sorted(seconds.items())])
    with gzip.open(out/'target_detector_counts.jsonl.gz','wt') as f:
        old_tokens=[json.loads(l) for l in gzip.open(OLD/'target_detector_counts.jsonl.gz','rt')]
        for i,(s,t) in enumerate(zip(data.scenarios,data.identifiers)):
            h=Counter()
            for u in range(t-10,t):h.update(tokens.get((s,u),{}))
            r=dict(scenario=s,second=t,current=dict(tokens[s,t]),history=dict(h))
            assert r==old_tokens[i]
            f.write(json.dumps(r)+'\n')
    network_rows=[]
    for i,(s,t,y) in enumerate(zip(data.scenarios,data.identifiers,data.labels)):
        if y!='network_scans':continue
        es=[e for u in range(t-10,t+1) for e in network.get((s,u),[])]
        bysrc=defaultdict(set)
        for e in es: bysrc[e['src']].add((e['dst'],e['dport']))
        network_rows.append(dict(scenario=s,second=t,records=len(es),destinations=len({e['dst'] for e in es}),ports=len({e['dport'] for e in es}),max_dest_port_pairs_per_source=max(map(len,bysrc.values()),default=0),protocols='|'.join(sorted({e['protocol'] or 'missing' for e in es}))))
    csv_write(out/'scan_context_coverage.csv',network_rows)
    atomic_json(out/'audit.json',dict(passed=True,targets=len(data.labels),all_windows=len(windows),raw_records=sum(raw_counts.values()),retained_records=len(retained),context_records=sum(n for (s,src,scope),n in totals.items() if scope=='target_context'),relevant_records=len(relevant),all_command_records=len(all_commands),original_counts_rebuilt=True,baseline_history_rebuilt=True,baseline_tokens_rebuilt=True,archive_sha256=sha256(ARCHIVE),unknown_history_targets=sum(any(labels.get((s,u)) is None and (s,u) in rebuilt for u in range(t-10,t)) for s,t in zip(data.scenarios,data.identifiers)),other_phase_history_targets=sum(any(labels.get((s,u)) not in (None,y) for u in range(t-10,t)) for s,t,y in zip(data.scenarios,data.identifiers,data.labels))))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);audit(p.parse_args().out)
