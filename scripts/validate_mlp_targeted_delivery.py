"""Verify evidence against original archive bytes and report summary arithmetic."""
import argparse
from collections import Counter,defaultdict
import csv
import gzip
import json
from pathlib import Path
import statistics as st
import tarfile
import numpy as np
from triage.deduplicate import alert_fingerprint
from triage.model_comparison import sha256
from triage.temporal_final import atomic_json
from triage.targeted_behavior import NAMES
from audit_mlp_targeted_behavior import OUT,ARCHIVE


def validate(out):
    assert json.loads((out/'validation.json').read_text())['passed']
    cfg=json.loads((out/'config.json').read_text());m=json.loads((out/'metrics.json').read_text())
    for p,h in cfg['source_sha256'].items():assert sha256(Path(p))==h,p
    historical=json.loads((out/'historical_hashes.json').read_text())
    for p,h in historical.items():assert sha256(Path(p))==h,p
    cases=json.loads((out/'cases.json').read_text())
    with np.load(out/'features.npz',allow_pickle=False) as archive:
        z={name:archive[name] for name in archive.files}
    evidence={};conflicts=[]
    for name in ('case_evidence','relevant_evidence','audit_examples','all_command_evidence'):
        for line in gzip.open(out/(name+'.jsonl.gz'),'rt'):
            r=json.loads(line);key=(r['member'],r['object_position'])
            if key in evidence:assert evidence[key]['raw']==r['raw']
            evidence[key]=r
    bymember=defaultdict(set)
    for member,pos in evidence:bymember[member].add(pos)
    verified=set()
    with tarfile.open(ARCHIVE,'r|gz') as tar:
        for member in tar:
            name=member.name.removeprefix('./')
            if name not in bymember:continue
            for pos,line in enumerate(tar.extractfile(member),1):
                if pos not in bymember[name]:continue
                r=evidence[name,pos];raw=json.loads(line)
                assert raw==r['raw'] and alert_fingerprint({'raw':raw})==r['raw_sha256']
                verified.add((name,pos))
    assert verified==set(evidence)
    paired=list(csv.DictReader((out/'paired_targets.csv').open()))
    for r in cases:
        i=int(r['index']);t=int(r['second']);s=r['scenario']
        assert r['features']==dict(zip(NAMES,z['candidate'][i].tolist()))
        rs=sorted((v for v in paired if v['seed']=='0' and v['condition']==r['condition'] and v['phase']==r['phase'] and v['outcome']==r['outcome']),key=lambda v:(v['scenario'],int(v['second'])))
        assert len(rs)==r['stratum_size']
        supported=[v for v in rs if np.any(z['candidate'][int(v['index'])])]
        assert len(supported)==r['supported_stratum_size']
        first=(rs if r['selection']=='first' else supported)[0]
        assert first['index']==r['index']
        values=np.zeros(12)
        for ref in r['evidence']:
            e=evidence[ref['member'],ref['object_position']]
            assert e['scenario']==s and t-10<=e['second']<=t and e['raw_sha256']==ref['raw_sha256']
            offset=0 if e['second']==t else 6
            for j,name in enumerate(NAMES[offset:offset+6]):values[offset+j]=max(values[offset+j],e['values'][name.split('_',1)[1]])
        np.testing.assert_array_equal(values,z['candidate'][i])
    for r in csv.DictReader((out/'phase_means.csv').open()):
        vals=[m['runs'][f"{r['condition']}/{s}"]['pooled']['per_phase'][r['phase']] for s in cfg['seeds']]
        for k in ('precision','recall','f1'):assert abs(float(r[k])-st.mean(v[k] for v in vals))<1e-12
        assert int(r['support'])==vals[0]['support']
    cs=list(csv.DictReader((out/'macro_contributions.csv').open()))
    for c in list(cfg['conditions'])[1:]:
        assert abs(sum(float(r['macro_contribution_pp']) for r in cs if r['condition']==c)-100*m['summary'][c]['paired_delta_mean'])<1e-10
    for a in csv.DictReader((out/'scenario_means.csv').open()):
        vals=[m['runs'][f"{a['condition']}/{s}"]['scenarios'][a['scenario']]['macro_f1'] for s in cfg['seeds']]
        assert abs(float(a['mean'])-st.mean(vals))<1e-12 and abs(float(a['sample_sd'])-st.stdev(vals))<1e-12
    for r in csv.DictReader((out/'paired_summary.csv').open()):
        rows=[p for p in paired if p['condition']==r['condition'] and p['seed']==r['seed'] and (r['scope']=='overall' or p[r['scope']]==r['value'])]
        counts=Counter(p['outcome'] for p in rows);assert len(rows)==int(r['n'])
        for k in ('both_correct','both_wrong','correction','new_error'):assert counts[k]==int(r[k])
    fits={(r['condition'],r['seed'],r['held_out']):r for r in
          (json.load(gzip.open(p,'rt')) for p in (out/'folds').glob('*.json.gz'))}
    curve_keys=set()
    for r in csv.DictReader((out/'training_loss_curves.csv').open()):
        key=(r['condition'],int(r['seed']),r['scenario']);epoch=int(r['epoch'])
        assert (*key,epoch) not in curve_keys;curve_keys.add((*key,epoch))
        assert float(r['loss'])==fits[key]['fit']['training_loss_curve'][epoch-1]
    assert len(curve_keys)==72*150
    for r in csv.DictReader((out/'training_diagnostics.csv').open()):
        key=(r['condition'],int(r['seed']),r['scenario']);f=fits[key]['fit']
        b=fits['baseline',key[1],key[2]]['fit']
        expected=dict(final_loss=f['training_loss_curve'][-1],training_macro_f1=f['training_metrics']['macro_f1'],training_accuracy=f['training_metrics']['accuracy'],training_f1_delta=f['training_metrics']['macro_f1']-b['training_metrics']['macro_f1'],loss_delta=f['training_loss_curve'][-1]-b['training_loss_curve'][-1],heldout_f1=m['runs'][f'{key[0]}/{key[1]}']['scenarios'][key[2]]['macro_f1'],training_seconds=f['training_seconds'])
        for k,v in expected.items():assert abs(float(r[k])-v)<1e-12
    for r in csv.DictReader((out/'dimensions.csv').open()):
        key=(r['condition'],int(r['seed']),r['scenario']);f=fits[key]
        assert int(r['parameters'])==f['parameters'] and int(r['input_dimensions'])==f['input_dimensions']
        assert [int(r['h1']),int(r['h2'])]==f['hidden_layers']
        assert int(r['baseline_parameters'])==fits['baseline',key[1],key[2]]['parameters']
    for r in csv.DictReader((out/'evidence_strata.csv').open()):
        present=r['added_evidence_present']=='True'
        rs=[p for p in paired if p['condition']==r['condition'] and p['seed']==r['seed'] and bool(np.any(z['candidate'][int(p['index'])]))==present]
        assert len(rs)==int(r['targets']);counts=Counter(p['outcome'] for p in rs)
        for k in ('both_correct','both_wrong','correction','new_error'):assert counts[k]==int(r[k])
    for r in csv.DictReader((out/'case_strata.csv').open()):
        rs=[p for p in paired if p['condition']==r['condition'] and p['seed']==r['seed'] and p['phase']==r['phase'] and p['outcome']==r['outcome']]
        assert len(rs)==int(r['targets'])
        assert sum(bool(np.any(z['candidate'][int(p['index'])])) for p in rs)==int(r['with_added_evidence'])
    for path in (out/'folds').glob('*_features.npz'):
        s=path.name.removesuffix('_features.npz');x=np.load(path,allow_pickle=False)
        for c in cfg['conditions']:
            groups=defaultdict(set)
            for row,label in zip(x[c],z['label']):groups[row.tobytes()].add(str(label))
            n=sum(len(groups[row.tobytes()])>1 for row in x[c])
            saved=json.loads((out/'conflicts.json').read_text())[c][s]
            assert n==saved['targets']
    atomic_json(out/'delivery_validation.json',dict(passed=True,raw_archive_records_verified=len(verified),case_selections_verified=len(cases),case_values_reconstructed=True,all_summary_tables_verified=True,training_curve_points_verified=len(curve_keys),evidence_strata_verified=True,conflicts_reconstructed=True,historical_files_unchanged=len(historical),note='Read-only snapshots of explanatory attack scripts were never executed. Plot visual inspection is recorded separately in CONCLUSION.md.'))
    paths=[p for p in out.rglob('*') if p.is_file() and p.name!='artifact_hashes.json' and p.suffix!='.log']
    paths += list(Path('scripts').glob('*mlp_targeted*.py'))+[Path('src/triage/targeted_behavior.py'),Path('tests/test_mlp_targeted_behavior.py')]
    atomic_json(out/'artifact_hashes.json',{str(p):sha256(p) for p in sorted(paths)})
    print('Delivery validated:',len(verified),'original records,',len(cases),'case selections')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);validate(p.parse_args().out)
