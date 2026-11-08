"""Verify Milestone provenance and trace deterministic conflict pairs to raw alerts.

Run from repository root with PYTHONPATH=src in the retained study environment.
Never edits historical artifacts. Raw exports are streamed from their archive.
"""
import argparse
from collections import Counter, defaultdict
import csv
import gc
import gzip
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import tarfile

import numpy as np

from triage.deduplicate import alert_fingerprint
from triage.label import load_intervals
from triage.ml_features import add_alert, empty_features, timestamp_second, window_label
from triage.model_comparison import load_windows, sha256
from triage.rich_evidence import canonical_key, detector_fields
from triage.rich_features import window_tokens, detector_token
from triage.normalize import normalize_alert

OUT = Path('results/mlp_detector_experiment')
OBS = Path('outputs/rich_features/current_detector_observations.jsonl')
ARCHIVE = Path('data/raw/ait_ads_original_exports.tar.gz')


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def load_observations(data):
    obs = {}
    for line in OBS.open():
        r = json.loads(line)
        key = (r['scenario'], r['window_start_epoch'])
        assert key not in obs
        obs[key] = window_tokens(r)
    keys = list(zip(data.scenarios, data.identifiers))
    assert set(obs) == set(keys) and len(keys) == 8020
    rows = [obs[k] for k in keys]
    assert all(sum(r.values()) == x[0] for r, x in zip(rows, data.x))
    return rows


def provenance(out):
    """Verify source hashes and distinguish recorded HEAD from uncommitted code."""
    checks = {}
    code = []
    for study in ('model_only', 'temporal_final'):
        p = json.loads(Path(f'results/{study}/protocol.json').read_text())
        for name, expected in p['code_sha256'].items():
            path = Path(name)
            rel = str(path.relative_to(Path.cwd())) if path.is_absolute() else name
            actual = sha256(Path(rel))
            assert actual == expected, rel
            try:
                old = subprocess.check_output(['git', 'show', p['git_head'] + ':' + rel], stderr=subprocess.DEVNULL)
                committed = hashlib.sha256(old).hexdigest() == expected
            except subprocess.CalledProcessError:
                committed = False
            code.append(dict(study=study, path=rel, sha256=actual,
                             recorded_head=p['git_head'], present_in_recorded_commit=committed))
        for package in ('numpy', 'scipy', 'scikit-learn', 'threadpoolctl'):
            assert importlib.metadata.version(package) == p['environment']['packages'][package]
    temporal = json.loads(Path('results/temporal_final/protocol.json').read_text())
    for name, expected in temporal['input_hashes'].items():
        path = Path(name)
        if path.exists():
            actual = sha256(path)
            assert actual == expected, name
            checks[name] = actual
        else:
            assert name.startswith('data/raw/ait_ads/') and name.endswith('.json')
    for study in ('model_only', 'temporal_final'):
        manifest = json.loads(Path(f'results/{study}/artifact_hashes.json').read_text())
        for name in ('predictions.jsonl.gz', 'metrics.json', 'protocol.json', 'input_audit.json'):
            path = f'results/{study}/{name}'
            assert sha256(Path(path)) == manifest[path]['sha256'], path
            checks[path] = sha256(Path(path))
    audit = json.loads(Path('results/rich_evidence_audit.json').read_text())
    assert sha256(OBS) == audit['artifacts'][str(OBS)]['sha256']
    checks[str(OBS)] = sha256(OBS)
    checks[str(ARCHIVE)] = sha256(ARCHIVE)
    assert checks[str(ARCHIVE)] == '2b7aeea393f189d42a0c3d530dcba58b9fad45d4de597ba4672cf4b73f2fbd89'
    for scenario, join in audit['joins'].items():
        assert join['canonical_multiset_match'] and join['all_current_vectors_match']
        assert join['cards_sha256'] == checks[f'outputs/ait_ads/{scenario}_incidents.json']
    result = dict(current_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  status_before_writes=subprocess.check_output(['git', 'status', '--short'], text=True),
                  code=code, verified_files=checks,
                  missing_requested_documents=["/Users/bernie/Downloads/Bernie's Milestone2/Capston_Report (4).pdf",
                                               "/Users/bernie/Downloads/Bernie's Milestone2/CS4094_Milestone_2_Presentation.pptx"],
                  checkout_resolution='Requested /capston absent; used /home/ugrads/majors/ybernie/capston. Clean at initial inspection. Saved code hashes match; recorded HEAD alone is incomplete provenance.')
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / 'provenance.json', result)
    return temporal


def select(data, rows):
    groups = defaultdict(list)
    for i, x in enumerate(data.x):
        groups[tuple(x)].append(i)
    mixed = [v for v in groups.values() if len({data.labels[i] for i in v}) > 1]
    mixed.sort(key=lambda v: (-len(v), tuple(data.x[v[0]])))
    largest = mixed[0]
    assert len(largest) == 1452
    assert Counter(data.labels[i] for i in largest)['dnsteal'] == 880
    assert Counter(data.labels[i] for i in largest)['cracking'] == 474
    selected, pairs = defaultdict(list), []
    for phase in sorted({data.labels[i] for i in largest}):
        i = next(i for i in largest if data.labels[i] == phase)
        selected[i].append('largest_shared_vector/first_' + phase)
    for phase in ('cracking', 'network_scans', 'reverse_shell'):
        eligible = [v for v in mixed[1:] if any(data.labels[i] == phase for i in v)]
        for rank, group in enumerate(eligible[:2], 1):
            left = next(i for i in group if data.labels[i] == phase)
            others = [i for i in group if data.labels[i] != phase]
            different = [i for i in others if rows[i] != rows[left]]
            right = (different or others)[0]
            pair = f'{phase}/mixed_vector_rank_{rank}'
            selected[left].append(pair)
            selected[right].append(pair)
            pairs.append(dict(pair=pair, left=left, right=right, group_size=len(group),
                              group_labels=dict(Counter(data.labels[i] for i in group)),
                              current_detector_difference=rows[left] != rows[right]))
    return selected, pairs, dict(Counter(data.labels[i] for i in largest))


def audit(out):
    proto = provenance(out)
    data = load_windows(Path('data/processed/windows_1s.jsonl'))
    rows = load_observations(data)
    selected, pairs, largest = select(data, rows)
    intervals = load_intervals('data/raw/ait_ads/labels.csv')
    all_windows = {}
    for line in Path('data/processed/windows_1s.jsonl').open():
        r = json.loads(line)
        assert r['label'] == window_label(r['scenario'], r['window_start_epoch'], intervals)
        all_windows[(r['scenario'], r['window_start_epoch'])] = r['features']
    wanted = {(data.scenarios[i], t) for i in selected for t in range(data.identifiers[i]-10, data.identifiers[i]+1)}
    write_json(out/'selection.json', dict(rule='Largest mixed vector: first target in scenario/time order per phase. Then, for each of cracking/network_scans/reverse_shell, two largest other mixed vectors (tie: vector lexicographic); first focal target, first other-label target with different structured detector counts if available, else first other-label target. No predictions used. Purposeful illustrations, not prevalence sample.',
        selected=[dict(index=i, scenario=data.scenarios[i], second=data.identifiers[i], phase=data.labels[i], reasons=why) for i, why in sorted(selected.items())], pairs=pairs, largest_vector_support=largest))
    # Verify full retained-card canonical multisets for the selected 11-second intervals.
    remaining, card_locators = Counter(), defaultdict(list)
    for scenario in sorted(set(data.scenarios[i] for i in selected)):
        path = Path(f'outputs/ait_ads/{scenario}_incidents.json')
        cards = json.loads(path.read_text())
        for c, card in enumerate(cards):
            for e, alert in enumerate(card['evidence']):
                key = (scenario, timestamp_second(alert['timestamp']))
                if key in wanted:
                    ck = (scenario, canonical_key(alert))
                    remaining[ck] += 1
                    card_locators[ck].append(f'{path}#/{c}/evidence/{e}')
        del cards
        gc.collect()
    evidence, rebuilt, seen = defaultdict(list), defaultdict(empty_features), set()
    member_hashes = {}
    with tarfile.open(ARCHIVE, 'r|gz') as archive, gzip.open(out/'source_evidence.jsonl.gz', 'wt') as sink:
        for member in archive:
            if not member.isfile():
                continue
            name = member.name.removeprefix('./')
            scenario, source = Path(name).stem.rsplit('_', 1)
            h = hashlib.sha256()
            with archive.extractfile(member) as handle:
                for position, line in enumerate(handle, 1):
                    h.update(line)
                    raw = json.loads(line)
                    if source == 'wazuh':
                        ts = raw.get('@timestamp', raw.get('timestamp'))
                    else:
                        log = raw.get('LogData', {})
                        ts = log.get('Timestamps', log.get('DetectionTimestamp', raw.get('timestamp')))
                        if isinstance(ts, list):
                            ts = ts[0] if ts else None
                    from triage.normalize import normalize_timestamp
                    timestamp = normalize_timestamp(ts)
                    key = (scenario, timestamp_second(timestamp)) if timestamp else None
                    if key not in wanted:
                        continue
                    fp = alert_fingerprint({'raw': raw})
                    if (scenario, fp) in seen:
                        continue
                    seen.add((scenario, fp))
                    alert = normalize_alert(raw, source, scenario)
                    assert timestamp_second(alert['timestamp']) == key[1]
                    ck = (scenario, canonical_key(alert))
                    assert remaining[ck] > 0, (name, position)
                    remaining[ck] -= 1
                    add_alert(rebuilt[key], alert)
                    ref = f'{name}:object={position}'
                    item = dict(ref=ref, archive=str(ARCHIVE), member=name, source_record=position,
                                raw_sha256=fp, canonical_sha256=ck[1], card_locators=card_locators[ck],
                                scenario=scenario, second=key[1], source=source,
                                detector=detector_token(source, detector_fields(raw)), detector_fields=detector_fields(raw),
                                canonical={k:v for k,v in alert.items() if k != 'raw'}, raw=raw)
                    evidence[key].append(item)
                    sink.write(json.dumps(item, separators=(',', ':'))+'\n')
            member_hashes[name] = h.hexdigest()
            assert h.hexdigest() == proto['input_hashes'][name], name
            print(f'Verified archive member {name}', flush=True)
    assert not any(remaining.values())
    assert all(rebuilt.get(k, empty_features()) == all_windows.get(k, empty_features()) for k in wanted)
    records = []
    for i, why in sorted(selected.items()):
        s, t = data.scenarios[i], data.identifiers[i]
        current = evidence[(s,t)]
        context = [e for second in range(t-10,t) for e in evidence[(s,second)]]
        assert dict(Counter(e['detector'] for e in current)) == rows[i]
        def profile(events):
            return dict(alerts=len(events), detectors=dict(Counter(e['detector'] for e in events)),
                        messages=dict(Counter(e['canonical'].get('message') or 'MISSING' for e in events)),
                        entities={field:dict(missing=sum(not e['canonical'].get(field) for e in events),
                            distinct=len({e['canonical'][field] for e in events if e['canonical'].get(field)}))
                            for field in ('host','user','source_ip','destination_ip')})
        interval = next([a,b,p] for a,b,p in intervals[s] if a<=t and t+1<=b)
        records.append(dict(index=i, scenario=s, second=t, label=data.labels[i], reasons=why,
                            label_interval=interval, original_features=data.x[i].astype(int).tolist(),
                            current=profile(current), preceding_10s=profile(context),
                            timeline=[dict(relative_second=e['second']-t, ref=e['ref'], detector=e['detector'],
                                           raw_timestamp=e['raw'].get('timestamp', e['raw'].get('LogData',{}).get('Timestamps')))
                                      for e in context+current]))
    write_json(out/'audit_examples.json', records)
    with (out/'audit_table.csv').open('w') as f:
        fields=['index','scenario','second','label','reasons','label_interval','current','preceding_10s','source_refs']
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for r in records:
            row={k:r[k] for k in fields if k!='source_refs'}
            row['source_refs']=[e['ref'] for e in r['timeline']]
            writer.writerow({k:json.dumps(v) if isinstance(v,(dict,list)) else v for k,v in row.items()})
    write_json(out/'audit_validation.json', dict(passed=True, examples=len(selected), selected_seconds_including_history=len(wanted),
        retained_alerts_traced=len(seen), member_sha256=member_hashes, labels_rechecked=len(all_windows),
        current_and_history_vectors_match=True, selected_canonical_multiset_match=True,
        all_target_detector_counts_conserved=True, raw_retention_policy='Exact raw deduplication per scenario; complete canonical multiset match, not native-ID join.'))


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,default=OUT)
    audit(parser.parse_args().out)
