"""Evaluate the frozen batch output against the published AIT-LDS v1.1 timeline."""
from collections import Counter
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import runpy
import socket

from triage import batch
from triage.load_data import iter_raw_records

OUTPUT = Path(__file__).resolve().parents[1] / 'results/ait_lds_v11'
MAPPING = {'upload': 'webshell', 'exploit': 'privilege_escalation'}
INTERVAL_SHA = '49b89f91a3bbcad89100ab2b7a18d5b916bca7c4fd7b9aef64e3da72a50462e7'


def published_intervals():
    path = batch.LDS_DIR / 'attacktimes.py'
    if hashlib.sha256(path.read_bytes()).hexdigest() != INTERVAL_SHA:
        raise ValueError('Unexpected attacktimes.py revision')
    raw = runpy.run_path(str(path))['phase']
    return {s: {step: tuple(int(dt.timestamp()) for dt in bounds)
                for step, bounds in steps.items()} for s, steps in raw.items()}


def source_index(sources):
    index = {}
    unique = set()
    for src in sources:
        detector, _ = batch.batch_metadata(src.path)
        for pos, raw in enumerate(iter_raw_records(src.path), 1):
            epoch = (datetime.fromisoformat(raw['timestamp']).timestamp()
                     if detector == 'wazuh' else raw['LogData']['Timestamps'][0])
            fp = batch.alert_fingerprint({'raw': raw})
            if fp not in unique:
                index[src.name, pos] = (fp, epoch)
                unique.add(fp)
    return index


def at_time(epoch, intervals):
    return next((name for name, (lo, hi) in intervals.items() if lo < epoch < hi), None)


def target_step(t, intervals):
    for name, (lo, hi) in intervals.items():
        if lo < t and t + 1 <= hi:
            return name
        if t == lo:
            return 'opening_boundary'
    return 'outside'


def write_csv(name, rows):
    with (OUTPUT / name).open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def evaluate(server, intervals):
    sources = batch.lds_sources(server)
    result = batch.analyze(sources)
    try:
        # The reference and original-time join are evaluation-only.
        originals = source_index(sources)
        assert result.retained == len(originals)
        seconds = {int(epoch) for _, epoch in originals.values()}
        predictions = {p['target_start']: p for p in result.predictions[server].values()}
        assert seconds == predictions.keys()
        counts = {step: Counter() for step in intervals}
        first = {}
        examples = {}
        for rank, card in enumerate(result.cards, 1):
            assert card['scenario'] == server
            choices = Counter()
            for page in range(len(card['pages'])):
                for a in result.alerts(card, page):
                    name = Path(a['source_file']).name
                    fp, epoch = originals.pop((name, a['source_record']))
                    assert fp == a['raw_fingerprint'] and a['timestamp'] == batch.utc(int(epoch))
                    t = int(epoch)
                    choices[t] += 1
                    step = at_time(epoch, intervals)
                    if step:
                        counts[step][a['source']] += 1
                        first.setdefault(step, (rank, card['incident_id']))
                    expected = MAPPING.get(target_step(t, intervals))
                    actual = predictions[t]['predicted_phase']
                    kind = 'match' if actual == expected else 'disagreement'
                    key = f'{expected}_{kind}'
                    if expected and key not in examples:
                        examples[key] = dict(server=server, rank=rank, card=card['incident_id'],
                            utc=batch.utc(t), reference=step, expected=expected, predicted=actual,
                            support_number=choices[t], file=name, position=a['source_record'],
                            fingerprint=fp, evidence_ref=a['evidence_ref'])
        assert not originals
        targets = []
        for t in sorted(seconds):
            step = target_step(t, intervals)
            targets.append(dict(server=server, utc=batch.utc(t), reference=step,
                                expected=MAPPING.get(step, ''), predicted=predictions[t]['predicted_phase']))
        steps = []
        for step, (lo, hi) in intervals.items():
            pred = Counter(row['predicted'] for row in targets if row['reference'] == step)
            eligible = sum(lo < t and t + 1 <= hi for t in seconds)
            assert eligible == pred.total()
            phase = MAPPING.get(step)
            rank, card = first.get(step, (None, None))
            steps.append(dict(server=server, step=step, executed=(server, step) != ('onion', 'vrfy'),
                start_utc=batch.utc(lo), end_utc=batch.utc(hi), wazuh=counts[step]['wazuh'],
                aminer=counts[step]['aminer'], first_rank=rank, first_card=card,
                in_top_ten=rank is not None and rank <= 10, comparable_phase=phase,
                full_seconds=hi-lo-1, no_alert_seconds=hi-lo-1-eligible,
                eligible=eligible, scored=pred.total(), unusable=eligible-pred.total(),
                agreements=pred[phase] if phase else None,
                predictions=json.dumps(dict(sorted(pred.items()))) if phase else None))
        return steps, targets, list(examples.values()), dict(server=server, raw=result.received,
            retained=result.retained, cards=len(result.cards), scored=result.scored,
            single_alert_cards=sum(card['alert_count'] == 1 for card in result.cards),
            executed=sum(step['executed'] for step in steps),
            covered=sum(step['executed'] and bool(step['first_rank']) for step in steps),
            top_ten=sum(step['executed'] and step['in_top_ten'] for step in steps),
            comparable_eligible=sum(step['eligible'] for step in steps if step['comparable_phase']),
            comparable_scored=sum(step['scored'] for step in steps if step['comparable_phase']),
            agreements=sum(step['agreements'] or 0 for step in steps),
            outside=sum(row['reference']=='outside' for row in targets),
            boundary=sum(row['reference']=='opening_boundary' for row in targets))
    finally:
        result.files.cleanup()


if __name__ == '__main__':
    intervals = published_intervals()
    steps, targets, examples, totals = [], [], [], []
    for server in batch.LDS_SERVERS:
        s, t, e, counts = evaluate(server, intervals[server])
        steps.extend(s)
        targets.extend(t)
        examples.extend(e)
        totals.append(counts)
        print(counts, flush=True)
    write_csv('steps.csv', steps)
    write_csv('targets.csv', targets)
    write_csv('examples.csv', examples)
    write_csv('servers.csv', totals)
    print(socket.gethostname())
