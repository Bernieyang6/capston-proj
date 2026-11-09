"""Check delivered tables/examples against validated predictions; seal artifacts.

This supplements the frozen experiment validator without changing its cache or
any feature/training code. Run after report and notebook generation.
"""
import argparse
from collections import Counter
import csv
import gzip
import hashlib
import json
from pathlib import Path
import statistics

import numpy as np


def read_csv(path):
    with path.open() as handle:
        return list(csv.DictReader(handle))


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def close(a, b):
    assert abs(float(a) - float(b)) < 1e-12, (a, b)


def validate(out):
    cfg = json.loads((out / 'config.json').read_text())
    metrics = json.loads((out / 'metrics.json').read_text())
    validation = json.loads((out / 'validation.json').read_text())
    assert validation['passed'] and validation['folds'] == 120
    assert validation['predictions'] == 120300
    audit = json.loads((out / 'availability_audit.json').read_text())
    assert digest(Path('data/raw/ait_ads_original_exports.tar.gz')) == audit['archive_sha256']
    conditions, seeds = list(cfg['conditions']), cfg['seeds']
    classes, scenarios = cfg['classes'], cfg['scenarios']
    assert len(list((out / 'folds').glob('*.json.gz'))) == 120
    assert len(list((out / 'folds').glob('*_features.npz'))) == 8
    table_rows = 0
    for name, fields in [('per_seed', ['macro_f1', 'accuracy']),
                         ('per_phase', ['precision', 'recall', 'f1', 'support', 'predicted']),
                         ('per_scenario', ['macro_f1', 'accuracy'])]:
        rows = read_csv(out / (name + '.csv'))
        expected = 15 * (len(classes) if name == 'per_phase' else len(scenarios) if name == 'per_scenario' else 1)
        assert len(rows) == expected
        seen = set()
        for row in rows:
            key = (row['condition'], int(row['seed']), row.get('phase', row.get('scenario')))
            assert key not in seen
            seen.add(key)
            run = metrics['runs'][f'{key[0]}/{key[1]}']
            values = run['scenarios'][row['scenario']] if name == 'per_scenario' else run['pooled']
            if name == 'per_phase':
                values = values['per_phase'][row['phase']]
            for field in fields:
                close(row[field], values[field])
        table_rows += len(rows)
    for condition in conditions:
        acc = [metrics['runs'][f'{condition}/{seed}']['pooled']['accuracy'] for seed in seeds]
        close(metrics['summary'][condition]['accuracy_mean'], statistics.mean(acc))
        close(metrics['summary'][condition]['accuracy_sample_sd'], statistics.stdev(acc))
        for seed in seeds:
            rows = read_csv(out / f'confusion_{condition}_{seed}.csv')
            assert [row['true_phase'] for row in rows] == classes
            assert [[int(row[c]) for c in classes] for row in rows] == metrics['runs'][f'{condition}/{seed}']['pooled']['confusion_matrix']
    phase_means = read_csv(out / 'phase_means.csv')
    assert len(phase_means) == 50
    for row in phase_means:
        runs = [metrics['runs'][f"{row['condition']}/{seed}"]['pooled']['per_phase'][row['phase']] for seed in seeds]
        for field in ['precision', 'recall', 'f1']:
            close(row[field], statistics.mean(r[field] for r in runs))
        close(row['f1_sample_sd'], statistics.stdev(r['f1'] for r in runs))
        assert int(row['support']) == runs[0]['support']
    means = {(r['condition'], r['phase']): float(r['f1']) for r in phase_means}
    contributions = read_csv(out / 'macro_contributions.csv')
    assert len(contributions) == 40
    for row in contributions:
        delta = means[row['condition'], row['phase']] - means['baseline', row['phase']]
        close(row['delta_phase_f1'], delta)
        close(row['macro_f1_contribution'], delta / 10)
    for condition in conditions:
        if condition != 'baseline':
            close(sum(float(r['macro_f1_contribution']) for r in contributions if r['condition'] == condition), metrics['summary'][condition]['paired_delta_mean'])
    for row in read_csv(out / 'scenario_means.csv'):
        scores = [metrics['runs'][f"{row['condition']}/{s}"]['scenarios'][row['scenario']]['macro_f1'] for s in seeds]
        control = [metrics['runs'][f'baseline/{s}']['scenarios'][row['scenario']]['macro_f1'] for s in seeds]
        close(row['macro_f1_mean'], statistics.mean(scores))
        close(row['macro_f1_sample_sd'], statistics.stdev(scores))
        close(row['delta_vs_baseline'], statistics.mean(scores) - statistics.mean(control))
    pairs = read_csv(out / 'paired_targets.csv')
    examples = json.loads((out / 'examples.json').read_text())
    strata = {}
    for row in pairs:
        if row['seed'] == '0' and row['outcome'] in ('correction', 'new_error'):
            strata.setdefault((row['condition'], row['phase'], row['outcome']), []).append(row)
    assert len(examples['examples']) == len(strata)
    wanted = set()
    z = np.load(out / 'features.npz', allow_pickle=False)
    for example in examples['examples']:
        rows = strata[example['condition'], example['phase'], example['outcome']]
        first = min(rows, key=lambda r: (r['scenario'], int(r['second'])))
        for field, value in first.items():
            assert example[field] == value
        assert example['available_in_stratum'] == len(rows)
        i = int(example['index'])
        for group in ('auth', 'network', 'dynamics'):
            assert example['features'][group] == dict(zip(z[group + '_names'].tolist(), z[group][i].tolist()))
        wanted.update((example['scenario'], t) for t in range(int(example['second']) - 10, int(example['second']) + 1))
    evidence = {}
    for line in gzip.open(out / 'example_evidence.jsonl.gz', 'rt'):
        row = json.loads(line)
        ref = (row['member'], row['object_position'])
        assert ref not in evidence and (row['scenario'], row['second']) in wanted
        evidence[ref] = row
    assert len(evidence) == examples['source_records']
    seen = set()
    for line in gzip.open(out / 'context_evidence.jsonl.gz', 'rt'):
        row = json.loads(line)
        if (row['scenario'], row['second']) in wanted:
            ref = (row['member'], row['object_position'])
            assert evidence[ref] == row
            seen.add(ref)
    assert seen == set(evidence)
    for example in examples['examples']:
        refs = example['source_refs']
        expected = {ref for ref, row in evidence.items() if row['scenario'] == example['scenario'] and int(example['second']) - 10 <= row['second'] <= int(example['second'])}
        assert {(r['member'], r['object_position']) for r in refs} == expected
        for ref in refs:
            assert evidence[ref['member'], ref['object_position']]['raw_sha256'] == ref['raw_sha256']
    historic = json.loads((out / 'historical_hashes.json').read_text())
    for path, sha in historic.items():
        assert digest(Path(path)) == sha, path
    for path, sha in cfg['source_sha256'].items():
        assert digest(Path(path)) == sha, path
    result = dict(passed=True, csv_metric_rows=table_rows, confusion_csvs=15,
                  examples=len(examples['examples']), example_evidence_records=len(evidence),
                  historical_files_unchanged=len(historic),
                  checks=['Saved metric CSVs and seed accuracy summaries', 'Phase/scenario means and rare-phase contributions',
                          'Deterministic example selection and all feature values', 'Every example record and locator against complete context evidence',
                          'Frozen input/code hashes, original archive hash and historical file preservation'])
    (out / 'delivery_validation.json').write_text(json.dumps(result, indent=2) + '\n')
    paths = [p for p in out.rglob('*') if p.is_file() and p.name != 'artifact_hashes.json' and p.suffix != '.log']
    paths += list(Path('scripts').glob('*mlp_behavior*.py'))
    paths += [Path('src/triage/behavior_evidence.py'), Path('src/triage/behavior_features.py'), Path('tests/test_mlp_behavior_experiment.py')]
    manifest = dict(note='SHA-256, paths relative to repository; excludes this manifest and mutable execution logs.',
                    artifacts={str(p): digest(p) for p in sorted(set(paths))})
    (out / 'artifact_hashes.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, default=Path('results/mlp_behavior_history10_experiment'))
    validate(parser.parse_args().out)
