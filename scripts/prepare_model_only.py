"""Reconcile fixed current-second inputs without modifying historical artifacts."""
import json
from pathlib import Path

from build_window_features import build
from validate_model_comparison import validate
from triage.label import load_intervals
from triage.ml_features import window_label
from triage.model_comparison import load_windows, sha256
from triage.frozen_spec import verify_manifest


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    baseline = json.loads(Path('results/model_comparison.json').read_text())
    manifest = json.loads(Path('results/frozen_candidates_v1.json').read_text())
    prior = json.loads(Path('results/rich_evidence_audit.json').read_text())
    inputs = {}
    for p, identity in manifest['source_identities'].items():
        if p.startswith('data/raw/') or p == 'data/processed/windows_1s.jsonl':
            actual = sha256(Path(p))
            if actual != identity['sha256']:
                raise ValueError(f'Frozen input mismatch: {p}')
            inputs[p] = actual
    for scenario, audit in prior['joins'].items():
        p = Path(f'outputs/ait_ads/{scenario}_incidents.json')
        if sha256(p) != audit['cards_sha256']:
            raise ValueError(f'Previously raw-reconciled cards changed: {p}')
        inputs[str(p)] = sha256(p)
    rebuilt = out / 'windows_1s_rebuilt.jsonl'
    support = build(Path('outputs/ait_ads'), Path('data/raw/ait_ads/labels.csv'), rebuilt)
    original = Path('data/processed/windows_1s.jsonl')
    if sha256(rebuilt) != sha256(original) or sha256(original) != baseline['windows_sha256']:
        raise ValueError('One-second rebuild does not reproduce baseline bytes')
    data = load_windows(original)
    intervals = load_intervals(Path('data/raw/ait_ads/labels.csv'))
    for rows in intervals.values():
        if any(a[1] > b[0] for a, b in zip(rows, rows[1:])):
            raise ValueError('Overlapping phase intervals')
    for line in original.open():
        row = json.loads(line)
        if row['label'] != window_label(row['scenario'], row['window_start_epoch'], intervals):
            raise ValueError('Label differs from full interval containment')
    if data.population != baseline['window_population'] or data.scenario_population != baseline['scenario_population']:
        raise ValueError('Baseline support mismatch')
    historical = validate(original, Path('results/model_comparison.json'),
                          Path('outputs/model_comparison/predictions.jsonl'), rebuilt)
    frozen = {'passed': True}
    try:
        verify_manifest(manifest, Path.cwd())
    except ValueError as exc:
        frozen = {'passed': False, 'reason': str(exc), 'expectations_modified': False}
    for scenario, counts in support.items():
        if counts['alerts'] != prior['joins'][scenario]['retained_alerts']:
            raise ValueError('Retained alert counts differ')
    result = {'passed': True, 'input_sha256': inputs, 'population': data.population,
              'scenario_support': support, 'raw_reconciliation': prior['joins'],
              'raw_reconciliation_scope': 'Reuse prior full raw/canonical multiset audit only after checking every raw export and card hash; rebuild every current count vector and recheck every label now.',
              'prior_raw_audit_sha256': sha256(Path('results/rich_evidence_audit.json')),
              'raw_records': sum(a['raw_records'] for a in prior['joins'].values()),
              'retained_alerts': sum(a['retained_alerts'] for a in prior['joins'].values()),
              'rebuilt_sha256': sha256(rebuilt), 'historical_prediction_validation': historical,
              'historical_frozen_environment_check': frozen}
    (out / 'input_audit.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({k: result[k] for k in ('passed','raw_records','retained_alerts','historical_frozen_environment_check')}, indent=2))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=Path('outputs/model_only'))
    main(parser.parse_args().output_dir)
