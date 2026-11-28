"""Frozen ten-class MLP inference from retained alert envelopes.

Only raw observations enter extraction. Labels, canonical overrides and caller
supplied feature values are ignored. See models/final_mlp_v1/README.md for schema.
"""
from collections import Counter
import gzip
import hashlib
import importlib.metadata
import json
from pathlib import Path

import joblib
import numpy as np
from threadpoolctl import threadpool_limits

from .deduplicate import alert_fingerprint
from .ml_features import FEATURE_NAMES, add_alert, empty_features, timestamp_second
from .normalize import normalize_alert
from .rich_evidence import detector_fields
from .targeted_behavior import FIELDS, NAMES, extract, target_features
from .rich_features import detector_token

VERSION = 'final-mlp-v1'
INPUT_KINDS = ('complete-export', 'complete-context', 'fixture')


def file_hash(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def jsonl_records(path):
    """Read envelopes {scenario, source, raw}; optional original locators."""
    path = Path(path)
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt', encoding='utf-8') as f:
        for position, line in enumerate(f, 1):
            record = json.loads(line)
            record.setdefault('member', str(path))
            record.setdefault('object_position', position)
            yield record


def target_keys(targets):
    keys = []
    for target in targets:
        scenario, second = target.get('scenario'), target.get('second')
        if not isinstance(scenario, str) or not scenario or type(second) is not int:
            raise ValueError('Targets require a nonempty scenario and integer epoch second')
        keys.append((scenario, second))
    if not keys or len(set(keys)) != len(keys):
        raise ValueError('Targets must be nonempty and unique within scenario')
    return keys


def _validate_raw(raw):
    """Missing fields are valid; reject malformed container types explicitly.

    Keep the historical extractor unchanged. Invalid CPU numeric observations
    follow its existing missingness behavior; malformed schemas fail closed.
    """
    if not isinstance(raw, dict):
        raise ValueError('raw must be a JSON object')
    for key in ('LogData', 'rule', 'data', 'AnalysisComponent'):
        if key in raw and not isinstance(raw[key], dict):
            raise ValueError(f'raw.{key} must be an object when present')
    if 'full_log' in raw and not isinstance(raw['full_log'], str):
        raise ValueError('raw.full_log must be a string when present')
    logs = raw.get('LogData', {}).get('RawLogData', [])
    if not isinstance(logs, list) or not all(isinstance(x, str) for x in logs):
        raise ValueError('RawLogData must be a list of strings when present')
    if 'alert' in raw.get('data', {}) and not isinstance(raw['data']['alert'], dict):
        raise ValueError('raw.data.alert must be an object when present')


def build_context(records, *, input_kind, targets=None):
    """Aggregate retained raw alerts with exact historical normalization/dedup.

    Completeness is caller-declared, not inferred from absent observations.
    Memory is bounded by observed seconds and exact-raw fingerprints; raw
    payloads are not retained. Evidence samples do not limit feature counts.
    """
    if input_kind not in INPUT_KINDS:
        raise ValueError('Incomplete exports are unsupported; declare complete-export or complete-context')
    wanted = None
    if targets is not None:
        wanted = {(s, u) for s, t in target_keys(targets) for u in range(t - 10, t + 1)}
    seconds, seen = {}, set()
    counts = Counter()
    for record in records:
        s, source = record.get('scenario'), record.get('source')
        raw = record.get('raw')
        if not isinstance(s, str) or not s or source not in ('wazuh', 'aminer', 'other'):
            raise ValueError('Each envelope requires scenario and source (wazuh/aminer/other)')
        _validate_raw(raw)
        counts['input_records'] += 1
        fingerprint = alert_fingerprint({'raw': raw})
        key = (s, fingerprint)
        if key in seen:
            counts['duplicates_removed'] += 1
            continue
        seen.add(key)
        alert = normalize_alert(raw, source, s)
        if not alert['timestamp']:
            raise ValueError(f'Missing/invalid wrapper timestamp in {s}, record {counts["input_records"]}')
        t = timestamp_second(alert['timestamp'])
        key = s, t
        counts['retained_records'] += 1
        if wanted is not None and key not in wanted:
            continue
        counts['context_records'] += 1
        sec = seconds.setdefault(key, dict(counts=empty_features(), tokens=Counter(),
            targeted=dict.fromkeys(FIELDS, 0.0), evidence=[], semantic_evidence=[], parse_counts=Counter()))
        add_alert(sec['counts'], alert)
        sec['tokens'][detector_token(source, detector_fields(raw))] += 1
        values, audit = extract(raw, source)
        for k, v in values.items():
            sec['targeted'][k] = max(sec['targeted'][k], v)
        for k in ('request', 'cpu_record', 'invalid_cpu', 'ambiguous_logs'):
            sec['parse_counts'][k] += int(audit[k])
        reference = dict(scenario=s, second=t, source=source, raw_sha256=fingerprint,
                         member=record.get('member'), object_position=record.get('object_position'))
        if len(sec['evidence']) < 3:
            sec['evidence'].append(reference)
        # Retain a witness for each semantic maximum/availability flag.
        for field, value in values.items():
            if value and not any(r['field'] == field and r['value'] >= value for r in sec['semantic_evidence']):
                sec['semantic_evidence'] = [r for r in sec['semantic_evidence'] if r['field'] != field]
                sec['semantic_evidence'].append(dict(reference, field=field, value=value))
    return dict(seconds=seconds, input_kind=input_kind, audit=dict(counts))


def ordered_features(vocabulary):
    return ([f'current_{n}' for n in FEATURE_NAMES] + [f'current_detector_{n}' for n in vocabulary.names]
            + [f'history_{n}' for n in FEATURE_NAMES] + [f'history_detector_{n}' for n in vocabulary.names] + list(NAMES))


def context_rows(context, targets):
    keys = target_keys(targets)
    seconds = context['seconds']
    semantic = {key: sec['targeted'] for key, sec in seconds.items()}
    current, history, tokens, extra, metadata = [], [], [], [], []
    for s, t in keys:
        if (s, t) not in seconds:
            raise ValueError(f'No current alerts for {s}/{t}; empty targets are outside the evaluated population')
        current.append(seconds[s, t]['counts'])
        h = np.zeros(len(FEATURE_NAMES), dtype=np.int64)
        ht = Counter()
        info, refs = {}, []
        for scope, interval in [('current', range(t, t + 1)), ('history', range(t - 10, t))]:
            observed, alerts, parse = 0, 0, Counter()
            for u in interval:
                sec = seconds.get((s, u))
                if sec is None:
                    continue
                observed += 1
                alerts += sec['counts'][0]
                parse.update(sec['parse_counts'])
                if scope == 'history':
                    h += sec['counts']
                    ht.update(sec['tokens'])
                refs.extend(dict(r, scope=scope) for r in sec['evidence'])
                refs.extend(dict(r, scope=scope) for r in sec['semantic_evidence'])
            info[scope] = dict(observed_seconds=observed, alert_count=alerts, parsing=dict(parse))
        history.append(h)
        tokens.append(dict(current=dict(seconds[s, t]['tokens']), history=dict(ht)))
        values = target_features(semantic, s, t)
        extra.append(values)
        info['semantic_features'] = dict(zip(NAMES, values))
        info['input_completeness_declaration'] = context['input_kind']
        info['absence_interpretation'] = 'No retained observation; not evidence of inactivity, execution failure or benign behavior.'
        metadata.append(dict(feature_availability=info, evidence_references=refs,
            evidence_reference_policy='First three retained records per observed second plus witnesses for each nonzero semantic maximum. Features use all records; references are not causal attribution.'))
    return np.asarray(current), np.asarray(history), tokens, np.asarray(extra), metadata


def assemble_features(current, history, tokens, extra, vocabulary):
    dc, _ = vocabulary.transform([r['current'] for r in tokens])
    dh, _ = vocabulary.transform([r['history'] for r in tokens])
    x = np.column_stack([current, dc, history, dh, extra])
    if x.shape[1] != len(ordered_features(vocabulary)) or not np.isfinite(x).all() or np.any(x < 0):
        raise ValueError('Invalid feature matrix')
    return x


def load_model(directory):
    """Load a trusted local artifact after checking hashes, versions and mapping.

    Joblib uses pickle: only load packages from trusted sources. SHA256 detects
    accidental corruption, not an attacker who replaces the entire package.
    """
    directory = Path(directory)
    manifest = json.loads((directory / 'manifest.json').read_text())
    for name, expected in manifest['artifact_sha256'].items():
        if file_hash(directory / name) != expected:
            raise ValueError(f'Artifact checksum mismatch: {name}')
    for name, expected in manifest['packages'].items():
        if importlib.metadata.version(name) != expected:
            raise ValueError(f'Package mismatch for {name}; use requirements-inference.txt')
    for relative, expected in manifest['inference_source_sha256'].items():
        local = Path(__file__).parent / relative
        if file_hash(local) != expected:
            raise ValueError(f'Inference source mismatch: {relative}')
    bundle = joblib.load(directory / 'model.joblib')
    names = json.loads((directory / 'feature_names.json').read_text())
    classes = json.loads((directory / 'class_labels.json').read_text())
    if names != ordered_features(bundle['vocabulary']) or names != bundle['feature_names']:
        raise ValueError('Feature order mismatch')
    if classes != bundle['estimator'].classes_.tolist() or classes != manifest['classes']:
        raise ValueError('Class mapping mismatch')
    if bundle['scaler'].n_features_in_ != len(names) or bundle['estimator'].n_features_in_ != len(names):
        raise ValueError('Input width mismatch')
    bundle['manifest'] = manifest
    return bundle


def model_scores(model, x, feature_names):
    if feature_names != model['feature_names']:
        raise ValueError('Feature order differs from the frozen model')
    x = np.asarray(x, dtype=float)
    if x.ndim != 2 or x.shape[1] != len(feature_names) or not np.isfinite(x).all() or np.any(x < 0):
        raise ValueError('Invalid input feature matrix')
    with threadpool_limits(limits=1):
        return model['estimator'].predict_proba(model['scaler'].transform(np.log1p(x)))


def predict_context(model, context, targets):
    targets = list(targets)
    current, history, tokens, extra, metadata = context_rows(context, targets)
    vocab = model['vocabulary']
    x = assemble_features(current, history, tokens, extra, vocab)
    scores = model_scores(model, x, ordered_features(vocab))
    classes = model['estimator'].classes_.tolist()
    result = []
    for i, (s, t) in enumerate(target_keys(targets)):
        for scope in ('current', 'history'):
            _, audit = vocab.transform([tokens[i][scope]])
            metadata[i]['feature_availability'][scope]['detectors'] = audit
        result.append(dict(scenario=s, target_start=t, target_end=t + 1, prediction_time=t + 1,
            history_start=t - 10, history_end=t, predicted_phase=classes[int(np.argmax(scores[i]))],
            model_scores=dict(zip(classes, scores[i].tolist())), score_interpretation='Uncalibrated model scores',
            model_version=VERSION, configuration_sha256=model['manifest']['configuration_sha256'], **metadata[i]))
    return result


def predict_records(model, records, targets, *, input_kind):
    targets = list(targets)
    return predict_context(model, build_context(records, input_kind=input_kind, targets=targets), targets)


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--alerts', type=Path, required=True, help='JSONL or .jsonl.gz retained raw envelopes')
    parser.add_argument('--targets', type=Path, required=True, help='JSONL: scenario and integer second')
    parser.add_argument('--input-kind', choices=INPUT_KINDS, required=True)
    parser.add_argument('--output', type=Path, required=True, help='New JSONL output; existing files refused')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Output exists; choose a new path')
    model = load_model(args.model)
    targets = [json.loads(line) for line in args.targets.read_text().splitlines()]
    predictions = predict_records(model, jsonl_records(args.alerts), targets, input_kind=args.input_kind)
    with args.output.open('x') as f:
        for prediction in predictions:
            f.write(json.dumps(prediction, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
