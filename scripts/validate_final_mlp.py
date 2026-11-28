"""Validate the delivered artifact and re-extract all 8,020 target contexts."""
import argparse
from collections import Counter
import json
from pathlib import Path
import tarfile
import time

import numpy as np
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from triage.final_mlp import (assemble_features, build_context, context_rows, file_hash,
    load_model, model_scores, ordered_features, predict_context)
from triage.ml_features import timestamp_second
from triage.normalize import normalize_alert
from train_final_mlp import load_training, write_json
from select_final_mlp import reconstruct


def validate(model_dir, out, reuse_raw=False):
    out.mkdir(parents=True, exist_ok=True)
    reconstruct(out)
    model = load_model(model_dir)
    cfg = json.loads((model_dir / 'configuration.json').read_text())
    base, extra, tokens = load_training(cfg)
    targets = [dict(scenario=str(s), second=int(t)) for s, t in zip(base['scenario'], base['second'])]
    original_manifest = json.loads((out / 'historical_hashes.json').read_text())
    for path, expected in original_manifest.items():
        assert file_hash(path) == expected, path
    archive = Path('data/raw/ait_ads_original_exports.tar.gz')
    old_audit = json.loads(Path('results/mlp_targeted_behavior_experiment/audit.json').read_text())
    archive_hash = file_hash(archive)
    assert archive_hash == old_audit['archive_sha256'] == model['manifest']['data_sha256'][str(archive)]
    cache_path, raw_audit_path = out / 'raw_features_checked.npz', out / 'raw_validation.json'
    if reuse_raw:
        # Only reuse a previously checked extraction with exactly this archive,
        # exact source code and cache hash; changed extraction requires a new run.
        raw_audit = json.loads(raw_audit_path.read_text())
        assert raw_audit['archive_sha256'] == archive_hash
        assert raw_audit['source_sha256'] == model['manifest']['inference_source_sha256']
        assert raw_audit['cache_sha256'] == file_hash(cache_path)
        with np.load(cache_path, allow_pickle=False) as z:
            x = z['x'].copy()
        raw_checks = raw_audit
    else:
        example_i = int(np.flatnonzero(extra[:, 1])[0])
        example_target = targets[example_i]
        examples = out / 'example'
        examples.mkdir(exist_ok=True)
        with (examples / 'targets.jsonl').open('w') as f:
            f.write(json.dumps(example_target) + '\n')
        example_records = []

        def raw_records():
            n = 0
            with tarfile.open(archive, 'r|gz') as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    name = member.name.removeprefix('./')
                    scenario, source = Path(name).stem.rsplit('_', 1)
                    for pos, line in enumerate(tar.extractfile(member), 1):
                        raw = json.loads(line)
                        record = dict(scenario=scenario, source=source, raw=raw, member=name, object_position=pos)
                        if scenario == example_target['scenario']:
                            second = timestamp_second(normalize_alert(raw, source, scenario)['timestamp'])
                            if example_target['second'] - 10 <= second <= example_target['second']:
                                example_records.append(record)
                        n += 1
                        if n % 250000 == 0:
                            print(f'Re-extracted {n:,} archive records', flush=True)
                        yield record

        context = build_context(raw_records(), input_kind='complete-export', targets=targets)
        current, history, rebuilt_tokens, rebuilt_extra, _ = context_rows(context, targets)
        np.testing.assert_array_equal(current, base['current'])
        np.testing.assert_array_equal(history, base['history'])
        np.testing.assert_array_equal(rebuilt_extra, extra)
        assert rebuilt_tokens == [{k: r[k] for k in ('current', 'history')} for r in tokens]
        assert context['audit']['input_records'] == old_audit['raw_records']
        assert context['audit']['retained_records'] == old_audit['retained_records']
        assert context['audit']['context_records'] == old_audit['context_records']
        x = assemble_features(current, history, rebuilt_tokens, rebuilt_extra, model['vocabulary'])
        np.savez_compressed(cache_path, x=x)
        raw_checks = dict(passed=True, archive_sha256=archive_hash,
            source_sha256=model['manifest']['inference_source_sha256'], cache_sha256=file_hash(cache_path),
            targets=len(targets), feature_cells=int(x.size), all_original_current_history_counts_equal=True,
            all_original_detector_dictionaries_equal=True, all_targeted_features_equal=True, **context['audit'])
        write_json(raw_audit_path, raw_checks)
        with (examples / 'alerts.jsonl').open('w') as f:
            for record in example_records:
                f.write(json.dumps(record) + '\n')
        predictions = predict_context(model, context, [example_target])
        with (examples / 'expected_prediction.jsonl').open('w') as f:
            f.write(json.dumps(predictions[0]) + '\n')
    np.testing.assert_array_equal(x, assemble_features(base['current'], base['history'], tokens, extra, model['vocabulary']))
    independent_df = Counter(k for r in tokens for k in set(r['current']) | set(r['history']) if not k.endswith(':MISSING'))
    assert model['vocabulary'].document_frequency == dict(sorted(independent_df.items()))
    independent_scaler = StandardScaler().fit(np.log1p(x))
    np.testing.assert_array_equal(independent_scaler.mean_, model['scaler'].mean_)
    np.testing.assert_array_equal(independent_scaler.scale_, model['scaler'].scale_)
    assert model['scaler'].n_samples_seen_ == 8020
    names = ordered_features(model['vocabulary'])
    scores = model_scores(model, x, names)
    # Compare every row, including rare classes and all scenarios; no best-seed test.
    with threadpool_limits(limits=1):
        individual = np.vstack([model['estimator'].predict_proba(model['scaler'].transform(np.log1p(row[None, :]))) for row in x])
    np.testing.assert_allclose(scores, individual, rtol=1e-12, atol=1e-14)
    np.testing.assert_array_equal(scores.argmax(1), individual.argmax(1))
    np.testing.assert_allclose(scores.sum(1), 1, rtol=0, atol=1e-12)
    assert scores.shape == (8020, 10)
    # Save final-fit predictions only as reproducibility evidence, never test metrics.
    np.savez_compressed(out / 'final_fit_model_scores.npz', model_scores=scores, classes=np.array(cfg['classes']),
                        scenario=base['scenario'], second=base['second'])
    times = []
    sample = np.linspace(0, len(x) - 1, 128, dtype=int)
    model_scores(model, x[:1], names)
    for i in sample:
        start = time.perf_counter_ns()
        model_scores(model, x[i:i+1], names)
        times.append((time.perf_counter_ns() - start) / 1e6)
    for path, expected in original_manifest.items():
        assert file_hash(path) == expected, path
    checks = dict(passed=True, targets=8020, classes=10, heldout_predictions_reconstructed=72180,
        selected_candidate_heldout_predictions=24060, raw_extraction=raw_checks,
        full_data_vocabulary_and_scaler_reconstructed=True, exact_save_load_scores=model['manifest']['verification'],
        batch_individual_predictions_equal=8020, batch_individual_scores_max_absolute_difference=float(np.max(np.abs(scores-individual))),
        score_comparison_tolerance=dict(rtol=1e-12, atol=1e-14), historical_files_unchanged=len(original_manifest),
        inference_only_latency_ms=dict(n=128, median=float(np.median(times)), p95=float(np.percentile(times, 95)),
            scope='Preloaded artifact and prebuilt one-row features: log1p, scaler, MLP scores and thread limiting. Excludes parsing, history construction, I/O and waiting for t+1. Local measurement, not an online SLA.'),
        model_sha256=file_hash(model_dir / 'model.joblib'), training_scores_are_test_results=False)
    write_json(out / 'validation.json', checks)
    print('Final validation passed: all 8020 raw feature rows and batch/individual predictions; historical files unchanged', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, default=Path('models/final_mlp_v1'))
    parser.add_argument('--out', type=Path, default=Path('results/final_mlp_selection'))
    parser.add_argument('--reuse-raw', action='store_true', help='Reuse only the hash-verified extraction from this exact source/archive')
    args = parser.parse_args()
    validate(args.model, args.out, args.reuse_raw)
