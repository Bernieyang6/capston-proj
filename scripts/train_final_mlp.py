"""Fit exactly one frozen seed-0 MLP on all development targets and export it."""
import argparse
from collections import Counter
import gzip
import importlib.metadata
import json
from pathlib import Path
import platform
import shutil
import time

import joblib
import numpy as np
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from threadpoolctl import threadpool_limits

from triage.final_mlp import assemble_features, file_hash, ordered_features
from triage.rich_features import DetectorVocabulary
from triage.ml_features import FEATURE_NAMES
from triage.targeted_behavior import NAMES


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')


def load_training(config):
    base_path, extra_path, tokens_path = map(Path, config['training_input_paths'])
    with np.load(base_path, allow_pickle=False) as z:
        base = {k: z[k] for k in ('current', 'history', 'scenario', 'second', 'label', 'original_names')}
    with np.load(extra_path, allow_pickle=False) as z:
        for key in ('scenario', 'second', 'label'):
            np.testing.assert_array_equal(z[key], base[key])
        assert z['names'].tolist() == NAMES == config['additional_features']
        extra = z['candidate'].copy()
    assert base['original_names'].tolist() == list(FEATURE_NAMES)
    assert len(base['label']) == config['targets'] == 8020
    assert sorted(set(base['label'])) == config['classes']
    assert sorted(set(base['scenario'])) == config['scenarios']
    tokens = [json.loads(line) for line in gzip.open(tokens_path, 'rt')]
    assert [(r['scenario'], r['second']) for r in tokens] == list(zip(base['scenario'], base['second']))
    return base, extra, tokens


def train(config_path, out):
    config = json.loads(config_path.read_text())
    if out.exists():
        raise ValueError('Artifact directory exists; choose a fresh directory')
    if config['condition'] != 'targeted' or config['final_seed'] != 0 or config['parameters']['hidden_layer_sizes'] != [64, 32]:
        raise ValueError('This exporter implements the frozen B configuration only')
    assert config['parameters']['random_state'] == config['final_seed']
    assert {p: importlib.metadata.version(p) for p in config['packages']} == config['packages']
    assert platform.python_version() == config['python']
    original = json.loads(Path('results/mlp_targeted_behavior_experiment/config.json').read_text())
    # Input hashes were frozen in the experiment; refuse changed training inputs.
    for path in config['training_input_paths']:
        assert file_hash(path) == original['source_sha256'][path], path
    assert config['parameters'] == original['parameters'] and config['epochs'] == original['epochs']
    base, extra, tokens = load_training(config)
    vocab = DetectorVocabulary(max_features=config['vocabulary']['max_features'], min_windows=config['vocabulary']['min_windows'])
    vocab.fit([dict(Counter(r['current']) + Counter(r['history'])) for r in tokens])
    x = assemble_features(base['current'], base['history'], tokens, extra, vocab)
    names = ordered_features(vocab)
    y = base['label']
    scaler = StandardScaler().fit(np.log1p(x))
    tx = scaler.transform(np.log1p(x))
    params = dict(config['parameters'])
    params['hidden_layer_sizes'] = tuple(params['hidden_layer_sizes'])
    estimator = MLPClassifier(**params)
    weights = compute_sample_weight('balanced', y)
    started = time.perf_counter()
    with threadpool_limits(limits=1):
        for _ in range(config['epochs']):
            estimator.partial_fit(tx, y, classes=config['classes'], sample_weight=weights)
        scores = estimator.predict_proba(tx)
    fit_seconds = time.perf_counter() - started
    assert len(estimator.loss_curve_) == 150
    assert estimator.classes_.tolist() == config['classes']
    out.mkdir(parents=True)
    bundle = dict(estimator=estimator, scaler=scaler, vocabulary=vocab, feature_names=names)
    joblib.dump(bundle, out / 'model.joblib', compress=3)
    reloaded = joblib.load(out / 'model.joblib')
    with threadpool_limits(limits=1):
        np.testing.assert_array_equal(scores, reloaded['estimator'].predict_proba(reloaded['scaler'].transform(np.log1p(x))))
    shutil.copyfile(config_path, out / 'configuration.json')
    write_json(out / 'feature_names.json', names)
    write_json(out / 'class_labels.json', config['classes'])
    write_json(out / 'vocabulary.json', dict(names=vocab.names, known=sorted(vocab.known), document_frequency=vocab.document_frequency))
    (out / 'requirements-inference.txt').write_text(''.join(f'{p}=={v}\n' for p, v in config['packages'].items()))
    source = Path('src/triage')
    shutil.copytree(source, out / 'src/triage', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    count = Counter(y)
    manifest = dict(model_version=config['model_version'], configuration_sha256=file_hash(config_path),
        classes=config['classes'], input_dimensions=x.shape[1], hidden_layers=[64, 32],
        parameters=sum(v.size for v in estimator.coefs_) + sum(v.size for v in estimator.intercepts_),
        training_targets=len(y), training_scenarios=config['scenarios'], training_class_support=dict(count),
        training_seed=0, epochs=config['epochs'], vocabulary_fit='All labeled development targets; current/history union documents',
        scaler_fit='log1p of all labeled development target vectors',
        class_weights={k: len(y) / (len(count) * v) for k, v in count.items()},
        full_data_fit_is_evaluation=False, training_seconds=fit_seconds, training_loss_curve=list(map(float, estimator.loss_curve_)),
        python=platform.python_version(), packages=config['packages'], limitations=config['limitations'],
        training_scope=config['final_fit_scope'], environment_difference=config['environment_difference'],
        input_schema='JSONL envelopes: scenario (nonempty string), source (wazuh/aminer/other), raw (original object); optional member/object_position locators. Target JSONL: scenario, second (integer epoch). Complete export or complete union of requested [t-10,t+1) contexts required. Nonempty current seconds only.',
        inference_source_sha256={p.name: file_hash(p) for p in sorted(source.glob('*.py'))},
        training_source_sha256={str(p): file_hash(p) for p in [Path(__file__), config_path]},
        data_sha256={p: file_hash(p) for p in [*config['training_input_paths'], 'data/processed/windows_1s.jsonl',
            'data/raw/ait_ads/labels.csv', 'data/raw/ait_ads_original_exports.tar.gz']},
        artifact_sha256={p.name: file_hash(p) for p in out.iterdir() if p.is_file()},
        verification=dict(save_load_scores_exact=True, targets_checked=len(y)))
    write_json(out / 'manifest.json', manifest)
    print(f'Final fit: {len(y)} targets, {x.shape[1]} inputs, {manifest["parameters"]} parameters, {fit_seconds:.2f}s; save/load exact')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=Path('configs/final_mlp_v1.json'))
    parser.add_argument('--out', type=Path, default=Path('models/final_mlp_v1'))
    args = parser.parse_args()
    train(args.config, args.out)
