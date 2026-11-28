"""Bundle the verified local model, portable source, evidence and usage example."""
import argparse
import gzip
import json
from pathlib import Path
import shutil
import tarfile

from triage.final_mlp import file_hash, load_model


def package(model, results, archive):
    if archive.exists():
        raise ValueError('Archive exists; choose a new path')
    load_model(model)
    validation = json.loads((results / 'validation.json').read_text())
    assert validation['passed'] and validation['model_sha256'] == file_hash(model / 'model.joblib')
    test_summary = json.loads((results / 'test_summary.json').read_text())
    assert test_summary['focused_tests']['failed'] == 0
    shutil.copyfile(results / 'INFERENCE.md', model / 'README.md')
    for name in ('SELECTION.md', 'REPRODUCE.md', 'validation.json', 'raw_validation.json',
                 'reconstruction.json', 'test_summary.json'):
        shutil.copyfile(results / name, model / name)
    for path in results.glob('*.csv'):
        shutil.copyfile(path, model / path.name)
    shutil.copytree(results / 'example', model / 'example', dirs_exist_ok=True)
    manifest_path = model / 'manifest.json'
    manifest = json.loads(manifest_path.read_text())
    manifest['artifact_sha256'] = {p.relative_to(model).as_posix(): file_hash(p)
        for p in sorted(model.rglob('*')) if p.is_file() and p != manifest_path and '__pycache__' not in p.parts}
    manifest['delivery_validation_sha256'] = file_hash(model / 'validation.json')
    manifest_path.write_text(json.dumps(manifest, indent=2, allow_nan=False) + '\n')
    load_model(model)
    # Deterministic ownership/timestamps; source files and estimator are unchanged.
    with archive.open('xb') as output, gzip.GzipFile(filename='', fileobj=output, mode='wb', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w|') as tar:
            for path in sorted(model.rglob('*')):
                if not path.is_file() or '__pycache__' in path.parts:
                    continue
                info = tar.gettarinfo(str(path), arcname=f'{model.name}/{path.relative_to(model)}')
                info.uid = info.gid = 0
                info.uname = info.gname = ''
                info.mtime = 0
                with path.open('rb') as f:
                    tar.addfile(info, f)
    receipt = dict(archive=str(archive), sha256=file_hash(archive), bytes=archive.stat().st_size,
                   model_sha256=file_hash(model / 'model.joblib'), manifest_sha256=file_hash(manifest_path),
                   contents='Single classifier, preprocessing, ordered features/classes, config, pinned dependencies, source, example and all-phase evaluation evidence')
    (results / 'package.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, default=Path('models/final_mlp_v1'))
    parser.add_argument('--results', type=Path, default=Path('results/final_mlp_selection'))
    parser.add_argument('--archive', type=Path, default=Path('models/final_mlp_v1.tar.gz'))
    args = parser.parse_args()
    package(args.model, args.results, args.archive)
