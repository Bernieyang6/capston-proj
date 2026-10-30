"""Explicit lossless storage cleanup for the final temporal comparison."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'results/temporal_final'


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def usage(path):
    return int(subprocess.check_output(['du', '-s', '-B1', str(path)], text=True).split()[0])


def main(stage):
    DEST.mkdir(parents=True, exist_ok=True)
    manifest = DEST / 'cleanup_manifest.json'
    if manifest.exists():
        record = json.loads(manifest.read_text())
    else:
        tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
        record = {'head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  'initial_status': subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True),
                  'repository_before_bytes': usage(ROOT), 'filesystem_free_before_bytes': shutil.disk_usage(ROOT).free,
                  'tracked_hashes': {p: sha(ROOT/p) for p in tracked if p}, 'actions': [],
                  'retained': ['All three repository/study/plotting environments: distinct dependencies and historical checks',
                               'All incident exports and reviewed case exports: existing viewer/validation inputs',
                               'All prior numerical results, notes, figures, protocols and recovery checkpoints',
                               'All credentials, configuration, source and Git history']}
    def save():
        manifest.write_text(json.dumps(record, indent=2)+'\n')
    def remove(path, replacement, command, reason):
        if not path.exists():
            return
        relative = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
        assert relative not in record['tracked_hashes']
        item = {'path': relative, 'bytes': path.stat().st_size if path.is_file() else usage(path),
                'tracked': False, 'reason': reason, 'retained_replacement': replacement,
                'restore_command_from_repo_root': command, 'status': 'planned'}
        if path.is_file():
            item['sha256'] = sha(path)
        record['actions'].append(item)
        save()
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
        item['status'] = 'removed'
        save()
    if stage == 'initial':
        save()
        predictions = ROOT/'outputs/model_only/predictions.jsonl'
        archive = ROOT/'results/model_only/predictions.jsonl.gz'
        if predictions.exists():
            with gzip.open(archive, 'rb') as f:
                assert hashlib.file_digest(f, 'sha256').hexdigest() == sha(predictions)
            remove(predictions, str(archive.relative_to(ROOT)),
                   'gzip -dc results/model_only/predictions.jsonl.gz > outputs/model_only/predictions.jsonl',
                   'Byte-identical validated compressed final predictions retained; new analysis reads gzip directly.')
        rebuilt = ROOT/'outputs/model_only/windows_1s_rebuilt.jsonl'
        if rebuilt.exists():
            assert sha(rebuilt) == sha(ROOT/'data/processed/windows_1s.jsonl')
            remove(rebuilt, 'data/processed/windows_1s.jsonl',
                   'cp data/processed/windows_1s.jsonl outputs/model_only/windows_1s_rebuilt.jsonl',
                   'Byte-identical rebuilt intermediate; original input and full rebuild provenance retained.')
        remove(Path.home()/'.cache/pip', 'Installed environments and dependency lockfiles',
               'No restoration needed; pip recreates cache on future downloads.', 'Disposable package-download cache; no installed packages removed.')
    elif stage == 'archive':
        archive = ROOT/'data/raw/ait_ads_original_exports.tar.gz'
        files = sorted((ROOT/'data/raw/ait_ads').glob('*.json'))
        assert len(files) == 16
        identities = {str(p.relative_to(ROOT)): {'bytes': p.stat().st_size, 'sha256': sha(p)} for p in files}
        if not archive.exists():
            temporary = archive.with_suffix('.gz.partial')
            with tarfile.open(temporary, 'w:gz', compresslevel=6) as tar:
                for p in files:
                    tar.add(p, arcname=str(p.relative_to(ROOT)), recursive=False)
            temporary.replace(archive)
        with tarfile.open(archive, 'r:gz') as tar:
            assert set(tar.getnames()) == set(identities)
            for member in tar:
                with tar.extractfile(member) as f:
                    assert hashlib.file_digest(f, 'sha256').hexdigest() == identities[member.name]['sha256']
                assert member.size == identities[member.name]['bytes']
        record['raw_archive'] = {'path': str(archive.relative_to(ROOT)), 'bytes': archive.stat().st_size,
                                 'sha256': sha(archive), 'members': identities, 'all_member_hashes_match': True,
                                 'origin': 'Local lossless preservation archive of the 16 original exports; not an upstream downloaded archive.',
                                 'restoration': 'tar -xzf data/raw/ait_ads_original_exports.tar.gz -C .'}
        save()
    elif stage == 'final':
        validation = json.loads((DEST/'validation.json').read_text())
        assert validation['passed']
        assert json.loads((DEST/'analysis_validation.json').read_text())['passed']
        assert sha(DEST/'predictions.jsonl.gz') == validation['predictions_sha256']
        assert sha(DEST/'metrics.json') == validation['metrics_sha256']
        archive = record['raw_archive']
        assert sha(ROOT/archive['path']) == archive['sha256']
        for name, identity in archive['members'].items():
            p = ROOT/name
            if p.exists():
                assert sha(p) == identity['sha256']
                remove(p, archive['path'], archive['restoration'],
                       'Original bytes verified inside retained lossless archive; final analysis/validation finished. Restore before historical full-source checks.')
        for folder in ['scripts/__pycache__', 'tests/__pycache__', 'src/triage/__pycache__', '.pytest_cache']:
            remove(ROOT/folder, 'Source and test files', 'Recreated automatically by Python/pytest.', 'Disposable bytecode/test cache.')
    record['repository_after_'+stage+'_bytes'] = usage(ROOT)
    record['filesystem_free_after_'+stage+'_bytes'] = shutil.disk_usage(ROOT).free
    save()
    print(json.dumps({k:v for k,v in record.items() if k.startswith(('repository_', 'filesystem_'))}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['initial', 'archive', 'final'])
    main(parser.parse_args().stage)
