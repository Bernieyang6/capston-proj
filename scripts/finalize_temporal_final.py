"""Package verified final artifacts and storage receipt; never fit a model."""
import json
from pathlib import Path
import subprocess
from triage import temporal_final as study


def usage():
    return int(subprocess.check_output(['du','-s','-B1','.']).split()[0])


def main():
    out = study.OUT
    for name in ['validation.json','analysis_validation.json']:
        assert study.read_json(out/name)['passed']
    validation = study.read_json(out/'validation.json')
    assert study.reference.sha256(out/'predictions.jsonl.gz') == validation['predictions_sha256']
    assert study.reference.sha256(out/'metrics.json') == validation['metrics_sha256']
    cleanup = study.read_json(out/'cleanup_manifest.json')
    protocol = study.read_json(out/'protocol.json')
    assert study.reference.sha256(Path(cleanup['raw_archive']['path'])) == cleanup['raw_archive']['sha256']
    for path,identity in cleanup['raw_archive']['members'].items():
        assert identity['sha256'] == protocol['input_hashes'][path]
        assert not Path(path).exists()
    changed = [p for p,h in cleanup['tracked_hashes'].items() if not Path(p).exists() or study.reference.sha256(Path(p)) != h]
    assert not changed, changed
    figures = sorted((out/'figures').glob('*.png'))
    assert len(figures) == 12
    assert (out/'VISUAL_REVIEW.md').exists()
    assert len(list((out/'folds').glob('*.json.gz'))) == 96
    assert '208 passed' in (out/'historical_tests.log').read_text()
    assert '43 passed' in (out/'targeted_tests.log').read_text()
    assert 'Historical frozen manifest passed' in (out/'historical_frozen_check.log').read_text()
    before = cleanup['repository_before_bytes']
    external = sum(a['bytes'] for a in cleanup['actions'] if a['path'].startswith('/') and a['status']=='removed')
    def fmt(n):
        return f'{n:,} bytes ({n/2**30:.3f} GiB)'
    for _ in range(3):
        after = usage()
        cleanup['repository_final_bytes'] = after
        cleanup['repository_net_recovered_bytes'] = before-after
        cleanup['external_cache_recovered_bytes'] = external
        study.atomic_json(out/'cleanup_manifest.json',cleanup)
        text = ['# Storage cleanup receipt',
            f'Initial repository: **{fmt(before)}**. Final repository: **{fmt(after)}**. Net repository recovery: **{fmt(before-after)}**. An additional **{external/2**20:.2f} MiB** of disposable pip cache outside the repository was removed.',
            'Repository values use allocated bytes from `du -s -B1`, including Git and the repository environment. The isolated study environment outside the repository remains intact and is excluded from these repository totals. The initial shared filesystem reported about 37 TB free; this is not a per-user quota or a promise of available allocation.',
            '## Removed only after verification',
            '| Path | Original bytes | Tracked | Why safe / retained replacement | Restoration |',
            '| --- | ---: | --- | --- | --- |']
        for a in cleanup['actions']:
            text.append(f"| `{a['path']}` | {a['bytes']:,} | no | {a['reason']} Replacement: `{a['retained_replacement']}` | `{a['restore_command_from_repo_root']}` |")
        archive = cleanup['raw_archive']
        text += ['',f"Retained archive: `{archive['path']}` ({archive['bytes']:,} bytes), SHA-256 `{archive['sha256']}`. All sixteen original member hashes matched; labels remain extracted. `cleanup_manifest.json` records every original member size/hash and each cleanup action before deletion.",
            '## Preserved and deferred',
            'All original tracked bytes, Git history, source, uncommitted task work, credentials, configuration, final notes/tables/PNGs/protocols/audits/tests, final compressed predictions and their provenance remain. No original-environment or study-environment dependency was changed. Incident exports and reviewed case exports remain available for existing incident-card behavior.',
            'The 3.1 GiB v3 incident exports and 2.1 GiB reviewed reference exports were retained because they serve historical validation, viewer/reference examples and reproduction. Other prior feature datasets, completed-window tables, partial-run/recovery evidence and report source/builds were retained. Their purpose or unique evidence did not justify removal merely because they were ignored. All three relevant environments are retained with exact dependency inventories.',
            'There was no existing local original archive to reuse. The new archive is a lossless local preservation of the original exports, verified against them and against the frozen input identities. Raw files stayed extracted until final prediction/analysis validation completed. Restore them with the command above before full-source historical checks or training reproduction; current final tables/PNGs and the new analysis can be read without extraction.',
            'See [storage_inventory.json](storage_inventory.json) for inspected directories/large files, [cleanup_manifest.json](cleanup_manifest.json) for machine-readable actions and hashes, and [REPRODUCE.md](REPRODUCE.md) for exact environment, experiment and restoration commands.']
        (out/'CLEANUP.md').write_text('\n\n'.join(text[:4])+'\n'+'\n'.join(text[4:])+'\n')
        completion = dict(complete=True,starting_commit=cleanup['head'],new_folds=96,reused_reference_folds=32,
            prediction_rows=128320,targets_per_run=8020,unknown_windows=150005,figures=12,
            original_tracked_files_preserved=len(cleanup['tracked_hashes']),changed_original_tracked_files=[],
            repository_before_bytes=before,repository_final_bytes=after,repository_net_recovered_bytes=before-after,
            external_cache_recovered_bytes=external,tests={'historical':208,'targeted':43},
            raw_archive_matches_original_and_frozen_hashes=True,raw_extraction_removed_after_final_validation=True,
            no_deployment=True,incident_scoring_unchanged=True,no_completed_window_study_rerun=True,no_further_experiments=True)
        study.atomic_json(out/'completion.json',completion)
        paths = [p for p in out.rglob('*') if p.is_file() and p.name != 'artifact_hashes.json']
        paths += list(Path('scripts').glob('*temporal_final.py'))
        paths += [Path('scripts/cleanup_temporal_storage.py'),Path('scripts/validate_temporal_analysis.py'),
                  Path('scripts/write_temporal_note.py'),Path('src/triage/temporal_final.py'),
                  Path('tests/test_temporal_final.py'),Path('data/raw/.gitignore')]
        hashes = {str(p):{'sha256':study.reference.sha256(p),'bytes':p.stat().st_size} for p in sorted(set(paths))}
        study.atomic_json(out/'artifact_hashes.json',hashes)
    print(json.dumps(completion,indent=2))


if __name__ == '__main__':
    main()
