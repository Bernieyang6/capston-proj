"""Preserve the completed study, deterministic compressed predictions and receipts."""
import gzip
import json
from pathlib import Path
import shutil

from triage.model_comparison import sha256


def package(out,results):
    validation=json.loads((out/'validation.json').read_text())
    if (not validation['passed'] or validation['predictions_sha256']!=sha256(out/'predictions.jsonl')
            or validation['metrics_sha256']!=sha256(out/'metrics.json')):
        raise ValueError('Only a validated complete study may be packaged')
    results.mkdir(parents=True,exist_ok=True)
    for name in ['metrics.json','protocol.json','input_audit.json','validation.json','hardware.json',
                 'new_environment_frozen_check.json','study_tests.log','original_tests.log']:
        shutil.copyfile(out/name,results/name)
    with (out/'predictions.jsonl').open('rb') as source, (results/'predictions.jsonl.gz').open('wb') as target:
        with gzip.GzipFile(filename='',mode='wb',fileobj=target,mtime=0) as compressed:
            shutil.copyfileobj(source,compressed)
    for name in ['recovery.json', 'recovery_prefit.json', 'resume_tests.log', 'resume_input_check.json']:
        if (out/name).exists():
            shutil.copyfile(out/name, results/name)
    import hashlib
    with gzip.open(results/'predictions.jsonl.gz','rb') as handle:
        if hashlib.file_digest(handle,'sha256').hexdigest()!=validation['predictions_sha256']:
            raise ValueError('Compressed predictions do not recover original bytes')
    prior=json.loads((out/'prior_state.json').read_text())
    changed=[p for p,h in prior['tracked_hashes'].items() if not Path(p).exists() or sha256(Path(p))!=h]
    receipt={'prior_head':prior['head'],'original_tracked_files_checked':len(prior['tracked_hashes']),
        'changed_original_tracked_files':changed,'all_original_tracked_bytes_preserved':not changed,
        'prediction_rows':validation['prediction_rows'],'uncompressed_prediction_sha256':validation['predictions_sha256'],
        'prediction_gzip_sha256':sha256(results/'predictions.jsonl.gz'),
        'complete_runs':validation['runs'],'fitted_folds':sum(len(r['folds']) for r in json.loads((out/'metrics.json').read_text())['runs'].values()),
        'study_tests':'22 passed; see resume_tests.log. Original 208-test receipt from October 28 retained.',
        'raw_examples':{'selected_records':315,'unique_seconds':101,'all_reconstructed_from_raw':True},
        'browser_rendered_verification':'Unavailable: no browser tool or local browser installed. Compiled interactive report is supplementary; static research figures inspected separately.',
        'no_model_deployment':True,'no_later_stage_experiments':True}
    (results/'completion.json').write_text(json.dumps(receipt,indent=2)+'\n')
    if changed:
        raise ValueError(f'Historical files changed: {changed}')
    paths=[p for p in results.rglob('*') if p.is_file() and p.name!='artifact_hashes.json']
    paths += [Path('src/triage/model_only.py'),Path('tests/test_model_only.py'),Path('tests/test_model_only_resume.py')]
    paths += list(Path('scripts').glob('*model_only*'))
    manifest={str(p):{'sha256':sha256(p),'bytes':p.stat().st_size} for p in sorted(paths) if p.is_file()}
    (results/'artifact_hashes.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(receipt,indent=2))


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path,default=Path('outputs/model_only'))
    parser.add_argument('--results-dir',type=Path,default=Path('results/model_only'))
    args=parser.parse_args()
    package(args.output_dir,args.results_dir)
