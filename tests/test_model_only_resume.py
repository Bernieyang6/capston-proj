"""Recovery must reuse only complete, verified model/seed checkpoints."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import pytest
from triage.model_comparison import metrics, sha256


def recovery_module():
    sys.path.insert(0, str(Path('scripts').resolve()))
    spec = importlib.util.spec_from_file_location('resume', 'scripts/resume_model_only.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def checkpoint(tmp_path):
    frozen = {'models': {'logistic_regression': {'seeds': [0]}, 'mlp': {'seeds': [0, 1, 2]}},
              'classes': ['a'], 'scenarios': ['fox'], 'windows_sha256': 'input-hash'}
    (tmp_path/'protocol.json').write_text(json.dumps(frozen))
    record = {'model': 'logistic_regression', 'seed': 0, 'pooled': metrics(['a'], ['a'], ['a']),
              'folds': [{'held_out_scenario': 'fox', 'metrics': metrics(['a'], ['a'], ['a'])}]}
    progress = {'complete': False, 'classes': ['a'], 'windows_sha256': 'input-hash',
                'protocol_sha256': sha256(tmp_path/'protocol.json'), 'runs': {'logistic_regression/0': record}}
    (tmp_path/'progress.json').write_text(json.dumps(progress))
    rows = [dict(model=name,seed=0,scenario='fox',window_start_epoch=1,true_proxy_label='a',predicted_label='a')
            for name in ['logistic_regression','mlp']]
    (tmp_path/'predictions.jsonl.partial').write_text(''.join(json.dumps(r)+'\n' for r in rows))
    return tmp_path, frozen, SimpleNamespace(scenarios=['fox'],identifiers=[1],labels=['a']), rows


def test_recovery_preserves_originals_and_excludes_orphan_rows(checkpoint):
    out,frozen,data,_ = checkpoint
    before = {p.name:p.read_bytes() for p in out.iterdir()}
    result,retained,receipt = recovery_module().recover(out,data,frozen)
    assert len(retained)==1 and json.loads(retained[0])['model']=='logistic_regression'
    assert receipt['reused_folds']==1 and receipt['uncheckpointed_prediction_rows']==1
    assert all((out/name).read_bytes()==content for name,content in before.items())


@pytest.mark.parametrize('fault',['duplicate','missing','wrong_label','wrong_metric','wrong_protocol','complete_output'])
def test_recovery_rejects_invalid_checkpoint(checkpoint,fault):
    out,frozen,data,rows=checkpoint
    if fault=='duplicate': rows.append(rows[0])
    if fault=='missing': rows.pop(0)
    if fault=='wrong_label': rows[0]['true_proxy_label']='b'
    (out/'predictions.jsonl.partial').write_text(''.join(json.dumps(r)+'\n' for r in rows))
    progress=json.loads((out/'progress.json').read_text())
    if fault=='wrong_metric': progress['runs']['logistic_regression/0']['pooled']['correct']=0
    if fault=='wrong_protocol': progress['protocol_sha256']='wrong'
    (out/'progress.json').write_text(json.dumps(progress))
    if fault=='complete_output': (out/'metrics.json').write_text('{}')
    with pytest.raises((ValueError,AssertionError)):
        recovery_module().recover(out,data,frozen)
