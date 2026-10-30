"""Behavioral safeguards for final temporal comparison and fold recovery."""
import copy
from types import SimpleNamespace
import numpy as np
import pytest
from triage import temporal_final as study
from triage.temporal_features import historical_sums


def test_time_gaps_boundaries_and_scenario_isolation():
    # Deliberately unordered; includes left endpoint, current, future and another scenario.
    scenarios = ['a','a','a','a','b','a']
    seconds = np.array([100,90,89,101,99,99])
    counts = np.array([[100],[2],[7],[999],[9999],[3]])
    history,_ = historical_sums(scenarios,seconds,counts,(10,))
    assert history[10][0,0] == 5
    assert history[10][4,0] == 0
    # At 101 the row at 90 has expired, regardless of how few rows exist.
    assert history[10][3,0] == 103


def test_unlabeled_rows_and_phase_changes_do_not_reset_history():
    labels = [None, 'old_phase', 'new_phase']
    history,_ = historical_sums(['a']*3,np.array([0,5,10]),np.array([[7],[2],[4]]),(10,))
    targets = [i for i,y in enumerate(labels) if y is not None]
    assert history[10][targets].ravel().tolist() == [7,9]


@pytest.fixture
def saved_fold():
    data = SimpleNamespace(scenarios=['a','b'],identifiers=[1,2],labels=['x','y'])
    rows = [dict(model='mlp',seed=0,horizon=10,scenario='a',window_start_epoch=1,true_proxy_label='x',predicted_label='y')]
    record = dict(model='mlp',seed=0,horizon=10,scenario='a',protocol_sha256='frozen',complete=True,
                  predictions=rows,predictions_digest=study.models.digest(rows),
                  audit={'metrics':study.reference.metrics(['x'],['y'],['x','y']), 'epochs':150})
    record['record_digest'] = study.models.digest(record)
    return data,record


def test_atomic_fold_roundtrip(tmp_path,saved_fold):
    data,record = saved_fold
    path = tmp_path/'fold.json.gz'
    study.atomic_json(path,record,compressed=True)
    assert not path.with_name(path.name+'.partial').exists()
    study.check_fold(study.read_json(path),'mlp',0,10,'a',data,['x','y'],'frozen')


@pytest.mark.parametrize('fault',['protocol','missing_target','prediction','audit','seed'])
def test_resume_rejects_corrupt_or_incompatible_fold(saved_fold,fault):
    data,record = saved_fold
    record = copy.deepcopy(record)
    if fault == 'protocol':
        record['protocol_sha256'] = 'changed'
    elif fault == 'missing_target':
        record['predictions'] = []
    elif fault == 'prediction':
        record['predictions'][0]['predicted_label'] = 'x'
    elif fault == 'audit':
        record['audit']['epochs'] = 1
    else:
        record['seed'] = 1
    with pytest.raises(ValueError):
        study.check_fold(record,'mlp',0,10,'a',data,['x','y'],'frozen')
