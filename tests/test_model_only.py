"""Guard training isolation, fixed budgets, absent-class scoring and prediction IO."""
import importlib.util
from pathlib import Path
import numpy as np
import pytest
from threadpoolctl import threadpool_limits
from triage import model_only as m
from triage.model_comparison import metrics, load_windows


def checker_module():
    spec=importlib.util.spec_from_file_location('checker',Path('scripts/validate_model_only.py'))
    checker=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    return checker


@pytest.mark.parametrize('name',['rbf_svm','mlp'])
def test_scaler_weights_depend_only_on_training(name, monkeypatch):
    monkeypatch.setattr(m,'EPOCHS',2)
    x=np.arange(12*21,dtype=float).reshape(12,21)
    y=['a']*8+['b']*4
    with threadpool_limits(limits=1):
        model,scaler,audit=m.fit(name,0,x,y)
        before=scaler.mean_.copy()
        m.predict(name,model,scaler,np.full((2,21),1e9))
        np.testing.assert_array_equal(scaler.mean_,before)
        np.testing.assert_allclose(before,np.log1p(x).mean(axis=0))
        assert audit['class_weights']=={'a':.75,'b':1.5}
        if name=='mlp':
            assert audit['epochs']==2 and len(audit['training_loss_curve'])==2


@pytest.mark.parametrize('name',['catboost','lightgbm','rbf_svm','mlp'])
def test_candidate_prediction_shape(name, monkeypatch):
    if name in {'catboost','lightgbm'}:
        pytest.importorskip(name, reason='Install results/model_only/requirements.lock.txt in the isolated study environment')
    monkeypatch.setattr(m,'EPOCHS',2)
    x=np.random.default_rng(4).integers(0,10,(60,21)).astype(float)
    y=['a','b','c']*20
    with threadpool_limits(limits=1):
        estimator,scaler,audit=m.fit(name,1,x,y)
        result=m.predict(name,estimator,scaler,x[:3])
    assert len(result)==3 and set(result)<=set(y)
    assert all(isinstance(p,str) for p in result)


def test_no_test_validation_or_calibration():
    assert m.make_model('mlp',0).early_stopping is False
    assert m.make_model('hist_gradient_boosting',0).early_stopping is False
    assert m.make_model('rbf_svm',0).probability is False
    assert m.SEEDS==(0,1,2)


def test_catboost_no_best_iteration_selection():
    pytest.importorskip('catboost', reason='Optional isolated study dependency')
    assert m.make_model('catboost',0).get_params()['use_best_model'] is False


def test_catboost_prediction_explicitly_single_threaded():
    class Estimator:
        def predict(self,x,*,thread_count):
            assert thread_count==1
            return np.array([['a'] for _ in x])
    assert m.predict('catboost',Estimator(),None,np.zeros((2,21)))==['a','a']


def test_absent_class_predictions_still_errors():
    checker=checker_module()
    result=metrics(['a','a'],['a','b'],['a','b'])
    checker.check_metrics([{'true_proxy_label':a,'predicted_label':b} for a,b in [('a','a'),('a','b')]],result,['a','b'])
    assert result['per_class']['b']['f1'] is None
    assert result['per_class']['b']['predicted']==1
    assert result['macro_f1_present_classes']==.666667
    result['confusion_matrix'][0][0]=2
    with pytest.raises(AssertionError):
        checker.check_metrics([{'true_proxy_label':a,'predicted_label':b} for a,b in [('a','a'),('a','b')]],result,['a','b'])


@pytest.mark.parametrize('fault',['missing_seed','duplicate','unlabeled_identity','wrong_label'])
def test_prediction_coverage_rejects_incomplete_or_corrupt_runs(tmp_path,fault):
    import json
    rows=[dict(model='mlp',seed=s,scenario='fox',window_start_epoch=1,true_proxy_label='cracking',predicted_label='cracking') for s in [0,1,2]]
    expected={('fox',1):'cracking'}
    path=tmp_path/'predictions.jsonl'
    path.write_text('\n'.join(json.dumps(r) for r in rows))
    checker=checker_module()
    assert len(checker.load_prediction_rows(path,{'mlp/0','mlp/1','mlp/2'},expected))==3
    if fault=='missing_seed':
        rows.pop()
    elif fault=='duplicate':
        rows.append(rows[0])
    elif fault=='unlabeled_identity':
        rows[0]['window_start_epoch']=2
    else:
        rows[0]['true_proxy_label']='benign'
    path.write_text('\n'.join(json.dumps(r) for r in rows))
    with pytest.raises(ValueError):
        checker.load_prediction_rows(path,{'mlp/0','mlp/1','mlp/2'},expected)


def test_unknown_exclusion_and_schema_rejection(tmp_path):
    import json
    x=[1,1,0,0,1,0,0,0,0]+[0]*11+[1]
    rows=[dict(scenario=s,window_start_epoch=t,label=y,features=x) for s,t,y in [('a',0,'x'),('b',1,'y'),('a',2,None)]]
    path=tmp_path/'windows.jsonl'
    path.write_text('\n'.join(json.dumps(r) for r in rows))
    data=load_windows(path)
    assert data.labels==['x','y'] and data.population['unlabeled']==1
    rows[2]['features']=x+[0]
    path.write_text('\n'.join(json.dumps(r) for r in rows))
    with pytest.raises(ValueError,match='21 nonnegative'):
        load_windows(path)
