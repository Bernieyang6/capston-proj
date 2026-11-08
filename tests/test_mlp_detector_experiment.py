"""Behavioral checks for alignment, leakage barriers and exact conflict meaning."""
import copy
import importlib.util
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from run_mlp_detector_experiment import conflicts, metrics
from triage.rich_evidence import detector_fields
from triage.rich_features import DetectorVocabulary, detector_token


def test_prohibited_metadata_and_text_cannot_change_token():
    raw={'rule':{'id':'86601'},'data':{'alert':{'gid':1,'signature_id':2027863,'rev':4}}}
    expected=detector_token('wazuh',detector_fields(raw))
    changed=copy.deepcopy(raw)
    changed.update(timestamp='2099-01-01',scenario='heldout',label='reverse_shell',
        source_file='/private/heldout.json',host='changed',user='changed',full_log='phase label and IP 1.2.3.4')
    changed['data'].update(src_ip='1.2.3.4',dstuser='test')
    changed['rule'].update(description='changed',groups=['changed'])
    changed['data']['alert']['signature']='changed free text'
    assert detector_token('wazuh',detector_fields(changed))==expected
    assert detector_token('wazuh',detector_fields({'rule':{'id':'host-1.2.3.4'}}))=='wazuh:MISSING'


def test_aminer_configuration_local_ids_excluded():
    a={'AnalysisComponent':{'AnalysisComponentType':'EntropyDetector','AnalysisComponentIdentifier':6}}
    b=copy.deepcopy(a)
    b['AnalysisComponent'].update(AnalysisComponentIdentifier=999,AnalysisComponentName='heldout phase',PersistenceFileName='host')
    assert detector_token('aminer',detector_fields(a))==detector_token('aminer',detector_fields(b))


def test_test_only_and_filtered_detectors_stay_unknown():
    train=[{'wazuh:rule=9701':3},{'wazuh:rule=9701':1,'wazuh:rule=5402':1}]
    v=DetectorVocabulary(min_windows=2).fit(train)
    names=v.names.copy();frequencies=v.document_frequency.copy()
    x,audit=v.transform([{'wazuh:rule=12345':100,'wazuh:rule=5402':1}])
    assert x.sum()==101 and x[0,v.index['wazuh:UNKNOWN']]==101
    assert audit['unseen_alerts']==100 and audit['training_seen_but_filtered_alerts']==1
    assert v.names==names and v.document_frequency==frequencies
    assert 'wazuh:rule=12345' not in v.known


def test_cross_scenario_conflict_is_not_within_scenario_conflict():
    result=conflicts([(1,),(1,),(2,)],['a','b','a'],['train','test','test'])
    assert result['targets']==2 and result['within_scenario_targets']==0
    assert result['by_phase']=={'a':1,'b':1}


def test_macro_f1_retains_wrong_predictions_to_absent_class():
    m=metrics(['a','a'],['a','b'],['a','b'])
    assert m['macro_f1']==2/3
    assert m['per_phase']['b']['f1'] is None
    assert m['confusion_matrix']==[[1,1],[0,0]]
