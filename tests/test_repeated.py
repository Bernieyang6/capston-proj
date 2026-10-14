"""Lossless repeated-observation presentation and v2 compatibility."""
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random

import pytest

from triage.correlate import GroupingConfig, correlate_alerts
from triage.deduplicate import deduplicate_alerts
from triage.load_data import load_alerts
from triage.normalize import normalize_alert
from triage.repeated import (SIGNATURE_FIELDS, add_repeated_groups, build_repeated_groups,
                             member_page, validate_repeated_groups)
from triage.summarize import summarize_incidents


def observation(i, **changes):
    return {"alert_id": "reused-native-id", "evidence_ref": f"ref-{i:05d}",
            "timestamp": (datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=i)).isoformat(),
            "source":"wazuh", "event_type":"failed_login", "severity":"medium",
            "host":"h1", "user":"alice", "source_ip":"192.0.2.1", "destination_ip":"192.0.2.2",
            "message":"Failed login for alice from 192.0.2.1: 3 attempts",
            "detector_ids":{"wazuh_rule":"5710"}, **changes}


def test_repeated_observations_count_ranges_representatives_and_all_members():
    evidence=[observation(i) for i in range(205)]
    card=add_repeated_groups({"alert_count":205,"evidence":evidence})
    assert card['repeated_group_count']==1
    group=card['repeated_groups'][0]
    assert group['alert_count']==205
    assert group['time_first']=='2026-01-01T00:00:00Z'
    assert group['time_last']=='2026-01-01T00:03:24Z'
    assert group['representative_evidence_refs']==['ref-00000','ref-00102','ref-00204']
    assert [len(member_page(card,group,p)) for p in (1,2,3,4)]==[100,100,5,0]
    assert [e for p in (1,2,3) for e in member_page(card,group,p)]==evidence
    assert validate_repeated_groups(card)['passed']
    assert '205 original alerts; 1 displayed observation groups' in card['repeated_summary']


@pytest.mark.parametrize('field,value', [
    ('source','aminer'),('event_type','successful_login'),('severity','high'),('host','h2'),
    ('user','bob'),('source_ip','192.0.2.2'),('destination_ip','192.0.2.1'),
    ('message','Failed login for alice from 192.0.2.1: 4 attempts'),
    ('message','Failed login for bob from 192.0.2.1: 3 attempts'),
    ('message','Failed login for alice from 192.0.2.3: 3 attempts'),
    ('message',' Failed login for alice from 192.0.2.1: 3 attempts'),
    ('detector_ids',{'wazuh_rule':'other'}),
])
def test_signature_differences_remain_separate(field,value):
    assert len(build_repeated_groups([observation(0),observation(1,**{field:value})]))==2


def test_missing_empty_and_invalid_times_are_explicit_and_ids_not_used_for_membership():
    evidence=[{'alert_id':'same'}, {'alert_id':'same','timestamp':'invalid'}, {'alert_id':'same','message':''}]
    card=add_repeated_groups({'evidence':evidence,'alert_count':3})
    assert len(card['repeated_groups'])==2
    group=card['repeated_groups'][0]
    assert group['fields']==dict.fromkeys(SIGNATURE_FIELDS)
    assert group['alert_count']==2 and group['unknown_timestamp_count']==2
    assert group['time_first'] is None and group['time_last'] is None
    assert group['representative_evidence_refs']==['evidence-index:0','evidence-index:1']
    assert validate_repeated_groups(card)['passed']
    # Even identical records are retained twice: presentation is not deduplication.
    duplicates=add_repeated_groups({'evidence':[{'alert_id':'same'},{'alert_id':'same'}]})
    assert duplicates['repeated_groups'][0]['member_indices']==[0,1]


def test_mixed_known_unknown_time_does_not_invent_a_range():
    card=add_repeated_groups({'evidence':[observation(0,timestamp=None),observation(1)]})
    group=card['repeated_groups'][0]
    assert group['time_first']==group['time_last']=='2026-01-01T00:00:01Z'
    assert group['unknown_timestamp_count']==1
    assert validate_repeated_groups(card)['passed']


def test_determinism_conservation_and_stable_group_refs_after_reordering():
    evidence=[observation(i,host=f'h{i%7}') for i in range(100)]
    def comparable(card):
        return [{**{k:v for k,v in g.items() if k!='member_indices'},
                 'members':[card['evidence'][i]['evidence_ref'] for i in g['member_indices']]}
                for g in card['repeated_groups']]
    expected=comparable(add_repeated_groups({'evidence':evidence}))
    for seed in range(5):
        shuffled=evidence[:];random.Random(seed).shuffle(shuffled)
        card=add_repeated_groups({'evidence':shuffled})
        assert comparable(card)==expected
        assert validate_repeated_groups(card)['passed']
        assert Counter(i for g in card['repeated_groups'] for i in g['member_indices'])==Counter(range(100))


def test_v2_evidence_membership_scores_and_attack_support_unchanged():
    alerts=deduplicate_alerts([observation(i) for i in range(8)])
    config=GroupingConfig('bounded',15)
    incidents=correlate_alerts(alerts,config=config)
    v2=summarize_incidents(incidents,config=config,include_repeated=False)
    snapshot=deepcopy(v2)
    v3=[add_repeated_groups(c) for c in v2]
    assert v2==snapshot
    for old,new in zip(snapshot,v3):
        assert all(new[k]==v for k,v in old.items() if k!='schema_version')
        assert new['evidence'] is v2[0]['evidence']
        assert validate_repeated_groups(json.loads(json.dumps(new)))['passed']
    generated=summarize_incidents(incidents,config=config)
    assert generated==v3


def test_detector_metadata_is_observed_and_original_normalization_unchanged():
    raw={'id':'1','rule':{'id':'86601','level':6,'description':'IDS event'},
         'data':{'alert':{'gid':1,'signature_id':123,'rev':2,'signature':'Exact message 3'}}}
    normalized=normalize_alert(raw,source='wazuh')
    assert normalized['detector_ids']=={'wazuh_rule':'86601','suricata_gid':'1','suricata_signature':'123','suricata_revision':'2'}
    assert normalized['message']=='Exact message 3' and normalized['severity']=='medium'
    aminer=normalize_alert({'AnalysisComponent':{'AnalysisComponentIdentifier':14}},source='aminer')
    assert aminer['detector_ids']=={'aminer_component':'14'}
    assert aminer['severity'] is None


def test_reference_and_membership_corruption_is_detected():
    card=add_repeated_groups({'evidence':[observation(0),observation(1)],'alert_count':2})
    card['repeated_groups'][0]['member_indices']=[0,0]
    result=validate_repeated_groups(card)
    assert not result['passed'] and result['missing_members']==1 and result['duplicate_members']==1
    card=add_repeated_groups({'evidence':[observation(0),observation(1)]})
    card['repeated_groups'][0]['representative_evidence_refs']=['absent']
    assert not validate_repeated_groups(card)['passed']


def test_empty_card_and_legacy_v2_upgrade_does_not_mutate_file(tmp_path):
    for evidence in (None,[]):
        card=add_repeated_groups({'schema_version':2,'evidence':evidence,'alert_count':0})
        assert card['repeated_groups']==[] and validate_repeated_groups(card)['passed']
    root=Path(__file__).resolve().parents[1]
    original=load_alerts(root/'data/sample_alerts.json')
    cards=summarize_incidents(correlate_alerts(deduplicate_alerts(original)),include_repeated=False)
    # Emulate existing v2 exports before detector identifiers were available.
    for card in cards:
        for row in card['evidence']:row.pop('detector_ids',None)
    path=tmp_path/'v2.json';path.write_text(json.dumps(cards))
    before=path.read_bytes()
    upgraded=[add_repeated_groups(c) for c in json.loads(path.read_text())]
    assert path.read_bytes()==before
    assert all(validate_repeated_groups(c)['passed'] for c in upgraded)
