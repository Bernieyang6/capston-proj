"""Adversarial checks of behavioral evidence semantics and causal boundaries."""
import copy
from collections import Counter
import numpy as np
from triage.behavior_evidence import extract,collapse_mail,MAIL_LOCATIONS
from triage.behavior_features import summarize_second,target_features,auth_features


def record(raw,second=10,scenario='a',position=1):
    return dict(raw=raw,source='wazuh',canonical={'host':None},second=second,scenario=scenario,member='fixture',object_position=position,raw_sha256=str(position))


def login(location,second=10):
    return record(dict(agent={'ip':'10.0.0.1'},rule={'groups':['dovecot','authentication_success']},full_log='dovecot: imap-login: Login: user=<alice>, rip=10.0.0.2, lip=10.0.0.1, session=<abcd>',location=location,**{'@timestamp':f'2022-01-01T00:00:{second:02d}.000000Z'}),second)


def summary(rows,t):
    hosts=Counter(r['host'] for r in rows if r['host'] is not None)
    cats={'any'} if rows else set()
    for name,yes in [('auth_success',any(r['auth'] and r['outcome']=='success' for r in rows)),('auth_failure',any(r['auth'] and r['outcome']=='failure' for r in rows)),('network',any(r['network'] for r in rows))]:
        if yes:cats.add(name)
    s=summarize_second(rows,hosts,sum(r['host'] is None for r in rows),cats);s['second']=t;return s


def test_strict_mail_matching_preserves_evidence_and_rejects_ambiguous_sets():
    original=[extract(login(p)) for p in sorted(MAIL_LOCATIONS)];before=copy.deepcopy(original)
    rows,groups=collapse_mail(original)
    assert len(rows)==1 and len(groups)==1 and groups[0]['removed_observations']==2
    assert original==before
    assert len(collapse_mail(original[:2])[0])==2
    assert len(collapse_mail(original+[copy.deepcopy(original[0])])[0])==4
    changed=copy.deepcopy(original);changed[0]['match_key']=('different',)+changed[0]['match_key'][1:]
    assert len(collapse_mail(changed)[0])==3


def test_no_execution_or_connection_outcome_inference_from_tls_dns():
    r=record({'rule':{'groups':['ids','suricata']},'data':{'src_ip':'10.0.0.1','dest_ip':'10.0.0.2','dest_port':0,'proto':'TCP','alert':{'action':'allowed','signature':'TLS invalid handshake'}},'full_log':'DNS TLS error reverse shell sudo password failed'})
    e=extract(r)
    assert e['network'] and e['dport']==0 and not e['process'] and not e['command'] and not e['auth']
    assert e['outcome']=='unknown'


def test_missing_port_is_distinct_from_observed_zero():
    raw={'rule':{'groups':['ids']},'data':{'src_ip':'10.0.0.1','dest_ip':'10.0.0.2','dest_port':0,'proto':'TCP'}}
    e=extract(record(raw));del raw['data']['dest_port'];missing=extract(record(raw))
    assert e['dport']==0 and missing['dport'] is None
    a=target_features({('a',10):summary([e],10)},'a',10,np.zeros(21),np.zeros(21))['network']
    b=target_features({('a',10):summary([missing],10)},'a',10,np.zeros(21),np.zeros(21))['network']
    assert a['network_current_missing_destination_port']==0 and b['network_current_missing_destination_port']==1


def test_pam_session_is_not_authentication_success():
    e=extract(record({'rule':{'groups':['pam','authentication_success']},'full_log':'pam_unix(sudo:session): session opened for user root by (uid=0)'}))
    assert e['auth'] and e['session_open'] and e['outcome']=='unknown'


def test_history_boundaries_ignore_future_other_scenario_and_labels():
    current=summary([extract(login('/var/log/mail.log',20))],20)
    past=summary([extract(login('/var/log/mail.log',10))],10)
    data={('a',20):current,('a',10):past}
    a=target_features(data,'a',20,np.zeros(21),np.zeros(21))
    assert a['dynamics']['dynamics_history_auth_success_age_at_prediction']==11
    assert a['auth']['auth_history_success_observations']==1
    for key in [('a',9),('a',21),('b',19)]:data[key]=copy.deepcopy(current)
    data['a',10]['label']='unknown';data['a',20]['label']='phase_boundary'
    assert target_features(data,'a',20,np.zeros(21),np.zeros(21))==a
    data.pop(('a',10));b=target_features(data,'a',20,np.zeros(21),np.zeros(21))
    assert b['auth']['auth_history_success_observations']==0
    assert b['dynamics']['dynamics_history_auth_success_seen']==0
    assert b['dynamics']['dynamics_history_auth_success_age_at_prediction']==0


def test_simultaneous_records_cannot_create_failure_success_sequence():
    success=extract(login('/var/log/mail.log',10));failure=copy.deepcopy(success);failure['outcome']='failure';failure['match_key']=None
    a=auth_features([summary([success,failure],10)],[])
    b=auth_features([summary([failure,success],10)],[])
    assert a==b and a['auth_strict_failure_then_success_pairs']==0
    failure['second']=9
    c=auth_features([summary([success],10)],[summary([failure],9)])
    assert c['auth_strict_failure_then_success_pairs']==1 and c['auth_current_success_pairs_failed_history']==1


def test_relationship_features_invariant_to_consistent_entity_renaming():
    a=extract(login('/var/log/mail.log',10));b=copy.deepcopy(a);b['second']=9
    data={('a',10):summary([a],10),('a',9):summary([b],9)}
    expected=target_features(data,'a',10,np.ones(21),np.ones(21))
    for r in (a,b):
        r.update(host='renamed_host',account='renamed_user',src='renamed_remote',dst='renamed_local',session='renamed_session',match_key=None)
    data={('a',10):summary([a],10),('a',9):summary([b],9)}
    assert target_features(data,'a',10,np.ones(21),np.ones(21))==expected
