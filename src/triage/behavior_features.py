"""Predeclared relationship/count features from current and past observations only."""
from collections import Counter,defaultdict
import numpy as np
from triage.ml_features import FEATURE_NAMES
from triage.behavior_evidence import collapse_mail


def entity_set(rows,key):return {r[key] for r in rows if r[key] is not None}
def pairs(rows,a,b):return {(r[a],r[b]) for r in rows if r[a] is not None and r[b] is not None}
def concentration(values):
    c=Counter(v for v in values if v is not None)
    return max(c.values())/sum(c.values()) if c else 0.


def summarize_second(rows,hosts,host_missing,categories):
    auth=[r for r in rows if r['auth']];distinct,matches=collapse_mail(auth)
    return dict(auth=auth,matched_auth=distinct,matches=matches,network=[r for r in rows if r['network']],hosts=hosts,host_missing=host_missing,categories=categories)


def auth_features(current,history):
    result={};scopes={}
    for name,seconds in [('current',current),('history',history)]:
        raw=[r for s in seconds for r in s['auth']];rows=[r for s in seconds for r in s['matched_auth']];scopes[name]=rows
        failures=[r for r in rows if r['outcome']=='failure'];ac=[r['account'] for r in failures if r['account'] is not None];sr=[r['src'] for r in failures if r['src'] is not None]
        vals=dict(observations=len(raw),success_observations=sum(r['outcome']=='success' for r in raw),failure_observations=sum(r['outcome']=='failure' for r in raw),unknown_outcome_observations=sum(r['outcome']=='unknown' for r in raw),missing_account=sum(r['account'] is None for r in raw),missing_source=sum(r['src'] is None for r in raw),missing_host=sum(r['host'] is None for r in raw),matched_mail_triplets=sum(len(s['matches']) for s in seconds),observations_after_mail_match=len(rows),success_after_mail_match=sum(r['outcome']=='success' for r in rows),failure_after_mail_match=len(failures),distinct_accounts=len(entity_set(rows,'account')),distinct_sources=len(entity_set(rows,'src')),distinct_host_account_pairs=len(pairs(rows,'host','account')),repeated_failure_account_excess=len(ac)-len(set(ac)),repeated_failure_source_excess=len(sr)-len(set(sr)),equal_remote_local=sum(r['src'] is not None and r['src']==r['dst'] for r in rows),account_concentration=concentration(r['account'] for r in rows))
        result.update({f'auth_{name}_{k}':v for k,v in vals.items()})
    cur,hist=scopes['current'],scopes['history'];ca=entity_set(cur,'account');ha=entity_set(hist,'account')
    result['auth_current_accounts_seen_history']=len(ca&ha);result['auth_current_accounts_new']=len(ca-ha)
    failed=pairs([r for r in hist if r['outcome']=='failure'],'host','account');successful=pairs([r for r in cur if r['outcome']=='success'],'host','account')
    result['auth_current_success_pairs_failed_history']=len(failed&successful)
    failtimes=defaultdict(list);successtimes=defaultdict(list)
    for r in hist+cur:
        if r['host'] is not None and r['account'] is not None:
            if r['outcome']=='failure':failtimes[r['host'],r['account']].append(r['second'])
            if r['outcome']=='success':successtimes[r['host'],r['account']].append(r['second'])
    result['auth_strict_failure_then_success_pairs']=sum(min(ts)<max(successtimes[k]) for k,ts in failtimes.items() if successtimes[k])
    return result


def network_features(current,history):
    result={};scopes={}
    for name,seconds in [('current',current),('history',history)]:
        rows=[r for s in seconds for r in s['network']];scopes[name]=rows
        destinations=defaultdict(set);ports=defaultdict(set);tuples=[]
        for r in rows:
            if r['src'] is not None:
                if r['dst'] is not None:destinations[r['src']].add(r['dst'])
                if r['dport'] is not None:ports[r['src']].add(r['dport'])
            if all(r[k] is not None for k in ('src','dst','dport','protocol')):tuples.append(tuple(r[k] for k in ('src','dst','dport','protocol')))
        vals=dict(observations=len(rows),missing_source=sum(r['src'] is None for r in rows),missing_destination=sum(r['dst'] is None for r in rows),missing_destination_port=sum(r['dport'] is None for r in rows),missing_protocol=sum(r['protocol'] is None for r in rows),distinct_sources=len(entity_set(rows,'src')),distinct_destinations=len(entity_set(rows,'dst')),distinct_destination_ports=len(entity_set(rows,'dport')),distinct_communicating_pairs=len(pairs(rows,'src','dst')),tcp_observations=sum(r['protocol']=='TCP' for r in rows),udp_observations=sum(r['protocol']=='UDP' for r in rows),icmp_observations=sum(r['protocol'] in ('ICMP','ICMPV6') for r in rows),destination_concentration=concentration(r['dst'] for r in rows),max_ports_per_source=max((len(v) for v in ports.values()),default=0),max_destinations_per_source=max((len(v) for v in destinations.values()),default=0),repeated_complete_tuple_excess=len(tuples)-len(set(tuples)),equal_source_destination=sum(r['src'] is not None and r['src']==r['dst'] for r in rows))
        result.update({f'network_{name}_{k}':v for k,v in vals.items()})
    c,h=scopes['current'],scopes['history']
    result['network_current_destinations_seen_history']=len(entity_set(c,'dst')&entity_set(h,'dst'))
    result['network_current_ports_seen_history']=len(entity_set(c,'dport')&entity_set(h,'dport'))
    result['network_current_pairs_seen_history']=len(pairs(c,'src','dst')&pairs(h,'src','dst'))
    result['network_current_new_destinations']=len(entity_set(c,'dst')-entity_set(h,'dst'))
    return result


def dynamics_features(current,history,current_counts,history_counts,t):
    result={}
    for name,c,h in zip(FEATURE_NAMES,current_counts,history_counts):
        result[f'dynamics_excess_{name}']=max(c-h/10.,0.)
        result[f'dynamics_deficit_{name}']=max(h/10.-c,0.)
    for category in ('any','auth_success','auth_failure','network','web'):
        seconds=[s['second'] for s in history if category in s['categories']]
        result[f'dynamics_history_{category}_seen']=int(bool(seconds))
        result[f'dynamics_history_{category}_age_at_prediction']=t+1-max(seconds) if seconds else 0
    result['dynamics_occupied_history_seconds']=len(history)
    hosts={}
    for name,seconds in [('current',current),('history',history)]:
        c=Counter()
        for s in seconds:c.update(s['hosts'])
        hosts[name]=set(c)
        result[f'dynamics_{name}_host_observed']=sum(c.values())
        result[f'dynamics_{name}_host_missing']=sum(s['host_missing'] for s in seconds)
        result[f'dynamics_{name}_distinct_hosts']=len(c)
        result[f'dynamics_{name}_host_concentration']=max(c.values())/sum(c.values()) if c else 0.
    result['dynamics_current_hosts_seen_history']=len(hosts['current']&hosts['history'])
    result['dynamics_current_hosts_new']=len(hosts['current']-hosts['history'])
    return result


def target_features(summary,scenario,t,current_counts,history_counts):
    """Labels are deliberately absent; only the scenario's [t-10,t+1) is read."""
    current=[summary[scenario,t]] if (scenario,t) in summary else []
    history=[summary[scenario,u] for u in range(t-10,t) if (scenario,u) in summary]
    return dict(auth=auth_features(current,history),network=network_features(current,history),dynamics=dynamics_features(current,history,current_counts,history_counts,t))
