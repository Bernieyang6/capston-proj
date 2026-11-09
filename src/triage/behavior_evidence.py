"""Conservative parsing of observed behavior; never read labels or infer execution."""
from collections import defaultdict
import re
from triage.normalize import _ip

MAIL_LOCATIONS={'/var/log/mail.info','/var/log/mail.log','/var/log/syslog'}


def value(text,key):
    m=re.search(r'\b'+re.escape(key)+r'=(?:"([^"\n]*)"|<([^>\n]*)>|([^\s,;\'"<>]+))',text)
    if not m:return None
    result=next((x for x in m.groups() if x is not None),None)
    return result if result not in ('','?','-','(none)','(null)') else None


def port(v):
    try:n=int(v)
    except (ValueError,TypeError):return None
    return n if 0<=n<=65535 else None


def extract(record):
    """One retained observation; ambiguous embedded log bundles are not unpacked."""
    raw=record['raw'];source=record['source'];d=raw.get('data') or {};a=record['canonical']
    logs=raw.get('LogData',{}).get('RawLogData',[])
    text=(raw.get('full_log') or '') if source=='wazuh' else (logs[0] if len(logs)==1 and isinstance(logs[0],str) else '')
    host=(raw.get('agent',{}).get('ip') if source=='wazuh' else raw.get('AMiner',{}).get('ID')) or a.get('host')
    groups=set(raw.get('rule',{}).get('groups',[]));lower=text.lower()
    mail='dovecot:' in lower and ('imap-login:' in lower or 'pop3-login:' in lower)
    auth=mail or bool(groups & {'authentication_success','authentication_failed','authentication_failures','invalid_login'}) or 'type=USER_AUTH ' in text
    session_open='session opened for user' in lower
    success=False;failure=False
    if mail:
        success=bool(re.search(r'(?:imap|pop3)-login: Login:',text))
        failure='auth failed' in lower
    if source=='wazuh':
        failure=failure or bool(groups & {'authentication_failed','authentication_failures'})
        success=success or ('authentication_success' in groups and not session_open)
    if 'type=USER_AUTH ' in text:
        result=value(text,'res');success=success or result=='success';failure=failure or result in ('failed','failure')
    # Contradictory evidence is explicitly unknown; never assign two outcomes.
    outcome='unknown' if success==failure else 'success' if success else 'failure'
    account=value(text,'user') if mail else (d.get('dstuser') or d.get('user') or d.get('srcuser') or value(text,'acct'))
    if account:account=str(account).strip('<>') or None
    src=_ip(value(text,'rip')) if mail else _ip(d.get('src_ip') or d.get('srcip') or value(text,'addr'))
    dst=_ip(value(text,'lip')) if mail else _ip(d.get('dest_ip') or d.get('dstip'))
    sp=port(d.get('src_port',d.get('srcport')));dp=port(d.get('dest_port',d.get('dstport')))
    proto=d.get('proto')
    # Only explicit directional IDS evidence qualifies as a network observation.
    net=source=='wazuh' and ('ids' in groups or 'suricata' in groups)
    m=re.search(r'\{(TCP|UDP|ICMP|ICMPv6)\}\s+(\S+)\s+->\s+(\S+)',text)
    if net and m:
        proto=m[1]
        for side,endpoint in [('src',m[2]),('dst',m[3])]:
            ipval=_ip(endpoint);pv=None
            if endpoint.count(':')==1:
                address,p=endpoint.rsplit(':',1)
                if _ip(address) is not None and port(p) is not None:ipval=_ip(address);pv=port(p)
            if side=='src':src=ipval or src;sp=pv if pv is not None else sp
            else:dst=ipval or dst;dp=pv if pv is not None else dp
    proto=str(proto).upper() if proto else None
    # 'alert.action=allowed', TLS anomalies, HTTP status and zero response bytes
    # are deliberately not interpreted as connection success/failure.
    command=d.get('command');process=bool(command or re.search(r'\b(?:pid|ppid|exe|comm)=',text))
    out=dict(second=record['second'],source=source,host=host,account=account,src=src,dst=dst,sport=sp,dport=dp,protocol=proto,auth=bool(auth),outcome=outcome,session_open=session_open,network=bool(net),web=bool(groups & {'web','accesslog'}),sudo=raw.get('predecoder',{}).get('program_name')=='sudo',process=process,command=bool(command or 'type=EXECVE ' in text),mail=mail,session=value(text,'session') if mail else None,ref=record['member']+':object='+str(record['object_position']),raw_sha256=record['raw_sha256'],location=raw.get('location'),match_key=None)
    if source=='wazuh' and mail and out['session'] and account and host and src and dst and raw.get('@timestamp') and raw.get('location') in MAIL_LOCATIONS:
        out['match_key']=(host,raw['@timestamp'],text,outcome,account,src,dst,out['session'])
    return out


def collapse_mail(observations):
    """Collapse only exact three-log matches; never merge a partial/ambiguous set.

    Every other observation stays separate. Returned groups retain all locators.
    This is not a global distinct-login or distinct-network-event estimate.
    """
    groups=defaultdict(list);retained=[];matches=[]
    for r in observations:
        if r['match_key'] is None:retained.append(r)
        else:groups[r['match_key']].append(r)
    for key,rows in groups.items():
        if len(rows)==3 and {r['location'] for r in rows}==MAIL_LOCATIONS:
            retained.append(rows[0]);matches.append(dict(second=rows[0]['second'],refs=sorted(r['ref'] for r in rows),fingerprints=sorted(r['raw_sha256'] for r in rows),removed_observations=2))
        else:retained.extend(rows)
    return retained,matches
