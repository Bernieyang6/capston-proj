"""Prefit full-archive availability screen; records, not independent events."""
import tarfile,json,collections,csv,re
from pathlib import Path
import argparse
p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=Path('results/mlp_behavior_history10_experiment'));out=p.parse_args().out
out.mkdir(parents=True,exist_ok=True)
fields=collections.defaultdict(collections.Counter);totals=collections.Counter();samples={}
with tarfile.open('data/raw/ait_ads_original_exports.tar.gz','r|gz') as tar:
 for m in tar:
  if not m.isfile():continue
  s,src=Path(m.name).stem.rsplit('_',1)
  with tar.extractfile(m) as f:
   for pos,line in enumerate(f,1):
    r=json.loads(line);d=r.get('data',{});ld=r.get('LogData',{});logs=ld.get('RawLogData',[]);text=r.get('full_log','') if src=='wazuh' else (logs[0] if len(logs)==1 else '')
    groups=r.get('rule',{}).get('groups',[]);ts=r.get('@timestamp',r.get('timestamp')) if src=='wazuh' else ld.get('Timestamps',ld.get('DetectionTimestamp'))
    a={'timestamp':bool(ts),'subsecond_timestamp': bool(ts and (re.search(r'\.\d*[1-9]\d*',str(ts)))),'raw_log':bool(text),'single_embedded_log':src=='wazuh' or len(logs)==1,'auth_outcome':any(g in groups for g in ['authentication_success','authentication_failed','authentication_failures']) or ('type=USER_AUTH ' in text and 'res=' in text),'account':bool(d.get('dstuser') or d.get('srcuser') or re.search(r'user=<[^>]+>|acct="[^"]+"',text)),'network_endpoints':bool((d.get('src_ip') and d.get('dest_ip')) or (d.get('srcip') and d.get('dstip'))),'network_ports':bool(d.get('dest_port') or re.search(r'\{(?:TCP|UDP)\} \S+:\d+ -> \S+:\d+',text)),'network_protocol':bool(d.get('proto') or re.search(r'\{(?:TCP|UDP|ICMP)\}',text)),'explicit_connection_outcome_field':bool(d.get('conn_state') or d.get('connection_state')),'host':bool(r.get('agent',{}).get('ip') or r.get('predecoder',{}).get('hostname') or r.get('AMiner',{}).get('ID')),'sudo':r.get('predecoder',{}).get('program_name')=='sudo','command':bool(d.get('command') or 'type=EXECVE ' in text),'process':bool(re.search(r'\b(?:pid|ppid|exe|comm)=',text)),'session':bool(re.search(r'\bsession=<[^>]+>|\bses=\d+',text)),'aminer_detection_later':bool(src=='aminer' and ld.get('Timestamps') and ld.get('DetectionTimestamp') and max(ld['DetectionTimestamp'])>min(ld['Timestamps']))}
    totals[s,src]+=1;fields[s,src].update(k for k,v in a.items() if v)
    for k,v in a.items():
     if v and k in ('auth_outcome','command','explicit_connection_outcome_field','aminer_detection_later'):
      samples.setdefault((s,src,k),dict(member=m.name,object_position=pos,raw=r))
  print(s,src,totals[s,src],flush=True)
rows=[]
for (s,src),n in sorted(totals.items()):
 for k in a:rows.append(dict(scenario=s,source=src,field=k,records=n,present=fields[s,src][k],missing=n-fields[s,src][k],coverage=fields[s,src][k]/n))
with (out/'availability_screen.csv').open('w') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
(out/'availability_screen_examples.json').write_text(json.dumps({'/'.join(k):v for k,v in samples.items()},indent=2)+'\n')
