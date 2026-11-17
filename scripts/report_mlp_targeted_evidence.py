"""Write a model-free semantics/coverage audit, before freeze or scoring."""
import argparse
import ast
from collections import Counter
import csv
from datetime import datetime,timezone
import gzip
import json
from pathlib import Path
import re
import numpy as np
from triage.model_comparison import sha256
from triage.temporal_final import atomic_json
from audit_mlp_targeted_behavior import OUT
from run_mlp_detector_experiment import csv_write

BASE='https://github.com/ait-aecid/kyoushi-statemachines/blob/13fdbac51c63e40718588f469b7844a712ce2eaf/src/cr_kyoushi/statemachines/aecid_attacker/'


def report(out):
    assert not (out/'config.json').exists(), 'Do not rewrite prefit evidence after freeze'
    audit=json.loads((out/'audit.json').read_text());z=np.load(out/'features.npz',allow_pickle=False)
    labels=list(csv.DictReader(open('data/raw/ait_ads/labels.csv')))
    # Inspect literal datetime strings in the downloaded AST; never execute external scripts.
    tree=ast.parse((out/'sources/attacktimes.py').read_text())
    node=next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='phase' for t in n.targets))
    official={}
    for scenario,phases in zip(node.keys,node.values):
        for phase,times in zip(phases.keys,phases.values):
            ts=[]
            for dt in times.elts:
                strings=[n.value for n in ast.walk(dt) if isinstance(n,ast.Constant) and isinstance(n.value,str) and re.fullmatch(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d',n.value)]
                ts.append(datetime.strptime(strings[0],'%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())
            official[scenario.value,phase.value]=ts
    for r in labels:assert official[r['scenario'],r['attack']]==[float(r['start']),float(r['end'])]
    timing=[]
    for r in labels:
        if r['attack'] not in {'cracking','network_scans','reverse_shell'}:continue
        s,p=r['scenario'],r['attack'];a,b=float(r['start']),float(r['end'])
        timing.append(dict(scenario=s,phase=p,start_epoch=a,end_epoch=b,start_utc=datetime.fromtimestamp(a,timezone.utc).isoformat(),end_utc=datetime.fromtimestamp(b,timezone.utc).isoformat(),duration_seconds=int(b-a),targets=int(np.sum((z['scenario']==s)&(z['label']==p)))))
    csv_write(out/'phase_intervals.csv',timing)
    evidence=[json.loads(l) for l in gzip.open(out/'relevant_evidence.jsonl.gz','rt')]
    commands=[json.loads(l) for l in gzip.open(out/'all_command_evidence.jsonl.gz','rt')]
    examples=[json.loads(l) for l in gzip.open(out/'audit_examples.jsonl.gz','rt')]
    def phaseof(r):return next((p['attack'] for p in labels if p['scenario']==r['scenario'] and float(p['start'])<=r['second']<float(p['end'])),'unknown')
    hosts=[]
    for r in commands:
        v=r['values']
        if not (v['hash_crack_request'] or v['shell_tcp_request']):continue
        raw=r['raw'];text=raw['LogData']['RawLogData'][0] if r['source']=='aminer' else raw['full_log']
        body=' '.join(r['parsed']['decoded'][0]);callback=re.search(r'/dev/tcp/([^\s/;]+)/([0-9]+)',body)
        hosts.append(dict(scenario=r['scenario'],phase=phaseof(r),second=r['second'],kind='hash_crack_request' if v['hash_crack_request'] else 'shell_tcp_request',reporting_id=raw.get('AMiner',{}).get('ID') or raw.get('agent',{}).get('ip'),http_client=text.split()[0],requested_callback=callback[1]+':'+callback[2] if callback else '',resource='|'.join(raw.get('LogData',{}).get('LogResources',[])),member=r['member'],object_position=r['object_position']))
    csv_write(out/'action_host_evidence.csv',hosts)
    lines=['# Evidence and attack-semantics audit\n',
      'Exploratory, model-free investigation written before scoring. The original interval labels remain unchanged. Observations inside an interval are not automatically manifestations of its attack.\n',
      '## Sources and scope\n',
      '- Original local archive: `data/raw/ait_ads_original_exports.tar.gz`, sixteen JSONL members. Reconstructed every original observed one-second count and the baseline target/history detector dictionaries. `audit.json` records the archive hash and checks; `historical_hashes.json` preserves all prior experiment artifacts.\n',
      '- [Authors’ dataset record](https://zenodo.org/records/8263181), [alert generation repository](https://github.com/ait-aecid/alert-data-set) and [original interval implementation](https://github.com/ait-aecid/alert-data-set/blob/main/attacktimes.py). Downloaded interval strings match all 79 local label rows. Wheeler cracking is commented out upstream and absent locally; no cracking target is manufactured.\n',
      '- [Original dataset paper](https://www.skopik.at/ait/2023_tdsc-2.pdf), §3.2.3 and §4.3: the described campaign cracks extracted hashes on the compromised server using John the Ripper; an alternative off-network branch merely waits and generates no monitored cracking activity. The paper identifies monitoring measurements as an observation source and describes subsequent reverse-shell access. This establishes campaign design, not execution of each retained request.\n',
      f'- [Attack implementation]({BASE}actions.py), [state machine]({BASE}sm.py), [reconnaissance states]({BASE}states.py) and [configuration]({BASE}config.py), pinned to commit `13fdbac51c63e40718588f469b7844a712ce2eaf`. Local snapshots are in `sources/` with hashes in `source_manifest.json`. The revision is an explanatory reference, not a verified per-run deployment commit. Matching observed request payloads corroborate the relevant operations. No downloaded attack code was executed.\n',
      'The repository has alert exports, original interval CSV, processed windows and saved experiment records. It has no complete per-run attacker transcript, process ancestry, connection/packet census, web response bodies or full monitoring series. The full underlying AIT-LDS archives were not downloaded; those are different, much larger source records and are not silently substituted for retained alerts.\n',
      '## What the phases mean\n',
      '| Phase | Action and relevant systems | Supporting observations needed | Available evidence and uncertainty |\n|---|---|---|---|\n',
      '| cracking | WordPress database credentials/hash material is obtained through a web shell on the intranet server. `WPHashCrack` requests tool download, archive extraction, wordlist download, then a cracking script with John path, wordlist and account arguments. This is dictionary checking of hashes, not online login attempts. | Tool invocation/response, process execution and CPU evidence on the affected host; provenance for hashes and recovered password. | Decoded cracking requests and CPU JSON exist. Requests show intended invocation only; CPU is nonspecific. Complete process/response and attacker records are missing. Preparation requests overlap neighboring labeled phases. Mail successes are concurrent activity, not evidence of cracking. |\n',
      '| network_scans | Reconnaissance follows VPN entry: traceroute, Nmap host discovery in DMZ/intranet and DNS enumeration; service/version scanning is a distinct interval. `NmapHostScan` defaults to `-sn`, `NmapDNSBrute` uses the dns-brute script, and `NmapServiceScan` defaults to `-sV`. Per-run arguments can override defaults. | Probe packets/flows and responses or DNS enumeration sequences tied to a scanning source; attacker command/output and run configuration to verify exact probes and targets. | Retained IDS tuples exist, but reviewed scan examples are DNS and TLS alerts, including response traffic from port 443 to ephemeral ports. Destination-port diversity alone can therefore reflect replies rather than scanning. No verified scanner identity or probe outcome census is available. No new scan-specific feature is justified. |\n',
      '| reverse_shell | `OpenReverseShell` sends a web-shell request for a shell with TCP file-descriptor redirection to the listener, then the state machine waits for connection and opens a PTY. | Requested callback plus observed outbound connection, listener acceptance, shell process/socket association or attacker transcript. | Decoded redirection requests exist. Request client/callback/reporting IDs are recorded separately in `action_host_evidence.csv`; none is a predictor. HTTP status and the request alone do not establish that a shell connected or executed. Wardbeck has no qualifying retained callback request under this parser. |\n',
      '\n## Timing and hosts\n',
      '`phase_intervals.csv` lists all 23 difficult-phase intervals in UTC, epoch boundaries, duration and target support. These are event dates in 2022, not the date of this analysis. All phases follow the unchanged wrapper-time [start,end) definitions. `action_host_evidence.csv` lists every observed cracking/reverse request, reporting identifier, HTTP client and requested callback. Reporting identifiers are not assumed to be target hosts: for example Fox CPU and access logs have different AMiner IDs, even though their embedded logs describe intranet monitoring/access. No IP/hostname alias mapping is learned or inferred.\n',
      'Timing remains retrospective: wrapper timestamps, embedded timestamps, request start/end, replay and arrival time need not coincide. A logged request may appear after the action starts, and slow cracking can outlast a request. All 14 qualifying target-context CPU observations report a 45,000 ms measurement period: these are sampled measurements, not instantaneous CPU utilization. The ten-second history bounds retrieved records, not a sensor measurement’s internal integration interval. Original target windows are never relabeled or shifted.\n',
      '## Extraction coverage before training\n',
      f"Scanned {audit['raw_records']:,} raw records; historical exact-raw retention leaves {audit['retained_records']:,}. The union of target contexts has {audit['context_records']:,} retained records. `extraction_coverage.csv` provides numerator/denominator and missing/not-applicable counts for every source/scenario and both full retained and target-context scopes. Coverage is of alert observations, not independent actions or sensor uptime.\n",
      '| Signal | Wazuh context observations | AMiner context observations | Scenarios with context support |\n|---|---:|---:|---:|\n']
    coverage=list(csv.DictReader((out/'extraction_coverage.csv').open()))
    for field in ('decoded_request_seen','hash_crack_request','shell_tcp_request','cpu_seen'):
        rs=[r for r in coverage if r['scope']=='target_context' and r['field']==field]
        counts=[sum(int(r['present']) for r in rs if r['source']==source) for source in ('wazuh','aminer')]
        lines.append(f'| {field} | {counts[0]} | {counts[1]} | {len({r["scenario"] for r in rs if int(r["present"])})}/8 |\n')
    lines+=['\n| True phase (audit only) | Targets | Current crack request | Current reverse request | Current CPU | History CPU |\n|---|---:|---:|---:|---:|---:|\n']
    for phase in ('cracking','network_scans','reverse_shell','webshell'):
        ix=z['label']==phase;x=z['candidate'][ix]
        lines.append(f'| {phase} | {sum(ix)} | {np.count_nonzero(x[:,1])} | {np.count_nonzero(x[:,2])} | {np.count_nonzero(x[:,3])} | {np.count_nonzero(x[:,9])} |\n')
    lines+=['\n`phase_coverage.csv` contains all twelve columns for all ten phases. It is a support audit, not a feature filter. All fixed columns remain. History includes observed unknown seconds and crosses label boundaries without resets.\n',
      '## Representative original records\n',
      '| Scenario / phase | Evidence | Original locator (one-based object position) | Interpretation |\n|---|---|---|---|\n']
    chosen=[]
    for kind in ('hash_crack_request','shell_tcp_request','cpu_seen'):
        rs=[r for r in evidence if r['values'][kind]]
        rs.sort(key=lambda r:(r['scenario'],r['second'],r['member'],r['object_position']))
        for r in rs[:1]:
            chosen.append(r);v=r['values'];detail=kind
            if kind=='cpu_seen':detail+=f" total={v['cpu_total_max']:.4f}, user={v['cpu_user_max']:.4f}"
            lines.append(f"| {r['scenario']} / {phaseof(r)} | {detail} | `{r['member']}:{r['object_position']}` | {'Measurement only; no process attribution' if kind=='cpu_seen' else 'Request intent only; execution unverified'} |\n")
    for phase,kind in [('network_scans','network'),('cracking','auth_success'),('reverse_shell','auth_success')]:
        rs=[r for r in examples if phaseof(r)==phase and ((kind=='network' and 'suricata' in json.dumps(r['raw']).lower()) or (kind=='auth_success' and 'dovecot' in json.dumps(r['raw']).lower()))]
        if rs:
            r=sorted(rs,key=lambda r:(r['scenario'],r['second'],r['object_position']))[0];chosen.append(r)
            lines.append(f"| {r['scenario']} / {phase} | {kind} | `{r['member']}:{r['object_position']}` | Interval membership alone does not tie this observation to the attack |\n")
    lines+=['\nComplete raw JSON, parsed values and raw hashes are retained in `relevant_evidence.jsonl.gz`, `all_command_evidence.jsonl.gz` and `audit_examples.jsonl.gz`; `representative_evidence.json` provides the table records. Requests are inspected strictly as data. CPU maximum/availability and request semantics supply new values beyond generic detector counts; repeated fast/eve or multi-detector observations cannot inflate their maximum/any aggregates.\n',
      '## Decision and unresolved observations\n',
      'Proceed with exactly the twelve columns in `FEATURE_DEFINITIONS.md`. This tests requested command semantics and measured CPU magnitude; it does not test verified execution, authentication transitions or scan success. Sparse direct request coverage limits possible gains, especially with ten seconds of history.\n',
      'To test actual cracking execution, obtain time-aligned intranet process/audit records, tool responses and complete monitoring samples. To test scans, obtain packet/flow or DNS request/response sequences with per-run scanner/target configuration and attacker transcript. To establish reverse-shell execution, obtain listener acceptance, socket/process linkage and server/attacker transcripts. Verify sensor clock/replay/arrival timing before online claims. These missing observations cannot be replaced by mail activity, arbitrary identities or label metadata. New scenarios must remain untouched through future feature/architecture decisions.\n']
    (out/'EVIDENCE_AUDIT.md').write_text(''.join(lines))
    atomic_json(out/'representative_evidence.json',chosen)
    manifest={str(p):dict(sha256=sha256(p),reference_url=(BASE+p.name if p.name in {'actions.py','sm.py','config.py','states.py'} else 'https://github.com/ait-aecid/alert-data-set/blob/main/attacktimes.py' if p.name=='attacktimes.py' else 'https://api.github.com/repos/ait-aecid/kyoushi-statemachines/git/trees/main?recursive=1')) for p in (out/'sources').iterdir()}
    atomic_json(out/'source_manifest.json',dict(retrieved_client_date='2026-11-16',files=manifest,original_intervals_verified=len(labels)))
    print('Evidence written; all 79 intervals verified; no model scores used')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);report(p.parse_args().out)
