"""Reconstruct compact reports and deterministic evidence-linked examples."""
import argparse
from collections import Counter
import csv
import gzip
import json
from pathlib import Path
import numpy as np
from triage.temporal_final import atomic_json
from run_mlp_detector_experiment import csv_write
from run_mlp_behavior_experiment import OUT,CONDITIONS,load_inputs


def table(headers,rows):return '\n'.join(['| '+' | '.join(headers)+' |','| '+' | '.join(['---']*len(headers))+' |']+['| '+' | '.join(str(x) for x in row)+' |' for row in rows])


def boundary_audit(out):
    windows={}
    for line in Path('data/processed/windows_1s.jsonl').open():
        r=json.loads(line);windows[r['scenario'],r['window_start_epoch']]=r
    rows=[]
    for (scenario,t),r in windows.items():
        if r['label'] is None:continue
        history=[(u,windows[scenario,u]) for u in range(t-10,t) if (scenario,u) in windows]
        rows.append(dict(scenario=scenario,second=t,label=r['label'],history_start_inclusive=t-10,history_end_exclusive=t,prediction_second=t+1,observed_history_seconds=len(history),unknown_label_history_seconds=sum(v['label'] is None for u,v in history),other_phase_history_seconds=sum(v['label'] is not None and v['label']!=r['label'] for u,v in history),history_alerts=sum(v['features'][0] for u,v in history),observed_at_t_minus_10=int((scenario,t-10) in windows)))
    csv_write(out/'history_boundary_audit.csv',rows)
    atomic_json(out/'history_boundary_summary.json',dict(targets=len(rows),targets_with_unknown_label_history=sum(r['unknown_label_history_seconds']>0 for r in rows),targets_with_other_phase_history=sum(r['other_phase_history_seconds']>0 for r in rows),targets_with_observations_at_t_minus_10=sum(r['observed_at_t_minus_10'] for r in rows),targets_with_no_observed_history=sum(r['observed_history_seconds']==0 for r in rows),note='Label comparisons are audit metadata only; never predictors. Every history row is same scenario with t-10 <= u < t.'))


def report(out):
    boundary_audit(out)
    data,z,tokens=load_inputs(out);m=json.loads((out/'metrics.json').read_text());classes=m['classes'];scenarios=sorted(set(data.scenarios))
    pairs=list(csv.DictReader((out/'paired_targets.csv').open()));pre=json.loads((out/'fold_preprocessing.json').read_text());collision=json.loads((out/'conflicts.json').read_text())
    auth_index={k:i for i,k in enumerate(z['auth_names'])};network_index={k:i for i,k in enumerate(z['network_names'])};coverage_rows=[]
    for phase in classes:
        mask=z['label']==phase;r=dict(phase=phase,support=int(mask.sum()))
        for field in ['auth_current_observations','auth_current_failure_observations','auth_history_failure_observations','auth_current_success_pairs_failed_history']:
            r[field+'_targets']=int((z['auth'][mask,auth_index[field]]>0).sum())
        for field in ['network_current_observations','network_history_observations']:
            r[field+'_targets']=int((z['network'][mask,network_index[field]]>0).sum())
        coverage_rows.append(r)
    csv_write(out/'phase_feature_coverage.csv',coverage_rows)
    means={};stds={};scenario_means={};scenario_stds={};phase_rows=[];scenario_rows=[];contrib=[]
    for c in CONDITIONS:
        means[c]={};stds[c]={};scenario_means[c]={};scenario_stds[c]={}
        for p in classes:
            values={k:float(np.mean([m['runs'][f'{c}/{s}']['pooled']['per_phase'][p][k] for s in (0,1,2)])) for k in ['precision','recall','f1']};values['support']=m['runs'][f'{c}/0']['pooled']['per_phase'][p]['support'];means[c][p]=values
            stds[c][p]=float(np.std([m['runs'][f'{c}/{s}']['pooled']['per_phase'][p]['f1'] for s in (0,1,2)],ddof=1))
            phase_rows.append(dict(condition=c,phase=p,**values,f1_sample_sd=stds[c][p]))
        for scenario in scenarios:
            values=[m['runs'][f'{c}/{s}']['scenarios'][scenario]['macro_f1'] for s in (0,1,2)];scenario_means[c][scenario]=float(np.mean(values));scenario_stds[c][scenario]=float(np.std(values,ddof=1))
            scenario_rows.append(dict(condition=c,scenario=scenario,macro_f1_mean=float(np.mean(values)),macro_f1_sample_sd=float(np.std(values,ddof=1)),delta_vs_baseline=float(np.mean(values))-scenario_means['baseline'][scenario]))
        if c!='baseline':
            for p in classes:contrib.append(dict(condition=c,phase=p,support=means[c][p]['support'],delta_phase_f1=means[c][p]['f1']-means['baseline'][p]['f1'],macro_f1_contribution=(means[c][p]['f1']-means['baseline'][p]['f1'])/len(classes)))
    csv_write(out/'phase_means.csv',phase_rows);csv_write(out/'scenario_means.csv',scenario_rows);csv_write(out/'macro_contributions.csv',contrib)
    conflict_rows=[];conflict_phase=[];conflict_scenario=[]
    for c,folds in collision.items():
        for fold,r in folds.items():
            conflict_rows.append(dict(condition=c,vocabulary_held_out=fold,overall=r['targets'],within_scenario=r['within_scenario_targets'],mixed_vectors=r['mixed_vectors'],unique_vectors=r['unique_vectors']))
            for p in classes:conflict_phase.append(dict(condition=c,vocabulary_held_out=fold,phase=p,overall=r['by_phase'][p],within_scenario=sum(v['by_phase'][p] for v in r['within_scenarios'].values())))
            for s,v in r['within_scenarios'].items():conflict_scenario.append(dict(condition=c,vocabulary_held_out=fold,scenario=s,conflicting_targets=v['targets']))
    csv_write(out/'conflict_counts.csv',conflict_rows);csv_write(out/'conflict_phase_counts.csv',conflict_phase);csv_write(out/'conflict_scenario_counts.csv',conflict_scenario)
    dimensions=[]
    for c in CONDITIONS:
        for s in scenarios:
            with gzip.open(out/'folds'/f'{c}_s0_{s}.json.gz','rt') as f:r=json.load(f)
            dimensions.append(dict(condition=c,held_out=s,input_dimensions=r['input_dimensions'],parameters=r['parameters'],added_parameters=r['parameters']-next(v['parameters'] for v in dimensions+[r] if v.get('condition')=='baseline' and v.get('held_out')==s)))
    csv_write(out/'dimensions.csv',dimensions)
    examples=[]
    for c in CONDITIONS:
        if c=='baseline':continue
        for p in classes:
            for outcome in ('correction','new_error'):
                eligible=[r for r in pairs if r['condition']==c and r['seed']=='0' and r['phase']==p and r['outcome']==outcome]
                eligible.sort(key=lambda r:(r['scenario'],int(r['second'])))
                if eligible:
                    r=eligible[0];i=int(r['index']);e=dict(r,available_in_stratum=len(eligible),current_alerts=int(z['current'][i,0]),historical_alerts=int(z['history'][i,0]),current_detectors=tokens[i]['current'],history_detectors=tokens[i]['history'],features={g:dict(zip(z[g+'_names'].tolist(),z[g][i].tolist())) for g in ('auth','network','dynamics')},source_refs=[])
                    examples.append(e)
    wanted={(e['scenario'],u) for e in examples for u in range(int(e['second'])-10,int(e['second'])+1)}
    evidence_refs={};evidence_records=0
    with gzip.open(out/'example_evidence.jsonl.gz','wt') as sink:
        for line in gzip.open(out/'context_evidence.jsonl.gz','rt'):
            r=json.loads(line);key=(r['scenario'],r['second'])
            if key in wanted:
                sink.write(line);evidence_records+=1;evidence_refs.setdefault(key,[]).append(dict(member=r['member'],object_position=r['object_position'],raw_sha256=r['raw_sha256'],second=r['second']))
    for e in examples:
        s=e['scenario'];t=int(e['second']);e['source_refs']=[r for u in range(t-10,t+1) for r in evidence_refs.get((s,u),[])]
    atomic_json(out/'examples.json',dict(selection='Seed 0, first scenario/second per condition/true phase/correction or new error; illustrative not a prevalence sample',examples=examples,source_records=evidence_records))
    exlines=['# Deterministic paired examples','', 'Every example is a seed-0 prediction change relative to the matched baseline. First scenario/second in each condition/true-phase/outcome stratum, with complete stratum size. These are associations with an input change and retraining, not causal feature attribution. The labels are attack-interval proxies: mail, TLS and DNS alone do not prove cracking, scans or reverse shells. [examples.json](examples.json) retains all current/history features and source locators; [example_evidence.jsonl.gz](example_evidence.jsonl.gz) preserves the corresponding raw payloads and hashes from the [original archive](../../data/raw/ait_ads_original_exports.tar.gz). Positions are one-based JSON objects in the original archive members.','',table(['Condition','True phase','Outcome','Scenario / second','Baseline → candidate','Available','Current / past alerts','First current evidence'],[[e['condition'],e['phase'],e['outcome'],e['scenario']+' / '+e['second'],e['baseline']+' → '+e['candidate'],e['available_in_stratum'],f"{e['current_alerts']} / {e['historical_alerts']}",next((f"{r['member']}:object={r['object_position']}" for r in e['source_refs'] if r['second']==int(e['second'])),'none')] for e in examples])]
    (out/'EXAMPLES.md').write_text('\n'.join(exlines)+'\n')
    summary=m['summary'];lines=['# MLP behavior with ten seconds of history','', 'Exploratory results on repeatedly examined development scenarios. No independent validation or deployment-readiness claim. All 8,020 one-second targets, labels, eight held-out scenarios, seeds 0/1/2, class weighting and 150-epoch MLP settings are fixed. Current [t,t+1) and history [t-10,t) remain separate. Ten seconds was not optimized.','', '## Matched comparisons','',table(['Condition','Pooled macro F1 mean ± sample SD','Paired Δ mean ± sample SD','Accuracy mean ± sample SD'],[[c,f"{s['mean']:.6f} ± {s['sample_sd']:.6f}",f"{s['paired_delta_mean']:+.6f} ± {s['paired_delta_sample_sd']:.6f}",f"{s['accuracy_mean']:.6f} ± {s['accuracy_sample_sd']:.6f}"] for c in CONDITIONS for s in [summary[c]]]),'', 'Macro F1 pools out-of-fold targets before seed aggregation. Sample SD describes initialization variability, not a confidence interval. The earlier zero-history 0.4814 score is historical context and is not the control in this experiment.','', '## Available and implemented evidence','', 'Authentication outcomes, account relationships and carefully matched three-log Dovecot observations; network endpoint/port dispersion, concentration and history overlap; coarse timing, baseline-derived rate contrasts and reporting-host continuity. Three groups add 40, 38 and 63 columns. Literal identities never enter predictive columns. Explicit connection failure was unsupported, and sparse process/command fields were audited but excluded. See [availability](AVAILABILITY.md), [prefit support](PREFIT_SUPPORT.md), [predeclared definitions](FEATURE_DEFINITIONS.md), and source/scenario coverage CSVs. Only 30 explicit failure observations occur in these contexts; no failure-to-success transitions occur. Those constant-zero columns cannot test the proposed transition hypothesis. Only 2/959 cracking targets contain current-second explicit failures; none of the network-scan or reverse-shell targets do. `phase_feature_coverage.csv` records these audit-only comparisons without adding labels to features.','', '## Phase results','', 'F1 values are seed means, support is per run. Complete precision/recall/F1/support for every seed and condition is in `per_phase.csv`; `phase_means.csv` has seed means.','',table(['Phase','Support']+list(CONDITIONS),[[p,means['baseline'][p]['support']]+[f"{means[c][p]['f1']:.5f}" for c in CONDITIONS] for p in classes]),'', '### Difficult phases: precision / recall / F1','',table(['Condition','Phase','Precision','Recall','F1'],[[c,p]+[f"{means[c][p][v]:.5f}" for v in ('precision','recall','f1')] for c in CONDITIONS for p in ('cracking','network_scans','reverse_shell')]),'', '### Contributions to macro F1','', 'Each phase contribution is its mean F1 change divided by ten; supports do not weight macro F1. Values below are percentage points of macro F1, so an eight-target phase can contribute materially.','',table(['Condition','Net Δ (pp)','Service stop (pp)','Privilege escalation (pp)','Other eight phases (pp)'],[[c,f"{100*summary[c]['paired_delta_mean']:+.4f}",f"{10*(means[c]['service_stop']['f1']-means['baseline']['service_stop']['f1']):+.4f}",f"{10*(means[c]['privilege_escalation']['f1']-means['baseline']['privilege_escalation']['f1']):+.4f}",f"{100*sum(r['macro_f1_contribution'] for r in contrib if r['condition']==c and r['phase'] not in ('service_stop','privilege_escalation')):+.4f}"] for c in CONDITIONS if c!='baseline']),'', '## Held-out scenario results','',table(['Scenario']+list(CONDITIONS),[[s]+[f"{scenario_means[c][s]:.5f} ± {scenario_stds[c][s]:.5f}" for c in CONDITIONS] for s in scenarios]),'']
    for c in CONDITIONS:
        if c=='baseline':continue
        positive=[s for s in scenarios if scenario_means[c][s]>scenario_means['baseline'][s]]
        negative=[s for s in scenarios if scenario_means[c][s]<scenario_means['baseline'][s]]
        lines.append(f"- {c}: positive mean change in {len(positive)}/8 scenarios ({', '.join(positive) or 'none'}); negative in {', '.join(negative) or 'none'}.")
    overall=list(csv.DictReader((out/'paired_summary.csv').open()));overall=[r for r in overall if r['scope']=='overall']
    lines+=['','## Paired corrections and new errors','',table(['Condition','Seed','Corrections','New errors','Net correct'],[[r['condition'],r['seed'],r['correction'],r['new_error'],int(r['correction'])-int(r['new_error'])] for r in overall]),'', '[EXAMPLES.md](EXAMPLES.md) links deterministic examples to original source members/object positions; `examples.json` includes all current/history locators and feature values. `paired_targets.csv` retains every paired result. `metrics.json` contains every pooled/scenario confusion matrix and all phase metrics. Fifteen labeled pooled confusion CSVs are also saved.','', '## Exact conflicting targets','', 'Each fold encoding is evaluated on all targets in one fixed coordinate system. The table gives ranges across the eight encodings; `conflict_counts.csv`, `conflict_phase_counts.csv`, `conflict_scenario_counts.csv` and `conflicts.json` retain the exact counts for every encoding, phase and scenario. Identical ranges indicate equal counts, not necessarily equal vocabularies.','',table(['Condition','Overall conflicting targets','Conflicting within scenario'],[[c,f"{min(r['overall'] for r in conflict_rows if r['condition']==c)}–{max(r['overall'] for r in conflict_rows if r['condition']==c)}",f"{min(r['within_scenario'] for r in conflict_rows if r['condition']==c)}–{max(r['within_scenario'] for r in conflict_rows if r['condition']==c)}"] for c in CONDITIONS]),'', 'Exact uniqueness does not establish transferable information. Timing features are coarse here; rates are deterministic baseline functions. Held-out prediction differences and scenario consistency, not collision reduction, are the performance evidence.','', '## Capacity, validation and limitations','',table(['Condition','Input dimensions','MLP parameters'],[[c,f"{min(r['input_dimensions'] for r in dimensions if r['condition']==c)}–{max(r['input_dimensions'] for r in dimensions if r['condition']==c)}",f"{min(r['parameters'] for r in dimensions if r['condition']==c)}–{max(r['parameters'] for r in dimensions if r['condition']==c)}"] for c in CONDITIONS]),'', 'Every added feature contributes 64 input weights. Wider inputs also change random initialization draws. This experiment fixes architecture and budgets but does not isolate capacity from representation. No hyperparameters or conditions were changed in response to held-out results.','', 'The export is an alert sample, not complete authentication/network/process telemetry. Counts measure observations; partial replication and cross-source duplication remain. Mail matching is deliberately narrow. Missing fields and absent seconds do not establish benign behavior or collection uptime. Wrapper timestamps support a retrospective event-time protocol; arrival latency, clock alignment and streaming availability remain unverified.','', 'Targets are interval labels, not independently adjudicated evidence of the labeled behavior. Reverse shell has only 20 targets, service stop eight. Seeds and overlapping LOSO training sets are not independent replications. Repeated development on these eight scenarios limits all conclusions.','', 'Independent validation requires new scenarios kept untouched through design, fixed extraction and matching rules, comparable sensor coverage, verified online arrival timestamps and independent event/process evidence for the difficult phases. A justified next experiment should first test the frozen candidate(s) against the same matched baseline on that new data, with a prespecified capacity-matched control to separate added input weights from behavioral information. Do not select a new history length or tune on these held-out results.','', '[REPRODUCE.md](REPRODUCE.md) records commands and artifact layout. `validation.json` records the independent reconstruction; `tests.log` records adversarial boundary and evidence tests.']
    interpretation=['## What changed','']
    for c in CONDITIONS:
        if c=='baseline':continue
        delta=summary[c]['paired_delta_mean']
        direction='improved' if delta>0 else 'reduced' if delta<0 else 'left unchanged'
        wins=sum(scenario_means[c][s]>scenario_means['baseline'][s] for s in scenarios)
        phase_changes='; '.join(f"{p.replace('_',' ')} {means['baseline'][p]['f1']:.4f} → {means[c][p]['f1']:.4f}" for p in ('cracking','network_scans','reverse_shell'))
        stop=next(r['macro_f1_contribution'] for r in contrib if r['condition']==c and r['phase']=='service_stop')
        interpretation.append(f"**{c}** {direction} mean pooled macro F1 by {100*abs(delta):.2f} percentage points, with positive mean changes in {wins}/8 held-out scenarios. Difficult-phase mean F1: {phase_changes}. Service stop contributes {100*stop:+.2f} percentage points to the net {100*delta:+.2f}-point change; its support is only eight targets.")
        interpretation.append('')
    interpretation.append('These are observed comparisons, not evidence that a particular feature caused the change. The single-group and combined models are separately retrained with different input dimensions; combining groups need not preserve their separate benefits. Unsupported failure-to-success and connection-outcome hypotheses remain untested. No additional condition was selected or tuned after these results.')
    interpretation.append('')
    auth_stop=next(r['macro_f1_contribution'] for r in contrib if r['condition']=='plus_auth' and r['phase']=='service_stop')
    auth_delta=summary['plus_auth']['paired_delta_mean']
    if auth_delta>0 and auth_stop>0:
        interpretation += [f"Service stop supplies {100*auth_stop/auth_delta:.1f}% of authentication's net macro-F1 gain (an arithmetic contribution, not a causal attribution). The paired seed-difference SD is {summary['plus_auth']['paired_delta_sample_sd']:.4f}, versus a mean gain of {auth_delta:.4f}; these three seeds do not establish statistical significance or new-scenario reliability.", '']
    if all(summary[c]['accuracy_mean']<summary['baseline']['accuracy_mean'] for c in CONDITIONS if c!='baseline'):
        interpretation += ['Every addition lowers mean accuracy. These results do not support replacing the matched baseline with the combined feature set. Authentication is at most a candidate for prespecified replication on untouched scenarios; its small pooled gain and inconsistent scenario changes do not establish broad improvement. Network-only features raise reverse-shell F1 here, but it remains low on only twenty targets, and pooled macro F1 declines.', '']
    # Keep the central answer before the exhaustive audit tables.
    insertion=lines.index('## Available and implemented evidence')
    lines[insertion:insertion]=interpretation
    if (out/'CASE_NOTES.md').exists():
        insertion=lines.index('## Exact conflicting targets')
        lines[insertion:insertion]=['[CASE_NOTES.md](CASE_NOTES.md) reviews the six authentication-condition examples for cracking, network scans and reverse shells. Some corrections and new errors occur with all forty added authentication features zero; they demonstrate a changed retrained decision function, not local authentication evidence or causal feature attribution.', '']
    (out/'FINDINGS.md').write_text('\n'.join(lines)+'\n')
    validation=json.loads((out/'validation.json').read_text())
    assert validation['passed'] and validation['folds']==120
    raw_audit=json.loads((out/'availability_audit.json').read_text())
    bounds=json.loads((out/'history_boundary_summary.json').read_text())
    audit_text=f"""# Validation and evidence audit

Ready within the reviewed exploratory scope. All five predeclared conditions completed all eight LOSO folds and three seeds. The one-second targets and ten-second history were unchanged. This is retrospective development evidence, not independent validation or a deployment assessment.

## Preserved inputs and boundaries

- Raw reconstruction matched all {raw_audit['all_original_windows_rebuilt']:,} original nonempty windows and all 8,020 target detector-count vectors. All sixteen original archive-member hashes matched the historical detector audit.
- The input check rehashed {validation['raw_records_rehashed']:,} retained context observations and reconstructed original current/history counts by direct same-scenario second lookups. Current is [t,t+1); history is [t-10,t); prediction is at t+1.
- {bounds['targets_with_other_phase_history']} targets include another phase in history, and {bounds['targets_with_unknown_label_history']} include unknown-label history. History never resets at a phase boundary. {bounds['targets_with_no_observed_history']:,} targets contain no retained historical observations; this does not verify inactivity or uptime.
- All {validation['mail_triplets_validated']:,} exact mail triplets were checked against original records. Raw payloads and original baseline counts remain intact. Only explicitly named matching-based quantities collapse replicas.
- {validation['historical_files_unchanged']} preexisting inventoried files remain byte-identical. The prefit definitions, configuration, extraction/training code, features and context records match their frozen hashes.

## Fitting and independent evaluation

The validator reconstructed all eight training-only vocabularies and every condition's matrix, scaler and balanced class weights. It checked scenario membership, exact target identities/labels, 150 epochs per fit, finite nonnegative inputs and parameter counts. Missing observations use explicit counts/seen flags; no imputer is learned. Test-only detector categories cannot enter a training vocabulary.

All {validation['predictions']:,} out-of-fold predictions were checked against saved folds. A separate confusion-matrix implementation reconstructed pooled and per-scenario precision, recall, F1, accuracy and support, plus seed means/sample SD and {validation['paired_targets']:,} paired target outcomes. Exact conflicting-target counts were separately reconstructed in every fold's coordinate system. Per-scenario macro F1 averages classes with positive true support; predictions into absent classes remain in the full confusion matrix.

The 24,060 behavioral vectors were reconstructed from saved context summaries using the feature implementation; that check establishes reconstruction consistency, not independent parser correctness. Adversarial tests separately cover event matching, missing versus zero ports, no inferred process/connection outcomes, simultaneous observations, identity renaming, same-scenario history and the inclusive t-10 boundary. The selected test suite passed 25 tests; see `tests.log`.

## Review limits and traceability

Full-record arithmetic/hashes were checked, but every raw message was not individually semantically adjudicated. Field coverage and extraction examples support the conservative definitions. Authentication failure-to-success features are constant zero, explicit connection outcomes are unsupported, and process/command evidence is too sparse for a feature group. Interval labels do not establish that each observed event caused or expressed the labeled attack.

`validation.json` and `input_validation.json` retain machine-readable checks. `delivery_validation.json` additionally verifies delivered metric tables, phase contributions, deterministic example selection and every saved example record against the complete context file. `artifact_hashes.json` seals delivered artifacts and source scripts, excluding itself and mutable logs. See [AVAILABILITY.md](AVAILABILITY.md), [FEATURE_DEFINITIONS.md](FEATURE_DEFINITIONS.md), [EXAMPLES.md](EXAMPLES.md) and [REPRODUCE.md](REPRODUCE.md).
"""
    (out/'AUDIT.md').write_text(audit_text)
    print('Reports written',len(examples),'examples',evidence_records,'evidence records',flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);report(p.parse_args().out)
