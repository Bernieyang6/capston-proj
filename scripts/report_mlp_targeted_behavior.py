"""Summaries and deterministic evidence review for the frozen comparison."""
import argparse
from collections import Counter,defaultdict
import csv
import gzip
import json
from pathlib import Path
import statistics as st
import tarfile
import numpy as np
from triage.model_comparison import load_windows,sha256
from triage.temporal_final import atomic_json
from triage.normalize import normalize_timestamp,normalize_alert
from triage.ml_features import timestamp_second
from triage.deduplicate import alert_fingerprint
from triage.targeted_behavior import extract
from audit_mlp_targeted_behavior import OUT,ARCHIVE
from run_mlp_detector_experiment import csv_write


def report(out):
    cfg=json.loads((out/'config.json').read_text());m=json.loads((out/'metrics.json').read_text());classes=cfg['classes'];conditions=list(cfg['conditions'])
    data=load_windows(Path('data/processed/windows_1s.jsonl'));z=np.load(out/'features.npz',allow_pickle=False)
    phase_rows=[];scenario_rows=[];contributions=[];training=[];curves=[]
    for c in conditions:
        for phase in classes:
            rs=[m['runs'][f'{c}/{seed}']['pooled']['per_phase'][phase] for seed in cfg['seeds']]
            phase_rows.append(dict(condition=c,phase=phase,support=rs[0]['support'],**{k:st.mean(r[k] for r in rs) for k in ('precision','recall','f1')}))
            if c!='baseline':
                delta=st.mean(m['runs'][f'{c}/{s}']['pooled']['per_phase'][phase]['f1']-m['runs'][f'baseline/{s}']['pooled']['per_phase'][phase]['f1'] for s in cfg['seeds'])
                contributions.append(dict(condition=c,phase=phase,support=rs[0]['support'],f1_delta=delta,macro_contribution_pp=10*delta))
        for scenario in cfg['scenarios']:
            vals=[m['runs'][f'{c}/{seed}']['scenarios'][scenario]['macro_f1'] for seed in cfg['seeds']]
            delta=[vals[s]-m['runs'][f'baseline/{s}']['scenarios'][scenario]['macro_f1'] for s in cfg['seeds']]
            scenario_rows.append(dict(condition=c,scenario=scenario,mean=st.mean(vals),sample_sd=st.stdev(vals),paired_delta=st.mean(delta)))
            for seed in cfg['seeds']:
                r=json.load(gzip.open(out/'folds'/f'{c}_s{seed}_{scenario}.json.gz','rt'));fit=r['fit'];tm=fit['training_metrics']
                b=json.load(gzip.open(out/'folds'/f'baseline_s{seed}_{scenario}.json.gz','rt'))['fit']
                training.append(dict(condition=c,scenario=scenario,seed=seed,final_loss=fit['training_loss_curve'][-1],training_macro_f1=tm['macro_f1'],training_accuracy=tm['accuracy'],training_f1_delta=tm['macro_f1']-b['training_metrics']['macro_f1'],loss_delta=fit['training_loss_curve'][-1]-b['training_loss_curve'][-1],heldout_f1=m['runs'][f'{c}/{seed}']['scenarios'][scenario]['macro_f1'],training_seconds=fit['training_seconds']))
                for epoch,loss in enumerate(fit['training_loss_curve'],1):curves.append(dict(condition=c,scenario=scenario,seed=seed,epoch=epoch,loss=loss))
    for name,rows in [('phase_means',phase_rows),('scenario_means',scenario_rows),('macro_contributions',contributions),('training_diagnostics',training),('training_loss_curves',curves)]:csv_write(out/f'{name}.csv',rows)
    conflicts=json.loads((out/'conflicts.json').read_text())
    csv_write(out/'conflict_counts.csv',[dict(condition=c,encoding=s,conflicting_targets=r['targets'],within_scenario_targets=r['within_scenario_targets'],mixed_vectors=r['mixed_vectors']) for c,ss in conflicts.items() for s,r in ss.items()])
    lines=['# Targeted MLP follow-up: exploratory results\n',
      'The same eight scenarios have repeatedly informed development. These results measure this controlled comparison; they are not independent validation or a deployment recommendation. No candidate, width, threshold or history length was selected using these held-out scores.\n',
      '## Frozen comparison\n',
      'A uses original current-second and ten-second-history counts/detector counts. B adds twelve fixed command-request and CPU columns with hidden layers (64,32). C uses the same enriched input with (60,32), chosen by a predeclared arithmetic rule. All 72 fits use 150 epochs, training-only preprocessing and weights, and seeds 0/1/2. Every one of the 24 baseline predictions/loss curves exactly reproduces the historical matched baseline.\n',
      '| Condition | Pooled macro F1 mean ± sample SD | Paired Δ mean ± sample SD | Accuracy mean |\n|---|---:|---:|---:|\n']
    for c,r in m['summary'].items():lines.append(f"| {c} | {r['mean']:.6f} ± {r['sample_sd']:.6f} | {r['paired_delta_mean']:+.6f} ± {r['paired_delta_sample_sd']:.6f} | {r['accuracy_mean']:.6f} |\n")
    lines+=['\nPooled F1 is computed from all out-of-fold targets for each seed, then summarized; sample SD uses ddof=1 and measures initialization variability, not a confidence interval. Three seeds and overlapping training folds are not independent scenario replications.\n',
      '## Difficult phases and small-phase contributions\n',
      '| Condition | Phase | Support | Precision | Recall | F1 |\n|---|---|---:|---:|---:|---:|\n']
    for r in phase_rows:
        if r['phase'] in {'cracking','network_scans','reverse_shell','service_stop'}:lines.append(f"| {r['condition']} | {r['phase']} | {r['support']} | {r['precision']:.5f} | {r['recall']:.5f} | {r['f1']:.5f} |\n")
    for c in conditions[1:]:
        cs=[r for r in contributions if r['condition']==c];stop=next(r['macro_contribution_pp'] for r in cs if r['phase']=='service_stop');priv=next(r['macro_contribution_pp'] for r in cs if r['phase']=='privilege_escalation');net=100*m['summary'][c]['paired_delta_mean']
        assert abs(sum(r['macro_contribution_pp'] for r in cs)-net)<1e-10
        lines.append(f"\n{c}: net macro-F1 change {net:+.4f} percentage points; service stop contributes {stop:+.4f} points (8 targets), privilege escalation {priv:+.4f} (60 targets), other eight phases {net-stop-priv:+.4f}. Equal phase weighting lets small phases materially affect the aggregate. These are arithmetic contributions, not causal attribution.\n")
    lines+=['\nComplete P/R/F1/support by phase and seed is in `per_phase.csv`; mean values for all ten phases are in `phase_means.csv`.\n',
      '## Transfer across scenarios\n| Scenario | A | B | C | B − A | C − A |\n|---|---:|---:|---:|---:|---:|\n']
    for s in cfg['scenarios']:
        rs=[next(r for r in scenario_rows if r['condition']==c and r['scenario']==s) for c in conditions]
        lines.append(f"| {s} | {rs[0]['mean']:.5f} | {rs[1]['mean']:.5f} | {rs[2]['mean']:.5f} | {rs[1]['paired_delta']:+.5f} | {rs[2]['paired_delta']:+.5f} |\n")
    for c in conditions[1:]:
        n=sum(r['paired_delta']>0 for r in scenario_rows if r['condition']==c)
        lines.append(f'\n{c} improves the seed-mean scenario score in {n}/8 held-out scenarios. `per_scenario.csv` retains each seed; `paired_summary.csv` reports corrections/new errors by scenario and phase.\n')
    lines+=['\n## Training and capacity sensitivity\n',
      '| Condition | Mean final training macro F1 | Mean training accuracy | Mean final weighted training loss | Lower loss than A (matched fits) |\n|---|---:|---:|---:|---:|\n']
    for c in conditions:
        rs=[r for r in training if r['condition']==c]
        lines.append(f"| {c} | {st.mean(r['training_macro_f1'] for r in rs):.5f} | {st.mean(r['training_accuracy'] for r in rs):.5f} | {st.mean(r['final_loss'] for r in rs):.5f} | {sum(r['loss_delta']<0 for r in rs)}/24 |\n")
    lines+=['\nTraining scores are unweighted resubstitution metrics, averaged over 24 fits (not pooled held-out scores). Loss is the saved optimization loss with sample weighting and regularization. Loss and test F1 are different quantities; lower loss alone is not evidence of overfitting. `training_diagnostics.csv` saves paired fit details, `training_loss_curves.csv` every epoch, and `training_loss_curves.png` all eight folds.\n',
      'A input widths are 146–148 with 11,818–11,946 parameters. B widths are 158–160 with 12,586–12,714 parameters. C has those same inputs, 60 first-layer units and 11,822–11,942 parameters: only +4/−4 from its corresponding baseline. `dimensions.csv` records each fit. C changes architecture and initialization as well as parameter count; it is a sensitivity check, not perfect effective-capacity isolation.\n',
      '## Exact conflicts\n| Condition | Overall conflicting targets (range over encodings) | Within-scenario conflicting targets |\n|---|---:|---:|\n']
    for c in conditions:
        vs=list(conflicts[c].values());a=[v['targets'] for v in vs];b=[v['within_scenario_targets'] for v in vs]
        lines.append(f'| {c} | {min(a)}–{max(a)} | {min(b)}–{max(b)} |\n')
    lines+=['\nB and C have identical representations, hence identical conflicts. Fewer identical vectors with different labels is a secondary representation diagnostic, not evidence of generalization. Full per-phase/scenario conflict counts remain in `conflicts.json`.\n',
      '## Evidence review and limitations\n',
      'Read `CASE_NOTES.md` for deterministic corrections and regressions with original records, including changed predictions when all added columns are zero. `EVIDENCE_AUDIT.md` establishes that cracking is hash checking rather than repeated online login attempts, that requests do not prove execution, and that ordinary DNS/TLS alerts cannot establish scan actions. No ground-truth field or entity identity is exposed as a predictor.\n',
      'Alert exports incompletely observe CPU measurements, requests, processes and connections. CPU samples can reflect an internal measurement interval longer than a second; they are observations at their recorded wrapper second, not instantaneous utilization or extra retrieved history. Neither request nor CPU evidence independently confirms the interval label. Unknown seconds are not verified benign. Wrapper/replay timestamps do not establish online arrival latency.\n',
      'Untouched validation must hold out new scenarios before choosing feature rules, preserve the frozen protocol, verify collection/arrival timing, and add independent process, request-response, packet/flow and listener evidence for the difficult phases. Repeated study of these eight scenarios makes this experiment exploratory even though its outer folds are respected.\n']
    (out/'FINDINGS.md').write_text(''.join(lines))
    cases(out,data,z)
    plot(out,cfg)


def cases(out,data,z):
    # Materialize once: NpzFile indexing decompresses the complete array each time.
    z={name:z[name] for name in z.files}
    pairs=list(csv.DictReader((out/'paired_targets.csv').open()));selected=[];strata=[]
    for c in ('targeted','targeted_capacity'):
        for phase in ('cracking','network_scans','reverse_shell'):
            for outcome in ('correction','new_error'):
                rs=sorted((r for r in pairs if r['condition']==c and r['seed']=='0' and r['phase']==phase and r['outcome']==outcome),key=lambda r:(r['scenario'],int(r['second'])))
                supported=[r for r in rs if np.any(z['candidate'][int(r['index'])])]
                strata.append(dict(condition=c,seed=0,phase=phase,outcome=outcome,targets=len(rs),with_added_evidence=len(supported)))
                for kind,subset in [('first',rs),('first_with_added_evidence',supported)]:
                    if subset:
                        r=dict(subset[0]);r.update(selection=kind,stratum_size=len(rs),supported_stratum_size=len(supported));selected.append(r)
    csv_write(out/'case_strata.csv',strata)
    strata=[]
    for c in ('targeted','targeted_capacity'):
        for seed in (0,1,2):
            for has_evidence in (False,True):
                rs=[r for r in pairs if r['condition']==c and int(r['seed'])==seed and bool(np.any(z['candidate'][int(r['index'])]))==has_evidence]
                counts=Counter(r['outcome'] for r in rs)
                strata.append(dict(condition=c,seed=seed,added_evidence_present=has_evidence,targets=len(rs),**{k:counts[k] for k in ('both_correct','both_wrong','correction','new_error')}))
    csv_write(out/'evidence_strata.csv',strata)
    wanted={(r['scenario'],u) for r in selected for u in range(int(r['second'])-10,int(r['second'])+1)}
    evidence=[];seen=set()
    with tarfile.open(ARCHIVE,'r|gz') as tar:
        for member in tar:
            if not member.isfile():continue
            name=member.name.removeprefix('./');s,source=Path(name).stem.rsplit('_',1)
            for pos,line in enumerate(tar.extractfile(member),1):
                raw=json.loads(line)
                ts=raw.get('@timestamp',raw.get('timestamp')) if source=='wazuh' else raw.get('LogData',{}).get('Timestamps',raw.get('LogData',{}).get('DetectionTimestamp'))
                stamp=normalize_timestamp(ts)
                if stamp is None:continue
                t=timestamp_second(stamp)
                if (s,t) not in wanted:continue
                a=normalize_alert(raw,source,s);assert timestamp_second(a['timestamp'])==t
                fp=alert_fingerprint({'raw':raw})
                if (s,fp) in seen:continue
                seen.add((s,fp));v,p=extract(raw,source)
                evidence.append(dict(scenario=s,second=t,source=source,member=name,object_position=pos,raw_sha256=fp,raw=raw,values=v,parsed=p))
    with gzip.open(out/'case_evidence.jsonl.gz','wt') as f:
        for r in evidence:f.write(json.dumps(r)+'\n')
    lines=['# Representative prediction changes\n','Seed 0, first scenario/second in each difficult-phase correction/new-error stratum, plus first supported example if present. These are deterministic illustrations, not a prevalence sample. Selection rules were frozen before fitting.\n']
    records=[]
    for r in selected:
        i=int(r['index']);t=int(r['second']);rs=[e for e in evidence if e['scenario']==r['scenario'] and t-10<=e['second']<=t]
        values=dict(zip(z['names'].tolist(),z['candidate'][i].tolist()));nonzero={k:v for k,v in values.items() if v}
        refs=[dict(member=e['member'],object_position=e['object_position'],second=e['second'],raw_sha256=e['raw_sha256']) for e in rs]
        current=[e for e in rs if e['second']==t]
        descriptors=Counter((e['raw'].get('rule',{}).get('description') or e['raw'].get('AnalysisComponent',{}).get('AnalysisComponentName') or 'unclassified') for e in current)
        note=('No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.' if not nonzero else 'Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.')
        lines.append(f"\n## {r['condition']}: {r['phase']} {r['outcome']} — {r['scenario']} {t}\n\n{r['baseline']} → {r['candidate']}; selection `{r['selection']}`. Stratum size {r['stratum_size']}; {r['supported_stratum_size']} have added evidence. Current observations {len(current)}, history {len(rs)-len(current)}. Current descriptions: {dict(descriptors)}.\n\nNonzero additions: `{nonzero}`. {note}\n\n")
        if refs:lines.append('Source anchors: '+', '.join(f"`{q['member']}:{q['object_position']}`" for q in refs[:4])+'. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.\n')
        records.append(dict(**r,features=values,evidence=refs,current_descriptions=dict(descriptors),interpretation=note))
    atomic_json(out/'cases.json',records);(out/'CASE_NOTES.md').write_text(''.join(lines))


def plot(out,cfg):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig,axes=plt.subplots(4,2,figsize=(11,12),sharex=True,sharey=True)
    colors={'baseline':'#333333','targeted':'#0072b2','targeted_capacity':'#d55e00'}
    for ax,s in zip(axes.flat,cfg['scenarios']):
        for c in cfg['conditions']:
            for seed in cfg['seeds']:
                r=json.load(gzip.open(out/'folds'/f'{c}_s{seed}_{s}.json.gz','rt'))
                ax.plot(range(1,151),r['fit']['training_loss_curve'],color=colors[c],linestyle=['-','--',':'][seed],alpha=.85,label=c if seed==0 else None)
        ax.set_title('Held out: '+s);ax.set_xlabel('Epoch');ax.set_ylabel('Weighted training loss');ax.grid(alpha=.2)
        ax.set_xlim(1,150);ax.set_xticks([1,50,100,150]);ax.set_ylim(bottom=0)
    axes[0,0].legend(fontsize=8);fig.suptitle('150 fixed epochs • line styles show seeds 0 / 1 / 2\nTraining optimization loss is distinct from held-out F1',fontsize=13)
    fig.tight_layout(rect=(0,0,1,.95));fig.savefig(out/'training_loss_curves.png',dpi=150);plt.close(fig)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);report(p.parse_args().out)
