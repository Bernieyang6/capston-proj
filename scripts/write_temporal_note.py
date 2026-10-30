"""Generate numerical handoff sections from validated final-context tables."""
import csv
import json
from pathlib import Path
import numpy as np

OUT = Path('results/temporal_final')
NAMES = {'mlp':'MLP','rbf_svm':'RBF SVM'}
FOCUS = ['cracking','reverse_shell','network_scans','webshell','service_stop']


def table(name):
    with (OUT/name).open() as f:
        return list(csv.DictReader(f))


def md(headers,rows):
    return '\n'.join(['| '+' | '.join(headers)+' |','| '+' | '.join(['---']*len(headers))+' |',*['| '+' | '.join(map(str,r))+' |' for r in rows]])


def span(vals):
    lo,hi = min(vals),max(vals)
    return str(lo) if lo==hi else f'{lo}–{hi}'


def main():
    assert json.loads((OUT/'validation.json').read_text())['passed']
    assert json.loads((OUT/'analysis_validation.json').read_text())['passed']
    summary = json.loads((OUT/'summary.json').read_text())
    collisions = json.loads((OUT/'collisions.json').read_text())
    phase,scenario,paired,boundary,boundary_phase,exclusion,timing = [table(p) for p in
        ['per_phase.csv','per_scenario.csv','paired.csv','boundary.csv','boundary_phase.csv','scenario_exclusion.csv','timing.csv']]
    rows = []
    for m in NAMES:
        for h in [0,10,30,60]:
            r = next(r for r in summary if r['model']==m and r['horizon']==h)
            sd = f" ± {r['pooled_macro_f1_sample_sd']:.6f}" if r['pooled_macro_f1_sample_sd'] is not None else ''
            rows.append([NAMES[m],h,f"{r['pooled_macro_f1_mean']:.6f}{sd}",f"{r['delta_pooled_macro_f1_mean']:+.6f}",f"{r['mean_scenario_macro_f1']:.6f}"])
    note = ['# Does preceding temporal context help?',
        'Final experimental comparison for milestone 2, October 29, 2026. **Development evidence on eight repeatedly studied scenarios, not independent validation.**',
        '**Yes, but the benefit depends on the model and horizon.** For the primary MLP, 10 seconds slightly reduces pooled macro F1 (−0.004860); 30 and 60 seconds improve it by +0.016025 and +0.018795. The 60-second gain does not carry through to mean scenario F1, which falls from 0.455248 to 0.448927. The secondary SVM has the clearest broad improvement at 10 seconds: pooled macro F1 rises from 0.420266 to 0.462264 (+0.041998), and all eight scenario scores improve.',
        'Longer history is not uniformly better. SVM declines after 10 seconds; MLP’s small further pooled gain at 60 seconds accompanies substantial phase/scenario regressions. These results support the value of some preceding aggregate evidence under this protocol, not a universally optimal horizon or a deployment decision.',
        '## Fixed-target results',
        md(['Model','History (s)','Pooled macro F1 (mean ± seed SD)','Δ vs own current-only','Mean scenario F1'],rows),
        'Every condition scores the same **8,020 labeled one-second targets**. All **150,005 unlabeled windows remain unknown** and enter only historical feature construction. Prediction occurs at `t+1` for `[t,t+1)`, with prior evidence from `[t-H,t)`. This is current-phase classification, not future forecasting. Current input has 21 count features; context input has 42.',
        'MLP averages all three declared seeds; SVM has its declared deterministic run. Seed SD describes algorithmic variation on this fixed data, not uncertainty about new scenarios. Macro F1 excludes absent true classes but retains their false assignments in the confusion matrices.',
        '![Macro F1 versus history](figures/01_macro_f1.png)',
        '## Scenario breadth and paired errors']
    scenario_summary = []
    for m in NAMES:
        for h in [10,30,60]:
            rows = [r for r in scenario if r['model']==m and int(r['horizon'])==h]
            deltas = {s:np.mean([float(r['delta_macro_f1']) for r in rows if r['scenario']==s]) for s in sorted({r['scenario'] for r in rows})}
            pairs = [r for r in paired if r['model']==m and int(r['horizon'])==h and r['scope']=='all']
            exclusions = [float(r['delta_pooled_macro_f1']) for r in exclusion if r['model']==m and int(r['horizon'])==h]
            scenario_summary.append([NAMES[m],h,f'{sum(v>0 for v in deltas.values())}/8',
                span([int(r['correction']) for r in pairs]),span([int(r['regression']) for r in pairs]),
                f'{min(exclusions):+.4f} to {max(exclusions):+.4f}'])
    note += [md(['Model','History','Scenarios improving (seed mean)','Corrections','Regressions','Δ pooled F1 excluding each scenario × seed'],scenario_summary),
        'Correction/regression ranges span the three MLP seeds; deterministic SVM counts are exact. Exclusion sensitivity removes one scenario from scoring existing held-out predictions, without retraining. It is a robustness description, not another experiment or independent validation set.',
        'SVM’s 10-second pooled advantage stays positive when each scenario is excluded (+0.0364 to +0.0608), so its gain is not concentrated in a single scenario. MLP at 30 seconds improves six scenario means, but Harrison drops 0.0421 and Wheeler 0.0949; its pooled gains by seed are +0.044019, +0.001594 and +0.002462. At 60 seconds, Wheeler drops 0.2141 and Shaw 0.0850. Some MLP seed/scenario-exclusion combinations reverse the pooled advantage. All seeds remain in the reported means.',
        '![Scenario changes](figures/03_scenario_deltas.png)',
        '## Phase tradeoffs',
        'The appendix gives exact per-seed precision, recall, F1, true positives, false assignments and support. False assignments mean one attack-time phase assigned to another; the dataset does not supply verified benign labels.',
        'At SVM 10s, `network_scans` improves from 57 to 65 true positives while false assignments fall from 581 to 315 (support 149). `reverse_shell` rises from 0 to 8 true positives out of 20, but false assignments rise from 17 to 80. `cracking` rises from 8 to 25 true positives out of 959, accompanied by 40 → 212 false assignments. `service_stop` F1 rises despite true positives falling 7 → 6, because false assignments fall 24 → 16 (support only eight). `webshell` regresses: true positives fall 14 → 9 out of 30.',
        'At 60s, `webshell` improves strongly for both models, mostly alongside much fewer false assignments: MLP falls from 216–227 to 11–18 false assignments, with 12–19 true positives; SVM falls from 225 to 15 false assignments, with 14 → 15 true positives. However, `network_scans`, `wpscan` and `service_stop` deteriorate for both. The webshell F1 increase alone exceeds each model’s total ten-phase macro gain at 60s; averaged over the other nine phases, the F1 change is negative. That is an arithmetic attribution, not a causal explanation.',
        'MLP’s `reverse_shell` recovery remains costly: at 30s it finds 6–7 of 20 targets but makes 242–337 false assignments, compared with 0–1 true positives and 25–64 false assignments at H=0. MLP cracking at 60s reaches only 69–117 of 959 targets, with 259–306 false assignments. Temporal context therefore does not resolve the weak-phase ambiguity.',
        '![Phase changes and support](figures/02_phase_deltas.png)',
        '## Phase beginnings and representation conflicts']
    brows = []
    for band in ['first_10s','over_10_through_30s','over_30_through_60s','over_60s']:
        entries = [r for r in boundary if r['band']==band]
        comps = [r for r in boundary_phase if r['model']=='mlp' and int(r['horizon'])==0 and int(r['seed'])==0 and r['band']==band]
        mix = ', '.join(f"{r['phase']} {r['support']}" for r in sorted(comps,key=lambda r:-int(r['support'])) if int(r['support']))
        brows.append([band,entries[0]['support'],mix])
    note += [md(['Elapsed at prediction','Targets','Class composition'],brows),
        'Elapsed time is `(t+1) − phase_start`. These strata describe the saved predictions only; phase boundaries never enter the predictive features or reset history. Their supports and class mix differ sharply, so early-versus-late scores cannot identify a causal effect of phase age.',
        'In the first 10 seconds (190 targets), SVM 10s improves macro F1 by 0.0475; SVM 30s and 60s change it by −0.0240 and −0.0012. MLP 30s/60s change this early score by −0.0039/−0.0043, while both improve the 10–30s stratum. Beyond 60 seconds (7,271 targets), both 60-second models regress (MLP −0.0070; SVM −0.0127). All eight service-stop targets are in the first-10s stratum, whereas cracking and dnsteal are predominantly later. Do not average these subset macro scores to reconstruct pooled F1.',
        md(['History (s)','Unique vectors','Mixed-label vectors','Targets in mixed vectors','Within-scenario conflicting targets'],
           [[r['horizon'],r['unique_vectors'],r['mixed_label_vectors'],r['windows_in_mixed_vectors'],r['within_scenario_conflicting_windows']] for r in collisions]),
        'Targets participating in exact-vector label conflicts fall from 2,746 to 2,217, 1,768 and 1,320 as history grows. The number of distinct mixed vectors actually increases as current-only groups split into more historical vectors. This does not establish causality or a generalization ceiling: each held-out scenario has a different fitted model, and nearly unique historical vectors may still generalize poorly.',
        '## Representative outcomes and costs',
        'Examples were selected before inspection: seed 0, first two identities in scenario/time order for each model × horizon × true phase × correction/regression/shared-failure stratum. [examples.json](examples.json) retains all selected records, stratum totals, current/history vectors and source locators. They illustrate outcomes rather than estimating prevalence; [paired.csv](paired.csv) provides exhaustive counts.',
        md(['Model','History','Eight-fold fit seconds per seed (mean)','Held-out batch prediction seconds per seed (mean)'],
           [[NAMES[r['model']],r['horizon'],f"{r['training_seconds_mean_per_seed']:.3f}",f"{r['batch_prediction_seconds_mean_per_seed']:.4f}"] for r in summary]),
        'Single-window transform/predict measurements and every fold are in [timing.csv](timing.csv); their exact scope is in [REPRODUCE.md](REPRODUCE.md). H=0 timings are reused historical measurements. Shared-host timing changes do not establish operational throughput. History uses already available evidence and does not change the one-second target closing time; computing that history still has a cost.',
        '## Validation and limits',
        'All **128,320 saved predictions**, 16 complete runs, 96 new folds and 32 reused reference folds pass independent metric/coverage checks. Every one of the **24,060 labeled historical vectors** was independently reconstructed using direct elapsed-second lookups. All training scalers, class weights, budgets and input/configuration/implementation/environment hashes were checked. The historical frozen verifier still passes in its original environment and rejects the study environment as expected; neither verifier nor expectations were weakened.',
        'The original exports and canonical-window audit match by hash. Missing seconds contribute zero only under the documented complete-export assumption; neither that assumption nor an absent alert proves sensor uptime or benignness. There are 24/36/50 observed windows with incomplete beginning-of-scenario history at H=10/30/60, but **zero labeled targets** have this limitation relative to the earliest observed second. Exactly 8/18/36 labeled targets receive some unlabeled historical evidence. All 150,005 unknown windows were eligible history inputs. Coverage details are in [input_audit.json](input_audit.json) and [validation.json](validation.json).',
        'The principal limits remain reused scenarios, phase-time proxy labels, no verified benign population, very small rare-phase support, dependent neighboring seconds, fixed model capacity/budgets, and aggregate rather than ordered sequence inputs. No model is deployed, no incident-card score is changed, and no additional experiments follow this comparison.',
        'See [REPRODUCE.md](REPRODUCE.md), [CLEANUP.md](CLEANUP.md), [NUMERICAL_APPENDIX.md](NUMERICAL_APPENDIX.md) and [MILESTONE_HANDOFF.md](MILESTONE_HANDOFF.md).']
    (OUT/'RESEARCH_NOTE.md').write_text('\n\n'.join(note)+'\n')
    focus_rows = []
    for c in FOCUS:
        for m in NAMES:
            for h in [0,10,30,60]:
                vals = [r for r in phase if r['phase']==c and r['model']==m and int(r['horizon'])==h]
                focus_rows.append([c,vals[0]['support'],NAMES[m],h,f"{np.mean([float(r['f1']) for r in vals]):.4f}",
                    f"{np.mean([float(r['delta_f1']) for r in vals]):+.4f}",span([int(r['true_positives']) for r in vals]),span([int(r['false_assignments']) for r in vals])])
    boundary_rows = []
    for m in NAMES:
        for h in [0,10,30,60]:
            for band in ['first_10s','over_10_through_30s','over_30_through_60s','over_60s']:
                vals = [r for r in boundary if r['model']==m and int(r['horizon'])==h and r['band']==band]
                boundary_rows.append([NAMES[m],h,band,vals[0]['support'],f"{np.mean([float(r['macro_f1']) for r in vals]):.4f}",f"{np.mean([float(r['delta_macro_f1']) for r in vals]):+.4f}"])
    appendix = ['# Numerical appendix',
        'All tables and JSON retain every declared seed. Means below summarize MLP seeds without pooling them into an artificial 24,060-target population. TP/false-assignment ranges are min–max across seeds; support counts each target once.',
        '## Focus phases',md(['Phase','Support','Model','History','Mean F1','Mean Δ F1','TP','False assignments'],focus_rows),
        '## Phase-age strata',md(['Model','History','Prediction elapsed band','Support','Mean macro F1','Mean Δ'],boundary_rows),
        '## Complete machine-readable results',
        '- [per_seed.csv](per_seed.csv): pooled scores, paired deltas, scenario means and costs for every seed.\n- [per_phase.csv](per_phase.csv): every phase × model × horizon × seed, including precision/recall/TP/false assignments/support.\n- [per_scenario.csv](per_scenario.csv): every held-out scenario and paired delta.\n- [metrics.json](metrics.json): pooled and every fold confusion matrix, preprocessing and fit audits.\n- [paired.csv](paired.csv): exhaustive corrections/regressions/shared failures, globally and by phase/scenario.\n- [boundary.csv](boundary.csv) and [boundary_phase.csv](boundary_phase.csv): every seed and full class composition.\n- [scenario_exclusion.csv](scenario_exclusion.csv): no-refit sensitivity to removing each scored scenario.\n- [timing.csv](timing.csv): fold-level training, batch inference, and single-window median/p95.\n- [summary.json](summary.json), [collisions.json](collisions.json), [examples.json](examples.json).',
        '## Pooled confusion matrices',
        'All plots use seed 0, fixed before fitting, consistent 0–1 row-fraction color scales and integer-count annotations. All seeds and scenario matrices remain in metrics.json.']
    for m in NAMES:
        for h in [0,10,30,60]:
            appendix.append(f'![{NAMES[m]}, {h}s, seed 0](figures/04_confusion_{m}_{h}s.png)')
    (OUT/'NUMERICAL_APPENDIX.md').write_text('\n\n'.join(appendix)+'\n')


if __name__ == '__main__':
    main()
