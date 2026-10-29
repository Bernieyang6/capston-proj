"""Render checked model-only metrics as a research appendix and static figures."""
import argparse
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

from triage.model_only import MODELS, RATIONALE
from triage.model_comparison import sha256

NAMES={'logistic_regression':'Logistic regression','alert_count_rule':'Count rule','random_forest':'Random forest',
       'hist_gradient_boosting':'Histogram boosting','catboost':'CatBoost','lightgbm':'LightGBM','rbf_svm':'RBF SVM','mlp':'MLP'}


def table(headers,rows):
    return '\n'.join(['| '+' | '.join(headers)+' |','| '+' | '.join(['---']*len(headers))+' |']+
                     ['| '+' | '.join(map(str,row))+' |' for row in rows])+'\n\n'


def render(out,results):
    summary=json.loads((results/'summary.json').read_text())
    report=json.loads((out/'metrics.json').read_text())
    protocol=json.loads((out/'protocol.json').read_text())
    validation=json.loads((out/'validation.json').read_text())
    assert validation['passed'] and validation['metrics_sha256']==sha256(out/'metrics.json')
    stats=summary['models']
    classes=report['classes']
    scenarios=protocol['scenarios']
    phases=list(csv.DictReader((results/'per_phase.csv').open()))
    by_scenario=list(csv.DictReader((results/'per_scenario.csv').open()))
    lines=['# Model-only comparison: complete numerical appendix\n',
        'Completed October 29, 2026. **Development evidence on eight reused scenarios.** Main interpretation: [research note](RESEARCH_NOTE.md). All 18 complete model/seed runs are included; no best-seed selection.\n',
        '## Comparison\n',
        'Three fixed seeds (0/1/2) for forests, histogram boosting, CatBoost, LightGBM and MLP; one run for deterministic LR, rule and SVM. Means are across complete seeded evaluations, not an ensemble. SD is sample SD across seeds, not a confidence interval or independent-dataset uncertainty.\n']
    lines.append(table(['Model','Seeds','Pooled macro F1 mean ± SD','Seed range','Mean scenario F1','Accuracy','Mean training F1'],[
        [NAMES[n],stats[n]['macro_f1_present_classes']['n'],
         f"{stats[n]['macro_f1_present_classes']['mean']:.6f}"+(f" ± {stats[n]['macro_f1_present_classes']['sd']:.6f}" if stats[n]['macro_f1_present_classes']['sd'] is not None else ' (one run)'),
         f"{stats[n]['macro_f1_present_classes']['min']:.6f}–{stats[n]['macro_f1_present_classes']['max']:.6f}",
         f"{stats[n]['mean_scenario_macro_f1']['mean']:.6f}",f"{stats[n]['accuracy']['mean']:.6f}",
         f"{stats[n]['mean_training_macro_f1']['mean']:.6f}"] for n in MODELS]))
    lines += ['![Model means and all seeds](figures/comparison.png)\n',
        'Training F1 is the unweighted mean of eight in-sample fold scores, comparable to mean held-out scenario F1 but not an independent validation score. Training folds overlap.\n',
        '## Every seed\n']
    lines.append(table(['Model','Seed','Pooled F1','Mean scenario F1','Accuracy','Training mean F1'],[
        [NAMES[r['model']],r['seed'],f"{r['pooled']['macro_f1_present_classes']:.6f}",f"{r['mean_scenario_macro_f1']:.6f}",
         f"{r['pooled']['accuracy']:.6f}",f"{r['mean_training_macro_f1']:.6f}"] for r in report['runs'].values()]))
    lines += ['## Per-scenario macro F1\n','Cells are means across seeds. Supports are unique labeled seconds, not multiplied by seed count. Absent true phases are omitted from that scenario’s macro average; Wheeler has no cracking test support.\n']
    lines.append(table(['Scenario','n']+[NAMES[n] for n in MODELS],[
        [s,next(r['support'] for r in by_scenario if r['scenario']==s)]+[
            f"{np.mean([float(r['macro_f1']) for r in by_scenario if r['scenario']==s and r['model']==n]):.6f}" for n in MODELS] for s in scenarios]))
    lines += ['![Scenario differences](figures/scenario_deltas.png)\n','## Per-phase results\n',
        'P/R/F1 are arithmetic seed means. TP and false-assignment cells show the seed mean followed by the min–max count. A false assignment is any prediction into that phase whose true phase differs; it is **not** a benign false-positive rate. Exact integer counts for every seed are in [per_phase.csv](per_phase.csv).\n']
    for phase in classes:
        rows=[r for r in phases if r['phase']==phase]
        lines.append(f"### {phase} — true support {rows[0]['support']}\n")
        cells=[]
        for name in MODELS:
            selected=[r for r in rows if r['model']==name]
            means=[f"{np.mean([float(r[k]) for r in selected]):.6f}" for k in ['precision','recall','f1']]
            counts=[]
            for key in ['true_positive','false_assignment']:
                values=[int(r[key]) for r in selected]
                counts.append(f'{np.mean(values):.1f} [{min(values)}–{max(values)}]')
            cells.append([NAMES[name]]+means+counts)
        lines.append(table(['Model','Precision','Recall','F1','TP mean [range]','False assignments mean [range]'],cells))
    lines += ['![Phase F1 changes](figures/phase_deltas.png)\n','## Timings\n',
        'Local timings on the recorded host/platform; one compute thread, sequential folds and models. The resumed study combines October 28 reference/candidate fits with October 29 MLP fits; host load may differ, so timings are descriptive rather than a synchronized benchmark. Fit includes construction, preprocessing and weights. Batch prediction includes preprocessing and prediction, excludes data loading, scoring and serialization. Eight-fold totals below are **means per seed**, not totals over all seeds. Latencies combine all recorded fold/seed measurements; 32 evenly spaced held-out windows per fold, three calls per window after warmup. Inputs and models are already in memory. No parsing, feature building, model loading, network serving or one-second collection wait is included. These are local microbenchmarks, not end-to-end service guarantees.\n']
    lines.append(table(['Model','Fit total s / seed','Batch total s / seed','Single window median ms','p95 ms'],[
        [NAMES[n],f"{stats[n]['training_seconds']['mean']:.3f}",f"{stats[n]['prediction_seconds']['mean']:.6f}",
         f"{stats[n]['single_window_ms']['median']:.4f}",f"{stats[n]['single_window_ms']['p95']:.4f}"] for n in MODELS]))
    lines += ['## Confusion matrices\n',
        'Rows are true phases, columns predicted phases. These figures show the predeclared seed 0 for every model, not a selected seed. Integer matrices and full per-phase/per-scenario metrics for **every** seed are in [metrics.json](metrics.json).\n']
    for name in MODELS:
        lines.append(f'### {NAMES[name]}\n\n![{NAMES[name]} confusion matrix](figures/confusion_{name}.png)\n')
    lines += ['## Candidate capabilities and fixed budgets\n',table(['Model','Capability'],[[NAMES[n],RATIONALE[n]] for n in MODELS]),
        'Full parameters, seeds, preprocessing, weights, environment and input/code hashes were saved before fitting in [protocol.json](protocol.json). Trees use raw counts. LR/SVM/MLP use log1p and training-fold StandardScaler. All learned models use training-only n/(k·class count) balancing. MLP performs exactly 150 partial_fit epochs on a (64,32) ReLU network with Adam; no early stopping. No model receives outer held-out labels at fitting time.\n',
        '## Deterministic examples\n',
        'The complete [examples.json](examples.json) lists the first two identities in scenario/time order for each model × true phase × correction, regression or shared failure against LR, all at seed 0. Empty strata are not filled with alternatives. [paired_seed0.csv](paired_seed0.csv) reports available counts, so selected examples are not estimates of prevalence. Every selected second is rebuilt from raw records, with source file, 1-based record number and original-payload hash; the first two retained source records are linked as locators, not claimed to represent every alert in a dense window.\n',
        '## Validation and scope\n',
        f"Independent recomputation checked {validation['prediction_rows']:,} predictions across {validation['runs']} runs, all eight folds, every confusion matrix, P/R/F1/support, accuracy, scenario mean, identities, training-only scaling/weights and fixed epochs. [Validation details](validation.json).\n",
        f"Exact-vector collisions: {summary['collisions']['mixed_label_vectors']} mixed-label vectors contain {summary['collisions']['windows_in_mixed_vectors']:,} labeled seconds. {summary['collisions']['within_scenario_conflicting_windows']:,} seconds participate in conflicting vectors within their own scenario. These are representation ambiguities, not a proof of an out-of-scenario accuracy ceiling.\n",
        'The original raw/card hashes match the prior full raw/canonical reconciliation; the current 21-count table was rebuilt byte-for-byte, and all current labels and class supports were checked again. Unknown seconds are excluded from supervised scores and remain unknown. Labels are phase-time proxies, not individual-alert maliciousness. No unseen independent scenario is available in this study.\n']
    (results/'NUMERICAL_APPENDIX.md').write_text('\n'.join(lines))
    figures=results/'figures'
    figures.mkdir(exist_ok=True)
    plt.rcParams.update({'font.size':10,'axes.spines.top':False,'axes.spines.right':False,'figure.dpi':150})
    ordered=sorted(MODELS,key=lambda n:stats[n]['macro_f1_present_classes']['mean'])
    fig,ax=plt.subplots(figsize=(9,5))
    for i,name in enumerate(ordered):
        st=stats[name]['macro_f1_present_classes']
        ax.barh(i,st['mean'],color='#297f87',alpha=.8)
        values=[r['pooled']['macro_f1_present_classes'] for r in report['runs'].values() if r['model']==name]
        ax.scatter(values,[i]*len(values),color='#172b4d',s=22,zorder=3)
        ax.text(st['max']+.008,i,f"{st['mean']:.3f}",va='center')
    ax.set(yticks=range(len(ordered)),yticklabels=[NAMES[n] for n in ordered],xlim=(0,.65),xlabel='Pooled macro F1 (supported true phases)',title='Model means and every fixed seed · 8,020 held-out seconds')
    fig.tight_layout();fig.savefig(figures/'comparison.png');plt.close(fig)
    def heatmap(values,xlabels,ylabels,title,path):
        fig,ax=plt.subplots(figsize=(max(9,len(xlabels)*.95),5.5))
        vmax=max(.01,float(np.max(np.abs(values))))
        im=ax.imshow(values,cmap='RdBu',vmin=-vmax,vmax=vmax,aspect='auto')
        ax.set(xticks=range(len(xlabels)),xticklabels=xlabels,yticks=range(len(ylabels)),yticklabels=ylabels,title=title)
        plt.setp(ax.get_xticklabels(),rotation=40,ha='right')
        for i in range(len(ylabels)):
            for j in range(len(xlabels)):
                ax.text(j,i,f'{values[i,j]:+.3f}',ha='center',va='center',fontsize=8,
                        color='white' if abs(values[i,j])>vmax*.65 else '#182533')
        fig.colorbar(im,ax=ax,label='F1 difference from logistic regression')
        fig.tight_layout();fig.savefig(path);plt.close(fig)
    # The rule remains in every main table and its own matrix; omitting its
    # very large deficits here keeps the learned-model differences legible.
    names=[n for n in MODELS if n not in {'logistic_regression','alert_count_rule'}]
    scenario_values=np.array([[np.mean([float(r['macro_f1']) for r in by_scenario if r['model']==n and r['scenario']==s])-
         float(next(r['macro_f1'] for r in by_scenario if r['model']=='logistic_regression' and r['scenario']==s)) for s in scenarios] for n in names])
    phase_values=np.array([[next(r['delta_f1'] for r in summary['phase_attribution'] if r['model']==n and r['phase']==c) for c in classes] for n in names])
    heatmap(scenario_values,scenarios,[NAMES[n] for n in names],'Learned-model scenario F1 changes · means over fixed seeds',figures/'scenario_deltas.png')
    heatmap(phase_values,classes,[NAMES[n] for n in names],'Learned-model phase F1 changes · means over fixed seeds',figures/'phase_deltas.png')
    for name in MODELS:
        matrix=np.array(report['runs'][name+'/0']['pooled']['confusion_matrix'])
        normalized=matrix/matrix.sum(axis=1,keepdims=True)
        fig,ax=plt.subplots(figsize=(9,8))
        im=ax.imshow(normalized,vmin=0,vmax=1,cmap='Blues')
        ax.set(xticks=range(len(classes)),xticklabels=classes,yticks=range(len(classes)),yticklabels=classes,
               xlabel='Predicted phase',ylabel='True phase',title=f'{NAMES[name]} · seed 0\nCounts annotated; color is within-true-phase fraction')
        plt.setp(ax.get_xticklabels(),rotation=45,ha='right')
        for i in range(len(classes)):
            for j in range(len(classes)):
                ax.text(j,i,str(matrix[i,j]),ha='center',va='center',fontsize=8,color='white' if normalized[i,j]>.55 else '#182533')
        fig.colorbar(im,ax=ax,shrink=.7,label='Row fraction')
        fig.tight_layout();fig.savefig(figures/f'confusion_{name}.png');plt.close(fig)
    print(f'Wrote numerical appendix and {len(list(figures.glob("*.png")))} figures')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output-dir',type=Path,default=Path('outputs/model_only'))
    p.add_argument('--results-dir',type=Path,default=Path('results/model_only'))
    a=p.parse_args();render(a.output_dir,a.results_dir)
