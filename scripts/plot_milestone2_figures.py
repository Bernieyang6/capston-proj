#!/usr/bin/env python3
"""Render the completed milestone-2 studies; never fit models or build features.

Run with the existing plotting environment, from any directory:
  ~/.venvs/ait-model-only/bin/python scripts/plot_milestone2_figures.py
Only results/milestone2_figures is written. Metrics are reconstructed at full
precision from saved integer confusion matrices, then checked against saved
six-decimal metrics, CSVs and summaries. No experiment modules are imported.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import platform
import subprocess
import tempfile
from datetime import datetime
from collections import Counter, defaultdict
from pathlib import Path
import xml.etree.ElementTree as ET

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib import ticker
from matplotlib.patches import Rectangle
from matplotlib.text import Text
import numpy as np
from PIL import Image, ImageOps, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'results/milestone2_figures'
BLUE, ORANGE, GRAY, DARK = '#236A9F', '#B85F13', '#939CA5', '#242B33'
NAMES = {'logistic_regression': 'Logistic regression', 'alert_count_rule': 'Count rule (baseline)',
         'random_forest': 'Random forest', 'hist_gradient_boosting': 'Histogram boosting',
         'catboost': 'CatBoost', 'lightgbm': 'LightGBM', 'rbf_svm': 'RBF SVM', 'mlp': 'MLP'}
STEMS = ['01_incident_card', '02_displayed_evidence', '03_model_comparison',
         '04_completed_window_performance', '05_completed_window_population',
         '06_preceding_context', '07_scenario_breadth', '08_phase_tradeoffs', '09_input_conflicts']
TITLES = ['Same evidence, clearer incident cards', 'Fewer displayed evidence rows',
          'Different models, same one-second inputs', 'Completed-window performance',
          'Wider windows retain fewer targets', 'Preceding context: model-dependent gains',
          'SVM +10s improves all eight scenarios', 'Phase gains come with tradeoffs',
          'Fewer targets share conflicting inputs']
SOURCES = {}
CHECKS = []


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


def source(name):
    p = ROOT / name
    if name not in SOURCES:
        SOURCES[name] = {'sha256': sha(p), 'bytes': p.stat().st_size}
    return p


def read(name):
    return json.loads(source(name).read_text())


def rows(name):
    with source(name).open() as f:
        return list(csv.DictReader(f))


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    CHECKS.append(name)


def metric(saved, classes):
    cm = np.asarray(saved['confusion_matrix'], dtype=np.int64)
    support, predicted, tp = cm.sum(1), cm.sum(0), cm.diagonal()
    f1 = np.divide(2. * tp, support + predicted, out=np.zeros(len(classes)), where=(support + predicted) > 0)
    macro = float(f1[support > 0].mean())
    assert int(cm.sum()) == saved['n']
    assert abs(macro - saved['macro_f1_present_classes']) <= 0.000000501
    phases = []
    for i, phase in enumerate(classes):
        p = saved['per_class'][phase]
        assert p['support'] == int(support[i]) and p['predicted'] == int(predicted[i])
        assert p['f1'] is None if support[i] == 0 else abs(p['f1'] - f1[i]) <= 0.000000501
        phases.append({'phase': phase, 'support': int(support[i]), 'predicted': int(predicted[i]),
                       'tp': int(tp[i]), 'false_assignments': int(predicted[i] - tp[i]),
                       'precision': float(tp[i] / predicted[i]) if predicted[i] else 0.,
                       'recall': float(tp[i] / support[i]) if support[i] else None,
                       'f1': float(f1[i]) if support[i] else None})
    return {'macro': macro, 'n': int(cm.sum()), 'phases': phases, 'matrix': cm.tolist()}


def validate_predictions(folder, metrics, temporal=False):
    matrices, identities, predictions = {}, {}, {}
    labels = {c: i for i, c in enumerate(metrics['classes'])}
    with gzip.open(source(f'results/{folder}/predictions.jsonl.gz'), 'rt') as f:
        for line in f:
            r = json.loads(line)
            k = f"{r['model']}/{r['horizon']}/{r['seed']}" if temporal else f"{r['model']}/{r['seed']}"
            if k not in matrices:
                matrices[k] = np.zeros((10, 10), dtype=np.int64)
                identities[k], predictions[k] = set(), {}
            ident = (r['scenario'], r['window_start_epoch'], r['true_proxy_label'])
            assert ident not in identities[k]
            identities[k].add(ident)
            predictions[k][ident] = r['predicted_label']
            matrices[k][labels[r['true_proxy_label']], labels[r['predicted_label']]] += 1
    ref = next(iter(identities.values()))
    check(f'{folder}: all saved runs cover identical 8,020 labeled target identities',
          len(ref) == 8020 and all(x == ref for x in identities.values()))
    check(f'{folder}: saved prediction counts reproduce every pooled confusion matrix',
          set(matrices) == set(metrics['runs']) and all(np.array_equal(v, metrics['runs'][k]['pooled']['confusion_matrix']) for k, v in matrices.items()))
    return predictions


def first_card(path):
    # The published file uses one top-level card per unindented { ... } block.
    # Incremental raw_decode avoids loading a 494 MB scenario for a 204-row card.
    with source(path).open() as f:
        buffer = ''
        while True:
            chunk = f.read(65536)
            if not chunk:
                raise ValueError('No complete first card')
            buffer += chunk
            try:
                return json.JSONDecoder().raw_decode(buffer.lstrip()[1:].lstrip())[0]
            except json.JSONDecodeError:
                pass


def collect():
    model = read('results/model_only/metrics.json')
    temporal = read('results/temporal_final/metrics.json')
    windows = read('results/completed_window_comparison.json')
    mproto = read('results/model_only/protocol.json')
    read('results/temporal_final/protocol.json')
    classes = model['classes']
    check('class order agrees across completed studies', classes == temporal['classes'] == mproto['classes'])
    check('model-only input has original 21 features', len(mproto['feature_names']) == 21)
    mp = validate_predictions('model_only', model)
    tp = validate_predictions('temporal_final', temporal, True)
    for m, seeds in [('mlp', [0, 1, 2]), ('rbf_svm', [0])]:
        for seed in seeds:
            check(f'{m}/{seed}: current-only predictions identical between studies', mp[f'{m}/{seed}'] == tp[f'{m}/0/{seed}'])
    summaries = read('results/model_only/summary.json')['models']
    mrows = rows('results/model_only/per_seed.csv')
    models = []
    for m in NAMES:
        runs = [r for r in model['runs'].values() if r['model'] == m]
        check(f'{m}: all declared seeds included', sorted(r['seed'] for r in runs) == sorted(mproto['models'][m]['seeds']))
        exact = [metric(r['pooled'], classes)['macro'] for r in runs]
        saved = [r['pooled']['macro_f1_present_classes'] for r in runs]
        mean = float(np.mean(exact))
        sd = float(np.std(exact, ddof=1)) if len(exact) > 1 else None
        summary = summaries[m]['macro_f1_present_classes']
        check(f'{m}: mean and sample SD reconcile with saved summary',
              abs(mean - summary['mean']) < 0.00000051 and (sd is None or abs(sd - summary['sd']) < 0.000001))
        for r in runs:
            match = next(x for x in mrows if x['model'] == m and int(x['seed']) == r['seed'])
            assert float(match['pooled_macro_f1']) == r['pooled']['macro_f1_present_classes']
        models.append({'model': m, 'mean': mean, 'sd': sd, 'n_seeds': len(exact), 'seeds': [r['seed'] for r in runs], 'scores': exact, 'saved_scores': saved})
    context, scenarios, phases = [], [], []
    tsummary = read('results/temporal_final/summary.json')
    tcsv = rows('results/temporal_final/per_seed.csv')
    scsv = rows('results/temporal_final/per_scenario.csv')
    pcsv = rows('results/temporal_final/per_phase.csv')
    for m in ['mlp', 'rbf_svm']:
        for h in [0, 10, 30, 60]:
            runs = [r for r in temporal['runs'].values() if r['model'] == m and r['horizon'] == h]
            assert len(runs) == (3 if m == 'mlp' else 1)
            vals = []
            for r in runs:
                exact = metric(r['pooled'], classes)
                assert exact['n'] == 8020
                vals.append(exact['macro'])
                saved_row = next(x for x in tcsv if x['model'] == m and int(x['horizon']) == h and int(x['seed']) == r['seed'])
                assert float(saved_row['pooled_macro_f1']) == r['pooled']['macro_f1_present_classes']
                if m == 'rbf_svm' and h in [0, 10]:
                    for phase in exact['phases']:
                        saved_phase = next(x for x in pcsv if x['model'] == m and int(x['horizon']) == h and x['phase'] == phase['phase'])
                        assert int(saved_phase['support']) == phase['support']
                        assert int(saved_phase['true_positives']) == phase['tp']
                        assert int(saved_phase['false_assignments']) == phase['false_assignments']
                        assert abs(float(saved_phase['f1']) - phase['f1']) < 0.00000051
                        phases.append({'horizon': h, **phase})
                    for fold in r['folds']:
                        fm = metric(fold['metrics'], classes)
                        scenario = fold['held_out_scenario']
                        saved_scenario = next(x for x in scsv if x['model'] == m and int(x['horizon']) == h and x['scenario'] == scenario)
                        assert abs(float(saved_scenario['macro_f1']) - fm['macro']) < 0.00000051
                        scenarios.append({'horizon': h, 'scenario': scenario, 'macro': fm['macro'], 'n': fm['n']})
            mean = float(np.mean(vals)); sd = float(np.std(vals, ddof=1)) if len(vals) > 1 else None
            saved_summary = next(x for x in tsummary if x['model'] == m and x['horizon'] == h)
            assert abs(mean - saved_summary['pooled_macro_f1_mean']) < 0.00000051
            assert sd is None or abs(sd - saved_summary['pooled_macro_f1_sample_sd']) < 0.000001
            context.append({'model': m, 'horizon': h, 'mean': mean, 'sd': sd, 'scores': vals, 'n': 8020})
    check('all context means, seed sample SDs, scenario scores and phase counts reconcile', True)
    duration = []
    for d, run in windows['experiment_a'].items():
        wm = metric(run['pooled'], classes)
        audits = windows['feature_audit']['durations'][d]['scenarios']
        assert sum(a['nonempty_by_eligibility']['labeled'] for a in audits.values()) == wm['n']
        for phase in wm['phases']:
            assert sum(a['class_support'].get(phase['phase'], 0) for a in audits.values()) == phase['support']
        duration.append({'seconds': int(d), 'macro': wm['macro'], 'n': wm['n'], 'supported_phases': sum(p['support'] > 0 for p in wm['phases'])})
    check('duration metrics and eligible supports reconcile with feature audit', True)
    check('one-second LR confusion matrix agrees with model-only study', windows['experiment_a']['1']['pooled']['confusion_matrix'] == model['runs']['logistic_regression/0']['pooled']['confusion_matrix'])
    compression = read('results/incident_cards_v3_full.json')
    for field in ['original_alerts', 'displayed_groups', 'card_count']:
        check(f'v3 {field}: sum of all eight scenario partitions agrees', sum(x[field] for x in compression['partitions']) == compression[field])
    hist = compression['group_sizes']['histogram']
    check('v3 group-size histogram conserves both groups and evidence', sum(hist.values()) == compression['displayed_groups'] and sum(int(k)*v for k,v in hist.items()) == compression['original_alerts'])
    reduction = 1 - compression['displayed_groups'] / compression['original_alerts']
    check('v3 reduction denominator and evidence checks agree', reduction == compression['display_row_reduction'] and compression['evidence_check']['passed'] and compression['v2_fields_unchanged'])
    adoption = read('results/reference_case_adoption.json')
    read('results/reference_case_validation.json')
    v2 = read('results/incident_cards_v2_full.json')
    card = first_card('outputs/ait_ads_v3_15m/fox_incidents.json')
    ref = adoption['examples']['high/partial']
    with source('outputs/reference_cases_reviewed/fox_cases.jsonl').open() as f:
        actual_ref = next(r for line in f if (r := json.loads(line))['local_id'] == ref['local_id'])
    check('actual reference export retains all 204 matching evidence references and messages',
          len(actual_ref['alerts']) == card['alert_count'] and all(
              a['evidence_locator']['evidence_ref'] == e['evidence_ref'] and a['description'] == e['message']
              for a,e in zip(actual_ref['alerts'],card['evidence'])))
    check('card and reference export hashes match the saved adoption audit',
          SOURCES['outputs/ait_ads_v3_15m/fox_incidents.json']['sha256'] == adoption['scenarios']['fox_incidents']['input_sha256'] and
          SOURCES['outputs/reference_cases_reviewed/fox_cases.jsonl']['sha256'] == adoption['scenarios']['fox_incidents']['output_sha256'])
    check('card matches reference-case audit and original bounded policy', ref['local_id'] == f"{card['scenario']}:{card['incident_id']}" and ref['alert_count'] == card['alert_count'] and ref['legacy_baseline']['summary'] == card['summary'] and ref['grouping'] == card['grouping'])
    members = [i for g in card['repeated_groups'] for i in g['member_indices']]
    check('illustrated card groups partition all original evidence once', sorted(members) == list(range(card['alert_count'])) and len(card['repeated_groups']) == card['repeated_group_count'])
    sev = Counter(e['severity'] or 'unknown' for e in card['evidence'])
    check('illustrated ordinal severity and missingness match evidence', dict(sev) == ref['incident_severity']['severity_counts'] and max((x for x in sev if x != 'unknown'), key=['low','medium','high','critical'].index) == ref['incident_severity']['severity'])
    # Take only the two displayed groups and two evidence excerpts, not whole exports.
    groups = card['repeated_groups'][:2]
    excerpts = [dict(index=i, **card['evidence'][i]) for i in groups[0]['member_indices'][:2]]
    case = {k: card[k] for k in ['scenario','incident_id','alert_count','time_start','time_end','entities','risk_score','grouping','repeated_group_count']}
    case.update(severity=ref['incident_severity'], groups=groups, excerpts=excerpts,
                original_card_file='outputs/ait_ads_v3_15m/fox_incidents.json',
                reference_case_file='outputs/reference_cases_reviewed/fox_cases.jsonl',
                evidence_ref_sha256=hashlib.sha256('\n'.join(e['evidence_ref'] for e in card['evidence']).encode()).hexdigest())
    collisions = read('results/temporal_final/collisions.json')
    check('collision affected-target counts reconcile with phase subtotals', all(sum(r['mixed_window_phase_support'].values()) == r['windows_in_mixed_vectors'] for r in collisions))
    for f in ['results/INCIDENT_CARDS_V2.md','results/INCIDENT_CARDS_V3.md','results/REFERENCE_INCIDENT_METHODS.md',
              'results/CONTROLLED_EXPERIMENTS.md','results/model_only/RESEARCH_NOTE.md','results/temporal_final/RESEARCH_NOTE.md']:
        source(f)
    # Published grouping audit contains quantiles, not a complete distribution.
    assert set(['median','p95','max']).issubset(v2['policies']['baseline']['duration_seconds'])
    return dict(models=models, context=context, windows=duration, scenarios=scenarios, phases=phases,
                collisions=collisions, case=case, compression={k: compression[k] for k in ['original_alerts','displayed_groups','card_count','display_row_reduction']}, classes=classes)


def style(slide):
    fs = 19 if slide else 11
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': fs, 'axes.labelsize': fs,
                        'axes.titlesize': 26 if slide else 15, 'xtick.labelsize': fs, 'ytick.labelsize': fs,
                        'legend.fontsize': fs, 'text.color': DARK, 'axes.labelcolor': DARK,
                        'xtick.color': DARK, 'ytick.color': DARK, 'axes.edgecolor': '#9DA4AA',
                        'axes.spines.top': False, 'axes.spines.right': False,
                        'axes.linewidth': .65, 'grid.color': '#E4E7EA', 'grid.linewidth': .65,
                        'svg.fonttype': 'none', 'pdf.fonttype': 42, 'savefig.facecolor': 'white',
                        'figure.facecolor': 'white', 'svg.hashsalt': 'milestone2'})
    return fs


def base(i, slide, subtitle='', left=None):
    fs = style(slide)
    heights = {0: 5.45, 2: 4.7, 6: 4.65, 7: 5.2}
    fig, ax = plt.subplots(figsize=(13.333333, 7.5) if slide else (7, heights.get(i, 4.4)))
    fig.subplots_adjust(left=left or .14, right=.96, bottom=.19 if slide else .20, top=.78)
    fig.text(.055, .948, TITLES[i], va='top', fontsize=26 if slide else 15, weight='bold')
    if subtitle:
        fig.text(.055, .875, subtitle, va='top', fontsize=fs, color='#56616D')
    ax.set_axisbelow(True)
    return fig, ax, fs


def foot(fig, text, slide):
    fig.text(.055, .035, text, fontsize=16 if slide else 9.5, color='#56616D', va='bottom')


def draw_card(data, slide):
    c = data['case']; s = c['severity']
    fig, ax, fs = base(0, slide, f"{c['scenario'].title()} · {c['incident_id']}  |  same {c['alert_count']} retained alerts")
    ax.remove()
    size = 17 if slide else 10
    # Drawing in figure coordinates gives distinct typography and spacing per layout.
    for x, title in [(.055, 'Before · individual evidence'), (.525, 'After · grouped observations')]:
        fig.add_artist(Rectangle((x, .11), .42, .68, transform=fig.transFigure, facecolor='white', edgecolor='#CDD3D9', lw=.8))
        fig.text(x+.016, .76, title, fontsize=20 if slide else 11.5, weight='bold', va='top')
    def text(x,y,t,**kw):
        fig.text(x,y,t,fontsize=size,va='top',linespacing=1.35,**kw)
    for x in [.071,.541]:
        date=datetime.fromisoformat(c['time_start'].replace('Z','+00:00')).strftime('%d %b %Y')
        text(x,.695, f"{date} · UTC\n{c['time_start'][11:19]}–{c['time_end'][11:19]}")
        text(x,.605, f"Entities (excerpt)\nhost: {c['groups'][0]['fields']['host']} · user: {c['entities']['user'][0]}")
    text(.071,.515, f"Historical score: {c['risk_score']}/100\nUncalibrated rule score")
    text(.541,.515, f"Observed severity: {s['severity'].title()}\n{s['known_alerts']} known · {s['unknown_alerts']} unknown (partial)")
    text(.071,.416, 'Evidence excerpts',weight='bold')
    text(.541,.416, f"{c['repeated_group_count']} groups from {c['alert_count']} alerts",weight='bold')
    for j,e in enumerate(c['excerpts']):
        y=.369-j*.09
        text(.071,y, f"{e['timestamp'][11:19]}  ·  {e['severity'].title()}\n{e['message']}")
    for j,g in enumerate(c['groups']):
        y=.369-j*.09
        text(.541,y, f"{g['alert_count']} × {g['fields']['message']}\n{g['time_first'][11:19]} · {g['fields']['severity'].title()}")
    text(.071,.195, f"+ {c['alert_count']-len(c['excerpts'])} other records")
    text(.541,.195, f"+ {c['repeated_group_count']-2} other groups")
    text(.071,.15, f"Browse all {c['alert_count']} evidence records",color=BLUE)
    text(.541,.15, 'Expand groups → original evidence',color=BLUE)
    foot(fig, 'Reconstructed illustrations from saved outputs · unconfirmed candidate case\nSame bounded grouping; historical score and ordinal severity are different measures.',slide)
    fig.texts[-1].set_y(.02)
    return fig


def render(i, data, slide):
    if i == 0:
        return draw_card(data,slide)
    if i == 1:
        c = data['compression']
        fig,ax,fs = base(i,slide, f"{c['card_count']:,} bounded candidate cards · eight scenarios",left=.16)
        vals=[c['original_alerts'],c['displayed_groups']]
        ax.bar([0,1],vals,width=.5,color=[GRAY,BLUE])
        ax.set(xticks=[0,1],xticklabels=['Original retained\nevidence rows','Displayed repeated-\nalert groups'],ylim=(0,3200000),ylabel='Rows')
        ax.yaxis.set_major_formatter(ticker.FuncFormatter(lambda x,_: f'{x/1e6:g}M'))
        ax.yaxis.set_major_locator(ticker.MultipleLocator(1000000))
        ax.grid(axis='y')
        for x,v in enumerate(vals): ax.text(x,v+70000,f'{v:,}',ha='center',fontsize=fs,weight='bold')
        ax.text(1,1900000,f"{100*c['display_row_reduction']:.2f}% fewer\ndisplayed rows",ha='center',fontsize=fs+1,color=BLUE,weight='bold')
        foot(fig,'All original evidence remains accessible; this measures presentation reduction.',slide)
    elif i == 2:
        rs=sorted(data['models'],key=lambda r:r['mean'],reverse=True)
        fig,ax,fs=base(i,slide,'8,020 targets · original 21 current-second features',left=.30)
        y=np.arange(len(rs)); colors=[BLUE if r['model']=='mlp' else ORANGE if r['model']=='rbf_svm' else GRAY for r in rs]
        ax.barh(y,[r['mean'] for r in rs],height=.6,color=colors)
        for j,r in enumerate(rs):
            if r['sd'] is not None:
                ax.errorbar(r['mean'],j,xerr=r['sd'],fmt='none',ecolor=DARK,elinewidth=1,capsize=3)
            ax.text(r['mean']+(r['sd'] or 0)+.009,j,f"{r['mean']:.3f}",va='center',fontsize=fs)
        ax.set(yticks=y,yticklabels=[NAMES[r['model']] for r in rs],xlim=(0,.50),xlabel='Mean pooled macro F1 across seeds')
        ax.invert_yaxis();ax.grid(axis='x');ax.spines['left'].set_visible(False);ax.tick_params(axis='y',length=0)
        foot(fig,'Whiskers: ±1 sample SD across declared seeds; not a confidence interval.',slide)
    elif i in [3,5]:
        subtitle = 'Fixed logistic regression · eligible populations change' if i==3 else 'Same 8,020 one-second targets at every history length'
        fig,ax,fs=base(i,slide,subtitle)
        if i==5:fig.subplots_adjust(bottom=.25)
        ax.set(ylim=(.28,.50),yticks=np.arange(.28,.501,.04),ylabel='Pooled macro F1',xlim=(-2,63))
        ax.grid(axis='y')
        if i==3:
            rs=data['windows'];x=[r['seconds'] for r in rs];y=[r['macro'] for r in rs]
            ax.plot(x,y,'o-',color=BLUE,lw=2,ms=7 if slide else 5)
            ax.set(xticks=x,xlabel='Completed window duration (seconds)')
            for a,b in zip(x,y):ax.annotate(f'{b:.3f}',(a,b),xytext=(0,10),textcoords='offset points',ha='center',fontsize=fs)
            foot(fig,'Focused F1 scale: 0.28–0.50 · target duration, population and supported phases vary.',slide)
        else:
            for m,color,mark,ls in [('mlp',BLUE,'o','-'),('rbf_svm',ORANGE,'s','--')]:
                rs=[r for r in data['context'] if r['model']==m];x=[r['horizon'] for r in rs];y=[r['mean'] for r in rs]
                if m=='mlp':ax.fill_between(x,[r['mean']-r['sd'] for r in rs],[r['mean']+r['sd'] for r in rs],color=color,alpha=.12,lw=0)
                ax.plot(x,y,marker=mark,ls=ls,color=color,lw=2,ms=7 if slide else 5,label='MLP · 3-seed mean' if m=='mlp' else 'RBF SVM · deterministic')
            ax.set(xticks=[0,10,30,60],xlabel='Preceding history (seconds)')
            ax.legend(frameon=False,loc='lower right')
            foot(fig,'Focused F1 scale: 0.28–0.50 · MLP shading: ±1 seed sample SD\nHistory precedes the current second; no extra H-second collection wait.',slide)
    elif i==4:
        rs=data['windows'];fig,ax,fs=base(i,slide,'Wholly phase-contained, nonempty completed windows',left=.16)
        x=np.arange(4);vals=[r['n'] for r in rs]
        ax.bar(x,vals,width=.57,color=BLUE)
        ax.set(xticks=x,xticklabels=[str(r['seconds']) for r in rs],ylim=(0,10200),ylabel='Labeled targets',xlabel='Completed window duration (seconds)')
        ax.yaxis.set_major_locator(ticker.MultipleLocator(2000));ax.yaxis.set_major_formatter(ticker.StrMethodFormatter('{x:,.0f}'));ax.grid(axis='y')
        for a,r in zip(x,rs):ax.text(a,r['n']+250,f"{r['n']:,}\n{r['supported_phases']} phases",ha='center',va='bottom',fontsize=fs)
        foot(fig,'Wider windows lose short phases and intervals crossing phase boundaries.',slide)
    elif i in [6,7]:
        isphase=i==7
        subtitle='SVM current-only vs SVM +10s · all ten phases' if isphase else 'Same target population per scenario · deterministic SVM'
        fig,ax,fs=base(i,slide,subtitle,left=.40 if isphase else .28)
        rs=data['phases'] if isphase else data['scenarios'];key='phase' if isphase else 'scenario';value='f1' if isphase else 'macro'
        labels=data['classes'] if isphase else sorted({r[key] for r in rs})
        a=[next(r for r in rs if r[key]==v and r['horizon']==0) for v in labels]
        b=[next(r for r in rs if r[key]==v and r['horizon']==10) for v in labels]
        for j,(r,s) in enumerate(zip(a,b)):ax.plot([r[value],s[value]],[j,j],color='#AAB1B8',lw=1.5,zorder=1)
        ax.scatter([r[value] for r in a],range(len(a)),s=65 if slide else 35,facecolor='white',edgecolor='#636C75',marker='o',linewidth=1.5,label='SVM current-only',zorder=3)
        ax.scatter([r[value] for r in b],range(len(b)),s=65 if slide else 35,color=ORANGE,marker='s',label='SVM +10s',zorder=2)
        textlabels=[f"{r[key].replace('_',' ').capitalize()}  (n={r['support']:,})" if isphase else r[key].capitalize() for r in a]
        ax.set(yticks=range(len(a)),yticklabels=textlabels,xlim=(-.02,1.04) if isphase else (.20,.72),xlabel='Per-phase F1' if isphase else 'Scenario macro F1')
        ax.invert_yaxis();ax.grid(axis='x');ax.tick_params(axis='y',length=0);ax.spines['left'].set_visible(False)
        ax.legend(frameon=False,loc='lower right',bbox_to_anchor=(1,1.01),ncol=2,fontsize=16 if slide else 9.5,columnspacing=1.0,handletextpad=.4)
        foot(fig,'n = true phase support · F1 combines precision and recall; exact counts in caption notes.' if isphase else 'Focused F1 scale: 0.20–0.72 · eight reused scenarios, not independent new validation.',slide)
    else:
        rs=data['collisions'];fig,ax,fs=base(i,slide,'Same 8,020 labeled targets · exact-vector label conflicts',left=.16)
        vals=[r['windows_in_mixed_vectors'] for r in rs]
        ax.bar(range(4),vals,color=BLUE,width=.57)
        ax.set(xticks=range(4),xticklabels=[str(r['horizon']) for r in rs],ylim=(0,3300),ylabel='Targets in conflicting vectors',xlabel='Preceding history (seconds)')
        ax.yaxis.set_major_formatter(ticker.StrMethodFormatter('{x:,.0f}'));ax.yaxis.set_major_locator(ticker.MultipleLocator(1000));ax.grid(axis='y')
        for j,v in enumerate(vals):ax.text(j,v+65,f'{v:,}',ha='center',fontsize=fs,weight='bold')
        foot(fig,'Targets share identical inputs with other phase labels; fewer conflicts ≠ guaranteed gains.',slide)
    return fig


def write_csv(name, rs):
    with (OUT/'data'/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rs[0]));w.writeheader();w.writerows(rs)


def export(data):
    exports=[];bounds=[]
    datahash=sha(OUT/'data/figure_data.json')
    for layout in ['report','slides']:
        slide=layout=='slides'
        for i,stem in enumerate(STEMS):
            fig=render(i,data,slide)
            fig.canvas.draw();renderer=fig.canvas.get_renderer()
            outside=[]
            texts=list(fig.texts)
            for ax in fig.axes:
                texts += list(ax.texts) + [ax.xaxis.label,ax.yaxis.label]
                if ax.get_legend() is not None:texts += list(ax.get_legend().get_texts())
                for axis,limits in [(ax.xaxis,ax.get_xlim()),(ax.yaxis,ax.get_ylim())]:
                    for tick in axis.get_major_ticks():
                        if min(limits) <= tick.get_loc() <= max(limits):texts.append(tick.label1)
            for t in texts:
                if not t.get_visible() or not t.get_text():continue
                b=t.get_window_extent(renderer)
                if b.x0 < -1 or b.y0 < -1 or b.x1 > fig.bbox.width+1 or b.y1 > fig.bbox.height+1:
                    outside.append(t.get_text())
            bounds.append({'layout':layout,'figure':stem,'text_outside_canvas':outside})
            assert not outside,(layout,stem,outside)
            for ext in ['png','svg','pdf']:
                path=OUT/layout/f'{stem}.{ext}'
                metadata={'Creator':'plot_milestone2_figures.py', 'Title':TITLES[i]}
                if ext=='pdf':metadata['Subject']=f'Same figure_data.json SHA256 {datahash}'
                elif ext=='svg':metadata['Description']=f'figure_data.json SHA256 {datahash}'
                else:metadata['Description']=f'figure_data.json SHA256 {datahash}'
                fig.savefig(path,dpi=300,metadata=metadata)
                if ext=='png':
                    with Image.open(path) as img:
                        assert min(img.info['dpi']) >= 299.99
                        assert img.width >= (3999 if slide else 2100)
                elif ext=='svg':
                    tree=ET.parse(path)
                    assert not tree.findall('.//{http://www.w3.org/2000/svg}image')
                else:
                    content=path.read_bytes()
                    assert content.startswith(b'%PDF-') and b'/Subtype /Image' not in content
                exports.append({'path':str(path.relative_to(ROOT)),'sha256':sha(path),'bytes':path.stat().st_size,'data_sha256':datahash})
            plt.close(fig)
    check('all 54 exports exist; PNGs at 300 dpi; SVG/PDF contain vector marks',len(exports)==54)
    check('all 18 layouts pass text-within-canvas check',all(not r['text_outside_canvas'] for r in bounds))
    # Contact sheets are navigation previews, not report/slide source images.
    for layout in ['report','slides']:
        width,height=750,530 if layout=='report' else 455
        sheet=Image.new('RGB',(width*3,height*3),'#E8ECF0')
        for i,stem in enumerate(STEMS):
            with Image.open(OUT/layout/f'{stem}.png') as im:
                tile=ImageOps.contain(im.convert('RGB'),(width-20,height-35))
                x=(i%3)*width+(width-tile.width)//2;y=(i//3)*height+25
                sheet.paste(tile,(x,y))
                ImageDraw.Draw(sheet).text(((i%3)*width+12,(i//3)*height+7),f'{i+1:02d} / {layout}',fill=DARK)
        sheet.save(OUT/f'CONTACT_SHEET_{layout}.png')
    return exports,bounds


def docs(data):
    c=data['compression'];case=data['case']
    common='All classification figures show agreement with phase-time proxy labels, not confirmed malicious-alert detection. Eight AIT-ADS scenarios were repeatedly used during development; leave-one-scenario-out folds do not make them a new independent validation set. Unknown targets are excluded, not labeled benign. Pooled macro F1 averages the phase F1 values with positive true support after pooling held-out predictions; it is not mean scenario F1. No significance, calibrated risk, or analyst-time claim is made.'
    precision='Plot values are calculated at full precision from saved integer confusion matrices; stored six-decimal metrics, per-seed CSVs and summaries are checked within their rounding precision. Seed aggregation is the arithmetic mean of each seed’s pooled macro F1, not an ensemble and not a mean over scenario F1. Sample SD uses ddof=1. This slightly changes sub-microdecimal digits relative to means of already rounded saved scores, while all displayed three-decimal values agree.'
    sections=[
      ("The same 204 alerts become 143 navigable groups, with observed severity separated from the old score.",
       "Reconstructed before/after illustrations for Fox incident-127, using the identical bounded 15-minute candidate and all 204 retained evidence records. The before view shows two members of one repeated observation individually; the after view shows that nine-member group and the next saved three-member group, with remaining records/groups omitted only from the illustration. The maximum observed severity is High, based on 185 known and 19 unknown severities; this is a partial ordinal assessment. The historical 70/100 rule score is preserved as a different, uncalibrated measure. All original evidence remains reachable.",
       "`outputs/ait_ads_v3_15m/fox_incidents.json`, first card, `incident_id=incident-127`: `time_start`, `time_end`, `entities`, `risk_score`, `evidence`, `repeated_groups[*].{fields,alert_count,time_first,time_last,member_indices}`, `repeated_group_count`; `results/reference_case_adoption.json: examples['high/partial'].{local_id,legacy_baseline,incident_severity}`; `results/incident_cards_v3_full.json: v2_fields_unchanged, evidence_check`. The corresponding complete case is in `outputs/reference_cases_reviewed/fox_cases.jsonl`, `local_id=fox:incident-127`.",
       "One real candidate, 204 retained alerts, 143 exact-signature presentation groups; bounded/15m/any grouping is unchanged. No ML model applies. Entities are explicitly excerpts of the full saved list. The two group descriptions coincide in short message text, but their full signatures differ and they remain separate.",
       "These are illustrations, not screenshots. The historical v2 comparator was temporary and removed after the saved comparison; the before view is reconstructed from the preserved v2 fields in v3, whose equality was audited. This does not compare the older transitive grouping with a different bounded incident. Unknown severity is not Low, and numeric score and ordinal severity are neither equivalent nor calibrated."),
      (f"Exact repeated-observation grouping yields {100*c['display_row_reduction']:.2f}% fewer displayed rows.",
       f"Across the same {c['card_count']:,} bounded candidate cards in eight scenarios, {c['original_alerts']:,} retained evidence rows are represented by {c['displayed_groups']:,} repeated-alert groups: {100*c['display_row_reduction']:.2f}% fewer displayed rows. The reduction is 100 × (1 − groups / retained rows). Every original evidence record remains accessible through group membership.",
       "`results/incident_cards_v3_full.json: original_alerts, displayed_groups, card_count, display_row_reduction, partitions[*], group_sizes.histogram, evidence_check, v2_fields_unchanged`.",
       "Full paired-source retained population after the historical exact deduplication, bounded 15-minute/any-entity policy. Sum counts across eight scenarios, independently reconciled with the group-size histogram. No classifier applies.",
       "Display compression measures neither fewer attacks, detection quality, nor measured analyst workload/time savings. Raw loaded count 2,655,821 is not the retained-row denominator."),
      ("MLP and RBF SVM lead this fixed-input comparison; rare-phase limitations remain.",
       "Pooled macro F1 for every model in the completed model-only study on identical 8,020 one-second targets and the original 21 current-second count features. Bars are sorted by the arithmetic mean across all declared seeds; labels show three decimals. Whiskers denote ±1 sample SD (ddof=1) for three-seed models. Logistic regression, the simple count rule and deterministic RBF SVM have one declared run and no variation whisker; histogram boosting has three identical results and zero seed SD.",
       "`results/model_only/metrics.json: classes, runs[model/seed].pooled.{confusion_matrix,n,macro_f1_present_classes}`; `protocol.json: feature_names,models[*].seeds`; cross-checks: `per_seed.csv`, `summary.json: models[*].macro_f1_present_classes`.",
       "Original 21 current-second counts; same nonempty, fully phase-contained one-second targets; eight whole-scenario folds per seed. MLP, random forest, histogram boosting, CatBoost and LightGBM each use seeds 0,1,2. Historical richer-feature comparisons are separate and excluded.",
       "Seed SD is algorithmic variation on fixed data, not a confidence interval for new scenarios or evidence of a universally best model. Bar axes start at zero."),
      ("Wider completed windows do not improve pooled F1 under the fixed LR protocol.",
       "Pooled macro F1 for the existing fixed logistic-regression procedure across 1, 10, 30 and 60-second completed windows. Numerical x spacing reflects elapsed duration. Eligible targets and supported phases change with duration, so the scores are not a matched-population estimate of the effect of more information. The focused vertical score range is 0.28–0.50, shared with Figure 06.",
       "`results/completed_window_comparison.json: experiment_a[duration].pooled.{confusion_matrix,n,per_class}, protocol.experiment_a`; `results/CONTROLLED_EXPERIMENTS.md` for design reconciliation.",
       "Disjoint UTC epoch-aligned windows; same 21 count definitions aggregated over the completed window, fixed LR C=1, balanced weights, log1p and training-only scaler, seed 0, whole-scenario folds. Macro denominator is 10/9/9/6 supported phases.",
       "Completed-window duration changes the prediction target, class mix and eligibility; it is not preceding temporal context. Prediction requires the completed target’s right boundary."),
      ("Target and short-phase coverage shrink as completed windows widen.",
       "Labeled targets decline from 8,020 to 2,287, 1,145 and 663 at completed durations of 1, 10, 30 and 60 seconds; supported phases decline from ten to nine, nine and six. An interval must fit wholly inside one labeled phase. Wider windows therefore exclude short phases and windows crossing phase boundaries or label gaps. A complete nonempty window need not have an alert in every constituent second.",
       "`results/completed_window_comparison.json: experiment_a[duration].pooled.{n,per_class[*].support}; feature_audit.durations[duration].scenarios[*].{class_support,nonempty_by_eligibility}`.",
       "Same duration study as Figure 04; counts sum all eight scenarios. Supported phases have positive pooled true support; partial observation edges, empty windows and wholly unknown windows are also excluded by the saved protocol.",
       "These are different eligible populations, not attrition from an otherwise unchanged one-second target cohort. Reduced counts do not imply reduced attack activity."),
      ("Context helps conditionally: SVM gains most at 10s; MLP dips at 10s and gains later.",
       "Pooled macro F1 versus preceding history H=0,10,30,60 seconds for MLP and RBF SVM on exactly the same 8,020 one-second targets. MLP is the mean of all three seeds; shading is ±1 sample SD (ddof=1). SVM is its declared deterministic seed-0 run. History [t−H,t) precedes the target [t,t+1), which is predicted at t+1; it does not enlarge the target or require an additional H-second collection wait. The focused F1 range 0.28–0.50 matches Figure 04.",
       "`results/temporal_final/metrics.json: runs[model/H/seed].pooled.confusion_matrix`; `per_seed.csv`, `summary.json`, `protocol.json`; target identity and current-only equality verified against both studies’ `predictions.jsonl.gz`.",
       "H=0 uses the original 21 current counts; H>0 concatenates 21 preceding aggregate counts for 42 features, including eligible unlabeled observations in history. Fixed model/preprocessing policy, same eight folds, MLP seeds 0/1/2, SVM seed 0. This is aggregated history, not an ordered sequence model.",
       "SD is not uncertainty on new scenarios. Longer history is not uniformly better; MLP’s 60s pooled gain accompanies a lower mean scenario F1 than H=0. No universal model or horizon recommendation follows. History construction still has computation cost."),
      ("The SVM +10s gain appears in every evaluated scenario.",
       "Paired scenario macro F1 for deterministic SVM with current-only input (open circles) and ten seconds of preceding context (orange squares). Each row connects results for the same scenario and target identities. All eight scores improve. The focused x range is 0.20–0.72; scenario names remain alphabetical.",
       "`results/temporal_final/metrics.json: runs['rbf_svm/0/0' and 'rbf_svm/10/0'].folds[*].{held_out_scenario,metrics.confusion_matrix,metrics.n}`; cross-check `per_scenario.csv`.",
       "The same per-scenario targets under the 21- versus 42-feature representation; eight held-out scenario folds. Each dot is macro F1 within one scenario over its supported phases, not pooled macro F1 or the mean across scenarios.",
       "Breadth across these repeatedly studied scenarios is descriptive; it is not independent validation on new scenarios, statistical significance or a guarantee for deployment."),
      ("Context improves several difficult phases, but webshell and other phases regress.",
       "Per-phase F1 for SVM current-only (open circles) versus SVM +10s (orange squares), with true supports beside all ten phases. The alphabetical phase order matches the saved confusion matrices and Figure 08’s count table. F1 is the harmonic mean of precision and recall; an F1 gain can occur even when true positives fall if false assignments also fall. All regressions are retained. Very small supports—for example service stop n=8 and reverse shell n=20—limit interpretation.",
       "`results/temporal_final/metrics.json: classes, runs['rbf_svm/0/0' and 'rbf_svm/10/0'].pooled.confusion_matrix`; `per_phase.csv: support,true_positives,false_assignments,predicted,precision,recall,f1`.",
       "The same 8,020 phase-labeled targets, deterministic SVM, 21 current-only versus 42 current-plus-history counts. True positives are diagonal entries; false assignments are column sum minus diagonal; supports are row sums. Scores use the full 0–1 scale.",
       "Cross-phase false assignments are not benign false positives. Phase-time agreement is not confirmed maliciousness. Exact TP, false-assignment, precision and recall values are in `data/phase_counts.csv` and the table below."),
      ("Longer history reduces affected targets, but does not eliminate input ambiguity.",
       "Number of labeled targets participating in exact-feature-vector conflicts: 2,746, 2,217, 1,768 and 1,320 at H=0,10,30,60 seconds. A target is counted if another target has identical input features but a different phase label. These are affected target counts, not the number of distinct mixed-label vectors (51,114,166,164), which behaves differently.",
       "`results/temporal_final/collisions.json: horizon, windows_in_mixed_vectors`; reconciliation: `mixed_window_phase_support`, `mixed_label_vectors`; method: `results/temporal_final/RESEARCH_NOTE.md`.",
       "All 8,020 labeled targets pooled across scenarios, original 21 counts at H=0 and concatenated 42 current/history counts at H>0. Saved model-independent collision analysis; no new feature construction or collision experiment was run.",
       "Fewer observed conflicts do not guarantee better generalization, identify the cause of errors, or establish an F1 ceiling. Each held-out scenario uses a different fitted model; nearly unique vectors may still generalize poorly.")]
    lines=['# Milestone 2 figure captions', '', common, '', precision, '', 'All source paths below are relative to the repository root. SHA-256 identities and exact compact plotted values are in `data/source_manifest.json` and `data/figure_data.json`. Report and slide versions use the same functions and values, with separate physical layout and typography.', '']
    for i,(takeaway,caption,src,pop,limit) in enumerate(sections):
        lines += [f'## {i+1:02d}. {TITLES[i]}','',f'**Slide takeaway:** {takeaway}','',f'**Report caption:** {caption}','',f'**Exact sources and fields:** {src}','',f'**Population, model, representation and aggregation:** {pop}','',f'**Interpretation boundary:** {limit}','']
        if i==0:
            lines += ['**Evidence excerpt locators** (zero-based evidence-array index; raw source record is one-based):','', '| Evidence index | Timestamp (UTC) | Original source record | Evidence reference |','|---|---|---|---|']
            for e in case['excerpts']:lines.append(f"| {e['index']} | {e['timestamp']} | `{e['source_file']}` #{e['source_record']} | `{e['evidence_ref']}` |")
            lines += ['', 'Full raw fingerprints, detector IDs, group references, membership indexes and exact messages are retained in `data/figure_data.json: case`. Raw exports were archived in the earlier storage cleanup; their locators are provenance, not a claim that unarchived raw files remain present. The retained normalized card evidence is available at the path above.', '']
        if i==7:
            lines += ['| Phase | True support | Current TP | +10s TP | Current false assignments | +10s false assignments | Current F1 | +10s F1 |','|---|---:|---:|---:|---:|---:|---:|---:|']
            for p in data['classes']:
                a,b=[next(r for r in data['phases'] if r['phase']==p and r['horizon']==h) for h in [0,10]]
                lines.append(f"| {p.replace('_',' ')} | {a['support']} | {a['tp']} | {b['tp']} | {a['false_assignments']} | {b['false_assignments']} | {a['f1']:.6f} | {b['f1']:.6f} |")
            lines.append('')
    lines += ['## Optional grouping-distribution appendix: omitted','', 'The saved full grouping audit reconciles the retained population across policies but provides only median/p95/maximum duration and size, not complete distributions. The retained baseline exports are not automatically assumed to match those audited policy partitions. No ECDF was fabricated from quantiles and no grouping experiment was rerun. The separate v2 notes remain the source for bounded-policy findings. More candidate cards under tighter boundaries are not intrinsically worse.','']
    (OUT/'CAPTIONS.md').write_text('\n'.join(lines))
    index=['# Milestone 2 figure collection','','Nine figures; each has a 7-inch report layout and a separately rendered 13⅓ × 7½-inch slide layout. Each layout has 300-dpi PNG, editable-text SVG and vector PDF. Use PDF for the academic report and SVG/PNG for slides. Captions and exact provenance are in [CAPTIONS.md](CAPTIONS.md).','','[Report contact sheet](CONTACT_SHEET_report.png) · [Slide contact sheet](CONTACT_SHEET_slides.png)','','## Recommended narrative','','1. **Incident improvements (01–02):** matched evidence, clearer grouping and explicit observed severity; display reduction is a presentation result.','2. **Model choice (03):** compare every completed model on the original fixed one-second representation.','3. **Completed targets (04–05):** show performance together with the changing eligible population and phase coverage.','4. **Preceding context (06–07):** hold targets fixed; gains depend on model/horizon, and SVM +10s improves across these eight scenarios.','5. **Remaining limitations (08–09):** retain phase regressions, rare supports and residual identical-input ambiguity.','','## Placement and exports','','| Figure | Report | Presentation | Report files | Slide files |','|---|---|---|---|---|']
    for i,stem in enumerate(STEMS):
        report='Main' if i in [0,1,2,3,4,5,7] else 'Discussion / appendix'
        slides='Main' if i in [0,1,2,3,4,5] else 'Discussion / backup'
        link=lambda layout:' · '.join(f'[{e.upper()}]({layout}/{stem}.{e})' for e in ['png','svg','pdf'])
        index.append(f'| {i+1:02d} · {TITLES[i]} | {report} | {slides} | {link("report")} | {link("slides")} |')
    index += ['', 'Keep 04 and 05 consecutive even in a short talk so performance is not detached from eligibility. Use 07 to discuss scenario breadth, 08 for errors and rare-phase questions, and 09 for representation limits. If slide time allows, include 08 as the final main slide rather than ending on a headline gain.', '', '## Reproduction and validation','', '```bash','~/.venvs/ait-model-only/bin/python scripts/plot_milestone2_figures.py','```','', 'The script reads saved results, checks saved predictions/metrics and produces only this directory. It does not import training code, fit models, construct features, or change old results. NumPy, Matplotlib and Pillow from the existing study environment suffice; versions are recorded in validation.json. `data/figure_data.json` is the compact plotted dataset; `data/phase_counts.csv` supplies full phase counts. `data/source_manifest.json` records source hashes and `validation.json` records checks and export hashes.', '', 'The local Git HEAD was inspected before work; no remote fetch was performed. The supplied reference image was unavailable; the collection follows the written white-background, restrained-color style. The optional grouping-distribution figure is omitted because the saved full audit supplies quantiles rather than a directly reusable full distribution. No required figure is omitted.', '']
    index += ['## Final export review', '',
              'The script also requires Ghostscript (`gs`) and librsvg (`rsvg-convert`) to independently rasterize all 18 PDFs and 18 SVGs and compare them with the corresponding PNGs. Results and file hashes are in [data/export_render_check.json](data/export_render_check.json).', '',
              'Visual inspection is recorded separately in [data/visual_review.json](data/visual_review.json), including all 18 PNG hashes and the plotted-data hash. A rerun retains that review only when those hashes match; changed layouts or data return validation to `pending_visual_review`. Overall `passed` therefore includes both source/export checks and the recorded visual review. No automatic image-similarity check substitutes for inspecting labels and interpretation.', '']
    (OUT/'FIGURE_INDEX.md').write_text('\n'.join(index))


def validate_vector_renders():
    """Check the exported vectors using independent renderers, without fitting anything."""
    results = []
    with tempfile.TemporaryDirectory(prefix='milestone2-render-') as tmp:
        for layout in ['report', 'slides']:
            for stem in STEMS:
                png = OUT / layout / f'{stem}.png'
                with Image.open(png) as original:
                    size = (round(original.width / 3), round(original.height / 3))
                    reference = original.convert('RGB').resize(size, Image.Resampling.LANCZOS)
                    expected = np.asarray(reference, dtype=float) / 255
                    expected_soft = np.asarray(reference.filter(ImageFilter.GaussianBlur(1)), dtype=float) / 255
                for ext in ['pdf', 'svg']:
                    vector = png.with_suffix('.' + ext)
                    dest = Path(tmp) / f'{layout}_{stem}_{ext}.png'
                    if ext == 'pdf':
                        command = ['gs', '-q', '-dSAFER', '-dBATCH', '-dNOPAUSE',
                                   '-sDEVICE=png16m', '-dTextAlphaBits=4', '-dGraphicsAlphaBits=4',
                                   '-r100', '-sOutputFile=' + str(dest), str(vector)]
                    else:
                        command = ['rsvg-convert', '--width', str(size[0]), '--height', str(size[1]),
                                   '--background-color', 'white', '--output', str(dest), str(vector)]
                    subprocess.run(command, check=True, capture_output=True, timeout=60)
                    with Image.open(dest) as rendered:
                        assert rendered.size == size, (vector, rendered.size, size)
                        actual = np.asarray(rendered.convert('RGB'), dtype=float) / 255
                        actual_soft = np.asarray(rendered.convert('RGB').filter(ImageFilter.GaussianBlur(1)), dtype=float) / 255
                    difference = np.abs(actual_soft - expected_soft)
                    # One-pixel blur tolerates subpixel font hinting across rasterizers.
                    ink = (expected.min(axis=2) < .9) | (actual.min(axis=2) < .9)
                    mae = float(difference.mean())
                    ink_mae = float(difference[ink].mean())
                    assert mae < .035 and ink_mae < .20, (vector, mae, ink_mae)
                    results.append({'path': str(vector.relative_to(ROOT)), 'sha256': sha(vector),
                                    'reference_png_sha256': sha(png), 'rendered': True,
                                    'raw_rgb_mae': float(np.abs(actual-expected).mean()),
                                    'blurred_rgb_mae': mae, 'blurred_ink_region_rgb_mae': ink_mae})
    receipt = {'status': 'passed', 'method': 'Ghostscript PDF and librsvg SVG rasterization at 100 dpi compared with downsampled 300-dpi PNG, with one-pixel Gaussian blur to tolerate font hinting. Blurred whole-canvas RGB MAE < 0.035 and ink-region RGB MAE < 0.20. Raw RGB MAE is also recorded. These are rendering smoke checks, supplemented by visual review.',
               'checks': results}
    (OUT/'data/export_render_check.json').write_text(json.dumps(receipt, indent=2)+'\n')
    check('all 18 PDFs and 18 SVGs independently render consistently with PNG exports', len(results) == 36)
    return receipt


def visual_review_status(exports):
    """A rerender may reuse review only if every reviewed PNG is byte-identical."""
    path = OUT/'data/visual_review.json'
    current = {x['path']: x['sha256'] for x in exports if x['path'].endswith('.png')}
    if path.exists():
        review = json.loads(path.read_text())
        if (review.get('status') == 'passed' and review.get('png_sha256') == current
                and review.get('data_sha256') == sha(OUT/'data/figure_data.json')):
            check('visual review covers all 18 current layouts and the exact plotted data', True)
            return {'status': 'passed', 'record': 'data/visual_review.json', 'layouts': 18}
    return {'status': 'pending', 'reason': 'Inspect all rendered report/slide layouts and record their PNG hashes in data/visual_review.json.'}


def main():
    for d in ['report','slides','data']:(OUT/d).mkdir(parents=True,exist_ok=True)
    data=collect()
    (OUT/'data/figure_data.json').write_text(json.dumps(data,indent=2)+'\n')
    write_csv('phase_counts.csv',data['phases'])
    write_csv('scenario_scores.csv',data['scenarios'])
    write_csv('completed_windows.csv',data['windows'])
    docs(data)
    exports,bounds=export(data)
    render_check = validate_vector_renders()
    visual_review = visual_review_status(exports)
    baseline=OUT/'data/preservation_baseline.json'
    if baseline.exists():
        old=json.loads(baseline.read_text())
        changed=[p for p,h in old['files'].items() if not (ROOT/p).exists() or sha(ROOT/p)!=h]
        check(f"all {len(old['files'])} previous result/plot files remain byte-identical", not changed)
    else:
        old={'git_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()}
    check('authoritative source bytes unchanged during figure generation',all(sha(ROOT/p)==s['sha256'] for p,s in SOURCES.items()))
    (OUT/'data/source_manifest.json').write_text(json.dumps(SOURCES,indent=2)+'\n')
    receipt={'status':'passed' if visual_review['status'] == 'passed' else 'pending_visual_review', 'scope':'Saved-result reconciliation, figure exports and visual review only; no experiments',
             'git_head':old['git_head'], 'environment':{'python':platform.python_version(),'matplotlib':matplotlib.__version__,'numpy':np.__version__},
             'metric_precision':'Full precision from integer confusion matrices; saved six-decimal summaries reconciled within rounding tolerance',
             'checks':CHECKS,'exports':exports,'layout_text_bounds':bounds,
             'visual_review':visual_review,
             'vector_render_check':{'status':render_check['status'], 'record':'data/export_render_check.json', 'exports':len(render_check['checks'])},
             'limitations':['Reference image was not attached; written style used.', 'Optional grouping ECDF omitted: saved audited distributions unavailable.', 'No fresh remote Git fetch; local HEAD and tracking state inspected.', 'No claim to have repeated original raw-data/feature audits or model training.']}
    (OUT/'validation.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f"Wrote {len(exports)} exports; {len(CHECKS)} checks passed; overall status: {receipt['status']}.")


if __name__=='__main__':
    main()
