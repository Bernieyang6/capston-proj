"""Standalone publication-size PNGs from saved numerical tables only."""
import csv
import json
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

ROOT = Path('results/temporal_final')
FIG = ROOT/'figures'
NAMES = {'mlp':'MLP', 'rbf_svm':'RBF SVM'}
COLORS = {'mlp':'#236A9F', 'rbf_svm':'#BD6C20'}
HORIZONS = [0,10,30,60]


def table(name):
    with (ROOT/name).open() as f:
        return list(csv.DictReader(f))


def save(fig,name):
    fig.savefig(FIG/name,dpi=180,bbox_inches='tight',facecolor='white')
    plt.close(fig)


def macro(ax,summary,seeds):
    for m in NAMES:
        vals = [next(r for r in summary if r['model']==m and r['horizon']==h) for h in HORIZONS]
        means = [r['pooled_macro_f1_mean'] for r in vals]
        ax.plot(HORIZONS,means,marker='o' if m=='mlp' else 's',color=COLORS[m],label=NAMES[m],lw=2)
        if m == 'mlp':
            ax.fill_between(HORIZONS,[r['pooled_macro_f1_min'] for r in vals],
                            [r['pooled_macro_f1_max'] for r in vals],alpha=.13,color=COLORS[m])
            for seed in [0,1,2]:
                y = [float(next(r for r in seeds if r['model']==m and int(r['horizon'])==h and int(r['seed'])==seed)['pooled_macro_f1']) for h in HORIZONS]
                ax.plot(HORIZONS,y,color=COLORS[m],alpha=.45,lw=.8,ls=[':','--','-.'][seed])
    ax.set(xticks=HORIZONS,xlabel='Preceding history (seconds)',ylabel='Pooled macro F1 · focused scale',ylim=(.38,.52),yticks=np.arange(.38,.521,.02))
    ax.legend(frameon=False)
    ax.grid(axis='y',alpha=.2)


def delta_matrix(rows,group,value,groups,ax,title,supports):
    columns = [(m,h) for m in NAMES for h in HORIZONS[1:]]
    values = np.array([[np.mean([float(r[value]) for r in rows if r['model']==m and int(r['horizon'])==h and r[group]==g]) for m,h in columns] for g in groups])
    bound = max(.05,float(np.max(abs(values))))
    image = ax.imshow(values,cmap='PuOr',vmin=-bound,vmax=bound,aspect='auto')
    ax.set_xticks(range(6),[f'{NAMES[m]}\n{h}s' for m,h in columns])
    ax.set_yticks(range(len(groups)),[f'{g.replace("_"," ")}  (n={supports[g]:,})' for g in groups])
    for i in range(len(groups)):
        for j in range(6):
            ax.text(j,i,f'{values[i,j]:+.3f}',ha='center',va='center',fontsize=9,color='white' if abs(values[i,j]) > .72*bound else '#222222')
    ax.set_title(title,pad=12)
    return image


def main():
    FIG.mkdir(exist_ok=True)
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.titlesize':13,
        'axes.spines.top':False,'axes.spines.right':False,'text.color':'#222222','axes.labelcolor':'#222222'})
    summary = json.loads((ROOT/'summary.json').read_text())
    report = json.loads((ROOT/'metrics.json').read_text())
    seeds,phases,scenarios,pairs = [table(f) for f in ['per_seed.csv','per_phase.csv','per_scenario.csv','paired.csv']]
    classes = report['classes']
    supports = {c:report['runs']['mlp/0/0']['pooled']['per_class'][c]['support'] for c in classes}
    scenario_names = sorted({r['scenario'] for r in scenarios})
    scenario_supports = {s:int(next(r for r in scenarios if r['scenario']==s)['support']) for s in scenario_names}
    fig,ax = plt.subplots(figsize=(9,5.6))
    macro(ax,summary,seeds)
    ax.set_title('Same 8,020 one-second targets: preceding context')
    fig.text(.12,-.02,'MLP: 3 seeds; shading is min–max seed variation, not uncertainty about new scenarios.\nSVM: deterministic run. Eight repeatedly studied held-out scenarios; development evidence.',fontsize=9)
    save(fig,'01_macro_f1.png')
    fig,ax = plt.subplots(figsize=(11,7))
    im = delta_matrix(phases,'phase','delta_f1',classes,ax,'Phase F1 change from each model’s current-only reference',supports)
    fig.colorbar(im,ax=ax,label='F1 change',fraction=.04,pad=.03)
    fig.text(.05,-.01,'MLP cells average paired changes across all 3 seeds; SVM is deterministic. Support counts targets once.\nFalse assignments are between phase labels; no verified benign examples are supplied.',fontsize=9)
    fig.tight_layout()
    save(fig,'02_phase_deltas.png')
    fig,ax = plt.subplots(figsize=(11,6.3))
    im = delta_matrix(scenarios,'scenario','delta_macro_f1',scenario_names,ax,'Scenario macro F1 change from each model’s current-only reference',scenario_supports)
    fig.colorbar(im,ax=ax,label='Macro F1 change',fraction=.04,pad=.03)
    fig.text(.05,-.01,'MLP: mean paired change across 3 seeds. Absent true phases are excluded from each scenario’s macro F1.\nSame targets at every horizon within each scenario; eight reused scenarios are not independent validation.',fontsize=9)
    fig.tight_layout()
    save(fig,'03_scenario_deltas.png')
    for m in NAMES:
        for h in HORIZONS:
            matrix = np.array(report['runs'][f'{m}/{h}/0']['pooled']['confusion_matrix'])
            normalized = matrix/matrix.sum(axis=1,keepdims=True)
            fig,ax = plt.subplots(figsize=(10,8.7))
            im = ax.imshow(normalized,vmin=0,vmax=1,cmap='Blues')
            labels = [c.replace('_','\n') for c in classes]
            ax.set_xticks(range(len(classes)),labels,fontsize=9)
            ax.set_yticks(range(len(classes)),[f'{c.replace("_"," ")} (n={supports[c]})' for c in classes],fontsize=10)
            for i in range(len(classes)):
                for j in range(len(classes)):
                    ax.text(j,i,str(matrix[i,j]),ha='center',va='center',fontsize=8,color='white' if normalized[i,j]>.55 else '#222222')
            ax.set(xlabel='Predicted attack-time phase',ylabel='True attack-time phase',
                   title=f'{NAMES[m]} — {h}s history — seed 0\nColor: within-true-phase fraction; labels: target counts')
            fig.colorbar(im,ax=ax,label='Fraction of true phase',fraction=.04,pad=.03)
            fig.text(.07,.01,'Same 8,020 targets. MLP seed 0 was fixed for illustrations; all seeds and scenario matrices are in metrics.json.',fontsize=9)
            fig.tight_layout(rect=(0,.04,1,1))
            save(fig,f'04_confusion_{m}_{h}s.png')
    fig,axes = plt.subplots(2,2,figsize=(13,9))
    macro(axes[0,0],summary,seeds)
    axes[0,0].set_title('Fixed one-second targets')
    for m in NAMES:
        vals = [next(r for r in summary if r['model']==m and r['horizon']==h)['mean_scenario_macro_f1'] for h in HORIZONS]
        axes[0,1].plot(HORIZONS,vals,'o-' if m=='mlp' else 's--',color=COLORS[m],label=NAMES[m])
    axes[0,1].set(xticks=HORIZONS,ylim=(.38,.52),yticks=np.arange(.38,.521,.02),xlabel='Preceding history (seconds)',ylabel='Mean scenario macro F1 · focused scale',title='Equal weight to each of eight scenarios')
    axes[0,1].grid(axis='y',alpha=.2)
    axes[0,1].legend(frameon=False)
    for offset,m in enumerate(NAMES):
        chosen = [r for r in pairs if r['model']==m and r['scope']=='all' and int(r['horizon'])>0]
        for i,h in enumerate(HORIZONS[1:]):
            subset = [r for r in chosen if int(r['horizon'])==h]
            correction = np.mean([int(r['correction']) for r in subset])
            regression = np.mean([int(r['regression']) for r in subset])
            y = i*2+offset
            axes[1,0].barh(y,correction,color=COLORS[m])
            axes[1,0].barh(y,-regression,color=COLORS[m],alpha=.35,hatch='//')
    axes[1,0].set_yticks(range(6),[f'{NAMES[m]} {h}s' for h in HORIZONS[1:] for m in NAMES])
    axes[1,0].axvline(0,color='#555555',lw=.8)
    axes[1,0].set(xlabel='Targets: regressions (left) / corrections (right)',title='Paired changes (MLP: seed mean)')
    collisions = json.loads((ROOT/'collisions.json').read_text())
    vals = [r['windows_in_mixed_vectors'] for r in collisions]
    axes[1,1].bar(range(4),vals,color='#236A9F',width=.6)
    axes[1,1].set(xticks=range(4),xticklabels=[f'{h}s' for h in HORIZONS],ylabel='Labeled seconds',title='Targets in identical-vector label conflicts',ylim=(0,max(vals)*1.18))
    for i,v in enumerate(vals):
        axes[1,1].text(i,v+max(vals)*.025,f'{v:,}',ha='center')
    fig.suptitle('Milestone 2 · aggregated temporal context',fontsize=18,y=1.01)
    fig.text(.04,-.02,'8,020 identical labeled targets; 150,005 unknown windows used only as possible history. MLP: all 3 seeds; SVM: one run.\nSeed spread is not uncertainty on new scenarios. Current-phase classification at t+1, not forecasting. Development evidence only.',fontsize=10)
    fig.tight_layout(h_pad=2.5,w_pad=3)
    save(fig,'05_milestone_summary.png')
    print(f'Wrote {len(list(FIG.glob("*.png")))} standalone PNG figures.')


if __name__ == '__main__':
    main()
