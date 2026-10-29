"""Populate the optional Data report from the same validated study artifacts.

The shared Data app must first be prepared using its installed preparer. This
script edits only reviewed data and authored report content, not its runtime.
"""
import argparse
import csv
import json
from pathlib import Path
import re
import shutil
from statistics import mean

from report_model_only import NAMES


def build(app,results):
    existing=json.loads((app/'src/data.json').read_text())
    summary=json.loads((results/'summary.json').read_text())
    phases=list(csv.DictReader((results/'per_phase.csv').open()))
    scenarios=list(csv.DictReader((results/'per_scenario.csv').open()))
    model_rows=[]
    phase_rows=[]
    scenario_rows=[]
    for name,v in summary['models'].items():
        model_rows.append(dict(model=name,name=NAMES[name],pooled_f1=round(v['macro_f1_present_classes']['mean'],6),
            seed_sd=round(v['macro_f1_present_classes']['sd'],6) if v['macro_f1_present_classes']['sd'] is not None else None,
            scenario_f1=round(v['mean_scenario_macro_f1']['mean'],6),accuracy=round(v['accuracy']['mean'],6),seeds=v['accuracy']['n']))
        for c in sorted({r['phase'] for r in phases}):
            rows=[r for r in phases if r['model']==name and r['phase']==c]
            base=next(r for r in phases if r['model']=='logistic_regression' and r['phase']==c)
            phase_rows.append(dict(model=name,phase=c,support=int(base['support']),
                precision=mean(float(r['precision']) for r in rows),recall=mean(float(r['recall']) for r in rows),
                f1=mean(float(r['f1']) for r in rows),logistic_f1=float(base['f1']),
                tp=mean(int(r['true_positive']) for r in rows),fp=mean(int(r['false_assignment']) for r in rows)))
        for s in sorted({r['scenario'] for r in scenarios}):
            rows=[r for r in scenarios if r['model']==name and r['scenario']==s]
            base=next(r for r in scenarios if r['model']=='logistic_regression' and r['scenario']==s)
            scenario_rows.append(dict(model=name,scenario=s,support=int(base['support']),
                f1=mean(float(r['macro_f1']) for r in rows),logistic_f1=float(base['macro_f1'])))
    def query(rows,files,definition,components):
        return {'rows':rows,'source':{'name':'Validated AIT-ADS model-only study','files':files,
            'notes':'Local development comparison; same 8,020 labeled seconds and 21 count features. Seed means are not ensemble predictions.',
            'metricDefinitions':[{'label':'Study metrics','definition':definition,'componentIds':components}],
            'evidenceFlow':[{'title':'Original inputs','detail':'Raw/card hashes match prior full reconciliation; one-second table rebuilt byte-for-byte and every interval label rechecked.'},
                {'title':'Evaluation','detail':'Eight whole-scenario outer folds, fixed budgets, all sources together. Training-only scaling and balancing.'},
                {'title':'Validation','detail':'Independent sklearn recomputation from saved held-out predictions; no best-seed selection.'}]},
            'methods':[{'language':'text','code':'Run scripts/validate_model_only.py and scripts/analyze_model_only.py; arithmetic means of all declared complete seeds.'}]}
    note=(results/'RESEARCH_NOTE.md').read_text()
    note=re.sub(r'^# .*\n','',note,count=1)
    note=re.sub(r'!\[[^\]]*\]\([^)]*\)','',note)
    note=re.sub(r'\[([^\]]+)\]\((?!https://)[^)]+\)',r'\1',note)
    # The main findings and diagnosis are followed by interactive exact evidence.
    existing.update(title='Changing the model helps modestly; sparse phases remain difficult',buildStatus='complete',
        generatedAt='2026-10-29',
        researchNarrative=note,
        methodsNarrative='## Inspectable evidence\n\nAll figures and tables above use the same validated saved predictions. Phase and scenario selectors change only the displayed model; they do not refit or select a seed. Seed SD measures algorithmic variability on the same scenarios, not confidence on new scenarios.\n\nThe repository numerical appendix includes every seed, confusion matrix, timing result and source-linked example. Raw locators remain local. The separate protocol and environment lock reproduce the experiment. No model was deployed.',
        queries={'models':query(model_rows,['results/model_only/summary.json','outputs/model_only/validation.json'],
                 'Pooled macro F1 averages supported phase F1 across all held-out seconds. Mean scenario F1 weights scenarios equally. Seed SD is sample SD.', ['model-comparison','model-table','study-findings','study-methods']),
            'phases':query(phase_rows,['results/model_only/per_phase.csv'],
                 'Arithmetic seed means of phase precision, recall, F1, true-positive and false-assignment counts. True support is unique labeled seconds.', ['phase-comparison','phase-table','study-findings']),
            'scenarios':query(scenario_rows,['results/model_only/per_scenario.csv'],
                 'Arithmetic seed means of held-out scenario macro F1, with absent true classes excluded.', ['scenario-comparison','study-findings'])})
    (app/'src/data.json').write_text(json.dumps(existing,indent=2)+'\n')
    shutil.copyfile(Path(__file__).with_name('model_only_report_view.jsx'),app/'src/content/report/ReportContent.jsx')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--app',type=Path,default=Path('outputs/model_only/report-app'))
    p.add_argument('--results-dir',type=Path,default=Path('results/model_only'))
    a=p.parse_args();build(a.app,a.results_dir)
