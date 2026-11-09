"""Create and execute a companion notebook with saved tables and a figure.

Uses standard-library sequential Python execution and the installed Matplotlib
because nbformat/nbclient are not installed in the frozen training environment.
The notebook uses nbformat 4.5 and can run in a regular Python Jupyter kernel.
"""
import argparse
import base64
import contextlib
import io
import json
from pathlib import Path


def create(out):
    metrics=json.loads((out/'metrics.json').read_text());summary=metrics['summary']
    def md(text):return dict(cell_type='markdown',metadata={},source=text.splitlines(keepends=True))
    def code(text):return dict(cell_type='code',metadata={},source=text.splitlines(keepends=True),execution_count=None,outputs=[])
    overall='; '.join(f"{c}: {v['mean']:.4f} ± {v['sample_sd']:.4f}" for c,v in summary.items())
    cells=[md('## tl;dr\n\n'+overall+'.\n\nOne-second targets and ten-second history throughout. Exploratory development results; seed SD is not a confidence interval. This companion displays inspectable audit and metric tables; the full interpretation is in FINDINGS.md.'),md('## Context & Methods\n\nFive fixed conditions, 8,020 unchanged targets, eight leave-one-scenario-out folds, seeds 0/1/2, 150 fixed MLP epochs. Definitions and source coverage were recorded before model fitting.\n\n### Key Assumptions\n\nUnknown-label observations can supply history; they are not benign. Missing seconds mean no retained observations, not verified uptime. Canonical export seconds define the retrospective protocol; online arrival is unverified. Authentication failure-to-success columns are constant zero, so that hypothesis is not tested by these records.'),code("from pathlib import Path\nimport csv, json, statistics\nroot = next(p for p in [Path.cwd(), *Path.cwd().parents] if (p / 'results/mlp_detector_experiment').is_dir())\nout = root / "+repr(str(out))+"\nmetrics = json.loads((out / 'metrics.json').read_text())\nvalidation = json.loads((out / 'validation.json').read_text())\nassert validation['passed']\n"),md('## Data\n\nAuthoritative local sources: original archived AIT-ADS exports, the unchanged one-second window table and labels, and saved out-of-fold predictions. Tables below summarize the retained target-context extraction. Counts are observations, not independent behavioral events.'),code("rows = list(csv.DictReader((out / 'extracted_field_coverage.csv').open()))\nprint(f\"{'Field':18s} {'Wazuh':>12s} {'AMiner':>12s}\")\nfor field in ['auth', 'auth_success', 'auth_failure', 'network', 'command', 'sudo']:\n    counts = [sum(int(r['present']) for r in rows if r['field'] == field and r['source'] == source) for source in ['wazuh', 'aminer']]\n    print(f'{field:18s} {counts[0]:12,d} {counts[1]:12,d}')\nprint('Matched mail triplets:', validation['mail_triplets_validated'])\nprint('Unknown-label seconds supplying history:', validation['unknown_label_history_seconds'])\n"),md('## Results\n\nSmall tables support direct comparison of five conditions without overstating precision. Seed variability, difficult-phase scores and scenario consistency are separate questions.'),code("print(f\"{'Condition':18s} {'Mean F1':>10s} {'Sample SD':>10s} {'Paired delta':>13s} {'Accuracy':>10s}\")\nfor condition, row in metrics['summary'].items():\n    scores = [metrics['runs'][f'{condition}/{seed}']['pooled']['macro_f1'] for seed in [0, 1, 2]]\n    assert abs(statistics.mean(scores) - row['mean']) < 1e-12\n    assert abs(statistics.stdev(scores) - row['sample_sd']) < 1e-12\n    print(f\"{condition:18s} {row['mean']:10.6f} {row['sample_sd']:10.6f} {row['paired_delta_mean']:+13.6f} {row['accuracy_mean']:10.6f}\")\n"),code("print(f\"{'Condition':18s} {'Phase':18s} {'Precision':>10s} {'Recall':>10s} {'F1':>10s} {'Support':>8s}\")\nfor condition in metrics['summary']:\n    for phase in ['cracking', 'network_scans', 'reverse_shell']:\n        values = [metrics['runs'][f'{condition}/{seed}']['pooled']['per_phase'][phase] for seed in [0, 1, 2]]\n        p, r, f = [statistics.mean(v[k] for v in values) for k in ['precision', 'recall', 'f1']]\n        print(f\"{condition:18s} {phase:18s} {p:10.5f} {r:10.5f} {f:10.5f} {values[0]['support']:8d}\")\n"),code("print('Validated folds:', validation['folds'])\nprint('Independently reconstructed predictions:', validation['predictions'])\nprint('Paired target checks:', validation['paired_targets'])\nprint('Original evidence records rehashed:', validation['raw_records_rehashed'])\nprint('Historical files unchanged:', validation['historical_files_unchanged'])\n"),md('## Takeaways\n\nInterpret every group against the matched baseline, not the earlier zero-history score. Reduced exact conflicts alone do not show improvement. Read FINDINGS.md for scenario regressions, rare-phase contributions and the next justified experiment; EXAMPLES.md links corrected predictions and new errors to original evidence.\n\nIndependent validation requires untouched scenarios, fixed preprocessing/training choices, reliable collection and arrival metadata, and independently verified evidence for the difficult phases. No deployment claim follows from these development results.\n\nSources: `AVAILABILITY.md`, `PREFIT_SUPPORT.md`, `FEATURE_DEFINITIONS.md`, `metrics.json`, `predictions.jsonl.gz`, `validation.json`, and their hashed reconstruction inputs.')]
    findings = (out / 'FINDINGS.md').read_text()
    interpretation = findings.split('## What changed\n\n', 1)[1].split('## Available and implemented evidence', 1)[0].strip()
    cells[-1] = md('## Takeaways\n\n' + interpretation + '\n\n' + ''.join(cells[-1]['source']).split('## Takeaways\n\n', 1)[1])
    # Use native Matplotlib figures, retaining editable plotting code and PNGs.
    plot_code = """import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
conditions = ['baseline', 'plus_auth', 'plus_network', 'plus_dynamics', 'combined']
labels = ['Baseline', '+ Authentication', '+ Network', '+ Timing / hosts', '+ All three']
plt.rcParams.update({'font.size': 11, 'axes.spines.top': False, 'axes.spines.right': False})
fig, axes = plt.subplots(1, 2, figsize=(12, 5), layout='constrained')
for ax, field, sd_field, title in [
    (axes[0], 'mean', 'sample_sd', 'Pooled macro F1'),
    (axes[1], 'paired_delta_mean', 'paired_delta_sample_sd', 'Change from matched baseline')]:
    values = [metrics['summary'][c][field] for c in conditions]
    errors = [metrics['summary'][c][sd_field] for c in conditions]
    ax.errorbar(values, range(5), xerr=errors, fmt='o', color='#265c8c', capsize=4)
    ax.set_yticks(range(5), labels)
    ax.invert_yaxis()
    ax.axvline(0, color='#666666', linewidth=.8)
    ax.set_title(title)
    ax.set_xlabel('Macro F1 (0–1)' if field == 'mean' else 'Change in macro F1')
    ax.grid(axis='x', alpha=.2)
    if field == 'mean': ax.set_xlim(0, 1)
fig.suptitle('8,020 one-second targets · 10-second history · seeds 0, 1, 2')
fig.supxlabel('Whiskers: sample SD across seeds, not confidence intervals. Source: metrics.json', fontsize=10)
figure_path = out / 'comparison.png'
fig.savefig(figure_path, dpi=160)
plt.show()
plt.close(fig)
"""
    cells.insert(-1, md('### Matched comparison\n\nThe left panel shows absolute scores; the right panel uses a focused change scale. Seed variation does not measure uncertainty on new scenarios.'))
    cells.insert(-1, code(plot_code))
    namespace={};execution=0
    for i,cell in enumerate(cells):
        cell['id']=f'behavior-{i:03d}'
        if cell['cell_type']=='code':
            execution+=1;capture=io.StringIO()
            with contextlib.redirect_stdout(capture):exec(compile(''.join(cell['source']),f'notebook_cell_{i}','exec'),namespace)
            cell['execution_count']=execution
            if capture.getvalue():cell['outputs']=[dict(output_type='stream',name='stdout',text=capture.getvalue().splitlines(keepends=True))]
            if ''.join(cell['source']) == plot_code:
                cell['outputs'].append(dict(output_type='display_data',metadata={},data={'image/png':base64.b64encode((out/'comparison.png').read_bytes()).decode('ascii'),'text/plain':['Matched MLP feature comparison']}))
    notebook=dict(cells=cells,metadata=dict(kernelspec=dict(display_name='Python 3',language='python',name='python3'),language_info=dict(name='python',version='3.12'),execution_note='Cells executed sequentially with standard-library exec; no Jupyter kernel dependency needed. Saved outputs inspected.'),nbformat=4,nbformat_minor=5)
    path=out/'analysis_companion.ipynb';path.write_text(json.dumps(notebook,indent=1)+'\n')
    # Structural checks for the required nbformat fields and every executed cell.
    saved=json.loads(path.read_text());assert saved['nbformat']==4 and len({c['id'] for c in saved['cells']})==len(cells)
    assert [c['execution_count'] for c in cells if c['cell_type']=='code']==list(range(1,execution+1))
    assert all(isinstance(c['source'],list) and isinstance(c['metadata'],dict) for c in cells)
    (out/'notebook_validation.json').write_text(json.dumps(dict(passed=True,executed_code_cells=execution,execution='Sequential Python execution with saved stdout and embedded Matplotlib PNG; no nbclient/nbformat installed',structural_checks='Required nbformat 4.5 fields, unique IDs, ordered execution counts, JSON roundtrip',presentation='Saved text and standalone comparison.png require delivery review; no browser notebook renderer used'),indent=2)+'\n')
    print('Notebook executed and saved:',path)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=Path('results/mlp_behavior_history10_experiment'));create(p.parse_args().out)
