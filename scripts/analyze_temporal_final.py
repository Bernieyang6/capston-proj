"""Paired fixed-target analysis; no fitting, selection or model tuning."""
from collections import Counter, defaultdict
import csv
import gzip
import json
from pathlib import Path
import numpy as np
from triage import temporal_final as study
from triage.label import load_intervals
from triage.model_comparison import metrics


def write_csv(name,rows):
    if not rows:
        return
    with (study.OUT/name).open('w',newline='') as f:
        writer = csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def paired(rows,reference):
    count = Counter()
    for r in rows:
        old = reference[r['scenario'],r['window_start_epoch']]['predicted_label'] == r['true_proxy_label']
        new = r['predicted_label'] == r['true_proxy_label']
        count['both_correct' if old and new else 'correction' if new else 'regression' if old else 'shared_failure'] += 1
    return {k:count[k] for k in ['both_correct','correction','regression','shared_failure']}


def main():
    out = study.OUT
    report = study.read_json(out/'metrics.json')
    classes = report['classes']
    data,arrays,_ = study.features()
    identities = list(zip(data.scenarios,data.identifiers))
    input_index = {key:i for i,key in enumerate(identities)}
    runs = defaultdict(list)
    with gzip.open(out/'predictions.jsonl.gz','rt') as f:
        for line in f:
            r = json.loads(line)
            runs[r['model'],r['horizon'],r['seed']].append(r)
    references = {(m,s):{(r['scenario'],r['window_start_epoch']):r for r in rows}
                  for (m,h,s),rows in runs.items() if h == 0}
    seed_rows,phase_rows,scenario_rows,timing_rows = [],[],[],[]
    pair_rows,boundary_rows,boundary_phase_rows,exclusion_rows,examples = [],[],[],[],[]
    intervals = load_intervals('data/raw/ait_ads/labels.csv')
    boundaries = {}
    for identity,label in zip(identities,data.labels):
        scenario,t = identity
        start,end,phase = next((a,b,c) for a,b,c in intervals[scenario] if a <= t and t+1 <= b)
        assert phase == label
        elapsed = t+1-start
        band = 'first_10s' if elapsed <= 10 else 'over_10_through_30s' if elapsed <= 30 else 'over_30_through_60s' if elapsed <= 60 else 'over_60s'
        boundaries[identity] = (elapsed,band)
    for key,run in report['runs'].items():
        m,h,s = run['model'],run['horizon'],run['seed']
        meta = dict(model=m,horizon=h,seed=s)
        rows = runs[m,h,s]
        baseline = report['runs'][f'{m}/0/{s}']
        seed_rows.append(dict(**meta,pooled_macro_f1=run['pooled']['macro_f1_present_classes'],
            delta_pooled_macro_f1=run['pooled']['macro_f1_present_classes']-baseline['pooled']['macro_f1_present_classes'],
            mean_scenario_macro_f1=run['mean_scenario_macro_f1'], accuracy=run['pooled']['accuracy'],
            training_seconds=run['training_seconds'],batch_prediction_seconds=run['prediction_seconds']))
        matrix = np.array(run['pooled']['confusion_matrix'])
        for i,c in enumerate(classes):
            p = run['pooled']['per_class'][c]
            phase_rows.append(dict(**meta,phase=c,precision=p['precision'],recall=p['recall'],f1=p['f1'],
                delta_f1=p['f1']-baseline['pooled']['per_class'][c]['f1'],
                true_positives=int(matrix[i,i]),false_assignments=int(matrix[:,i].sum()-matrix[i,i]),
                support=p['support'],predicted=p['predicted']))
        for fold in run['folds']:
            scenario = fold['held_out_scenario']
            base_fold = next(f for f in baseline['folds'] if f['held_out_scenario'] == scenario)
            scenario_rows.append(dict(**meta,scenario=scenario,support=fold['test_windows'],
                macro_f1=fold['metrics']['macro_f1_present_classes'],
                delta_macro_f1=fold['metrics']['macro_f1_present_classes']-base_fold['metrics']['macro_f1_present_classes']))
            timing_rows.append(dict(**meta,scenario=scenario,training_seconds=fold['training_seconds'],
                batch_prediction_seconds=fold['prediction_seconds'],test_windows=fold['test_windows'],
                single_window_median_ms=fold['single_window_ms']['median'],single_window_p95_ms=fold['single_window_ms']['p95'],
                historical_cost_reused=h==0))
        reference = references[m,s]
        for kind,values in [('all',['all']),('scenario',sorted(set(data.scenarios))),('phase',classes)]:
            for value in values:
                subset = rows if kind == 'all' else [r for r in rows if r['scenario' if kind == 'scenario' else 'true_proxy_label'] == value]
                pair_rows.append(dict(**meta,scope=kind,group=value,support=len(subset),**paired(subset,reference)))
        for band in ['first_10s','over_10_through_30s','over_30_through_60s','over_60s']:
            subset = [r for r in rows if boundaries[r['scenario'],r['window_start_epoch']][1] == band]
            base_subset = [reference[r['scenario'],r['window_start_epoch']] for r in subset]
            current = metrics([r['true_proxy_label'] for r in subset],[r['predicted_label'] for r in subset],classes)
            old = metrics([r['true_proxy_label'] for r in base_subset],[r['predicted_label'] for r in base_subset],classes)
            boundary_rows.append(dict(**meta,band=band,support=len(subset),macro_f1=current['macro_f1_present_classes'],
                delta_macro_f1=current['macro_f1_present_classes']-old['macro_f1_present_classes'],**paired(subset,reference)))
            for c in classes:
                p = current['per_class'][c]
                boundary_phase_rows.append(dict(**meta,band=band,phase=c,support=p['support'],precision=p['precision'],recall=p['recall'],f1=p['f1']))
        if h:
            for excluded in sorted(set(data.scenarios)):
                subset = [r for r in rows if r['scenario'] != excluded]
                a = [r['true_proxy_label'] for r in subset]
                now = metrics(a,[r['predicted_label'] for r in subset],classes)
                old = metrics(a,[reference[r['scenario'],r['window_start_epoch']]['predicted_label'] for r in subset],classes)
                exclusion_rows.append(dict(**meta,excluded_scenario=excluded,support=len(subset),
                    delta_pooled_macro_f1=now['macro_f1_present_classes']-old['macro_f1_present_classes']))
            if s == 0:
                buckets = defaultdict(list)
                for r in sorted(rows,key=lambda r:(r['scenario'],r['window_start_epoch'])):
                    old = reference[r['scenario'],r['window_start_epoch']]['predicted_label'] == r['true_proxy_label']
                    new = r['predicted_label'] == r['true_proxy_label']
                    outcome = 'correction' if new and not old else 'regression' if old and not new else 'shared_failure' if not old and not new else None
                    if outcome:
                        buckets[r['true_proxy_label'],outcome].append(r)
                for (phase,outcome), candidates in sorted(buckets.items()):
                    for r in candidates[:2]:
                        identity = r['scenario'],r['window_start_epoch']
                        i = input_index[identity]
                        examples.append(dict(**r,outcome=outcome,stratum_available=len(candidates),
                            current_only_prediction=reference[identity]['predicted_label'],
                            seconds_after_phase_start_at_prediction=boundaries[identity][0],
                            current_features=arrays[0][i].astype(int).tolist(),historical_features=arrays[h][i,21:].astype(int).tolist(),
                            source_locator=f'data/processed/windows_1s.jsonl scenario={identity[0]} epoch={identity[1]}; history same scenario [{identity[1]-h},{identity[1]})'))
    collisions = []
    for h,x in arrays.items():
        global_counts,within = defaultdict(Counter),defaultdict(Counter)
        for s,v,y in zip(data.scenarios,x,data.labels):
            global_counts[tuple(v)][y] += 1
            within[s,tuple(v)][y] += 1
        mixed = [c for c in global_counts.values() if len(c)>1]
        collisions.append(dict(horizon=h,unique_vectors=len(global_counts),mixed_label_vectors=len(mixed),
            windows_in_mixed_vectors=sum(sum(c.values()) for c in mixed),
            within_scenario_mixed_vectors=sum(len(c)>1 for c in within.values()),
            within_scenario_conflicting_windows=sum(sum(c.values()) for c in within.values() if len(c)>1),
            mixed_window_phase_support=dict(sum(mixed,Counter()))))
    summary = []
    for m,seeds in study.CONFIG.items():
        for h in study.HORIZONS:
            chosen = [r for r in seed_rows if r['model']==m and r['horizon']==h]
            vals = [r['pooled_macro_f1'] for r in chosen]
            summary.append(dict(model=m,horizon=h,seeds=seeds,pooled_macro_f1_mean=float(np.mean(vals)),
                pooled_macro_f1_sample_sd=float(np.std(vals,ddof=1)) if len(vals)>1 else None,
                pooled_macro_f1_min=min(vals),pooled_macro_f1_max=max(vals),
                delta_pooled_macro_f1_mean=float(np.mean([r['delta_pooled_macro_f1'] for r in chosen])),
                mean_scenario_macro_f1=float(np.mean([r['mean_scenario_macro_f1'] for r in chosen])),
                training_seconds_mean_per_seed=float(np.mean([r['training_seconds'] for r in chosen])),
                batch_prediction_seconds_mean_per_seed=float(np.mean([r['batch_prediction_seconds'] for r in chosen]))))
    for name,rows in [('per_seed.csv',seed_rows),('per_phase.csv',phase_rows),('per_scenario.csv',scenario_rows),
                      ('timing.csv',timing_rows),('paired.csv',pair_rows),('boundary.csv',boundary_rows),
                      ('boundary_phase.csv',boundary_phase_rows),('scenario_exclusion.csv',exclusion_rows)]:
        write_csv(name,rows)
    study.atomic_json(out/'summary.json',summary)
    study.atomic_json(out/'collisions.json',collisions)
    study.atomic_json(out/'examples.json',examples)
    print(json.dumps(summary,indent=2))


if __name__ == '__main__':
    main()
