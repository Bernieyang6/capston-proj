"""Check derived tables and deterministic examples directly against predictions."""
from collections import Counter, defaultdict
import csv
import gzip
import json
import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from triage import temporal_final as s
from triage.label import load_intervals


def main():
    out = s.OUT
    protocol = s.read_json(out/'protocol.json')
    classes = protocol['classes']
    runs = defaultdict(list)
    with gzip.open(out/'predictions.jsonl.gz','rt') as f:
        for line in f:
            r = json.loads(line)
            runs[r['model'],r['horizon'],r['seed']].append(r)
    base = {(m,seed):{(r['scenario'],r['window_start_epoch']):r for r in rows} for (m,h,seed),rows in runs.items() if h==0}
    def score(rows):
        a,p = [r['true_proxy_label'] for r in rows],[r['predicted_label'] for r in rows]
        matrix = confusion_matrix(a,p,labels=classes)
        precision,recall,f1,support = precision_recall_fscore_support(a,p,labels=classes,zero_division=0)
        return matrix,precision,recall,f1,support,round(float(f1[support>0].mean()),6)
    def rows_for(r):
        return runs[r['model'],int(r['horizon']),int(r['seed'])]
    checks = Counter()
    for name in ['per_seed.csv','per_phase.csv','per_scenario.csv','paired.csv','boundary.csv','boundary_phase.csv','scenario_exclusion.csv']:
        with (out/name).open() as f:
            tables = list(csv.DictReader(f))
        intervals = load_intervals('data/raw/ait_ads/labels.csv')
        for item in tables:
            rows = rows_for(item)
            if name == 'per_scenario.csv':
                rows = [r for r in rows if r['scenario'] == item['scenario']]
            if name == 'scenario_exclusion.csv':
                rows = [r for r in rows if r['scenario'] != item['excluded_scenario']]
            if name.startswith('boundary'):
                filtered = []
                for r in rows:
                    t = r['window_start_epoch']
                    start = next(a for a,b,c in intervals[r['scenario']] if a<=t and t+1<=b)
                    elapsed = t+1-start
                    band = 'first_10s' if elapsed<=10 else 'over_10_through_30s' if elapsed<=30 else 'over_30_through_60s' if elapsed<=60 else 'over_60s'
                    if band == item['band']:
                        filtered.append(r)
                rows = filtered
            if name == 'paired.csv' and item['scope'] != 'all':
                key = 'scenario' if item['scope']=='scenario' else 'true_proxy_label'
                rows = [r for r in rows if r[key] == item['group']]
            reference = base[item['model'],int(item['seed'])]
            baseline_rows = [reference[r['scenario'],r['window_start_epoch']] for r in rows]
            if name == 'paired.csv' or name == 'boundary.csv':
                count = Counter()
                for r in rows:
                    a = reference[r['scenario'],r['window_start_epoch']]['predicted_label'] == r['true_proxy_label']
                    b = r['predicted_label'] == r['true_proxy_label']
                    count['both_correct' if a and b else 'correction' if b else 'regression' if a else 'shared_failure'] += 1
                assert int(item['support']) == len(rows)
                for k in ['both_correct','correction','regression','shared_failure']:
                    assert int(item[k]) == count[k]
            if name != 'paired.csv':
                matrix,p,recall,f1,support,macro = score(rows)
                old_matrix,old_p,old_r,old_f,old_support,old_macro = score(baseline_rows)
                if 'phase' in item:
                    i = classes.index(item['phase'])
                    assert int(item['support']) == support[i]
                    for key,values in [('precision',p),('recall',recall),('f1',f1)]:
                        assert (float(item[key]) if item[key] else None) == (round(float(values[i]),6) if support[i] else None)
                    if 'true_positives' in item:
                        assert int(item['true_positives']) == matrix[i,i]
                        assert int(item['false_assignments']) == matrix[:,i].sum()-matrix[i,i]
                        assert np.isclose(float(item['delta_f1']),round(float(f1[i]),6)-round(float(old_f[i]),6))
                else:
                    if 'pooled_macro_f1' in item:
                        assert float(item['pooled_macro_f1']) == macro
                    if 'macro_f1' in item:
                        assert float(item['macro_f1']) == macro
                    for key in ['delta_macro_f1','delta_pooled_macro_f1']:
                        if key in item:
                            assert np.isclose(float(item[key]),macro-old_macro)
            checks[name] += 1
    # Check all and only the predeclared first two identities in each example stratum.
    expected = []
    for (m,h,seed),rows in sorted(runs.items()):
        if h==0 or seed!=0:
            continue
        buckets = defaultdict(list)
        for r in sorted(rows,key=lambda r:(r['scenario'],r['window_start_epoch'])):
            a = base[m,seed][r['scenario'],r['window_start_epoch']]['predicted_label'] == r['true_proxy_label']
            b = r['predicted_label'] == r['true_proxy_label']
            outcome = 'correction' if b and not a else 'regression' if a and not b else 'shared_failure' if not a and not b else None
            if outcome:
                buckets[r['true_proxy_label'],outcome].append(r)
        for (phase,outcome),values in buckets.items():
            for r in values[:2]:
                expected.append((m,h,seed,phase,outcome,r['scenario'],r['window_start_epoch'],len(values)))
    examples = s.read_json(out/'examples.json')
    actual = [(r['model'],r['horizon'],r['seed'],r['true_proxy_label'],r['outcome'],r['scenario'],r['window_start_epoch'],r['stratum_available']) for r in examples]
    assert sorted(expected) == sorted(actual)
    data,arrays,_ = s.features()
    index = {key:i for i,key in enumerate(zip(data.scenarios,data.identifiers))}
    for r in examples:
        i = index[r['scenario'],r['window_start_epoch']]
        assert r['current_features'] == arrays[0][i].tolist()
        assert r['historical_features'] == arrays[r['horizon']][i,21:].tolist()
    # Collision counts recomputed independently using vector -> set of labels and row membership.
    for record in s.read_json(out/'collisions.json'):
        vectors = [tuple(v) for v in arrays[record['horizon']]]
        labels = defaultdict(set)
        for v,y in zip(vectors,data.labels):
            labels[v].add(y)
        assert record['unique_vectors'] == len(labels)
        assert record['mixed_label_vectors'] == sum(len(v)>1 for v in labels.values())
        assert record['windows_in_mixed_vectors'] == sum(len(labels[v])>1 for v in vectors)
    assert dict(checks) == {'per_seed.csv':16,'per_phase.csv':160,'per_scenario.csv':128,
                            'paired.csv':304,'boundary.csv':64,'boundary_phase.csv':640,'scenario_exclusion.csv':96}
    report = s.read_json(out/'metrics.json')
    for record in s.read_json(out/'summary.json'):
        m,h = record['model'],record['horizon']
        source = [report['runs'][f'{m}/{h}/{seed}'] for seed in s.CONFIG[m]]
        values = [r['pooled']['macro_f1_present_classes'] for r in source]
        assert record['pooled_macro_f1_mean'] == float(np.mean(values))
        assert record['pooled_macro_f1_min'] == min(values) and record['pooled_macro_f1_max'] == max(values)
        assert record['pooled_macro_f1_sample_sd'] == (float(np.std(values,ddof=1)) if len(values)>1 else None)
        assert record['mean_scenario_macro_f1'] == float(np.mean([r['mean_scenario_macro_f1'] for r in source]))
        assert record['training_seconds_mean_per_seed'] == float(np.mean([r['training_seconds'] for r in source]))
    result = {'passed':True,'table_rows_checked':dict(checks),'examples_checked':len(examples),
              'collision_horizons_checked':4,'method':'Direct sklearn metrics and independent paired/boundary/example calculations from saved predictions.'}
    s.atomic_json(out/'analysis_validation.json',result)
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
