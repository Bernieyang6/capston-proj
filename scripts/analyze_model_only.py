"""Summaries, exhaustive paired strata, and deterministic source-linked examples."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path

import numpy as np
from triage.model_comparison import load_windows, sha256, metrics
from triage.model_only import MODELS
from triage.ml_features import FEATURE_NAMES, timestamp_second, add_alert, empty_features
from triage.load_data import iter_raw_records
from triage.normalize import normalize_alert
from triage.deduplicate import alert_fingerprint

OUT=Path('outputs/model_only')
RESULTS=Path('results/model_only')


def spread(values):
    return {'mean':float(np.mean(values)), 'sd':float(np.std(values,ddof=1)) if len(values)>1 else None,
            'min':float(min(values)), 'max':float(max(values)), 'n':len(values)}


def csv_write(path,rows):
    with path.open('w') as handle:
        writer=csv.DictWriter(handle,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def analyze():
    report=json.loads((OUT/'metrics.json').read_text())
    validation=json.loads((OUT/'validation.json').read_text())
    assert validation['passed'] and validation['metrics_sha256']==sha256(OUT/'metrics.json')
    data=load_windows(Path('data/processed/windows_1s.jsonl'))
    truth={(s,t):y for s,t,y in zip(data.scenarios,data.identifiers,data.labels,strict=True)}
    inputs={(s,t):x.astype(int).tolist() for s,t,x in zip(data.scenarios,data.identifiers,data.x,strict=True)}
    predictions=defaultdict(dict)
    for line in (OUT/'predictions.jsonl').open():
        r=json.loads(line)
        predictions[r['model'],r['seed']][r['scenario'],r['window_start_epoch']]=r['predicted_label']
    models={}
    phase_rows,scenario_rows,seed_rows=[],[],[]
    for name in MODELS:
        runs=[r for r in report['runs'].values() if r['model']==name]
        models[name]={k:spread([r['pooled'][k] for r in runs]) for k in ['macro_f1_present_classes','accuracy']}
        models[name].update({k:spread([r[k] for r in runs]) for k in ['mean_scenario_macro_f1','mean_training_macro_f1','training_seconds','prediction_seconds']})
        latency=[v for r in runs for f in r['folds'] for v in f['single_window_ms']['samples']]
        models[name]['single_window_ms']={'median':float(np.median(latency)),'p95':float(np.percentile(latency,95)),'n':len(latency)}
        for r in runs:
            seed_rows.append(dict(model=name,seed=r['seed'],pooled_macro_f1=r['pooled']['macro_f1_present_classes'],
                mean_scenario_macro_f1=r['mean_scenario_macro_f1'],accuracy=r['pooled']['accuracy'],
                mean_training_macro_f1=r['mean_training_macro_f1'],training_seconds=r['training_seconds'],prediction_seconds=r['prediction_seconds']))
            for i,c in enumerate(report['classes']):
                p=r['pooled']['per_class'][c]
                tp=r['pooled']['confusion_matrix'][i][i]
                phase_rows.append(dict(model=name,seed=r['seed'],phase=c,**p,true_positive=tp,false_assignment=p['predicted']-tp))
            for f in r['folds']:
                scenario_rows.append(dict(model=name,seed=r['seed'],scenario=f['held_out_scenario'],
                    support=f['test_windows'],macro_f1=f['metrics']['macro_f1_present_classes'],accuracy=f['metrics']['accuracy'],
                    training_macro_f1=f['training_metrics']['macro_f1_present_classes']))
    paired=[]
    paired_scenarios=[]
    sensitivity=[]
    novelty=[]
    examples=[]
    baseline=predictions['logistic_regression',0]
    for scenario in sorted(set(data.scenarios)):
        train_vectors=defaultdict(Counter)
        for key,values in inputs.items():
            if key[0]!=scenario:
                train_vectors[tuple(values)][truth[key]]+=1
        groups=defaultdict(list)
        for key,values in inputs.items():
            if key[0]!=scenario:
                continue
            labels=train_vectors.get(tuple(values),{})
            group='unseen_vector' if not labels else 'conflicting_training_labels' if len(labels)>1 else 'single_training_label'
            groups[group].append(key)
        for name in MODELS:
            for group,keys in groups.items():
                novelty.append(dict(model=name,scenario=scenario,group=group,support=len(keys),
                    correct_seed0=sum(predictions[name,0][k]==truth[k] for k in keys)))
        retained=[k for k in truth if k[0]!=scenario]
        actual=[truth[k] for k in retained]
        base_f1=metrics(actual,[baseline[k] for k in retained],report['classes'])['macro_f1_present_classes']
        for name in MODELS:
            values=[]
            for (model,seed),pred in predictions.items():
                if model!=name:
                    continue
                values.append(metrics(actual,[pred[k] for k in retained],report['classes'])['macro_f1_present_classes']-base_f1)
                keys=[k for k in truth if k[0]==scenario]
                paired_scenarios.append(dict(model=name,seed=seed,scenario=scenario,support=len(keys),
                    corrections=sum(baseline[k]!=truth[k] and pred[k]==truth[k] for k in keys),
                    regressions=sum(baseline[k]==truth[k] and pred[k]!=truth[k] for k in keys),
                    shared_failures=sum(baseline[k]!=truth[k] and pred[k]!=truth[k] for k in keys)))
            sensitivity.append(dict(model=name,excluded_scoring_scenario=scenario,delta_macro_f1_mean=float(np.mean(values)),
                delta_macro_f1_min=float(min(values)),delta_macro_f1_max=float(max(values))))
    for name in MODELS:
        if name=='logistic_regression':
            continue
        candidate=predictions[name,0]
        for phase in report['classes']:
            groups=defaultdict(list)
            for key in sorted(truth):
                if truth[key]!=phase:
                    continue
                a,b=baseline[key]==truth[key],candidate[key]==truth[key]
                category='both_correct' if a and b else 'correction' if b else 'regression' if a else 'shared_failure'
                groups[category].append(key)
            paired.append({'model':name,'phase':phase,**{k:len(groups[k]) for k in ['both_correct','correction','regression','shared_failure']}})
            for category in ['correction','regression','shared_failure']:
                for key in groups[category][:2]:
                    examples.append({'model':name,'seed':0,'phase':phase,'category':category,
                        'available_in_stratum':len(groups[category]),'scenario':key[0],'window_start_epoch':key[1],
                        'baseline_prediction':baseline[key],'candidate_prediction':candidate[key],
                        'features':inputs[key]})
    # Class F1 differences divided by K add exactly to macro difference, apart from rounding.
    attribution=[]
    for name in MODELS:
        for phase in report['classes']:
            values=[r['f1'] for r in phase_rows if r['model']==name and r['phase']==phase]
            base=next(r['f1'] for r in phase_rows if r['model']=='logistic_regression' and r['phase']==phase)
            attribution.append(dict(model=name,phase=phase,mean_f1=np.mean(values),delta_f1=np.mean(values)-base,
                                    contribution_to_macro=(np.mean(values)-base)/len(report['classes'])))
    summary={'models':models,'collisions':validation['collisions'],'historical_seed0_comparison':validation['historical_seed0_comparison'],
        'examples_selection':'Seed 0 fixed before fitting; first two scenario/time identities per model, true phase, paired outcome vs LR; empty strata stay empty.',
        'all_models_wrong_seed0':sum(all(predictions[name,0][k]!=y for name in MODELS) for k,y in truth.items()),
        'all_models_wrong_by_phase':dict(Counter(y for k,y in truth.items() if all(predictions[name,0][k]!=y for name in MODELS))),
        'paired_seed0':paired,'phase_attribution':attribution,'scenario_exclusion_sensitivity':sensitivity,
        'sensitivity_scope':'Descriptive recomputation after removing one scenario from scoring existing held-out predictions; no retraining or model selection.',
        'training_vector_novelty_seed0':novelty}
    RESULTS.mkdir(parents=True,exist_ok=True)
    for file,rows in [('per_phase.csv',phase_rows),('per_scenario.csv',scenario_rows),('per_seed.csv',seed_rows),('paired_seed0.csv',paired),('phase_attribution.csv',attribution),
                      ('paired_by_scenario.csv',paired_scenarios),('scenario_exclusion.csv',sensitivity),('vector_novelty.csv',novelty)]:
        csv_write(RESULTS/file,rows)
    (RESULTS/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    (OUT/'selected_examples.json').write_text(json.dumps(examples,indent=2)+'\n')
    return examples,inputs


def evidence(examples,inputs):
    selected={(e['scenario'],e['window_start_epoch']) for e in examples}
    found=defaultdict(list)
    recomputed=defaultdict(empty_features)
    for scenario in sorted({s for s,t in selected}):
        seen=set()
        for source in ['wazuh','aminer']:
            path=Path(f'data/raw/ait_ads/{scenario}_{source}.json')
            for position,raw in enumerate(iter_raw_records(path),1):
                alert=normalize_alert(raw,source,scenario)
                key=scenario,timestamp_second(alert['timestamp'])
                if key not in selected:
                    continue
                fingerprint=alert_fingerprint({'raw':raw})
                if fingerprint in seen:
                    continue
                seen.add(fingerprint)
                add_alert(recomputed[key],alert)
                if len(found[key])<2:
                    found[key].append({'source_file':str(path),'source_record':position,
                        'raw_fingerprint':fingerprint,'source':source,'severity':alert['severity'],
                        'event_type':alert['event_type']})
        print(f'Extracted selected source evidence: {scenario}',flush=True)
    for e in examples:
        key=e['scenario'],e['window_start_epoch']
        if recomputed[key]!=inputs[key] or not found[key]:
            raise ValueError(f'Selected evidence does not reconstruct current vector: {key}')
        e['source_examples']=found[key]
        e['selected_window_features_rebuilt']=True
    (RESULTS/'examples.json').write_text(json.dumps(examples,indent=2)+'\n')
    print(f'Saved {len(examples)} stratum examples from {len(selected)} unique seconds')


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path,default=OUT)
    parser.add_argument('--results-dir',type=Path,default=RESULTS)
    args=parser.parse_args()
    OUT,RESULTS=args.output_dir,args.results_dir
    examples,inputs=analyze()
    evidence(examples,inputs)
