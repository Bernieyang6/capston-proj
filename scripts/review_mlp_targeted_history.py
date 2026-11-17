"""Reconstruct the historical comparison from saved predictions/training records."""
import argparse
from collections import defaultdict
import gzip
import json
from pathlib import Path
import statistics as st
from triage.temporal_final import atomic_json
from audit_mlp_targeted_behavior import OUT,OLD
from validate_mlp_targeted_behavior import independent_metrics


def review(out):
    cfg=json.loads((OLD/'config.json').read_text());saved=json.loads((OLD/'metrics.json').read_text())
    rows=defaultdict(list)
    for line in gzip.open(OLD/'predictions.jsonl.gz','rt'):
        r=json.loads(line);rows[r['condition'],r['seed']].append(r)
    summary={}
    for c in cfg['conditions']:
        values=[];loss_deltas=[]
        for seed in cfg['seeds']:
            rs=sorted(rows[c,seed],key=lambda r:r['index'])
            assert [r['index'] for r in rs]==list(range(8020))
            m=independent_metrics([r['label'] for r in rs],[r['prediction'] for r in rs],cfg['classes'])
            assert saved['runs'][f'{c}/{seed}']['pooled']['confusion_matrix']==m[0].tolist()
            values.append(m[5])
            for s in cfg['scenarios']:
                a=json.load(gzip.open(OLD/'folds'/f'{c}_s{seed}_{s}.json.gz','rt'))
                b=json.load(gzip.open(OLD/'folds'/f'baseline_s{seed}_{s}.json.gz','rt'))
                assert len(a['fit']['training_loss_curve'])==150
                loss_deltas.append(a['fit']['training_loss_curve'][-1]-b['fit']['training_loss_curve'][-1])
        summary[c]=dict(mean_macro_f1=st.mean(values),sample_sd=st.stdev(values),lower_training_loss_than_baseline=sum(d<0 for d in loss_deltas),matched_fits=len(loss_deltas))
    atomic_json(out/'historical_review.json',dict(predictions_reconstructed=sum(map(len,rows.values())),summary=summary,note='Historical results reviewed before design; this independent numerical reconstruction was run while the frozen follow-up trained. Reduced conflicts and lower loss do not establish why generalization declined.'))
    print(json.dumps(summary,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=OUT);review(p.parse_args().out)
