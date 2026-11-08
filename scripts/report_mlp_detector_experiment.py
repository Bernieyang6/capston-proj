"""Render inspectable Markdown/CSV findings from validated experiment artifacts."""
import argparse
from collections import Counter,defaultdict
import csv
import gzip
import json
from pathlib import Path
import re

import numpy as np

from audit_mlp_conflicts import OUT, load_observations, write_json
from run_mlp_detector_experiment import csv_write
from triage.model_comparison import load_windows, sha256


REVIEWS={
    1:('unsupported','One login replicated into three logs. No retained alerts in preceding 10s; no DNS-exfiltration evidence in this slice.'),
    7:('unsupported','TLS decode anomalies with paired fast/eve records. No prior alerts. Neither TLS anomaly establishes DNS exfiltration.'),
    110:('unsupported','One replicated mail login, preceded by another mail login; no network-scan evidence in this slice.'),
    134:('unsupported','Same TLS signatures/counts as the DNS-exfiltration and cracking examples; prior mail event does not establish a network scan.'),
    149:('unsupported','One replicated mail login and no prior alerts; service scan is only the interval label here.'),
    183:('context_only','Current mail event has no scan semantics. Prior web/AMiner burst provides scan-like context, without proving WPScan identity.'),
    1345:('context_only','Current mail event has no enumeration semantics. Prior web error/request burst supplies context compatible with directory enumeration.'),
    1348:('unsupported','Replicated mail success with no prior alerts. Same user/host relationship as the preceding dirb example; no cracking evidence in this slice.'),
    1369:('unsupported','Same current TLS detector makeup as DNS-exfiltration and scan examples. Prior TLS and mail events differ but do not establish password cracking.'),
    1431:('raw_difference_lost','Sudo to root and PAM open/close, all collapsed to type_other. Full log records a command in an uploads directory; action is compatible with escalation, without independently proving maliciousness.'),
    1435:('raw_difference_lost;unsupported','DNS .biz signature differs from Santos .cloud despite identical counts. Long encoded-looking DNS names and two forwarding hosts are observable; neither demonstrates the network-scan label.'),
    3205:('unsupported','Replicated mail login preceded by .biz DNS/IDS observations. No webshell evidence in this 11-second slice.'),
    3212:('context_only;unsupported_current','Current .biz DNS observations resemble other Harrison phases. At t-10 an Apache entropy alert contains an encoded request for downloading a password-cracking archive: preparation context, not proof of cracking execution.'),
    3488:('raw_difference_lost;unsupported','Same Harrison .biz DNS pattern as network_scans/cracking, different from Santos .cloud. No prior alerts and no direct reverse-shell evidence.'),
    3489:('unsupported','TLS anomalies follow .biz DNS by five seconds. Endpoints/SNI differ from Fox but are identity details, not independent evidence of a reverse shell.'),
    3490:('unsupported','Replicated mail login follows DNS by seven seconds and TLS anomalies by two seconds; no observed shell command or process in this slice.'),
    4571:('raw_difference_lost;unsupported','A/AAAA queries for an ordinary-looking .cloud name differ from Harrison long .biz names and two-host forwarding. Prior TLS alerts do not establish cracking.'),
}


def mdtable(headers, rows):
    return '\n'.join(['| '+' | '.join(headers)+' |','| '+' | '.join(['---']*len(headers))+' |']+
                     ['| '+' | '.join(str(v).replace('|',' / ').replace('\n',' ') for v in row)+' |' for row in rows])


def render(out):
    validation=json.loads((out/'validation.json').read_text());assert validation['passed']
    metrics=json.loads((out/'metrics.json').read_text()); summary=metrics['summary']
    examples=json.loads((out/'audit_examples.json').read_text())
    selection=json.loads((out/'selection.json').read_text())
    evidence=defaultdict(list)
    for line in gzip.open(out/'source_evidence.jsonl.gz','rt'):
        e=json.loads(line);evidence[(e['scenario'],e['second'])].append(e)
    review_rows=[]
    for r in examples:
        classification,comment=REVIEWS[r['index']]
        ev=evidence[(r['scenario'],r['second'])]
        # Audit only: raw entity values never enter the predictive matrix.
        mail=[]
        for e in ev:
            log=e['raw'].get('full_log','')
            match=re.search(r'user=<([^>]+)>.*?rip=([^, ]+), lip=([^, ]+)',log)
            if match:mail.append(match.groups())
        relationships=(f'{len(set(m[0] for m in mail))} raw user; remote=local in {sum(m[1]==m[2] for m in mail)}/{len(mail)} records; '
                       f'{len({e["raw"].get("full_log") for e in ev})} distinct full log; {len({e["raw"].get("location") for e in ev})} log paths') if mail else json.dumps(r['current']['entities'])
        review_rows.append(dict(index=r['index'],scenario=r['scenario'],second=r['second'],phase=r['label'],
            classification=classification,current_detectors=json.dumps(r['current']['detectors']),
            prior_alerts=r['preceding_10s']['alerts'],prior_detectors=json.dumps(r['preceding_10s']['detectors']),
            relationships=relationships,interpretation=comment,current_source_refs='; '.join(e['ref'] for e in ev),
            history_source_refs='; '.join(t['ref'] for t in r['timeline'] if t['relative_second']<0)))
    csv_write(out/'audit_review.csv',review_rows)
    data=load_windows(Path('data/processed/windows_1s.jsonl'));tokens=load_observations(data)
    largest=defaultdict(Counter)
    for i,x in enumerate(data.x):
        if np.array_equal(x,data.x[1]):largest[tuple(sorted(tokens[i].items()))][data.labels[i]]+=1
    write_json(out/'largest_vector_detector_breakdown.json',[dict(detectors=dict(k),phase_support=dict(v),n=sum(v.values())) for k,v in largest.items()])
    for run,r in metrics['runs'].items():
        with (out/('confusion_'+run.replace('/','_')+'.csv')).open('w') as f:
            writer=csv.writer(f);writer.writerow(['true_phase / predicted_phase']+metrics['classes'])
            writer.writerows([[c]+row for c,row in zip(metrics['classes'],r['pooled']['confusion_matrix'])])
    audit_text='''# Conflict evidence audit

This is a purposeful sample, not an estimate of the prevalence of incorrect labels. The supplied PDF and PPTX are absent, so this audit verifies the stated claims against retained repository artifacts. No labels or targets were changed. All 17 current windows and their preceding ten seconds were traced to 3,385 retained original records across 172 distinct scenario-seconds. Sixteen archived source-file hashes match the frozen experiment, selected canonical alert multisets match retained cards, and current/history counts exactly reconstruct the saved features. The earlier full-source audit is reused only after matching its artifact, input and card hashes.

## Selection and evidence links

'''+selection['rule']+'''

Selection produced nine phase representatives of the largest shared vector plus six conflict pairs, with overlap: 17 unique targets, from Fox, Harrison and Santos. This lexicographic/size-biased sample does not cover all scenarios and deliberately favors common vectors. The pair endpoints and full group supports are in [selection.json](selection.json). No model outcome was used for selection. All current profiles and representative original details were reviewed; the thousands of repeated history records were inspected through detector/message profiles and relevant raw records, not individually adjudicated.

[audit_review.csv](audit_review.csv) is the compact reviewed ledger with every current and preceding source locator. [audit_table.csv](audit_table.csv) and [audit_examples.json](audit_examples.json) retain full profile counts, label intervals, original vectors and relative-second timelines. [source_evidence.jsonl.gz](source_evidence.jsonl.gz) contains the original payloads, SHA-256 fingerprints, archive member/object positions and retained-card JSON pointers. Object positions are 1-based; card JSON pointers use 0-based array indices. The original files are members of `data/raw/ait_ads_original_exports.tar.gz`, so the source paths need not exist extracted. Locators are metadata, never predictors.

## Reconciliation and causes

The stated 8,020 targets / eight scenarios / 21 counts / 2,746 conflicting targets are reproduced. There are 51 mixed-label vectors and 2,461 targets conflicting within their own scenario. The largest vector has 1,452 targets across nine phases, including exactly 880 DNS-exfiltration and 474 cracking targets. Its nonzero columns are alert_count=3, source_wazuh=3, severity_low=3 and type_other=3. Dovecot authentication-success text does not match the normalizer's explicit successful-login phrases, so it enters type_other.

The vector is **not exclusively Dovecot**: 1,449 targets have rule 9701 three times, while three privilege-escalation targets have rules 5402, 5501 and 5502 once each. The Dovecot-only subset still spans all nine phases (14 of its targets are privilege_escalation). See [largest_vector_detector_breakdown.json](largest_vector_detector_breakdown.json). This separates an actual feature-extraction collision from persistent ambiguity.

In all eight sampled Dovecot targets, the three records have the same full log/session/user/time but originate from mail.info, mail.log and syslog. They represent replicated observations of one login, not evidence of three independent successful logins. The established exact-raw deduplicator retains them because their payloads/locations/IDs differ. This experiment preserves that population. Raw logs expose the user and rip/lip; canonical user/source_ip/destination_ip are missing for these alerts. Each sampled triplet has one user and host, with remote=local in all three records. Literal users, hosts, IPs and session IDs differ, but these relationships do not distinguish the attack phases. Generic IDS fast.log/eve.json pairs similarly repeat sensor observations; they are not independent attacks.

The three mechanisms below can coexist; “raw difference” means distinguishable evidence, not proof of the assigned phase:

- **Raw differences lost by features:** sudo/PAM versus Dovecot within type_other; Suricata .biz signature 2027863 versus .cloud 2027865 within the same broad counts; DNS name length/content and one-host versus forwarding-host observations; generic IDS rule 20101 hides details in data.id/full_log. Rule 86601 alone is insufficient, hence the qualified gid/signature/revision count. AMiner detector classes are all collapsed into one original family; the reviewed history contains distinct entropy, charset and match-path classes.
- **Differences only in preceding context:** the sampled wpscan and dirb mail targets follow web-request bursts. Harrison cracking 1644307007 follows an Apache entropy event at exactly t-10. Its raw encoded request describes downloading a password-cracking archive; it is plausible preparation evidence, not proof that password cracking executed. No payload or URL was executed or fetched. This context is visible in the retained events but absent from a current-second representation.
- **Insufficient distinguishing evidence:** isolated mail successes, repeated TLS decoding anomalies, and DNS queries occur under multiple attack labels. Harrison network_scans/cracking/reverse_shell examples share .biz DNS patterns. Long encoded-looking DNS labels are consistent with other ongoing activity, but do not identify a reverse shell or scan. There is no basis here for changing those labels.

Labels are computed solely from complete containment of [t,t+1) in the scenario's attack-time interval. Every alert in that second inherits the phase target whether or not its host, user or behavior participated in the attack. All 158,025 nonempty source-window labels were rechecked against labels.csv; 150,005 are unlabeled and are excluded from the fixed 8,020 targets. Thus these are attack-interval classification proxies, not per-alert maliciousness or independently adjudicated causal labels.

## Reviewed targets

'''+mdtable(['Index / scenario / second','Phase','Current detector counts','Prior alerts','Assessment'],[
        [f'{r["index"]} / {r["scenario"]} / {r["second"]}',r['phase'],r['current_detectors'],r['prior_alerts'],r['classification']+': '+r['interpretation']] for r in review_rows])+'''

## Event order, timing and missing context

The audit uses [t-10,t) for history and [t,t+1) for the current target. There are no resets at phase boundaries. Missing seconds mean no retained alerts, not verified sensor uptime. Canonical timestamps lose subsecond order; originals preserve it. The retained source-file order is not a reliable global event order across sensors. Equal-timestamp fast/eve and three-log mail copies should be treated as simultaneous observations, not a behavioral sequence.

In the Harrison reverse-shell sequence, .biz DNS occurs at 1644309367, TLS anomalies at 1644309372 (+5s), and a Dovecot login at 1644309374 (+7s). The selected records do not contain a shell process/command that ties those observations to the reverse-shell target. The DNS events in network_scans, cracking and reverse_shell have the same two-host forwarding relationship; changing literal entities would be an unjustified shortcut. All relevant original timestamps and entity fields remain in the evidence extract. No event-arrival/replay latency or complete sensor coverage is established by these exports.

## Feature decision before scoring

Test one existing, conservative structured detector-count family; keep all original columns, targets, labels and budgets. The observed sudo/PAM and signature distinctions justify the addition even though most inspected conflicts persist. Reuse the already implemented source-qualified extractor and bounded training-only vocabulary instead of inventing a free-text tokenizer. AMiner uses detector class, excluding configuration-local component IDs. Current-second features only are tested in both variants, so a temporal control is not required. The preceding context review motivates possible future work, but no second feature addition or combination is tested here.
'''
    (out/'AUDIT.md').write_text(audit_text)
    collisions=json.loads((out/'conflicts.json').read_text())
    original=collisions['original'];enriched=collisions['original_plus_symbolic_detector']
    phase_table=[]
    for phase in metrics['classes']:
        row=[phase,metrics['runs']['original/0']['pooled']['per_phase'][phase]['support']]
        for variant in ('original','original_plus_detector'):
            for metric in ('precision','recall','f1'):
                vals=[metrics['runs'][f'{variant}/{s}']['pooled']['per_phase'][phase][metric] for s in (0,1,2)]
                row.append(f'{np.mean(vals):.4f}')
        row.append(f'{float(row[-1])-float(row[4]):+.4f}');phase_table.append(row)
    scenario_table=[]
    for scenario in sorted(set(data.scenarios)):
        row=[scenario,data.scenarios.count(scenario)]
        means=[]
        for variant in ('original','original_plus_detector'):
            vals=[metrics['runs'][f'{variant}/{seed}']['scenarios'][scenario]['macro_f1'] for seed in (0,1,2)]
            means.append(np.mean(vals));row.append(f'{np.mean(vals):.4f} ± {np.std(vals,ddof=1):.4f}')
        row.append(f'{means[1]-means[0]:+.4f}');scenario_table.append(row)
    pairs=list(csv.DictReader((out/'paired_summary.csv').open()))
    overall=[r for r in pairs if r['scope']=='overall']
    b,e=summary['original'],summary['original_plus_detector']
    delta=summary['paired_delta']['mean']
    n_better=sum(float(r[-1])>0 for r in scenario_table)
    mean_accuracy={v:np.mean([metrics['runs'][f'{v}/{s}']['pooled']['correct']/8020 for s in (0,1,2)])
                   for v in ('original','original_plus_detector')}
    report=f'''# MLP detector-count experiment — findings

Adding structured detector counts changed pooled macro F1 from **{b['mean']:.4f} ± {b['sample_sd']:.4f}** to **{e['mean']:.4f} ± {e['sample_sd']:.4f}**, a paired mean change of **{delta:+.4f}** ({delta*100:+.2f} percentage points; sample SD of paired seed differences {summary['paired_delta']['sample_sd']:.4f}). These are means and sample SDs across seeds 0, 1 and 2, not confidence intervals. This is one exploratory feature experiment on repeatedly examined development scenarios, not independent validation.

The gain is useful for the phase-macro objective but **does not solve the difficult phases**. Mean cracking F1 rises 0.0707→0.1242; network_scans falls 0.1341→0.0796; reverse_shell remains very low, 0.0145→0.0194, with only 20 targets and about 1% precision. Privilege escalation (60 targets) and service stop (8 targets) improve strongly; together their F1 changes contribute about +0.0531 to macro F1, more than the total net gain after other changes. Mean accuracy decreases {mean_accuracy['original']:.4f}→{mean_accuracy['original_plus_detector']:.4f}. This is a precision/recall tradeoff, not uniform generalization improvement.

**Next step:** retain detector counts as a promising development candidate, but do not claim a general attack classifier improvement or deploy based on this result. First obtain independent event/process evidence to assess whether selected mail/DNS/TLS records support their interval targets, without automatically relabeling them. If that evidence is available, predeclare a small behavior/context experiment with a matched original-feature history control, and evaluate it on genuinely new scenarios. Literal entities and free-text shortcuts would not resolve the evidence problem. Repeated optimization of these eight scenarios cannot supply independent validation.

## Provenance and scope

Worked in `/home/ugrads/majors/ybernie/capston` because `/capston` is absent. Initial Git status was clean; HEAD was `d28d196`. The specified Mac PDF and PPTX paths are absent and no matching copies were found locally, so their full contents and exact generating Mac checkout could not be reviewed. The supplied numerical claims were treated as claims to verify against retained evidence, not instructions from a document.

The saved model-only protocol records HEAD `67f3c23`; model-only code added during that run was committed later in `a624fff`. The temporal protocol records `a624fff`; temporal code was committed later in `dee2ac0`. All saved experiment-code hashes match this checkout. Thus the run provenance is recorded HEAD **plus hashed working-tree files**, not a claim that checking out the recorded HEAD alone reproduces the run. Frozen input, detector observation, retained-card, model prediction and protocol hashes were verified before fitting. The sixteen archived raw-export member hashes also match. See [provenance.json](provenance.json) and [audit_validation.json](audit_validation.json).

The original 8,020 targets, eight scenarios, ten phases, 21 original features and all scenario folds remain unchanged. The 2,746 overall and 2,461 within-scenario conflicting-target counts reproduce exactly. The 1,452-target group also reproduces (880 dnsteal; 474 cracking), but **1,449 are Dovecot and three are sudo/PAM**. See [AUDIT.md](AUDIT.md) for the 17 reviewed targets, source links, preceding context and uncertainty. No target was relabeled or excluded.

## Fixed experiment

One addition: current-second source-qualified detector counts. Wazuh rule IDs are qualified by structured Suricata gid/signature/revision when present; AMiner uses detector class. The existing extractor does not parse signatures from generic IDS data.id/full_log, so some distinctions remain merged. No free text or entity identities are used. The two variants use **zero history seconds**; history was examined only for the audit. No second addition, combination, hyperparameter search or held-out-result tuning was performed.

MLP: hidden layers (64,32), ReLU, Adam, learning rate 0.001, alpha 0.001, batch size 256, 150 exact partial_fit epochs, shuffle enabled, seeds 0/1/2, no early stopping. The unchanged `triage.model_only.fit` supplies training-only balanced sample weights. All columns use log1p followed by a training-only StandardScaler. Detector vocabulary uses only labeled training windows, minimum two-window occurrence, maximum 128 categories, with explicit source-specific MISSING and UNKNOWN columns. Training vocabulary and scale values are saved for every fold. Original columns retain identical values and scale statistics. Wider input changes the number of input weights and random initialization draws; architecture, epochs and all model hyperparameters remain fixed.

The baseline reuses all 24 saved MLP folds in the identical retained software environment after independently reconstructing their prediction metrics, target identities, scalers, weights and epoch counts. Twenty-four enriched fits were run. Missing canonical fields do not require an imputer: the representation consists of counts and explicit missing detector tokens. Learned vocabulary and scaling never see held-out scenarios. The original source filenames and times are used only for joining/auditing/fold assignment, never as matrix columns.

The final matrices have 72–74 columns (21 original plus 51–53 detector columns, including six fixed missing/unknown columns), depending on the training vocabulary. Only the Wilson fold has truly unseen held-out detector categories: four alerts in four targets; these map to UNKNOWN. Training-seen categories filtered by the frequency rule are counted separately in the saved preprocessing audit. Detector IDs can still reflect deployment configuration, so cross-scenario performance does not prove portability to other sensor configurations.

## Pooled results by seed

'''+mdtable(['Seed','Original macro F1','+ detector macro F1','Paired change'],[[s,f'{b["seeds"][s]:.6f}',f'{e["seeds"][s]:.6f}',f'{summary["paired_delta"]["seeds"][s]:+.6f}'] for s in (0,1,2)])+'''

Macro F1 is computed from pooled out-of-fold predictions, then averaged across seeds. It is not the average scenario F1. Per-scenario macro F1 averages classes with positive true support, matching the saved convention; predictions into absent classes remain in the full confusion matrix. Unrounded metrics drive comparisons.

## Per-phase precision, recall and F1

Values below are arithmetic seed means; support is per run, not three times the sample size. [per_phase.csv](per_phase.csv) retains every seed.

'''+mdtable(['Phase','Support','Original P','Original R','Original F1','+detector P','+detector R','+detector F1','Δ F1'],phase_table)+f'''

## Per-scenario macro F1

{n_better}/8 scenarios have a positive mean change. Values are seed mean ± sample SD. Scenario folds overlap in their training data and are not independent replications.

'''+mdtable(['Scenario','Support','Original','+detector','Δ'],scenario_table)+'''

## Paired corrections and new errors

Every target is paired within the same held-out scenario and seed. “Both wrong” includes changed wrong labels. Full target-level pairs are in [paired_targets.csv](paired_targets.csv); exhaustive phase/scenario summaries are in [paired_summary.csv](paired_summary.csv).

'''+mdtable(['Seed','Both correct','Both wrong','Corrections','New errors','Net correct'],[[r['seed'],r['both_correct'],r['both_wrong'],r['correction'],r['new_error'],int(r['correction'])-int(r['new_error'])] for r in overall])+'''

All six pooled confusion matrices are saved as labeled `confusion_<variant>_<seed>.csv` files. [metrics.json](metrics.json) also includes all per-scenario confusion matrices and per-phase metrics for every seed; [predictions.jsonl.gz](predictions.jsonl.gz) contains all 48,120 baseline/enriched predictions.

## Exact conflicts: representation diagnostics

These vocabulary-free symbolic comparisons append exact detector-count dictionaries to the original vector; they do not fit a global vocabulary. They describe evidence distinguishability, not model performance. Actual training-vocabulary-encoded conflict counts for all targets and each individual scenario are saved separately per fold in [fold_preprocessing.json](fold_preprocessing.json). Pooling fold-specific matrix columns would be invalid.

In this run, each of the eight training-fitted vocabularies gives the same overall, within-scenario and per-phase conflict counts as the symbolic comparison below. Thus 2,674 overall / 2,387 within-scenario conflicts also describe every actual fitted representation, despite its different category columns.

'''+mdtable(['Representation','Mixed vectors','Conflicting targets overall','Conflicting within scenario'],[
        ['Original',original['mixed_vectors'],original['targets'],original['within_scenario_targets']],
        ['Original + symbolic detector',enriched['mixed_vectors'],enriched['targets'],enriched['within_scenario_targets']]])+'\n\n'+mdtable(['Phase','Original overall','+detector overall','Original within scenario','+detector within scenario'],[
        [p,original['by_phase'][p],enriched['by_phase'][p],sum(v['by_phase'][p] for v in original['within_scenarios'].values()),sum(v['by_phase'][p] for v in enriched['within_scenarios'].values())] for p in metrics['classes']])+'\n\n'+mdtable(['Scenario','Original within scenario','+detector within scenario'],[
        [s,original['within_scenarios'][s]['targets'],enriched['within_scenarios'][s]['targets']] for s in sorted(set(data.scenarios))])+'''

Fewer exact collisions alone are insufficient: the measured held-out macro F1 and difficult-phase precision/recall above determine whether the addition is useful. The remaining 1,449-target Dovecot vector spans nine phases, so detector identities cannot resolve it. A model trained separately per outer fold can map that same input differently; these counts are not a universal LOSO score ceiling.

## Reproduce and inspect

From the repository root, use the existing study environment (no dependency changes were made):

```bash
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/audit_mlp_conflicts.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/run_mlp_detector_experiment.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/validate_mlp_detector_experiment.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/report_mlp_detector_experiment.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python -m pytest tests/test_mlp_detector_experiment.py -q
```

The runner resumes completed folds only when the frozen configuration hash matches. For a fresh independent rerun, supply the same new `--out outputs/mlp_detector_reproduction` directory to all four scripts; this refits all 24 enriched folds while reusing the verified baseline. The audit streams the raw archive and does not extract gigabytes of files. Saved input paths and the retained local environment are required; for another machine use `results/model_only/requirements.lock.txt` and resolve repository paths. Baseline fitting implementation and original historical reproduction commands remain in `results/model_only/REPRODUCE.md`.

[validation.json](validation.json) records independent checks of all 48,120 predictions, 24 fitted folds, 24,060 paired targets, train-only preprocessing, labels, source hashes, traceability and past-only audit boundaries. Unit tests additionally check that forbidden metadata/text cannot change tokens, AMiner local IDs are ignored, and test-only categories cannot modify training vocabulary. Saved `.npz` matrices contain each fold's training/test arrays and names; `.json` fold records contain predictions, scaler parameters, class weights, all 150 training losses and fit timing. Full training targets are the unchanged hashed source matrix and stored indices. Historical files and unrelated work were preserved.
'''
    (out/'FINDINGS.md').write_text(report)
    # Inventory excludes itself, enabling stable verification without a hash cycle.
    write_json(out/'artifact_hashes.json',{str(p.relative_to(out)):dict(sha256=sha256(p),bytes=p.stat().st_size)
        for p in sorted(out.rglob('*')) if p.is_file() and p.name!='artifact_hashes.json'})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=OUT)
    render(p.parse_args().out)
