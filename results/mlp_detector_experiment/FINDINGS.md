# MLP detector-count experiment — findings

Adding structured detector counts changed pooled macro F1 from **0.4312 ± 0.0075** to **0.4814 ± 0.0013**, a paired mean change of **+0.0502** (+5.02 percentage points; sample SD of paired seed differences 0.0087). These are means and sample SDs across seeds 0, 1 and 2, not confidence intervals. This is one exploratory feature experiment on repeatedly examined development scenarios, not independent validation.

The gain is useful for the phase-macro objective but **does not solve the difficult phases**. Mean cracking F1 rises 0.0707→0.1242; network_scans falls 0.1341→0.0796; reverse_shell remains very low, 0.0145→0.0194, with only 20 targets and about 1% precision. Privilege escalation (60 targets) and service stop (8 targets) improve strongly; together their F1 changes contribute about +0.0531 to macro F1, more than the total net gain after other changes. Mean accuracy decreases 0.7836→0.7752. This is a precision/recall tradeoff, not uniform generalization improvement.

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

| Seed | Original macro F1 | + detector macro F1 | Paired change |
| --- | --- | --- | --- |
| 0 | 0.422581 | 0.482863 | +0.060281 |
| 1 | 0.435256 | 0.480336 | +0.045080 |
| 2 | 0.435832 | 0.481046 | +0.045214 |

Macro F1 is computed from pooled out-of-fold predictions, then averaged across seeds. It is not the average scenario F1. Per-scenario macro F1 averages classes with positive true support, matching the saved convention; predictions into absent classes remain in the full confusion matrix. Unrounded metrics drive comparisons.

## Per-phase precision, recall and F1

Values below are arithmetic seed means; support is per run, not three times the sample size. [per_phase.csv](per_phase.csv) retains every seed.

| Phase | Support | Original P | Original R | Original F1 | +detector P | +detector R | +detector F1 | Δ F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 959 | 0.2875 | 0.0469 | 0.0707 | 0.3128 | 0.0900 | 0.1242 | +0.0535 |
| dirb | 4973 | 0.9990 | 0.9984 | 0.9987 | 0.9997 | 0.9979 | 0.9988 | +0.0001 |
| dnsteal | 1480 | 0.5791 | 0.6419 | 0.6063 | 0.5678 | 0.5775 | 0.5701 | -0.0362 |
| network_scans | 149 | 0.0834 | 0.3423 | 0.1341 | 0.0561 | 0.1477 | 0.0796 | -0.0545 |
| privilege_escalation | 60 | 0.6365 | 0.4722 | 0.5377 | 0.9912 | 0.6167 | 0.7603 | +0.2226 |
| reverse_shell | 20 | 0.0128 | 0.0167 | 0.0145 | 0.0105 | 0.1333 | 0.0194 | +0.0049 |
| service_scans | 154 | 0.7020 | 0.3680 | 0.4824 | 0.6964 | 0.4069 | 0.5137 | +0.0313 |
| service_stop | 8 | 0.3000 | 0.7500 | 0.4286 | 0.6364 | 0.8750 | 0.7368 | +0.3082 |
| webshell | 30 | 0.0510 | 0.4000 | 0.0905 | 0.0502 | 0.3222 | 0.0862 | -0.0043 |
| wpscan | 187 | 0.9922 | 0.9091 | 0.9488 | 0.9267 | 0.9234 | 0.9250 | -0.0238 |

## Per-scenario macro F1

6/8 scenarios have a positive mean change. Values are seed mean ± sample SD. Scenario folds overlap in their training data and are not independent replications.

| Scenario | Support | Original | +detector | Δ |
| --- | --- | --- | --- | --- |
| fox | 1433 | 0.4639 ± 0.0047 | 0.5902 ± 0.0035 | +0.1262 |
| harrison | 2586 | 0.3374 ± 0.0161 | 0.3194 ± 0.0199 | -0.0180 |
| russellmitchell | 210 | 0.5305 ± 0.0572 | 0.6284 ± 0.0141 | +0.0979 |
| santos | 379 | 0.4040 ± 0.0052 | 0.4931 ± 0.0108 | +0.0891 |
| shaw | 180 | 0.3768 ± 0.0025 | 0.4468 ± 0.0001 | +0.0700 |
| wardbeck | 189 | 0.4914 ± 0.0075 | 0.4897 ± 0.0044 | -0.0017 |
| wheeler | 1128 | 0.6297 ± 0.0178 | 0.6474 ± 0.0028 | +0.0177 |
| wilson | 1915 | 0.4083 ± 0.0133 | 0.5123 ± 0.0122 | +0.1040 |

## Paired corrections and new errors

Every target is paired within the same held-out scenario and seed. “Both wrong” includes changed wrong labels. Full target-level pairs are in [paired_targets.csv](paired_targets.csv); exhaustive phase/scenario summaries are in [paired_summary.csv](paired_summary.csv).

| Seed | Both correct | Both wrong | Corrections | New errors | Net correct |
| --- | --- | --- | --- | --- | --- |
| 0 | 6033 | 1731 | 174 | 82 | 92 |
| 1 | 5902 | 1468 | 185 | 465 | -280 |
| 2 | 6268 | 1560 | 89 | 103 | -14 |

All six pooled confusion matrices are saved as labeled `confusion_<variant>_<seed>.csv` files. [metrics.json](metrics.json) also includes all per-scenario confusion matrices and per-phase metrics for every seed; [predictions.jsonl.gz](predictions.jsonl.gz) contains all 48,120 baseline/enriched predictions.

## Exact conflicts: representation diagnostics

These vocabulary-free symbolic comparisons append exact detector-count dictionaries to the original vector; they do not fit a global vocabulary. They describe evidence distinguishability, not model performance. Actual training-vocabulary-encoded conflict counts for all targets and each individual scenario are saved separately per fold in [fold_preprocessing.json](fold_preprocessing.json). Pooling fold-specific matrix columns would be invalid.

In this run, each of the eight training-fitted vocabularies gives the same overall, within-scenario and per-phase conflict counts as the symbolic comparison below. Thus 2,674 overall / 2,387 within-scenario conflicts also describe every actual fitted representation, despite its different category columns.

| Representation | Mixed vectors | Conflicting targets overall | Conflicting within scenario |
| --- | --- | --- | --- |
| Original | 51 | 2746 | 2461 |
| Original + symbolic detector | 54 | 2674 | 2387 |

| Phase | Original overall | +detector overall | Original within scenario | +detector within scenario |
| --- | --- | --- | --- | --- |
| cracking | 940 | 915 | 872 | 845 |
| dirb | 6 | 6 | 4 | 4 |
| dnsteal | 1453 | 1435 | 1275 | 1251 |
| network_scans | 145 | 143 | 133 | 130 |
| privilege_escalation | 35 | 23 | 30 | 21 |
| reverse_shell | 19 | 18 | 16 | 15 |
| service_scans | 100 | 90 | 90 | 84 |
| service_stop | 7 | 6 | 3 | 0 |
| webshell | 29 | 27 | 28 | 27 |
| wpscan | 12 | 11 | 10 | 10 |

| Scenario | Original within scenario | +detector within scenario |
| --- | --- | --- |
| fox | 230 | 215 |
| harrison | 922 | 910 |
| russellmitchell | 26 | 24 |
| santos | 313 | 304 |
| shaw | 121 | 109 |
| wardbeck | 121 | 119 |
| wheeler | 68 | 64 |
| wilson | 660 | 642 |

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
