# Controlled window and model experiments

Completed October 24, 2026. These are **development comparisons on eight previously used AIT-ADS scenarios**, not evaluation on untouched data. Labels are attack-time phase proxies; neither experiment estimates attack probability, verified maliciousness, benign false-positive rates, or analyst benefit.

## Experimental structure and preservation

The initial working tree was clean at `5d96cbba05e5686084631d02845b98ad8a4b4db5`. Existing code, predictions and result files were inspected. Historical incident scoring, model comparisons, richer-feature experiments and trailing-history results remain unchanged. The new case/scoring adapter is separate from all ML code and inputs.

- **A asks whether the completed observation interval changes classification.** Run one fixed Logistic Regression on disjoint 1/10/30/60-second intervals. Counts, labels, preprocessing procedure, class weighting, seed, folds and metric definitions are fixed. Duration alone changes the observation unit and eligible population.
- **B asks whether the model changes classification on identical data.** Fix one second and the original 21 counts, independently of A's results. Reuse the completed three-model experiment after checking its input/prediction hashes, every pooled/fold metric and full prediction coverage. It directly answers B; repeating those fits solely to get a new date would not add evidence. Its original timings remain labeled historical.
- The previous [temporal experiment](TEMPORAL_CONTEXT_COMPARISON.md) predicts a **one-second target using the preceding 10/30/60 seconds plus current counts**. It neither collects a 30-second target nor waits 30 seconds for that target to close. Preserve its results and conditional recommendations as evidence about a different representation. They do not establish that 30-second disjoint windows are better.

The configuration and input hashes were saved in [completed_window_protocol.json](../configs/completed_window_protocol.json) before A ran. B's one-second choice was already declared there. No model was retuned after the new results.

## Shared methodology

Use the complete retained-alert table: 2,655,236 alerts, 158,025 observed nonempty seconds, eight paired-source scenarios. Summing the existing 21 integer counts exactly recovers wider count features because every target boundary is an integer second. Include **all** one-second rows, even previously unlabeled ones, during feature construction. Recompute each target's label from the original intervals, never from a majority of its constituent labels. The builder verifies every original label against `labels.csv` before proceeding.

Features are alert count; counts by source (Wazuh/AMiner/other); severity (unknown/low/medium/high/critical); and the same 12 fixed event families. Counts are not converted to rates. No identities, absolute time, messages, incident score, phase boundaries, or labels enter the model. Wazuh includes the bundled Suricata records.

Every fold holds out one entire scenario and both sources. LR uses `log1p` then a scaler fitted only on its training scenarios, `C=1`, `lbfgs`, `max_iter=5000`, balanced class weights and seed 0. Training weights are `n/(k*class_count)`; the held-out labels do not affect them. The fitted procedure is the existing `fit_fold` implementation, unchanged. Folds and models run sequentially with one compute thread. No seed search, tuning or early stopping is performed.

Primary macro F1 preserves the historical convention: mean unrounded F1 over classes with positive true support, reported to six decimals. Unsupported class P/R/F1 is null, not a measured zero. All confusion matrices retain the original ten-class order. Pooled metrics use all held-out predictions; mean scenario F1 weights each scenario equally and may average different supported-class sets. Nearby windows are dependent; these are eight reused scenarios, not thousands of independent replications. No significance or seed robustness claim is made.

## A: completed-window policy

Windows are UTC epoch-aligned `[k*d, (k+1)*d)`. Make one prediction at the right boundary for each nonempty, completely observed interval. The offline supervised evaluation scores only wholly labeled intervals; production could not know those labels or exclude boundaries using them. Reported fit/prediction timing therefore covers the labeled evaluation subset, not every operational prediction.

The conservative observed envelope per scenario is `[first observed second, last observed second + 1)`. Exclude any bin crossing that envelope's edges. Complete empty bins within it are counted but yield no prediction or supervised example. Missing seconds contribute zero retained alerts under the complete-export assumption; this does **not** prove sensor uptime, absence of activity, or benignness. No time outside this envelope is counted as observed coverage.

A nonempty complete bin is labeled only if its **entire duration** lies inside a single known interval. Bins crossing a phase boundary, straddling a label gap, or partly overlapping a label are excluded. Entirely unmatched bins remain unknown and are excluded. No majority labeling, splitting, or dropping only the inconvenient alerts within a bin is allowed.

### Main window comparison


| Window (s) | Scored windows | Supported phases | Pooled macro F1 | Mean scenario F1 | Accuracy | Labeled / complete nonempty | Fit total (s) | Predict total (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 8020 | 10 | 0.390493 | 0.402110 | 0.7798 | 5.08% | 8.992 | 0.0084 |
| 10 | 2287 | 9 | 0.387957 | 0.414063 | 0.5794 | 2.16% | 0.834 | 0.0050 |
| 30 | 1145 | 9 | 0.348446 | 0.309751 | 0.5397 | 1.93% | 0.550 | 0.0052 |
| 60 | 663 | 6 | 0.304056 | 0.335404 | 0.4555 | 1.88% | 0.240 | 0.0045 |


One second retains the highest pooled macro F1 and best short-phase coverage. Ten seconds is close in pooled F1 and increases mean scenario F1, but changes the class mix and eliminates service_stop. Thirty and sixty seconds lower pooled F1 while losing most short-phase examples. This is evidence against replacing the one-second reference with larger disjoint windows under this protocol, **not** a causal estimate of model quality on identical evidence.

### Population, exclusions and coverage

Counts below partition the nonempty population into partial edges, outside labels, boundary overlap and scored windows. Empty bins are additional complete bins. The labeled-alert percentage uses all 2,655,236 retained alerts as denominator.


| Seconds | All nonempty | Empty (excluded) | Partial edges | Outside labels | Boundary overlap | Scored | Alerts in scored windows | Alert coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 158025 | 3293246 | 0 | 150005 | 0 | 8020 | 1764419 | 66.45% |
| 10 | 106005 | 239126 | 15 | 103654 | 49 | 2287 | 1757243 | 66.18% |
| 30 | 59261 | 55786 | 16 | 58035 | 65 | 1145 | 1684254 | 63.43% |
| 60 | 35341 | 22185 | 16 | 34603 | 59 | 663 | 1624503 | 61.18% |


For example, dirb contributes 4,973/8,020 one-second examples (62.0%) but only 79/663 sixty-second examples (11.9%). Its dense bursts are compressed much more than sparse phases. Alert coverage falls from about 66.45% to 61.18%, while the scored window count falls sharply. Accuracy therefore changes with the evaluation population as well as predictions. Per-scenario denominators, observed seconds and all exclusion/alert counts are saved in `feature_audit.durations[d].scenarios`.

The primary macro denominator shrinks from 10 phases to 9, 9 and 6. As a **coverage-sensitive descriptive supplement only**, assigning F1=0 to absent phases and dividing by the original ten gives:


| Seconds | Fixed ten-class macro (absent=0) |
| --- | --- |
| 1 | 0.390493 |
| 10 | 0.349161 |
| 30 | 0.313602 |
| 60 | 0.182434 |

This supplement is not a measured performance estimate for absent phases and does not make the populations identical.


### Pooled per-phase precision / recall / F1 and support

Each cell is `precision / recall / F1 (support)`; `— (0)` means not evaluable.

| Phase proxy | 1s | 10s | 30s | 60s |
| --- | --- | --- | --- | --- |
| cracking | 0.714 / 0.005 / 0.010 (959) | 0.429 / 0.005 / 0.010 (603) | 0.086 / 0.025 / 0.039 (316) | 0.178 / 0.087 / 0.117 (183) |
| dirb | 1.000 / 0.997 / 0.998 (4973) | 1.000 / 0.996 / 0.998 (499) | 1.000 / 1.000 / 1.000 (162) | 1.000 / 1.000 / 1.000 (79) |
| dnsteal | 0.605 / 0.680 / 0.640 (1480) | 0.561 / 0.801 / 0.659 (948) | 0.641 / 0.736 / 0.685 (571) | 0.586 / 0.551 / 0.568 (352) |
| network_scans | 0.060 / 0.181 / 0.090 (149) | 0.069 / 0.165 / 0.097 (97) | 0.159 / 0.379 / 0.224 (58) | 0.087 / 0.351 / 0.139 (37) |
| privilege_escalation | 0.622 / 0.467 / 0.533 (60) | 0.282 / 0.579 / 0.379 (19) | 0.000 / 0.000 / 0.000 (1) | — (0) |
| reverse_shell | 0.008 / 0.100 / 0.015 (20) | 0.103 / 0.500 / 0.171 (12) | 0.026 / 0.250 / 0.047 (4) | — (0) |
| service_scans | 0.556 / 0.260 / 0.354 (154) | 0.500 / 0.178 / 0.263 (73) | 0.250 / 0.038 / 0.067 (26) | 0.000 / 0.000 / 0.000 (11) |
| service_stop | 0.163 / 0.875 / 0.275 (8) | — (0) | — (0) | — (0) |
| webshell | 0.037 / 0.433 / 0.068 (30) | 0.019 / 0.071 / 0.030 (14) | 0.041 / 0.400 / 0.074 (5) | 0.000 / 0.000 / 0.000 (1) |
| wpscan | 0.934 / 0.909 / 0.921 (187) | 0.905 / 0.864 / 0.884 (22) | 1.000 / 1.000 / 1.000 (2) | — (0) |


Cracking remains weak: recall is 0.0052, 0.0050, 0.0253 and 0.0874 as support changes from 959 to 183. Ten-second reverse_shell recall rises to 0.50 on just 12 examples, while webshell recall falls from 0.433 to 0.071 on 30 versus 14 examples. Neither is a matched-population result. At sixty seconds, reverse_shell, privilege_escalation, service_stop and wpscan have no eligible examples; the single webshell window is missed. Service_scans recall is zero for all eleven eligible windows.

Some larger-window training folds cannot learn a supported test class at all. At 30 seconds, Wardbeck's privilege_escalation exists only in its held-out fold. At 60 seconds, all service_scans examples are in Harrison and the lone webshell is in Santos. These test-only classes remain in the confusion matrices and count as errors. The run never silently removes their folds or treats these cases as benign.

### Per-scenario results

Each cell is `macro F1 (scored windows)`; supported-class sets vary with duration and scenario.


| Held-out scenario | 1s | 10s | 30s | 60s |
| --- | --- | --- | --- | --- |
| fox | 0.432984 (1433) | 0.446432 (283) | 0.381740 (151) | 0.468520 (90) |
| harrison | 0.332519 (2586) | 0.384098 (781) | 0.374301 (365) | 0.263737 (200) |
| russellmitchell | 0.450011 (210) | 0.454966 (127) | 0.194521 (83) | 0.363248 (54) |
| santos | 0.428519 (379) | 0.482432 (219) | 0.241230 (128) | 0.231455 (75) |
| shaw | 0.324051 (180) | 0.340292 (108) | 0.166667 (69) | 0.202791 (51) |
| wardbeck | 0.357339 (189) | 0.332040 (113) | 0.066868 (66) | 0.036036 (43) |
| wheeler | 0.534094 (1128) | 0.464394 (170) | 0.598039 (77) | 0.632035 (45) |
| wilson | 0.357359 (1915) | 0.407853 (486) | 0.454639 (206) | 0.485410 (105) |

10s: higher scenario macro F1 in 6/8 (fox, harrison, russellmitchell, santos, shaw, wilson); lower or tied in wardbeck, wheeler. These compare different eligible windows.

30s: higher scenario macro F1 in 3/8 (harrison, wheeler, wilson); lower or tied in fox, russellmitchell, santos, shaw, wardbeck. These compare different eligible windows.

60s: higher scenario macro F1 in 3/8 (fox, wheeler, wilson); lower or tied in harrison, russellmitchell, santos, shaw, wardbeck. These compare different eligible windows.


### Processing cost and waiting delay


| Seconds | Aggregate (s) | Aggregate + write/hash (s) | Observed alert-weighted wait (s) | Batch predict µs/scored window |
| --- | --- | --- | --- | --- |
| 1 | 1.869 | 3.103 | 1.000 | 1.05 |
| 10 | 1.376 | 2.204 | 5.509 | 2.20 |
| 30 | 1.110 | 1.572 | 15.556 | 4.50 |
| 60 | 0.952 | 1.233 | 30.589 | 6.74 |


Shared input loading and validation took 3.344s; total feature build took 11.457s. This builds from cached one-second counts, not from raw JSON ingestion. Fit totals sum eight training folds, including construction, training-only preprocessing and balancing. Prediction totals include test-row extraction, transformation and batch prediction. Neither includes scoring, input loading or serialization. These single wall-clock runs on a shared host are observations, not controlled throughput or streaming-latency benchmarks; historical B timings came from a different run.

A window of d seconds waits d seconds from its left boundary before predicting. An alert at t waits `(window end - t)`, up to d seconds; it is **not** zero added latency as in an already-available trailing-history design. The observed waiting means above weight every alert in scored windows using the existing second-resolution timestamps (one-second windows therefore show 1s). Actual subsecond arrival times, ingestion lag and scheduling overhead were not measured. Batch µs/window is not an online response-time estimate. Larger windows save training work mainly by creating fewer examples, while adding observation delay and discarding short-phase coverage.

## B: fixed one-second window, different models

Reuse [model_comparison.json](model_comparison.json), measured October 15, 2026, after fresh independent validation on October 24. All candidates use the same 8,020 examples, 21 counts, ten proxy classes and eight scenario folds. No result from A selected this representation. The historical unweighted count rule remains in its original report but is not an extra model family in this main comparison.

LR: `log1p` plus training-only StandardScaler, C=1, lbfgs, max_iter=5000. RF: raw counts, 200 trees, max_depth=12, min_samples_leaf=2, max_features=sqrt, n_jobs=1. Histogram boosting: raw counts, 100 iterations, 15 maximum leaves, learning_rate=0.1, min_samples_leaf=20, L2=1, early_stopping=False. Each uses training-derived balanced class weights (sample weights for boosting), seed 0, one fixed configuration and zero tuning candidates. Scaling is appropriate to the model but never fitted on held-out data.


| Model | Pooled macro F1 | Δ versus LR | Mean scenario F1 | Accuracy | Fit (s) | Predict (s) |
| --- | --- | --- | --- | --- | --- | --- |
| logistic_regression | 0.390493 | +0.000000 | 0.402110 | 0.7798 | 9.372 | 0.009 |
| random_forest | 0.393938 | +0.003445 | 0.417719 | 0.7489 | 6.030 | 0.207 |
| hist_gradient_boosting | 0.390222 | -0.000271 | 0.415914 | 0.7504 | 18.664 | 0.474 |


RF's pooled F1 gain is only 0.003445 and accuracy falls by 3.09 percentage points. Both trees improve six scenario macro scores but regress on Harrison and Santos. RF improves cracking recall (86/959 correct versus LR's 5/959), yet 81 of those 86 successes are in Harrison. Reverse-shell correct counts are LR 2/20, RF 1/20 and boosting 0/20; RF's slightly higher F1 reflects a precision/recall tradeoff, not more recovered examples. Boosting improves pooled network_scans recall, but 35/43 correct predictions occur in Harrison, and it underperforms LR outside that scenario. These failures prevent a defensible blanket model replacement.

The unchanged [full B report](MODEL_COMPARISON.md#pooled-per-class-precision--recall--f1) provides every per-class precision/recall/F1/support, per-scenario result, pooled confusion matrix and weak-phase inspection. Per-fold matrices and fit/scaler/weight audit records are in its JSON. `experiment_b_reuse_validation` in the new results independently rechecks all 32,080 historical predictions (including the old count-rule control). A's one-second LR also reproduces **every historical LR prediction**, all fold matrices and pooled metrics exactly.

## Recommendation and limits

Retain **one-second Logistic Regression as the completed-window reference**. Ten seconds is an optional development tradeoff only if its waiting delay and loss of short phases are acceptable; the present results do not establish a reason to replace the reference. Keep RF and histogram boosting as fixed experimental comparators. Do not choose by accuracy or tiny pooled-F1 differences alone.

The previous trailing-history candidates remain separate hypotheses about using past context. This study does not invalidate their measured gains or transfer them to wider disjoint targets. The next confirmatory study needs genuinely new paired-source scenarios, a frozen protocol and weak-phase coverage criteria. Verified malicious/benign attribution and analyst incident judgments would be needed for detection-risk calibration or ranking validation. No new scenarios or those judgments are available here; no untouched-test or calibrated-risk result is claimed.

## A: pooled confusion matrices

Rows=true phase proxy, columns=prediction. All four retain the same ten-class order, including zero-support rows. Per-scenario matrices are in `experiment_a[d].folds[].metrics.confusion_matrix` in the machine-readable results.



### 1-second completed windows


| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 5 | 0 | 530 | 135 | 4 | 147 | 9 | 11 | 117 | 1 |
| dirb | 2 | 4956 | 2 | 1 | 0 | 1 | 1 | 0 | 0 | 10 |
| dnsteal | 0 | 0 | 1006 | 263 | 4 | 5 | 10 | 6 | 186 | 0 |
| network_scans | 0 | 0 | 64 | 27 | 0 | 40 | 5 | 1 | 12 | 0 |
| privilege_escalation | 0 | 0 | 22 | 0 | 28 | 3 | 2 | 2 | 3 | 0 |
| reverse_shell | 0 | 0 | 6 | 0 | 1 | 2 | 1 | 1 | 9 | 0 |
| service_scans | 0 | 0 | 20 | 15 | 6 | 47 | 40 | 14 | 11 | 1 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 7 | 0 | 0 |
| webshell | 0 | 0 | 8 | 5 | 0 | 2 | 1 | 1 | 13 | 0 |
| wpscan | 0 | 0 | 5 | 4 | 2 | 1 | 3 | 0 | 2 | 170 |


### 10-second completed windows


| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 3 | 0 | 466 | 89 | 10 | 23 | 3 | 0 | 9 | 0 |
| dirb | 0 | 497 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| dnsteal | 4 | 0 | 759 | 108 | 15 | 16 | 6 | 0 | 40 | 0 |
| network_scans | 0 | 0 | 75 | 16 | 0 | 4 | 2 | 0 | 0 | 0 |
| privilege_escalation | 0 | 0 | 4 | 2 | 11 | 2 | 0 | 0 | 0 | 0 |
| reverse_shell | 0 | 0 | 2 | 1 | 2 | 6 | 0 | 0 | 1 | 0 |
| service_scans | 0 | 0 | 40 | 16 | 1 | 1 | 13 | 0 | 1 | 1 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| webshell | 0 | 0 | 6 | 1 | 0 | 6 | 0 | 0 | 1 | 0 |
| wpscan | 0 | 0 | 1 | 0 | 0 | 0 | 2 | 0 | 0 | 19 |


### 30-second completed windows


| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 8 | 0 | 205 | 77 | 2 | 15 | 0 | 0 | 9 | 0 |
| dirb | 0 | 162 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| dnsteal | 83 | 0 | 420 | 14 | 0 | 18 | 3 | 0 | 33 | 0 |
| network_scans | 1 | 0 | 29 | 22 | 0 | 3 | 0 | 0 | 3 | 0 |
| privilege_escalation | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| reverse_shell | 0 | 0 | 1 | 1 | 0 | 1 | 0 | 0 | 1 | 0 |
| service_scans | 0 | 0 | 0 | 23 | 1 | 0 | 1 | 0 | 1 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| webshell | 0 | 0 | 0 | 1 | 0 | 2 | 0 | 0 | 2 | 0 |
| wpscan | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |


### 60-second completed windows


| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 16 | 0 | 115 | 51 | 0 | 0 | 0 | 0 | 1 | 0 |
| dirb | 0 | 79 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| dnsteal | 71 | 0 | 194 | 75 | 0 | 0 | 3 | 0 | 9 | 0 |
| network_scans | 3 | 0 | 21 | 13 | 0 | 0 | 0 | 0 | 0 | 0 |
| privilege_escalation | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| reverse_shell | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| service_scans | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| webshell | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| wpscan | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |


## Reproduction and validation

Run from the repository root using the pinned environment and available local data. The protocol records exact input hashes; a mismatch stops the run. Existing result/output paths are refused to protect history. For another run, pass new `--output-dir` and `--result` paths, then pass that result to validation/rendering with new output paths.

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  .venv/bin/python scripts/compare_completed_windows.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python scripts/validate_completed_windows.py
PYTHONPATH=src .venv/bin/python scripts/report_completed_windows.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q
```

Independent validation reconstructs every one of 358,632 nonempty feature rows using sorted prefix sums and timestamp searches, checks all labels/exclusions, empty-bin counts, source-alert totals, observed-second coverage and waiting-time sums, and reconciles all 12,115 A predictions with sklearn. It recomputes every pooled/fold class metric and matrix and checks training-only scaler/weight statistics. New boundary tests explicitly perturb future observations and prior labels; neither can alter a closed window's features. All 208 tests passed, including the 15 new window/case tests.

Artifacts: [frozen protocol](../configs/completed_window_protocol.json), [results/configuration/timings](completed_window_comparison.json), [independent checks](completed_window_validation.json), and generated feature/prediction JSONL under `outputs/completed_windows/` (Git-ignored). The JSON records environment versions, source-code hashes and input/output hashes. The scoring deliverable is [REFERENCE_INCIDENT_METHODS.md](REFERENCE_INCIDENT_METHODS.md), with its own implementation, exports and checks.

Raw datasets and generated outputs are intentionally Git-ignored. If the one-second table or historical model predictions are absent in a fresh checkout, use the existing rebuilding commands in [MODEL_COMPARISON.md](MODEL_COMPARISON.md#exact-reproduction-commands) and [TEMPORAL_CONTEXT_COMPARISON.md](TEMPORAL_CONTEXT_COMPARISON.md#exact-reproduction-commands). Regenerate model metrics under a new output path while restoring `outputs/model_comparison/predictions.jsonl`; do not replace `results/model_comparison.json`. Original raw inputs are required; no synthetic data is substituted for these results.

