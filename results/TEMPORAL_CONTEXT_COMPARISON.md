# Past-only temporal context for attack-phase classification

Measured October 15, 2026. These eight AIT-ADS scenarios already guide development: **comparative development evidence, not an untouched final evaluation**.

Historical context improves pooled macro F1 for **all nine temporal variants** relative to the same model's current-second-only baseline. The largest pooled value is 60-second histogram boosting (0.496885), but it severely regresses on network scans and still recovers only 2/20 reverse-shell windows. Longer history is not uniformly better. Retain the original references and prioritize 10–30-second Random Forest candidates for new-scenario and transition-focused validation, rather than declaring the highest pooled score a deployment winner.

## Hypothesis and exact features

The hypothesis is that counts from preceding seconds provide phase context missing from the current second. A prediction is made when the current nonempty window **[t, t+1)** completes. Its original 21 features are retained exactly. For each feature j and history horizon H, append:

```text
history_H_j(t) = sum(count_j(s) for s in the same scenario if t-H <= s < t)
```

The left boundary includes the second starting at t-H. The current second at t and every future second are excluded from history. The model still receives the current second separately. These are elapsed seconds, not the previous H nonempty rows.

| Feature set | History interval | Dimensions |
| --- | --- | ---: |
| Current | None | 21 |
| Past 10s | [t−10, t) | 42 |
| Past 30s | [t−30, t) | 42 |
| Past 60s | [t−60, t) | 42 |

The 21 original columns remain alert count; three source counts; five severity counts; and twelve event-family counts in the existing `FEATURE_NAMES` order. Historical columns repeat that exact order, named `past_10s_sum_<name>` (or 30s/60s). There are no rates, means, horizon indicators, attack labels, interval boundaries, absolute timestamps, scenario IDs, entities, card scores or analyst judgments in model inputs. Scenario and time only construct history and outer folds. Labels only select/score the current target; they do not select or reset historical rows.

### Complete-export and partial-history assumptions

History is built from **all 158,025 available retained-alert windows**, including **150,005 unlabeled windows**, before selecting the same **8,020 labeled evaluation windows**. Unlabeled history is never relabeled benign. A held-out scenario can use its own earlier observed alerts, as at inference, while its labels never enter fitting, weights, preprocessing or tuning.

The input is the existing complete retained-alert window export, with the same full-file hash as the previous experiment. Under this declared assumption, absent seconds contribute zero alert counts. Missing seconds in a truncated export, collection outage or incomplete detector feed cannot establish inactivity. The builder requires `--input-kind complete-export` or an explicitly labeled `fixture`; it rejects `incomplete-export`. A declaration and matching local file hash establish the experiment's input contract, not proof of sensor uptime.

At a scenario beginning, use only available prior counts: no borrowing from another scenario, no padding with invented observations, and no rescaling to a full horizon. Audit flags use time since the earliest observed nonempty window, not a verified collection start, and are not input features. No labeled evaluation window has partial history by this definition for any of the three horizons. There are partial-history **unlabeled** rows at scenario beginnings, covered by tests and audit counts.

Only **8, 18, and 36** labeled targets have an unlabeled historical nonempty window within 10, 30 and 60 seconds, respectively. Those windows nevertheless contribute counts; filtering before history would silently change these targets. Missing seconds and scenario gaps are not converted into new evaluation samples.

Implementation: per-scenario timestamp sorting, integer prefix sums and timestamp searches compute histories efficiently, then map back to the original input row order. No iteration over every elapsed second is needed. Only the labeled feature arrays are persisted in the compressed `.npz`; their history was computed from the entire source population. A separate deque-based implementation checks every saved historical value independently.

## Baseline preservation and experimental controls

- The current identity `(scenario, window_start_epoch)`, target label, input order and **all 21 feature values** are checked against the existing loader, then independently against the source JSONL. Matching row counts alone is insufficient.
- Source SHA-256 remains `27d576930364c5c14d108c9bfd58c2e7afdb69ca53da678a00af97a169794617`, matching the prior experiment and its earlier byte-identical rebuild. No original feature file or saved model-comparison result was overwritten.
- All three current-feature classifiers and the alert-count rule were rerun first. Pooled/fold metrics, class universe, full estimator configurations and fold identity hashes match [model_comparison.json](model_comparison.json). **Every current-feature held-out prediction and true label also matches** `outputs/model_comparison/predictions.jsonl`, including the count rule.
- Current-only pooled macro F1 reproduced as LR **0.390493**, forest **0.393938**, histogram boosting **0.390222**. The count rule remains **0.160207**, accuracy **0.782170**, and is evaluated once rather than once per horizon.
- All methods use the same eight complete held-out scenarios, keeping Wazuh and AMiner together. The class universe/order is unchanged. No fold failed, no class was dropped and no training warning or single-class fallback occurred in the full run. Wheeler still has no cracking test support; there are no test-only classes in these data.
- The comparison refuses to proceed to temporal fitting if the original configuration, full input hash, current-only metrics or fold identities differ. Fixture runs may omit the saved reference; full-data CLI runs require it.

Model procedures are imported from the previous comparison, without retuning:

| Model | Frozen configuration / training-only preprocessing |
| --- | --- |
| Logistic Regression | `log1p` on all input count columns, train-only StandardScaler; C=1, balanced class weights, lbfgs, max_iter=5000, seed 0 |
| Random Forest | Raw counts; 200 trees, depth 12, minimum leaf size 2, max_features=sqrt, balanced class weights, n_jobs=1, seed 0 |
| Histogram gradient boosting | Raw counts; 100 iterations, 15 maximum leaves, learning rate 0.1, minimum leaf size 20, L2=1, training-derived balanced sample weights; early_stopping=False, seed 0 |

Balancing uses training-only `n / (k * class_count)`. No outer-test labels or inputs fit a scaler, weights, hyperparameters, early stopping or feature selection. The forest keeps the same `sqrt` parameter; its effective number of candidate columns grows with 42 instead of 21 input columns, an intrinsic consequence of adding features, not a retuned setting. Full parameters/defaults and dependency versions are saved in the metrics JSON. Folds/combinations are sequential and BLAS/OpenMP/forest execution is limited to one thread. There is no search budget beyond the four pre-specified feature sets, and no horizon-specific tuning.

### Metric convention

Macro F1 is the mean of **unrounded class F1 among classes with positive true support in the scored population**, saved to six decimals. Supported but unrecovered classes have F1=0; absent true classes have null P/R/F1 and remain visible in confusion-matrix prediction columns. Wheeler's per-scenario average excludes cracking; the pooled average contains all ten classes. The mean scenario score is the unweighted mean of the eight saved scenario macro-F1 scores. It is not pooled macro F1. The same convention is used across all comparisons and diagnostic subsets.

## All 12 model/feature combinations

Δ same model compares against that model's current-only result; Δ LR compares against the original current-only Logistic Regression result. Accuracy is proxy-label agreement among labeled windows.

| Model | History | Pooled macro F1 | Δ same model | Δ original LR | Mean scenario F1 | Accuracy | Fit s | Predict s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 0s | 0.390493 | +0.000000 | +0.000000 | 0.402110 | 0.779800 | 9.116 | 0.009 |
| Logistic Regression | 10s | 0.427611 | +0.037118 | +0.037118 | 0.463280 | 0.796509 | 20.477 | 0.011 |
| Logistic Regression | 30s | 0.456912 | +0.066419 | +0.066419 | 0.477371 | 0.798878 | 22.603 | 0.010 |
| Logistic Regression | 60s | 0.460766 | +0.070273 | +0.070273 | 0.460250 | 0.797756 | 22.387 | 0.010 |
| Random Forest | 0s | 0.393938 | +0.000000 | +0.003445 | 0.417719 | 0.748878 | 6.098 | 0.210 |
| Random Forest | 10s | 0.469673 | +0.075735 | +0.079180 | 0.492232 | 0.812219 | 7.245 | 0.224 |
| Random Forest | 30s | 0.485010 | +0.091072 | +0.094517 | 0.503788 | 0.800623 | 7.590 | 0.221 |
| Random Forest | 60s | 0.489036 | +0.095098 | +0.098543 | 0.497758 | 0.791646 | 8.198 | 0.228 |
| Histogram gradient boosting | 0s | 0.390222 | +0.000000 | -0.000271 | 0.415914 | 0.750374 | 19.317 | 0.497 |
| Histogram gradient boosting | 10s | 0.451169 | +0.060947 | +0.060676 | 0.467168 | 0.780175 | 32.851 | 0.491 |
| Histogram gradient boosting | 30s | 0.467760 | +0.077538 | +0.077267 | 0.483021 | 0.787032 | 35.098 | 0.473 |
| Histogram gradient boosting | 60s | 0.496885 | +0.106663 | +0.106392 | 0.496523 | 0.793766 | 35.846 | 0.480 |

**Logistic Regression:** all horizons improve pooled macro F1 and seven of eight scenario scores. Ten seconds improves all ten pooled class F1 values; 30/60 seconds improve eight and regress on service stop and wpscan. The 60-second pooled score exceeds 30 seconds by only 0.003854, while mean scenario F1 falls from 0.477371 to 0.460250 and Shaw regresses below the original baseline.

**Random Forest:** all horizons improve pooled macro F1 and accuracy. Ten and thirty seconds improve seven of eight scenario scores; sixty seconds improves six, with regressions in Shaw and Wheeler. Ten seconds has the highest accuracy of all twelve combinations (0.812219) and improves nine of ten class F1 values, with a very small dirb regression. Thirty seconds has higher macro F1 and stronger cracking/reverse-shell recall than sixty seconds. Sixty seconds adds only 0.004026 pooled F1 over thirty while sharply degrading wpscan and network scans.

**Histogram boosting:** all horizons improve pooled macro F1, but network-scan F1 regresses at every horizon. Ten seconds also regresses on webshell; thirty/sixty seconds regress on service stop. Sixty seconds has the highest pooled macro F1 overall, improving seven scenario scores but regressing in Russellmitchell. It is not a uniformly stronger classifier: only 5/149 network-scan windows and 2/20 reverse-shell windows are correctly classified.

The gains are not limited to one scenario, but important class concentration remains. At 60 seconds, the webshell F1 increase alone contributes approximately **65% of LR's**, **53% of forest's**, and **44% of boosting's** total macro-F1 increase (class-F1 delta divided by ten, then by overall macro delta). This is an arithmetic decomposition, not a causal attribution. Webshell has only 30 windows, so it warrants special caution.

## Per-scenario macro F1

Each row uses identical windows at all horizons. Test supports are shown once; all fold confusion matrices and class supports are saved in the metrics artifact.

### Logistic Regression

| Held-out scenario | Windows | Current | 10s | 30s | 60s |
| --- | ---: | ---: | ---: | ---: | ---: |
| fox | 1,433 | 0.432984 | 0.419612 | 0.422545 | 0.465096 |
| harrison | 2,586 | 0.332519 | 0.360638 | 0.353359 | 0.353338 |
| russellmitchell | 210 | 0.450011 | 0.483154 | 0.530941 | 0.514383 |
| santos | 379 | 0.428519 | 0.513467 | 0.545864 | 0.570106 |
| shaw | 180 | 0.324051 | 0.418261 | 0.417478 | 0.306345 |
| wardbeck | 189 | 0.357339 | 0.476038 | 0.490310 | 0.485201 |
| wheeler | 1,128 | 0.534094 | 0.556873 | 0.550489 | 0.540260 |
| wilson | 1,915 | 0.357359 | 0.478194 | 0.507981 | 0.447271 |

### Random Forest

| Held-out scenario | Windows | Current | 10s | 30s | 60s |
| --- | ---: | ---: | ---: | ---: | ---: |
| fox | 1,433 | 0.456004 | 0.498433 | 0.520630 | 0.489196 |
| harrison | 2,586 | 0.283141 | 0.378694 | 0.345135 | 0.430505 |
| russellmitchell | 210 | 0.526300 | 0.601658 | 0.610467 | 0.633387 |
| santos | 379 | 0.317394 | 0.461068 | 0.530196 | 0.526864 |
| shaw | 180 | 0.365509 | 0.320939 | 0.363632 | 0.353415 |
| wardbeck | 189 | 0.446643 | 0.476708 | 0.463571 | 0.474825 |
| wheeler | 1,128 | 0.559218 | 0.694053 | 0.621612 | 0.558959 |
| wilson | 1,915 | 0.387541 | 0.506299 | 0.575057 | 0.514916 |

### Histogram gradient boosting

| Held-out scenario | Windows | Current | 10s | 30s | 60s |
| --- | ---: | ---: | ---: | ---: | ---: |
| fox | 1,433 | 0.449706 | 0.546527 | 0.451079 | 0.479809 |
| harrison | 2,586 | 0.278359 | 0.326687 | 0.380632 | 0.428705 |
| russellmitchell | 210 | 0.540775 | 0.530162 | 0.527611 | 0.506287 |
| santos | 379 | 0.321723 | 0.450390 | 0.479156 | 0.511797 |
| shaw | 180 | 0.366525 | 0.353822 | 0.469393 | 0.412202 |
| wardbeck | 189 | 0.446777 | 0.495465 | 0.465943 | 0.549375 |
| wheeler | 1,128 | 0.556832 | 0.590506 | 0.581958 | 0.567347 |
| wilson | 1,915 | 0.366613 | 0.443785 | 0.508394 | 0.516664 |

### Harrison and Santos

All nine temporal variants improve their own model's macro F1 in both of the previously problematic scenarios. That does not mean every phase improves. In Harrison, forest rises from 0.283141 to 0.430505 and boosting from 0.278359 to 0.428705 at 60 seconds. Yet boosting's Harrison cracking correct count falls **80 → 0**, and network scans **35 → 0**. Gains in dnsteal, privilege escalation, service scans and webshell outweigh those losses in the macro average. Forest's Harrison cracking correct count also falls **81 → 7** at 60 seconds.

In Santos, LR rises 0.428519 → 0.570106, forest 0.317394 → 0.526864, and boosting 0.321723 → 0.511797 at 60 seconds. Boosting recovers **33/147 cracking windows** versus 1/147 originally, but none of the three 60-second variants recovers either of the two reverse-shell windows. Aggregate improvements therefore coexist with unresolved short-phase failures.

## Per-class precision / recall / F1

Each cell is **P / R / F1**, rounded to three decimals here. Support is identical across models/horizons. Six-decimal values and predicted counts are in `combinations[feature_set/model].pooled.per_class` in [temporal_context_comparison.json](temporal_context_comparison.json).

### Logistic Regression

| Phase | Support | Current P/R/F1 | 10s P/R/F1 | 30s P/R/F1 | 60s P/R/F1 |
| --- | ---: | --- | --- | --- | --- |
| cracking | 959 | 0.714 / 0.005 / 0.010 | 0.152 / 0.017 / 0.030 | 0.153 / 0.032 / 0.053 | 0.138 / 0.043 / 0.065 |
| dirb | 4,973 | 1.000 / 0.997 / 0.998 | 1.000 / 0.998 / 0.999 | 1.000 / 0.998 / 0.999 | 0.999 / 0.998 / 0.998 |
| dnsteal | 1,480 | 0.605 / 0.680 / 0.640 | 0.614 / 0.735 / 0.669 | 0.633 / 0.732 / 0.679 | 0.637 / 0.711 / 0.672 |
| network_scans | 149 | 0.060 / 0.181 / 0.090 | 0.101 / 0.201 / 0.135 | 0.100 / 0.262 / 0.145 | 0.116 / 0.362 / 0.175 |
| privilege_escalation | 60 | 0.622 / 0.467 / 0.533 | 0.563 / 0.667 / 0.611 | 0.671 / 0.783 / 0.723 | 0.510 / 0.833 / 0.633 |
| reverse_shell | 20 | 0.008 / 0.100 / 0.015 | 0.021 / 0.350 / 0.039 | 0.015 / 0.250 / 0.028 | 0.016 / 0.150 / 0.028 |
| service_scans | 154 | 0.556 / 0.260 / 0.354 | 0.600 / 0.331 / 0.427 | 0.671 / 0.370 / 0.477 | 0.531 / 0.338 / 0.413 |
| service_stop | 8 | 0.163 / 0.875 / 0.275 | 0.188 / 0.750 / 0.300 | 0.161 / 0.625 / 0.256 | 0.132 / 0.625 / 0.217 |
| webshell | 30 | 0.037 / 0.433 / 0.068 | 0.069 / 0.400 / 0.118 | 0.231 / 0.400 / 0.293 | 0.556 / 0.500 / 0.526 |
| wpscan | 187 | 0.934 / 0.909 / 0.921 | 0.952 / 0.947 / 0.949 | 0.959 / 0.877 / 0.916 | 0.886 / 0.872 / 0.879 |

### Random Forest

| Phase | Support | Current P/R/F1 | 10s P/R/F1 | 30s P/R/F1 | 60s P/R/F1 |
| --- | ---: | --- | --- | --- | --- |
| cracking | 959 | 0.182 / 0.090 / 0.120 | 0.314 / 0.090 / 0.139 | 0.319 / 0.152 / 0.206 | 0.304 / 0.097 / 0.147 |
| dirb | 4,973 | 1.000 / 0.998 / 0.999 | 1.000 / 0.997 / 0.998 | 1.000 / 0.991 / 0.995 | 0.999 / 0.974 / 0.986 |
| dnsteal | 1,480 | 0.543 / 0.454 / 0.495 | 0.599 / 0.768 / 0.673 | 0.570 / 0.686 / 0.623 | 0.533 / 0.737 / 0.619 |
| network_scans | 149 | 0.030 / 0.081 / 0.044 | 0.106 / 0.154 / 0.126 | 0.080 / 0.121 / 0.096 | 0.026 / 0.040 / 0.031 |
| privilege_escalation | 60 | 0.438 / 0.467 / 0.452 | 0.588 / 0.783 / 0.671 | 0.722 / 0.867 / 0.788 | 0.747 / 0.983 / 0.849 |
| reverse_shell | 20 | 0.020 / 0.050 / 0.028 | 0.076 / 0.250 / 0.116 | 0.068 / 0.350 / 0.114 | 0.051 / 0.100 / 0.068 |
| service_scans | 154 | 0.545 / 0.357 / 0.431 | 0.744 / 0.377 / 0.500 | 0.631 / 0.422 / 0.506 | 0.623 / 0.429 / 0.508 |
| service_stop | 8 | 0.261 / 0.750 / 0.387 | 0.300 / 0.750 / 0.429 | 0.375 / 0.750 / 0.500 | 0.353 / 0.750 / 0.480 |
| webshell | 30 | 0.019 / 0.333 / 0.036 | 0.047 / 0.367 / 0.083 | 0.117 / 0.433 / 0.184 | 0.552 / 0.533 / 0.542 |
| wpscan | 187 | 0.972 / 0.925 / 0.948 | 0.943 / 0.979 / 0.961 | 0.774 / 0.914 / 0.838 | 0.527 / 0.882 / 0.660 |

### Histogram gradient boosting

| Phase | Support | Current P/R/F1 | 10s P/R/F1 | 30s P/R/F1 | 60s P/R/F1 |
| --- | ---: | --- | --- | --- | --- |
| cracking | 959 | 0.175 / 0.087 / 0.116 | 0.180 / 0.099 / 0.128 | 0.217 / 0.090 / 0.127 | 0.308 / 0.147 / 0.199 |
| dirb | 4,973 | 1.000 / 0.998 / 0.999 | 1.000 / 0.999 / 0.999 | 1.000 / 0.999 / 0.999 | 1.000 / 0.999 / 0.999 |
| dnsteal | 1,480 | 0.540 / 0.445 / 0.488 | 0.526 / 0.594 / 0.558 | 0.538 / 0.639 / 0.584 | 0.512 / 0.636 / 0.567 |
| network_scans | 149 | 0.074 / 0.289 / 0.117 | 0.057 / 0.087 / 0.069 | 0.038 / 0.081 / 0.051 | 0.018 / 0.034 / 0.023 |
| privilege_escalation | 60 | 0.438 / 0.467 / 0.452 | 0.560 / 0.700 / 0.622 | 0.815 / 0.883 / 0.848 | 0.703 / 0.867 / 0.776 |
| reverse_shell | 20 | 0.000 / 0.000 / 0.000 | 0.097 / 0.300 / 0.146 | 0.052 / 0.350 / 0.090 | 0.029 / 0.100 / 0.045 |
| service_scans | 154 | 0.406 / 0.338 / 0.369 | 0.723 / 0.390 / 0.506 | 0.645 / 0.390 / 0.486 | 0.700 / 0.455 / 0.551 |
| service_stop | 8 | 0.300 / 0.750 / 0.429 | 0.357 / 0.625 / 0.455 | 0.312 / 0.625 / 0.417 | 0.375 / 0.375 / 0.375 |
| webshell | 30 | 0.034 / 0.367 / 0.062 | 0.030 / 0.200 / 0.052 | 0.110 / 0.333 / 0.165 | 0.533 / 0.533 / 0.533 |
| wpscan | 187 | 0.827 / 0.920 / 0.871 | 0.964 / 0.989 / 0.976 | 0.928 / 0.893 / 0.910 | 0.890 / 0.909 / 0.899 |

### Weak-phase errors and concentration

- **Cracking (959):** LR correctly classifies 5/16/31/41 windows for current/10/30/60 seconds. Forest recovers 86/86/146/93 and boosting 83/95/86/141. Forest's 30-second gain remains concentrated in Harrison (113 of its 146 correct predictions). Boosting's 60-second successes are more distributed—Fox 31, Russellmitchell 3, Santos 33, Shaw 10, Wardbeck 30, Wilson 34—but Harrison falls to zero. At 60 seconds the largest error remains cracking → dnsteal: **539 LR, 762 forest, 706 boosting**. Most cracking windows remain wrong, despite better F1.
- **Reverse shell (20):** correct counts are LR 2/7/5/3, forest 1/5/7/2, boosting 0/6/7/2. The largest horizons lose much of the 10/30-second improvement. Forest and boosting recover the same seven 30-second target labels by scenario: Fox 1, Harrison 3, Santos 2, Shaw 1, and zero elsewhere. At 60 seconds forest/boosting each recover only Harrison 1 and Wheeler 1; dnsteal receives 8/9 true reverse-shell windows, respectively. These tiny supports do not establish reliable phase recognition.
- **Webshell (30):** 60-second F1 rises to LR 0.526316, forest 0.542373 and boosting 0.533333, from 0.067885/0.035714/0.062323. This is substantially a precision improvement: correct counts increase from 13/10/11 to 15/16/16 while total webshell predictions fall from 353/530/323 to 27/29/30. The remaining 60-second confusions include wpscan (5 LR, 11 forest, 9 boosting). Forest recovers no webshell window in Wheeler or Wilson at 60 seconds; boosting also misses all Wheeler webshell windows. A high pooled class gain does not imply consistent scenario coverage.
- **Network scans (149):** LR improves correct counts 27 → 30 → 39 → 54, but **43 of its 54** 60-second successes are in Harrison, and Fox falls from 9 to 2. Forest changes 12 → 23 → 18 → 6; boosting changes 43 → 13 → 12 → 5. At 60 seconds, forest and boosting classify **124/149 and 116/149** network scans as dnsteal, respectively. Neither recovers any Harrison network scan at that horizon. None of the models/horizons recovers network scans in Russellmitchell, Shaw, or Wardbeck.

These are observed disagreements with interval proxy labels. Historical counts may help characterize ongoing activity but may also blur sparse phase changes; differences in scenario behavior and the proxy labels may contribute. Those are hypotheses, not causal findings from these comparisons.

## Phase-transition diagnostics

Intervals are read **only after fitting/evaluation** by the independent validator. They are never used to build historical features. We inspect four fixed bands relative to the current phase interval start: [0,10), [10,30), [30,60), and 60 seconds or later. The bands contain **190, 341, 218, and 7,271** labeled windows, respectively. These populations are identical across all feature sets; compare a model within the same band, since class mix and supported-class denominators differ between bands.

| Model | History | [0,10) F1 | [10,30) F1 | [30,60) F1 | ≥60s F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 0s | 0.423088 | 0.419481 | 0.458416 | 0.249749 |
| Logistic Regression | 10s | 0.505412 | 0.480617 | 0.488760 | 0.300892 |
| Logistic Regression | 30s | 0.509958 | 0.471113 | 0.618096 | 0.319105 |
| Logistic Regression | 60s | 0.475425 | 0.564938 | 0.542418 | 0.271131 |
| Random Forest | 0s | 0.411658 | 0.459077 | 0.429203 | 0.236813 |
| Random Forest | 10s | 0.482916 | 0.536556 | 0.542142 | 0.315017 |
| Random Forest | 30s | 0.480924 | 0.569269 | 0.585557 | 0.270009 |
| Random Forest | 60s | 0.513739 | 0.598356 | 0.587557 | 0.307737 |
| Histogram gradient boosting | 0s | 0.417589 | 0.448837 | 0.438221 | 0.247804 |
| Histogram gradient boosting | 10s | 0.484567 | 0.501724 | 0.559258 | 0.298350 |
| Histogram gradient boosting | 30s | 0.463580 | 0.593994 | 0.562028 | 0.344438 |
| Histogram gradient boosting | 60s | 0.460657 | 0.627115 | 0.511979 | 0.264593 |

Every temporal variant improves macro F1 within the ≥60-second band relative to its own baseline, so measured benefits are not restricted to immediate phase transitions. Nevertheless, longer context can introduce errors at transitions even when net performance improves.

For a more specific check, select only windows **less than H seconds after a transition between abutting intervals with different phases**. A gap or the first interval has no known previous phase and is excluded. Compare each temporal model and its own current-only baseline on the identical subset. “Previous-phase prediction” means predicting the preceding proxy label, not proof that a particular historical observation caused that decision.

| Model | H | Subset windows | Correct baseline → temporal | Predict previous phase baseline → temporal | Corrected / newly wrong |
| --- | ---: | ---: | --- | --- | --- |
| Logistic Regression | 10s | 173 | 128 → 134 | 9 → 11 | 20 / 14 |
| Logistic Regression | 30s | 508 | 384 → 408 | 22 → 27 | 48 / 24 |
| Logistic Regression | 60s | 714 | 552 → 580 | 26 → 36 | 64 / 36 |
| Random Forest | 10s | 173 | 130 → 134 | 6 → 8 | 15 / 11 |
| Random Forest | 30s | 508 | 399 → 424 | 20 → 31 | 55 / 30 |
| Random Forest | 60s | 714 | 565 → 598 | 27 → 46 | 80 / 47 |
| Histogram gradient boosting | 10s | 173 | 131 → 141 | 8 → 6 | 14 / 4 |
| Histogram gradient boosting | 30s | 508 | 394 → 427 | 22 → 22 | 57 / 24 |
| Histogram gradient boosting | 60s | 714 | 561 → 616 | 25 → 30 | 81 / 26 |

All nine temporal models have more correct predictions than their own baseline on these matched transition subsets, but all also create new errors. Examples preserved with exact window identifiers in the validation artifact include:

- **Fox, epoch 1642508270:** 3 seconds into wpscan, LR+10s predicts the previous phase service_scans while current-only LR correctly predicts wpscan.
- **Harrison, epoch 1644305381:** 1 second into dirb, forest+10s predicts previous-phase wpscan while its current-only reference predicts dirb.
- **Harrison, epoch 1644307001:** 4 seconds into cracking, boosting+60s predicts previous-phase webshell while current-only boosting correctly predicts cracking.

These are real examples consistent with carryover, not proof of its cause. Both the fitted model and feature set differ, so an attribution claim would require a targeted intervention. The validator also saves examples where temporal predictions corrected baseline mistakes; the examples are bounded illustrations, while the counts above cover every eligible prediction.

## Confusion matrices and artifacts

All pooled and per-scenario matrices use this fixed class order, with **rows=true proxy label, columns=prediction**:

```text
cracking, dirb, dnsteal, network_scans, privilege_escalation,
reverse_shell, service_scans, service_stop, webshell, wpscan
```

Matrices for every combination are in `combinations[feature_set/model].pooled.confusion_matrix`; each of its eight `folds` has `metrics.confusion_matrix` with the same order. Supported classes and zero rows are preserved. The same artifact includes all class P/R/F1/support, means, timings, configurations, weights/scalers and deltas against both references. The independent validator recomputes every matrix and metric from saved predictions, not from a second call to the training scorer.

| Artifact | Size | Content |
| --- | ---: | --- |
| `results/temporal_feature_audit.json` | 9,709 bytes | Feature definitions, identity/value hashes, completeness/partial-history policy, construction timing |
| `results/temporal_context_comparison.json` | 267,634 bytes | All 12 combinations and the single rule reference, configurations, folds, metrics, matrices, timings |
| `results/temporal_context_validation.json` | 86,397 bytes | Independent feature/prediction checks, all transition-band metrics and bounded examples |
| `data/processed/temporal_context.npz` | 422,609 bytes | Git-ignored labeled feature arrays; historical sums constructed from all windows |
| `outputs/temporal_context/predictions.jsonl` | 19,078,192 bytes | Git-ignored predictions: model, feature set, horizon, scenario, epoch window ID, true proxy label, predicted label |

There are **96,240 candidate predictions** (12 × 8,020), plus **8,020 count-rule reference predictions**, for **104,260 rows**. Every labeled target appears exactly once in every applicable combination; there are no predictions scored for unlabeled windows. Prediction SHA-256: `38811f2c579e2f42504e9fb331b22e5825815805cdcfd76c036763d86716d531`. No model binaries are saved.

## Runtime

Feature construction is reported separately from fitting/prediction:

| Feature-build scope | Seconds |
| --- | ---: |
| Load and validate all source windows, including comparison with the old loader | 2.974531 |
| Build all three histories (shared work plus horizon work) | 0.167508 |
| Shared prefix/sorting work, within history time | 0.066477 |
| Incremental 10s history searches/subtractions, within history time | 0.017392 |
| Incremental 30s history searches/subtractions, within history time | 0.015947 |
| Incremental 60s history searches/subtractions, within history time | 0.015834 |
| Compressed feature serialization | 0.077391 |
| Total feature build, including hashes, selection and audit overhead | 3.368934 |

The current-only feature values need no extra historical calculation. Per-horizon incremental times are not standalone end-to-end build times: loading and prefix work are shared, and construction also includes allocation/indexing overhead. The total 12-combination comparison plus count rule took **230.778 seconds**, excluding this separate feature-build command and independent validation.

Fit times in the main table sum eight folds and include estimator construction, training-only transformations, weights and fitting. Prediction times include test transformation and prediction. They exclude loading, fold slicing, metric computation and file output. Timings use wall-clock `perf_counter`; they are observations on a shared host, not controlled speed benchmarks. Small fixture tests and independent feature checks ran during portions of the comparison. All model computation was thread-limited. Python 3.12.15, NumPy 2.5.3, SciPy 1.18.1, scikit-learn 1.9.1 and threadpoolctl 3.7.0 were recorded.

## Checks actually run

- **101 tests passed:** the existing 88 plus 13 temporal cases. Coverage includes exact left-inclusive/right-exclusive boundaries for all horizons, exclusion of current/future counts from history, elapsed-time gaps, shuffled sparse rows against brute force, unlabeled contributions, scenario isolation and partial beginnings, unchanged current features/labels/identities/order, deterministic arrays and predictions, label-independent history, rejected incomplete input, duplicate timestamps, training-only preprocessing/weights, complete coverage, baseline mismatch gating, corrupted artifact/metric detection, and transition gaps.
- The explicit **future-data perturbation test** changes feature counts and labels at/after the end of a target window and appends later observations. Its current features and all historical feature vectors remain identical. A separate boundary test changes both current and future rows and verifies current history remains unchanged.
- Full-data independent deque reconstruction checked **24,060 history vectors × 21 values**, plus **8,020 current vectors × 21 values**, and their exact identities/labels/order against raw window rows. All checks passed.
- Independently checked **104,260 saved prediction rows** for unique exact coverage and true labels; recomputed every pooled/fold accuracy, class P/R/F1/support, confusion matrix, macro F1, mean scenario F1 and reference delta using scikit-learn. All saved training-only weight/scaler statistics matched independently recomputed training subsets.
- Reconciled all four current-feature methods with the previous experiment's metrics/fold identities and every previous held-out prediction. No unexpected baseline difference occurred. All 104 fold fits completed without captured warnings or fallbacks.
- `compileall`, `pip check` and `git diff --check` passed. Feature tables and prediction outputs are Git-ignored. Incident cards, grouping, repeated observations, viewer, risk scoring, historical feature commands and saved prior results were not changed.

## Exact reproduction commands

Run from the repository root with the existing full window table:

```bash
PYTHONPATH=src .venv/bin/python scripts/build_temporal_features.py \
  --windows data/processed/windows_1s.jsonl \
  --input-kind complete-export \
  --output data/processed/temporal_context.npz \
  --audit results/temporal_feature_audit.json

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/compare_temporal_context.py \
  --features data/processed/temporal_context.npz \
  --audit results/temporal_feature_audit.json \
  --reference results/model_comparison.json \
  --output results/temporal_context_comparison.json \
  --predictions outputs/temporal_context/predictions.jsonl

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_temporal_context.py \
  --windows data/processed/windows_1s.jsonl \
  --features data/processed/temporal_context.npz \
  --audit results/temporal_feature_audit.json \
  --metrics results/temporal_context_comparison.json \
  --predictions outputs/temporal_context/predictions.jsonl \
  --labels data/raw/ait_ads/labels.csv \
  --baseline-predictions outputs/model_comparison/predictions.jsonl \
  --output results/temporal_context_validation.json

PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q
.venv/bin/python -m compileall -q src scripts/build_temporal_features.py scripts/compare_temporal_context.py scripts/validate_temporal_context.py
.venv/bin/python -m pip check
git diff --check
```

If the existing one-second table is missing but raw paired exports are available, preserve existing commands:

```bash
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/raw/ait_ads --output outputs/ait_ads
PYTHONPATH=src .venv/bin/python scripts/build_window_features.py \
  --cards-dir outputs/ait_ads --labels data/raw/ait_ads/labels.csv \
  --output data/processed/windows_1s.jsonl --summary outputs/window_support_rebuilt.json
```

A fresh checkout will not contain ignored baseline predictions. Regenerate them without overwriting the saved reference:

```bash
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/compare_models.py \
  --reference results/ml_baseline.json \
  --output outputs/model_comparison/reproduced_metrics.json \
  --predictions outputs/model_comparison/predictions.jsonl
```

The validator's `--baseline-predictions` option can be omitted if the old predictions are unavailable; the temporal runner still requires and checks the saved current-feature model metrics/configurations for full data. The `--labels` option enables only transition diagnostics and can be omitted for fixtures without interval files. Synthetic fixtures must use `--input-kind fixture`; they do not establish full-data results. Outputs use separate paths, predictions are finalized only after complete coverage, and failed folds abort rather than being dropped. Machine-readable audits are compact; generated feature/prediction artifacts remain under ignored directories.

## Limitations and recommendation

Past-only context **helped each model's measured pooled phase-label agreement**, with meaningful gains across several scenarios. It did not solve cracking or reverse shell, and tree network-scan behavior often worsened. The high 60-second pooled scores partly reflect large F1 increases in a 30-window webshell class. Nearby windows and overlapping histories are correlated, and eight reused scenarios do not provide 8,020 independent replications. No statistical significance, seed robustness, calibrated risk, benign false-positive rate, verified malicious-alert detection, or analyst time benefit is established.

History uses complete retained-alert exports, not a proof of continuous sensor availability. There is no learned missing-data treatment for truncated exports. The labels still mean **attack phase active during the current second**, not that every current or historical alert was malicious. Unmatched windows remain unlabeled. A later evaluation would also need to examine availability/latency assumptions: the feature construction assumes the past completed windows have already been observed.

For the next evaluation, freeze **forest+10s** as a balanced candidate (highest observed accuracy, gains in nine class F1 scores and seven scenarios) and **forest+30s** as a higher-macro-F1 challenger, retaining Logistic Regression and the original current-only references. Forest+30s still regresses on wpscan and Shaw; these are candidates for testing, not production choices. Include LR+10s as a simple broad-class-gain reference if compute permits. Validate these fixed candidates on genuinely new scenarios and pre-specified transition/weak-class criteria before selecting a horizon. Boosting+60s should not be selected solely for its highest pooled score given its network-scan failures. This recommendation is itself informed by these development scenarios and therefore needs independent confirmation.

No predictions were integrated into incident cards, no hyperparameters were retuned, and no new ingestion, neural model, or external model API was added.
