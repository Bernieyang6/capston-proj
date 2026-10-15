# Attack-phase model comparison

Measured October 15, 2026. **Comparative development evidence**, not a new untouched final evaluation: all eight AIT-ADS scenarios already inform development.

Random Forest slightly improves pooled macro F1 (0.393938 versus 0.390493), but its gains are uneven and accuracy declines. Histogram gradient boosting is slightly below Logistic Regression in pooled macro F1 (0.390222), despite a higher mean scenario score. Neither resolves the weak phases. Retain Logistic Regression as the reference and both tree configurations as experimental comparators; these results do not support replacing the reference solely on accuracy or a small pooled-F1 difference.

## Inputs and baseline reconciliation

The existing feature builder and interval label assignment were inspected, then rerun against all eight existing paired-source card outputs in `outputs/ait_ads`. It reads each original alert's timestamp/source/severity/event type, not incident scores, boundaries, repeated groups, message text, entity values, absolute time as a feature, or future observations. Both Wazuh and AMiner alerts enter the same scenario's windows. No data, incident behavior, or feature/label definitions changed in this milestone.

- 2,655,236 retained original alerts; 158,025 nonempty one-second windows.
- 8,020 labeled windows; 150,005 unmatched windows remain unlabeled and are excluded from supervised fitting/scoring.
- Rebuilt `data/processed/windows_1s_reproduced.jsonl` is **byte-for-byte identical** to the existing `windows_1s.jsonl`.
- Both files' SHA-256: `27d576930364c5c14d108c9bfd58c2e7afdb69ca53da678a00af97a169794617`.
- Rebuilt per-scenario population/support exactly matches `results/window_support.json`.
- Historical Logistic Regression and count-rule pooled metrics, every fold metric/confusion matrix, all class supports, feature order and fold counts match `results/ml_baseline.json`. No numerical discrepancy was found.
- The standalone baseline JSON differs only in recorded Python patch version: historical **3.12.14**, reproduction **3.12.15**. NumPy 2.5.3, SciPy 1.18.1 and scikit-learn 1.9.1 are unchanged. The comparison also records threadpoolctl 3.7.0. This version change did not change baseline predictions' aggregate matrices or metrics.

The preserved positional feature schema (21 columns, in order) is:

```text

alert_count, source_wazuh, source_aminer, source_other, severity_unknown, severity_low, severity_medium, severity_high, severity_critical, type_failed_login, type_successful_login, type_powershell, type_registry, type_new_user, type_web_server, type_multiple_web_server, type_suricata_tls, type_et_info, type_et_policy, type_aminer_detector, type_other

```

The loader validates width, nonnegative integer counts, nonempty windows, source/severity/event-family count conservation, and unique `(scenario, window_start_epoch)` identities. Optional row-level `feature_names` must match the exact order. Legacy positional files have no schema header, so width/count checks alone cannot detect every possible column permutation; the unchanged builder, byte-identical rebuild, code hashes and feature list establish provenance for this experiment.

## Fixed configurations and leakage controls

This is an **initial fixed-configuration comparison**, not a nested hyperparameter search. Every candidate has zero searched configurations beyond its one specified configuration. Configurations were set before inspecting tree results and were not revised after seeing outer-fold performance. Computation was short enough that a small nested search could be future work; we do not claim it was computationally impossible. The limitations here are absence of tuning and seed-sensitivity analysis, not an exhausted search budget.

| Model | Preprocessing and configuration |
| --- | --- |
| Logistic Regression | Original `log1p` counts → training-fold `StandardScaler`; `C=1`, `lbfgs`, `max_iter=5000`, `class_weight=balanced`, seed 0 |
| Alert-count rule | Original fixed threshold 10; training-fold majority separately below/at-or-above threshold; alphabetical ties; empty branch falls back to training global majority |
| Random Forest | Raw counts; 200 trees, max depth 12, minimum leaf size 2, `max_features=sqrt`, `class_weight=balanced`, `n_jobs=1`, seed 0 |
| Histogram gradient boosting | Installed scikit-learn `HistGradientBoostingClassifier`; raw counts; 100 iterations, 15 maximum leaves, learning rate 0.1, minimum leaf size 20, L2=1; training-derived balanced sample weights; `early_stopping=False`; seed 0 |

Full estimator parameters, including defaults, are saved under `configuration` in [model_comparison.json](model_comparison.json). HistGradientBoostingClassifier was compatible with the installed numeric count features and sample weights, so no additional boosting library was needed. Trees use no learned feature scaling. All three fitted classifiers balance classes using training-only `n / (k * class_count)`: `class_weight` for Logistic Regression/Random Forest and explicit `sample_weight` for histogram boosting. The rule remains its original unweighted comparator.

Each outer fold holds out the **entire scenario and both sources together**. Training code receives only training features/labels; held-out labels are used only for scoring. Training-only scaler means/scales, class weights, class support, source-alert totals, training scenario names, test counts and identity hashes are saved for auditing. No outer test data is used for preprocessing, class weights, fitting, tuning or early stopping. Early stopping is explicitly disabled for histogram boosting rather than creating a random validation split.

Classes absent from training remain in the evaluation class order and are scored, not dropped; the fold records `test_only_classes`. The current full data has no test-only classes. If a future fold has a single training class, all fitted classifiers use an explicit recorded constant fallback; none of these full-data folds needed it. A missing test class has null per-class metrics. A scenario with no labeled test windows is rejected rather than silently omitted. Fit failures abort with the model/scenario named, leaving partial predictions marked `.partial`; no failed fold is silently discarded. All full-data fits completed with no captured warnings.

Folds run sequentially, forest `n_jobs=1`, and threadpoolctl limits BLAS/OpenMP to one thread. Shell thread limits are also used in the commands below.

## Metric definitions

Macro F1 follows the historical convention: average **unrounded F1 over classes with positive true support in the scored population**, then round to six decimals. A supported class with no correct predictions has F1=0. A zero-support class has null precision/recall/F1; predictions into that class still appear in the matrix and count as errors. This is not a fixed ten-class denominator in a fold lacking a class: Wheeler excludes `cracking` from its fold macro average. All ten classes have pooled support.

Pooled macro F1 comes from the confusion matrix of all held-out predictions. Mean scenario macro F1 is the unweighted mean of the eight saved (six-decimal) scenario scores; it gives a small scenario the same weight as a large one and uses each fold's supported-class set. Neither is an accuracy average. All confusion matrices use the same alphabetically sorted class order; rows are true proxy labels, columns are predictions.

## Overall comparison

| Model | Pooled macro F1 | Δ vs LR | Mean scenario macro F1 | Accuracy | Training seconds | Prediction seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 0.390493 | +0.000000 | 0.402110 | 0.779800 | 9.372 | 0.009 |
| Alert-count rule | 0.160207 | -0.230286 | 0.132860 | 0.782170 | 0.043 | 0.002 |
| Random Forest | 0.393938 | +0.003445 | 0.417719 | 0.748878 | 6.030 | 0.207 |
| Histogram gradient boosting | 0.390222 | -0.000271 | 0.415914 | 0.750374 | 18.664 | 0.474 |

Timing uses `perf_counter` wall seconds summed over eight folds. Training includes estimator construction, training-only transformations/weights and fit. Prediction includes the test transformation and predict call. Those columns exclude input loading, fold indexing, metric calculation and serialization. End-to-end comparison wall time was **36.842 seconds** including those operations. These are one recorded run on a shared host, not a controlled speed benchmark; tests briefly ran concurrently, and no timing confidence interval is claimed. Random Forest's recorded fit total is lower than Logistic Regression's, but prediction is slower; boosting has the largest fit and prediction totals. No model artifacts were persisted.

Random Forest increases pooled macro F1 by **0.003445** and lowers accuracy by **3.092 percentage points**. Boosting decreases pooled macro F1 by **0.000271** and lowers accuracy by **2.943 percentage points**. Both increase mean scenario F1. The alert-count rule has the highest accuracy despite predicting only two classes and having the lowest macro F1, illustrating why accuracy alone cannot select a model here. `dirb` contributes 4,973/8,020 windows (62.0%).

## Scenario results

| Held-out scenario | Test windows | LR | Rule | Forest | Δ forest vs LR | Boosting | Δ boosting vs LR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fox | 1,433 | 0.432984 | 0.164023 | 0.456004 | +0.023020 | 0.449706 | +0.016722 |
| harrison | 2,586 | 0.332519 | 0.160281 | 0.283141 | -0.049378 | 0.278359 | -0.054160 |
| russellmitchell | 210 | 0.450011 | 0.126433 | 0.526300 | +0.076289 | 0.540775 | +0.090764 |
| santos | 379 | 0.428519 | 0.092185 | 0.317394 | -0.111125 | 0.321723 | -0.106796 |
| shaw | 180 | 0.324051 | 0.092191 | 0.365509 | +0.041458 | 0.366525 | +0.042474 |
| wardbeck | 189 | 0.357339 | 0.067645 | 0.446643 | +0.089304 | 0.446777 | +0.089438 |
| wheeler | 1,128 | 0.534094 | 0.192919 | 0.559218 | +0.025124 | 0.556832 | +0.022738 |
| wilson | 1,915 | 0.357359 | 0.167201 | 0.387541 | +0.030182 | 0.366613 | +0.009254 |

Both tree methods improve **six of eight** scenario macro-F1 scores but regress on **Harrison and Santos**. Forest's largest loss is Santos (−0.111125); its largest gain is Wardbeck (+0.089304). Boosting's largest loss is Santos (−0.106796); its largest gain is Russellmitchell (+0.090764). Harrison and Santos contain substantial `cracking` support, but improvements to one class do not guarantee an improvement in the scenario macro average.

## Pooled per-class precision / recall / F1

Each metric cell below is **precision / recall / F1**; support is identical for every model. Six-decimal values and predicted counts are in the JSON.

| Proxy phase | Support | Logistic Regression | Alert-count rule | Random Forest | Histogram boosting |
| --- | ---: | --- | --- | --- | --- |
| cracking | 959 | 0.714 / 0.005 / 0.010 | 0.000 / 0.000 / 0.000 | 0.182 / 0.090 / 0.120 | 0.175 / 0.087 / 0.116 |
| dirb | 4,973 | 1.000 / 0.997 / 0.998 | 0.900 / 0.999 / 0.947 | 1.000 / 0.998 / 0.999 | 1.000 / 0.998 / 0.999 |
| dnsteal | 1,480 | 0.605 / 0.680 / 0.640 | 0.521 / 0.880 / 0.655 | 0.543 / 0.454 / 0.495 | 0.540 / 0.445 / 0.488 |
| network_scans | 149 | 0.060 / 0.181 / 0.090 | 0.000 / 0.000 / 0.000 | 0.030 / 0.081 / 0.044 | 0.074 / 0.289 / 0.117 |
| privilege_escalation | 60 | 0.622 / 0.467 / 0.533 | 0.000 / 0.000 / 0.000 | 0.438 / 0.467 / 0.452 | 0.438 / 0.467 / 0.452 |
| reverse_shell | 20 | 0.008 / 0.100 / 0.015 | 0.000 / 0.000 / 0.000 | 0.020 / 0.050 / 0.028 | 0.000 / 0.000 / 0.000 |
| service_scans | 154 | 0.556 / 0.260 / 0.354 | 0.000 / 0.000 / 0.000 | 0.545 / 0.357 / 0.431 | 0.406 / 0.338 / 0.369 |
| service_stop | 8 | 0.163 / 0.875 / 0.275 | 0.000 / 0.000 / 0.000 | 0.261 / 0.750 / 0.387 | 0.300 / 0.750 / 0.429 |
| webshell | 30 | 0.037 / 0.433 / 0.068 | 0.000 / 0.000 / 0.000 | 0.019 / 0.333 / 0.036 | 0.034 / 0.367 / 0.062 |
| wpscan | 187 | 0.934 / 0.909 / 0.921 | 0.000 / 0.000 / 0.000 | 0.972 / 0.925 / 0.948 | 0.827 / 0.920 / 0.871 |

Forest improves `cracking`, `reverse_shell` F1, `service_scans`, `service_stop`, `wpscan`, and slightly `dirb`; it regresses on `dnsteal`, `network_scans`, `privilege_escalation`, and `webshell`. Its higher `reverse_shell` F1 comes from fewer predictions and slightly higher precision despite **lower recall**. Boosting improves `cracking`, `network_scans`, `service_scans`, `service_stop` and slightly `dirb`, but regresses on the remaining five phases, including zero `reverse_shell` recall. `service_stop` has only eight examples, so apparent large F1 gains are unstable.

## Weak-phase error inspection

These are observed disagreements with interval proxy labels, not verified malicious-alert errors. Full predicted-label counts for each weak class and each scenario are in [model_comparison_validation.json](model_comparison_validation.json).

- **Cracking (959 windows):** LR correctly classifies 5, forest 86, boosting 83. LR's largest confusions are `dnsteal` (530), `reverse_shell` (147), `network_scans` (135), and `webshell` (117). Forest shifts these to `dnsteal` (460), `webshell` (244), and `network_scans` (115); boosting to `dnsteal` (453), `network_scans` (237), and `webshell` (113). Tree successes are highly concentrated: **81/86 forest** and **80/83 boosting** correct predictions occur in Harrison. Both get zero correct in Fox, Russellmitchell, and Shaw; boosting also gets zero in Wardbeck. Wheeler has no cracking support. Across the seven supported scenarios, errors remain widespread rather than solved by the increase in pooled F1.
- **Reverse shell (20):** correct counts are LR **2**, forest **1**, boosting **0**. LR and forest each send 9 windows to `webshell` and 6 to `dnsteal`; boosting sends 8 to `webshell`, 5 to `dnsteal`, and 3 to `network_scans`. LR's only successes are in Harrison; forest's one success is in Wheeler. Boosting fails on every supported scenario. Forest precision increases from 0.008 to 0.020 while recall falls from 0.10 to 0.05, so its small F1 increase does not mean more reverse-shell windows were recovered.
- **Webshell (30):** correct counts fall from LR **13** to forest **10** and boosting **11**. `dnsteal` receives 8/10/10 windows, respectively. Forest also sends 5 to `reverse_shell`; boosting sends 4 to `network_scans`. Forest loses all three Wheeler windows (two to `reverse_shell`, one to `dnsteal`) and recovers only one of six Wardbeck windows versus LR's three. Wilson has only one correct of five for each model, with three classified as `network_scans`. Forest's 244 cracking-to-webshell errors also hurt webshell precision, demonstrating the tradeoff between weak classes.
- **Network scans (149):** correct counts are LR **27**, forest **12**, boosting **43**. All predominantly confuse true network scans with `dnsteal` (64/63/65). LR sends 40 to `reverse_shell`; 39 of these occur in Harrison. Forest sends 46 to `webshell`, of which 41 are in Harrison. Boosting's improvement is concentrated in **35 correct of 60 Harrison windows**, versus LR 6 and forest 2; outside Harrison it recovers only 8/89 versus LR 21/89. Both trees underperform LR in Fox and Wheeler. None of the methods recovers a network-scan window in Russellmitchell, Shaw, or Wardbeck.

### Feature ambiguity: observation versus hypothesis

Across all labeled windows there are **3,055 distinct exact 21-count vectors**. **51 vectors occur with multiple proxy labels**, affecting **2,746 windows**. This includes **940/959 cracking**, **19/20 reverse-shell**, **29/30 webshell**, and **145/149 network-scan** windows. These counts were computed retrospectively after evaluation from raw feature vectors, not fitted inputs or model selections. They are not a cross-validation performance ceiling and do not show that every affected window had a contradictory training example in its own fold.

**Observed:** very different proxy phases often have indistinguishable current-second count inputs; weak-class successes and confusions vary sharply by scenario. Tree flexibility changes which phase receives ambiguous records but does not consistently resolve the weak classes.

**Hypotheses, not established causes:** current-second counts may lack temporal context; sparse short phases may provide too few training patterns; interval labels may include unrelated activity; scenario differences may change feature/phase relationships. These diagnostics cannot determine which mechanism dominates. A separate, pre-specified comparison using strictly past-only trailing features could test the temporal-context hypothesis. Stronger attribution labels and new held-out scenarios would be needed for claims about maliciousness or final generalization.

## Pooled confusion matrices

All tables use the same full class ordering. Each row sums to that phase's support above. Every per-scenario matrix is also saved in the metrics JSON.

### Logistic Regression

| Actual / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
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

### Alert-count rule

| Actual / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cracking | 0 | 110 | 849 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| dirb | 0 | 4970 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| dnsteal | 0 | 177 | 1303 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| network_scans | 0 | 32 | 117 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| privilege_escalation | 0 | 15 | 45 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| reverse_shell | 0 | 1 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| service_scans | 0 | 56 | 98 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| service_stop | 0 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| webshell | 0 | 2 | 28 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| wpscan | 0 | 157 | 30 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### Random Forest

| Actual / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cracking | 86 | 0 | 460 | 115 | 6 | 19 | 25 | 4 | 244 | 0 |
| dirb | 3 | 4963 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 4 |
| dnsteal | 338 | 0 | 672 | 253 | 24 | 21 | 10 | 6 | 156 | 0 |
| network_scans | 16 | 1 | 63 | 12 | 1 | 2 | 8 | 0 | 46 | 0 |
| privilege_escalation | 5 | 0 | 16 | 2 | 28 | 1 | 1 | 2 | 5 | 0 |
| reverse_shell | 2 | 0 | 6 | 0 | 1 | 1 | 0 | 1 | 9 | 0 |
| service_scans | 21 | 0 | 3 | 13 | 3 | 1 | 55 | 3 | 54 | 1 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 6 | 0 | 0 |
| webshell | 1 | 0 | 10 | 3 | 0 | 5 | 0 | 1 | 10 | 0 |
| wpscan | 0 | 0 | 6 | 2 | 1 | 0 | 1 | 0 | 4 | 173 |

### Histogram gradient boosting

| Actual / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cracking | 83 | 0 | 453 | 237 | 7 | 15 | 30 | 3 | 113 | 18 |
| dirb | 3 | 4965 | 1 | 1 | 0 | 0 | 1 | 0 | 1 | 1 |
| dnsteal | 340 | 0 | 658 | 237 | 24 | 15 | 31 | 5 | 170 | 0 |
| network_scans | 15 | 0 | 65 | 43 | 1 | 2 | 10 | 0 | 8 | 5 |
| privilege_escalation | 6 | 0 | 16 | 4 | 28 | 0 | 1 | 2 | 2 | 1 |
| reverse_shell | 1 | 0 | 5 | 3 | 1 | 0 | 1 | 1 | 8 | 0 |
| service_scans | 23 | 0 | 5 | 52 | 2 | 2 | 52 | 2 | 7 | 9 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 6 | 0 | 0 |
| webshell | 1 | 0 | 10 | 4 | 0 | 1 | 0 | 1 | 11 | 2 |
| wpscan | 1 | 0 | 6 | 3 | 1 | 0 | 1 | 0 | 3 | 172 |

## Prediction conservation, tests, and artifacts

- **88 tests passed** (`pytest -q`), including the original 68 and 20 new cases. Tests cover schema/column consistency, unlabeled exclusion, duplicate window rejection, whole-scenario/source isolation, training-only scaler/weights, disabled early stopping, bounded compute, full prediction coverage, absent training/test classes, explicit single-class fallback, deterministic fixture predictions, independent metric aggregation, baseline mismatch detection and failed-fold behavior.
- Rebuilt the complete feature table, compared its hash and per-scenario support, and reran the original baseline command before and after the shared evaluation-helper refactor. Only Python patch-version metadata differs from the historical standalone JSON.
- Ran the full four-method comparison twice while finalizing provenance metadata. The tables/timings here use the final run. There was no hyperparameter change between runs; exact prediction determinism is explicitly checked on fixtures.
- Independently recomputed **all pooled and per-scenario confusion matrices, accuracy, per-class precision/recall/F1/support, and macro F1** from the saved predictions using scikit-learn rather than the experiment's metric helper.
- Checked **32,080 predictions**, exactly **8,020 unique labeled window identities per method**, with matching true labels and no unlabeled windows. No missing or duplicated prediction rows and no failed fits.
- `compileall`, `pip check`, and `git diff --check` passed. No raw data, large outputs, or model artifacts are committed by this milestone.

Artifacts:

| Path | Purpose |
| --- | --- |
| `results/model_comparison.json` | Approximately 219 KB; parameters/defaults, versions, input/code hashes, fold audits, metrics, timing and LR deltas |
| `results/model_comparison_validation.json` | Approximately 30 KB; independent checks, all weak-phase/scenario confusion counts and feature-collision diagnostics |
| `outputs/model_comparison/predictions.jsonl` | Git-ignored 4,400,840-byte prediction file; scenario, epoch window identifier, true proxy label, predicted label, model |
| `outputs/ml_baseline_reproduced.json` | Git-ignored rerun of original standalone baseline |
| `data/processed/windows_1s_reproduced.jsonl` | Git-ignored byte-identical feature rebuild |

Prediction SHA-256: `66d872eb16584f001692eebbe49f41db2d3e1de315bc6629e28e30d67280be2a`.

## Exact reproduction commands

From the repository root, with the paired AIT-ADS files and `labels.csv` available locally:

```bash
# Install into the repository's existing environment if needed.
.venv/bin/python -m pip install -r requirements.txt

# Only needed if the per-scenario card outputs are absent.
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/raw/ait_ads --output outputs/ait_ads

# Rebuild separately, preserving the original feature table and saved results.
PYTHONPATH=src .venv/bin/python scripts/build_window_features.py \
  --cards-dir outputs/ait_ads --labels data/raw/ait_ads/labels.csv \
  --output data/processed/windows_1s_reproduced.jsonl \
  --summary outputs/window_support_reproduced.json

# Preserve the historical baseline result for reconciliation.
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/train_baseline.py \
  --windows data/processed/windows_1s_reproduced.jsonl \
  --output outputs/ml_baseline_reproduced.json

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/compare_models.py \
  --windows data/processed/windows_1s_reproduced.jsonl \
  --reference results/ml_baseline.json \
  --output results/model_comparison.json \
  --predictions outputs/model_comparison/predictions.jsonl

# If the original window table exists, also verify the rebuild byte-for-byte.
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_model_comparison.py \
  --windows data/processed/windows_1s_reproduced.jsonl \
  --rebuilt-windows data/processed/windows_1s.jsonl \
  --support results/window_support.json \
  --metrics results/model_comparison.json \
  --predictions outputs/model_comparison/predictions.jsonl \
  --output results/model_comparison_validation.json

PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q
.venv/bin/python -m compileall -q src scripts/compare_models.py scripts/validate_model_comparison.py
.venv/bin/python -m pip check
git diff --check
```

On a fresh checkout with no original feature table, omit the validator's `--rebuilt-windows` argument; the rebuilt file's hash is still reconciled against the saved baseline by `compare_models.py`. Existing `train_baseline.py` commands and result shape are preserved. The comparison's `--reference` is optional for clearly labeled fixtures; when supplied, any mismatch exits unsuccessfully after saving diagnostic checks, so investigate it before interpreting tree differences. Predictions are written to `.partial` and renamed only after complete coverage checks. Output locations under `outputs/`, `models/`, and `data/processed/` are already Git-ignored.

## Limitations and next recommendation

These labels identify **when an attack phase was active**, not which alerts were malicious. Unmatched activity stays unlabeled; there are no benign examples or benign false-positive-rate claims. Probabilities were not exported or interpreted as incident risk. Adjacent one-second windows are not independent experimental replications; there are only eight scenario folds, already used for development. No significance, confidence interval, seed robustness, analyst time savings, or confirmed attack-detection improvement is established.

Keep the original Logistic Regression reference. Random Forest's small macro-F1 gain and faster recorded fitting are offset by lower accuracy, weak-class regressions, and scenario dependence. Boosting offers no pooled macro-F1 improvement and completely misses reverse shell. These are fixed-configuration findings, not a ranking of every possible configuration of these model families.

The next evidence-supported experiment is to **pre-specify strictly past-only trailing features** and compare them against these frozen current-second models with the same outer scenario folds. That proposal is motivated by observed identical vectors across phases and widespread weak-class errors; improvement remains a hypothesis. If tuning is added, give the models comparable small budgets with inner scenario-grouped splits entirely inside the training scenarios. Before deployment or claims of maliciousness, obtain stronger attribution labels and genuinely new evaluation scenarios. No predictions are integrated into incident cards by this milestone.
