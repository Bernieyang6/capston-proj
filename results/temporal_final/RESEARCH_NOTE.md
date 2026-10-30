# Does preceding temporal context help?

Final experimental comparison for milestone 2, October 29, 2026. **Development evidence on eight repeatedly studied scenarios, not independent validation.**

**Yes, but the benefit depends on the model and horizon.** For the primary MLP, 10 seconds slightly reduces pooled macro F1 (−0.004860); 30 and 60 seconds improve it by +0.016025 and +0.018795. The 60-second gain does not carry through to mean scenario F1, which falls from 0.455248 to 0.448927. The secondary SVM has the clearest broad improvement at 10 seconds: pooled macro F1 rises from 0.420266 to 0.462264 (+0.041998), and all eight scenario scores improve.

Longer history is not uniformly better. SVM declines after 10 seconds; MLP’s small further pooled gain at 60 seconds accompanies substantial phase/scenario regressions. These results support the value of some preceding aggregate evidence under this protocol, not a universally optimal horizon or a deployment decision.

## Fixed-target results

| Model | History (s) | Pooled macro F1 (mean ± seed SD) | Δ vs own current-only | Mean scenario F1 |
| --- | --- | --- | --- | --- |
| MLP | 0 | 0.431223 ± 0.007490 | +0.000000 | 0.455248 |
| MLP | 10 | 0.426363 ± 0.007369 | -0.004860 | 0.453779 |
| MLP | 30 | 0.447248 ± 0.016775 | +0.016025 | 0.470207 |
| MLP | 60 | 0.450018 ± 0.011701 | +0.018795 | 0.448927 |
| RBF SVM | 0 | 0.420266 | +0.000000 | 0.439393 |
| RBF SVM | 10 | 0.462264 | +0.041998 | 0.489291 |
| RBF SVM | 30 | 0.452391 | +0.032125 | 0.463710 |
| RBF SVM | 60 | 0.454313 | +0.034047 | 0.462684 |

Every condition scores the same **8,020 labeled one-second targets**. All **150,005 unlabeled windows remain unknown** and enter only historical feature construction. Prediction occurs at `t+1` for `[t,t+1)`, with prior evidence from `[t-H,t)`. This is current-phase classification, not future forecasting. Current input has 21 count features; context input has 42.

MLP averages all three declared seeds; SVM has its declared deterministic run. Seed SD describes algorithmic variation on this fixed data, not uncertainty about new scenarios. Macro F1 excludes absent true classes but retains their false assignments in the confusion matrices.

![Macro F1 versus history](figures/01_macro_f1.png)

## Scenario breadth and paired errors

| Model | History | Scenarios improving (seed mean) | Corrections | Regressions | Δ pooled F1 excluding each scenario × seed |
| --- | --- | --- | --- | --- | --- |
| MLP | 10 | 3/8 | 260–291 | 199–426 | -0.0198 to +0.0239 |
| MLP | 30 | 6/8 | 362–497 | 264–564 | -0.0247 to +0.0726 |
| MLP | 60 | 6/8 | 352–511 | 350–553 | -0.0190 to +0.0512 |
| RBF SVM | 10 | 8/8 | 248 | 200 | +0.0364 to +0.0608 |
| RBF SVM | 30 | 5/8 | 378 | 358 | +0.0182 to +0.0539 |
| RBF SVM | 60 | 4/8 | 366 | 355 | +0.0155 to +0.0505 |

Correction/regression ranges span the three MLP seeds; deterministic SVM counts are exact. Exclusion sensitivity removes one scenario from scoring existing held-out predictions, without retraining. It is a robustness description, not another experiment or independent validation set.

SVM’s 10-second pooled advantage stays positive when each scenario is excluded (+0.0364 to +0.0608), so its gain is not concentrated in a single scenario. MLP at 30 seconds improves six scenario means, but Harrison drops 0.0421 and Wheeler 0.0949; its pooled gains by seed are +0.044019, +0.001594 and +0.002462. At 60 seconds, Wheeler drops 0.2141 and Shaw 0.0850. Some MLP seed/scenario-exclusion combinations reverse the pooled advantage. All seeds remain in the reported means.

![Scenario changes](figures/03_scenario_deltas.png)

## Phase tradeoffs

The appendix gives exact per-seed precision, recall, F1, true positives, false assignments and support. False assignments mean one attack-time phase assigned to another; the dataset does not supply verified benign labels.

At SVM 10s, `network_scans` improves from 57 to 65 true positives while false assignments fall from 581 to 315 (support 149). `reverse_shell` rises from 0 to 8 true positives out of 20, but false assignments rise from 17 to 80. `cracking` rises from 8 to 25 true positives out of 959, accompanied by 40 → 212 false assignments. `service_stop` F1 rises despite true positives falling 7 → 6, because false assignments fall 24 → 16 (support only eight). `webshell` regresses: true positives fall 14 → 9 out of 30.

At 60s, `webshell` improves strongly for both models, mostly alongside much fewer false assignments: MLP falls from 216–227 to 11–18 false assignments, with 12–19 true positives; SVM falls from 225 to 15 false assignments, with 14 → 15 true positives. However, `network_scans`, `wpscan` and `service_stop` deteriorate for both. The webshell F1 increase alone exceeds each model’s total ten-phase macro gain at 60s; averaged over the other nine phases, the F1 change is negative. That is an arithmetic attribution, not a causal explanation.

MLP’s `reverse_shell` recovery remains costly: at 30s it finds 6–7 of 20 targets but makes 242–337 false assignments, compared with 0–1 true positives and 25–64 false assignments at H=0. MLP cracking at 60s reaches only 69–117 of 959 targets, with 259–306 false assignments. Temporal context therefore does not resolve the weak-phase ambiguity.

![Phase changes and support](figures/02_phase_deltas.png)

## Phase beginnings and representation conflicts

| Elapsed at prediction | Targets | Class composition |
| --- | --- | --- |
| first_10s | 190 | dirb 76, wpscan 35, service_scans 21, privilege_escalation 18, cracking 10, service_stop 8, network_scans 7, webshell 7, reverse_shell 5, dnsteal 3 |
| over_10_through_30s | 341 | wpscan 114, dirb 96, service_scans 46, privilege_escalation 33, cracking 17, webshell 16, reverse_shell 11, network_scans 5, dnsteal 3 |
| over_30_through_60s | 218 | dirb 120, wpscan 37, cracking 13, network_scans 12, dnsteal 9, privilege_escalation 9, service_scans 9, webshell 5, reverse_shell 4 |
| over_60s | 7271 | dirb 4681, dnsteal 1465, cracking 919, network_scans 125, service_scans 78, webshell 2, wpscan 1 |

Elapsed time is `(t+1) − phase_start`. These strata describe the saved predictions only; phase boundaries never enter the predictive features or reset history. Their supports and class mix differ sharply, so early-versus-late scores cannot identify a causal effect of phase age.

In the first 10 seconds (190 targets), SVM 10s improves macro F1 by 0.0475; SVM 30s and 60s change it by −0.0240 and −0.0012. MLP 30s/60s change this early score by −0.0039/−0.0043, while both improve the 10–30s stratum. Beyond 60 seconds (7,271 targets), both 60-second models regress (MLP −0.0070; SVM −0.0127). All eight service-stop targets are in the first-10s stratum, whereas cracking and dnsteal are predominantly later. Do not average these subset macro scores to reconstruct pooled F1.

| History (s) | Unique vectors | Mixed-label vectors | Targets in mixed vectors | Within-scenario conflicting targets |
| --- | --- | --- | --- | --- |
| 0 | 3055 | 51 | 2746 | 2461 |
| 10 | 5860 | 114 | 2217 | 1793 |
| 30 | 6285 | 166 | 1768 | 997 |
| 60 | 6707 | 164 | 1320 | 619 |

Targets participating in exact-vector label conflicts fall from 2,746 to 2,217, 1,768 and 1,320 as history grows. The number of distinct mixed vectors actually increases as current-only groups split into more historical vectors. This does not establish causality or a generalization ceiling: each held-out scenario has a different fitted model, and nearly unique historical vectors may still generalize poorly.

## Representative outcomes and costs

Examples were selected before inspection: seed 0, first two identities in scenario/time order for each model × horizon × true phase × correction/regression/shared-failure stratum. [examples.json](examples.json) retains all selected records, stratum totals, current/history vectors and source locators. They illustrate outcomes rather than estimating prevalence; [paired.csv](paired.csv) provides exhaustive counts.

| Model | History | Eight-fold fit seconds per seed (mean) | Held-out batch prediction seconds per seed (mean) |
| --- | --- | --- | --- |
| MLP | 0 | 48.147 | 0.0155 |
| MLP | 10 | 52.489 | 0.0188 |
| MLP | 30 | 51.940 | 0.0182 |
| MLP | 60 | 52.878 | 0.0180 |
| RBF SVM | 0 | 6.465 | 1.3393 |
| RBF SVM | 10 | 8.289 | 1.8104 |
| RBF SVM | 30 | 7.233 | 1.8322 |
| RBF SVM | 60 | 6.758 | 1.7998 |

Single-window transform/predict measurements and every fold are in [timing.csv](timing.csv); their exact scope is in [REPRODUCE.md](REPRODUCE.md). H=0 timings are reused historical measurements. Shared-host timing changes do not establish operational throughput. History uses already available evidence and does not change the one-second target closing time; computing that history still has a cost.

## Validation and limits

All **128,320 saved predictions**, 16 complete runs, 96 new folds and 32 reused reference folds pass independent metric/coverage checks. Every one of the **24,060 labeled historical vectors** was independently reconstructed using direct elapsed-second lookups. All training scalers, class weights, budgets and input/configuration/implementation/environment hashes were checked. The historical frozen verifier still passes in its original environment and rejects the study environment as expected; neither verifier nor expectations were weakened.

The original exports and canonical-window audit match by hash. Missing seconds contribute zero only under the documented complete-export assumption; neither that assumption nor an absent alert proves sensor uptime or benignness. There are 24/36/50 observed windows with incomplete beginning-of-scenario history at H=10/30/60, but **zero labeled targets** have this limitation relative to the earliest observed second. Exactly 8/18/36 labeled targets receive some unlabeled historical evidence. All 150,005 unknown windows were eligible history inputs. Coverage details are in [input_audit.json](input_audit.json) and [validation.json](validation.json).

The principal limits remain reused scenarios, phase-time proxy labels, no verified benign population, very small rare-phase support, dependent neighboring seconds, fixed model capacity/budgets, and aggregate rather than ordered sequence inputs. No model is deployed, no incident-card score is changed, and no additional experiments follow this comparison.

See [REPRODUCE.md](REPRODUCE.md), [CLEANUP.md](CLEANUP.md), [NUMERICAL_APPENDIX.md](NUMERICAL_APPENDIX.md) and [MILESTONE_HANDOFF.md](MILESTONE_HANDOFF.md).
