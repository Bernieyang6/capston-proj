# Changing the model helps modestly; sparse phases remain difficult

Completed October 29, 2026. This is development evidence on eight repeatedly studied AIT-ADS scenarios, not new independent validation.

## Findings

Changing the model improves completed-second phase classification while keeping the original 21 current-second counts and labels fixed. The small MLP reaches pooled macro F1 **0.431223 ± 0.007490**, versus logistic regression's **0.390493**: an absolute gain of **0.040730**. RBF SVM reaches **0.420266**, with a smaller training-versus-held-out gap and inexpensive fitting. Neither resolves cracking, reverse-shell or network-scan ambiguity.

The improvement is not confined to one scenario or the dominant `dirb` phase. MLP and SVM each improve mean scenario F1 in seven of eight scenarios. However, much of MLP's macro gain comes from `service_scans` and `service_stop`; the latter has only eight true seconds. More flexible models still face identical count vectors with different phase labels. Keep MLP and SVM for further controlled investigation, retain the existing references, and do not interpret this result as deployment readiness.

## Comparison on the fixed task

Each prediction classifies the completed, nonempty interval [t,t+1) using only alerts within it. The population contains **8,020 labeled seconds** and **150,005 unknown seconds**; unknowns remain unknown and are excluded from supervised scores. There are no benign labels or future-second targets here. Every source from one scenario stays in the same outer test fold. All learned preprocessing and class weights use only the seven training scenarios; all budgets were fixed before fitting.

| Model | Seeds | Pooled macro F1 mean ± sample SD | Mean scenario macro F1 | Accuracy |
| --- | ---: | ---: | ---: | ---: |
| Logistic regression | 1 | 0.390493 | 0.402110 | 0.779800 |
| Count rule | 1 | 0.160207 | 0.132860 | 0.782170 |
| Random forest | 3 | 0.388639 ± 0.004623 | 0.415066 | 0.746924 |
| Histogram boosting | 3 | 0.390222 ± 0.000000 | 0.415914 | 0.750374 |
| CatBoost | 3 | 0.399678 ± 0.012255 | 0.416554 | 0.806484 |
| LightGBM | 3 | 0.406282 ± 0.008336 | 0.418608 | 0.764464 |
| RBF SVM | 1 | 0.420266 | 0.439393 | 0.793766 |
| MLP | 3 | 0.431223 ± 0.007490 | 0.455248 | 0.783583 |

![Every model and fixed seed](figures/comparison.png)

Means include every declared seed, not the best seed or an ensemble. Seed SD measures algorithmic variability on the same data, not uncertainty on unseen scenarios. The historical convention omits absent true classes from macro F1 while retaining false assignments in the confusion matrix. Accuracy is secondary: the count rule has higher accuracy than logistic regression despite much lower macro F1. `dirb` accounts for 4,973 of the 8,020 labeled seconds.

The [numerical appendix](NUMERICAL_APPENDIX.md) contains all seeds, phase precision/recall/F1/support, per-scenario scores, every model's seed-0 confusion figure, timing details and candidate rationale. [metrics.json](metrics.json) contains integer confusion matrices for every model/seed/fold, not only the plotted seed.

## Where the gains come from—and where they reverse

MLP's phase-F1 changes versus logistic regression are +0.1541 for `service_stop`, +0.1285 for `service_scans`, +0.0603 for `cracking`, and +0.0439 for `network_scans`. Because macro F1 weights the ten supported phases equally, `service_stop` and `service_scans` together contribute about **0.02826** of the **0.04073** overall gain. This is an arithmetic decomposition, not a causal mechanism. MLP loses 0.0339 phase F1 on `dnsteal` and makes virtually no progress on `reverse_shell`.

MLP's largest scenario gains are Wardbeck (+0.1341), Wheeler (+0.0956), and Russellmitchell (+0.0805). Santos regresses by 0.0246; Harrison improves by only 0.0049. SVM improves seven scenarios too, but Fox decreases by 0.0043. Removing each scenario from scoring in turn leaves MLP's pooled advantage positive (+0.0328 to +0.0528), and SVM's positive (+0.0254 to +0.0360). This sensitivity analysis uses existing held-out predictions without retraining; it is not another validation set or model-selection procedure.

![Scenario-level changes](figures/scenario_deltas.png)

LightGBM improves cracking F1 substantially (+0.2465), but loses on `dnsteal` (−0.1455), `network_scans` (−0.0512), `webshell` (−0.0155) and `wpscan` (−0.0534). Its cracking recovery accompanies many false assignments, rather than solving phase separation. CatBoost has the best accuracy and a modest macro improvement, but loses 0.1890 F1 on `privilege_escalation`; its macro advantage disappears when Wilson is removed from scoring (−0.0017). Its training cost is also much higher. The forest remains a useful reference: its seed-0 gain is not maintained in its three-seed pooled mean, although its mean scenario score exceeds logistic regression's.

## Rare-phase counts expose the remaining errors

Counts below are exact for deterministic models and min–max across all three seeds for MLP/LightGBM. False assignments mean other true phases predicted as the named phase, not benign false positives. Complete precision, recall and counts for all models are in [per_phase.csv](per_phase.csv).

| True phase (support) | Logistic TP / false assignments | SVM TP / false assignments | MLP TP / false assignments | LightGBM TP / false assignments |
| --- | ---: | ---: | ---: | ---: |
| cracking (959) | 5 / 2 | 8 / 40 | 21–92 / 35–385 | 210–214 / 476–484 |
| reverse_shell (20) | 2 / 247 | 0 / 17 | 0–1 / 25–64 | 0–1 / 35–52 |
| network_scans (149) | 27 / 423 | 57 / 581 | 50–52 / 529–593 | 9–11 / 328–371 |
| webshell (30) | 13 / 340 | 14 / 225 | 11–13 / 216–227 | 6–11 / 279–298 |
| service_stop (8) | 7 / 36 | 7 / 24 | 6 / 14 | 6 / 14–15 |
| service_scans (154) | 40 / 32 | 46 / 17 | 56–57 / 20–31 | 53–54 / 74–79 |

MLP's improved `service_stop` F1 actually accompanies fewer true positives (six rather than seven) and fewer false assignments. Its cracking counts vary substantially by seed even though pooled macro F1 is less variable. SVM's fewer reverse-shell false assignments come with zero true positives. These tradeoffs matter more than declaring a single overall winner.

## What the evidence can establish

There are **51 exact count vectors with multiple phase labels**, containing **2,746 labeled seconds**. Mixed vectors include 940/959 cracking seconds, 19/20 reverse-shell seconds, 145/149 network-scan seconds and 29/30 webshell seconds. Conflicts also occur within scenarios: 2,461 seconds participate in within-scenario conflicting vectors. One common three-alert vector occurs in 1,452 seconds across nine phases, including 880 `dnsteal` and 474 `cracking` seconds. A deterministic model given that same vector cannot assign different labels within one fitted mapping. These counts establish input ambiguity; they do not prove a cross-scenario F1 ceiling because each outer fold has a different trained model.

All eight models at the predeclared seed 0 are wrong on **1,091** seconds, including 724 cracking seconds and 17 of 20 reverse-shell seconds. Including the weak rule makes this a conservative shared-failure count. The coincidence of low support, conflicting counts and persistent errors is consistent with limited current-second evidence. It cannot distinguish missing detector semantics, phase-time proxy ambiguity, scenario shift and model capacity as causal explanations.

Training versus test gaps are present but not uniformly huge: mean training/held-out-scenario F1 is 0.4789/0.4552 for MLP, 0.4496/0.4394 for SVM, 0.4771/0.4186 for LightGBM, and 0.4140/0.4021 for logistic regression. These are descriptive averages of overlapping training folds, not independent generalization estimates. The fairly low training scores also caution against attributing all errors to overfitting. Fixed capacities and balancing may themselves limit training fit. [vector_novelty.csv](vector_novelty.csv) distinguishes unseen held-out count vectors from vectors with single or conflicting training labels, without adding information to fitting.

## Reproducibly selected corrections, regressions and shared failures

The prefit rule selects the first two seconds in scenario/time order for each model × true phase × paired outcome against logistic regression, at seed 0. All 315 selected records (101 distinct seconds), including failures, are retained in [examples.json](examples.json). Each second is reconstructed from raw records and linked to the source file, 1-based record position and original-payload fingerprint. The source records shown are locators, not claims that two alerts describe a whole dense interval.

For illustration, take the first available MLP example in each outcome category, using the saved phase ordering:

| Outcome | Scenario / epoch second | True phase | Logistic prediction | MLP prediction | Available in phase/outcome stratum |
| --- | --- | --- | --- | --- | ---: |
| Correction | harrison / 1644307001 | cracking | dnsteal | cracking | 87 |
| Regression | harrison / 1644311708 | dnsteal | dnsteal | cracking | 332 |
| Shared failure | fox / 1642509524 | cracking | dnsteal | dnsteal | 867 |

Source locators for these three examples are [Harrison Wazuh](../../data/raw/ait_ads/harrison_wazuh.json), records 569401–569402 (correction) and 572275–572276 (regression), and [Fox Wazuh](../../data/raw/ait_ads/fox_wazuh.json), records 446594–446595 (shared failure). These inspected locators describe low-severity Dovecot authentication-success alerts; their interval labels do not establish that each individual alert is malicious. Full hashes are in the example records.

All three have the same 21-count vector: three alerts with the same source/severity/type counts. The first two use the same held-out Harrison model: assigning that vector to cracking corrects one second and breaks another. The Fox model instead assigns it to `dnsteal`. This establishes a concrete representation conflict and a fold-dependent decision, not the underlying cause of the alerts. These examples are deterministic illustrations, not estimates of prevalence; [paired_seed0.csv](paired_seed0.csv) and [paired_by_scenario.csv](paired_by_scenario.csv) give exhaustive paired counts.

## Costs and reproducibility

Mean eight-fold fitting totals per seed are about 6.46 s for SVM, 48.15 s for MLP, 12.21 s for LightGBM and 246.80 s for CatBoost. Median single-window transform-plus-predict latency is 0.680 ms, 0.565 ms, 0.234 ms and 0.249 ms respectively. These timings use a preloaded model and prebuilt 1×21 array. They exclude interval collection, parsing, features, I/O, loading and incident scoring. The resumed study spans October 28–29 and varying host load, so these are descriptive microbenchmarks rather than synchronized service guarantees.

The input audit reconciles 2,655,821 raw alerts with 2,655,236 retained alerts, reproduces the original window file byte-for-byte, and checks all phase-time labels. All 26 input/card hashes still match on resumption. All four compatible reference models reproduce their historical seed-0 predictions exactly in the isolated environment. The historical frozen dependency check passes in the original environment and intentionally fails in the isolated study environment; no frozen expectations were changed.

The October 28 checkpoint contributed 120 fully audited fits without refitting. Two MLP folds had predictions without complete training/timing audits and were necessarily refitted, with all 4,019 earlier predictions reproduced exactly; the other 22 fits were unfinished. Independent recomputation validates **144,360 predictions across 18 complete runs and 144 folds**. Original checkpoint bytes and all reused run records are preserved. See [recovery.json](recovery.json), [validation.json](validation.json), [REPRODUCE.md](REPRODUCE.md), and the final [completion receipt](completion.json).

## Recommendation and next controlled experiment

Prioritize **MLP and RBF SVM** as candidate families, with logistic regression and random forest retained as references. MLP has the largest mean improvement; SVM offers a smaller gain with low fitting cost and a smaller training/test gap. LightGBM deserves targeted investigation of cracking-versus-`dnsteal` tradeoffs. CatBoost's modest, scenario-sensitive macro gain and high fitting cost make it a lower priority under this fixed configuration. These are recommendations for investigation, not claims about each family's best achievable performance.

Follow the staged plan: next examine **one fixed model across completed window durations**, keeping the feature definitions, whole-scenario splits and accounting rules explicit. The repository already contains a controlled-duration study; inspect and reuse that evidence and implementation before scheduling new fits, and run only a missing comparison. Changing duration changes the target population and label-containment eligibility, so report those differences rather than treating F1 changes as a pure architecture gain. After that, compare fixed one-second targets with and without preceding context using the same model; only then compare aggregate context with genuinely ordered sequences. No later-stage fit was started here.

The [literature note](LITERATURE.md) links primary papers and official implementations. AIT-ADS and SAGE motivate alert correlation and sequence reasoning, but their attack-graph objectives are not this supervised current-phase task. Raw-flow detection, next-event forecasting and analyst prioritization are also different tasks; no external-paper F1 is compared directly. Detector identity, richer text and entity features remain a separate representation experiment.

## Verification limits

All metrics and selected raw-source vectors were checked programmatically. The comparison, phase-change, scenario-change and MLP confusion figures were visually inspected. The supplementary interactive report compiled and its loopback server returned HTTP 200, but no browser tool or local browser was available to test rendered interactions or narrow layouts. This limitation does not affect the independently recomputed prediction metrics. The new study/recovery suite passes 22 tests; the earlier original-environment run recorded 208 passing existing tests, whose tracked source files remain unchanged.
