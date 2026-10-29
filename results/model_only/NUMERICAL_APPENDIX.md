# Model-only comparison: complete numerical appendix

Completed October 29, 2026. **Development evidence on eight reused scenarios.** Main interpretation: [research note](RESEARCH_NOTE.md). All 18 complete model/seed runs are included; no best-seed selection.

## Comparison

Three fixed seeds (0/1/2) for forests, histogram boosting, CatBoost, LightGBM and MLP; one run for deterministic LR, rule and SVM. Means are across complete seeded evaluations, not an ensemble. SD is sample SD across seeds, not a confidence interval or independent-dataset uncertainty.

| Model | Seeds | Pooled macro F1 mean ± SD | Seed range | Mean scenario F1 | Accuracy | Mean training F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic regression | 1 | 0.390493 (one run) | 0.390493–0.390493 | 0.402110 | 0.779800 | 0.414034 |
| Count rule | 1 | 0.160207 (one run) | 0.160207–0.160207 | 0.132860 | 0.782170 | 0.160101 |
| Random forest | 3 | 0.388639 ± 0.004623 | 0.385427–0.393938 | 0.415066 | 0.746924 | 0.463451 |
| Histogram boosting | 3 | 0.390222 ± 0.000000 | 0.390222–0.390222 | 0.415914 | 0.750374 | 0.472765 |
| CatBoost | 3 | 0.399678 ± 0.012255 | 0.392201–0.413821 | 0.416554 | 0.806484 | 0.450322 |
| LightGBM | 3 | 0.406282 ± 0.008336 | 0.396663–0.411404 | 0.418608 | 0.764464 | 0.477072 |
| RBF SVM | 1 | 0.420266 (one run) | 0.420266–0.420266 | 0.439393 | 0.793766 | 0.449619 |
| MLP | 3 | 0.431223 ± 0.007490 | 0.422581–0.435832 | 0.455248 | 0.783583 | 0.478855 |


![Model means and all seeds](figures/comparison.png)

Training F1 is the unweighted mean of eight in-sample fold scores, comparable to mean held-out scenario F1 but not an independent validation score. Training folds overlap.

## Every seed

| Model | Seed | Pooled F1 | Mean scenario F1 | Accuracy | Training mean F1 |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0 | 0.390493 | 0.402110 | 0.779800 | 0.414034 |
| Count rule | 0 | 0.160207 | 0.132860 | 0.782170 | 0.160101 |
| Random forest | 0 | 0.393938 | 0.417719 | 0.748878 | 0.464720 |
| Random forest | 1 | 0.385427 | 0.412757 | 0.745262 | 0.460289 |
| Random forest | 2 | 0.386552 | 0.414724 | 0.746633 | 0.465343 |
| Histogram boosting | 0 | 0.390222 | 0.415914 | 0.750374 | 0.472765 |
| Histogram boosting | 1 | 0.390222 | 0.415914 | 0.750374 | 0.472765 |
| Histogram boosting | 2 | 0.390222 | 0.415914 | 0.750374 | 0.472765 |
| CatBoost | 0 | 0.392201 | 0.411878 | 0.804988 | 0.448301 |
| CatBoost | 1 | 0.393012 | 0.413560 | 0.805237 | 0.451803 |
| CatBoost | 2 | 0.413821 | 0.424226 | 0.809227 | 0.450862 |
| LightGBM | 0 | 0.396663 | 0.417497 | 0.761845 | 0.474575 |
| LightGBM | 1 | 0.410779 | 0.417626 | 0.767332 | 0.479395 |
| LightGBM | 2 | 0.411404 | 0.420701 | 0.764214 | 0.477247 |
| RBF SVM | 0 | 0.420266 | 0.439393 | 0.793766 | 0.449619 |
| MLP | 0 | 0.422581 | 0.448166 | 0.762469 | 0.474510 |
| MLP | 1 | 0.435256 | 0.457958 | 0.793890 | 0.481878 |
| MLP | 2 | 0.435832 | 0.459620 | 0.794389 | 0.480177 |


## Per-scenario macro F1

Cells are means across seeds. Supports are unique labeled seconds, not multiplied by seed count. Absent true phases are omitted from that scenario’s macro average; Wheeler has no cracking test support.

| Scenario | n | Logistic regression | Count rule | Random forest | Histogram boosting | CatBoost | LightGBM | RBF SVM | MLP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| fox | 1433 | 0.432984 | 0.164023 | 0.450821 | 0.449706 | 0.417696 | 0.458856 | 0.428652 | 0.463928 |
| harrison | 2586 | 0.332519 | 0.160281 | 0.283168 | 0.278359 | 0.337837 | 0.286908 | 0.353485 | 0.337397 |
| russellmitchell | 210 | 0.450011 | 0.126433 | 0.524839 | 0.540775 | 0.471450 | 0.529496 | 0.497857 | 0.530497 |
| santos | 379 | 0.428519 | 0.092185 | 0.317442 | 0.321723 | 0.423781 | 0.348672 | 0.443416 | 0.403954 |
| shaw | 180 | 0.324051 | 0.092191 | 0.365509 | 0.366525 | 0.324274 | 0.368220 | 0.352244 | 0.376822 |
| wardbeck | 189 | 0.357339 | 0.067645 | 0.448722 | 0.446777 | 0.377875 | 0.435262 | 0.439458 | 0.491394 |
| wheeler | 1128 | 0.534094 | 0.192919 | 0.559513 | 0.556832 | 0.538533 | 0.555966 | 0.577259 | 0.629690 |
| wilson | 1915 | 0.357359 | 0.167201 | 0.370516 | 0.366613 | 0.440990 | 0.365484 | 0.422776 | 0.408299 |


![Scenario differences](figures/scenario_deltas.png)

## Per-phase results

P/R/F1 are arithmetic seed means. TP and false-assignment cells show the seed mean followed by the min–max count. A false assignment is any prediction into that phase whose true phase differs; it is **not** a benign false-positive rate. Exact integer counts for every seed are in [per_phase.csv](per_phase.csv).

### cracking — true support 959

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.714286 | 0.005214 | 0.010352 | 5.0 [5–5] | 2.0 [2–2] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.181104 | 0.088634 | 0.119018 | 85.0 [84–86] | 384.3 [382–386] |
| Histogram boosting | 0.175476 | 0.086548 | 0.115922 | 83.0 [83–83] | 390.0 [390–390] |
| CatBoost | 0.452910 | 0.014251 | 0.027621 | 13.7 [12–17] | 16.3 [15–18] |
| LightGBM | 0.306505 | 0.221064 | 0.256862 | 212.0 [210–214] | 479.7 [476–484] |
| RBF SVM | 0.166667 | 0.008342 | 0.015889 | 8.0 [8–8] | 40.0 [40–40] |
| MLP | 0.287540 | 0.046924 | 0.070700 | 45.0 [21–92] | 157.7 [35–385] |


### dirb — true support 4973

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 1.000000 | 0.996582 | 0.998288 | 4956.0 [4956–4956] | 0.0 [0–0] |
| Count rule | 0.900362 | 0.999397 | 0.947298 | 4970.0 [4970–4970] | 550.0 [550–550] |
| Random forest | 0.999799 | 0.998056 | 0.998927 | 4963.3 [4963–4964] | 1.0 [1–1] |
| Histogram boosting | 1.000000 | 0.998391 | 0.999195 | 4965.0 [4965–4965] | 0.0 [0–0] |
| CatBoost | 1.000000 | 0.996582 | 0.998288 | 4956.0 [4956–4956] | 0.0 [0–0] |
| LightGBM | 1.000000 | 0.998391 | 0.999195 | 4965.0 [4965–4965] | 0.0 [0–0] |
| RBF SVM | 0.999798 | 0.995777 | 0.997784 | 4952.0 [4952–4952] | 1.0 [1–1] |
| MLP | 0.998994 | 0.998391 | 0.998693 | 4965.0 [4964–4966] | 5.0 [1–8] |


### dnsteal — true support 1480

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.604931 | 0.679730 | 0.640153 | 1006.0 [1006–1006] | 657.0 [657–657] |
| Count rule | 0.521200 | 0.880405 | 0.654774 | 1303.0 [1303–1303] | 1197.0 [1197–1197] |
| Random forest | 0.538527 | 0.443468 | 0.486374 | 656.3 [641–672] | 562.3 [556–566] |
| Histogram boosting | 0.539787 | 0.444595 | 0.487588 | 658.0 [658–658] | 561.0 [561–561] |
| CatBoost | 0.600696 | 0.816216 | 0.692065 | 1208.0 [1205–1211] | 803.0 [801–806] |
| LightGBM | 0.540203 | 0.456306 | 0.494669 | 675.3 [654–698] | 574.7 [564–584] |
| RBF SVM | 0.597253 | 0.734459 | 0.658788 | 1087.0 [1087–1087] | 733.0 [733–733] |
| MLP | 0.579124 | 0.641892 | 0.606279 | 950.0 [732–1060] | 682.7 [601–730] |


### network_scans — true support 149

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.060000 | 0.181208 | 0.090150 | 27.0 [27–27] | 423.0 [423–423] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.029475 | 0.078300 | 0.042827 | 11.7 [11–12] | 384.0 [377–388] |
| Histogram boosting | 0.073630 | 0.288591 | 0.117326 | 43.0 [43–43] | 541.0 [541–541] |
| CatBoost | 0.072241 | 0.199105 | 0.104727 | 29.7 [19–51] | 357.3 [291–473] |
| LightGBM | 0.027482 | 0.067114 | 0.038972 | 10.0 [9–11] | 354.7 [328–371] |
| RBF SVM | 0.089342 | 0.382550 | 0.144854 | 57.0 [57–57] | 581.0 [581–581] |
| MLP | 0.083391 | 0.342282 | 0.134068 | 51.0 [50–52] | 561.3 [529–593] |


### privilege_escalation — true support 60

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.622222 | 0.466667 | 0.533333 | 28.0 [28–28] | 17.0 [17–17] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.419178 | 0.466667 | 0.440798 | 28.0 [28–28] | 39.3 [34–48] |
| Histogram boosting | 0.437500 | 0.466667 | 0.451613 | 28.0 [28–28] | 36.0 [36–36] |
| CatBoost | 0.272908 | 0.466667 | 0.344326 | 28.0 [27–29] | 74.7 [72–79] |
| LightGBM | 0.646014 | 0.466667 | 0.534678 | 28.0 [28–28] | 18.0 [9–35] |
| RBF SVM | 0.674419 | 0.483333 | 0.563107 | 29.0 [29–29] | 14.0 [14–14] |
| MLP | 0.636491 | 0.472222 | 0.537684 | 28.3 [28–29] | 17.7 [11–30] |


### reverse_shell — true support 20

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.008032 | 0.100000 | 0.014870 | 2.0 [2–2] | 247.0 [247–247] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.014473 | 0.033333 | 0.020142 | 0.7 [0–1] | 46.0 [41–50] |
| Histogram boosting | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 36.0 [36–36] |
| CatBoost | 0.065741 | 0.050000 | 0.054918 | 1.0 [1–1] | 16.3 [9–23] |
| LightGBM | 0.014041 | 0.033333 | 0.019714 | 0.7 [0–1] | 43.0 [35–52] |
| RBF SVM | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 17.0 [17–17] |
| MLP | 0.012821 | 0.016667 | 0.014493 | 0.3 [0–1] | 48.7 [25–64] |


### service_scans — true support 154

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.555556 | 0.259740 | 0.353982 | 40.0 [40–40] | 32.0 [32–32] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.464696 | 0.357143 | 0.402470 | 55.0 [55–55] | 65.0 [46–76] |
| Histogram boosting | 0.406250 | 0.337662 | 0.368794 | 52.0 [52–52] | 76.0 [76–76] |
| CatBoost | 0.727157 | 0.294372 | 0.418993 | 45.3 [44–48] | 17.0 [16–18] |
| LightGBM | 0.408284 | 0.346320 | 0.374720 | 53.3 [53–54] | 77.3 [74–79] |
| RBF SVM | 0.730159 | 0.298701 | 0.423963 | 46.0 [46–46] | 17.0 [17–17] |
| MLP | 0.702029 | 0.367965 | 0.482434 | 56.7 [56–57] | 24.3 [20–31] |


### service_stop — true support 8

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.162791 | 0.875000 | 0.274510 | 7.0 [7–7] | 36.0 [36–36] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.260870 | 0.750000 | 0.387097 | 6.0 [6–6] | 17.0 [17–17] |
| Histogram boosting | 0.300000 | 0.750000 | 0.428571 | 6.0 [6–6] | 14.0 [14–14] |
| CatBoost | 0.216813 | 0.875000 | 0.347436 | 7.0 [7–7] | 25.3 [24–27] |
| LightGBM | 0.295238 | 0.750000 | 0.423645 | 6.0 [6–6] | 14.3 [14–15] |
| RBF SVM | 0.225806 | 0.875000 | 0.358974 | 7.0 [7–7] | 24.0 [24–24] |
| MLP | 0.300000 | 0.750000 | 0.428571 | 6.0 [6–6] | 14.0 [14–14] |


### webshell — true support 30

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.036827 | 0.433333 | 0.067885 | 13.0 [13–13] | 340.0 [340–340] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.021077 | 0.377778 | 0.039926 | 11.3 [10–12] | 526.0 [520–531] |
| Histogram boosting | 0.034056 | 0.366667 | 0.062323 | 11.0 [11–11] | 312.0 [312–312] |
| CatBoost | 0.058647 | 0.377778 | 0.097831 | 11.3 [10–13] | 228.0 [92–296] |
| LightGBM | 0.028818 | 0.288889 | 0.052403 | 8.7 [6–11] | 290.0 [279–298] |
| RBF SVM | 0.058577 | 0.466667 | 0.104089 | 14.0 [14–14] | 225.0 [225–225] |
| MLP | 0.051015 | 0.400000 | 0.090484 | 12.0 [11–13] | 223.0 [216–227] |


### wpscan — true support 187

| Model | Precision | Recall | F1 | TP mean [range] | False assignments mean [range] |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.934066 | 0.909091 | 0.921409 | 170.0 [170–170] | 12.0 [12–12] |
| Count rule | 0.000000 | 0.000000 | 0.000000 | 0.0 [0–0] | 0.0 [0–0] |
| Random forest | 0.973740 | 0.925134 | 0.948813 | 173.0 [173–173] | 4.7 [4–5] |
| Histogram boosting | 0.826923 | 0.919786 | 0.870886 | 172.0 [172–172] | 36.0 [36–36] |
| CatBoost | 0.923096 | 0.898396 | 0.910573 | 168.0 [168–168] | 14.0 [13–15] |
| LightGBM | 0.821673 | 0.919786 | 0.867961 | 172.0 [172–172] | 37.3 [36–38] |
| RBF SVM | 0.988095 | 0.887701 | 0.935211 | 166.0 [166–166] | 2.0 [2–2] |
| MLP | 0.992225 | 0.909091 | 0.948828 | 170.0 [168–171] | 1.3 [0–2] |


![Phase F1 changes](figures/phase_deltas.png)

## Timings

Local timings on the recorded host/platform; one compute thread, sequential folds and models. The resumed study combines October 28 reference/candidate fits with October 29 MLP fits; host load may differ, so timings are descriptive rather than a synchronized benchmark. Fit includes construction, preprocessing and weights. Batch prediction includes preprocessing and prediction, excludes data loading, scoring and serialization. Eight-fold totals below are **means per seed**, not totals over all seeds. Latencies combine all recorded fold/seed measurements; 32 evenly spaced held-out windows per fold, three calls per window after warmup. Inputs and models are already in memory. No parsing, feature building, model loading, network serving or one-second collection wait is included. These are local microbenchmarks, not end-to-end service guarantees.

| Model | Fit total s / seed | Batch total s / seed | Single window median ms | p95 ms |
| --- | --- | --- | --- | --- |
| Logistic regression | 9.011 | 0.010125 | 0.3787 | 0.4195 |
| Count rule | 0.043 | 0.002315 | 0.0017 | 0.0018 |
| Random forest | 6.080 | 0.208369 | 13.6837 | 13.8881 |
| Histogram boosting | 18.791 | 0.476470 | 9.8197 | 9.9997 |
| CatBoost | 246.803 | 0.024092 | 0.2492 | 0.2689 |
| LightGBM | 12.206 | 1.078760 | 0.2336 | 0.2580 |
| RBF SVM | 6.465 | 1.339347 | 0.6799 | 0.7116 |
| MLP | 48.147 | 0.015475 | 0.5652 | 0.5812 |


## Confusion matrices

Rows are true phases, columns predicted phases. These figures show the predeclared seed 0 for every model, not a selected seed. Integer matrices and full per-phase/per-scenario metrics for **every** seed are in [metrics.json](metrics.json).

### Logistic regression

![Logistic regression confusion matrix](figures/confusion_logistic_regression.png)

### Count rule

![Count rule confusion matrix](figures/confusion_alert_count_rule.png)

### Random forest

![Random forest confusion matrix](figures/confusion_random_forest.png)

### Histogram boosting

![Histogram boosting confusion matrix](figures/confusion_hist_gradient_boosting.png)

### CatBoost

![CatBoost confusion matrix](figures/confusion_catboost.png)

### LightGBM

![LightGBM confusion matrix](figures/confusion_lightgbm.png)

### RBF SVM

![RBF SVM confusion matrix](figures/confusion_rbf_svm.png)

### MLP

![MLP confusion matrix](figures/confusion_mlp.png)

## Candidate capabilities and fixed budgets

| Model | Capability |
| --- | --- |
| Logistic regression | Historical linear boundary on log-scaled counts. |
| Count rule | Historical training-majority branches at alert count 10; no balancing. |
| Random forest | Bagged nonlinear trees and count interactions; retain historical capacity. |
| Histogram boosting | Historical sequential residual fitting with histogram splits. |
| CatBoost | Regularized symmetric trees with ordered boosting; numeric counts only, no categorical encoding or temporal sequence. |
| LightGBM | Leaf-wise histogram boosting with bounded leaves and stochastic row/column sampling; standard GBDT, not GOSS. |
| RBF SVM | Smooth nonlinear kernel boundaries with balanced training penalties; no probability calibration. |
| MLP | Small two-hidden-layer feed-forward network learns nonlinear count interactions; fixed epochs, no validation selection. |


Full parameters, seeds, preprocessing, weights, environment and input/code hashes were saved before fitting in [protocol.json](protocol.json). Trees use raw counts. LR/SVM/MLP use log1p and training-fold StandardScaler. All learned models use training-only n/(k·class count) balancing. MLP performs exactly 150 partial_fit epochs on a (64,32) ReLU network with Adam; no early stopping. No model receives outer held-out labels at fitting time.

## Deterministic examples

The complete [examples.json](examples.json) lists the first two identities in scenario/time order for each model × true phase × correction, regression or shared failure against LR, all at seed 0. Empty strata are not filled with alternatives. [paired_seed0.csv](paired_seed0.csv) reports available counts, so selected examples are not estimates of prevalence. Every selected second is rebuilt from raw records, with source file, 1-based record number and original-payload hash; the first two retained source records are linked as locators, not claimed to represent every alert in a dense window.

## Validation and scope

Independent recomputation checked 144,360 predictions across 18 runs, all eight folds, every confusion matrix, P/R/F1/support, accuracy, scenario mean, identities, training-only scaling/weights and fixed epochs. [Validation details](validation.json).

Exact-vector collisions: 51 mixed-label vectors contain 2,746 labeled seconds. 2,461 seconds participate in conflicting vectors within their own scenario. These are representation ambiguities, not a proof of an out-of-scenario accuracy ceiling.

The original raw/card hashes match the prior full raw/canonical reconciliation; the current 21-count table was rebuilt byte-for-byte, and all current labels and class supports were checked again. Unknown seconds are excluded from supervised scores and remain unknown. Labels are phase-time proxies, not individual-alert maliciousness. No unseen independent scenario is available in this study.
