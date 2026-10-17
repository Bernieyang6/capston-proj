# Frozen candidate validation and weak-phase diagnosis

Measured October 17, 2026. **Independent validation was unavailable.** No verified compatible unused scenario was found locally or in the official resources reviewed. All measured scores below are diagnostics of saved, scenario-held-out predictions on the original eight **development** scenarios; candidate selection already used these scenarios. No full-data models were refitted, tuned or searched in this milestone; small fixture fits only test training safeguards.

Both forests remain provisional. +10s has higher overall accuracy and fewer network-scan failures; +30s recognizes more cracking and reverse-shell windows and has higher pooled macro F1. Neither dominates the weak phases or scenarios. These attack-time proxy labels do not establish confirmed malicious-alert detection, benign false-positive rates, calibrated incident risk or analyst time savings.

## Freeze and data availability

[frozen_candidates_v1.json](frozen_candidates_v1.json) was saved before new-data discovery and author-resource review. It records exact estimator defaults, ordered features, preprocessing, balancing, seed, dependency versions, exact phase mapping, development identities, all 16 raw source hashes, window/feature/prediction hashes, prior result hashes and feature/model implementation hashes. Its SHA-256 is `2758624078d92e8024ae09cd85fa3633dc764b004a20731a9c1a1306c85ac502`. The freeze command verifies an existing file instead of overwriting it.

The local review inventoried **60 files** under `data/` and `outputs/`, plus README/results documentation. The 16 raw exports are the original eight paired Wazuh/AMiner scenarios. Rebuilt window tables, source-only smoke files, v2/v3 cards and synthetic fixtures are not new scenarios. Scenario and raw-file hash overlap checks reject those exports. No new candidate reached record-level admission: a claim of zero record overlap would be unsupported.

| Official resource reviewed | Finding |
| --- | --- |
| [AIT Alert Data Set](https://zenodo.org/records/8263181) | Eight scenarios, the same development identities; Wazuh/Suricata and AMiner JSON exports and interval labels. Not new evaluation data. |
| [Author generation/analysis repository](https://github.com/ait-aecid/alert-data-set) | Produces AIT-ADS from AIT-LDSv2. CSV and filtered exports reuse those runs. Filtering to attack times is unsuitable for complete temporal history. Event labels differ from time labels. |
| [AIT-LDS v2.0](https://zenodo.org/records/5789064) | Original eight testbed logs; underlying runs of development alerts, not unused scenarios. |
| [AIT-LDS v2.1 (2026-04-09)](https://zenodo.org/records/19483937) | Same eight named runs and simulation times. Adds no-pcaps archives; full archive MD5s match v2.0. New release/archive packaging does not make new scenarios. |
| [AIT-LDS v1.1](https://zenodo.org/records/4264796) | Four other webserver testbeds, but raw logs and different log-line label conventions, not verified compatible complete Wazuh/AMiner alert exports. No exact frozen feature/phase mapping established. Archives 3.3/3.4 GB; not downloaded. |

The web observations are dated October 17, 2026; rerunning the inventory command does not refresh them. No archives were downloaded, credentials used, or costs incurred. This is a bounded search, not proof that no suitable dataset exists anywhere. The review found no compatible independent export ready for evaluation. The v1.1 logs would require a separately approved data-preparation/provenance project; sharing an attack name does not establish equivalent detectors, features or labels.

The reusable overlap checker tests scenario/origin IDs, file hashes, exact original record hashes outside scenario wrappers, and overlapping intervals within the same provenance stream. Native alert IDs alone and equal count vectors are not overlap evidence. Missing provenance checks remain explicitly `not_checked`; a clean fingerprint check alone cannot admit a dataset or detect arbitrary edits/time shifts. Admission also requires detector/schema compatibility, an exact label mapping and complete alert-export provenance. [frozen_data_availability.json](frozen_data_availability.json) stores the inventory and decision.

## Frozen protocol

| Candidate | Features | Configuration |
| --- | --- | --- |
| LR current | 21 current-second counts | log1p; training-only StandardScaler; C=1; lbfgs; max_iter=5000; balanced class_weight; seed 0 |
| Forest +10s | 21 current + the same 21 preceding-10s sums | 200 trees; max_depth=12; min_samples_leaf=2; max_features=sqrt; balanced class_weight; n_jobs=1; seed 0 |
| Forest +30s | 21 current + the same 21 preceding-30s sums | Same forest parameters; raw count inputs, no scaling |

The manifest stores every parameter, including defaults. Training balancing is `n/(k*class_count)`, calculated on training scenarios only. Dependencies: python 3.12.15, numpy 2.5.3, scipy 1.18.1, scikit_learn 1.9.1, threadpoolctl 3.7.0. Model execution retains one thread. No new feature, horizon, threshold or tuning was introduced.

Prediction uses the completed current second `[t,t+1)`. History is `[t-H,t)` in the same scenario, includes `t-H`, excludes `t`, and uses **all** observed retained-alert windows, including unlabeled ones. Missing seconds contribute zero only under the documented complete-export assumption; this cannot prove sensor uptime. Scenario beginnings use available history without rescaling or cross-scenario borrowing. Phase boundaries do not reset or filter history.

Current feature order (historical sums repeat this order):

```text
alert_count, source_wazuh, source_aminer, source_other, severity_unknown, severity_low, severity_medium, severity_high, severity_critical, type_failed_login, type_successful_login, type_powershell, type_registry, type_new_user, type_web_server, type_multiple_web_server, type_suricata_tls, type_et_info, type_et_policy, type_aminer_detector, type_other
```

The original population remains **8,020 labeled** and **150,005 unlabeled** windows. Each candidate has exactly one saved OOF prediction for each labeled `(scenario, window_start_epoch)` identity. Its held-out scenario is excluded from fitting, preprocessing and balancing. All eight scenarios are retained. No resubstitution predictions were produced.

For future independent evaluation, fit each frozen candidate once on the eight original scenarios only. Preserve unknown target phase names and counts; append them to the confusion-matrix order and include supported unknown classes in primary macro F1. Report the known-target subset separately. Explicitly unlabeled windows contribute history but are excluded from scoring, never mapped to benign. These policies and their edge cases are tested; **no independent fitting/evaluation was run**, and no independent-test result file is presented.

Macro F1 averages unrounded F1 over classes with positive true support, then rounds to six decimals. Absent true classes have null P/R/F1, while their predictions remain errors in confusion columns. The unweighted mean of scenario F1 scores is separate from pooled F1. Correlated windows are not 8,020 independent replications.

## Development results recomputed from saved OOF predictions

| Model | Correct / total | Accuracy | Pooled macro F1 | Mean scenario macro F1 |
| --- | --- | --- | --- | --- |
| LR current | 6254/8020 | 0.779800 | 0.390493 | 0.402110 |
| Forest +10s | 6514/8020 | 0.812219 | 0.469673 | 0.492232 |
| Forest +30s | 6421/8020 | 0.800623 | 0.485010 | 0.503788 |

These counts reconcile with the earlier temporal report. This milestone reran the scoring and audits, **not the full-data model fits**.

| True phase | LR current | Forest +10s | Forest +30s |
| --- | --- | --- | --- |
| cracking | 5/959 | 86/959 | 146/959 |
| dirb | 4956/4973 | 4959/4973 | 4928/4973 |
| dnsteal | 1006/1480 | 1136/1480 | 1015/1480 |
| network_scans | 27/149 | 23/149 | 18/149 |
| privilege_escalation | 28/60 | 47/60 | 52/60 |
| reverse_shell | 2/20 | 5/20 | 7/20 |
| service_scans | 40/154 | 58/154 | 65/154 |
| service_stop | 7/8 | 6/8 | 6/8 |
| webshell | 13/30 | 11/30 | 13/30 |
| wpscan | 170/187 | 183/187 | 171/187 |

### Per-phase precision, recall and confusion

| Phase | Model | Correct / true | Predicted count | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| cracking | LR current | 5/959 | 7 | 0.714286 | 0.005214 | 0.010352 |
| cracking | Forest +10s | 86/959 | 274 | 0.313869 | 0.089677 | 0.139497 |
| cracking | Forest +30s | 146/959 | 458 | 0.318777 | 0.152242 | 0.206069 |
| dirb | LR current | 4956/4973 | 4956 | 1.000000 | 0.996582 | 0.998288 |
| dirb | Forest +10s | 4959/4973 | 4960 | 0.999798 | 0.997185 | 0.998490 |
| dirb | Forest +30s | 4928/4973 | 4929 | 0.999797 | 0.990951 | 0.995354 |
| dnsteal | LR current | 1006/1480 | 1663 | 0.604931 | 0.679730 | 0.640153 |
| dnsteal | Forest +10s | 1136/1480 | 1897 | 0.598840 | 0.767568 | 0.672786 |
| dnsteal | Forest +30s | 1015/1480 | 1781 | 0.569905 | 0.685811 | 0.622508 |
| network_scans | LR current | 27/149 | 450 | 0.060000 | 0.181208 | 0.090150 |
| network_scans | Forest +10s | 23/149 | 216 | 0.106481 | 0.154362 | 0.126027 |
| network_scans | Forest +30s | 18/149 | 226 | 0.079646 | 0.120805 | 0.096000 |
| privilege_escalation | LR current | 28/60 | 45 | 0.622222 | 0.466667 | 0.533333 |
| privilege_escalation | Forest +10s | 47/60 | 80 | 0.587500 | 0.783333 | 0.671429 |
| privilege_escalation | Forest +30s | 52/60 | 72 | 0.722222 | 0.866667 | 0.787879 |
| reverse_shell | LR current | 2/20 | 249 | 0.008032 | 0.100000 | 0.014870 |
| reverse_shell | Forest +10s | 5/20 | 66 | 0.075758 | 0.250000 | 0.116279 |
| reverse_shell | Forest +30s | 7/20 | 103 | 0.067961 | 0.350000 | 0.113821 |
| service_scans | LR current | 40/154 | 72 | 0.555556 | 0.259740 | 0.353982 |
| service_scans | Forest +10s | 58/154 | 78 | 0.743590 | 0.376623 | 0.500000 |
| service_scans | Forest +30s | 65/154 | 103 | 0.631068 | 0.422078 | 0.505837 |
| service_stop | LR current | 7/8 | 43 | 0.162791 | 0.875000 | 0.274510 |
| service_stop | Forest +10s | 6/8 | 20 | 0.300000 | 0.750000 | 0.428571 |
| service_stop | Forest +30s | 6/8 | 16 | 0.375000 | 0.750000 | 0.500000 |
| webshell | LR current | 13/30 | 353 | 0.036827 | 0.433333 | 0.067885 |
| webshell | Forest +10s | 11/30 | 235 | 0.046809 | 0.366667 | 0.083019 |
| webshell | Forest +30s | 13/30 | 111 | 0.117117 | 0.433333 | 0.184397 |
| wpscan | LR current | 170/187 | 182 | 0.934066 | 0.909091 | 0.921409 |
| wpscan | Forest +10s | 183/187 | 194 | 0.943299 | 0.978610 | 0.960630 |
| wpscan | Forest +30s | 171/187 | 221 | 0.773756 | 0.914439 | 0.838235 |

`Predicted count` includes predictions from all true phases in the evaluated population. The most frequent wrong destinations for each weak true phase follow; all destinations, not only the top three, are retained in JSON.

| True phase | Model | Top wrong destinations (windows) |
| --- | --- | --- |
| cracking | LR current | dnsteal: 530; reverse_shell: 147; network_scans: 135 |
| cracking | Forest +10s | dnsteal: 635; webshell: 128; network_scans: 52 |
| cracking | Forest +30s | dnsteal: 664; reverse_shell: 55; webshell: 49 |
| reverse_shell | LR current | webshell: 9; dnsteal: 6; privilege_escalation: 1 |
| reverse_shell | Forest +10s | dnsteal: 6; cracking: 2; privilege_escalation: 2 |
| reverse_shell | Forest +30s | dnsteal: 6; webshell: 3; cracking: 1 |
| network_scans | LR current | dnsteal: 64; reverse_shell: 40; webshell: 12 |
| network_scans | Forest +10s | dnsteal: 78; webshell: 32; cracking: 12 |
| network_scans | Forest +30s | dnsteal: 77; cracking: 22; webshell: 16 |
| webshell | LR current | dnsteal: 8; network_scans: 5; reverse_shell: 2 |
| webshell | Forest +10s | dnsteal: 10; reverse_shell: 6; network_scans: 1 |
| webshell | Forest +30s | reverse_shell: 6; wpscan: 5; dnsteal: 3 |

Cracking remains mostly missed: +30s recovers 146/959, with 664 cracking windows predicted as dnsteal. Its extra cracking correct windows relative to +10s are concentrated in Harrison (113 versus 56); this does not transfer uniformly to Santos (6 versus 7) or Shaw (1 versus 2).

Reverse-shell recall increases from 5/20 to 7/20, but predicted reverse-shell windows increase from 66 to 103: precision falls from 0.075758 to 0.067961 and F1 slightly falls from 0.116279 to 0.113821. +30s improves webshell precision/recall over +10s, yet its precision is still only 0.117117. Both forests correctly recognize fewer network-scan windows than LR (23 and 18 versus 27); +10s has the best network-scan F1 because it also makes fewer incorrect scan predictions.

Full confusion matrices use true rows and predicted columns in this fixed order:

```text
cracking, dirb, dnsteal, network_scans, privilege_escalation, reverse_shell, service_scans, service_stop, webshell, wpscan
```

See `metrics[model][overall].confusion_matrix` and `metrics[model][scenario/<name>].confusion_matrix` in [frozen_candidate_diagnostics.json](frozen_candidate_diagnostics.json). Each population also includes support, predicted counts, P/R/F1 and `phase_details` with correct counts and every wrong destination.

### Scenario breakdown

| Scenario | LR correct / total; F1 | +10s correct / total; F1 | +30s correct / total; F1 |
| --- | --- | --- | --- |
| fox | 1296/1433; 0.432984 | 1300/1433; 0.498433 | 1295/1433; 0.520630 |
| harrison | 1979/2586; 0.332519 | 2000/2586; 0.378694 | 1892/2586; 0.345135 |
| russellmitchell | 143/210; 0.450011 | 181/210; 0.601658 | 180/210; 0.610467 |
| santos | 182/379; 0.428519 | 193/379; 0.461068 | 200/379; 0.530196 |
| shaw | 56/180; 0.324051 | 57/180; 0.320939 | 54/180; 0.363632 |
| wardbeck | 35/189; 0.357339 | 45/189; 0.476708 | 41/189; 0.463571 |
| wheeler | 1074/1128; 0.534094 | 1079/1128; 0.694053 | 1076/1128; 0.621612 |
| wilson | 1489/1915; 0.357359 | 1659/1915; 0.506299 | 1683/1915; 0.575057 |

Harrison drives much of the accuracy tradeoff: +30s loses 108 correct windows relative to +10s, despite its cracking gain. Santos gains seven overall; Shaw loses three. Shaw remains weak (54/180 with +30s), and its higher macro F1 is not broad recovery: +30s gets one reverse-shell window but neither forest recovers its single webshell window or either network-scan window. Small supports make class percentages unstable.

Weak-phase correct / true counts across every scenario:

| Scenario | Phase | LR current | Forest +10s | Forest +30s |
| --- | --- | --- | --- | --- |
| fox | cracking | 0/79 | 3/79 | 4/79 |
| fox | reverse_shell | 0/1 | 1/1 | 1/1 |
| fox | network_scans | 9/39 | 5/39 | 3/39 |
| fox | webshell | 2/2 | 0/2 | 0/2 |
| harrison | cracking | 0/278 | 56/278 | 113/278 |
| harrison | reverse_shell | 2/5 | 2/5 | 3/5 |
| harrison | network_scans | 6/60 | 2/60 | 2/60 |
| harrison | webshell | 1/6 | 3/6 | 2/6 |
| russellmitchell | cracking | 0/12 | 0/12 | 0/12 |
| russellmitchell | reverse_shell | 0/1 | 0/1 | 0/1 |
| russellmitchell | network_scans | 0/7 | 0/7 | 0/7 |
| russellmitchell | webshell | 2/2 | 1/2 | 2/2 |
| santos | cracking | 1/147 | 7/147 | 6/147 |
| santos | reverse_shell | 0/2 | 1/2 | 2/2 |
| santos | network_scans | 2/9 | 3/9 | 2/9 |
| santos | webshell | 1/5 | 2/5 | 3/5 |
| shaw | cracking | 0/108 | 2/108 | 1/108 |
| shaw | reverse_shell | 0/3 | 0/3 | 1/3 |
| shaw | network_scans | 0/2 | 0/2 | 0/2 |
| shaw | webshell | 1/1 | 0/1 | 0/1 |
| wardbeck | cracking | 2/129 | 6/129 | 4/129 |
| wardbeck | reverse_shell | 0/2 | 0/2 | 0/2 |
| wardbeck | network_scans | 0/1 | 0/1 | 0/1 |
| wardbeck | webshell | 3/6 | 1/6 | 3/6 |
| wheeler | cracking | 0/0 | 0/0 | 0/0 |
| wheeler | reverse_shell | 0/3 | 1/3 | 0/3 |
| wheeler | network_scans | 7/24 | 10/24 | 8/24 |
| wheeler | webshell | 2/3 | 2/3 | 1/3 |
| wilson | cracking | 2/206 | 12/206 | 18/206 |
| wilson | reverse_shell | 0/3 | 0/3 | 0/3 |
| wilson | network_scans | 3/7 | 3/7 | 3/7 |
| wilson | webshell | 1/5 | 2/5 | 2/5 |

Focus-scenario precision/recall, predicted volume and leading confusion (all other scenario details remain in JSON):

| Scenario / phase | Model | Correct / true | Predicted | P / R / F1 | Most frequent wrong destination |
| --- | --- | --- | --- | --- | --- |
| harrison / cracking | LR current | 0/278 | 0 | 0.000000 / 0.000000 / 0.000000 | reverse_shell: 147 |
| harrison / cracking | Forest +10s | 56/278 | 211 | 0.265403 / 0.201439 / 0.229039 | webshell: 108 |
| harrison / cracking | Forest +30s | 113/278 | 386 | 0.292746 / 0.406475 / 0.340361 | dnsteal: 88 |
| harrison / reverse_shell | LR current | 2/5 | 246 | 0.008130 / 0.400000 / 0.015936 | webshell: 2 |
| harrison / reverse_shell | Forest +10s | 2/5 | 19 | 0.105263 / 0.400000 / 0.166667 | dnsteal: 2 |
| harrison / reverse_shell | Forest +30s | 3/5 | 65 | 0.046154 / 0.600000 / 0.085714 | cracking: 1 |
| harrison / network_scans | LR current | 6/60 | 113 | 0.053097 / 0.100000 / 0.069364 | reverse_shell: 39 |
| harrison / network_scans | Forest +10s | 2/60 | 77 | 0.025974 / 0.033333 / 0.029197 | webshell: 32 |
| harrison / network_scans | Forest +30s | 2/60 | 132 | 0.015152 / 0.033333 / 0.020833 | cracking: 20 |
| harrison / webshell | LR current | 1/6 | 122 | 0.008197 / 0.166667 / 0.015625 | network_scans: 2 |
| harrison / webshell | Forest +10s | 3/6 | 192 | 0.015625 / 0.500000 / 0.030303 | dnsteal: 3 |
| harrison / webshell | Forest +30s | 2/6 | 72 | 0.027778 / 0.333333 / 0.051282 | dnsteal: 2 |
| santos / cracking | LR current | 1/147 | 1 | 1.000000 / 0.006803 / 0.013514 | dnsteal: 108 |
| santos / cracking | Forest +10s | 7/147 | 17 | 0.411765 / 0.047619 / 0.085366 | dnsteal: 119 |
| santos / cracking | Forest +30s | 6/147 | 17 | 0.352941 / 0.040816 / 0.073171 | dnsteal: 131 |
| santos / reverse_shell | LR current | 0/2 | 0 | 0.000000 / 0.000000 / 0.000000 | dnsteal: 1 |
| santos / reverse_shell | Forest +10s | 1/2 | 6 | 0.166667 / 0.500000 / 0.250000 | cracking: 1 |
| santos / reverse_shell | Forest +30s | 2/2 | 6 | 0.333333 / 1.000000 / 0.500000 | None |
| santos / network_scans | LR current | 2/9 | 31 | 0.064516 / 0.222222 / 0.100000 | dnsteal: 5 |
| santos / network_scans | Forest +10s | 3/9 | 27 | 0.111111 / 0.333333 / 0.166667 | dnsteal: 6 |
| santos / network_scans | Forest +30s | 2/9 | 15 | 0.133333 / 0.222222 / 0.166667 | dnsteal: 7 |
| santos / webshell | LR current | 1/5 | 42 | 0.023810 / 0.200000 / 0.042553 | dnsteal: 3 |
| santos / webshell | Forest +10s | 2/5 | 10 | 0.200000 / 0.400000 / 0.266667 | dnsteal: 2 |
| santos / webshell | Forest +30s | 3/5 | 7 | 0.428571 / 0.600000 / 0.500000 | dnsteal: 1 |
| shaw / cracking | LR current | 0/108 | 0 | 0.000000 / 0.000000 / 0.000000 | dnsteal: 66 |
| shaw / cracking | Forest +10s | 2/108 | 3 | 0.666667 / 0.018519 / 0.036036 | dnsteal: 69 |
| shaw / cracking | Forest +30s | 1/108 | 1 | 1.000000 / 0.009259 / 0.018349 | dnsteal: 74 |
| shaw / reverse_shell | LR current | 0/3 | 0 | 0.000000 / 0.000000 / 0.000000 | webshell: 2 |
| shaw / reverse_shell | Forest +10s | 0/3 | 6 | 0.000000 / 0.000000 / 0.000000 | cracking: 1 |
| shaw / reverse_shell | Forest +30s | 1/3 | 5 | 0.200000 / 0.333333 / 0.250000 | privilege_escalation: 1 |
| shaw / network_scans | LR current | 0/2 | 9 | 0.000000 / 0.000000 / 0.000000 | dnsteal: 1 |
| shaw / network_scans | Forest +10s | 0/2 | 22 | 0.000000 / 0.000000 / 0.000000 | dnsteal: 1 |
| shaw / network_scans | Forest +30s | 0/2 | 21 | 0.000000 / 0.000000 / 0.000000 | dnsteal: 1 |
| shaw / webshell | LR current | 1/1 | 30 | 0.033333 / 1.000000 / 0.064516 | None |
| shaw / webshell | Forest +10s | 0/1 | 4 | 0.000000 / 0.000000 / 0.000000 | reverse_shell: 1 |
| shaw / webshell | Forest +30s | 0/1 | 6 | 0.000000 / 0.000000 / 0.000000 | service_scans: 1 |

### Paired forest comparison

| Population | N | Both correct | Only +10s | Only +30s | Both wrong |
| --- | --- | --- | --- | --- | --- |
| overall | 8020 | 6171 | 343 | 250 | 1256 |
| phase/cracking | 959 | 39 | 47 | 107 | 766 |
| phase/reverse_shell | 20 | 4 | 1 | 3 | 12 |
| phase/network_scans | 149 | 14 | 9 | 4 | 122 |
| phase/webshell | 30 | 7 | 4 | 6 | 13 |
| scenario/harrison | 2586 | 1738 | 262 | 154 | 432 |
| scenario/santos | 379 | 183 | 10 | 17 | 169 |
| scenario/shaw | 180 | 52 | 5 | 2 | 121 |

The four cells cover identical identities without omissions. They sum to 8,020 overall; 343 versus 250 one-candidate-correct windows explain +10s' net 93-window advantage. Both forests miss 766 cracking and 122 network-scan windows. The JSON also contains pairs by every phase, scenario, boundary subset and weak-phase/scenario intersection.

## Phase boundaries and observed preceding-phase history

The freeze defines elapsed time **when the current second completes**: `(t+1)-phase_start`. Subsets are `(0,10]`, `(10,30]`, `(30,60]`, and `(60,infinity)` seconds. For an integer start of 100, windows starting 100–109 belong to first_10s, 110–129 to the next, 130–159 to the next, and 160 onward to the last. This removes any gap at exactly ten seconds. Fractional boundaries require full current-second containment.

Only existing eligible nonempty windows are evaluated; short intervals receive no padding and empty subsets retain null scores. A preceding phase is named only for an abutting, differently labeled interval. Gaps remain unknown. Overlapping intervals fail validation rather than choosing a label. Elapsed time is not row count. All 79 real intervals have at least one eligible window; short/gapped/overlapping edge cases are exercised with labeled fixtures. Labels are diagnostic metadata only.

| Subset | Model | Correct / N | Accuracy | Supported-class macro F1 |
| --- | --- | --- | --- | --- |
| first_10s | LR current | 136/190 | 0.715789 | 0.423088 |
| first_10s | Forest +10s | 141/190 | 0.742105 | 0.482916 |
| first_10s | Forest +30s | 138/190 | 0.726316 | 0.480924 |
| over_10_through_30s | LR current | 256/341 | 0.750733 | 0.419481 |
| over_10_through_30s | Forest +10s | 288/341 | 0.844575 | 0.536556 |
| over_10_through_30s | Forest +30s | 293/341 | 0.859238 | 0.569269 |
| over_30_through_60s | LR current | 172/218 | 0.788991 | 0.458416 |
| over_30_through_60s | Forest +10s | 182/218 | 0.834862 | 0.542142 |
| over_30_through_60s | Forest +30s | 186/218 | 0.853211 | 0.585557 |
| over_60s | LR current | 5690/7271 | 0.782561 | 0.249749 |
| over_60s | Forest +10s | 5903/7271 | 0.811855 | 0.315017 |
| over_60s | Forest +30s | 5804/7271 | 0.798240 | 0.270009 |

| True phase | first_10s | over_10_through_30s | over_30_through_60s | over_60s |
| --- | --- | --- | --- | --- |
| cracking | 10 | 17 | 13 | 919 |
| dirb | 76 | 96 | 120 | 4681 |
| dnsteal | 3 | 3 | 9 | 1465 |
| network_scans | 7 | 5 | 12 | 125 |
| privilege_escalation | 18 | 33 | 9 | 0 |
| reverse_shell | 5 | 11 | 4 | 0 |
| service_scans | 21 | 46 | 9 | 78 |
| service_stop | 8 | 0 | 0 | 0 |
| webshell | 7 | 16 | 5 | 2 |
| wpscan | 35 | 114 | 37 | 1 |

Different bands have different phase mixtures and sample sizes; their macro F1 values are not directly comparable measures of time-dependent difficulty. The >60s band is dominated by dirb, dnsteal and cracking and has no reverse-shell support. +30s underperforms +10s in the first ten seconds and after sixty seconds, but improves the two middle subsets on both metrics. This is descriptive development evidence.

| Transition subset | N | LR correct | Forest correct | LR predicts prior phase | Forest predicts prior phase | With observed prior-phase history | Prior predictions with that history |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Forest +10s within H seconds | 173 | 128 | 134 | 9 | 8 | 76 | 8 |
| Forest +30s within H seconds | 508 | 384 | 424 | 22 | 31 | 395 | 29 |

These transition populations differ (H=10 versus H=30), so compare each forest with LR on its own identical subset, not the raw totals across horizons. The checker directly sums earlier observed windows inside the preceding interval and the frozen history range. For +30s, 29 of its 31 preceding-phase predictions coincide with nonzero observed preceding-phase history; two do not. +10s has 12 regressions and 18 improvements versus LR here; +30s has 32 and 72. Carryover is an association, not a causal diagnosis, and some preceding-phase history accompanies correct predictions.

### Representative saved disagreements

Selection was frozen: first two scenario/time identities for each weak-phase one-forest-correct direction, plus first two new preceding-phase errors versus LR per forest. There is only one +10s-only reverse-shell case, so no second example is invented. These are inspectable examples, not a random sample or a causal feature-ablation experiment. The JSON stores all 21 counts for current, 10s history and 30s history for every selected example. Counts below are observed alert totals.

| Scenario / epoch second | True phase | LR / +10s / +30s prediction | Current / history10 / history30 alerts |
| --- | --- | --- | --- |
| fox / 1642509830 | cracking | dnsteal / cracking / dnsteal | 3 / 2 / 15 |
| fox / 1642509841 | cracking | network_scans / cracking / dnsteal | 32 / 6 / 22 |
| fox / 1642509616 | cracking | dnsteal / reverse_shell / cracking | 3 / 22 / 34 |
| fox / 1642509620 | cracking | dnsteal / reverse_shell / cracking | 3 / 13 / 28 |
| wheeler / 1643565101 | reverse_shell | webshell / reverse_shell / webshell | 1 / 0 / 24 |
| harrison / 1644309372 | reverse_shell | webshell / dnsteal / reverse_shell | 8 / 4 / 11 |
| santos / 1642420691 | reverse_shell | dnsteal / cracking / reverse_shell | 3 / 1 / 1 |
| fox / 1642507604 | network_scans | network_scans / network_scans / dnsteal | 16 / 64 / 64 |
| fox / 1642507605 | network_scans | dnsteal / network_scans / dnsteal | 3 / 80 / 80 |
| fox / 1642507603 | network_scans | network_scans / dnsteal / network_scans | 32 / 32 / 32 |
| wheeler / 1643528158 | network_scans | dnsteal / cracking / network_scans | 8 / 58 / 77 |
| harrison / 1644306991 | webshell | webshell / webshell / reverse_shell | 1 / 24 / 31 |
| santos / 1642418605 | webshell | dnsteal / webshell / dnsteal | 3 / 4 / 14 |
| russellmitchell / 1642996754 | webshell | webshell / reverse_shell / webshell | 1 / 0 / 4 |
| santos / 1642418587 | webshell | dnsteal / dnsteal / webshell | 3 / 0 / 3252 |
| harrison / 1644305381 | dirb | dirb / wpscan / wpscan | 278 / 105 / 5117 |
| russellmitchell / 1642996646 | dirb | dirb / service_scans / wpscan | 168 / 100 / 282 |
| fox / 1642508310 | dirb | dirb / service_scans / wpscan | 274 / 6 / 8519 |
| fox / 1642508322 | dirb | dirb / dirb / wpscan | 394 / 3617 / 5225 |

Observed examples and bounded hypotheses:

- Fox `1642509830`: +10s alone recovers cracking with 3 current alerts, 2 in the last ten seconds and 15 in thirty. Older observations may push the thirty-second model toward dnsteal; this is a hypothesis, not proven by a count comparison.
- Santos `1642418587`: +30s alone recovers webshell with 3 current alerts and 3,252 older alerts, all within the preceding phase; the ten-second history is zero. Prior-phase activity can accompany a correct transition prediction too.
- Fox `1642507604`: both history totals are 64, yet only +10s gets network_scans correct. Equal observed histories do not imply equal fitted forests: their training feature values and learned splits differ. The discrepancy cannot be explained by extra historical alerts at this window.
- Harrison `1644305381`: LR correctly predicts dirb, but both forests predict preceding wpscan. There are 278 current alerts, with 105/5,117 alerts from the preceding phase inside the 10s/30s histories. This supports a carryover association, not a claim that history caused the error.
- Fox `1642508322`: LR and +10s recover dirb; +30s predicts preceding wpscan. Only 965 of the 5,225 thirty-second history alerts are inside the preceding interval; 3,617 ten-second history alerts already come from the current interval. History mixing is observable, but counts alone cannot establish the mechanism.

## Checks, provenance and reproduction

130 tests passed (101 existing plus 29 new cases). The full pytest suite, compileall, pip check and git diff --check passed on this milestone.

The independent checker verified **24,060 saved predictions**, **39 metric populations**, **55 paired populations**, **19 examples** and **24 stored training audits**. It uses sklearn metrics, separately traversed intervals, boolean paired counts and direct preceding-interval sums instead of the diagnostic builder's calculations. All confusion matrices, correct counts, P/R/F1, scenario means, compositions and wrong destinations match. All 8,020 current vectors and 24,060 saved history vectors (including the prior 60s artifact as an integrity check, not another candidate) were independently reconstructed from 158,025 source windows. Existing scaler statistics and class weights match the held-out training partitions.

The tests cover manifest/configuration drift, renamed records and duplicate files, provenance-time overlaps, repeated native IDs, missing overlap checks, scenario isolation, shuffled/duplicate/missing predictions, training-only fitting/weighting, exact and fractional time boundaries, short intervals, gaps, rejected overlaps, unknown labels, unlabeled history, paired counts and corruption of reported metrics. Fixtures exercise safeguards only; they are not independent performance results.

Diagnostic reconstruction took **10.247s**, including frozen source hashing; independent validation took **15.846s**. These are shared-host wall times, not model-training or controlled performance benchmarks. Original full prediction file: **19,078,192 bytes**, SHA-256 `38811f2c579e2f42504e9fb331b22e5825815805cdcfd76c036763d86716d531`. It was read without rewriting or duplicating it.

| Compact artifact | Bytes | Purpose |
| --- | --- | --- |
| frozen_candidates_v1.json | 17225 | Pre-discovery frozen configuration and source identities |
| frozen_data_availability.json | 14066 | Local inventory, author-resource observations, admission status |
| frozen_candidate_diagnostics.json | 144168 | Metrics, matrices, pairs, boundary populations, bounded examples |
| frozen_candidate_validation.json | 1345 | Independent check receipt and implementation hashes |

From the repository root, using the original ignored inputs and saved predictions:

```bash
PYTHONPATH=src .venv/bin/python scripts/freeze_candidates.py
PYTHONPATH=src .venv/bin/python scripts/audit_frozen_data.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/diagnose_frozen_candidates.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_frozen_candidates.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_frozen_candidates.py
.venv/bin/python -m compileall -q src scripts tests
.venv/bin/python -m pip check
git diff --check
```

The report renderer does not run tests; optionally pass `--test-summary` with the actual observed test result. `freeze_candidates.py` verifies the existing manifest. A version or input hash mismatch fails closed; do not replace the freeze to make a mismatch pass. This audit needs the original 16 raw exports, label CSV, window JSONL, temporal NPZ, saved OOF predictions and tracked prior result/audit files. These inputs are not bundled into Git. A fresh checkout without them cannot reproduce full-data diagnostics from fixtures. Obtain the original artifacts matching the manifest hashes; the prior [temporal report](TEMPORAL_CONTEXT_COMPARISON.md#exact-reproduction-commands) explains rebuilding features/predictions if necessary. Put regenerated metric/audit reports under ignored output paths and preserve the frozen tracked references: timing fields can change file hashes even when predictions agree. A non-identical rebuild needs a separately documented reproduction audit, not a claim of byte-identical source provenance.

## Decision and remaining evidence needed

Retain **both** forests and current-only LR as frozen provisional candidates. +10s offers the higher observed overall accuracy and better network-scan behavior; +30s improves cracking and webshell recognition, but its reverse-shell recall gain costs precision and does not improve that phase's F1. Neither has adequate weak-phase coverage to justify deployment or card integration from this experiment.

The next concrete step is to obtain complete, provenance-documented **unused** scenarios with compatible detector exports and exact phase intervals, pass scenario/file/record/source-time overlap checks, then fit these same candidates on the eight development scenarios and evaluate once under the frozen policy. Do not use a renamed/source-split original scenario. Seek enough weak-phase and transition support to compare recall and incorrect phase assignments, while reporting unknown classes and excluded unlabeled counts. New scenarios—not another horizon search on these eight—would resolve whether the tradeoff generalizes.

Independent-test conclusion: **no independent validation performed**. Development-only conclusion: the prior counts are verified and the tradeoffs are better characterized. Temporal correlation, sparse reverse-shell/webshell support, scenario-wide rather than entity-scoped features, proxy-label ambiguity, uncertain sensor completeness and candidate-selection reuse remain unresolved. No statistical significance, calibrated risk, causal mechanism or deployment benefit is established. Incident cards, grouping, viewer and priority scoring were unchanged; no data/model binaries were added or pushed.
