# Does AMiner semantic context add useful information?

Measured October 18, 2026. **Predefined, one-seed development control; 24 new fits only.** The same eight scenarios have repeatedly guided development. No independent-validation, statistical-significance or seed-robustness claim.

## Construction, information boundary and reuse

For each held-out scenario, reuse its frozen semantic column names/order. For each AMiner class, aggregate alerts from the other seven scenarios into those columns using the exact semantic encoder routing (including filtered categories → UNSEEN and fixed unresolved bins), then divide by that class's training alert count. A window's class total multiplies this fixed probability vector. Contributions from its classes are summed. These are **fractional control allocations**, not observed context counts. Alert frequency, not window frequency, estimates the proportions; no target label values enter the calculation.

The transform accepts only current AMiner class totals. It cannot accept actual contexts, component descriptions, persistence metadata, phase labels, scenarios or future rows. Class totals come from the already validated detector-identity features; all nine observed classes already have distinct columns in every enriched reference fold. A guard rejects any input population where this would resolve information hidden inside an old unknown bin. A class absent from training sends all its mass to the existing UNSEEN column, without examining held-out context. Missing-class observations use their training distribution if available, otherwise the same fallback.

The [protocol](aminer_control_protocol.json) was frozen before new scoring. Reused, with strict chained hashes: 8,020 target identities/labels, broad/current/history arrays, all eight folds, rich and semantic vocabularies, model configurations and preprocessing, saved enriched and semantic predictions, validation receipts, metadata audit and existing evidence references. No raw extraction, metadata inspection, baseline fits, semantic fits, old report regeneration or vocabulary refitting was performed. Reading hashes and reconstructing saved feature arrays checks compatibility; it does not rerun the completed model experiments.

All old feature columns and scaling statistics remain unchanged. LR applies the same log1p and training-only StandardScaler to new fractional columns. Forest retains raw values, max_features=sqrt, 200 trees, depth 12 and min_samples_leaf=2. All models retain balanced weighting, seed 0 and one thread. The semantic/control variants have identical total dimensions and nominal forest sampling widths. Equal dimensions do **not** make their sparsity, distributions, correlations, regularization or effective tree splits identical; this is a specific negative control, not conclusive causal identification.

## All three representations

B/D/F = enriched reference; `_context` = actual semantic counts; `_control` = fractional class-only allocations. The primary comparison is **actual semantics versus control**. Comparing either with the enriched reference is secondary.

| Model | Correct: reference / semantics / control (of 8020) | Pooled macro F1: reference / semantics / control | Mean scenario F1: reference / semantics / control |
| --- | --- | --- | --- |
| LR current | 6177 / 6438 / 6181 | 0.491339 / 0.495632 / 0.492316 | 0.551974 / 0.547346 / 0.552734 |
| Forest +10s | 6640 / 6701 / 6617 | 0.515245 / 0.520485 / 0.542468 | 0.532330 / 0.537023 / 0.557543 |
| Forest +30s | 6604 / 6530 / 6560 | 0.533245 / 0.543090 / 0.550199 | 0.538416 / 0.560746 / 0.568928 |

| Configuration | Correct / total | Accuracy | Pooled macro F1 | Mean scenario F1 | Columns | Fit seconds | Predict seconds | Executed here? |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B | 6177/8020 | 0.770200 | 0.491339 | 0.551974 | 72–74 | 18.119845 | 0.012412 | reused historical result/timing |
| B_context | 6438/8020 | 0.802743 | 0.495632 | 0.547346 | 115–117 | 29.013920 | 0.016316 | reused historical result/timing |
| B_control | 6181/8020 | 0.770698 | 0.492316 | 0.552734 | 115–117 | 30.835212 | 0.016430 | new control fit |
| D | 6640/8020 | 0.827930 | 0.515245 | 0.532330 | 93–95 | 7.166301 | 0.229890 | reused historical result/timing |
| D_context | 6701/8020 | 0.835536 | 0.520485 | 0.537023 | 136–138 | 7.128483 | 0.228958 | reused historical result/timing |
| D_control | 6617/8020 | 0.825062 | 0.542468 | 0.557543 | 136–138 | 7.161475 | 0.231607 | new control fit |
| F | 6604/8020 | 0.823441 | 0.533245 | 0.538416 | 93–95 | 7.383942 | 0.226745 | reused historical result/timing |
| F_context | 6530/8020 | 0.814214 | 0.543090 | 0.560746 | 136–138 | 7.287702 | 0.224415 | reused historical result/timing |
| F_control | 6560/8020 | 0.817955 | 0.550199 | 0.568928 | 136–138 | 7.318336 | 0.227730 | new control fit |

Macro F1 uses the unchanged present-true-class convention: absent true classes have null P/R/F1 but retain predicted columns. Pooled F1 differs from the unweighted mean of eight scenario scores. Historical runtimes were not remeasured and are not a controlled machine-speed comparison.

| Model | Semantics minus control: correct | Semantics minus control: pooled F1 | Semantics minus reference: correct | Control minus reference: correct |
| --- | --- | --- | --- | --- |
| LR current | 257 | 0.003316 | 261 | 4 |
| Forest +10s | 84 | -0.021983 | 61 | -23 |
| Forest +30s | -30 | -0.007109 | -74 | -44 |

## Per-phase performance

| Phase (support) | LR current: reference / semantics / control | Forest +10s: reference / semantics / control | Forest +30s: reference / semantics / control |
| --- | --- | --- | --- |
| cracking (959) | 107 / 27 / 107 | 71 / 158 / 36 | 148 / 54 / 73 |
| dirb (4973) | 4966 / 4965 / 4966 | 4962 / 4965 / 4966 | 4961 / 4965 / 4966 |
| dnsteal (1480) | 786 / 1126 / 790 | 1242 / 1234 / 1244 | 1145 / 1148 / 1157 |
| network_scans (149) | 23 / 23 / 23 | 44 / 22 / 48 | 29 / 37 / 37 |
| privilege_escalation (60) | 37 / 37 / 37 | 52 / 50 / 50 | 53 / 56 / 56 |
| reverse_shell (20) | 5 / 4 / 5 | 6 / 6 / 7 | 6 / 7 / 7 |
| service_scans (154) | 62 / 63 / 62 | 64 / 65 / 64 | 66 / 66 / 66 |
| service_stop (8) | 8 / 8 / 8 | 7 / 7 / 8 | 7 / 8 / 8 |
| webshell (30) | 10 / 10 / 10 | 9 / 10 / 10 | 15 / 13 / 14 |
| wpscan (187) | 173 / 175 / 173 | 183 / 184 / 184 | 174 / 176 / 176 |

| Phase | Configuration | Correct / true | Predicted | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| cracking | B | 107/959 | 494 | 0.216599 | 0.111575 | 0.147281 |
| cracking | B_context | 27/959 | 44 | 0.613636 | 0.028154 | 0.053838 |
| cracking | B_control | 107/959 | 493 | 0.217039 | 0.111575 | 0.147383 |
| cracking | D | 71/959 | 170 | 0.417647 | 0.074035 | 0.125775 |
| cracking | D_context | 158/959 | 303 | 0.521452 | 0.164755 | 0.250396 |
| cracking | D_control | 36/959 | 100 | 0.360000 | 0.037539 | 0.067989 |
| cracking | F | 148/959 | 347 | 0.426513 | 0.154327 | 0.226646 |
| cracking | F_context | 54/959 | 221 | 0.244344 | 0.056309 | 0.091525 |
| cracking | F_control | 73/959 | 230 | 0.317391 | 0.076121 | 0.122792 |
| dirb | B | 4966/4973 | 4966 | 1.000000 | 0.998592 | 0.999296 |
| dirb | B_context | 4965/4973 | 4965 | 1.000000 | 0.998391 | 0.999195 |
| dirb | B_control | 4966/4973 | 4966 | 1.000000 | 0.998592 | 0.999296 |
| dirb | D | 4962/4973 | 4962 | 1.000000 | 0.997788 | 0.998893 |
| dirb | D_context | 4965/4973 | 4965 | 1.000000 | 0.998391 | 0.999195 |
| dirb | D_control | 4966/4973 | 4966 | 1.000000 | 0.998592 | 0.999296 |
| dirb | F | 4961/4973 | 4962 | 0.999798 | 0.997587 | 0.998691 |
| dirb | F_context | 4965/4973 | 4966 | 0.999799 | 0.998391 | 0.999094 |
| dirb | F_control | 4966/4973 | 4967 | 0.999799 | 0.998592 | 0.999195 |
| dnsteal | B | 786/1480 | 1409 | 0.557842 | 0.531081 | 0.544133 |
| dnsteal | B_context | 1126/1480 | 1871 | 0.601817 | 0.760811 | 0.672038 |
| dnsteal | B_control | 790/1480 | 1426 | 0.553997 | 0.533784 | 0.543703 |
| dnsteal | D | 1242/1480 | 2046 | 0.607038 | 0.839189 | 0.704481 |
| dnsteal | D_context | 1234/1480 | 2021 | 0.610589 | 0.833784 | 0.704941 |
| dnsteal | D_control | 1244/1480 | 2102 | 0.591817 | 0.840541 | 0.694584 |
| dnsteal | F | 1145/1480 | 1914 | 0.598224 | 0.773649 | 0.674720 |
| dnsteal | F_context | 1148/1480 | 1991 | 0.576595 | 0.775676 | 0.661481 |
| dnsteal | F_control | 1157/1480 | 1991 | 0.581115 | 0.781757 | 0.666667 |
| network_scans | B | 23/149 | 374 | 0.061497 | 0.154362 | 0.087954 |
| network_scans | B_context | 23/149 | 383 | 0.060052 | 0.154362 | 0.086466 |
| network_scans | B_control | 23/149 | 378 | 0.060847 | 0.154362 | 0.087287 |
| network_scans | D | 44/149 | 329 | 0.133739 | 0.295302 | 0.184100 |
| network_scans | D_context | 22/149 | 212 | 0.103774 | 0.147651 | 0.121884 |
| network_scans | D_control | 48/149 | 370 | 0.129730 | 0.322148 | 0.184971 |
| network_scans | F | 29/149 | 260 | 0.111538 | 0.194631 | 0.141809 |
| network_scans | F_context | 37/149 | 285 | 0.129825 | 0.248322 | 0.170507 |
| network_scans | F_control | 37/149 | 288 | 0.128472 | 0.248322 | 0.169336 |
| privilege_escalation | B | 37/60 | 39 | 0.948718 | 0.616667 | 0.747475 |
| privilege_escalation | B_context | 37/60 | 39 | 0.948718 | 0.616667 | 0.747475 |
| privilege_escalation | B_control | 37/60 | 39 | 0.948718 | 0.616667 | 0.747475 |
| privilege_escalation | D | 52/60 | 76 | 0.684211 | 0.866667 | 0.764706 |
| privilege_escalation | D_context | 50/60 | 72 | 0.694444 | 0.833333 | 0.757576 |
| privilege_escalation | D_control | 50/60 | 69 | 0.724638 | 0.833333 | 0.775194 |
| privilege_escalation | F | 53/60 | 67 | 0.791045 | 0.883333 | 0.834646 |
| privilege_escalation | F_context | 56/60 | 70 | 0.800000 | 0.933333 | 0.861538 |
| privilege_escalation | F_control | 56/60 | 72 | 0.777778 | 0.933333 | 0.848485 |
| reverse_shell | B | 5/20 | 273 | 0.018315 | 0.250000 | 0.034130 |
| reverse_shell | B_context | 4/20 | 268 | 0.014925 | 0.200000 | 0.027778 |
| reverse_shell | B_control | 5/20 | 272 | 0.018382 | 0.250000 | 0.034247 |
| reverse_shell | D | 6/20 | 80 | 0.075000 | 0.300000 | 0.120000 |
| reverse_shell | D_context | 6/20 | 63 | 0.095238 | 0.300000 | 0.144578 |
| reverse_shell | D_control | 7/20 | 46 | 0.152174 | 0.350000 | 0.212121 |
| reverse_shell | F | 6/20 | 102 | 0.058824 | 0.300000 | 0.098361 |
| reverse_shell | F_context | 7/20 | 141 | 0.049645 | 0.350000 | 0.086957 |
| reverse_shell | F_control | 7/20 | 132 | 0.053030 | 0.350000 | 0.092105 |
| service_scans | B | 62/154 | 76 | 0.815789 | 0.402597 | 0.539130 |
| service_scans | B_context | 63/154 | 78 | 0.807692 | 0.409091 | 0.543103 |
| service_scans | B_control | 62/154 | 76 | 0.815789 | 0.402597 | 0.539130 |
| service_scans | D | 64/154 | 82 | 0.780488 | 0.415584 | 0.542373 |
| service_scans | D_context | 65/154 | 80 | 0.812500 | 0.422078 | 0.555556 |
| service_scans | D_control | 64/154 | 80 | 0.800000 | 0.415584 | 0.547009 |
| service_scans | F | 66/154 | 104 | 0.634615 | 0.428571 | 0.511628 |
| service_scans | F_context | 66/154 | 97 | 0.680412 | 0.428571 | 0.525896 |
| service_scans | F_control | 66/154 | 93 | 0.709677 | 0.428571 | 0.534413 |
| service_stop | B | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | B_context | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | B_control | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | D | 7/8 | 17 | 0.411765 | 0.875000 | 0.560000 |
| service_stop | D_context | 7/8 | 18 | 0.388889 | 0.875000 | 0.538462 |
| service_stop | D_control | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | F | 7/8 | 16 | 0.437500 | 0.875000 | 0.583333 |
| service_stop | F_context | 8/8 | 13 | 0.615385 | 1.000000 | 0.761905 |
| service_stop | F_control | 8/8 | 13 | 0.615385 | 1.000000 | 0.761905 |
| webshell | B | 10/30 | 189 | 0.052910 | 0.333333 | 0.091324 |
| webshell | B_context | 10/30 | 169 | 0.059172 | 0.333333 | 0.100503 |
| webshell | B_control | 10/30 | 171 | 0.058480 | 0.333333 | 0.099502 |
| webshell | D | 9/30 | 64 | 0.140625 | 0.300000 | 0.191489 |
| webshell | D_context | 10/30 | 94 | 0.106383 | 0.333333 | 0.161290 |
| webshell | D_control | 10/30 | 78 | 0.128205 | 0.333333 | 0.185185 |
| webshell | F | 15/30 | 59 | 0.254237 | 0.500000 | 0.337079 |
| webshell | F_context | 13/30 | 48 | 0.270833 | 0.433333 | 0.333333 |
| webshell | F_control | 14/30 | 46 | 0.304348 | 0.466667 | 0.368421 |
| wpscan | B | 173/187 | 188 | 0.920213 | 0.925134 | 0.922667 |
| wpscan | B_context | 175/187 | 191 | 0.916230 | 0.935829 | 0.925926 |
| wpscan | B_control | 173/187 | 187 | 0.925134 | 0.925134 | 0.925134 |
| wpscan | D | 183/187 | 194 | 0.943299 | 0.978610 | 0.960630 |
| wpscan | D_context | 184/187 | 192 | 0.958333 | 0.983957 | 0.970976 |
| wpscan | D_control | 184/187 | 197 | 0.934010 | 0.983957 | 0.958333 |
| wpscan | F | 174/187 | 189 | 0.920635 | 0.930481 | 0.925532 |
| wpscan | F_context | 176/187 | 188 | 0.936170 | 0.941176 | 0.938667 |
| wpscan | F_control | 176/187 | 188 | 0.936170 | 0.941176 | 0.938667 |

## Primary paired comparison and weak-phase tradeoffs

| Model | Both correct | Only semantics correct | Only control correct | Both wrong |
| --- | --- | --- | --- | --- |
| LR current | 6094 | 344 | 87 | 1495 |
| Forest +10s | 6543 | 158 | 74 | 1245 |
| Forest +30s | 6499 | 31 | 61 | 1429 |

| Model | Weak phase | Both correct | Only semantics correct | Only control correct | Both wrong | Incorrect phase assignments: semantics / control |
| --- | --- | --- | --- | --- | --- | --- |
| LR current | cracking | 27 | 0 | 80 | 852 | 17 / 386 |
| LR current | reverse_shell | 4 | 0 | 1 | 15 | 264 / 267 |
| LR current | network_scans | 23 | 0 | 0 | 126 | 360 / 355 |
| LR current | webshell | 10 | 0 | 0 | 20 | 159 / 161 |
| Forest +10s | cracking | 31 | 127 | 5 | 796 | 145 / 64 |
| Forest +10s | reverse_shell | 6 | 0 | 1 | 13 | 57 / 39 |
| Forest +10s | network_scans | 22 | 0 | 26 | 101 | 190 / 322 |
| Forest +10s | webshell | 9 | 1 | 1 | 19 | 84 / 68 |
| Forest +30s | cracking | 47 | 7 | 26 | 879 | 167 / 157 |
| Forest +30s | reverse_shell | 7 | 0 | 0 | 13 | 134 / 125 |
| Forest +30s | network_scans | 35 | 2 | 2 | 110 | 248 / 251 |
| Forest +30s | webshell | 13 | 0 | 1 | 16 | 35 / 32 |

The machine-readable primary phase audit calls semantic-only successes `corrected` and control-only successes `regressed`: its before/after ordering is control→semantics. Old/new incoming assignment counts follow that same ordering. The tables above label the sides explicitly. Both-wrong includes windows where predictions differ but neither matches the proxy label.

## Scenarios and predefined diagnostic populations

| Scenario | Model | Correct: reference / semantics / control | Macro F1: reference / semantics / control | Only semantics correct | Only control correct |
| --- | --- | --- | --- | --- | --- |
| fox | LR current | 1305 / 1306 / 1305 | 0.600703 / 0.599027 / 0.600703 | 1 | 0 |
| fox | Forest +10s | 1305 / 1306 / 1305 | 0.568105 / 0.582992 / 0.583200 | 1 | 0 |
| fox | Forest +30s | 1300 / 1299 / 1299 | 0.561211 / 0.563109 / 0.563145 | 0 | 0 |
| harrison | LR current | 1760 / 2007 / 1761 | 0.369741 / 0.406442 / 0.370072 | 326 | 80 |
| harrison | Forest +10s | 2096 / 2163 / 2101 | 0.428599 / 0.434529 / 0.477190 | 119 | 57 |
| harrison | Forest +30s | 2033 / 1965 / 1987 | 0.419714 / 0.489940 / 0.472018 | 19 | 41 |
| russellmitchell | LR current | 186 / 186 / 186 | 0.779963 / 0.677844 / 0.779963 | 1 | 1 |
| russellmitchell | Forest +10s | 183 / 185 / 185 | 0.625860 / 0.641956 / 0.652527 | 1 | 1 |
| russellmitchell | Forest +30s | 183 / 185 / 186 | 0.625896 / 0.644583 / 0.652627 | 1 | 2 |
| santos | LR current | 198 / 201 / 205 | 0.507092 / 0.515390 / 0.518683 | 1 | 5 |
| santos | Forest +10s | 196 / 193 / 199 | 0.559092 / 0.528146 / 0.588231 | 2 | 8 |
| santos | Forest +30s | 210 / 206 / 210 | 0.590939 / 0.586364 / 0.656244 | 2 | 6 |
| shaw | LR current | 63 / 63 / 63 | 0.492102 / 0.492102 / 0.493732 | 0 | 0 |
| shaw | Forest +10s | 61 / 66 / 66 | 0.362002 / 0.367711 / 0.384209 | 1 | 1 |
| shaw | Forest +30s | 61 / 62 / 61 | 0.416779 / 0.438580 / 0.406126 | 1 | 0 |
| wardbeck | LR current | 41 / 47 / 41 | 0.492768 / 0.506058 / 0.492768 | 6 | 0 |
| wardbeck | Forest +10s | 50 / 45 / 47 | 0.480435 / 0.481228 / 0.509565 | 1 | 3 |
| wardbeck | Forest +30s | 46 / 49 / 47 | 0.476787 / 0.494412 / 0.491661 | 2 | 0 |
| wheeler | LR current | 1079 / 1082 / 1075 | 0.649614 / 0.655529 / 0.642145 | 8 | 1 |
| wheeler | Forest +10s | 1079 / 1081 / 1081 | 0.678909 / 0.706874 / 0.725913 | 0 | 0 |
| wheeler | Forest +30s | 1076 / 1080 / 1079 | 0.599174 / 0.653112 / 0.651342 | 3 | 2 |
| wilson | LR current | 1545 / 1546 / 1545 | 0.523806 / 0.526375 / 0.523806 | 1 | 0 |
| wilson | Forest +10s | 1670 / 1662 / 1633 | 0.555634 / 0.552747 / 0.539511 | 33 | 4 |
| wilson | Forest +30s | 1695 / 1684 / 1691 | 0.616829 / 0.615864 / 0.658258 | 3 | 10 |

| Population | N | Model | Correct: reference / semantics / control | F1: reference / semantics / control | Both correct | Only semantics | Only control | Both wrong |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| with_aminer | 2440 | LR current | 2375 / 2386 / 2375 | 0.571825 / 0.644457 / 0.574056 | 2373 | 13 | 2 | 52 |
| with_aminer | 2440 | Forest +10s | 2365 / 2367 / 2374 | 0.509011 / 0.507987 / 0.561052 | 2367 | 0 | 7 | 66 |
| with_aminer | 2440 | Forest +30s | 2359 / 2365 / 2370 | 0.511798 / 0.529954 / 0.544799 | 2364 | 1 | 6 | 69 |
| without_aminer | 5580 | LR current | 3802 / 4052 / 3806 | 0.278832 / 0.281158 / 0.279055 | 3721 | 331 | 85 | 1443 |
| without_aminer | 5580 | Forest +10s | 4275 / 4334 / 4243 | 0.411235 / 0.423481 / 0.413924 | 4176 | 158 | 67 | 1179 |
| without_aminer | 5580 | Forest +30s | 4245 / 4165 / 4190 | 0.426653 / 0.423887 / 0.434178 | 4135 | 30 | 55 | 1360 |
| recognized_only | 643 | LR current | 583 / 594 / 583 | 0.500732 / 0.589786 / 0.503325 | 582 | 12 | 1 | 48 |
| recognized_only | 643 | Forest +10s | 579 / 578 / 584 | 0.426947 / 0.410991 / 0.485366 | 578 | 0 | 6 | 59 |
| recognized_only | 643 | Forest +30s | 577 / 577 / 581 | 0.438873 / 0.442485 / 0.454077 | 576 | 1 | 5 | 61 |
| unresolved_only | 1029 | LR current | 1027 / 1026 / 1027 | 0.744048 / 0.741049 / 0.744048 | 1026 | 0 | 1 | 2 |
| unresolved_only | 1029 | Forest +10s | 1023 / 1023 / 1023 | 0.687179 / 0.687179 / 0.671677 | 1023 | 0 | 0 | 6 |
| unresolved_only | 1029 | Forest +30s | 1022 / 1022 / 1022 | 0.701338 / 0.695408 / 0.681122 | 1022 | 0 | 0 | 7 |
| mixed_context | 768 | LR current | 765 / 766 / 765 | 0.984467 / 0.989852 / 0.984467 | 765 | 1 | 0 | 2 |
| mixed_context | 768 | Forest +10s | 763 / 766 / 767 | 0.986830 / 0.992883 / 0.994973 | 766 | 0 | 1 | 1 |
| mixed_context | 768 | Forest +30s | 760 / 766 / 767 | 0.974488 / 0.995857 / 0.997910 | 766 | 0 | 1 | 1 |

| Model | AMiner-containing weak phase | Support | Both correct | Only semantics | Only control | Both wrong |
| --- | --- | --- | --- | --- | --- | --- |
| LR current | cracking | 43 | 11 | 0 | 0 | 32 |
| LR current | reverse_shell | 8 | 2 | 0 | 1 | 5 |
| LR current | network_scans | 1 | 0 | 0 | 0 | 1 |
| LR current | webshell | 11 | 8 | 0 | 0 | 3 |
| Forest +10s | cracking | 43 | 7 | 0 | 3 | 33 |
| Forest +10s | reverse_shell | 8 | 5 | 0 | 0 | 3 |
| Forest +10s | network_scans | 1 | 0 | 0 | 0 | 1 |
| Forest +10s | webshell | 11 | 4 | 0 | 0 | 7 |
| Forest +30s | cracking | 43 | 7 | 0 | 4 | 32 |
| Forest +30s | reverse_shell | 8 | 3 | 0 | 0 | 5 |
| Forest +30s | network_scans | 1 | 0 | 0 | 0 | 1 |
| Forest +30s | webshell | 11 | 3 | 0 | 0 | 8 |

| Model | Weak phase | Harrison support | Harrison correct: semantics / control | Other scenarios support | Other scenarios correct: semantics / control |
| --- | --- | --- | --- | --- | --- |
| LR current | cracking | 278 | 5 / 85 | 681 | 22 / 22 |
| LR current | reverse_shell | 5 | 2 / 2 | 15 | 2 / 3 |
| LR current | network_scans | 60 | 2 / 2 | 89 | 21 / 21 |
| LR current | webshell | 6 | 1 / 1 | 24 | 9 / 9 |
| Forest +10s | cracking | 278 | 128 / 12 | 681 | 30 / 24 |
| Forest +10s | reverse_shell | 5 | 2 / 2 | 15 | 4 / 5 |
| Forest +10s | network_scans | 60 | 0 / 26 | 89 | 22 / 22 |
| Forest +10s | webshell | 6 | 2 / 2 | 24 | 8 / 8 |
| Forest +30s | cracking | 278 | 23 / 38 | 681 | 31 / 35 |
| Forest +30s | reverse_shell | 5 | 3 / 3 | 15 | 4 / 4 |
| Forest +30s | network_scans | 60 | 16 / 15 | 89 | 21 / 22 |
| Forest +30s | webshell | 6 | 2 / 2 | 24 | 11 / 12 |

Actual context defines only diagnostic populations here: recognized-only, unresolved-only and mixed are disjoint and sum to the AMiner population. Zero-AMiner features are exactly zero for both representations, but refitting can still change predictions on such windows. Scenario-specific and population-specific per-phase metrics/matrices and secondary paired outcomes are saved in the compact JSON.

| Model | Secondary comparison | Both correct | Newly correct | Newly wrong | Both wrong |
| --- | --- | --- | --- | --- | --- |
| LR current | reference → semantics | 6090 | 348 | 87 | 1495 |
| LR current | reference → control | 6173 | 8 | 4 | 1835 |
| Forest +10s | reference → semantics | 6582 | 119 | 58 | 1261 |
| Forest +10s | reference → control | 6558 | 59 | 82 | 1321 |
| Forest +30s | reference → semantics | 6470 | 60 | 134 | 1356 |
| Forest +30s | reference → control | 6503 | 57 | 101 | 1359 |

## Allocation audit

Each fold uses the saved 42–43 semantic output columns. Integer training mass is stored before normalization, allowing exact reconstruction of proportions. Absent classes, including MISSING in these data, use UNSEEN; no absent observed class occurred. All 46,895 held-out AMiner alerts are conserved across the fractional allocations within rtol=1e-12, atol=1e-9.

| Held out | Columns | Training alerts | Absent training classes | Maximum test conservation error | Entropy class training proportions |
| --- | --- | --- | --- | --- | --- |
| fox | 42 | 37499 | MISSING | 5.68e-14 | EntropyDetector / web=1.000000 |
| harrison | 43 | 37391 | MISSING | 2.84e-14 | EntropyDetector / dns=0.187500; EntropyDetector / web=0.812500 |
| russellmitchell | 43 | 43451 | MISSING | 5.68e-14 | EntropyDetector / dns=0.187500; EntropyDetector / web=0.812500 |
| santos | 43 | 43463 | MISSING | 0 | EntropyDetector / dns=0.187500; EntropyDetector / web=0.812500 |
| shaw | 42 | 45966 | MISSING | 0 | EntropyDetector / dns=0.187500; EntropyDetector / web=0.812500 |
| wardbeck | 43 | 45950 | MISSING | 5.68e-14 | EntropyDetector / dns=0.181818; EntropyDetector / web=0.818182 |
| wheeler | 43 | 35559 | MISSING | 5.68e-14 | EntropyDetector / dns=0.181818; EntropyDetector / web=0.818182 |
| wilson | 43 | 38986 | MISSING | 5.68e-14 | EntropyDetector / dns=0.187500; EntropyDetector / web=0.812500 |

New comparison wall time: 62.202s, including compatibility checks, encoding, fitting and scoring. Allocation/build time summed across folds: 0.423s. Predictions: 3,290,774 bytes (ignored); metrics: 524,711 bytes; allocation audit: 42,364 bytes. Timing varies on a shared host.

## Predefined disagreement sample using existing evidence

For each model × weak true phase × semantic-only/control-only correct direction, select the minimum hash among windows already in the old rich inspection or semantic evidence ledger. Report all eligible and existing-evidence eligible counts, including empty strata. This intentionally reuses a bounded, nonrepresentative earlier evidence sample; no fresh raw extraction or favorable manual substitution. Fractional control columns below do not claim that those contexts actually occurred.

| Model | True phase | Correct side | Eligible all / with evidence | Identity: reference / semantics / control | Actual AMiner counts | Fractional control values | Original references; fingerprint |
| --- | --- | --- | --- | --- | --- | --- | --- |
| LR current | cracking | semantic_only | 0 / 0 | none | — | — | — |
| LR current | cracking | control_only | 80 / 1 | harrison/1644308251: cracking / dnsteal / cracking | no AMiner | all zero | harrison_wazuh.json:570071 (90bd9c44ebe7); harrison_wazuh.json:570072 (cdc0400df894) |
| LR current | reverse_shell | semantic_only | 0 / 0 | none | — | — | — |
| LR current | reverse_shell | control_only | 1 / 1 | russellmitchell/1642999045: reverse_shell / cracking / reverse_shell | EntropyDetector / web ×1; EventCountClusterDetector / web ×1; EventFrequencyDetector / web ×1 | EntropyDetector / dns=0.187500; EntropyDetector / web=0.812500; EventCountClusterDetector / dns=0.423077; EventCountClusterDetector / web=0.576923; EventFrequencyDetector / dns=0.428571; EventFrequencyDetector / web=0.571429 | russellmitchell_aminer.json:3881 (7820ae3f1595); russellmitchell_aminer.json:3883 (9ec076e82730); russellmitchell_aminer.json:3882 (aa866a6697a1) |
| LR current | network_scans | semantic_only | 0 / 0 | none | — | — | — |
| LR current | network_scans | control_only | 0 / 0 | none | — | — | — |
| LR current | webshell | semantic_only | 0 / 0 | none | — | — | — |
| LR current | webshell | control_only | 0 / 0 | none | — | — | — |
| Forest +10s | cracking | semantic_only | 127 / 3 | harrison/1644308557: network_scans / cracking / network_scans | no AMiner | all zero | harrison_wazuh.json:570198 (50549076f6eb); harrison_wazuh.json:570200 (dd9a3a1817f5); harrison_wazuh.json:570199 (494846d6c6c2) |
| Forest +10s | cracking | control_only | 5 / 1 | russellmitchell/1642996867: reverse_shell / reverse_shell / cracking | ValueRangeDetector / system_cpu ×1 | ValueRangeDetector / system_cpu=1.000000 | russellmitchell_aminer.json:3879 (926f3efdccf8) |
| Forest +10s | reverse_shell | semantic_only | 0 / 0 | none | — | — | — |
| Forest +10s | reverse_shell | control_only | 1 / 1 | santos/1642420691: cracking / privilege_escalation / reverse_shell | no AMiner | all zero | santos_wazuh.json:116662 (11a3bb60a304); santos_wazuh.json:116663 (7c5d6954c49f) |
| Forest +10s | network_scans | semantic_only | 0 / 0 | none | — | — | — |
| Forest +10s | network_scans | control_only | 26 / 0 | none | — | — | — |
| Forest +10s | webshell | semantic_only | 1 / 0 | none | — | — | — |
| Forest +10s | webshell | control_only | 1 / 1 | harrison/1644306972: webshell / dnsteal / webshell | no AMiner | all zero | harrison_wazuh.json:569374 (d48fcf897060); harrison_wazuh.json:569375 (1618c7f469b1) |
| Forest +30s | cracking | semantic_only | 7 / 0 | none | — | — | — |
| Forest +30s | cracking | control_only | 26 / 0 | none | — | — | — |
| Forest +30s | reverse_shell | semantic_only | 0 / 0 | none | — | — | — |
| Forest +30s | reverse_shell | control_only | 0 / 0 | none | — | — | — |
| Forest +30s | network_scans | semantic_only | 2 / 2 | wheeler/1643528158: network_scans / network_scans / dnsteal | no AMiner | all zero | wheeler_wazuh.json:151096 (c945d6fbd270); wheeler_wazuh.json:151100 (255cc978b63e); wheeler_wazuh.json:151099 (92574fade380) |
| Forest +30s | network_scans | control_only | 2 / 0 | none | — | — | — |
| Forest +30s | webshell | semantic_only | 0 / 0 | none | — | — | — |
| Forest +30s | webshell | control_only | 1 / 0 | none | — | — | — |

The seven selected cases were reviewed against the existing evidence. Harrison cracking 1644308251, Harrison webshell 1644306972 and Santos reverse_shell 1642420691 each contain only three Dovecot-success observations: the control is correct while actual semantics is wrong, with both new feature blocks zero. Harrison cracking 1644308557 has generic .biz DNS/IDS observations and favors actual semantics for +10s, also with both blocks zero. Wheeler network_scans 1643528158 has TLS/IDS observations and favors actual semantics for +30s. These are changes to fitted decision boundaries, not evidence of per-window semantic recognition.

Russellmitchell reverse_shell 1642999045 contains three web-class AMiner alerts (entropy, event frequency, count cluster). The control allocates fractional DNS as well as web values because of its training proportions; LR control matches reverse_shell, while actual semantics predicts cracking. These allocations are deliberately fictitious context mixtures, not asserted evidence. Russellmitchell cracking 1642996867 contains a CPU ValueRangeDetector: actual semantic and control appended values both equal one CPU count, yet the +10s predictions differ because their models were fitted differently elsewhere. Neither example establishes a causal mechanism or a label error.

## Consistently ordered pooled confusion matrices

Rows = true proxy labels; columns = predictions. Every representation and subset uses the same class order.

### B

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 107 | 0 | 515 | 107 | 2 | 149 | 1 | 2 | 63 | 13 |
| dirb | 3 | 4966 | 2 | 0 | 0 | 1 | 1 | 0 | 0 | 0 |
| dnsteal | 344 | 0 | 786 | 220 | 0 | 26 | 7 | 0 | 97 | 0 |
| network_scans | 12 | 0 | 65 | 23 | 0 | 38 | 4 | 0 | 6 | 1 |
| privilege_escalation | 5 | 0 | 13 | 1 | 37 | 2 | 0 | 2 | 0 | 0 |
| reverse_shell | 1 | 0 | 5 | 2 | 0 | 5 | 0 | 0 | 7 | 0 |
| service_scans | 18 | 0 | 6 | 16 | 0 | 47 | 62 | 0 | 5 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0 |
| webshell | 2 | 0 | 9 | 4 | 0 | 4 | 0 | 0 | 10 | 1 |
| wpscan | 2 | 0 | 8 | 1 | 0 | 1 | 1 | 0 | 1 | 173 |

### B_context

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 27 | 0 | 598 | 113 | 2 | 149 | 1 | 2 | 54 | 13 |
| dirb | 2 | 4965 | 3 | 0 | 0 | 1 | 2 | 0 | 0 | 0 |
| dnsteal | 12 | 0 | 1126 | 223 | 0 | 22 | 7 | 0 | 89 | 1 |
| network_scans | 0 | 0 | 79 | 23 | 0 | 38 | 4 | 0 | 4 | 1 |
| privilege_escalation | 0 | 0 | 18 | 1 | 37 | 2 | 0 | 2 | 0 | 0 |
| reverse_shell | 1 | 0 | 6 | 2 | 0 | 4 | 0 | 0 | 7 | 0 |
| service_scans | 1 | 0 | 23 | 16 | 0 | 47 | 63 | 0 | 4 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0 |
| webshell | 1 | 0 | 10 | 4 | 0 | 4 | 0 | 0 | 10 | 1 |
| wpscan | 0 | 0 | 8 | 1 | 0 | 1 | 1 | 0 | 1 | 175 |

### B_control

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 107 | 0 | 524 | 107 | 2 | 148 | 1 | 2 | 55 | 13 |
| dirb | 3 | 4966 | 2 | 0 | 0 | 1 | 1 | 0 | 0 | 0 |
| dnsteal | 343 | 0 | 790 | 224 | 0 | 26 | 7 | 0 | 90 | 0 |
| network_scans | 12 | 0 | 68 | 23 | 0 | 38 | 4 | 0 | 4 | 0 |
| privilege_escalation | 5 | 0 | 13 | 1 | 37 | 2 | 0 | 2 | 0 | 0 |
| reverse_shell | 1 | 0 | 5 | 2 | 0 | 5 | 0 | 0 | 7 | 0 |
| service_scans | 18 | 0 | 7 | 16 | 0 | 47 | 62 | 0 | 4 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0 |
| webshell | 2 | 0 | 9 | 4 | 0 | 4 | 0 | 0 | 10 | 1 |
| wpscan | 2 | 0 | 8 | 1 | 0 | 1 | 1 | 0 | 1 | 173 |

### D

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 71 | 0 | 668 | 133 | 11 | 38 | 7 | 4 | 25 | 2 |
| dirb | 1 | 4962 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 9 |
| dnsteal | 72 | 0 | 1242 | 117 | 4 | 11 | 6 | 5 | 23 | 0 |
| network_scans | 11 | 0 | 83 | 44 | 0 | 8 | 2 | 0 | 1 | 0 |
| privilege_escalation | 1 | 0 | 6 | 0 | 52 | 1 | 0 | 0 | 0 | 0 |
| reverse_shell | 1 | 0 | 6 | 2 | 2 | 6 | 1 | 0 | 2 | 0 |
| service_scans | 12 | 0 | 28 | 32 | 4 | 10 | 64 | 0 | 4 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 7 | 0 | 0 |
| webshell | 1 | 0 | 11 | 1 | 1 | 6 | 0 | 1 | 9 | 0 |
| wpscan | 0 | 0 | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 183 |

### D_context

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 158 | 0 | 659 | 54 | 11 | 26 | 6 | 3 | 40 | 2 |
| dirb | 1 | 4965 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 6 |
| dnsteal | 72 | 0 | 1234 | 125 | 4 | 13 | 4 | 5 | 23 | 0 |
| network_scans | 32 | 0 | 80 | 22 | 0 | 4 | 1 | 1 | 9 | 0 |
| privilege_escalation | 3 | 0 | 4 | 0 | 50 | 1 | 0 | 2 | 0 | 0 |
| reverse_shell | 1 | 0 | 6 | 1 | 2 | 6 | 1 | 0 | 3 | 0 |
| service_scans | 35 | 0 | 25 | 9 | 4 | 7 | 65 | 0 | 9 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 7 | 0 | 0 |
| webshell | 1 | 0 | 11 | 1 | 0 | 6 | 1 | 0 | 10 | 0 |
| wpscan | 0 | 0 | 2 | 0 | 0 | 0 | 1 | 0 | 0 | 184 |

### D_control

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 36 | 0 | 707 | 141 | 8 | 22 | 6 | 1 | 30 | 8 |
| dirb | 1 | 4966 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 5 |
| dnsteal | 44 | 0 | 1244 | 142 | 4 | 9 | 5 | 2 | 30 | 0 |
| network_scans | 7 | 0 | 89 | 48 | 0 | 0 | 2 | 0 | 3 | 0 |
| privilege_escalation | 1 | 0 | 7 | 0 | 50 | 1 | 0 | 1 | 0 | 0 |
| reverse_shell | 1 | 0 | 6 | 2 | 1 | 7 | 1 | 0 | 2 | 0 |
| service_scans | 9 | 0 | 37 | 35 | 5 | 1 | 64 | 0 | 3 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0 |
| webshell | 1 | 0 | 10 | 2 | 1 | 6 | 0 | 0 | 10 | 0 |
| wpscan | 0 | 0 | 2 | 0 | 0 | 0 | 1 | 0 | 0 | 184 |

### F

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 148 | 0 | 664 | 55 | 4 | 53 | 10 | 3 | 22 | 0 |
| dirb | 0 | 4961 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 |
| dnsteal | 150 | 0 | 1145 | 151 | 3 | 12 | 9 | 5 | 5 | 0 |
| network_scans | 20 | 0 | 77 | 29 | 0 | 12 | 9 | 0 | 2 | 0 |
| privilege_escalation | 0 | 0 | 2 | 0 | 53 | 0 | 5 | 0 | 0 | 0 |
| reverse_shell | 1 | 0 | 4 | 1 | 1 | 6 | 1 | 0 | 6 | 0 |
| service_scans | 28 | 0 | 18 | 23 | 4 | 12 | 66 | 0 | 3 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 7 | 0 | 0 |
| webshell | 0 | 0 | 4 | 0 | 0 | 7 | 0 | 1 | 15 | 3 |
| wpscan | 0 | 1 | 0 | 1 | 1 | 0 | 4 | 0 | 6 | 174 |

### F_context

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 54 | 0 | 723 | 72 | 6 | 80 | 9 | 1 | 14 | 0 |
| dirb | 0 | 4965 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| dnsteal | 151 | 0 | 1148 | 147 | 2 | 12 | 10 | 2 | 8 | 0 |
| network_scans | 6 | 0 | 79 | 37 | 0 | 18 | 9 | 0 | 0 | 0 |
| privilege_escalation | 0 | 0 | 1 | 0 | 56 | 0 | 1 | 2 | 0 | 0 |
| reverse_shell | 0 | 0 | 5 | 2 | 1 | 7 | 0 | 0 | 5 | 0 |
| service_scans | 9 | 0 | 31 | 26 | 4 | 16 | 66 | 0 | 2 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0 |
| webshell | 1 | 0 | 4 | 0 | 0 | 8 | 0 | 0 | 13 | 4 |
| wpscan | 0 | 1 | 0 | 1 | 1 | 0 | 2 | 0 | 6 | 176 |

### F_control

| True / predicted | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 73 | 0 | 714 | 72 | 7 | 73 | 4 | 2 | 12 | 2 |
| dirb | 0 | 4966 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7 |
| dnsteal | 141 | 0 | 1157 | 151 | 2 | 11 | 10 | 2 | 6 | 0 |
| network_scans | 6 | 0 | 79 | 37 | 0 | 18 | 9 | 0 | 0 | 0 |
| privilege_escalation | 0 | 0 | 2 | 0 | 56 | 0 | 1 | 1 | 0 | 0 |
| reverse_shell | 1 | 0 | 4 | 1 | 1 | 7 | 1 | 0 | 5 | 0 |
| service_scans | 8 | 0 | 30 | 27 | 5 | 15 | 66 | 0 | 3 | 0 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0 |
| webshell | 1 | 0 | 4 | 0 | 0 | 8 | 0 | 0 | 14 | 3 |
| wpscan | 0 | 1 | 1 | 0 | 1 | 0 | 2 | 0 | 6 | 176 |

## Interpretation and one next step

**This experiment does not establish a consistent benefit from the current semantic representation.** The control exceeds actual semantics in pooled F1 for both forests (0.542468 vs 0.520485 for +10s; 0.550199 vs 0.543090 for +30s) and in mean scenario F1 for all three models. LR actual semantics has a small pooled-F1 advantage (0.495632 vs 0.492316), but its higher correct count comes largely from dnsteal while cracking and reverse-shell recognition regress. This is mixed evidence, not proof that semantic distinctions are intrinsically useless or a reason to select a deployment model.

Relative to the control, LR actual semantics gains 257 correct windows: +336 dnsteal, −80 cracking and −1 reverse shell dominate. Harrison supplies +246 of that net gain. Forest +10s actual semantics gains 84 correct windows but loses pooled/mean F1: cracking improves 36→158/959, while network scans fall 48→22/149 and reverse shell falls 7→6/20. Harrison supplies +62 net correct, +116 cracking and all 26 scan losses; Wilson contributes +29 net correct, offset by losses elsewhere. Forest +30s actual semantics loses 30 correct windows, including 19 cracking and one webshell; Harrison accounts for −22.

The precision/recall tradeoffs matter. +10s semantic cracking improves both precision (0.360000→0.521452) and recall (0.037539→0.164755), but incorrect cracking assignments rise 64→145 and most cracking windows remain missed. Its scan precision and recall both decline (0.129730→0.103774; 0.322148→0.147651). +30s semantic cracking precision and recall both fall (0.317391→0.244344; 0.076121→0.056309); reverse-shell recall ties while precision falls (0.053030→0.049645). LR semantic cracking precision rises while recall collapses (0.111575→0.028154). Fewer or more phase assignments alone is not success.

Actual semantics improves scenario macro F1 over control in 4/8 LR folds, 1/8 +10s folds and 4/8 +30s folds. On the 2,440 AMiner-containing windows, semantic-only/control-only successes are 13/2 for LR, 0/7 for +10s, and 1/6 for +30s. On 5,580 non-AMiner windows, net semantic changes are +246/+91/−25. Among AMiner-containing weak-phase windows, there are **zero semantic-only correct cases across all three models**; the control alone gets one reverse-shell case for LR, three cracking cases for +10s and four cracking cases for +30s. Supports here are only 43 cracking, eight reverse-shell, one network-scan and 11 webshell windows. This is especially weak evidence for evaluating semantic scan detection.

The control reproduces or exceeds several earlier aggregate improvements despite adding no per-window information. Actual semantics still changes predictions, but matching dimensions does not isolate information content perfectly: correlated columns, fractional versus sparse integer distributions, log1p transformations and different learned trees remain possible explanations. One seed and repeated development scenarios cannot separate these conclusively. No reliable universal semantic advantage is demonstrated.

**One next experiment:** a pre-registered paired seed-robustness replication of the two forest **actual-semantic versus class-only** comparisons, using a small fixed seed list declared before execution and reporting every seed and scenario. Keep mappings, folds, allocations, horizons and hyperparameters frozen; do not choose a winning seed. This tests whether the concentrated, opposing cracking/scan changes persist across random tree construction before investing in a more complex representation. It has not been run; no further variants were tried here.

## Verification and limits

Independent validation checked 24,060 new predictions and 48,120 reused predictions, 126 scored populations, eight allocation fits, all 24 new-fold preprocessing audits, exact old-feature digests, matched dimensions/order, paired outcomes and deterministic existing-evidence selection. No model refits were used for validation.

The stable implementation passed all 176 tests in 9.49 seconds: 161 existing plus 15 new focused cases. The 15 new cases also passed before control scoring. compileall, pip check and git diff --check passed. The isolated reproduction layout and frozen protocol hashes were checked without repeating fits.

Passing software tests establishes implementation consistency, not predictive accuracy. No baseline or semantic refits, new raw extraction/metadata inspection, seed search, tuning, new history, relabeling, incident-card/viewer/priority changes or model integration occurred. Historical references are unchanged. Attack-time labels remain proxies; unmatched windows remain unlabeled, not benign. No confirmed malicious-alert detection, calibrated risk or benign false-positive claim.

## Reproduction commands

Validate completed outputs without fitting again, from the repository root:

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_control.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_aminer_control.py
```

For a full reproduction of only the 24 control fits, choose a nonexistent destination outside the repository. The helper copies code and compact references, symlinks immutable input artifacts and the environment, and performs no extraction or fitting itself:

```bash
.venv/bin/python scripts/prepare_aminer_control_reproduction.py /tmp/aminer-control-reproduction
cd /tmp/aminer-control-reproduction
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python scripts/prepare_aminer_control.py
.venv/bin/python scripts/compare_aminer_control.py
.venv/bin/python scripts/validate_aminer_control.py
.venv/bin/python scripts/report_aminer_control.py
```

On a first run with both prior reference sets present and no control results, the final four commands can run directly in the repository. The preparation command refuses protocol changes; fitting refuses existing control outputs. Missing or incompatible inputs fail rather than weaken provenance checks. Full predictions remain Git-ignored; no models or large feature tables are saved. Runtime fields can vary. The renderer does not run tests; `--test-summary` may record an actually observed result.
