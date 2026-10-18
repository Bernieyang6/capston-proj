# AMiner semantic context: controlled development comparison

Measured October 18, 2026. **One predefined representation, 24 new fits, no reference refits.** The eight scenarios have already guided development; this is not independent final validation.

The hypothesis receives limited, mixed support. All three pooled macro-F1 values rise slightly, but LR's mean scenario F1 falls; Forest +30s loses 74 correct windows. Weak-phase regressions remain substantial. Most correctness changes occur in windows with no current AMiner alerts, so the results do not establish that the new semantic distinctions themselves explain the aggregate changes.

## What changed and what was reused

The [pre-score analysis](AMINER_CONTEXT_ANALYSIS.md) and [protocol](aminer_context_protocol.json) freeze exact descriptor/type/persistence rules mapping to web, DNS, audit and CPU/system contexts. Generic new-event-type observations remain unknown. Names and basenames are mapping inputs only; no component IDs, arbitrary names, paths, entity values, payload text or attack subtypes become feature categories. Missing and conflicting metadata have explicit bins. The mapping is supported by metadata and representative parser fields, not a separately obtained configuration repository; portability remains unverified.

Reused: hash-validated current-window observations, metadata inventory, earlier inspected examples, temporal arrays, all 8,020 labels/identities, eight scenario folds, training-only rich vocabularies, model parameters and B/D/F predictions. The existing strict source/implementation verifier passed; the rich receipt matches the saved metrics, predictions and checker. Earlier raw conservation and AMiner end-of-second availability audits were reused through unchanged input hashes. No raw reconstruction, old report regeneration or baseline fit was performed.

New work: map current AMiner observations, inspect 27 previously unrepresented component descriptions using original records (7 representatives reused), fit three variants across eight folds, independently verify saved results, and reconcile 6 selected outcome windows to original records. Source object locators/fingerprints are in the mapping and example audits; raw extracts and complete predictions remain Git-ignored.

Append class × context counts while retaining every preexisting rich/current/history column. Each current AMiner record contributes exactly once. There is no context history. Recognized combinations use training-window frequency (minimum two, cap 64, lexical tie-break/order). Thirty fixed class × missing/unknown/ambiguous bins plus UNSEEN preserve unresolved states; most are zero in this dataset. Only 11–12 recognized combinations qualify per fold, giving 42–43 appended columns. The full schema inventory is not the learned vocabulary.

LR keeps C=1, balanced weights, lbfgs, max_iter=5000, seed=0, log1p and training-only column scaling; every old rich column's scaler statistics match. Forests keep 200 trees, depth 12, min_samples_leaf=2, balanced weights, seed=0 and n_jobs=1 with raw counts. max_features remains sqrt, but its effective width changes with appended columns, including fixed bins. Added correlated columns can also change LR's effective regularization. No model search or retuning occurred.

## Before and after

| Model | Correct before → after / 8020 | Accuracy before → after | Pooled macro F1 before → after | Mean scenario F1 before → after |
| --- | --- | --- | --- | --- |
| Enriched LR | 6177 → 6438 | 0.770200 → 0.802743 | 0.491339 → 0.495632 | 0.551974 → 0.547346 |
| Enriched Forest +10s | 6640 → 6701 | 0.827930 → 0.835536 | 0.515245 → 0.520485 | 0.532330 → 0.537023 |
| Enriched Forest +30s | 6604 → 6530 | 0.823441 → 0.814214 | 0.533245 → 0.543090 | 0.538416 → 0.560746 |

B/D/F are the most recent enriched references, not the original broad-count models. Suffix `_context` denotes the new variant. Macro F1 averages over classes with positive true support; absent true classes have null P/R/F1, while their prediction columns remain. Mean scenario F1 weights eight folds equally. Nearby windows are correlated; point estimates do not imply statistical significance.

| Phase (support) | Enriched LR | Enriched Forest +10s | Enriched Forest +30s |
| --- | --- | --- | --- |
| cracking (959) | 107 → 27 | 71 → 158 | 148 → 54 |
| dirb (4973) | 4966 → 4965 | 4962 → 4965 | 4961 → 4965 |
| dnsteal (1480) | 786 → 1126 | 1242 → 1234 | 1145 → 1148 |
| network_scans (149) | 23 → 23 | 44 → 22 | 29 → 37 |
| privilege_escalation (60) | 37 → 37 | 52 → 50 | 53 → 56 |
| reverse_shell (20) | 5 → 4 | 6 → 6 | 6 → 7 |
| service_scans (154) | 62 → 63 | 64 → 65 | 66 → 66 |
| service_stop (8) | 8 → 8 | 7 → 7 | 7 → 8 |
| webshell (30) | 10 → 10 | 9 → 10 | 15 → 13 |
| wpscan (187) | 173 → 175 | 183 → 184 | 174 → 176 |

LR gains 340 dnsteal windows while losing 80 cracking windows and one reverse-shell window. Forest +10s gains 87 cracking windows but loses 22 network scans. Forest +30s loses 94 cracking windows while gaining eight network scans and one reverse shell. Aggregate accuracy or a small pooled-F1 gain does not resolve weak phases.

| Phase | Configuration | Correct / true | Predicted | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| cracking | B | 107/959 | 494 | 0.216599 | 0.111575 | 0.147281 |
| cracking | B_context | 27/959 | 44 | 0.613636 | 0.028154 | 0.053838 |
| cracking | D | 71/959 | 170 | 0.417647 | 0.074035 | 0.125775 |
| cracking | D_context | 158/959 | 303 | 0.521452 | 0.164755 | 0.250396 |
| cracking | F | 148/959 | 347 | 0.426513 | 0.154327 | 0.226646 |
| cracking | F_context | 54/959 | 221 | 0.244344 | 0.056309 | 0.091525 |
| dirb | B | 4966/4973 | 4966 | 1.000000 | 0.998592 | 0.999296 |
| dirb | B_context | 4965/4973 | 4965 | 1.000000 | 0.998391 | 0.999195 |
| dirb | D | 4962/4973 | 4962 | 1.000000 | 0.997788 | 0.998893 |
| dirb | D_context | 4965/4973 | 4965 | 1.000000 | 0.998391 | 0.999195 |
| dirb | F | 4961/4973 | 4962 | 0.999798 | 0.997587 | 0.998691 |
| dirb | F_context | 4965/4973 | 4966 | 0.999799 | 0.998391 | 0.999094 |
| dnsteal | B | 786/1480 | 1409 | 0.557842 | 0.531081 | 0.544133 |
| dnsteal | B_context | 1126/1480 | 1871 | 0.601817 | 0.760811 | 0.672038 |
| dnsteal | D | 1242/1480 | 2046 | 0.607038 | 0.839189 | 0.704481 |
| dnsteal | D_context | 1234/1480 | 2021 | 0.610589 | 0.833784 | 0.704941 |
| dnsteal | F | 1145/1480 | 1914 | 0.598224 | 0.773649 | 0.674720 |
| dnsteal | F_context | 1148/1480 | 1991 | 0.576595 | 0.775676 | 0.661481 |
| network_scans | B | 23/149 | 374 | 0.061497 | 0.154362 | 0.087954 |
| network_scans | B_context | 23/149 | 383 | 0.060052 | 0.154362 | 0.086466 |
| network_scans | D | 44/149 | 329 | 0.133739 | 0.295302 | 0.184100 |
| network_scans | D_context | 22/149 | 212 | 0.103774 | 0.147651 | 0.121884 |
| network_scans | F | 29/149 | 260 | 0.111538 | 0.194631 | 0.141809 |
| network_scans | F_context | 37/149 | 285 | 0.129825 | 0.248322 | 0.170507 |
| privilege_escalation | B | 37/60 | 39 | 0.948718 | 0.616667 | 0.747475 |
| privilege_escalation | B_context | 37/60 | 39 | 0.948718 | 0.616667 | 0.747475 |
| privilege_escalation | D | 52/60 | 76 | 0.684211 | 0.866667 | 0.764706 |
| privilege_escalation | D_context | 50/60 | 72 | 0.694444 | 0.833333 | 0.757576 |
| privilege_escalation | F | 53/60 | 67 | 0.791045 | 0.883333 | 0.834646 |
| privilege_escalation | F_context | 56/60 | 70 | 0.800000 | 0.933333 | 0.861538 |
| reverse_shell | B | 5/20 | 273 | 0.018315 | 0.250000 | 0.034130 |
| reverse_shell | B_context | 4/20 | 268 | 0.014925 | 0.200000 | 0.027778 |
| reverse_shell | D | 6/20 | 80 | 0.075000 | 0.300000 | 0.120000 |
| reverse_shell | D_context | 6/20 | 63 | 0.095238 | 0.300000 | 0.144578 |
| reverse_shell | F | 6/20 | 102 | 0.058824 | 0.300000 | 0.098361 |
| reverse_shell | F_context | 7/20 | 141 | 0.049645 | 0.350000 | 0.086957 |
| service_scans | B | 62/154 | 76 | 0.815789 | 0.402597 | 0.539130 |
| service_scans | B_context | 63/154 | 78 | 0.807692 | 0.409091 | 0.543103 |
| service_scans | D | 64/154 | 82 | 0.780488 | 0.415584 | 0.542373 |
| service_scans | D_context | 65/154 | 80 | 0.812500 | 0.422078 | 0.555556 |
| service_scans | F | 66/154 | 104 | 0.634615 | 0.428571 | 0.511628 |
| service_scans | F_context | 66/154 | 97 | 0.680412 | 0.428571 | 0.525896 |
| service_stop | B | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | B_context | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | D | 7/8 | 17 | 0.411765 | 0.875000 | 0.560000 |
| service_stop | D_context | 7/8 | 18 | 0.388889 | 0.875000 | 0.538462 |
| service_stop | F | 7/8 | 16 | 0.437500 | 0.875000 | 0.583333 |
| service_stop | F_context | 8/8 | 13 | 0.615385 | 1.000000 | 0.761905 |
| webshell | B | 10/30 | 189 | 0.052910 | 0.333333 | 0.091324 |
| webshell | B_context | 10/30 | 169 | 0.059172 | 0.333333 | 0.100503 |
| webshell | D | 9/30 | 64 | 0.140625 | 0.300000 | 0.191489 |
| webshell | D_context | 10/30 | 94 | 0.106383 | 0.333333 | 0.161290 |
| webshell | F | 15/30 | 59 | 0.254237 | 0.500000 | 0.337079 |
| webshell | F_context | 13/30 | 48 | 0.270833 | 0.433333 | 0.333333 |
| wpscan | B | 173/187 | 188 | 0.920213 | 0.925134 | 0.922667 |
| wpscan | B_context | 175/187 | 191 | 0.916230 | 0.935829 | 0.925926 |
| wpscan | D | 183/187 | 194 | 0.943299 | 0.978610 | 0.960630 |
| wpscan | D_context | 184/187 | 192 | 0.958333 | 0.983957 | 0.970976 |
| wpscan | F | 174/187 | 189 | 0.920635 | 0.930481 | 0.925532 |
| wpscan | F_context | 176/187 | 188 | 0.936170 | 0.941176 | 0.938667 |

Cracking: LR recall falls from 11.16% to 2.82% despite higher precision; Forest +10s recall rises to 16.48%, with wrong cracking assignments increasing 99→145; Forest +30s recall falls to 5.63%. Reverse shell: Forest +30s recognizes one more window (6→7/20) but wrong assignments grow 96→134, reducing precision to 4.96%. Network scans: Forest +10s loses 22/149 correct windows despite fewer incoming errors; Forest +30s gains eight but still makes 248 incorrect scan assignments. Webshell: +10s recognizes one more window but wrong assignments rise 55→84; +30s loses two. Sparse support (20 reverse-shell and 30 webshell windows) makes single-window changes consequential.

## Paired outcomes and scenario breadth

| Variant | Both correct | Corrected | Regressed | Both wrong |
| --- | --- | --- | --- | --- |
| B_context | 6090 | 348 | 87 | 1495 |
| D_context | 6582 | 119 | 58 | 1261 |
| F_context | 6470 | 60 | 134 | 1356 |

| Variant | Weak phase | Both correct | Corrected | Regressed | Both wrong | Wrong assignments into phase before → after | Corrected from | Regressed to |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B_context | cracking | 27 | 0 | 80 | 852 | 387 → 17 | {} | {'dnsteal': 80} |
| B_context | reverse_shell | 4 | 0 | 1 | 15 | 268 → 264 | {} | {'cracking': 1} |
| B_context | network_scans | 23 | 0 | 0 | 126 | 351 → 360 | {} | {} |
| B_context | webshell | 10 | 0 | 0 | 20 | 179 → 159 | {} | {} |
| D_context | cracking | 56 | 102 | 15 | 786 | 99 → 145 | {'dnsteal': 16, 'network_scans': 83, 'reverse_shell': 2, 'webshell': 1} | {'dnsteal': 11, 'network_scans': 1, 'privilege_escalation': 1, 'webshell': 2} |
| D_context | reverse_shell | 6 | 0 | 0 | 14 | 74 → 57 | {} | {} |
| D_context | network_scans | 22 | 0 | 22 | 105 | 285 → 190 | {} | {'cracking': 22} |
| D_context | webshell | 8 | 2 | 1 | 19 | 55 → 84 | {'dnsteal': 1, 'reverse_shell': 1} | {'dnsteal': 1} |
| F_context | cracking | 50 | 4 | 98 | 807 | 199 → 167 | {'network_scans': 2, 'reverse_shell': 2} | {'dnsteal': 54, 'network_scans': 15, 'reverse_shell': 28, 'webshell': 1} |
| F_context | reverse_shell | 6 | 1 | 0 | 13 | 96 → 134 | {'webshell': 1} | {} |
| F_context | network_scans | 28 | 9 | 1 | 111 | 231 → 248 | {'cracking': 4, 'dnsteal': 3, 'webshell': 2} | {'dnsteal': 1} |
| F_context | webshell | 13 | 0 | 2 | 15 | 44 → 35 | {} | {'cracking': 1, 'wpscan': 1} |

| Scenario | B correct; macro F1 | B_context correct; macro F1 | D correct; macro F1 | D_context correct; macro F1 | F correct; macro F1 | F_context correct; macro F1 |
| --- | --- | --- | --- | --- | --- | --- |
| fox | 1305/1433; 0.600703 | 1306/1433; 0.599027 | 1305/1433; 0.568105 | 1306/1433; 0.582992 | 1300/1433; 0.561211 | 1299/1433; 0.563109 |
| harrison | 1760/2586; 0.369741 | 2007/2586; 0.406442 | 2096/2586; 0.428599 | 2163/2586; 0.434529 | 2033/2586; 0.419714 | 1965/2586; 0.489940 |
| russellmitchell | 186/210; 0.779963 | 186/210; 0.677844 | 183/210; 0.625860 | 185/210; 0.641956 | 183/210; 0.625896 | 185/210; 0.644583 |
| santos | 198/379; 0.507092 | 201/379; 0.515390 | 196/379; 0.559092 | 193/379; 0.528146 | 210/379; 0.590939 | 206/379; 0.586364 |
| shaw | 63/180; 0.492102 | 63/180; 0.492102 | 61/180; 0.362002 | 66/180; 0.367711 | 61/180; 0.416779 | 62/180; 0.438580 |
| wardbeck | 41/189; 0.492768 | 47/189; 0.506058 | 50/189; 0.480435 | 45/189; 0.481228 | 46/189; 0.476787 | 49/189; 0.494412 |
| wheeler | 1079/1128; 0.649614 | 1082/1128; 0.655529 | 1079/1128; 0.678909 | 1081/1128; 0.706874 | 1076/1128; 0.599174 | 1080/1128; 0.653112 |
| wilson | 1545/1915; 0.523806 | 1546/1915; 0.526375 | 1670/1915; 0.555634 | 1662/1915; 0.552747 | 1695/1915; 0.616829 | 1684/1915; 0.615864 |

| Scenario | Variant | Corrected | Regressed | Net correct | Cracking corrected/regressed | Reverse corrected/regressed | Scan corrected/regressed | Webshell corrected/regressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| fox | B_context | 1 | 0 | 1 | 0/0 | 0/0 | 0/0 | 0/0 |
| fox | D_context | 2 | 1 | 1 | 1/1 | 0/0 | 0/0 | 0/0 |
| fox | F_context | 2 | 3 | -1 | 0/3 | 0/0 | 2/0 | 0/0 |
| harrison | B_context | 327 | 80 | 247 | 0/80 | 0/0 | 0/0 | 0/0 |
| harrison | D_context | 101 | 34 | 67 | 97/9 | 0/0 | 0/22 | 1/1 |
| harrison | F_context | 42 | 110 | -68 | 1/85 | 0/0 | 6/1 | 0/0 |
| russellmitchell | B_context | 1 | 1 | 0 | 0/0 | 0/1 | 0/0 | 0/0 |
| russellmitchell | D_context | 2 | 0 | 2 | 1/0 | 0/0 | 0/0 | 0/0 |
| russellmitchell | F_context | 2 | 0 | 2 | 1/0 | 0/0 | 0/0 | 0/0 |
| santos | B_context | 8 | 5 | 3 | 0/0 | 0/0 | 0/0 | 0/0 |
| santos | D_context | 2 | 5 | -3 | 0/2 | 0/0 | 0/0 | 0/0 |
| santos | F_context | 2 | 6 | -4 | 0/3 | 1/0 | 0/0 | 0/1 |
| shaw | B_context | 0 | 0 | 0 | 0/0 | 0/0 | 0/0 | 0/0 |
| shaw | D_context | 5 | 0 | 5 | 0/0 | 0/0 | 0/0 | 0/0 |
| shaw | F_context | 1 | 0 | 1 | 0/0 | 0/0 | 0/0 | 0/0 |
| wardbeck | B_context | 6 | 0 | 6 | 0/0 | 0/0 | 0/0 | 0/0 |
| wardbeck | D_context | 2 | 7 | -5 | 1/2 | 0/0 | 0/0 | 0/0 |
| wardbeck | F_context | 5 | 2 | 3 | 2/1 | 0/0 | 0/0 | 0/1 |
| wheeler | B_context | 4 | 1 | 3 | 0/0 | 0/0 | 0/0 | 0/0 |
| wheeler | D_context | 2 | 0 | 2 | 0/0 | 0/0 | 0/0 | 1/0 |
| wheeler | F_context | 4 | 0 | 4 | 0/0 | 0/0 | 1/0 | 0/0 |
| wilson | B_context | 1 | 0 | 1 | 0/0 | 0/0 | 0/0 | 0/0 |
| wilson | D_context | 3 | 11 | -8 | 2/1 | 0/0 | 0/0 | 0/0 |
| wilson | F_context | 2 | 13 | -11 | 0/6 | 0/0 | 0/0 | 0/0 |

Scenario macro F1 improves in 5/8 LR folds (two regress, one ties) and 6/8 folds for each forest. Correct-count effects concentrate in Harrison: +247 of LR's net +261; +67 versus Forest +10s's net +61 after losses elsewhere; −68 of Forest +30s's net −74. Forest +10s corrects 97 cracking windows in Harrison but regresses nine there, and all 22 scan regressions occur there. LR's 80 cracking regressions all occur in Harrison. Broad macro-F1 improvement does not imply broad weak-phase recovery.

## Predefined AMiner populations

| Population | Windows | Variant | Correct before → after | Macro F1 before → after | Both correct | Corrected | Regressed | Both wrong |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| with_aminer | 2440 | B_context | 2375 → 2386 | 0.571825 → 0.644457 | 2373 | 13 | 2 | 52 |
| with_aminer | 2440 | D_context | 2365 → 2367 | 0.509011 → 0.507987 | 2363 | 4 | 2 | 71 |
| with_aminer | 2440 | F_context | 2359 → 2365 | 0.511798 → 0.529954 | 2356 | 9 | 3 | 72 |
| without_aminer | 5580 | B_context | 3802 → 4052 | 0.278832 → 0.281158 | 3717 | 335 | 85 | 1443 |
| without_aminer | 5580 | D_context | 4275 → 4334 | 0.411235 → 0.423481 | 4219 | 115 | 56 | 1190 |
| without_aminer | 5580 | F_context | 4245 → 4165 | 0.426653 → 0.423887 | 4114 | 51 | 131 | 1284 |
| recognized_only | 643 | B_context | 583 → 594 | 0.500732 → 0.589786 | 582 | 12 | 1 | 48 |
| recognized_only | 643 | D_context | 579 → 578 | 0.426947 → 0.410991 | 577 | 1 | 2 | 63 |
| recognized_only | 643 | F_context | 577 → 577 | 0.438873 → 0.442485 | 574 | 3 | 3 | 63 |
| unresolved_only | 1029 | B_context | 1027 → 1026 | 0.744048 → 0.741049 | 1026 | 0 | 1 | 2 |
| unresolved_only | 1029 | D_context | 1023 → 1023 | 0.687179 → 0.687179 | 1023 | 0 | 0 | 6 |
| unresolved_only | 1029 | F_context | 1022 → 1022 | 0.701338 → 0.695408 | 1022 | 0 | 0 | 7 |
| mixed_context | 768 | B_context | 765 → 766 | 0.984467 → 0.989852 | 765 | 1 | 0 | 2 |
| mixed_context | 768 | D_context | 763 → 766 | 0.986830 → 0.992883 | 763 | 3 | 0 | 2 |
| mixed_context | 768 | F_context | 760 → 766 | 0.974488 → 0.995857 | 760 | 6 | 0 | 2 |

Of 8,020 windows, 2,440 contain AMiner and 5,580 do not. Within AMiner, 643 are recognized-only, 1,029 unresolved-only and 768 mixed. AMiner-containing net gains are only +11/+2/+6 for LR/+10s/+30s; non-AMiner net changes are +250/+59/−80. These are valid fitted-model effects: new zero-valued columns at prediction time do not force a model trained on additional information to reproduce its old prediction. They do limit causal attribution to semantic recognition.

## Deterministic corrected/regressed examples

The protocol selects one minimum-hash AMiner-containing example per model × weak true phase × direction. Availability counts below include empty strata; no favorable examples were substituted. Actual current counts are taken from the saved observations and independently reconciled to raw AMiner records. Full-source hashes plus one-based object positions and payload fingerprints provide traceability.

| Variant | True phase | Outcome | Available | Selected identity and prediction | Actual current context counts | Original object; fingerprint |
| --- | --- | --- | --- | --- | --- | --- |
| B_context | cracking | corrected | 0 | none | — | — |
| B_context | cracking | regressed | 0 | none | — | — |
| B_context | reverse_shell | corrected | 0 | none | — | — |
| B_context | reverse_shell | regressed | 1 | russellmitchell/1642999045: reverse_shell → cracking | EntropyDetector / web ×1; EventCountClusterDetector / web ×1; EventFrequencyDetector / web ×1 | russellmitchell_aminer.json:3881 (7820ae3f1595); russellmitchell_aminer.json:3882 (aa866a6697a1); russellmitchell_aminer.json:3883 (9ec076e82730) |
| B_context | network_scans | corrected | 0 | none | — | — |
| B_context | network_scans | regressed | 0 | none | — | — |
| B_context | webshell | corrected | 0 | none | — | — |
| B_context | webshell | regressed | 0 | none | — | — |
| D_context | cracking | corrected | 1 | russellmitchell/1642997677: reverse_shell → cracking | MatchValueAverageChangeDetector / system_cpu ×1 | russellmitchell_aminer.json:3880 (52301ac26cf2) |
| D_context | cracking | regressed | 0 | none | — | — |
| D_context | reverse_shell | corrected | 0 | none | — | — |
| D_context | reverse_shell | regressed | 0 | none | — | — |
| D_context | network_scans | corrected | 0 | none | — | — |
| D_context | network_scans | regressed | 0 | none | — | — |
| D_context | webshell | corrected | 0 | none | — | — |
| D_context | webshell | regressed | 0 | none | — | — |
| F_context | cracking | corrected | 1 | russellmitchell/1642996867: reverse_shell → cracking | ValueRangeDetector / system_cpu ×1 | russellmitchell_aminer.json:3879 (926f3efdccf8) |
| F_context | cracking | regressed | 1 | wilson/1644232863: cracking → webshell | EntropyDetector / web ×1 | wilson_aminer.json:8786 (1024d56c2c82) |
| F_context | reverse_shell | corrected | 1 | santos/1642420684: webshell → reverse_shell | EntropyDetector / web ×1 | santos_aminer.json:4162 (25e722a6d4e7) |
| F_context | reverse_shell | regressed | 0 | none | — | — |
| F_context | network_scans | corrected | 0 | none | — | — |
| F_context | network_scans | regressed | 0 | none | — | — |
| F_context | webshell | corrected | 0 | none | — | — |
| F_context | webshell | regressed | 1 | wardbeck/1642939956: webshell → cracking | EventCountClusterDetector / web ×1 | wardbeck_aminer.json:2961 (7a9e3daca8fc) |

Russellmitchell cracking corrections (+10s at 1642997677 and +30s at 1642996867) coincide with CPU observations. However, those detector classes already uniquely described CPU in this inventory, so their added context columns carry redundant information: these corrections do not demonstrate newly recovered semantics. Santos reverse_shell 1642420684 changes webshell→reverse_shell with one web-entropy alert, while Wilson cracking 1644232863 changes cracking→webshell with the same class/context count. Russellmitchell reverse_shell 1642999045 regresses to cracking for LR despite three web detectors; Wardbeck webshell 1642939956 regresses to cracking for +30s with a web count-cluster alert. Context describes the monitored activity, not a unique phase; proposed mechanisms remain hypotheses.

## Unknown context, dimensions and runtime

All 46,895 current AMiner alerts are conserved. Context totals: `{'audit': 133, 'dns': 83, 'unknown': 6164, 'web': 40501, 'system_cpu': 14}`. Unknown context is 6,164/46,895 (13.14%); missing and ambiguous are zero here, not omitted from the representation. Unseen recognized class/context categories are a separate vocabulary issue. Some categories occur in all scenarios in the full inventory but are absent from other scenarios' **labeled training windows**.

| Held-out scenario | New columns | AMiner alerts | Unknown context | Unknown rate | Missing | Ambiguous | Unseen recognized alerts | Filtered alerts | OOV windows |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| fox | 42 | 9396 | 1422 | 0.151341 | 0 | 0 | 6 | 0 | 2 |
| harrison | 43 | 9504 | 1402 | 0.147517 | 0 | 0 | 0 | 0 | 0 |
| russellmitchell | 43 | 3444 | 185 | 0.053717 | 0 | 0 | 0 | 0 | 0 |
| santos | 43 | 3432 | 89 | 0.025932 | 0 | 0 | 0 | 0 | 0 |
| shaw | 42 | 929 | 51 | 0.054898 | 0 | 0 | 62 | 0 | 13 |
| wardbeck | 43 | 945 | 128 | 0.135450 | 0 | 0 | 0 | 0 | 0 |
| wheeler | 43 | 11336 | 1431 | 0.126235 | 0 | 0 | 0 | 0 | 0 |
| wilson | 43 | 7909 | 1456 | 0.184094 | 0 | 0 | 0 | 0 | 0 |

| Configuration | Total columns | Fit seconds | Predict seconds | Timing provenance |
| --- | --- | --- | --- | --- |
| B | 72–74 | 18.119845 | 0.012412 | previous experiment; reused |
| B_context | 115–117 | 29.013920 | 0.016316 | new eight-fold total |
| D | 93–95 | 7.166301 | 0.229890 | previous experiment; reused |
| D_context | 136–138 | 7.128483 | 0.228958 | new eight-fold total |
| F | 93–95 | 7.383942 | 0.226745 | previous experiment; reused |
| F_context | 136–138 | 7.287702 | 0.224415 | new eight-fold total |

New comparison wall time: 59.839 seconds, including input verification, encoding, fitting and scoring. New fold vocabulary construction totals 0.517 seconds. Full prediction output: 3,289,820 bytes; compact metrics: 391,215 bytes. Reference runtimes are historical, not matched machine benchmarks. Shared-host timing and serialization costs can vary.

## Consistently ordered confusion matrices

Rows are true proxy labels; columns are predicted labels. Order: `cracking, dirb, dnsteal, network_scans, privilege_escalation, reverse_shell, service_scans, service_stop, webshell, wpscan`. The machine-readable metrics also contain ordered matrices for every scenario and diagnostic population.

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

## Validation and limitations

Independent checks passed for 24,060 new and 24,060 reused predictions, 84 scored populations, all eight training-only context vocabularies, all 24 new fold preprocessing/weight audits, exact old-column digests, diagnostic partitions and paired error counts. All 8,020 identities/labels and 46,895 AMiner counts are conserved. Six selected outcome windows were reconciled to raw records with eight representative locators. Mapping/source hashes and the frozen pre-score protocol match.

The stable implementation passed the full existing/new suite once: 161 tests in 9.45 seconds (145 existing plus 16 new). The 16 focused new cases also passed before scoring. compileall, pip check and git diff --check passed. These software checks do not establish predictive accuracy.

Software checks establish implementation consistency, not model accuracy. Not performed: baseline refits, full raw reconstruction, new history extraction, hyperparameter search, additional feature variants, independent external-scenario validation, model selection/deployment, incident-card integration, relabeling or benign labeling. No changes to cards, grouping, summaries, viewer or priority scoring.

These repeated development scenarios, correlated windows, sparse phases, exact-description mapping and unmeasured ingestion latency limit generalization. Attack-time proxy labels describe active intervals, not proof that each alert was caused by the attack. Generic background observations may be unrelated. Unlabeled windows remain unlabeled; no benign false-positive rate or confirmed malicious-alert detection is claimed.

**One next experiment:** run a dimension-matched **class-only control** for the same three enriched references. Replace the appended semantic counts with allocations derived only from each current AMiner class total and training-fold class/context proportions, keeping the same column count, folds, model settings and preprocessing. This deliberately adds no per-window context information. Comparing it with this frozen semantic variant would test whether changes mostly follow redundant representation/regularization and forest feature sampling, rather than the monitored-context distinction. The concentration of changes outside AMiner windows and corrections on already CPU-specific classes justify this control before adding complexity. It has not been run.

## Exact commands

From the repository root, validate the existing completed result and run the test suite without fitting again:

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_aminer_context.py
```

To reproduce extraction/mapping and the 24 new fits without overwriting completed results, choose a **nonexistent directory outside the repository**. The helper copies code/compact references and symlinks the local immutable raw/processed inputs, rich predictions and environment; it does not itself run extraction or fitting:

```bash
.venv/bin/python scripts/prepare_aminer_reproduction.py /tmp/aminer-context-reproduction
cd /tmp/aminer-context-reproduction
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv/bin/python scripts/compare_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_context.py
PYTHONPATH=src .venv/bin/python scripts/report_aminer_context.py
```

On a first run with the prior rich artifacts but no semantic outputs, the final four commands can run directly in the repository root. Preparation refuses changed frozen analysis/protocol content. Comparison refuses existing semantic predictions/metrics; use a fresh reproduction directory rather than deleting references. The report renderer does not run tests; optionally pass `--test-summary` with an actually observed result. All original local inputs/dependency versions must match the frozen manifests; missing or changed inputs fail explicitly. No raw data, large predictions, model binaries or historical references are overwritten or committed.
