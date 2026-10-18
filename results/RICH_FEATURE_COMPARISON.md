# Weak-phase diagnosis and richer alert features: controlled comparison

Measured October 17, 2026. **One pre-specified feature family; development results only.** All eight scenarios already informed feature design and candidate selection. No new independent test set, tuning search, deployment choice or card integration occurred.

Structured current detector identities improve pooled macro F1 for all three models, with higher scenario macro F1 in 8/8 LR folds and 7/8 folds for each forest. They do **not** consistently improve weak-phase recognition: +10s cracking recall decreases, +30s reverse-shell recognition decreases, and forest network-scan gains concentrate in Harrison. The evidence supports retaining this as a useful but limited development experiment.

## Evidence and controls

The pre-fit [error analysis](RICH_FEATURE_ERROR_ANALYSIS.md) records the fixed selection rule, 48 inspected windows/263 alerts, raw-record locators, detector semantics and suspected evidence/label mismatches. All 2,655,236 retained alerts and 158,025 original current vectors were reconciled. Generic mail/ClamAV/DNS observations appear under multiple weak labels, including correctly classified windows. Original messages also contain meaningful detector distinctions alongside environment names, addresses, timestamps, random paths and encoded payloads. No examples were relabeled or removed.

The single family adds current-second categorical counts: source-qualified Wazuh rule IDs, wrapped Suricata gid/signature/revision, and AMiner detector classes. It excludes free text, component numbers, entities, native alert IDs, absolute time, filenames, scenario names and labels. All original records remain traceable. The full-source schema inventory checked semantics; **it was never used as the cross-validation vocabulary**. AMiner classes still merge contexts such as Apache and DNS entropy; component numbers are configuration-local even though their observed mappings are consistent here.

[rich_feature_protocol.json](rich_feature_protocol.json) was written after the initial evidence review and before enriched scores. For each held-out scenario, fit a vocabulary only on the other seven scenarios' labeled windows: minimum two training windows/category, cap 128, descending training-window frequency with lexical tie-breaks and lexical final ordering. Six fixed source-specific MISSING/UNKNOWN bins preserve missing/unseen counts. Training-seen but filtered categories and never-seen categories share an UNKNOWN column but have separate audit counts. No IDF or label-based selection.

All six configurations use exactly the original 8,020 targets, labels, scenario folds and paired sources. Historical 10s/30s count arrays are unchanged and still include unlabeled observations. New detector counts come **only from the current [t,t+1)**; no new historical family was added. AMiner batch/detection times pass current-second availability checks; real arrival latency remains unmeasured.

LR retains C=1, balanced weights, lbfgs, max_iter=5000 and seed 0. Each old and new count column gets log1p then a training-only StandardScaler; the original 21 columns' scaler statistics and transformed values are preserved. Forests retain 200 trees, depth 12, min_samples_leaf=2, max_features=sqrt, balanced weights, seed 0 and n_jobs=1 on raw counts. The effective sqrt feature-sampling width grows with additional columns; that is an intrinsic feature-count effect, not a parameter retune. No material preprocessing change required another control. All fits use one thread.

A/C/E were actually refitted, not merely copied into the table. Every one of their 24,060 predictions matches the saved references. Existing frozen manifests, results, source files and model/feature implementation files remain unchanged. New code/results use separate paths. Full configuration defaults, dependencies, class weights, scalers, vocabulary names/frequencies, fold identity hashes and implementation hashes are stored in the new JSON files.

## Overall results

| Config | Model | Correct / total | Accuracy | Pooled macro F1 | Mean scenario F1 | Columns | Fit s | Predict s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | LR current | 6254/8020 | 0.779800 | 0.390493 | 0.402110 | 21–21 | 9.043889 | 0.008725 |
| B | LR current + detector identities | 6177/8020 | 0.770200 | 0.491339 | 0.551974 | 72–74 | 18.119845 | 0.012412 |
| C | Forest +10s | 6514/8020 | 0.812219 | 0.469673 | 0.492232 | 42–42 | 7.170680 | 0.226278 |
| D | Forest +10s + detector identities | 6640/8020 | 0.827930 | 0.515245 | 0.532330 | 93–95 | 7.166301 | 0.229890 |
| E | Forest +30s | 6421/8020 | 0.800623 | 0.485010 | 0.503788 | 42–42 | 7.522665 | 0.223766 |
| F | Forest +30s + detector identities | 6604/8020 | 0.823441 | 0.533245 | 0.538416 | 93–95 | 7.383942 | 0.226745 |

| Matched comparison | Δ correct | Δ accuracy | Δ pooled macro F1 |
| --- | --- | --- | --- |
| A → B | -77 | -0.009601 | 0.100846 |
| C → D | 126 | 0.015711 | 0.045572 |
| E → F | 183 | 0.022818 | 0.048235 |

Macro F1 averages unrounded class F1 over positive true support, then rounds to six decimals; absent true classes have null P/R/F1 while their prediction columns remain. The mean scenario score is an unweighted mean of eight fold scores, distinct from pooled F1. Nearby windows are correlated, so no statistical-significance claim follows from these point estimates.

LR's pooled F1 gain accompanies 77 fewer correct windows: cracking improves by 102 but dnsteal loses 220, with 219 fewer correct windows in Harrison. Forest+10s gains 126 correct, including +106 dnsteal and +21 network scans while losing 15 cracking and two webshell windows. Forest+30s gains 183 correct, including +130 dnsteal and +33 dirb; its cracking gain is only two. Better accuracy is not equivalent to resolving weak phases.

## Per-phase correct counts and precision tradeoffs

| True phase | A → B | C → D | E → F |
| --- | --- | --- | --- |
| cracking | 5 → 107 / 959 | 86 → 71 / 959 | 146 → 148 / 959 |
| dirb | 4956 → 4966 / 4973 | 4959 → 4962 / 4973 | 4928 → 4961 / 4973 |
| dnsteal | 1006 → 786 / 1480 | 1136 → 1242 / 1480 | 1015 → 1145 / 1480 |
| network_scans | 27 → 23 / 149 | 23 → 44 / 149 | 18 → 29 / 149 |
| privilege_escalation | 28 → 37 / 60 | 47 → 52 / 60 | 52 → 53 / 60 |
| reverse_shell | 2 → 5 / 20 | 5 → 6 / 20 | 7 → 6 / 20 |
| service_scans | 40 → 62 / 154 | 58 → 64 / 154 | 65 → 66 / 154 |
| service_stop | 7 → 8 / 8 | 6 → 7 / 8 | 6 → 7 / 8 |
| webshell | 13 → 10 / 30 | 11 → 9 / 30 | 13 → 15 / 30 |
| wpscan | 170 → 173 / 187 | 183 → 183 / 187 | 171 → 174 / 187 |

| Phase | Config | Correct / true | Predicted count | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| cracking | A | 5/959 | 7 | 0.714286 | 0.005214 | 0.010352 |
| cracking | B | 107/959 | 494 | 0.216599 | 0.111575 | 0.147281 |
| cracking | C | 86/959 | 274 | 0.313869 | 0.089677 | 0.139497 |
| cracking | D | 71/959 | 170 | 0.417647 | 0.074035 | 0.125775 |
| cracking | E | 146/959 | 458 | 0.318777 | 0.152242 | 0.206069 |
| cracking | F | 148/959 | 347 | 0.426513 | 0.154327 | 0.226646 |
| dirb | A | 4956/4973 | 4956 | 1.000000 | 0.996582 | 0.998288 |
| dirb | B | 4966/4973 | 4966 | 1.000000 | 0.998592 | 0.999296 |
| dirb | C | 4959/4973 | 4960 | 0.999798 | 0.997185 | 0.998490 |
| dirb | D | 4962/4973 | 4962 | 1.000000 | 0.997788 | 0.998893 |
| dirb | E | 4928/4973 | 4929 | 0.999797 | 0.990951 | 0.995354 |
| dirb | F | 4961/4973 | 4962 | 0.999798 | 0.997587 | 0.998691 |
| dnsteal | A | 1006/1480 | 1663 | 0.604931 | 0.679730 | 0.640153 |
| dnsteal | B | 786/1480 | 1409 | 0.557842 | 0.531081 | 0.544133 |
| dnsteal | C | 1136/1480 | 1897 | 0.598840 | 0.767568 | 0.672786 |
| dnsteal | D | 1242/1480 | 2046 | 0.607038 | 0.839189 | 0.704481 |
| dnsteal | E | 1015/1480 | 1781 | 0.569905 | 0.685811 | 0.622508 |
| dnsteal | F | 1145/1480 | 1914 | 0.598224 | 0.773649 | 0.674720 |
| network_scans | A | 27/149 | 450 | 0.060000 | 0.181208 | 0.090150 |
| network_scans | B | 23/149 | 374 | 0.061497 | 0.154362 | 0.087954 |
| network_scans | C | 23/149 | 216 | 0.106481 | 0.154362 | 0.126027 |
| network_scans | D | 44/149 | 329 | 0.133739 | 0.295302 | 0.184100 |
| network_scans | E | 18/149 | 226 | 0.079646 | 0.120805 | 0.096000 |
| network_scans | F | 29/149 | 260 | 0.111538 | 0.194631 | 0.141809 |
| privilege_escalation | A | 28/60 | 45 | 0.622222 | 0.466667 | 0.533333 |
| privilege_escalation | B | 37/60 | 39 | 0.948718 | 0.616667 | 0.747475 |
| privilege_escalation | C | 47/60 | 80 | 0.587500 | 0.783333 | 0.671429 |
| privilege_escalation | D | 52/60 | 76 | 0.684211 | 0.866667 | 0.764706 |
| privilege_escalation | E | 52/60 | 72 | 0.722222 | 0.866667 | 0.787879 |
| privilege_escalation | F | 53/60 | 67 | 0.791045 | 0.883333 | 0.834646 |
| reverse_shell | A | 2/20 | 249 | 0.008032 | 0.100000 | 0.014870 |
| reverse_shell | B | 5/20 | 273 | 0.018315 | 0.250000 | 0.034130 |
| reverse_shell | C | 5/20 | 66 | 0.075758 | 0.250000 | 0.116279 |
| reverse_shell | D | 6/20 | 80 | 0.075000 | 0.300000 | 0.120000 |
| reverse_shell | E | 7/20 | 103 | 0.067961 | 0.350000 | 0.113821 |
| reverse_shell | F | 6/20 | 102 | 0.058824 | 0.300000 | 0.098361 |
| service_scans | A | 40/154 | 72 | 0.555556 | 0.259740 | 0.353982 |
| service_scans | B | 62/154 | 76 | 0.815789 | 0.402597 | 0.539130 |
| service_scans | C | 58/154 | 78 | 0.743590 | 0.376623 | 0.500000 |
| service_scans | D | 64/154 | 82 | 0.780488 | 0.415584 | 0.542373 |
| service_scans | E | 65/154 | 103 | 0.631068 | 0.422078 | 0.505837 |
| service_scans | F | 66/154 | 104 | 0.634615 | 0.428571 | 0.511628 |
| service_stop | A | 7/8 | 43 | 0.162791 | 0.875000 | 0.274510 |
| service_stop | B | 8/8 | 12 | 0.666667 | 1.000000 | 0.800000 |
| service_stop | C | 6/8 | 20 | 0.300000 | 0.750000 | 0.428571 |
| service_stop | D | 7/8 | 17 | 0.411765 | 0.875000 | 0.560000 |
| service_stop | E | 6/8 | 16 | 0.375000 | 0.750000 | 0.500000 |
| service_stop | F | 7/8 | 16 | 0.437500 | 0.875000 | 0.583333 |
| webshell | A | 13/30 | 353 | 0.036827 | 0.433333 | 0.067885 |
| webshell | B | 10/30 | 189 | 0.052910 | 0.333333 | 0.091324 |
| webshell | C | 11/30 | 235 | 0.046809 | 0.366667 | 0.083019 |
| webshell | D | 9/30 | 64 | 0.140625 | 0.300000 | 0.191489 |
| webshell | E | 13/30 | 111 | 0.117117 | 0.433333 | 0.184397 |
| webshell | F | 15/30 | 59 | 0.254237 | 0.500000 | 0.337079 |
| wpscan | A | 170/187 | 182 | 0.934066 | 0.909091 | 0.921409 |
| wpscan | B | 173/187 | 188 | 0.920213 | 0.925134 | 0.922667 |
| wpscan | C | 183/187 | 194 | 0.943299 | 0.978610 | 0.960630 |
| wpscan | D | 183/187 | 194 | 0.943299 | 0.978610 | 0.960630 |
| wpscan | E | 171/187 | 221 | 0.773756 | 0.914439 | 0.838235 |
| wpscan | F | 174/187 | 189 | 0.920635 | 0.930481 | 0.925532 |

- **Cracking:** enriched LR improves 5→107/959 but predicts cracking 494 times (387 wrong assignments, versus two originally). Its recall gain remains low in absolute terms. Forest+10s falls 86→71 correct despite improved precision; F1 falls 0.139497→0.125775. Forest+30s changes 146→148, with fewer wrong assignments (312→199), improving F1 mainly through precision.
- **Reverse shell:** enriched LR changes 2→5/20 but 268 of 273 assignments are wrong. Forest+10s changes 5→6 with 74 wrong assignments versus 61; its precision slightly falls. Forest+30s falls 7→6 while still making 96 wrong assignments, so both recall and precision regress.
- **Network scans:** forests improve 23→44 and 18→29/149, but wrong assignments also rise 193→285 and 208→231. The new distinctions recover some scans but do not make scan assignments reliable; enriched LR regresses 27→23.
- **Webshell:** Forest+10s recognizes fewer windows (11→9/30), while F1 rises because wrong assignments shrink 224→55. Forest+30s improves 13→15 and reduces wrong assignments 98→44, raising precision to 0.254237; most assignments are still wrong.

### Corrections, regressions and destinations

| Pair | True phase | Both correct | Corrected | Regressed | Both wrong | Wrong incoming assignments before → after | Corrected from | Regressed to |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A->B | cracking | 5 | 102 | 0 | 852 | 2 → 387 | dnsteal:80; network_scans:2; privilege_escalation:1; reverse_shell:3; service_scans:2; webshell:14 | none |
| A->B | reverse_shell | 2 | 3 | 0 | 15 | 247 → 268 | service_stop:1; webshell:2 | none |
| A->B | network_scans | 18 | 5 | 9 | 117 | 423 → 351 | dnsteal:1; reverse_shell:1; service_scans:3 | dnsteal:5; reverse_shell:1; service_scans:2; webshell:1 |
| A->B | webshell | 9 | 1 | 4 | 16 | 340 → 179 | service_stop:1 | cracking:1; reverse_shell:2; wpscan:1 |
| C->D | cracking | 51 | 20 | 35 | 853 | 188 → 99 | dnsteal:6; reverse_shell:6; webshell:8 | dnsteal:31; network_scans:2; webshell:2 |
| C->D | reverse_shell | 5 | 1 | 0 | 14 | 61 → 74 | cracking:1 | none |
| C->D | network_scans | 20 | 24 | 3 | 102 | 193 → 285 | dnsteal:2; webshell:22 | cracking:1; dnsteal:2 |
| C->D | webshell | 9 | 0 | 2 | 19 | 224 → 55 | none | dnsteal:1; reverse_shell:1 |
| E->F | cracking | 123 | 25 | 23 | 788 | 312 → 199 | dnsteal:13; reverse_shell:6; webshell:6 | dnsteal:20; reverse_shell:3 |
| E->F | reverse_shell | 6 | 0 | 1 | 13 | 96 → 96 | none | webshell:1 |
| E->F | network_scans | 17 | 12 | 1 | 119 | 208 → 231 | dnsteal:3; webshell:9 | cracking:1 |
| E->F | webshell | 12 | 3 | 1 | 14 | 98 → 44 | service_scans:1; wpscan:2 | reverse_shell:1 |

The four correctness cells sum to true-phase support and compare identical identities. Saved predictions retain every window for inspecting specific changes. `changes[pair][population][phase]` includes all phases and scenarios; `phase_details` stores all incorrect destination counts. No difficult target was dropped.

## Scenario breadth

| Scenario | A: correct / total; macro F1 | B: correct / total; macro F1 | C: correct / total; macro F1 | D: correct / total; macro F1 | E: correct / total; macro F1 | F: correct / total; macro F1 |
| --- | --- | --- | --- | --- | --- | --- |
| fox | 1296/1433; 0.432984 | 1305/1433; 0.600703 | 1300/1433; 0.498433 | 1305/1433; 0.568105 | 1295/1433; 0.520630 | 1300/1433; 0.561211 |
| harrison | 1979/2586; 0.332519 | 1760/2586; 0.369741 | 2000/2586; 0.378694 | 2096/2586; 0.428599 | 1892/2586; 0.345135 | 2033/2586; 0.419714 |
| russellmitchell | 143/210; 0.450011 | 186/210; 0.779963 | 181/210; 0.601658 | 183/210; 0.625860 | 180/210; 0.610467 | 183/210; 0.625896 |
| santos | 182/379; 0.428519 | 198/379; 0.507092 | 193/379; 0.461068 | 196/379; 0.559092 | 200/379; 0.530196 | 210/379; 0.590939 |
| shaw | 56/180; 0.324051 | 63/180; 0.492102 | 57/180; 0.320939 | 61/180; 0.362002 | 54/180; 0.363632 | 61/180; 0.416779 |
| wardbeck | 35/189; 0.357339 | 41/189; 0.492768 | 45/189; 0.476708 | 50/189; 0.480435 | 41/189; 0.463571 | 46/189; 0.476787 |
| wheeler | 1074/1128; 0.534094 | 1079/1128; 0.649614 | 1079/1128; 0.694053 | 1079/1128; 0.678909 | 1076/1128; 0.621612 | 1076/1128; 0.599174 |
| wilson | 1489/1915; 0.357359 | 1545/1915; 0.523806 | 1659/1915; 0.506299 | 1670/1915; 0.555634 | 1683/1915; 0.575057 | 1695/1915; 0.616829 |

Scenario macro F1 gains are fairly broad (LR 8/8, each forest 7/8); Wheeler's forest macro F1 falls despite unchanged correct counts. Accuracy gains concentrate in Harrison: 96/126 net extra correct windows for +10s and 141/183 for +30s. Most of each forest's additional dnsteal recognition occurs there. These are mixed development gains rather than generalization evidence.

For weak phases, cells below give **corrected / regressed**, preserving changes that cancel in a net total:

| Scenario | Phase | A→B | C→D | E→F |
| --- | --- | --- | --- | --- |
| fox | cracking | 2 / 0 | 3 / 2 | 1 / 0 |
| fox | reverse_shell | 0 / 0 | 0 / 0 | 0 / 0 |
| fox | network_scans | 0 / 2 | 1 / 0 | 1 / 0 |
| fox | webshell | 0 / 0 | 0 / 0 | 0 / 0 |
| harrison | cracking | 85 / 0 | 10 / 26 | 11 / 17 |
| harrison | reverse_shell | 0 / 0 | 0 / 0 | 0 / 0 |
| harrison | network_scans | 1 / 5 | 22 / 2 | 9 / 0 |
| harrison | webshell | 0 / 0 | 0 / 1 | 0 / 0 |
| russellmitchell | cracking | 3 / 0 | 0 / 0 | 1 / 0 |
| russellmitchell | reverse_shell | 1 / 0 | 0 / 0 | 0 / 0 |
| russellmitchell | network_scans | 0 / 0 | 0 / 0 | 0 / 0 |
| russellmitchell | webshell | 0 / 0 | 0 / 0 | 0 / 1 |
| santos | cracking | 4 / 0 | 1 / 1 | 3 / 0 |
| santos | reverse_shell | 0 / 0 | 0 / 0 | 0 / 1 |
| santos | network_scans | 0 / 0 | 0 / 0 | 0 / 1 |
| santos | webshell | 1 / 0 | 0 / 1 | 0 / 0 |
| shaw | cracking | 5 / 0 | 2 / 0 | 2 / 1 |
| shaw | reverse_shell | 1 / 0 | 1 / 0 | 0 / 0 |
| shaw | network_scans | 0 / 0 | 0 / 0 | 0 / 0 |
| shaw | webshell | 0 / 0 | 0 / 0 | 1 / 0 |
| wardbeck | cracking | 2 / 0 | 2 / 2 | 4 / 1 |
| wardbeck | reverse_shell | 0 / 0 | 0 / 0 | 0 / 0 |
| wardbeck | network_scans | 0 / 0 | 0 / 0 | 0 / 0 |
| wardbeck | webshell | 0 / 2 | 0 / 0 | 0 / 0 |
| wheeler | cracking | 0 / 0 | 0 / 0 | 0 / 0 |
| wheeler | reverse_shell | 1 / 0 | 0 / 0 | 0 / 0 |
| wheeler | network_scans | 4 / 2 | 0 / 1 | 1 / 0 |
| wheeler | webshell | 0 / 2 | 0 / 0 | 0 / 0 |
| wilson | cracking | 1 / 0 | 2 / 4 | 3 / 4 |
| wilson | reverse_shell | 0 / 0 | 0 / 0 | 0 / 0 |
| wilson | network_scans | 0 / 0 | 1 / 0 | 1 / 0 |
| wilson | webshell | 0 / 0 | 0 / 0 | 2 / 0 |

Harrison supplies 85 of LR's 102 cracking corrections. It also supplies 22/24 of +10s' network-scan corrections and 9/12 of +30s' corrections. +10s loses 26 previously correct Harrison cracking windows and gains only ten; +30s loses 17 and gains eleven there. Its small pooled cracking net gain instead comes from mixed gains in several other scenarios. +30s webshell corrections occur in Shaw (one) and Wilson (two), offset by one Russellmitchell regression. Its reverse-shell regression is in Santos; +10s' single reverse-shell correction is in Shaw. Weak-phase benefits are more concentrated than the scenario-average F1 table suggests.

## Vocabulary, unseen observations and feature scope

| Held-out scenario | Learned categories | New columns including 6 bins | Held-out alerts | Never-seen alerts / windows | Seen but filtered alerts | Missing alerts |
| --- | --- | --- | --- | --- | --- | --- |
| fox | 47 | 53 | 421636 | 0 / 0 | 0 | 0 |
| harrison | 47 | 53 | 431484 | 0 / 0 | 0 | 0 |
| russellmitchell | 46 | 52 | 11981 | 0 / 0 | 1 | 0 |
| santos | 47 | 53 | 13001 | 0 / 0 | 0 | 0 |
| shaw | 47 | 53 | 6895 | 0 / 0 | 0 | 0 |
| wardbeck | 47 | 53 | 7014 | 0 / 0 | 0 | 0 |
| wheeler | 47 | 53 | 432317 | 0 / 0 | 0 | 0 |
| wilson | 45 | 51 | 440091 | 4 / 4 | 1 | 0 |

New counts have 45–47 learned categories plus six fixed bins: 51–53 added columns, below the fixed maximum 134. Most held-out labeled alerts have known detector IDs. Wilson has four never-seen alerts in four windows; Russellmitchell and Wilson each have one alert in a training-seen category filtered by the two-window requirement. There are no missing selected detector fields in this labeled population; missing/unseen behavior is explicitly fixture-tested. Near-complete vocabulary overlap is a property of these related testbeds, not proof that a new deployment will have the same detectors. No union vocabulary was fitted.

Confusion matrices for all six configurations and all eight folds are in `configurations[letter].pooled.confusion_matrix` and `configurations[letter].folds[*].metrics.confusion_matrix` in [rich_feature_comparison.json](rich_feature_comparison.json). Rows are true labels; columns are predicted labels, in this shared order:

```text
cracking, dirb, dnsteal, network_scans, privilege_escalation, reverse_shell, service_scans, service_stop, webshell, wpscan
```

## Checks and runtime actually observed

145 tests passed: the existing 130 plus 15 new cases. Full pytest, compileall, pip check and git diff --check passed.

The independent checker recomputed all **48,120 predictions**, **54 pooled/fold metric populations**, eight fold vocabularies, training document frequencies, unknown/missing counts, scaler statistics and class weights. All three refitted originals equal their saved predictions exactly. Boolean comparisons independently verify corrections/regressions and wrong incoming assignments for every phase/scenario. It also re-fetched **201 original source records by object position**, checked payload equality and fingerprints, reconciled all 48 sampled current windows, and checked event/detection times in all AMiner raw records. [rich_feature_validation.json](rich_feature_validation.json) records hashes and checks.

Tests cover canonical multiset joins with repeated native IDs and different raw detector records, exact current-second boundaries, separate scenario keys, deterministic sample selection, missing fields, training-only vocabulary ordering/frequency/caps, unknown and filtered categories, prohibited field exclusion, preserved LR preprocessing and training weights, future detector/batch rejection, paired error changes and complete six-configuration prediction coverage. Existing tests still verify original folds, feature history causality and frozen references.

The full raw/evidence reconciliation took **553.841s**; the six-configuration comparison took **71.703s** including reference hashing/loading, fold encoding, fitting, prediction and scoring. Fit/predict times in the overall table sum eight folds and exclude vocabulary construction; per-fold vocabulary build times are saved separately. These are shared-host observations, not controlled speed benchmarks. All 48 full-data fits completed without captured warnings or fallback. No other feature family or hyperparameter variant was evaluated.

| Artifact | Bytes | Role |
| --- | --- | --- |
| results/rich_feature_protocol.json | 8097 | Pre-score configuration and initial-diagnosis hash |
| results/rich_evidence_audit.json | 17199 | Full conservation, samples, source-card hashes and vector ambiguity |
| results/rich_detector_scope.json | 24766 | Observed detector ID/description/scenario scope; never used as vocabulary |
| results/rich_feature_comparison.json | 230873 | Metrics, matrices, folds, vocabulary/scaler/weight audits, paired changes |
| results/rich_feature_validation.json | 966 | Independent validation receipt |
| outputs/rich_features/current_detector_observations.jsonl | 9359301 | Ignored joined current-second observations |
| outputs/rich_features/inspection_examples.jsonl | 428248 | Ignored traceable representative original evidence |
| outputs/rich_features/predictions.jsonl | 6196413 | Ignored predictions for six configurations |

## Exact reproduction commands

Run from the repository root with the original raw exports, legacy cards, one-second table, temporal arrays and saved OOF references present. They remain Git-ignored. The previous frozen manifest checks their hashes and dependency versions.

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/inspect_rich_evidence.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_rich_experiment.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/compare_rich_features.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_rich_features.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_rich_features.py
.venv/bin/python -m compileall -q src scripts tests
.venv/bin/python -m pip check
git diff --check
```

The report renderer does not run tests; optionally pass `--test-summary` with the observed result. Preparation reproduces the reviewed diagnosis and refuses changes to the initial report/protocol. Runtime fields vary across runs. A missing or mismatched original input stops the full experiment rather than replacing it with synthetic results. See the earlier [temporal reproduction requirements](TEMPORAL_CONTEXT_COMPARISON.md#exact-reproduction-commands) for original artifacts; preserve all frozen references when rebuilding ignored inputs. No large source data or model binaries are committed.

## Interpretation, limitations and one next experiment

The hypothesis is partly supported: distinctions discarded by broad counts improve aggregate development scores without changing model families. The effect is not a general weak-phase solution, and a gain in F1 can reflect fewer predictions rather than more recovered windows. Both forests still miss most cracking/network-scan windows; the +30s reverse-shell regression matters even though pooled macro F1 rises. Retain the comparisons and their references without selecting a deployment model.

The eight scenarios informed inspection and design, repeated windows/history are correlated, and sparse classes have very small support. Event-time labels can describe the active attack while the retained alerts describe unrelated activity. Exact-vector collisions document feature ambiguity, not proven label errors. No unmatched window was labeled benign; no benign false-positive rate, malicious-alert detection rate, incident risk or causal improvement is established. The interpretation also depends on complete retained exports, detector-configuration consistency and unmeasured arrival latency.

**One next experiment:** within the same structured family, compare AMiner detector class alone against class plus a vetted semantic component context (for example Apache-request entropy versus DNS-domain entropy), with training-only vocabulary, current-second counts, fixed models and the same matched controls. Do not use numeric component IDs, raw names/paths or payload text as shortcuts. The inspected evidence shows these contexts are currently merged, and the remaining webshell/reverse-shell confusion makes this a specific, testable next question. It was **not run** in this milestone.
