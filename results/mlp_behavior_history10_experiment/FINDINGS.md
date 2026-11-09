# MLP behavior with ten seconds of history

Exploratory results on repeatedly examined development scenarios. No independent validation or deployment-readiness claim. All 8,020 one-second targets, labels, eight held-out scenarios, seeds 0/1/2, class weighting and 150-epoch MLP settings are fixed. Current [t,t+1) and history [t-10,t) remain separate. Ten seconds was not optimized.

## Matched comparisons

| Condition | Pooled macro F1 mean ± sample SD | Paired Δ mean ± sample SD | Accuracy mean ± sample SD |
| --- | --- | --- | --- |
| baseline | 0.508686 ± 0.004732 | +0.000000 ± 0.000000 | 0.796218 ± 0.018819 |
| plus_auth | 0.514860 ± 0.009497 | +0.006174 ± 0.012802 | 0.789651 ± 0.019334 |
| plus_network | 0.507358 ± 0.015887 | -0.001328 ± 0.015281 | 0.791937 ± 0.011771 |
| plus_dynamics | 0.502704 ± 0.002601 | -0.005983 ± 0.007195 | 0.784331 ± 0.014257 |
| combined | 0.493921 ± 0.003441 | -0.014765 ± 0.001309 | 0.778637 ± 0.011119 |

Macro F1 pools out-of-fold targets before seed aggregation. Sample SD describes initialization variability, not a confidence interval. The earlier zero-history 0.4814 score is historical context and is not the control in this experiment.

## What changed

**plus_auth** improved mean pooled macro F1 by 0.62 percentage points, with positive mean changes in 3/8 held-out scenarios. Difficult-phase mean F1: cracking 0.1392 → 0.1741; network scans 0.0966 → 0.1406; reverse shell 0.0527 → 0.0482. Service stop contributes +0.36 percentage points to the net +0.62-point change; its support is only eight targets.

**plus_network** reduced mean pooled macro F1 by 0.13 percentage points, with positive mean changes in 3/8 held-out scenarios. Difficult-phase mean F1: cracking 0.1392 → 0.1392; network scans 0.0966 → 0.0978; reverse shell 0.0527 → 0.0906. Service stop contributes -0.42 percentage points to the net -0.13-point change; its support is only eight targets.

**plus_dynamics** reduced mean pooled macro F1 by 0.60 percentage points, with positive mean changes in 3/8 held-out scenarios. Difficult-phase mean F1: cracking 0.1392 → 0.1466; network scans 0.0966 → 0.0917; reverse shell 0.0527 → 0.0497. Service stop contributes -0.08 percentage points to the net -0.60-point change; its support is only eight targets.

**combined** reduced mean pooled macro F1 by 1.48 percentage points, with positive mean changes in 1/8 held-out scenarios. Difficult-phase mean F1: cracking 0.1392 → 0.1800; network scans 0.0966 → 0.0565; reverse shell 0.0527 → 0.0694. Service stop contributes -0.25 percentage points to the net -1.48-point change; its support is only eight targets.

These are observed comparisons, not evidence that a particular feature caused the change. The single-group and combined models are separately retrained with different input dimensions; combining groups need not preserve their separate benefits. Unsupported failure-to-success and connection-outcome hypotheses remain untested. No additional condition was selected or tuned after these results.

Service stop supplies 57.9% of authentication's net macro-F1 gain (an arithmetic contribution, not a causal attribution). The paired seed-difference SD is 0.0128, versus a mean gain of 0.0062; these three seeds do not establish statistical significance or new-scenario reliability.

Every addition lowers mean accuracy. These results do not support replacing the matched baseline with the combined feature set. Authentication is at most a candidate for prespecified replication on untouched scenarios; its small pooled gain and inconsistent scenario changes do not establish broad improvement. Network-only features raise reverse-shell F1 here, but it remains low on only twenty targets, and pooled macro F1 declines.

## Available and implemented evidence

Authentication outcomes, account relationships and carefully matched three-log Dovecot observations; network endpoint/port dispersion, concentration and history overlap; coarse timing, baseline-derived rate contrasts and reporting-host continuity. Three groups add 40, 38 and 63 columns. Literal identities never enter predictive columns. Explicit connection failure was unsupported, and sparse process/command fields were audited but excluded. See [availability](AVAILABILITY.md), [prefit support](PREFIT_SUPPORT.md), [predeclared definitions](FEATURE_DEFINITIONS.md), and source/scenario coverage CSVs. Only 30 explicit failure observations occur in these contexts; no failure-to-success transitions occur. Those constant-zero columns cannot test the proposed transition hypothesis. Only 2/959 cracking targets contain current-second explicit failures; none of the network-scan or reverse-shell targets do. `phase_feature_coverage.csv` records these audit-only comparisons without adding labels to features.

## Phase results

F1 values are seed means, support is per run. Complete precision/recall/F1/support for every seed and condition is in `per_phase.csv`; `phase_means.csv` has seed means.

| Phase | Support | baseline | plus_auth | plus_network | plus_dynamics | combined |
| --- | --- | --- | --- | --- | --- | --- |
| cracking | 959 | 0.13923 | 0.17406 | 0.13925 | 0.14659 | 0.17998 |
| dirb | 4973 | 0.99631 | 0.99600 | 0.99548 | 0.99681 | 0.99732 |
| dnsteal | 1480 | 0.62922 | 0.59449 | 0.61300 | 0.58455 | 0.54213 |
| network_scans | 149 | 0.09657 | 0.14060 | 0.09783 | 0.09167 | 0.05650 |
| privilege_escalation | 60 | 0.90749 | 0.85788 | 0.92128 | 0.86571 | 0.82631 |
| reverse_shell | 20 | 0.05271 | 0.04823 | 0.09056 | 0.04975 | 0.06939 |
| service_scans | 154 | 0.49832 | 0.53432 | 0.53772 | 0.52431 | 0.52842 |
| service_stop | 8 | 0.80833 | 0.84405 | 0.76667 | 0.80000 | 0.78333 |
| webshell | 30 | 0.10103 | 0.08523 | 0.08617 | 0.08456 | 0.07254 |
| wpscan | 187 | 0.85764 | 0.87373 | 0.82563 | 0.88308 | 0.88328 |

### Difficult phases: precision / recall / F1

| Condition | Phase | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| baseline | cracking | 0.26979 | 0.09871 | 0.13923 |
| baseline | network_scans | 0.07346 | 0.14318 | 0.09657 |
| baseline | reverse_shell | 0.02909 | 0.28333 | 0.05271 |
| plus_auth | cracking | 0.27749 | 0.13069 | 0.17406 |
| plus_auth | network_scans | 0.09593 | 0.26398 | 0.14060 |
| plus_auth | reverse_shell | 0.02784 | 0.18333 | 0.04823 |
| plus_network | cracking | 0.24721 | 0.09871 | 0.13925 |
| plus_network | network_scans | 0.06973 | 0.16779 | 0.09783 |
| plus_network | reverse_shell | 0.05882 | 0.25000 | 0.09056 |
| plus_dynamics | cracking | 0.25450 | 0.10428 | 0.14659 |
| plus_dynamics | network_scans | 0.06507 | 0.15660 | 0.09167 |
| plus_dynamics | reverse_shell | 0.02817 | 0.23333 | 0.04975 |
| combined | cracking | 0.25705 | 0.14147 | 0.17998 |
| combined | network_scans | 0.04054 | 0.10067 | 0.05650 |
| combined | reverse_shell | 0.04367 | 0.20000 | 0.06939 |

### Contributions to macro F1

Each phase contribution is its mean F1 change divided by ten; supports do not weight macro F1. Values below are percentage points of macro F1, so an eight-target phase can contribute materially.

| Condition | Net Δ (pp) | Service stop (pp) | Privilege escalation (pp) | Other eight phases (pp) |
| --- | --- | --- | --- | --- |
| plus_auth | +0.6174 | +0.3571 | -0.4961 | +0.7563 |
| plus_network | -0.1328 | -0.4167 | +0.1380 | +0.1459 |
| plus_dynamics | -0.5983 | -0.0833 | -0.4177 | -0.0972 |
| combined | -1.4765 | -0.2500 | -0.8117 | -0.4148 |

## Held-out scenario results

| Scenario | baseline | plus_auth | plus_network | plus_dynamics | combined |
| --- | --- | --- | --- | --- | --- |
| fox | 0.54325 ± 0.07146 | 0.47783 ± 0.03498 | 0.49973 ± 0.01748 | 0.47864 ± 0.02179 | 0.47301 ± 0.01796 |
| harrison | 0.34595 ± 0.05050 | 0.40463 ± 0.03429 | 0.34648 ± 0.01585 | 0.36011 ± 0.01744 | 0.34494 ± 0.00634 |
| russellmitchell | 0.61363 ± 0.00858 | 0.64526 ± 0.03091 | 0.62750 ± 0.01375 | 0.59376 ± 0.01143 | 0.59949 ± 0.01273 |
| santos | 0.63772 ± 0.01949 | 0.61001 ± 0.03874 | 0.62401 ± 0.03376 | 0.59665 ± 0.05299 | 0.59925 ± 0.03110 |
| shaw | 0.46907 ± 0.00920 | 0.41237 ± 0.07574 | 0.46864 ± 0.00320 | 0.46357 ± 0.02097 | 0.37393 ± 0.01373 |
| wardbeck | 0.48375 ± 0.00421 | 0.47219 ± 0.00762 | 0.49322 ± 0.01275 | 0.49700 ± 0.00903 | 0.47449 ± 0.02338 |
| wheeler | 0.69363 ± 0.04389 | 0.67484 ± 0.02015 | 0.62427 ± 0.03545 | 0.61483 ± 0.04602 | 0.62231 ± 0.00836 |
| wilson | 0.52400 ± 0.01417 | 0.52436 ± 0.02789 | 0.51201 ± 0.04258 | 0.53644 ± 0.02732 | 0.53267 ± 0.01123 |

- plus_auth: positive mean change in 3/8 scenarios (harrison, russellmitchell, wilson); negative in fox, santos, shaw, wardbeck, wheeler.
- plus_network: positive mean change in 3/8 scenarios (harrison, russellmitchell, wardbeck); negative in fox, santos, shaw, wheeler, wilson.
- plus_dynamics: positive mean change in 3/8 scenarios (harrison, wardbeck, wilson); negative in fox, russellmitchell, santos, shaw, wheeler.
- combined: positive mean change in 1/8 scenarios (wilson); negative in fox, harrison, russellmitchell, santos, shaw, wardbeck, wheeler.

## Paired corrections and new errors

| Condition | Seed | Corrections | New errors | Net correct |
| --- | --- | --- | --- | --- |
| plus_auth | 0 | 157 | 163 | -6 |
| plus_auth | 1 | 154 | 508 | -354 |
| plus_auth | 2 | 406 | 204 | 202 |
| plus_network | 0 | 112 | 301 | -189 |
| plus_network | 1 | 139 | 252 | -113 |
| plus_network | 2 | 359 | 160 | 199 |
| plus_dynamics | 0 | 159 | 169 | -10 |
| plus_dynamics | 1 | 161 | 453 | -292 |
| plus_dynamics | 2 | 229 | 213 | 16 |
| combined | 0 | 208 | 412 | -204 |
| combined | 1 | 190 | 533 | -343 |
| combined | 2 | 393 | 269 | 124 |

[EXAMPLES.md](EXAMPLES.md) links deterministic examples to original source members/object positions; `examples.json` includes all current/history locators and feature values. `paired_targets.csv` retains every paired result. `metrics.json` contains every pooled/scenario confusion matrix and all phase metrics. Fifteen labeled pooled confusion CSVs are also saved.

[CASE_NOTES.md](CASE_NOTES.md) reviews the six authentication-condition examples for cracking, network scans and reverse shells. Some corrections and new errors occur with all forty added authentication features zero; they demonstrate a changed retrained decision function, not local authentication evidence or causal feature attribution.

## Exact conflicting targets

Each fold encoding is evaluated on all targets in one fixed coordinate system. The table gives ranges across the eight encodings; `conflict_counts.csv`, `conflict_phase_counts.csv`, `conflict_scenario_counts.csv` and `conflicts.json` retain the exact counts for every encoding, phase and scenario. Identical ranges indicate equal counts, not necessarily equal vocabularies.

| Condition | Overall conflicting targets | Conflicting within scenario |
| --- | --- | --- |
| baseline | 2143–2143 | 1736–1736 |
| plus_auth | 2034–2034 | 1588–1588 |
| plus_network | 2117–2117 | 1728–1728 |
| plus_dynamics | 1643–1643 | 1230–1230 |
| combined | 1598–1598 | 1198–1198 |

Exact uniqueness does not establish transferable information. Timing features are coarse here; rates are deterministic baseline functions. Held-out prediction differences and scenario consistency, not collision reduction, are the performance evidence.

## Capacity, validation and limitations

| Condition | Input dimensions | MLP parameters |
| --- | --- | --- |
| baseline | 146–148 | 11818–11946 |
| plus_auth | 186–188 | 14378–14506 |
| plus_network | 184–186 | 14250–14378 |
| plus_dynamics | 209–211 | 15850–15978 |
| combined | 287–289 | 20842–20970 |

Every added feature contributes 64 input weights. Wider inputs also change random initialization draws. This experiment fixes architecture and budgets but does not isolate capacity from representation. No hyperparameters or conditions were changed in response to held-out results.

The export is an alert sample, not complete authentication/network/process telemetry. Counts measure observations; partial replication and cross-source duplication remain. Mail matching is deliberately narrow. Missing fields and absent seconds do not establish benign behavior or collection uptime. Wrapper timestamps support a retrospective event-time protocol; arrival latency, clock alignment and streaming availability remain unverified.

Targets are interval labels, not independently adjudicated evidence of the labeled behavior. Reverse shell has only 20 targets, service stop eight. Seeds and overlapping LOSO training sets are not independent replications. Repeated development on these eight scenarios limits all conclusions.

Independent validation requires new scenarios kept untouched through design, fixed extraction and matching rules, comparable sensor coverage, verified online arrival timestamps and independent event/process evidence for the difficult phases. A justified next experiment should first test the frozen candidate(s) against the same matched baseline on that new data, with a prespecified capacity-matched control to separate added input weights from behavioral information. Do not select a new history length or tune on these held-out results.

[REPRODUCE.md](REPRODUCE.md) records commands and artifact layout. `validation.json` records the independent reconstruction; `tests.log` records adversarial boundary and evidence tests.
