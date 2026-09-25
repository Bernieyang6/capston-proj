# October capstone progress report — draft

## Summary

The offline triage pipeline processed all **2,655,821** local AIT-ADS records in **423.64 seconds** with **4,344,916 KiB peak RSS**. Exact raw-record deduplication retained **2,655,236** alerts and correlation produced **5,411** ranked incident cards. This demonstrates that the pipeline can complete on the current machine; it does not establish that the cards are useful to an analyst.

The incident audit exposed a major quality issue: transitive 15-minute links created cards lasting as long as **106.325 hours** and containing up to **546,609** alerts. A separate, completed one-second-window experiment avoided assigning one phase to these mixed cards. Across eight held-out-scenario folds, pooled macro F1 against attack-time proxy labels was **0.390493** for Logistic Regression and **0.160207** for a fixed alert-count rule. The model nearly missed `cracking` and had very low precision for `reverse_shell`. These are **proxy-label agreement** results, not verified malicious-alert detection results.

## Problem, goal, and data

Security operations center (SOC) analysts face many low-level alerts with limited context. This project aims to reduce the review workload by removing exact duplicates, correlating related alerts into candidate incidents, ranking the candidates with an explainable heuristic, and showing supporting evidence and MITRE ATT&CK mappings. The project has not measured analyst time saved or incident correctness. [The AIT-ADS authors](https://www.skopik.at/ait/2024_cset.pdf) describe the general alert-volume and interpretation problem.

The local [AIT Alert Data Set](https://zenodo.org/records/8263181) has eight synthetic, multi-step attack scenarios. Its 16 alert files are JSON Lines. The `*_wazuh.json` files also wrap Suricata alerts; AMiner alerts are in `*_aminer.json`. The local file counts agree with the dataset's published total:

| Local input | Records |
| --- | ---: |
| Eight Wazuh files, including Suricata-wrapped records | 2,600,263 |
| Eight AMiner files | 55,558 |
| **Total** | **2,655,821** |

The published IDS breakdown is **2,293,628 Wazuh**, **306,635 Suricata**, and **55,558 AMiner** alerts. The local `labels.csv` has **79** rows with `scenario,attack,start,end`; seven scenarios have ten attack-phase intervals and `wheeler` has nine, with no `cracking` interval. The join uses scenario and UTC event time within half-open `[start,end)` intervals. A phase assigned this way is a **time proxy**, not proof that the alert was caused by the attack. Outside-interval records remain **unlabeled**, not benign.

## Working pipeline and full-run engineering result

The loader streams one JSON object per line, infers source and scenario from the filename, and normalizes source-specific fields into a canonical alert while retaining the original raw record. It removes duplicate logical raw JSON objects by deterministic fingerprint. Within each scenario, alerts sharing a nonempty value in the same host, user, source-IP, or destination-IP field connect when consecutive matching alerts are at most **15 minutes** apart. Connected components become cards with evidence, a rule-based severity/volume/entity/ATT&CK score, and ATT&CK explanations. Scenario files are processed together by source, one scenario at a time. The risk score is a heuristic, **not** a trained ML output. See [loader](../src/triage/load_data.py), [normalizer](../src/triage/normalize.py), [deduplicator](../src/triage/deduplicate.py), [correlator](../src/triage/correlate.py), [card builder](../src/triage/summarize.py), and [runner](../src/triage/main.py).

| Full-directory run measure | Observed value |
| --- | ---: |
| Loaded records | 2,655,821 |
| Exact-unique alerts | 2,655,236 |
| Removed duplicates | 585 |
| Incident cards | 5,411 |
| Wall time | 423.64 s (7.1 min) |
| Peak resident memory | 4,344,916 KiB (4.14 GiB) |

Wall time and peak RSS are the recorded full-run measurements in the [README](../README.md#correlation-behavior-and-benchmark); the alert and card counts reconcile with the [incident audit](incident_audit.json). The eight scenario outputs parsed and their evidence counts matched their unique-alert counts, as recorded in the README. Timing is machine-specific and memory remains material for a smaller machine.

## Incident-card audit: correlation chains are too broad

Card size is highly skewed: median **2** alerts, p90 **168**, p99 **1,809**, maximum **546,609**. There are **2,600** singleton cards and **17** cards with at least 10,000 alerts. The four largest contain **1,881,542** alerts. Card duration has median **0 seconds**, p99 **17,523 seconds** (4.87 hours), and maximum **382,771 seconds** (106.325 hours). **361** cards exceed one hour and contain **2,487,367** alerts. These spans arise because the rule constrains each link in a connected chain, not the start-to-end duration of the resulting card.

| Largest card | Alerts | Duration | Distinct proxy phases with evidence |
| --- | ---: | ---: | ---: |
| `harrison/incident-002` | 546,609 | 106.325 h | 10 |
| `wheeler/incident-648` | 461,004 | 17.624 h | 7 |
| `wilson/incident-420` | 452,586 | 12.888 h | 8 |
| `fox/incident-595` | 421,343 | 3.351 h | 6 |

All **79/79** attack intervals contain at least one alert evidence timestamp. Counting *actual evidence timestamps* inside intervals, **5,268** cards touch zero phases, **112** touch one, and **31** touch two or more. Of the 112 one-phase cards, **22** also have unlabeled evidence; only **90** cards, containing **972** alerts, have all evidence in the same one phase. No mixed-phase card was given a single training label. The complete size distribution, interval coverage, scenario class counts, and longest-card table are in the [audit](incident_audit.json) and [baseline analysis](OCTOBER_BASELINE.md).

## First ML baseline: prediction unit and evaluation

The supervised unit is a **nonempty, nonoverlapping one-second UTC window**, using only alerts from that completed second. It aggregates unique alert evidence by each alert's own timestamp, independent of card boundaries. A window is labeled only if its entire `[second,second+1)` range lies inside exactly one phase interval for that scenario. Of **158,025** nonempty windows, **8,020** are proxy-labeled and **150,005** remain unlabeled; only labeled windows enter model fitting and scoring. This avoids forcing a single phase onto a card that crosses phases. [Window builder](../scripts/build_window_features.py); [label logic and 21 feature names](../src/triage/ml_features.py).

The 21 prediction-time features are alert count, source counts, severity counts, and counts in fixed coarse event-type families. The model does not receive scenario, absolute timestamp, label, alert ID, host/user/IP, message, risk score, card aggregates, or future alerts. Each of eight leave-one-scenario-out folds trains on seven scenarios and tests on the eighth, holding out **Wazuh and AMiner together**. `log1p` and a `StandardScaler` fitted on training windows precede class-balanced multinomial Logistic Regression (`C=1`, `lbfgs`, maximum 5,000 iterations, seed 0). The comparison rule sees the same windows and uses only `alert_count`: a fixed threshold of **10** selects the below- or above-threshold majority class learned from the training scenarios. In all folds those classes were `dnsteal` and `dirb`, respectively. [Training and scoring code](../scripts/train_baseline.py).

For a proxy class, **support** is the number of held-out labeled windows with that class; **precision** is true positives divided by all predictions of that class; **recall** is true positives divided by support; **F1** is their harmonic mean. Fold macro F1 averages F1 only over classes with nonzero test support. Pooled macro F1 is recalculated from all out-of-scenario predictions, not the mean of fold macro F1. A missing held-out class gets null precision/recall/F1; its confusion-matrix row is zero. Only `wheeler` lacks test support for `cracking`. These metrics exclude all unlabeled windows.

| Held-out scenario | Labeled test windows | Logistic macro F1 | Rule macro F1 |
| --- | ---: | ---: | ---: |
| fox | 1,433 | 0.433 | 0.164 |
| harrison | 2,586 | 0.333 | 0.160 |
| russellmitchell | 210 | 0.450 | 0.126 |
| santos | 379 | 0.429 | 0.092 |
| shaw | 180 | 0.324 | 0.092 |
| wardbeck | 189 | 0.357 | 0.068 |
| wheeler | 1,128 | 0.534 | 0.193 |
| wilson | 1,915 | 0.357 | 0.167 |
| **Pooled predictions** | **8,020** | **0.390** | **0.160** |

Pooled class-level agreement shows why one summary score is insufficient:

| Proxy phase | Support | Logistic precision | Logistic recall | Logistic F1 | Rule F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| cracking | 959 | 0.714 | 0.005 | 0.010 | 0 |
| dirb | 4,973 | 1.000 | 0.997 | 0.998 | 0.947 |
| dnsteal | 1,480 | 0.605 | 0.680 | 0.640 | 0.655 |
| network_scans | 149 | 0.060 | 0.181 | 0.090 | 0 |
| privilege_escalation | 60 | 0.622 | 0.467 | 0.533 | 0 |
| reverse_shell | 20 | 0.008 | 0.100 | 0.015 | 0 |
| service_scans | 154 | 0.556 | 0.260 | 0.354 | 0 |
| service_stop | 8 | 0.163 | 0.875 | 0.275 | 0 |
| webshell | 30 | 0.037 | 0.433 | 0.068 | 0 |
| wpscan | 187 | 0.934 | 0.909 | 0.921 | 0 |

The model correctly identified only **5 of 959** `cracking` windows and **2 of 20** `reverse_shell` windows. It predicted `reverse_shell` **249** times, so its proxy-label precision was **0.008**. This may reflect sparse or nondistinctive one-second evidence, but the current experiment does not establish a cause. `dirb` has **4,973** of the **8,020** labeled windows. Full per-fold support, precision, recall, F1, rule definitions, and both confusion matrices are in [ml_baseline.json](ml_baseline.json); the [baseline analysis](OCTOBER_BASELINE.md) displays the pooled Logistic confusion matrix.

## Interpretation and next work

The reported classification metrics measure agreement with attack-phase *times among selected nonempty windows*. The [dataset record](https://zenodo.org/records/8263181) says `labels.csv` marks phase start/end times. The [authors' paper, §3.4](https://www.skopik.at/ait/2024_cset.pdf) explains that unrelated alerts can coincide with an attack interval and some attack-related alerts can arrive after it. The [authors' analysis repository](https://github.com/ait-aecid/alert-data-set) distinguishes time labels from event labels that require the original labeled logs/network data. The experiment therefore cannot report verified malicious-alert detection accuracy, a benign false-positive rate, analyst workload saved, or incident grouping correctness.

The next work is to (1) test defensible maximum card spans, inactivity gaps, or stricter entity links and compare their effects on size, duration, phase mixing, and retained evidence; (2) inspect held-out `cracking`, `reverse_shell`, `webshell`, and `network_scans` errors by source and event family before selecting any richer features or tuning; and (3) seek the authors' event-level labels and matching source data, if available, for a stronger evaluation. No candidate incident-boundary rule has yet been measured or selected.

## Reproduce and provenance

Run from the repository root with Python 3.12 and [requirements.txt](../requirements.txt). The first command regenerates the full correlation output and was already completed for these results; raw inputs, output cards, and the derived window file are Git-ignored.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
PYTHONPATH=src .venv/bin/python -m triage.main --input data/raw/ait_ads --output outputs/ait_ads
PYTHONPATH=src .venv/bin/python scripts/analyze_incidents.py
PYTHONPATH=src .venv/bin/python scripts/build_window_features.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src .venv/bin/python scripts/train_baseline.py
PYTHONPATH=src .venv/bin/pytest -q
```

Machine-readable evidence: [incident_audit.json](incident_audit.json), [window_support.json](window_support.json), and [ml_baseline.json](ml_baseline.json). The [README](../README.md) records the full-run resource measurement and input-source audit. Suggested report figures, if a visual is needed: a bar chart of the saved card-size buckets with the largest cards annotated, and a class-by-class grouped F1 chart with support labels. Both can be generated directly from these JSON files; no figure is included in this draft.
