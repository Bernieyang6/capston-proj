# October progress baseline: AIT-ADS attack-time proxy

This is a reproducible **proxy-label agreement** experiment, not a measurement of verified attack detection. The input is the eight scenario outputs from the completed 2,655,821-record correlation run. Exact deduplication left 2,655,236 alert evidence records in 5,411 cards. Source data and the 19 MiB derived window file remain Git-ignored.

## Reproduce

Use Python 3.12 and the pinned ML packages in `requirements.txt`. Starting in the project root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
PYTHONPATH=src .venv/bin/python -m triage.main --input data/raw/ait_ads --output outputs/ait_ads
PYTHONPATH=src .venv/bin/python scripts/analyze_incidents.py
PYTHONPATH=src .venv/bin/python scripts/build_window_features.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src .venv/bin/python scripts/train_baseline.py
PYTHONPATH=src .venv/bin/pytest -q
```

The generated [incident audit](incident_audit.json) contains per-interval coverage, class counts by scenario, and the ten largest and longest cards. [Window support](window_support.json) has every scenario/class count, including unlabeled windows. [Fold results](ml_baseline.json) contain each fold's per-class support, precision, recall, F1, confusion matrix, rule thresholds, and model coefficients. The class order in every confusion matrix is `cracking, dirb, dnsteal, network_scans, privilege_escalation, reverse_shell, service_scans, service_stop, webshell, wpscan`.

## Incident-card audit

Card size has median **2**, p90 **168**, p95 **390**, p99 **1,809**, and maximum **546,609** alerts.

| Alerts per card | Cards |
| --- | ---: |
| 1 | 2,600 |
| 2–9 | 1,172 |
| 10–99 | 877 |
| 100–999 | 652 |
| 1,000–9,999 | 93 |
| 10,000+ | 17 |

The median duration is zero seconds, p90 is 40.5 minutes, p95 is 80.3 minutes, p99 is 4.87 hours, and the maximum is 106.33 hours. **1,086** cards exceed 15 minutes; **361** exceed one hour and contain **2,487,367 alerts (93.7%)**; two exceed one day. These long durations arise from transitive chaining: the 15-minute rule constrains neighboring alerts, not the full card span. The four largest cards contain **1,881,542 alerts (70.9%)**.

| Scenario / card | Alerts | Duration | Attack-time phases with evidence | Unlabeled evidence |
| --- | ---: | ---: | ---: | ---: |
| harrison / incident-002 | 546,609 | 106.33 h | 10 | 117,723 |
| wheeler / incident-648 | 461,004 | 17.62 h | 7 | 29,197 |
| wilson / incident-420 | 452,586 | 12.89 h | 8 | 15,640 |
| fox / incident-595 | 421,343 | 3.35 h | 6 | 381 |
| santos / incident-002 | 78,621 | 55.56 h | 2 | 78,410 |

All **79/79** attack intervals contain at least one alert evidence timestamp, but interval membership does not establish that an alert was caused by an attack. Counting phases touched by a card's broad time span gives **5,266 / 100 / 45** cards touching zero / one / two or more phases. Counting phases containing actual evidence timestamps gives **5,268 / 112 / 31**. Among the 112 one-phase evidence cards, 22 also contain unlabeled alerts; only **90** cards (972 alerts) have every evidence alert in the same one phase. A card with multiple phases is left mixed and never receives a single phase label.

### Attack-time proxy counts by scenario (unique alert evidence)

| Scenario | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan | unlabeled |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fox | 559 | 410,564 | 388 | 323 | 17 | 1 | 253 | 2 | 2 | 9,527 | 51,447 |
| harrison | 1,256 | 416,011 | 3,239 | 296 | 94 | 20 | 821 | 6 | 32 | 9,709 | 162,456 |
| russellmitchell | 14 | 4,522 | 711 | 8 | 24 | 3 | 333 | 2 | 5 | 6,359 | 33,529 |
| santos | 777 | 4,522 | 832 | 104 | 57 | 4 | 120 | 3 | 15 | 6,567 | 117,768 |
| shaw | 716 | 4,522 | 105 | 9 | 54 | 5 | 3 | 2 | 1 | 1,478 | 63,676 |
| wardbeck | 756 | 4,522 | 23 | 3 | 41 | 6 | 137 | 2 | 15 | 1,509 | 83,976 |
| wheeler | 0 | 417,542 | 466 | 643 | 53 | 25 | 253 | 2 | 10 | 13,323 | 183,827 |
| wilson | 1,287 | 428,885 | 2,866 | 190 | 31 | 18 | 312 | 2 | 41 | 6,459 | 194,138 |

## Training unit and features

Incident cards are too mixed and long for a single phase target. The training unit is a **nonempty, nonoverlapping one-second UTC window**, scored when that second closes. The builder reads only the current alerts' `timestamp`, `source`, `severity`, and `event_type` from card evidence; it ignores card boundaries, card risk score, ATT&CK mappings, future alerts, and card-level entity aggregates. It bins each unique evidence alert by its own timestamp, so mixed cards contribute to several separate windows. Labels are assigned only when the **entire** `[second, second+1)` window lies inside one phase interval for that scenario. Other windows remain unlabeled and are excluded from supervised training and scoring.

There are **158,025** nonempty windows, **8,020** labeled and **150,005** unlabeled. The one-second unit retains the two-second `service_stop` intervals: there is one labeled active second in each of the eight scenarios. It also makes short phases very sparse; results for them are unstable.

The fixed 21-feature vector contains `alert_count`; counts by source (`wazuh`, `aminer`, other); counts by severity (`unknown`, low, medium, high, critical); and counts in fixed event families (`failed_login`, `successful_login`, `powershell`, `registry`, `new_user`, `web_server`, `multiple_web_server`, `suricata_tls`, `et_info`, `et_policy`, `aminer_detector`, other). The family mapper drops the volatile IPs and timestamps embedded in many raw Wazuh event-type strings. Scenario name, absolute window time, alert IDs, host/user/IP values, message text, interval labels, and card score are **metadata or excluded inputs**, never feature columns. See [`FEATURE_NAMES`](../src/triage/ml_features.py) and the leakage tests.

## Eight held-out-scenario folds

Both Wazuh and AMiner evidence for a scenario are held out together. The model applies `log1p` to counts, fits `StandardScaler` on training scenarios only, then fits a class-balanced multinomial Logistic Regression (`C=1`, `lbfgs`, `max_iter=5000`, seed 0). No feature selection or hyperparameter tuning uses the held-out scenario. The comparison rule uses the same windows and only `alert_count`: below 10 alerts it predicts the training-fold majority for that branch; at 10 or more it predicts that branch's training-fold majority. In every fold these were `dnsteal` and `dirb`, respectively. The threshold was fixed before evaluating folds.

Macro F1 averages only classes with **nonzero test support** in that fold. A zero-support class has null per-class precision/recall/F1 and an all-zero actual row in the confusion matrix; any predictions of that class remain visible in its predicted column. Wheeler has no `cracking` interval and therefore no test support for that class.

| Held-out scenario | Labeled test windows | Logistic macro F1 | Rule macro F1 | Missing test class |
| --- | ---: | ---: | ---: | --- |
| fox | 1,433 | 0.433 | 0.164 | — |
| harrison | 2,586 | 0.333 | 0.160 | — |
| russellmitchell | 210 | 0.450 | 0.126 | — |
| santos | 379 | 0.429 | 0.092 | — |
| shaw | 180 | 0.324 | 0.092 | — |
| wardbeck | 189 | 0.357 | 0.068 | — |
| wheeler | 1,128 | 0.534 | 0.193 | cracking |
| wilson | 1,915 | 0.357 | 0.167 | — |
| **Pooled out-of-scenario predictions** | **8,020** | **0.390** | **0.160** | — |

### Pooled per-class agreement with the attack-time proxy

| Phase | Support | Logistic P | Logistic R | Logistic F1 | Rule P | Rule R | Rule F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cracking | 959 | 0.714 | 0.005 | 0.010 | 0 | 0 | 0 |
| dirb | 4,973 | 1.000 | 0.997 | 0.998 | 0.900 | 0.999 | 0.947 |
| dnsteal | 1,480 | 0.605 | 0.680 | 0.640 | 0.521 | 0.880 | 0.655 |
| network_scans | 149 | 0.060 | 0.181 | 0.090 | 0 | 0 | 0 |
| privilege_escalation | 60 | 0.622 | 0.467 | 0.533 | 0 | 0 | 0 |
| reverse_shell | 20 | 0.008 | 0.100 | 0.015 | 0 | 0 | 0 |
| service_scans | 154 | 0.556 | 0.260 | 0.354 | 0 | 0 | 0 |
| service_stop | 8 | 0.163 | 0.875 | 0.275 | 0 | 0 | 0 |
| webshell | 30 | 0.037 | 0.433 | 0.068 | 0 | 0 | 0 |
| wpscan | 187 | 0.934 | 0.909 | 0.921 | 0 | 0 | 0 |

The pooled Logistic Regression confusion matrix is below (rows are actual proxy phases, columns follow the class order near the top of this document). Each fold's full Logistic and rule matrices are in [ml_baseline.json](ml_baseline.json).

| Actual phase | cracking | dirb | dnsteal | network_scans | privilege_escalation | reverse_shell | service_scans | service_stop | webshell | wpscan |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| cracking | 5 | 0 | 530 | 135 | 4 | 147 | 9 | 11 | 117 | 1 |
| dirb | 2 | 4,956 | 2 | 1 | 0 | 1 | 1 | 0 | 0 | 10 |
| dnsteal | 0 | 0 | 1,006 | 263 | 4 | 5 | 10 | 6 | 186 | 0 |
| network_scans | 0 | 0 | 64 | 27 | 0 | 40 | 5 | 1 | 12 | 0 |
| privilege_escalation | 0 | 0 | 22 | 0 | 28 | 3 | 2 | 2 | 3 | 0 |
| reverse_shell | 0 | 0 | 6 | 0 | 1 | 2 | 1 | 1 | 9 | 0 |
| service_scans | 0 | 0 | 20 | 15 | 6 | 47 | 40 | 14 | 11 | 1 |
| service_stop | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 7 | 0 | 0 |
| webshell | 0 | 0 | 8 | 5 | 0 | 2 | 1 | 1 | 13 | 0 |
| wpscan | 0 | 0 | 5 | 4 | 2 | 1 | 3 | 0 | 2 | 170 |

## Interpretation and limits

The Logistic Regression baseline improves pooled macro F1 against the fixed alert-count rule, but it nearly misses `cracking` and has very low precision for `reverse_shell`, `webshell`, and `network_scans`. The rare classes have only 8–60 windows overall, so a single window can move their fold metrics substantially. The `dirb` interval accounts for 4,973 of the 8,020 labeled windows and its near-perfect agreement can obscure weaknesses elsewhere. The rule predicts only two phases and is deliberately weak but transparent.

The [AIT-ADS dataset record](https://zenodo.org/records/8263181) provides attack-time intervals, and the [authors' paper](https://www.skopik.at/ait/2024_cset.pdf) explains that unrelated alerts can occur inside attack intervals and delayed attack-related alerts outside them. Thus the reported precision, recall, F1, and matrices measure **agreement with attack-time proxy labels among selected nonempty windows**. They do not measure verified maliciousness, benign-alert false-positive rate, incident grouping correctness, or analyst risk-ranking quality. The 150,005 outside-interval windows remain unlabeled. Event-level attribution would require the separately labeled source logs described in the [authors' analysis repository](https://github.com/ait-aecid/alert-data-set).
