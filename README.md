# capston-proj
# AI-Assisted Security Alert Triage

This capstone project builds an **offline security-alert triage prototype**. It organizes alerts from different detection tools into candidate incident cards, ranks those cards using explicit rules, and preserves supporting alert evidence.

A separate machine-learning experiment predicts **attack phases from one-second alert windows**. The current classifier is Logistic Regression. Its predictions are not yet attached to incident cards and do not determine their risk scores.

## Problem and goal

Security analysts receive many individual alerts with different formats and limited context. Related activity may appear in several records, while ordinary activity can also trigger alerts. Reviewing every alert separately makes it difficult to understand what happened and decide what deserves investigation.

The project aims to:

1. Normalize alerts into a common format.
2. Remove exact duplicate records.
3. Group related alerts into candidate incidents.
4. Rank those groups with an explainable priority score.
5. Investigate whether ML can provide useful attack-phase context.

We have implemented the grouping and ranking pipeline and completed an initial ML experiment. We have not yet measured analyst time saved or verified that every generated group represents a meaningful incident.

## What is implemented

| Component | Current behavior |
| --- | --- |
| Input loading | Reads JSON Lines and small JSON demo arrays |
| Normalization | Handles Wazuh and AMiner schemas, including Suricata alerts wrapped in Wazuh records |
| Deduplication | Removes identical original JSON objects |
| Correlation | Groups alerts through shared entities and time within the same scenario |
| Incident cards | Exports ranked JSON groups containing entities, evidence, score ingredients, and limited ATT&CK annotations |
| Incident audit | Measures card sizes, durations, and overlap with attack-time intervals |
| ML features | Creates 21 count features for each nonempty one-second window |
| ML baseline | Evaluates Logistic Regression against an alert-count rule using eight held-out scenarios |
| Tests | 18 existing tests passed during verification |

## Dataset

The project uses the [AIT Alert Data Set (AIT-ADS)](https://zenodo.org/records/8263181), which contains **2,655,821 alerts across eight synthetic scenarios**.

The published detector breakdown is:

| Detector | Alerts |
| --- | ---: |
| Wazuh | 2,293,628 |
| Suricata | 306,635 |
| AMiner | 55,558 |

The downloaded alert files are organized as:

```text
data/raw/ait_ads/
├── fox_wazuh.json
├── fox_aminer.json
├── harrison_wazuh.json
├── harrison_aminer.json
├── ... other scenario pairs ...
└── labels.csv
```

Each scenario has one Wazuh file and one AMiner file. **Suricata alerts are included inside the Wazuh files**, rather than supplied as separate files.

The alert files use JSON Lines: each line contains one JSON object. The scenarios contain normal activity alongside multi-step attacks, including scanning, webshell activity, password cracking, privilege escalation, and data exfiltration.

An alert is an observation reported by a detector. It is not automatically a confirmed attack.

### What the records look like

The detectors use different field names:

| Information | Wazuh fields | AMiner fields |
| --- | --- | --- |
| Timestamp | `@timestamp` | `LogData.Timestamps` |
| Event description | `data.alert.signature`, `rule.description`, or log text | `AnalysisComponent` and `LogData.RawLogData` |
| Severity | `rule.level` | Unavailable in these records; retained as `null` |
| Host | Hostname or agent information | `AMiner.ID` |
| Alert ID | `id`, with a hash fallback | `AMiner.AlertID` when available; otherwise a derived hash |

For example, the anonymized Wazuh test fixture includes:

```json
{
  "id": "1686151580.106246",
  "@timestamp": "2022-01-15T03:45:39.681006Z",
  "agent": {
    "ip": "10.35.32.1",
    "name": "wazuh-client"
  },
  "rule": {
    "level": 6,
    "description": "IDS event."
  },
  "data": {
    "srcip": "192.0.2.4",
    "dstip": "198.51.100.85:80"
  }
}
```

Normalization converts its timestamp to whole-second UTC, maps severity to `medium`, and removes the port from the destination IP.

The common alert schema contains:

```text
alert_id, timestamp, source, event_type, severity,
host, user, source_ip, destination_ip,
message, scenario, raw
```

Missing information stays missing. AMiner detector values are not converted into invented Wazuh severity levels.

### What `labels.csv` means

The label file has 79 attack-phase intervals:

```text
scenario,attack,start,end
```

`start` and `end` are Unix-second UTC boundaries. They describe when a phase occurred in a scenario.

These are **attack-time proxy labels**. An unrelated alert can occur during an attack interval, and an attack-related alert can arrive outside it. Alerts and windows outside the intervals remain **unlabeled**, rather than being assigned a benign class.

## Workflow

```text
Wazuh and AMiner alert files
                 |
                 v
Normalize fields and timestamps
                 |
                 v
Remove exact duplicate raw records
                 |
                 v
Correlate alerts by scenario, entity, and time
                 |
                 v
Ranked incident cards with evidence
                 |
                 +--> Audit grouping quality
                 |
                 +--> Re-bin retained evidence by its own timestamp
                              |
                              v
                    One-second feature rows
                              |
                              v
                    Attack-time proxy labels
                              |
                              v
                    Offline ML evaluation
```

The ML feature builder reads alert evidence from the card outputs, but **card boundaries do not define ML samples**. Alerts are regrouped by their individual timestamps.

## What is an incident card?

An **incident card is a JSON summary of one candidate group of related alerts**.

Each card contains:

- Incident ID and start/end times.
- Number of retained alerts.
- Observed hosts, users, and source/destination IPs.
- Rule-based risk score and category.
- Numeric ingredients explaining the score.
- Limited MITRE ATT&CK annotations with supporting alert IDs.
- Per-alert evidence: ID, timestamp, source, event type, severity, and message.

The current cards are structured JSON outputs. An interactive review interface is future work.

Full raw objects are retained during normalization, but they are not embedded in exported cards. Recovering a complete original record requires the source data.

### How alerts are grouped

Two alerts can connect when they:

1. Belong to the same scenario.
2. Share a nonempty value in the same entity field: `host`, `user`, `source_ip`, or `destination_ip`.
3. Occur at most 15 minutes apart.

Connected alerts form a group. An indexed union-find implementation avoids checking every pair of alerts in a dense window.

**The 15-minute limit applies to individual links, not the total duration of a card.** A chain of qualifying links can therefore create a card spanning hours or days. The current audit shows that this needs improvement.

### Example from the working demo

The hand-authored demo contains six records, including one exact duplicate. After deduplication, five alerts produce two cards.

Four alerts concerning Alice’s workstation occur between 10:00 and 10:12:

```text
10:00  Failed login
10:04  PowerShell activity
10:09  Registry modification
10:12  New user account
```

An abbreviated output card is:

```json
{
  "incident_id": "incident-001",
  "risk_score": 82,
  "risk_level": "critical",
  "alert_count": 4,
  "time_start": "2026-09-16T10:00:00Z",
  "time_end": "2026-09-16T10:12:00Z",
  "entities": {
    "host": ["workstation-07"],
    "user": ["alice"],
    "source_ip": ["192.168.1.20"],
    "destination_ip": ["10.0.0.10"]
  },
  "risk_reason": {
    "maximum_severity": 8,
    "alert_volume_points": 12,
    "entity_points": 8,
    "attack_mapping_points": 30
  }
}
```

The complete card also includes evidence and ATT&CK annotations. An unrelated service-start alert forms the second card, with a score of 12.

This demonstrates the pipeline’s behavior; it is not a measured attack-detection result.

## How card risk is calculated

The implemented score is:

```text
R = min(100,
        4*S
        + min(20, 4*(n-1))
        + min(10, 2*E)
        + min(30, 10*T))
```

Where:

| Variable | Meaning |
| --- | --- |
| `S` | Highest severity value: unknown/null=1, low=2, medium=5, high=8, critical=10 |
| `n` | Number of retained alerts |
| `E` | Number of nonempty entity field types among host, user, source IP, and destination IP |
| `T` | Number of distinct matched ATT&CK technique IDs |

Entity points count **available field types**, not distinct entities or evidence that those entities corroborate an attack.

Risk categories are:

```text
Low:       below 25
Medium:    25–49
High:      50–74
Critical:  75 or above
```

The demo card scores:

```text
4*8 + 12 + 8 + 30 = 82
```

The score is a manually defined priority heuristic. **82/100 does not mean an 82% probability of attack.**

### Implemented ATT&CK annotations

| Event/message marker | Annotation |
| --- | --- |
| Failed login | T1110 — Brute Force |
| PowerShell | T1059.001 — PowerShell |
| New user | T1136 — Create Account |
| Registry | T1112 — Modify Registry |

These are simple marker matches. For example, a failed-login marker can receive T1110 without establishing that a brute-force attack occurred.

## What machine learning currently does

The current experiment classifies attack phases using **nonempty, nonoverlapping one-second UTC windows**.

Each row contains 21 features:

| Feature group | Count |
| --- | ---: |
| Total alert count | 1 |
| Source counts: Wazuh, AMiner, other | 3 |
| Severity counts | 5 |
| Coarse event-family counts | 12 |

Wrapped Suricata records count under `source_wazuh`; the current schema has no separate `source_suricata` feature.

For the demo’s first second, the nonzero values are:

```text
alert_count = 1
source_wazuh = 1
severity_medium = 1
type_failed_login = 1
```

The other 17 values are zero.

A training label is assigned only when the entire second falls within one scenario-specific attack interval. Scenario IDs, absolute timestamps, alert IDs, entity values, messages, card risk scores, and future alerts are excluded from model features.

Training is offline. The script writes evaluation results; it does not currently save a deployed classifier.

### Evaluation protocol

Eight leave-one-scenario-out folds are used:

- Train on seven scenarios.
- Test on the remaining scenario.
- Hold out both Wazuh and AMiner together.
- Fit preprocessing using training data only.

The model applies `log1p` to counts, standardizes them, and fits class-balanced multinomial Logistic Regression.

The comparison baseline uses a threshold of ten alerts. Each branch predicts the majority phase learned from the training scenarios. This phase-classification rule is separate from the incident risk rules.

## Current results

### Incident grouping

Saved incident-audit results show:

| Measure | Result |
| --- | ---: |
| Retained alert evidence records | 2,655,236 |
| Candidate incident cards | 5,411 |
| Median alerts per card | 2 |
| Largest card | 546,609 alerts |
| Longest card duration | 106.325 hours |
| Alerts contained in the four largest cards | 70.9% |

The main grouping problem is **over-merging through transitive links**. A smaller card count does not demonstrate a proportional reduction in analyst workload when individual cards contain hundreds of thousands of alerts.

### Attack-phase classification

| Window population | Count |
| --- | ---: |
| Nonempty one-second windows | 158,025 |
| Proxy-labeled windows used for evaluation | 8,020 |
| Unlabeled windows excluded from fitting/scoring | 150,005 |

| Model | Pooled macro F1 | Accuracy |
| --- | ---: | ---: |
| Logistic Regression | 0.390 | 78.0% |
| Alert-count rule | 0.160 | 78.2% |

Logistic Regression improves **macro F1**, which gives each phase equal weight. It does not improve overall accuracy.

| Phase | Labeled windows | Correct LR predictions | LR F1 |
| --- | ---: | ---: | ---: |
| cracking | 959 | 5 | 0.010 |
| dirb | 4,973 | 4,956 | 0.998 |
| dnsteal | 1,480 | 1,006 | 0.640 |
| network_scans | 149 | 27 | 0.090 |
| privilege_escalation | 60 | 28 | 0.533 |
| reverse_shell | 20 | 2 | 0.015 |
| service_scans | 154 | 40 | 0.354 |
| service_stop | 8 | 7 | 0.275 |
| webshell | 30 | 13 | 0.068 |
| wpscan | 187 | 170 | 0.921 |

The model performs well on some phases and poorly on others. `dirb` accounts for 62.0% of labeled windows, while several phases have very few examples.

These metrics measure **agreement with attack-time proxy labels among selected windows**. They do not establish malicious-alert detection accuracy, a benign false-positive rate, or incident-ranking correctness.

Detailed evidence is stored in:

```text
results/incident_audit.json
results/window_support.json
results/ml_baseline.json
results/OCTOBER_BASELINE.md
```

The code, saved-result consistency, demo output, and tests were checked. The full-data experiment was not regenerated during documentation verification.

## Run the project

Run commands from the repository root.

### Setup, demo, and tests

Use Python 3.12 for the pinned dependencies:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt

PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/sample_alerts.json \
  --output outputs/demo_incidents.json

PYTHONPATH=src .venv/bin/pytest -q
```

### Process AIT-ADS and reproduce the ML experiment

Download the paired scenario files and `labels.csv` into `data/raw/ait_ads/`, then run:

```bash
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/raw/ait_ads \
  --output outputs/ait_ads

PYTHONPATH=src .venv/bin/python scripts/analyze_incidents.py

PYTHONPATH=src .venv/bin/python scripts/build_window_features.py

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/train_baseline.py
```

Directory processing combines both source files within each scenario and processes one scenario at a time.

For a bounded smoke test:

```bash
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/raw/ait_ads/fox_wazuh.json \
  --max-records 1000 \
  --output outputs/fox_smoke.json
```

For directory input, `--max-records` limits **each source file**. Bounded outputs cannot reproduce the full-data metrics.

Raw data, generated cards, and window datasets are Git-ignored. A fresh clone can run the demo and tests; full reproduction requires downloading the data.

## Next work

1. **Improve incident boundaries.** Compare maximum card spans, inactivity gaps, and stricter entity links. Measure card size, duration, phase mixing, and retained evidence.
2. **Compare stronger classifiers.** Keep Logistic Regression as the baseline and evaluate Random Forest and gradient-boosted trees using the same features and held-out scenarios. Tune only within training scenarios.
3. **Investigate weak phases.** Inspect errors for `cracking`, `reverse_shell`, `webshell`, and `network_scans`; test whether trailing, past-only features provide useful context.
4. **Strengthen evaluation labels.** Investigate the authors’ event-level labels and matching source data before evaluating confirmed maliciousness.
5. **Integrate validated phase context into cards.** Match predictions to supporting evidence and allow multiple phases within a card. Current windows aggregate scenario-wide activity, so entity-scoped predictions need evaluation before attributing a phase to a particular host.
6. **Evaluate analyst usefulness.** Develop a review interface and assess whether the resulting cards help analysts investigate activity.

More complex models may capture nonlinear relationships, but they do not automatically fix ambiguous labels, sparse examples, or oversized incident groups.

## Sources

- [AIT Alert Data Set](https://zenodo.org/records/8263181)
- [Introducing a New Alert Data Set for Multi-Step Attack Analysis](https://doi.org/10.1145/3675741.3675748)
- [Authors’ dataset-generation and analysis repository](https://github.com/ait-aecid/alert-data-set)

Documentation checked against project commit `669c03c`.
