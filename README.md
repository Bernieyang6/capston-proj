# capston-proj
# AI-Assisted Security Alert Triage System

This capstone project builds an offline prototype that helps a security analyst triage many alerts. The runnable baseline reads security alerts, normalizes Wazuh and AMiner records, removes only exact duplicates, groups related alerts into possible incidents, ranks them with an explainable rule-based risk score, and gives evidence-backed MITRE ATT&CK explanations. It does **not** train or use ML yet.

The project is a prototype for offline test data. It is **not** a live SOC, antivirus product, or automatic blocking system.

## Dataset

The project will use the [AIT Alert Data Set (AIT-ADS)](https://doi.org/10.5281/zenodo.8263181) as its primary dataset. AIT-ADS contains 2,655,821 synthetic alerts from three intrusion-detection systems:

| Source | Alerts |
| --- | ---: |
| Wazuh | 2,293,628 |
| Suricata | 306,635 |
| AMiner | 55,558 |

The alerts cover eight multi-step attack scenarios and include normal activity that creates false positives. The documented attack phases include scans, webshell upload, password cracking, remote command execution, privilege escalation, data exfiltration, and stopped services. `labels.csv` provides the start and end times of attack phases for each scenario.

Raw data belongs in `data/raw/ait_ads/` and is intentionally ignored by Git. The supplied local AIT-ADS files were inspected for this baseline: they are JSON-lines files (one JSON object per line), not JSON arrays. Wazuh records expose `@timestamp`, `agent`, `rule`, `data`, and `full_log`; AMiner records expose `LogData`, `AMiner`, and `AnalysisComponent`. The AMiner mapping uses these observed fields, including parsing its raw audit-log line only for optional user and remote-address evidence. Its observed `AMiner.ID` identifies the reporting system rather than each alert, so alerts without an explicit AMiner alert ID receive a deterministic ID derived from their raw record.

> Dataset limitation: AIT-ADS is synthetic and has only eight scenarios. It is appropriate for evaluating alert correlation and multi-step attack analysis, but results must not be presented as proof that the model will generalize to every real enterprise network.

## Project goal

Given many individual alerts, produce a smaller ranked list of incidents such as:

```text
Possible Incident: Account Compromise
Risk: High (91/100)
ATT&CK: T1110 Brute Force, T1059.001 PowerShell
Reason: Repeated failed logins were followed by a successful login and a suspicious PowerShell command.
```

## System flow

```text
JSON or CSV alerts
       ↓
Validate and normalize data
       ↓
Remove duplicate alerts
       ↓
Group related alerts into incidents
       ↓
Rank with an explainable rule-based score
       ↓
ATT&CK mapping and evidence
       ↓
Ranked incident results
```

## Current baseline and future AI work

Rules are used for predictable jobs, such as removing exact duplicates and grouping alerts with the same user, host, IP address, and close timestamp.

The current baseline deliberately has no trained model. Its risk score is a transparent combination of maximum normalized severity, alert count, entity breadth, and supported ATT&CK mappings. A later milestone can add ML for attack-phase classification and risk prediction once time labels and a scenario-level evaluation split are implemented.

Example incident features:

| Feature | Example value |
| --- | --- |
| `alert_source` | `Wazuh` |
| `alert_rule_or_name` | `Suricata: Alert - ...` |
| `host_count` | `2` |
| `ip_count` | `3` |
| `alerts_in_5_minutes` | `12` |
| `severity_statistics` | `max=high, mean=2.7` |
| `ordered_alert_types` | `scan → webshell → command execution` |

The initial model should be **Logistic Regression** or **LightGBM** using normalized, aggregated alert features because these models are fast and explainable. A GRU, BiLSTM, or small Transformer can be added to test whether alert ordering improves attack-phase prediction.

> Important: labels are assigned from AIT-ADS attack-phase time intervals. `false_positive`/normal windows are negative examples; an attack-phase label is a positive class. A risk label should be derived only after the phase is known, using a documented mapping, rather than pretending the dataset contains human analyst risk judgments.

## Implemented project structure

```text
capston/
├── README.md
├── requirements.txt
├── data/
│   ├── raw/                 # Original CSV or JSON alert files
│   │   └── ait_ads/         # Downloaded AIT-ADS files (keep out of Git)
│   ├── processed/           # Normalized, labeled alerts and grouped incidents
│   └── sample_alerts.json   # Small demo dataset
├── models/                  # Saved trained ML models
├── notebooks/               # Optional exploration and experiments
├── src/
│   └── triage/
│       ├── load_data.py     # JSON array / JSON-lines ingestion and filename metadata
│       ├── normalize.py     # Canonical schema with raw-record retention
│       ├── deduplicate.py   # Stable exact-only duplicate removal
│       ├── correlate.py     # 15-minute, shared-entity correlation
│       ├── summarize.py     # Incident cards, risk, evidence, ATT&CK mapping
│       └── main.py          # CLI runner
├── tests/test_pipeline.py
└── outputs/                 # Generated incident reports
```

## Run the demo

Use Python 3.11+ (the baseline itself uses only the standard library; `pytest` is for tests):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python -m triage.main --input data/sample_alerts.json --output outputs/demo_incidents.json
```

The six demo alerts include one exact duplicate. The remaining five produce two incidents: a higher-risk four-alert incident with failed-login and PowerShell evidence, plus an unrelated later event.

Run tests with:

```bash
PYTHONPATH=src pytest -q
```

To process an AIT-ADS source file, point the same command at it. For example, `fox_wazuh.json` and `fox_aminer.json` infer `source` and `scenario=fox` from their filenames:

```bash
PYTHONPATH=src python -m triage.main --input data/raw/ait_ads/fox_wazuh.json --output outputs/fox_wazuh_incidents.json
```

## Alert input format

AIT-ADS has heterogeneous JSON fields because Wazuh, Suricata, and AMiner emit different alert formats. Normalize every raw alert to one canonical schema before deduplication, correlation, or training. Keep the raw JSON unchanged for traceability.

```json
[
  {
    "alert_id": "wazuh-a001",
    "timestamp": "2026-09-16T10:01:00Z",
    "user": "bob",
    "host": "workstation-07",
    "source_ip": "192.168.1.20",
    "source": "wazuh",
    "event_type": "failed_login",
    "severity": "medium",
    "message": "Login attempt failed"
  },
  {
    "alert_id": "a002",
    "timestamp": "2026-09-16T10:05:00Z",
    "user": "bob",
    "host": "workstation-07",
    "source_ip": "192.168.1.20",
    "source": "wazuh",
    "event_type": "successful_login",
    "severity": "medium",
    "message": "Login succeeded"
  },
  {
    "alert_id": "a003",
    "timestamp": "2026-09-16T10:07:00Z",
    "user": "bob",
    "host": "workstation-07",
    "source_ip": "192.168.1.20",
    "source": "wazuh",
    "event_type": "powershell",
    "severity": "high",
    "message": "Suspicious PowerShell command"
  }
]
```

## Training labels and split

Create one training row per correlated incident or fixed time window. Join the window with `labels.csv` by scenario and timestamp. A first version can predict a single `phase_label`; windows outside an attack interval should be labelled `false_positive` or `normal` according to the data documentation.

```csv
scenario,window_start,alert_count,host_count,source_count,phase_label
fox,2022-01-20T10:00:00Z,12,2,2,service_scans
fox,2022-01-20T11:00:00Z,1,1,1,false_positive
```

- Train on complete scenarios and test on a held-out scenario, rather than randomly splitting individual alerts. A random split would leak highly similar alerts from the same attack execution into both training and test sets.
- Use leave-one-scenario-out validation when practical: train on seven scenarios and test on the eighth, rotating the held-out scenario.
- Handle class imbalance explicitly with class weights, balanced sampling, and per-class metrics.

Use only features that would be available at prediction time. Do not include the phase label, a future alert, or an analyst's final decision as input features.

## Training hardware

An NVIDIA RTX 4070 Super (12 GB VRAM) is sufficient for this project:

- Logistic Regression, LightGBM, and CatBoost should train comfortably.
- GRU or BiLSTM sequence models are appropriate and should fit with ordinary mini-batches.
- A small Transformer is feasible; start with 4–6 layers, hidden size 256, and batch size 16 or 32, then tune for GPU memory.
- Do not train a large language model from scratch. The dataset is large enough for alert modeling but is not a foundation-model training corpus.

## Initial ATT&CK mappings

| Alert pattern | MITRE ATT&CK technique |
| --- | --- |
| Many failed logins in a short time | `T1110 - Brute Force` |
| Suspicious PowerShell command | `T1059.001 - PowerShell` |
| New user account created | `T1136 - Create Account` |
| Large local file collection | `T1005 - Data from Local System` |
| Windows Registry modified | `T1112 - Modify Registry` |

ATT&CK mappings should be shown as an explanation. They do not automatically mean an incident is malicious.

## Recommended first milestones

1. Create `data/sample_alerts.json` with benign activity and representative attack alerts so the pipeline can be developed before the full download.
2. Download AIT-ADS on the desktop machine into `data/raw/ait_ads/` and keep it out of Git.
3. Implement `load_data.py` and source-specific normalization into the canonical schema.
4. Implement `label.py` to assign time-based attack-phase labels from `labels.csv`.
5. Implement duplicate removal and correlation by host, IP, alert source, and time window.
6. Build a scenario-level train/validation/test split and tabular incident features.
7. Train Logistic Regression or LightGBM; compare it with a simple rule-based score.
8. Add a GRU/BiLSTM or small Transformer only after the baseline works.
9. Add a small Streamlit dashboard only after the command-line pipeline works.

## Evaluation

The final project should report more than model accuracy. Useful measurements are:

- **Alert reduction:** how many raw alerts became fewer incident cards.
- **Grouping quality:** whether alerts from the same known scenario are grouped correctly.
- **Phase classification:** macro F1, precision, recall, and a confusion matrix for each attack phase.
- **Risk ranking:** whether known attack incidents appear near the top of the ranked list.
- **Scenario generalization:** performance on held-out scenarios, not only random-alert splits.
- **Explainability:** whether every result points to the alerts and ATT&CK techniques that support it.

## Non-goals

- Connecting to a real company network or SIEM.
- Automatically blocking users, computers, or IP addresses.
- Claiming the model can detect every unknown attack.
- Building a full production SOC dashboard.


ATT&CK mappings should be shown as an explanation. They do not automatically mean an incident is malicious.
