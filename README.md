# capston-proj
# AI-Assisted Security Alert Triage System

This capstone project builds an offline prototype that helps a security analyst triage many alerts. The runnable baseline reads security alerts, normalizes Wazuh and AMiner records, removes only exact duplicates, groups related alerts into possible incidents, ranks them with an explainable rule-based risk score, and gives evidence-backed MITRE ATT&CK explanations. It does **not** train or use ML yet.

The project is a prototype for offline test data. It is **not** a live SOC, antivirus product, or automatic blocking system.

## Dataset

The project uses the [AIT Alert Data Set (AIT-ADS)](https://doi.org/10.5281/zenodo.8263181) as its primary dataset. The local download has 2,655,821 JSON Lines: 2,600,263 in eight `*_wazuh.json` files and 55,558 in eight `*_aminer.json` files. Some Wazuh-wrapped records carry IDS/Suricata alert data; there are no separate Suricata JSON files in this local folder. The dataset's published source breakdown is:

| Source | Alerts |
| --- | ---: |
| Wazuh | 2,293,628 |
| Suricata | 306,635 |
| AMiner | 55,558 |

The alerts cover eight multi-step attack scenarios and include normal activity that creates false positives. The documented attack phases include scans, webshell upload, password cracking, remote command execution, privilege escalation, data exfiltration, and stopped services. `labels.csv` provides the start and end times of attack phases for each scenario.

Raw data belongs in `data/raw/ait_ads/` and is ignored by Git. All 16 local Wazuh and AMiner files have one JSON object per line (JSON Lines), not a JSON array. The separate `data/sample_alerts.json` is hand-authored demo data and does not validate the raw parser. The loader also accepts small JSON arrays for the demo; that path uses `json.load` and is not suitable for a very large array.

| Canonical field | Wazuh JSON Lines | AMiner JSON Lines |
| --- | --- | --- |
| `alert_id` | `id`; deterministic raw-record hash if absent | Deterministic raw-record hash; `AMiner.ID` is a reporting host, not an alert ID |
| `timestamp` | `@timestamp` (UTC ISO 8601) | First `LogData.Timestamps` Unix-second value; `DetectionTimestamp` fallback |
| `source`, `scenario` | `wazuh`, scenario from filename | `aminer`, scenario from filename |
| `event_type` | Source `event_type` if present; otherwise text-derived from `rule.description`, `full_log`, and groups | `AnalysisComponent.AnalysisComponentType` |
| `severity` | `rule.level` converted to low/medium/high/critical bands | Unavailable (`null`); detector probability/critical values are not severity |
| `host` | `predecoder.hostname`, then `agent.ip` or a specific agent name | `AMiner.ID` (reporting host IP) |
| `user` | Selected `data` user fields | `acct=` or `user=` parsed from `LogData.RawLogData` when present |
| `source_ip`, `destination_ip` | `data.srcip`/`data.dstip` variants; remove an IPv4 port suffix | `addr=` from raw log if valid IP; destination unavailable |
| `message` | IDS `data.alert.signature` when present; otherwise `rule.description`, with log fallback | Detector name plus `RawLogData` |
| `raw` | Full original JSON object | Full original JSON object |

Missing optional fields stay `null`. Some Wazuh `agent.name` values are the generic `wazuh-client`; these are not used as a host when a better identifier is available. Normalized timestamps are UTC seconds; an unparseable timestamp becomes `null` for audit visibility. All 55,558 local AMiner records have exactly one `LogData.Timestamps` value.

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

> Important: `labels.csv` only marks attack-phase time intervals. Its lack of a match does not prove an alert or window is a false positive. A risk label needs its own documented mapping; the dataset does not contain human analyst risk judgments.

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
│       ├── load_data.py     # JSON Lines ingestion and filename metadata
│       ├── normalize.py     # Canonical schema with raw-record retention
│       ├── label.py         # Scenario/time attack-phase interval join
│       ├── audit.py         # Streaming record and missing-field counts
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

Use `--max-records` for a bounded real-data smoke test. The full baseline loads all normalized alerts and raw records into memory, and its correlation step is not yet benchmarked for millions of alerts:

```bash
PYTHONPATH=src python -m triage.main --input data/raw/ait_ads/fox_wazuh.json --max-records 1000 --output outputs/fox_wazuh_smoke.json
PYTHONPATH=src python -m triage.main --input data/raw/ait_ads/fox_aminer.json --max-records 1000 --output outputs/fox_aminer_smoke.json
PYTHONPATH=src python -m triage.audit --max-records 1000
PYTHONPATH=src python -m triage.audit  # Full streaming validation; does not run correlation
```

With the local files, the 1,000-record smoke test produced 44 Wazuh cards from 1,000 unique alerts and 161 AMiner cards from 996 unique alerts (4 exact duplicates). Measured with `/usr/bin/time`, these runs took 0.30 s / 26 MB peak RSS and 0.21 s / 25 MB peak RSS, respectively. These are first-file-prefix examples, not evaluation metrics or a full-scale resource estimate. `PYTHONPATH=src .venv/bin/pytest -q` passed 9 tests.

### Full streaming audit of the local download

The audit parsed every record without a JSON error or dropping a record. Its counts agree with `wc -l`. For each source and scenario, the number of records missing a normalized ID, valid timestamp, event type, host identifier, or message was **zero**. Source and scenario were verified against the filename and the eight scenarios in `labels.csv`.

| Scenario | Wazuh records | AMiner records |
| --- | ---: | ---: |
| fox | 462,523 | 10,581 |
| harrison | 583,754 | 10,194 |
| russellmitchell | 41,488 | 4,056 |
| santos | 126,513 | 4,266 |
| shaw | 68,539 | 2,243 |
| wardbeck | 88,204 | 3,053 |
| wheeler | 603,939 | 12,222 |
| wilson | 625,303 | 8,943 |
| **Total** | **2,600,263** | **55,558** |

Optional missing fields are substantial and remain missing: Wazuh has 2,598,084 missing users, 286,072 missing source IPs, and 1,985,771 missing destination IPs. AMiner has 55,558 missing native alert IDs (a stable hash is used), 55,558 missing severities, 55,558 missing destination IPs, 54,832 missing source IPs, and 54,297 missing users. The interval join matched 1,717,524 Wazuh records and 47,057 AMiner records; 891,240 records were unmatched and remain unlabeled. Time interval membership is only a phase proxy, not proof that every matched alert is malicious.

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

The local `labels.csv` has columns `scenario,attack,start,end`: 79 attack-phase rows for eight scenarios, with Unix-second UTC boundaries. Seven scenarios have ten phase rows; `wheeler` has nine and no `cracking` row. Join each alert using the scenario in its source filename and its normalized event timestamp. `label.py` uses half-open intervals `[start, end)`, so a shared boundary belongs to the next phase. It checks for overlapping intervals. Alerts outside all intervals return `None` (unlabeled); `labels.csv` does not explicitly identify them as normal or false positives. For incident or time-window labels, define a separate policy for windows spanning phases before creating training targets.

```csv
scenario,window_start,alert_count,host_count,source_count,phase_label
fox,2022-01-20T10:00:00Z,12,2,2,service_scans
fox,2022-01-20T11:00:00Z,1,1,1,unlabeled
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

1. Benchmark memory and runtime on increasing real-data slices; then make correlation and incident output scalable before running all alerts.
2. Define a documented policy for unlabeled intervals and windows spanning multiple attack phases, then build a scenario-held-out evaluation set.
3. Compare a first trained model with the existing rule-based risk score for the October report and demo.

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
