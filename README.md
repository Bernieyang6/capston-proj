# capston-proj
# AI-Assisted Security Alert Triage System

This capstone project builds a small system that helps a security analyst handle too many security alerts. It reads a file of alerts, removes duplicates, groups related alerts into possible incidents, predicts each incident's risk with machine learning, and explains the behavior with MITRE ATT&CK techniques.

The project is a prototype for offline test data. It is **not** a live SOC, antivirus product, or automatic blocking system.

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
Create incident features
       ↓
ML model predicts risk probability
       ↓
ATT&CK mapping and explanation
       ↓
Ranked incident results
```

## What is AI in this project?

Rules are used for predictable jobs, such as removing exact duplicates and grouping alerts with the same user, host, IP address, and close timestamp.

Machine learning is used for **risk prediction**. The model receives features from one grouped incident and predicts the probability that it is high risk.

Example incident features:

| Feature | Example value |
| --- | --- |
| `failed_login_count` | `8` |
| `successful_login_after_failures` | `true` |
| `powershell_detected` | `true` |
| `alerts_in_10_minutes` | `12` |
| `attack_technique_count` | `2` |
| `original_severity_score` | `8` |
| `important_asset` | `true` |

The initial model should be **Logistic Regression** because it is simple and explainable. A Random Forest model can be added later for comparison.

> Important: the model needs labeled training incidents. A label is the answer it should learn, for example `high_risk` or `low_risk`. For this capstone, labels can come from known public or simulated attack scenarios. A small simulated dataset demonstrates the pipeline; it does not prove production-level security accuracy.

## Suggested project structure

```text
cs4094/
├── README.md
├── requirements.txt
├── data/
│   ├── raw/                 # Original CSV or JSON alert files
│   ├── processed/           # Cleaned alerts and grouped incidents
│   └── sample_alerts.json   # Small demo dataset
├── models/                  # Saved trained ML models
├── notebooks/               # Optional exploration and experiments
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── load_data.py         # Read and validate alert data
│   ├── normalize.py         # Standardize timestamps and fields
│   ├── deduplicate.py       # Remove repeated alerts
│   ├── correlate.py         # Group alerts into incidents
│   ├── features.py          # Build ML features per incident
│   ├── train.py             # Train and save the model
│   ├── predict.py           # Predict incident risk
│   ├── attack_mapping.py    # Map alert patterns to ATT&CK techniques
│   ├── summarize.py         # Create evidence-based explanations
│   └── main.py              # Run the full pipeline
├── tests/
│   ├── test_deduplicate.py
│   ├── test_correlate.py
│   └── test_features.py
└── outputs/                 # Generated incident reports
```

## Alert input format

Start with JSON because it is easy to read and test. Every alert should have a unique ID, timestamp, source information, event type, and severity.

```json
[
  {
    "alert_id": "a001",
    "timestamp": "2026-09-16T10:01:00Z",
    "user": "bob",
    "host": "workstation-07",
    "source_ip": "192.168.1.20",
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
    "event_type": "powershell",
    "severity": "high",
    "message": "Suspicious PowerShell command"
  }
]
```

## Incident labels for training

The ML model trains on **incidents**, not individual alerts. After grouping alerts, store one row per incident with a label.

```csv
incident_id,failed_login_count,successful_login_after_failures,powershell_detected,alerts_in_10_minutes,high_risk
i001,8,true,true,12,1
i002,1,false,false,1,0
i003,0,false,false,2,0
```

- `high_risk = 1`: known simulated attack or suspicious scenario.
- `high_risk = 0`: benign or low-risk scenario.

Use only features that would be available at prediction time. Do not include `high_risk` itself, or an analyst's final decision, as an input feature.

## Initial ATT&CK mappings

| Alert pattern | MITRE ATT&CK technique |
| --- | --- |
| Many failed logins in a short time | `T1110 - Brute Force` |
| Suspicious PowerShell command | `T1059.001 - PowerShell` |
| New user account created | `T1136 - Create Account` |
| Large local file collection | `T1005 - Data from Local System` |
| Windows Registry modified | `T1112 - Modify Registry` |

ATT&CK mappings should be shown as an explanation. They do not automatically mean an incident is malicious.