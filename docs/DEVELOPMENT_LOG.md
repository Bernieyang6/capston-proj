# capston-proj
# AI-Assisted Security Alert Triage

This capstone project builds an **offline security-alert triage prototype**. It organizes alerts from different detection tools into candidate investigations and preserves supporting alert evidence. The current reference export adopts TheHive's case/linked-alert/observable structure and a documented maximum-linked-alert severity method, with unknown inputs disclosed. The original numeric priority formula remains a historical baseline.

Separate machine-learning experiments compare **completed observation-window durations** using fixed Logistic Regression, then **models on identical one-second windows** using Logistic Regression, Random Forest, and histogram gradient boosting. Predictions do not determine incident severity. All AIT interval labels are phase proxies, and all eight scenarios have already informed development.

## Review a batch of alerts on pawpaw

In a VS Code Remote SSH terminal connected to `pawpaw.rlogin`, run:

```bash
cd /home/ugrads/majors/ybernie/capston
PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py --server.address 127.0.0.1 --server.port 8501
```

In VS Code’s **Ports** panel, forward port **8501** to local port **8501**. Open [Batch alert review](http://127.0.0.1:8501/Batch_alert_review) in your browser.

1. Leave **Full dataset · Wazuh + AMiner** selected and click **Analyze alerts** once. The page checks for both detector exports for all eight AIT scenarios under `data/raw/`. Loose exports take precedence over matching members of `ait_ads_original_exports.tar.gz`. If an export is missing, the page names the scenario and detector.
2. Read the run totals, then start with the first card. The rule-based priority orders the incidents. **Priority**, **Predicted phase**, and **Host, user, or IP** narrow the list. A phase matches when any target second linked to the card has that prediction. **Clear filters** returns to the first page of the full ranking.
3. Open **Show details**. Under **Predicted phases**, choose a UTC target second to see its phase and prediction time. The frozen MLP scores each nonempty second in a named scenario using all observations in that second and the preceding ten seconds of that scenario. The prediction time is the end of the target second.
4. Click **View supporting original alert** to see the source JSON, verified by its record position and SHA-256 fingerprint. When several alerts on the card contributed to that second, select a supporting alert number. **Alerts in time order** opens the rest of the card’s evidence. Filters, details, and pagination reuse the completed run in the current Streamlit session.

**Upload files** accepts complete JSON or JSONL scenario exports. Detector filenames such as `russellmitchell_wazuh.json` identify their scenario. Other filenames use the record’s `scenario` field. Records without an assigned scenario or a valid timestamp remain available on incident cards.

### Verified full run on pawpaw

The one-click Streamlit run took **11 min 19 s** from button press to ranked cards. All 16 exports came from the original archive, one Wazuh and one AMiner export each for Fox, Harrison, Russellmitchell, Santos, Shaw, Wardbeck, Wheeler, and Wilson.

| Scenarios | Records received | After exact deduplication | Incidents | Eligible one-second targets | Successful predictions |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 2,655,821 | 2,655,236 | 12,404 | 158,025 | 158,025 |

The eligible and scored sets matched in every scenario. Each distinct nonempty scenario-second counted once across all its linked cards. Every server card had at least one target. An upload with undated and unassigned alerts exercised the **No eligible prediction for this incident.** view.

**Presenter example.** With filters cleared, open the first card, **Santos · incident-085 · Critical priority · 80/100**. Its first target is **2022-01-14T05:24:13Z**, and the predicted phase is **dnsteal** at **05:24:14Z**. Choose **View supporting original alert** to open record **165** in `santos_aminer.json`. The displayed object matched the original export and its SHA-256 fingerprint.

A separate invocation of the frozen CLI on the same target and its complete scenario context returned the same phase. The largest absolute difference across the ten model scores was **1.2 × 10⁻²¹**. Filtering by phase, clearing filters, changing pages, and opening that original alert used the single completed analysis.

To repeat the full page and model comparison on the server, run this command from the checkout.

```bash
RUN_FULL_BATCH=1 PYTHONPATH=src .venv/bin/python -m pytest -qs tests/test_full_batch_demo.py
```

## Present the frozen MLP on a Fox incident card

On `pawpaw.rlogin`, launch the existing Streamlit viewer with the verified saved prediction:

```bash
cd /home/ugrads/majors/ybernie/capston
TRIAGE_CARD_FILE=outputs/ait_ads_v3_15m/fox_incidents.json \
TRIAGE_PREDICTIONS=results/final_mlp_runtime_validation/runs/run-quQ2D5Ra/cli.jsonl \
PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py
```

From your own machine, run `ssh -N -L 8501:127.0.0.1:8501 ybernie@pawpaw.rlogin` and open [the local viewer](http://127.0.0.1:8501). On the first card page, choose **incident-1016 · fox** under **Inspect candidate on this page**. Its high rule-based priority is 68/100. Under **Candidate phase**, the Fox development demonstration shows **cracking**, model `final-mlp-v1`, for **[2022-01-18T12:39:11Z, 2022-01-18T12:39:12Z)**. The panel labels this prediction as scenario-level context for analyst review.

Use **Inspect prediction evidence** to open each reference and its original JSON. The viewer checks the archive member, one-based object position, scenario, source, timestamp and canonical raw SHA256. Nine references resolve to seven original records:

| Evidence menu | UTC on 2022-01-18 | Original source and object | Card |
| --- | --- | --- | --- |
| 1–3 · Target second | 12:39:11 | `fox_aminer.json` 10410, referenced once as an observation and twice as a feature witness | incident-1016 |
| 4–6 · Preceding history | 12:39:03 | `fox_wazuh.json` 446597–446599 | incident-1017, shown as scenario context |
| 7–9 · Preceding history | 12:39:06 | `fox_wazuh.json` 446600–446602 | incident-1016 |

Five bounded Fox cards overlap the target second (1013, 1015, 1016, 1017 and 1018). Card 1016 contains the retained target alert. Enter `aminer-5049c3fee5bb60e9` in **Evidence ID, reference, or message contains** to see the same source locator in its ordinary timeline. The preceding history covers [12:39:01Z, 12:39:11Z). Each prediction is displayed only over its saved target interval.

The sidebar accepts another saved prediction JSONL. To regenerate the development example, run `results/final_mlp_runtime_validation/demo.sh` and enter the path it prints. Card and filter changes read saved results. For the on-host Streamlit UI harness check, run:

```bash
cd /home/ugrads/majors/ybernie/capston
FOX_DEMO_PREDICTIONS="$(results/final_mlp_runtime_validation/demo.sh)" \
PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_phase_review.py
```

On pawpaw, Streamlit returned HTTP 200 on its loopback health endpoint. Streamlit AppTest opened the Fox card, selected each of its nine references and compared each displayed raw object with the packaged example. All 14 phase-review and existing viewer checks passed. The synthetic checks cover wrong-scenario and history-only overlaps, a single-second card, an unmatched card, gaps between predictions and unresolved references.

For historical comparisons, the full checkout run had 270 passes, three skips, one failure and three setup errors. The frozen MLP manifest includes the historical viewer checksum. Run its inference contract tests with `PYTHONPATH=results/final_mlp_runtime_validation/extracted/final_mlp_v1/src .venv/bin/python -m pytest -q tests/test_final_mlp.py` to use the verified package, as the demo launcher does. All 13 passed there. The separate frozen-candidate configuration test requires Python 3.12.15, and pawpaw's current environment uses 3.12.16.

## Current study: reference cases and controlled experiments (October 24, 2026)

Read [the incident-method research and field mapping](results/REFERENCE_INCIDENT_METHODS.md) and [the controlled experimental report](results/CONTROLLED_EXPERIMENTS.md) for sources, policies, comparison tables, per-class/per-scenario results, confusion matrices, timings, limitations and reproduction commands.

- **Incident representation and scoring:** local projection of TheHive investigation cases, linked alerts and observables; Kaspersky EDR Expert's maximum-linked-alert **severity**, not an attack probability or an invented 0–100 score. All 12,404 existing bounded candidate groups and 2,655,236 alert links are preserved. There are 481 partial-severity and 1,505 unscored cases; no missing AMiner severity is imputed. Native TheHive API compatibility and ranking accuracy are not claimed.
- **Experiment A — fixed model, varying completed windows:** pooled macro F1 is **0.390493 / 0.387957 / 0.348446 / 0.304056** for 1/10/30/60 seconds, with **8,020 / 2,287 / 1,145 / 663** scored examples. Larger windows change class mix, exclude short phases and introduce waiting delay. They do not improve the reference under this protocol.
- **Experiment B — fixed one-second data, varying models:** the completed historical comparison directly answers the question and has been independently revalidated. LR / RF / histogram boosting macro F1 is **0.390493 / 0.393938 / 0.390222**. RF's small pooled gain is uneven, and both trees retain serious weak-phase failures. The one-second representation was fixed independently of A's new results.
- **Recommendation:** retain one-second Logistic Regression as the completed-window reference. Keep the existing trailing-history results separate: adding past 30-second evidence to a one-second target is not a 30-second completed target. These are development comparisons, not an untouched final evaluation or calibrated risk assessment.

The [frozen protocol](configs/completed_window_protocol.json), [ML results](results/completed_window_comparison.json), [ML validation](results/completed_window_validation.json), [case/scoring audit](results/reference_case_adoption.json), and [case validation](results/reference_case_validation.json) provide inspectable provenance. The full suite passed **208 tests**. Generated JSONL stays under Git-ignored `outputs/`; raw inputs must be available to reproduce full-data runs.

From the repository root, the new entry points are:

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  .venv/bin/python scripts/compare_completed_windows.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python scripts/validate_completed_windows.py
PYTHONPATH=src .venv/bin/python scripts/report_completed_windows.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python scripts/adopt_reference_cases.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python scripts/validate_reference_cases.py
```

These defaults name the saved run. To repeat it, select fresh output paths as documented in the two reports; experiment/export commands refuse existing outputs. The sections below retain the historical pipeline and development milestones. `triage.main` and the existing viewer still expose the legacy cards and score; the new `adopt_reference_cases.py` command produces the adopted reference view without altering those baselines.

## Problem and goal

Security analysts receive many individual alerts with different formats and limited context. Related activity may appear in several records, while ordinary activity can also trigger alerts. Reviewing every alert separately makes it difficult to understand what happened and decide what deserves investigation.

The project aims to:

1. Normalize alerts into a common format.
2. Remove exact duplicate records.
3. Group related alerts into candidate incidents.
4. Rank those groups with an explainable priority score.
5. Investigate whether ML can provide useful attack-phase context.

We have implemented the grouping and ranking pipeline and completed a fixed-configuration ML comparison. We have not yet measured analyst time saved or verified that every generated group represents a meaningful incident.

## What is implemented

| Component | Current behavior |
| --- | --- |
| Input loading | Reads JSON Lines and small JSON demo arrays |
| Normalization | Handles Wazuh and AMiner schemas, including Suricata alerts wrapped in Wazuh records |
| Deduplication | Removes identical original JSON objects |
| Correlation | Selectable original baseline and experimental bounded groups with configurable duration, inactivity and entity matching |
| Incident cards v3 | V2 candidate cards plus lossless repeated-observation summaries, counts, time ranges and complete member locators |
| Local viewer | Streamlit filters; paginated cards, repeated groups and original members; rare-first review and complete timeline; localhost only |
| Grouping comparison | Baseline versus 15/30/60-minute caps with either entity policy; conservation, concentration and phase diagnostics |
| Incident audit | Measures card sizes, durations, and overlap with attack-time intervals |
| ML features | Creates 21 count features for each nonempty one-second window |
| ML baseline | Evaluates Logistic Regression against an alert-count rule using eight held-out scenarios |
| Model comparison | Reproduces the baseline and compares balanced Random Forest and histogram gradient boosting on identical windows/folds; saves every held-out prediction and independently checks metrics |
| Temporal context | Compares current-only counts with exact preceding 10/30/60-second sums from all windows, using the same frozen models and scenario folds |
| Tests | Existing pipeline/ML tests plus boundary, conservation, summary and Streamlit interaction tests |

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
message, scenario, detector_ids, raw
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

Incident Cards v2 adds a local Streamlit review interface. Cards are candidate incidents, not confirmed attacks.

Full raw objects are retained during normalization, but are not embedded in exported cards. Each v2 evidence record retains canonical entities, scenario, a SHA-256 `raw_fingerprint`, `source_file`, and 1-based JSON object position `source_record`. Recovering a complete original record requires that local source file. `evidence_ref` hashes the scenario and raw fingerprint, so repeated native alert IDs remain distinguishable. Exact raw duplicates are removed within a scenario; identical payloads in different scenarios remain separate.

### Baseline grouping

Two alerts can connect when they:

1. Belong to the same scenario.
2. Share a nonempty value in the same entity field: `host`, `user`, `source_ip`, or `destination_ip`.
3. Occur at most 15 minutes apart.

Connected alerts form a group. An indexed union-find implementation avoids checking every pair of alerts in a dense window.

**The baseline 15-minute limit applies to individual links, not total card duration.** A chain can create a card spanning hours or days. `--policy baseline` preserves this behavior (and remains the compatibility default). The v2 bounded policy below addresses this failure experimentally.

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

### Historical baseline incident grouping

The original saved incident-audit results show:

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

These historical ML results were not regenerated for Incident Cards v2. The full-data grouping comparison was rerun for v2; see the experiment notes below.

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

## Incident Cards v2: run and review

The boundary policies introduced in v2 remain unchanged. Current pipeline commands export v3 cards, preserving these fields and adding the presentation layer described below.

From the repository root, use the existing Python 3.12 environment or create one with the setup commands above. `requirements.txt` includes Streamlit. Internet access is needed to install dependencies; pipeline processing and review operate locally without an LLM or external service.

```bash
# Bounded demo: 15 minutes is an experimental setting, not a validated default.
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/sample_alerts.json --policy bounded \
  --max-duration-minutes 15 --inactivity-minutes 15 --entity-policy any \
  --output outputs/demo_v3.json

# Local viewer: open http://127.0.0.1:8501 on the machine running Streamlit.
PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py

# Existing and new tests, including Streamlit AppTest interactions.
PYTHONPATH=src .venv/bin/python -m pytest -q
```

The viewer initially loads `outputs/demo_v3.json`. Enter another local JSON path or output directory in its sidebar. Directory mode loads one scenario file at a time. Scenario, priority, overlapping UTC time range and case-insensitive entity filters operate on all cards in the loaded file. Unknown time ranges can be included explicitly. Card pages contain 10, 25 or 50 rows; entity and evidence pages contain at most 100. Select a card, ATT&CK technique, evidence page and individual alert to inspect all normalized details. Evidence search accepts a native alert ID, unambiguous reference or message substring. Empty outputs and legacy missing fields are supported; legacy native-ID annotations can be ambiguous.

`.streamlit/config.toml` binds to `127.0.0.1` and disables usage telemetry. On a remote class machine, use an SSH tunnel (`ssh -L 8501:127.0.0.1:8501 your-host`) and open the same local URL. The optional phase panel reads saved inference JSONL and resolves evidence from the local original-export archive.

### Boundary configuration and tradeoffs

| Option | Behavior |
| --- | --- |
| `--policy baseline` | Original connected components with no total-duration cap; any one matching entity field |
| `--policy bounded` | Requires an explicit `--max-duration-minutes`; rejects merges that exceed the entire component's duration |
| `--max-duration-minutes 15\|30\|60` | Experimental comparison settings, not validated defaults; any finite nonnegative cap is accepted |
| `--inactivity-minutes 15` | Maximum gap between matching alerts, inclusive; defaults to legacy `--window-minutes` (15) |
| `--entity-policy any` | At least one equal nonempty host, user, source IP or destination IP |
| `--entity-policy two_fields` | At least two equal nonempty entity fields on the same pair of alerts; requires bounded policy |

Both duration and gap thresholds are inclusive, including zero. Input is sorted by UTC time, native ID and stable evidence reference. Each entity key (or pair of keys) indexes only its latest alert. Most recent matching candidates are tried first, with deterministic tie ordering; every union rechecks the full earliest-to-current duration. A rejected merge does not search older components for that key. This is a greedy bounded policy, not an optimal partition or all admissible pairwise links. It can fragment activity near a cap, including alerts that could fit an older group. Complexity is sorting plus at most six indexed lookups/unions per alert, rather than a quadratic all-pairs scan; memory is linear in a scenario's alerts and entity keys.

The gap applies to the matching evidence link. It cannot be extended by unrelated activity in the group. Scenario isolation and source/destination IP roles are preserved. Missing entities never match; missing or invalid timestamps stay in singleton cards with unknown duration. Naive timestamps are interpreted as UTC, matching existing normalization. Normalization continues to use whole seconds.

`two_fields` reduces joins through a shared resolver, destination service, user account or reporting host alone. With fewer than two fields present it deliberately leaves the alert separate, with **no fallback** to one-field matching. It can still join shared infrastructure when two fields match, and it can strongly fragment sparse AMiner records or related activity across users/hosts. Smaller cards are not automatically more useful. No alert-count cap is imposed: dense bursts can remain very large even within 15 minutes. No retained alerts are truncated or discarded.

### Card schema and summary semantics

Existing score/category/evidence keys remain. New fields are `schema_version`, `scenario`, `candidate_incident`, `duration_seconds`, `priority_method`, `summary`, `missing_fields`, `event_type_counts`, `grouping` and `timeline`. `timeline` is a chronological array of references into the complete `evidence` array; invalid times sort last. All four entity fields are present, using empty arrays for unknown values. Time ranges and durations are `null` when unknown. Incident IDs remain sequential within an output file: identify a card by output file plus incident ID, not incident ID alone.

Templates report observed event counts and entity values, explicitly enumerate missing fields, and avoid causal or confirmed-attack claims. The rule-based score formula is unchanged: the demo still scores **82 and 12**. Numeric ingredients include weighted severity and the 100-point cap. ATT&CK annotations retain native supporting alert IDs and add reliable `evidence_refs`; marker matching does not establish technique execution. A grouping policy can affect score through group membership, even though the formula is unchanged.

### Reproduce the before/after comparison

```bash
# Existing demo; all seven settings (baseline, and three caps × two entity policies).
PYTHONPATH=src .venv/bin/python scripts/compare_grouping.py \
  --output results/incident_cards_v2_demo.json

# Reproducible transitive-chain failure, with viewer-ready outputs for every policy.
PYTHONPATH=src .venv/bin/python scripts/compare_grouping.py \
  --synthetic-chain --cards-dir outputs/chain \
  --output results/incident_cards_v2_chain.json

# Complete paired AIT-ADS files: no prefix limit.
PYTHONPATH=src .venv/bin/python scripts/compare_grouping.py \
  --input data/raw/ait_ads --labels data/raw/ait_ads/labels.csv \
  --output results/incident_cards_v2_full.json

# Generate reviewable full-data cards for a chosen experimental configuration.
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/raw/ait_ads --policy bounded --max-duration-minutes 30 \
  --inactivity-minutes 15 --entity-policy any --output outputs/ait_ads_v3_30m
```

To review the synthetic comparison, enter `outputs/chain/baseline` in the viewer, then switch to `outputs/chain/bounded_15m_any`. Thirteen alerts spaced ten minutes apart become one two-hour baseline card; the 15/30/60-minute caps produce 7/4/2 cards, retaining all thirteen. The ordinary demo remains two cards under all seven settings.

The comparison reports loaded/retained counts, card count, median/p95/max size and duration, largest-1/largest-4/largest-1%-of-cards alert concentration, per-policy correlation runtime, shared preparation time, total wall time and exact evidence-reference multiset checks. Median uses the midpoint and p95 uses nearest rank. Unknown durations are excluded and counted separately. Optional `--cards-dir` writes complete cards for every setting, which can be very large. `--max-records N` is a per-file prefix and explicitly marks results as limited. `--inactivity-minutes` changes candidate gaps; the comparison baseline always stays at its original 15 minutes.

With `--labels`, diagnostics count card-span interval overlap, evidence overlap, multiple interval/phase names, unlabeled evidence and cards touching each interval. Labels are scenario-specific half-open intervals. These are **diagnostics, not incident ground truth**: multiple phases can legitimately belong to one incident, and unlabeled activity is not benign. The comparison saves first/middle/last examples from the largest card in each scenario/policy and counts fragments of the largest baseline card; these are representative inspection aids, not a correctness score.

See [the v2 experiment notes](results/INCIDENT_CARDS_V2.md) and the saved JSON comparisons for actual runs, representative examples and remaining limitations. Raw datasets and complete generated card outputs remain Git-ignored.

## Incident Cards v3: repeated-alert summaries

V3 groups **similar observations within each existing incident** for presentation. These groups are not deduplication and do not claim records describe the same underlying event. Incident boundaries, defaults, original evidence count, priority formula, ATT&CK support and the complete chronological timeline remain unchanged. The original demo still scores 82 and 12.

### Generate cards and try the viewer

Use the Python 3.12 setup above (`.venv/bin/python -m pip install -r requirements.txt`). To see repeated groups and later pages immediately, run the explicitly synthetic demo:

```bash
PYTHONPATH=src .venv/bin/python scripts/demo_repeated.py
PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py
```

Open `http://127.0.0.1:8501`. The demo writes `outputs/demo_v3.json`: one incident containing 310 original alerts and 106 observation groups, including a 205-member group and 105 individually accessible observations with different message numbers. Group page 2 and member page 3 demonstrate access beyond the first page. This is a fixture, not a measured real incident.

To generate v3 cards from another source, use the existing pipeline:

```bash
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/sample_alerts.json --policy bounded --max-duration-minutes 15 \
  --output outputs/sample_v3.json

PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/raw/ait_ads --policy bounded --max-duration-minutes 15 \
  --output outputs/ait_ads_v3_15m
```

These commands explicitly choose the experimental 15-minute policy. Omitting boundary options still selects the original baseline; v3 changes presentation only. In the viewer, enter the desired card path or output directory in the sidebar. Existing v2 files still open. For v2 files, enable **Show repeated observations** to compute the presentation locally without modifying the file or inventing absent metadata.

The repeated summary shows the three most frequent signatures, counts and first/last times. Group tables contain at most 100 rows. Use **Rare observations first** or the group page control to reach individual observations. Select a group to inspect its exact fields, representative references, paginated original members and individual alert details. The complete timeline below it remains independent of group selection and retains the existing technique/message filters. The app caches selected-card indexes so pagination does not repeatedly sort or copy the entire evidence array. It still loads one JSON file into memory; it is not a disk-backed viewer.

### Exact matching and additional detector context

The signature contains `source`, `event_type`, `severity`, `host`, `user`, `source_ip`, `destination_ip`, exact `message`, and `detector_ids`. Source and destination roles are distinct. No new text normalization strips numbers, addresses, usernames, case or whitespace. Absent keys and JSON `null` both mean unknown; explicit empty strings remain distinct from unknown. Matching records with missing fields have less observed context, not corroboration of event identity.

Raw-data inspection found these identifiers, now preserved additively in normalized and exported evidence:

| Source field | `detector_ids` key | Meaning |
| --- | --- | --- |
| Wazuh `rule.id` | `wazuh_rule` | Rule identifier |
| Wrapped Suricata `data.alert.gid` | `suricata_gid` | Generator identifier |
| Wrapped Suricata `data.alert.signature_id` | `suricata_signature` | Signature identifier |
| Wrapped Suricata `data.alert.rev` | `suricata_revision` | Signature revision |
| AMiner `AnalysisComponent.AnalysisComponentIdentifier` | `aminer_component` | Component identifier within its configuration, not a globally unique event ID |

Identifiers are strings; unavailable identifiers remain `null`. Wazuh and AMiner use their respective source-specific dictionaries; generic records may supply `detector_ids`, otherwise it is `null`. Identifiers add conservative distinctions and inspection context. They **never replace event type or exact message** to merge more records. The comparison measures how many additional groups these identifiers produce.

The existing normalization of `event_type` and `message` is unchanged. For Wazuh, the canonical message can be a rule description or wrapped signature rather than the entire `full_log`; the existing derived event type can include an 80-character prefix of log content. AMiner messages can contain raw log text, timestamps and session identifiers. Consequently, equal canonical signatures can still have different raw payloads, and message-specific AMiner records often remain separate. Original raw records remain retrievable through source-file/object-position locators and fingerprints. V3 does not reinterpret matching records as one event.

### Additive schema and evidence access

`schema_version` is now 3. V2 fields stay intact. The new fields are `repeated_grouping` (policy and reference conventions), `repeated_group_count`, `repeated_summary`, and `repeated_groups`. Each group stores:

- `group_ref`: full SHA-256 of the canonical exact signature, scoped to its containing card.
- `fields`: every defining field, including explicit unknown values and full exact message text.
- `alert_count`, `time_first`, `time_last`, and `unknown_timestamp_count`.
- `representative_evidence_refs`: first, middle and last member references, with duplicates removed when fewer than three members exist.
- `member_indices`: chronological, zero-based positions in the unchanged `evidence` array. Every evidence position occurs exactly once across groups.

Example retrieval is `card["evidence"][group["member_indices"][0]]`. `triage.repeated.member_page` resolves only the requested slice. Evidence objects are never copied into groups. Positional membership avoids repeating long reference strings for every alert. If an old file lacks `evidence_ref`, representatives use a card-local `evidence-index:<position>` locator, never the potentially repeated native alert ID. Do not reorder the evidence array after generation without rebuilding these indexes. Shortened message excerpts in the UI/summary are display-only; stored signatures and alert details retain full text.

### Reproduce measurements and inspection

```bash
# Small existing demo: conservative signatures may yield no row reduction.
PYTHONPATH=src .venv/bin/python scripts/compare_repeated.py \
  --input data/sample_alerts.json --cards-dir outputs/v3_demo_comparison \
  --output results/incident_cards_v3_demo.json

# All sixteen source files; explicit v2-compatible experimental boundaries.
PYTHONPATH=src .venv/bin/python scripts/compare_repeated.py \
  --input data/raw/ait_ads --policy bounded --max-duration-minutes 15 \
  --cards-dir outputs/ait_ads_v3_15m --output results/incident_cards_v3_full.json \
  --resume

# Inspect a dense card's frequent groups and exact-message separation examples.
.venv/bin/python scripts/inspect_repeated.py \
  --cards outputs/ait_ads_v3_15m/fox_incidents.json \
  --output results/incident_cards_v3_inspection.json

PYTHONPATH=src .venv/bin/python -m pytest -q
```

The comparison writes complete v3 card outputs, measures original alerts versus displayed groups, the group-size histogram/median/p95/max, row reduction, membership/reference integrity, time spent in grouping/validation/serialization, and actual serialized byte counts. The v2 size comparator includes the same additional detector metadata and uses identical JSON formatting. Its temporary files are removed; the complete v3 files remain under the ignored output directory. **Fewer displayed rows need not produce a smaller JSON file**, because original evidence is retained and the presentation index adds metadata.

Completed scenarios are checkpointed under the output directory. `--resume` reuses matching code/configuration/input and output file signatures; a changed source/configuration/code requires omitting `--resume` to start a new measurement. Interrupted `.partial` outputs are not treated as completed JSON. Wall time sums completed scenario runs and excludes interruption time. `--max-records N` limits each input file and marks the report as limited. No alert-count cutoff exists in the grouping or viewer.

See [results/INCIDENT_CARDS_V3.md](results/INCIDENT_CARDS_V3.md) for actual full-data measurements, dense-card examples, tests and limitations. Row reduction is not evidence of analyst time savings or improved detection. This increment adds no ML, LLM API, live ingestion or feedback controls.

## Attack-phase model comparison

The October 15, 2026 comparison rebuilt the one-second feature table **byte-for-byte**, reproduced the historical Logistic Regression and alert-count metrics, and evaluated all four methods on the same **8,020 labeled windows**, 21 features, and eight whole-scenario folds. The other **150,005 windows remain unlabeled** and excluded. Both detector sources are held out together.

| Method | Pooled macro F1 | Mean scenario macro F1 | Accuracy |
| --- | ---: | ---: | ---: |
| Logistic Regression | 0.390493 | 0.402110 | 0.779800 |
| Alert-count rule | 0.160207 | 0.132860 | 0.782170 |
| Random Forest | 0.393938 | 0.417719 | 0.748878 |
| Histogram gradient boosting | 0.390222 | 0.415914 | 0.750374 |

Random Forest improves pooled macro F1 by only **0.003445**, with lower accuracy and regressions on `dnsteal`, `network_scans`, and `webshell`. Gradient boosting slightly reduces pooled macro F1 and correctly classifies none of the 20 `reverse_shell` windows. Both trees improve six scenario scores and regress on Harrison and Santos. These are mixed development results, not grounds to replace Logistic Regression or claim improved attack detection.

This initial comparison uses one fixed configuration per model, seed 0, sequential folds, and one compute thread. No tuning or early stopping uses outer test scenarios. Logistic Regression retains its original training-only `log1p`/StandardScaler preprocessing; trees use raw counts and training-derived balancing. Macro F1 averages classes with nonzero true support in the evaluated population; pooled F1 is distinct from the unweighted mean of scenario F1 scores. Wheeler has no `cracking` test windows.

Run from the repository root after installing `requirements.txt` and building the existing window table:

```bash
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/compare_models.py \
  --reference results/ml_baseline.json

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_model_comparison.py \
  --support results/window_support.json

PYTHONPATH=src .venv/bin/python -m pytest -q
```

The comparison writes compact metrics, full configurations, fold audits and consistent confusion matrices to `results/model_comparison.json`. Its 32,080 prediction rows are in Git-ignored `outputs/model_comparison/predictions.jsonl`; each row records model, scenario, window start, true proxy label and predicted label. The independent validator checks every prediction and recomputes metrics with scikit-learn. A supplied baseline reference mismatch makes the comparison command exit unsuccessfully after saving diagnostic checks. Fixtures can omit `--reference`.

See [results/MODEL_COMPARISON.md](results/MODEL_COMPARISON.md) for full reproduction commands, baseline reconciliation, all class metrics and matrices, weak-phase error analysis, timing, tests and limitations. These labels describe **attack-time intervals**, not verified alert maliciousness, benign false-positive rates, or incident risk. The eight scenarios have already informed development and are not an untouched final evaluation. No incident grouping, repeated-observation presentation, viewer, or priority-score behavior changed.

## Past-only temporal context experiment

The temporal experiment retains the same **8,020 labeled windows**, target labels, model configurations and eight held-out scenarios. It appends historical sums of the existing 21 features over **[t−H, t)** to the current completed second **[t, t+1)**. History includes the left boundary, excludes the current/future seconds, stays within its scenario, and uses elapsed time. All **158,025 windows**, including unlabeled windows, contribute to history construction.

| Model | Current: 21 features | +10s: 42 features | +30s: 42 features | +60s: 42 features |
| --- | ---: | ---: | ---: | ---: |
| Logistic Regression | 0.390493 | 0.427611 | 0.456912 | 0.460766 |
| Random Forest | 0.393938 | 0.469673 | 0.485010 | 0.489036 |
| Histogram gradient boosting | 0.390222 | 0.451169 | 0.467760 | 0.496885 |

Values are **pooled macro F1**, not mean scenario scores. Every temporal variant improves its own model's pooled F1, but longer context is not uniformly better. The highest score, boosting+60s, comes with network-scan F1 falling from 0.117326 to 0.023041. Forest+10s has the highest observed accuracy (0.812219) and improves nine of ten class F1 values; forest+30s has higher pooled macro F1 but regressions in wpscan and Shaw. Treat these as development candidates for independent validation.

Missing seconds contribute zero only under a **complete alert-export assumption**. Inputs declared incomplete/truncated are rejected by the builder; metadata cannot independently detect collection gaps, and a missing sensor observation is not evidence of inactivity. At scenario beginnings only available history is used, without borrowing or rescaling. Neither labels nor phase boundaries construct history. The validator reads interval labels separately for post-evaluation transition diagnostics, including examples where context predicts the preceding phase after a transition.

```bash
PYTHONPATH=src .venv/bin/python scripts/build_temporal_features.py \
  --input-kind complete-export

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/compare_temporal_context.py \
  --reference results/model_comparison.json

OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_temporal_context.py \
  --labels data/raw/ait_ads/labels.csv \
  --baseline-predictions outputs/model_comparison/predictions.jsonl
```

The commands preserve the earlier current-second feature table and model-comparison results. New metrics/audits are in `results/temporal_*.json`; feature arrays go to ignored `data/processed/temporal_context.npz`, and predictions to ignored `outputs/temporal_context/predictions.jsonl`. All original current-feature predictions reproduced exactly; independent checks validated every historical feature value and all **104,260 prediction rows** (12 combinations plus one count-rule reference). **101 tests passed**, including boundary, future-data perturbation, scenario isolation, training-only preprocessing and prediction coverage checks.

See [results/TEMPORAL_CONTEXT_COMPARISON.md](results/TEMPORAL_CONTEXT_COMPARISON.md) for all twelve combinations, accuracy, scenario and class metrics, confusion-matrix locations, transition examples, runtime and full reproduction commands. On a fresh checkout, that report includes commands to regenerate ignored baseline predictions; alternatively omit the optional `--baseline-predictions` check. These are attack-time proxy-label results on reused development scenarios, not confirmed detection or benign false-positive measurements. Predictions remain separate from incident cards and risk scores.

## Frozen candidate validation and weak-phase diagnosis

The current-only Logistic Regression reference and Random Forest +10s/+30s candidates are now frozen in [results/frozen_candidates_v1.json](results/frozen_candidates_v1.json), including exact configurations, feature order, preprocessing, balancing, dependencies and source hashes. No parameters or horizons were tuned in this milestone.

**Independent validation remains unavailable.** Local data and official author resources did not supply a verified compatible unused scenario. The newer AIT-LDS v2.1 archives still represent the same eight runs; v1.1 logs do not provide an established compatible alert/phase mapping. Source subsets, rebuilt files and renamed scenarios cannot become an independent test set.

Saved out-of-fold predictions were rescored and independently checked:

| Candidate | Correct / total | Accuracy | Pooled macro F1 |
| --- | ---: | ---: | ---: |
| LR current | 6,254 / 8,020 | 0.779800 | 0.390493 |
| Forest +10s | 6,514 / 8,020 | 0.812219 | 0.469673 |
| Forest +30s | 6,421 / 8,020 | 0.800623 | 0.485010 |

Retain both forests provisionally: +10s has higher overall accuracy and better network-scan results; +30s recognizes more cracking and reverse-shell windows, but its reverse-shell precision and F1 decline relative to +10s. Weak-phase and scenario failures remain substantial. These are development diagnostics against attack-time proxy labels, not new model fits or confirmed detection results.

With the original ignored inputs/predictions present, run from the repository root:

```bash
PYTHONPATH=src .venv/bin/python scripts/freeze_candidates.py
PYTHONPATH=src .venv/bin/python scripts/audit_frozen_data.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/diagnose_frozen_candidates.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \
  .venv/bin/python scripts/validate_frozen_candidates.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_frozen_candidates.py
```

The freeze command verifies rather than overwrites an existing manifest. Input/configuration/dependency drift fails validation. The inventory command repeats local checks and retains dated web-review observations; it does not refresh the web review. The report command renders checked metrics without fitting models or running tests. Outputs are compact `results/frozen_*.json` files; the large existing prediction file remains ignored and unchanged. Overlap checks and unknown-label handling have fixture tests; no independent-test performance is claimed from them.

See [results/FROZEN_CANDIDATE_VALIDATION.md](results/FROZEN_CANDIDATE_VALIDATION.md) for per-phase correct counts, precision/recall, full confusion locations, scenario breakdowns, paired disagreements, completion-time boundary subsets, observed preceding-phase history, provenance, limitations and reproduction requirements. The next evidence needed is a documented unused compatible complete scenario export evaluated once under this frozen protocol. Cards, viewer and risk scores remain separate.

## Richer current-alert features: controlled development experiment

The [initial evidence analysis](results/RICH_FEATURE_ERROR_ANALYSIS.md) joins saved reference errors to original retained alerts. All **2,655,236 retained alerts** and **158,025 current feature vectors** reconcile with the existing inputs. A fixed selection covers 48 windows and 263 alerts, including correct predictions, misses, wrong assignments into weak phases, and forest disagreements across scenarios. It reveals both lost detector distinctions and weak-phase windows containing only generic mail, DNS or update observations; no labels were changed.

One frozen family adds **current-second structured detector identity counts**: Wazuh rule IDs, wrapped Suricata signatures, and AMiner detector classes. Each scenario fold learns its bounded vocabulary from training windows only. No message text, environment identifiers, component numbers, new historical features, model parameters or incident behavior were added or changed.

| Reference → enriched | Correct / 8,020 | Pooled macro F1 |
| --- | ---: | ---: |
| LR current | 6,254 → 6,177 | 0.390493 → 0.491339 |
| Forest +10s | 6,514 → 6,640 | 0.469673 → 0.515245 |
| Forest +30s | 6,421 → 6,604 | 0.485010 → 0.533245 |

These are mixed **development results**, not independent validation or a final model selection. Both forests improve scenario macro F1 in seven of eight scenarios, but their network-scan gains concentrate in Harrison. Enriched +10s loses cracking recall; enriched +30s loses one reverse-shell window. All original predictions reproduced exactly, and an independent checker validated all 48,120 new comparison rows, training vocabularies/preprocessing and sampled raw-record references.

Run from the repository root with the original ignored inputs and predictions present:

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
```

The preparation command preserves the pre-fit diagnosis and representation protocol. New artifacts use `results/rich_*.json` and ignored `outputs/rich_features/`; prior frozen references remain unchanged. See [RICH_FEATURE_COMPARISON.md](results/RICH_FEATURE_COMPARISON.md) for all phase/scenario metrics, confusion matrices, corrections/regressions, unknown categories, timing and limitations. That experiment proposed adding vetted AMiner semantic context; the separate follow-up below now tests it.

## AMiner semantic context: additive development experiment

The [pre-score analysis](results/AMINER_CONTEXT_ANALYSIS.md) documents exact metadata rules for **web, DNS, audit and CPU/system** contexts. It uses vetted component descriptions/types and corroborating persistence metadata, never numeric component IDs or raw names as predictive categories. Generic new-event-type observations remain unknown. Current-second AMiner class × context counts are appended to every existing rich feature; original class counts and history remain unchanged. All 46,895 current AMiner alerts are conserved, including 6,164 with unknown context.

Only **24 new fits** were run: three variants across the original eight scenario folds. Prior rich predictions, temporal arrays, extraction audits and model settings were reused and hash-verified. The same 8,020 labeled windows are scored; vocabularies and preprocessing use training scenarios only.

| Enriched reference → plus semantic context | Correct / 8,020 | Pooled macro F1 | Mean scenario F1 |
| --- | --- | --- | --- |
| LR current | 6,177 → 6,438 | 0.491339 → 0.495632 | 0.551974 → 0.547346 |
| Forest +10s | 6,640 → 6,701 | 0.515245 → 0.520485 | 0.532330 → 0.537023 |
| Forest +30s | 6,604 → 6,530 | 0.533245 → 0.543090 | 0.538416 → 0.560746 |

Results are mixed. LR loses 80 correct cracking windows; Forest +10s gains 87 cracking windows but loses 22 network scans; Forest +30s loses 94 cracking windows. Most changes occur in windows without current AMiner alerts, and correct-count effects concentrate in Harrison. The [full comparison](results/AMINER_CONTEXT_COMPARISON.md) includes per-phase precision/recall, all scenarios, paired outcomes, unknown-context slices, raw source references, timing and ordered confusion matrices. These are development results on repeatedly studied scenarios, not independent validation or proof of malicious-alert detection. No predictions are integrated into cards.

Validate saved results without fitting again:

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_aminer_context.py
```

To reproduce the experiment while preserving completed outputs, choose a nonexistent directory outside the repository. The helper copies code and compact references, symlinks the existing local inputs/environment, and runs no fits itself:

```bash
.venv/bin/python scripts/prepare_aminer_reproduction.py /tmp/aminer-context-reproduction
cd /tmp/aminer-context-reproduction
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv/bin/python scripts/compare_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_context.py
PYTHONPATH=src .venv/bin/python scripts/report_aminer_context.py
```

Existing raw/processed inputs and rich references must match their frozen hashes and dependency versions. Preparation refuses changed frozen protocol/analysis content; fitting refuses existing semantic outputs. Large extracts and predictions stay under ignored `outputs/aminer_context/`. The renderer does not run tests. No prior reports/manifests or incident-card behavior are changed.

The proposed class-only control has now been completed as a separate experiment below. The semantic experiment's original report and references remain unchanged.

## Does AMiner context add information? Matched class-only control

The [controlled comparison](results/AMINER_CONTEXT_CONTROL.md) tests actual semantic features against fractional allocations that contain **no new per-window information**. In each training fold, AMiner class totals are distributed over the saved semantic columns using that class's training-alert proportions. The transformation accepts only class totals; actual context, descriptions, labels and scenario identity cannot enter it. Classes absent from training use the existing UNSEEN column. Semantic/control dimensions and order match exactly, and all AMiner counts are conserved.

Both enriched-reference and actual-semantic predictions were reused after strict hash verification. Only **24 control fits** ran; there was no raw extraction, metadata inspection, reference refit, semantic refit or tuning.

| Model | Correct: reference / semantics / control (of 8,020) | Pooled macro F1: reference / semantics / control |
| --- | --- | --- |
| LR current | 6,177 / 6,438 / 6,181 | 0.491339 / 0.495632 / 0.492316 |
| Forest +10s | 6,640 / 6,701 / 6,617 | 0.515245 / 0.520485 / 0.542468 |
| Forest +30s | 6,604 / 6,530 / 6,560 | 0.533245 / 0.543090 / 0.550199 |

There is no consistent semantic benefit. The control has higher pooled F1 for both forests and higher mean scenario F1 for all three models. LR's small pooled-F1 advantage accompanies 80 fewer correctly recognized cracking windows than the control. Forest +10s semantics gains cracking but loses network scans, with effects concentrated in Harrison. On AMiner-containing windows, no weak-phase example is correct only under actual semantics across the three models; supports are small (43 cracking, eight reverse-shell, one network-scan and 11 webshell windows).

The report includes all phase/scenario metrics, diagnostic populations, paired outcomes, seven predefined examples using existing evidence, allocation audits and limitations. Equal dimensions do not match distributions, sparsity or correlations. These remain one-seed development results using attack-time proxy labels, not confirmed malicious-alert detection.

Validate existing outputs without fitting again:

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_control.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_aminer_control.py
```

Reproduce only the control fits in a new directory, preserving both reference sets and completed outputs:

```bash
.venv/bin/python scripts/prepare_aminer_control_reproduction.py /tmp/aminer-control-reproduction
cd /tmp/aminer-control-reproduction
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python scripts/prepare_aminer_control.py
.venv/bin/python scripts/compare_aminer_control.py
.venv/bin/python scripts/validate_aminer_control.py
.venv/bin/python scripts/report_aminer_control.py
```

Choose a nonexistent destination outside the repository. The helper copies code/compact artifacts and symlinks immutable local inputs and the environment; it performs no fits. Preparation refuses protocol changes; comparison refuses existing control outputs. Predictions remain under ignored `outputs/aminer_control/`. No incident-card, viewer or priority behavior changes.

The fixed-seed replication is now complete as part of the feature-simplification comparison below. The earlier one-seed reports remain unchanged.

## Feature simplification across fixed seeds

[Feature simplification results](results/FEATURE_SIMPLIFICATION.md) compare broad counts (A), detector identities (B), actual AMiner context (C), and class-only allocations (D) for Forest +10s and +30s at seeds `[0, 1, 2, 3, 4]`. All 64 compatible seed-0 folds were reused; only the 256 missing folds were fitted. Matrices, vocabularies, allocation proportions, labels and folds remain fixed across seeds.

**Keep B as the simplest justified next development baseline**, with explicit weak-phase costs. Detector identities improve pooled F1 and accuracy at every seed for both horizons (mean F1 gains +0.044385 / +0.051157). Actual semantics also improves pooled F1 over B at every seed, but loses to the redundant control in all five +10s seeds and four of five +30s seeds; weak-phase effects remain mixed. Set aside both appended representations from the next baseline while preserving their experiments. These are repeated development-data results, not independent validation. All 320,800 predictions passed independent metric/coverage checks; the full suite passed 193 tests. The report documents one checker-only rounding correction and preserves the original pre-fit configuration.

The report includes every seed, scenario and weak-phase tradeoff, training-column redundancy diagnostics, timing, machine-readable metrics and reproduction commands. Large predictions remain ignored. Validate saved results or reproduce into a fresh output directory from the repository root:

```bash
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python scripts/feature_simplification.py validate
.venv/bin/python scripts/feature_simplification.py run --destination /tmp/feature-simplification-reproduction
.venv/bin/python scripts/feature_simplification.py validate --destination /tmp/feature-simplification-reproduction
```

Reproduction requires the existing local inputs and validated historical artifacts. It preserves completed outputs and reuses historical seed-0 predictions.

## Next work

1. **Validate candidate boundaries.** Incident Cards v2 implements caps, stricter links and reproducible comparisons. Review fragmentation and obtain incident-level labels before selecting a production policy.
2. **Retain model references.** Keep the current-only and temporal results/configurations. Any later tuning should use equal, small budgets and inner scenario-grouped splits.
3. **Obtain independent validation data.** Forest+10s and forest+30s are frozen and their development failures audited. Acquire compatible unused scenarios, pass provenance/overlap/completeness checks, and evaluate under the frozen weak-class and transition protocol; do not select another model solely from its pooled development score.
4. **Strengthen evaluation labels.** Investigate the authors’ event-level labels and matching source data before evaluating confirmed maliciousness.
5. **Integrate validated phase context into cards.** Match predictions to supporting evidence and allow multiple phases within a card. Current windows aggregate scenario-wide activity, so entity-scoped predictions need evaluation before attributing a phase to a particular host.
6. **Evaluate analyst usefulness.** Use the local v3 review interface to assess whether candidate cards help analysts investigate activity. Analyst feedback is not collected or persisted by this milestone.

More complex models may capture nonlinear relationships, but they do not automatically fix ambiguous labels, sparse examples, or oversized incident groups.

## Sources

- [AIT Alert Data Set](https://zenodo.org/records/8263181)
- [Introducing a New Alert Data Set for Multi-Step Attack Analysis](https://doi.org/10.1145/3675741.3675748)
- [Authors’ dataset-generation and analysis repository](https://github.com/ait-aecid/alert-data-set)

Historical results originate from commit `669c03c`; the v2, v3, model-comparison and temporal-context sections document subsequent milestones.
