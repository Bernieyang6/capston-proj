# Evidence-Linked Incident Cards for Security Alert Triage

CS 4094 Capstone, Virginia Tech, Fall 2026, Group 1

Bernie Yang (ybernie@vt.edu) and Nathan Grunkemeyer (grunkemeyer@vt.edu)

This tool turns raw security alerts into a short, ranked list of incident cards. Each card explains its score and links each alert to its original record. We also tested how far machine learning can go in naming the attack phase and measured where its predictions break down.

![Incident card with its priority and supporting alert evidence](results/milestone2_figures/report/01_incident_card.png)

## What it does

- Normalizes Wazuh, Suricata, and AMiner alerts and removes exact duplicates.
- Groups alerts that share a host, user, or IP within 15 minutes. In Batch alert review, each card spans at most 15 minutes.
- Ranks cards by a rule-based priority from 0–100 and shows the ingredients of each score.
- Links every alert to its original record and verifies the record by SHA-256 when opened.
- Uses a small neural network (`final-mlp-v1`) to suggest an attack phase per second. The suggestion never changes the ranking.

### Priority formula

```text
min(100, 4*S + min(20, 4*(n-1)) + min(10, 2*E) + min(30, 10*T))
```

`S` is the highest severity on the card (unknown 1, low 2, medium 5, high 8, critical 10).
`n` counts alerts, `E` counts the entity types present, and `T` counts matched MITRE ATT&CK technique markers.
Priority is an ordering rule. Its value does not estimate an attack probability.

## Results

| Evaluation | Result |
| --- | --- |
| Full batch review | 2,655,821 alerts → 12,404 cards in 11 min 19 s |
| Phase macro F1 on held-out scenarios | 0.160 (alert-count rule) → 0.532 (final model) |
| Best phase F1 scores | dirb 0.997, privilege escalation 0.922, WPScan 0.892 |
| Weakest phase F1 scores | Cracking, reverse shell, and network scans each below 0.17 |
| External AIT-LDS v1.1 card review (57,766 alerts, 4 servers) | 19 of 23 attack steps appeared in the top ten cards per server |
| External phase agreement | The model matched the labeled phase in 1 of 28 comparable seconds |

## Main finding

The labels record when an attack step ran and leave the meaning of each individual alert unresolved. Of the labeled seconds, 34% (2,746 of 8,020) have exactly the same input as a second from a different phase, so even a model that learns those inputs perfectly cannot distinguish all the labels.

## Quick start

Run these commands from the repository root.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt

PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/sample_alerts.json \
  --output outputs/demo_incidents.json

PYTHONPATH=src .venv/bin/pytest -q
```

Unpack the model as described below before reviewing named scenarios in the viewer.

```bash
PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py
```

## Data

Download the paired scenario exports from the [AIT Alert Data Set](https://zenodo.org/records/8263181).

- **Command line.** Pass a JSON Lines file to `triage.main --input`, or pass a directory containing paired `<scenario>_wazuh.json` and `<scenario>_aminer.json` files directly inside it. For example, use `--input data/raw/ait_ads/`. To apply the same card span as the batch page, add `--policy bounded --max-duration-minutes 15`.
- **Batch alert review.** Put loose AIT-ADS exports directly in `data/raw/ait_ads/`, or put the archive at `data/raw/ait_ads_original_exports.tar.gz`. Loose files take precedence for each matching scenario and detector. The page also accepts JSON or JSONL uploads. For its AIT-LDS v1.1 option, place `ossec_<server>.json` and `aminer_<server>.txt` in `data/external/ait_lds_v11/`.

The project code uses the [MIT License](LICENSE). The full AIT datasets retain their own licenses and are not redistributed here.

## Model

From the repository root, unpack the supplied archive to create `models/final_mlp_v1/`. It contains a joblib pickle. Only load the copy supplied by this repository.

```bash
tar -xzf models/final_mlp_v1.tar.gz -C models
```

## Repository layout

| Path | Contents |
| --- | --- |
| [src/triage](src/triage/) | Alert processing, scoring, and viewer |
| [src/triage/pages](src/triage/pages/) | Batch alert review page |
| [scripts](scripts/) | Analysis and reproduction scripts |
| [configs](configs/) | Model and experiment configuration |
| [results](results/) | Reports, figures, and evaluation artifacts |
| [tests](tests/) | Automated checks |
| [data/sample_alerts.json](data/sample_alerts.json) | Sample input for the quick start |
| [docs](docs/) | Project documentation |

## Reports

| Topic | Report |
| --- | --- |
| Incident grouping and evaluation | [Reference incident methods](results/REFERENCE_INCIDENT_METHODS.md) |
| Final phase model | [Model selection](results/final_mlp_selection/SELECTION.md) |
| Model comparisons | [Research note](results/model_only/RESEARCH_NOTE.md) |
| Detector features | [Detector experiment findings](results/mlp_detector_experiment/FINDINGS.md) |
| Behavior history | [History experiment findings](results/mlp_behavior_history10_experiment/FINDINGS.md) |
| Targeted behavior features | [Experiment conclusion](results/mlp_targeted_behavior_experiment/CONCLUSION.md) |
| External evaluation | [AIT-LDS v1.1 report](results/ait_lds_v11/REPORT.md) |
| Project history | [Development log](docs/DEVELOPMENT_LOG.md) |

## Limitations

Evaluation used testbed data only. We had no incident-level ground truth and conducted no analyst study. All eight scenarios informed development. The external test supplied only 28 comparable seconds. The priority weights are an untuned heuristic.

## References

- Landauer et al., CSET 2024. [AIT-ADS](https://doi.org/10.1145/3675741.3675748)
- Landauer et al., ACM TOPS 2022. [AIT-LDS alerts](https://www.skopik.at/ait/2022_tops.pdf)
- [MITRE ATT&CK](https://attack.mitre.org/)
