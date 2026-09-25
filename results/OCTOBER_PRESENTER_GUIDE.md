# October progress presentation — one-page presenter guide

**Deck:** [OCTOBER_CAPSTONE_PROGRESS.pptx](OCTOBER_CAPSTONE_PROGRESS.pptx) · **Target:** 9 minutes 50 seconds including the demo. The slides carry the main points; methods, exact values, and source links are in each slide's speaker notes.

| Time | Slide | Say this |
| --- | --- | --- |
| 0:00–0:45 | 1 | The goal is a smaller, evidence-backed review queue. **5,411 cards are candidates, not 5,411 verified incidents.** |
| 0:45–1:35 | 2 | AIT-ADS contains Wazuh/Suricata and AMiner alerts across eight scenarios. Its 79 intervals are attack-time labels, not event-level truth. |
| 1:35–2:35 | 3 | Follow JSON Lines through normalization, exact deduplication, correlation, and rule-scored cards. The one-second ML branch is separate from incident risk. |
| 2:35–3:30 | 4 | The complete 2,655,821-record run took 423.64 seconds and 4.14 GiB peak RSS; 2,655,236 unique alerts became 5,411 candidate cards. |
| 3:30–4:40 | 5 | A 15-minute *link* does not cap total card duration. The largest card has 546,609 alerts; the longest spans 106.325 hours. This motivates new boundaries. |
| 4:40–5:40 | 6 | Only 8,020 of 158,025 nonempty one-second windows have an interval proxy label. Hold out Wazuh and AMiner together for one entire scenario in each fold. |
| 5:40–6:55 | 7 | Pooled macro F1 is 0.390 for Logistic Regression versus 0.160 for a count rule. **This is agreement with attack-time proxy labels.** |
| 6:55–8:10 | 8 | The average hides weaknesses: `cracking` 5/959 correct; `reverse_shell` 2/20 correct. Do not call disagreement a verified benign false positive. |
| 8:10–8:50 | 9 | Next: test defensible incident boundaries, inspect minority-class errors, and seek event-level labels if available. |
| 8:50–9:50 | Demo | Run the bounded command below. Show its summary and one card; end by repeating that its 58/100 score is a rule, not an ML prediction. |

## One-minute prepared demo

From the repository root, with the existing `.venv` and local AIT-ADS download:

```bash
PYTHONPATH=src .venv/bin/python scripts/october_demo.py --input data/raw/ait_ads/fox_wazuh.json --max-records 1000
```

This reads only the **first 1,000** real `fox_wazuh.json` records and prints a concise summary; it does not run the full dataset or train a model. The checked run yielded **1,000 loaded / 1,000 unique / 44 candidate cards**. The top-ranked card had **32 alerts**, heuristic risk **58/100**, and **no ATT&CK mappings**. Explain that a high rule score and a card count do not verify maliciousness. If the command or local dataset is unavailable, open [the saved terminal output](OCTOBER_DEMO_FALLBACK.txt) and read the same summary. Do not substitute the hand-authored `sample_alerts.json` as proof of real-data parsing.

## Open and present

Open `results/OCTOBER_CAPSTONE_PROGRESS.pptx` in Microsoft PowerPoint, LibreOffice Impress, or Keynote. In PowerPoint, choose **File → Open**, select the file, then **Slide Show → From Beginning** (or **F5**). Turn on **Presenter View** to read the embedded speaker notes. This workspace does not have LibreOffice installed, so transfer the PPTX to a machine with a presentation app if needed. The native-shape charts and diagrams remain editable.

**Source of truth:** [incident audit](incident_audit.json), [window support](window_support.json), [fold results](ml_baseline.json), and the [report draft](OCTOBER_PROGRESS_REPORT_DRAFT.md). To rebuild the deck: `.venv/bin/pip install python-pptx==1.0.2` and `.venv/bin/python scripts/build_october_presentation.py`.
