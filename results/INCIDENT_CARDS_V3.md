# Incident Cards v3 — repeated-alert summaries

Run date: 2026-10-14. Python 3.12; local AIT-ADS files and Streamlit 1.65.0. This milestone adds a presentation layer, with no change to correlation defaults, scores or attack annotations.

## Actual full-data measurement

All sixteen source files across eight scenarios were processed without a prefix limit. The comparison uses the same **15-minute bounded / any-entity / 15-minute inactivity** setting evaluated in v2. It loaded **2,655,821** alerts and retained **2,655,236** original evidence records in **12,404** incidents. This remains an experimental boundary configuration; the pipeline's default remains baseline.

The presentation layer produces **588,780 observation groups**, a **77.826% reduction in displayed rows** across those cards. Every evidence position belongs to exactly one group. All membership, signature, count, timestamp and reference checks passed. Original evidence arrays, incident membership, scores, score ingredients, ATT&CK evidence and timelines were compared against the v2 cards and remained unchanged.

| Scenario | Original alerts | Displayed groups | Fewer rows | Group size median / p95 / max |
| --- | ---: | ---: | ---: | ---: |
| fox | 473,083 | 44,554 | 90.58% | 1 / 5 / 17,892 |
| harrison | 593,940 | 106,539 | 82.06% | 1 / 3 / 16,936 |
| russellmitchell | 45,510 | 27,266 | 40.09% | 1 / 3 / 548 |
| santos | 130,769 | 72,722 | 44.39% | 1 / 3 / 550 |
| shaw | 70,571 | 42,714 | 39.47% | 1 / 3 / 368 |
| wardbeck | 90,990 | 57,739 | 36.54% | 1 / 3 / 371 |
| wheeler | 616,144 | 118,643 | 80.74% | 1 / 3 / 27,753 |
| wilson | 634,229 | 118,603 | 81.30% | 1 / 3 / 22,723 |

Across all groups, size median = **1**, p95 = **3**, and maximum = **27,753**. There are **471,506 singleton groups**. These are group-weighted statistics: each group contributes once. Median uses the midpoint and p95 uses nearest rank. The full size histogram is saved in the JSON report.

## Representative dense cards

Largest original card in each scenario, with exactly the same membership before and after the presentation layer:

| Scenario | Original alerts | Displayed groups | Fewer rows | Largest observation group |
| --- | ---: | ---: | ---: | ---: |
| fox | 259,007 | 13,164 | 94.92% | 17,892 |
| harrison | 240,613 | 4,377 | 98.18% | 16,936 |
| russellmitchell | 11,216 | 7,591 | 32.32% | 548 |
| santos | 11,368 | 7,619 | 32.98% | 550 |
| shaw | 6,005 | 4,873 | 18.85% | 368 |
| wardbeck | 6,393 | 5,241 | 18.02% | 371 |
| wheeler | 385,659 | 6,026 | 98.44% | 27,753 |
| wilson | 321,645 | 5,195 | 98.38% | 22,723 |

The original 385,659-alert Wheeler card is still a 385,659-alert incident, now presented as **6,026 groups (98.44% fewer rows)**, including **5,020 singleton groups**. V3 changes how its evidence is displayed, not what belongs to it. A reduced group count is not measured analyst time savings, better detection, or proof that the original incident is correct.

The following examples were inspected from the full Fox output and saved in `incident_cards_v3_inspection.json`:

- **Successful compression:** Fox's 259,007-alert dense card becomes 13,164 displayed groups. Its largest group contains **17,892** observations from `2022-01-18T12:17:52Z` through `12:30:17Z`, with Wazuh rule `31151`, host `10.35.35.206`, source IP `172.17.130.196`, severity `high`, and exact canonical message `Multiple web server 400 error codes from same source ip.` User and destination IP are explicitly unknown. All 17,892 original records remain reachable. The group's reference is `observation-fc7515dedba4f04b4ec4113ff1ec99a38ec018c840d305801e8c23003bcee1e2`.
- **Event-type distinctions remain:** groups of 385 and 383 Fox records both carry `Web server 400 error code.`, rule `31101`, the same host/source IP and medium severity. They remain separate because their existing canonical event types include different observed log timestamps/paths (`12:21:59 ... wp_conten` versus `12:20:50 ... wp_admin_`). V3 does not strip those numbers or paths to create larger groups.
- **Exact message distinctions remain:** two AMiner groups have the same other defining fields, including component `3`, `NewMatchPathDetector`, host `192.168.128.170`, observed user text `<>,`, and unknown severity/IP roles. Each group has three members. One message includes a `12:17:21` disconnected-login observation, `6 secs`, a TLS error and one session ID; the other includes `12:17:14`, `0 secs` and another session ID. They correctly remain separate. Their first members are objects **1058** and **1023** in `fox_aminer.json`. Full messages and reliable evidence references are saved in the inspection JSON.

These groups compare canonical evidence fields. Wazuh's existing canonical message can be a rule description rather than complete `full_log`; existing event types may include only an 80-character derived prefix. Raw payloads can therefore differ even when all presentation fields match. V3 preserves the original normalization, and full source records remain available through file/object locators and raw fingerprints. Similar records are not declared to be the same underlying event.

## Detector identifier inspection

The first 5,000 Russellmitchell Wazuh records all exposed `rule.id`; 1,432 also exposed wrapped Suricata signature ID, generator ID and revision. All 4,056 available Russellmitchell AMiner raw records exposed `AnalysisComponentIdentifier`. These were read directly from local source data before implementation.

V3 adds `detector_ids` to canonical/exported evidence. Wazuh dictionaries retain `wazuh_rule`, `suricata_gid`, `suricata_signature` and `suricata_revision`; AMiner dictionaries retain `aminer_component`. Values are strings, and unavailable source-specific values remain null. Generic records have null unless they already supply detector metadata. AMiner component IDs are configuration-local context, not global alert identities.

In the full run, **2,655,236** retained records have at least one observed detector identifier. Requiring identifier equality produced **0 additional groups** compared with the same exact signature without those identifiers. The identifiers add conservative identity context. They do not replace exact message/event-type matching and are not used as a shortcut to increase compression. A zero additional-group count means no measured partition change from adding identifiers under this exact signature; no compression or accuracy benefit is claimed for the identifiers.

## Processing and file size

| Stage | Measured seconds |
| --- | ---: |
| Load, normalize, deduplicate, correlate, v2 summarize | 472.148 |
| Build repeated groups and readable repeated summaries | 47.237 |
| Validate groups and compare v2 fields | 23.702 |
| Serialize both comparison versions | 152.914 |
| Sum of completed scenario wall times | 701.349 |

Actual serialized size is **2,645,637,708 bytes** for the v2 comparison and **3,284,992,027 bytes** for v3 (+24.17%). Both use the same UTF-8, indent=2 per-card JSON formatting. The v2 comparator includes the same additive detector metadata so the size difference isolates the presentation layer. V2 files were written temporarily and removed; complete v3 outputs remain local under `outputs/ait_ads_v3_15m/`.

The serialized file can grow even though fewer rows are displayed: all original evidence is retained, and groups add signature fields, small representative-reference lists and integer membership indexes. Evidence records are not copied into the groups. The viewer slices member indexes before retrieving records and renders at most 100 group rows, 100 selected-group members and 100 timeline rows at a time.

These are single measured passes per scenario on the local machine, not a controlled performance benchmark. A previous attempt was interrupted before the aggregate report was saved. The completed measurement was rerun with atomic outputs and per-scenario checkpoints. Reported wall time excludes the interrupted attempt and interruption time. Checkpoint reuse requires matching code/config/input metadata and output size/mtime signatures. The completed measured run's statistics and examples are in `incident_cards_v3_full.json`.

## Validation actually run

- **68 pytest cases passed**, including the 43 preexisting v2 cases. New checks cover exact repetition, each signature distinction, meaningful message numbers/addresses/users/whitespace, missing fields, invalid timestamps, repeated native IDs, exact evidence conservation, stable refs and permutation determinism, unchanged v2 membership/scores/ATT&CK/timeline fields, JSON round trips, and corrupt memberships/references.
- Streamlit AppTest exercised all three pages of a 205-member group and all three group pages containing 205 groups; it also inspected a rare group on a later page, switched to rare-first ordering, and reached the last complete timeline page. Legacy v2 input remained unchanged on disk, including repeated native IDs and missing new metadata. Empty/missing presentation fields were handled.

- A real-data Streamlit AppTest loaded the complete Fox output and selected its **259,007-alert / 13,164-group** dense card. It reached member page **179** of the largest group (**92** final rows) and the complete timeline's last page (**7** final rows). The result is saved in `incident_cards_v3_viewer_check.json`. No browser screenshot or analyst usability study was performed.
- The comparison CLI was tested for checkpoint reuse, changed-output recomputation, changed-input rejection and empty inputs. Compile checks and `git diff --check` passed.
- The existing six-record sample still retains five alerts in two cards, with scores 82 and 12, and yields five display groups (no compression). The labeled synthetic demo retains **310** alerts in **106** groups (**65.81% fewer rows**), with one 205-member group and 105 separate message-number variants. Fixture results are not full-data metrics.

## Reproduce

Run from the repository root after the Python 3.12 setup in the README:

```bash
# Labeled synthetic demo with later group/member pages.
PYTHONPATH=src .venv/bin/python scripts/demo_repeated.py
PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py

# Existing source file, with explicit experimental boundary settings.
PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/sample_alerts.json --policy bounded --max-duration-minutes 15 \
  --output outputs/sample_v3.json

# Full-data measurement, complete v3 outputs and resumable scenario checkpoints.
PYTHONPATH=src .venv/bin/python scripts/compare_repeated.py \
  --input data/raw/ait_ads --policy bounded --max-duration-minutes 15 \
  --cards-dir outputs/ait_ads_v3_15m --output results/incident_cards_v3_full.json \
  --resume

# Focused raw-data-backed examples from the generated Fox cards.
.venv/bin/python scripts/inspect_repeated.py \
  --cards outputs/ait_ads_v3_15m/fox_incidents.json \
  --output results/incident_cards_v3_inspection.json

PYTHONPATH=src .venv/bin/python -m pytest -q
```

Open `http://127.0.0.1:8501`. The initial file is `outputs/demo_v3.json`; enter `outputs/ait_ads_v3_15m` to review real outputs one scenario at a time. Use **Show repeated observations**, frequency/rare-first ordering, group pagination, and member pagination. Group selection does not filter the complete timeline. For v2 files, the optional groups are computed from available evidence only, without rewriting files or fabricating identifiers. On a remote class machine, forward port 8501 through SSH as described in the README.

If source/configuration/code changed, omit `--resume` to start a new measurement. `--max-records N` is a per-file prefix and explicitly marks results as limited. Full raw datasets and complete JSON outputs remain ignored by Git; no changes were pushed.

## Limitations

Exact text matching deliberately leaves distinctions visible. Missing fields reduce available context; an all-unknown signature is not evidence of a common underlying event. Unknown timestamps are counted, and first/last times cover only valid timestamps. Stable group references are local to the containing incident; positional member indexes require the evidence array to remain in its saved order. Legacy files lacking reliable refs use explicit card-local array locators.

A large group can still contain many different raw events. The viewer loads a whole scenario file in memory; pagination limits rendering but is not a disk-backed storage solution. The row-reduction measure does not demonstrate analyst time savings, detection quality or correct incident boundaries. Those need separate validation with users and suitable labels. No alert-count cutoff, evidence deletion, classifier training/prediction, LLM API or live ingestion was added.

Artifacts: [full comparison](incident_cards_v3_full.json), [original sample](incident_cards_v3_demo.json), [synthetic fixture](incident_cards_v3_synthetic.json), [inspected examples](incident_cards_v3_inspection.json), [real-data viewer check](incident_cards_v3_viewer_check.json).
