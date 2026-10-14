# Incident Cards v2 — experiment notes

Run date: 2026-10-13. Local Python 3.12.15; Streamlit 1.65.0. No classifier training or prediction integration was performed.

## Full-data comparison actually run

All sixteen local source files (Wazuh and AMiner paired within eight scenarios) were processed without a prefix limit, using the local `labels.csv`. Loaded **2,655,821** alerts; exact deduplication retained **2,655,236**. All seven policies preserved exactly that retained evidence multiset: **zero missing, unexpected, duplicated, or colliding references**. No invalid timestamps were present in this full run.

The baseline reproduces the saved audit: 5,411 cards, 546,609 alerts in the largest card, maximum duration 382,771 seconds (106.325 hours), and 70.862% of evidence in the four largest cards. Every bounded policy respected its complete-group duration cap. The table uses a 15-minute inactivity gap for all policies.

| Policy | Cards | Size median / p95 / max | Duration median / p95 / max (seconds) | Correlation seconds |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 5,411 | 2 / 392 / 546,609 | 0 / 4,823 / 382,771 | 19.520 |
| 15m / any | 12,404 | 37 / 288 / 385,659 | 688 / 897 / 900 | 24.058 |
| 30m / any | 8,696 | 20 / 432 / 434,911 | 488 / 1,796 / 1,800 | 23.062 |
| 60m / any | 6,830 | 6 / 565 / 424,360 | 20 / 3,593 / 3,600 | 23.090 |
| 15m / two fields | 348,757 | 1 / 1 / 307,711 | 0 / 0 / 900 | 23.033 |
| 30m / two fields | 345,953 | 1 / 1 / 356,059 | 0 / 0 / 1,800 | 22.206 |
| 60m / two fields | 344,525 | 1 / 1 / 420,196 | 0 / 0 / 3,600 | 23.121 |

Median uses the midpoint; p95 uses nearest rank. The old audit used floor-index quantiles, so not every percentile definition is identical. Unknown durations would be excluded from duration quantiles and counted separately.

| Policy | Alerts in largest card | Alerts in largest four | Alerts in largest 1% of cards |
| --- | ---: | ---: | ---: |
| Baseline | 20.586% | 70.862% | 88.378% |
| 15m / any | 14.524% | 45.454% | 69.745% |
| 30m / any | 16.379% | 46.240% | 70.241% |
| 60m / any | 15.982% | 54.758% | 71.354% |
| 15m / two fields | 11.589% | 40.316% | 82.601% |
| 30m / two fields | 13.410% | 40.689% | 86.099% |
| 60m / two fields | 15.825% | 60.857% | 87.015% |

Largest 1% uses `ceil(card_count * .01)`. Because the number of selected cards changes with each policy, that column is not a fixed-workload comparison.

Shared load/normalization/deduplication took **384.318 seconds**. The complete seven-policy run took **660.649 seconds** (about 11.01 minutes), including diagnostic scans. Per-policy times above measure correlation only. Full card serialization and browser rendering were not timed in this comparison. These are single runs on the local machine, not controlled repeated performance measurements.

## Phase-interval diagnostics

Every policy has 1,764,419 alerts inside a supplied phase interval and 890,817 unlabeled alerts. Unlabeled does not mean benign. Intervals are scenario-specific and half-open `[start,end)`. Card-span overlap can include intervals with no matching evidence; evidence overlap checks actual alert times.

| Policy | Cards with span overlap | Cards spanning multiple intervals | Cards with evidence in multiple intervals / phase names |
| --- | ---: | ---: | ---: |
| Baseline | 145 | 45 | 31 / 31 |
| 15m / any | 313 | 84 | 64 / 64 |
| 30m / any | 233 | 82 | 58 / 58 |
| 60m / any | 193 | 68 | 48 / 48 |
| 15m / two fields | 53,988 | 67 | 49 / 49 |
| 30m / two fields | 53,931 | 68 | 50 / 50 |
| 60m / two fields | 53,905 | 61 | 41 / 41 |

These counts are diagnostics, not ground-truth incident correctness. Multiple phases can legitimately belong to one incident. Splitting cards can increase the number of mixed cards: the 15-minute any-field setting has 64 multi-phase cards versus 31 baseline cards. This does not by itself show worse correctness. The JSON also records cards touching each individual interval, making fragmentation inspectable.

## Representative examples inspected

The saved full comparison includes first/middle/last evidence references and source object positions for the largest card in each scenario/policy, plus fragment counts for each largest baseline card. Examples below come from those observations, not inferred attack causality.

- **Harrison, long transitive chain:** the 546,609-alert baseline spans February 4 at 00:00:07 through February 8 at 10:19:38 UTC, with nine hosts and 873 source IPs. Its largest baseline card becomes 867 fragments under 15m/any (largest 240,613 alerts), or 431 under 30m/any (largest 276,301). The sampled 15m largest card spans 07:31:21–07:46:21 on February 8 and its sampled records are web-server 400-code observations involving host `192.168.131.215` and source `10.237.1.238`. The multi-day boundary failure is fixed, but the burst remains large. Strict 15m makes 10,858 fragments of that baseline card, including 9,660 singleton fragments.
- **Russellmitchell, fragmentation of a short group:** an 11,216-alert, 221-second baseline group stays intact under the any-field caps. Under strict 15m it becomes 3,371 fragments, including 3,362 singletons. The baseline middle sample is an AMiner `NewMatchPathValueDetector` record at `2022-01-24T03:58:00Z`, source object 977, with host `10.143.2.4` but no user or IP fields. The strict rule cannot connect that evidence despite temporal proximity. This illustrates a possible loss of useful cross-detector context; it does not establish that the baseline was a correct incident.
- **Fox, nonnested greedy boundaries:** the largest baseline has 421,343 alerts across 12,065 seconds. The largest 15m/any card has 259,007 alerts across 13 hosts, whereas strict 15m has a larger 294,482-alert card across four hosts. The sampled strict evidence repeatedly includes web-server 400-code observations with source `172.17.130.196`. Stricter matching changes where greedy components begin; its capped partition is not necessarily a refinement of the any-field capped partition. Neither maximum card size nor concentration must improve monotonically with cap or strictness.

Across all scenarios, the 15m/any maximum remains **385,659 alerts**. The 15m/two-fields maximum remains **307,711**, while its median and p95 are both one alert. Do not select a policy using the median or p95 alone. No setting is promoted to a validated default; baseline remains the compatibility default and bounded mode requires an explicit experimental cap.

## Demo, export and tests actually run

- The existing six-record demo retains five alerts in two cards under all seven configurations. The rule-based scores remain **82 and 12**. The score formula is unchanged, and 82/100 is not an attack probability.
- A reproducible 13-alert chain with ten-minute gaps spans two hours as one baseline card. Caps of 15/30/60 minutes yield **7/4/2 cards**, with exact sizes **[2,2,2,2,2,2,1] / [4,4,4,1] / [7,6]**. Both entity policies agree on this fixture because both host and user match. Viewer-ready outputs were written beneath `outputs/chain/`.
- **43 pytest cases passed**, including all 18 preexisting cases. New checks cover transitive chains, bridge merges, inclusive thresholds, inactivity, strict shared infrastructure, missing entities, malformed/offset timestamps, scenario isolation, IP roles, repeated native IDs, permutation determinism, randomized duration/evidence invariants, summary/ATT&CK support, JSON conservation, interval boundaries, and actual Streamlit widget interactions. Viewer tests exercise filters, empty/null/legacy inputs, and access past the first card/evidence page. No browser screenshot or analyst usability study was performed.
- A complete **Russellmitchell Wazuh file only** was exported with 30m/any: **41,488 retained alerts**, **565 cards**, max duration **1,800 seconds**, zero missing/duplicate evidence on JSON reload, and valid timeline/ATT&CK references. Streamlit AppTest successfully opened its 37 MB JSON. This is a source-file export check, not a full paired-scenario export. Its report is `incident_cards_v2_export_check.json`.
- A separate simultaneous-alert synthetic stress check grouped 10,000 and 100,000 alerts sharing host/user in about **0.050 and 0.528 seconds** respectively with strict 15m. Each run retained one complete card. This supports the indexed implementation's suitability for dense input; it is not a rigorous scaling study or an alert-count bound. Values are in `incident_cards_v2_dense.json`.
- `compileall`, `pip check` and `git diff --check` passed. Streamlit was installed into the local virtual environment. No changes were pushed or published.

## Reproduce

Run from the repository root after installing `requirements.txt`:

```bash
PYTHONPATH=src .venv/bin/python -m pytest -q

PYTHONPATH=src .venv/bin/python -m triage.main \
  --input data/sample_alerts.json --policy bounded --max-duration-minutes 15 \
  --output outputs/demo_v2.json

PYTHONPATH=src .venv/bin/python scripts/compare_grouping.py \
  --synthetic-chain --cards-dir outputs/chain \
  --output results/incident_cards_v2_chain.json

PYTHONPATH=src .venv/bin/python scripts/compare_grouping.py \
  --input data/raw/ait_ads --labels data/raw/ait_ads/labels.csv \
  --output results/incident_cards_v2_full.json

PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py
```

Open `http://127.0.0.1:8501`. The initial path is `outputs/demo_v2.json`; for the chain demonstration, switch between `outputs/chain/baseline` and `outputs/chain/bounded_15m_any`. The [README](../README.md#incident-cards-v2-run-and-review) includes full-data card generation and SSH forwarding instructions.

## Limits and next validation

The implementation bounds duration, not alert count or raw JSON memory use. The viewer loads one output file into memory and limits rendered rows; every evidence record remains reachable. JSON files can still be large, and a future disk-backed evidence index would improve very large reviews. Full raw payloads remain in the source files; exports provide normalized detail, raw fingerprints and source object locators.

Greedy grouping, missing entities, shared reporting infrastructure, whole-second timestamps and fixed marker-based ATT&CK annotations remain modeling limits. Native card IDs are local to an output file; evidence references include scenario and raw content identity. Stronger incident labels and analyst review are needed before claiming detection accuracy, improved triage workload, useful priorities, or an optimal cap. ML predictions, live ingestion and persisted feedback are outside this milestone.

Machine-readable evidence: [full comparison](incident_cards_v2_full.json), [demo](incident_cards_v2_demo.json), [transitive chain](incident_cards_v2_chain.json), [source-file export check](incident_cards_v2_export_check.json), [dense synthetic check](incident_cards_v2_dense.json). Complete generated cards and raw datasets remain local and Git-ignored.
