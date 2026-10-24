# Visual results: controlled ML comparisons and incident severity

Prepared from the saved results at Git `a8b8d32fb01b`. **Development comparisons on eight previously used scenarios, using attack-time proxy labels.** No models were retrained, no configurations were changed, and no original experiment result was overwritten.

## Compact professor overview

![Professor overview](visual_results/00_professor_overview.png)

[Vector SVG](visual_results/00_professor_overview.svg)

- **Window experiment completed:** the fixed Logistic Regression procedure scores progressively different populations at 1/10/30/60 seconds. Pooled macro F1 falls overall, short-phase coverage disappears, and observation waiting time rises. This is not a matched-example comparison.
- **Model experiment completed:** all three models use the same 8,020 one-second examples. Random Forest's pooled macro-F1 difference is **+0.003445**; histogram boosting's is **-0.000271**. Both alternatives regress on Harrison and Santos. The evidence supports retaining one-second LR as the reference, not a blanket model replacement.
- **Reference severity export completed; incident-card integration unfinished:** severity is the **maximum known linked-alert severity**. The separate export has 12,404 cases. The current viewer still displays, filters and sorts using legacy `risk_score` / `risk_level`. The risk-score replacement is **not complete**, and improved incident ranking has not been demonstrated.

For presenting: the overview above is a single 16:9 figure. [Download the complete figure booklet (vector PDF)](visual_results/FIGURE_BOOKLET.pdf); its first page is the overview, followed by focused plots and the confusion-matrix appendix.

## Reading the metrics and controls

**Precision** asks how often a predicted phase is correct. **Recall** asks how much of a true phase is recovered. **F1** balances these two; **macro F1** gives each phase with positive true support equal weight, rather than letting the most common phase dominate. Its scale is 0–1, with 1 perfect. A class with no true examples has unknown performance and is excluded from this historical macro-F1 definition; it is never plotted as a measured zero. Pooled F1 is computed from all held-out predictions. Mean scenario F1 is the unweighted average of the eight scenario macro scores, which can involve different supported-class sets. Accuracy is the fraction of correctly classified examples and is sensitive to the class mix.

Both experiments hold out a whole scenario at a time, including both sources. The original 21 count features, training-only balancing, seed 0 and fixed configurations are preserved. LR uses log1p counts and a scaler fitted on training scenarios only (C=1, lbfgs, max_iter=5000). RF uses raw counts, 200 trees, depth 12 and minimum leaf size 2. Histogram boosting uses raw counts, 100 iterations, 15 leaves, learning rate 0.1, minimum leaf size 20, L2=1 and no early stopping. See the [frozen protocol](../configs/completed_window_protocol.json) for all parameters and input hashes. “Fixed” means fixed procedure/configuration, with a separate fit for each training fold and duration, not identical fitted coefficients.

Labels indicate containment in attack-time intervals, not independently verified alert maliciousness. Unmatched windows are excluded, never labeled benign. These reused scenarios are development evidence, not an untouched final evaluation. Neither phase F1 nor scenario differences establish attack probability, benign false-positive rates, analyst utility or incident-ranking quality. Nearby windows are dependent; the eight scenarios are not interchangeable independent replications. No confidence intervals or significance claims are invented.

## 1. What changes with the time window?

![Window overview](visual_results/01_window_overview.png)

[Vector SVG](visual_results/01_window_overview.svg)

| Completed window | Scored windows | Supported phases | Pooled macro F1 | Mean scenario F1 | Observed mean wait |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 s | 8,020 | 10 | 0.390493 | 0.402110 | 1.000 s |
| 10 s | 2,287 | 9 | 0.387957 | 0.414063 | 5.509 s |
| 30 s | 1,145 | 9 | 0.348446 | 0.309751 | 15.556 s |
| 60 s | 663 | 6 | 0.304056 | 0.335404 | 30.589 s |

Only complete, nonempty windows wholly inside one labeled interval enter evaluation. Wider disjoint windows compress bursts and remove short/boundary-crossing phases. The 10-second mean scenario F1 rises while pooled F1 falls slightly; these summarize different weighting schemes. The original ten-class macro denominator shrinks to nine, nine and six supported classes. **The model/configuration is controlled, but the evaluated examples and supported-class sets change.** These differences cannot be interpreted as pure model gains on matched examples.

The bottom panel is **observation waiting time**, computed as the sum of alert-count-weighted `(window end − observed second)` over scored windows, divided by the number of alerts in those windows. It is not averaged equally across scenarios or windows. Second-resolution timestamps make the 1-second mean exactly 1 second. A window closes after its full duration from the left boundary; an alert waits up to that duration. Subsecond arrivals, ingestion lag and scheduling overhead were not measured. Model inference runtime is separate; saved batch prediction totals are retained in [windows.csv](visual_results/tables/windows.csv) and are not online latency estimates.

![Phase F1 and support](visual_results/02_window_phase_heatmap.png)

[Vector SVG](visual_results/02_window_phase_heatmap.svg)

Gray **N/A** cells expose missing evaluation support. `service_stop` disappears at 10 seconds; at 60 seconds, `privilege_escalation`, `reverse_shell` and `wpscan` also disappear. The 60-second `webshell` row has one example and measured F1=0. Small support makes seemingly strong cells fragile: 30-second `wpscan` has F1=1 on only two windows. These are descriptive results, not confidence estimates. [Exact phase values and support](visual_results/tables/phase_f1_support.csv).

This experiment is about completed disjoint observation windows. It is different from the earlier trailing-history experiment, which uses past counts to predict a one-second target; gains from that representation cannot be transferred to wider disjoint targets.

## 2. What changes with the model?

![Model overview](visual_results/03_model_overview.png)

[Vector SVG](visual_results/03_model_overview.svg)

| Model | Pooled macro F1 | F1 difference from LR | Accuracy | Historical fit total | Historical predict total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 0.390493 | +0.000000 | 77.9800% | 9.372 s | 0.008544 s |
| Random Forest | 0.393938 | +0.003445 | 74.8878% | 6.030 s | 0.207296 s |
| Histogram gradient boosting | 0.390222 | -0.000271 | 75.0374% | 18.664 s | 0.474310 s |

Experiment B uses identical one-second examples, labels, feature columns and scenario folds. Both absolute metric panels start at zero. Differences are in **F1 units**, not relative percentages; RF's +0.003445 is 0.3445 percentage points if expressed on a percentage scale. RF's accuracy is lower than LR's by 3.0923 percentage points. The tiny pooled-F1 difference alone does not support replacing LR.

**Historical timing source:** `results/model_comparison.json`, measured **October 15, 2026**, committed as `b183ecf` (`2026-10-15T06:18:34-04:00`), and reused after independent validation on October 24. The [controlled-experiment report](CONTROLLED_EXPERIMENTS.md#b-fixed-one-second-window-different-models) explicitly documents this reuse. Fit totals sum the eight folds, including model construction, training preprocessing and weights; prediction totals include test transformation and batch prediction. Loading, metric scoring and serialization are excluded. These were single wall-clock measurements on a shared host, not controlled speed benchmarks, and were not measured in the new A run. No timings above were rerun for plotting.

![Model consistency](visual_results/04_model_scenario_consistency.png)

[Vector SVG](visual_results/04_model_scenario_consistency.svg)

Both alternative models improve scenario macro F1 in six scenarios and lose in **Harrison and Santos**. The zero line makes these reversals explicit; the axis is a signed difference scale. The scenarios have different supports and class mixes, so six wins out of eight is a descriptive count, not a significance test. [Full-precision scenario scores and differences](visual_results/tables/scenario_differences.csv).

## 3. What severity rule was actually adopted?

![Severity and old scores](visual_results/07_incident_severity_legacy.png)

[Vector SVG](visual_results/07_incident_severity_legacy.svg)

The separate reference exporter implements an offline case/linked-alert/observable representation inspired by TheHive, with Kaspersky EDR Expert's **maximum linked-alert severity** aggregation. The project reuses its existing Wazuh normalization: levels 0–3 Low, 4–7 Medium, 8–11 High and 12–15 Critical. Those thresholds are a project convention, not a vendor equivalence claim. See [the recorded method and source documentation](REFERENCE_INCIDENT_METHODS.md).

The adopted order is `Low < Medium < High < Critical`. Repeated Low alerts cannot raise severity. There is **no invented 0–100 replacement score**, probability, volume bonus, technique bonus or inferred analyst priority. Missing inputs require an explicit adaptation: take the maximum of known categories, label it partial if some inputs are absent, and leave severity null if none are known. Partial severity is only an observed maximum; an unknown alert could change it.

There are **10,418 complete**, **481 partial**, and **1,505 unavailable** assessments. Critical is retained in the chart with zero observed cases. All 54,973 missing-severity alerts are AMiner records in this saved export; their detector confidence is not substituted for severity. The lower panels show exact historical-score frequencies within each new category on common scales. The legacy score overlaps categories (for example, Medium reaches 68 and High starts at 42), and maximum aggregation creates ties. **Changed ordering is not evidence of better ranking.** Unavailable cases are unscored, not demonstrated low-priority cases.

The counts refer to 12,404 existing bounded 15-minute candidate groups and 2,655,236 retained alert links after historical exact deduplication. The reference projection preserves those groups and historical scores. It neither redefines the ML examples nor establishes that a candidate group is a confirmed incident. [Category counts](visual_results/tables/severity_counts.csv), [coverage counts](visual_results/tables/severity_coverage.csv), [historical-score frequencies](visual_results/tables/historical_score_distribution.csv).

## One real, traceable case

![Actual case example](visual_results/08_traceable_case.png)

[Vector SVG](visual_results/08_traceable_case.svg)

`fox:incident-127` has **137 Low + 46 Medium + 2 High + 19 unknown = 204 linked alerts**. Its maximum known category is **High**, with **partial** coverage (185 known, 19 unknown). Its historical score remains **70/100**. Disposition, business impact, asset criticality, confidence and analyst priority are null. It is an unconfirmed candidate, not a verified successful detection.

This measured case was saved in `reference_case_adoption.json → examples → high/partial`, selected deterministically by severity/coverage combination. It was not chosen to prove ranking success. The matching local reference-export record was also inspected during this generation. The three saved alert locators are examples of traceability, not an exhaustive account of the contributing severities.

- Original card: `outputs/ait_ads_v3_15m/fox_incidents.json`, incident `incident-127`.
- Card-file SHA-256: `dceae413a295733565a17080d7489129aa7d57b362926b30bcbc170827aa43ae`.
- First retained locator: evidence index `0`, `data/raw/ait_ads/fox_wazuh.json`, saved `source_record=1202` (a record locator, not an asserted line number).
- Evidence reference: `evidence-45d6c52499959830d750233be25039024993715c5e5f742848609a21318b12fe`.
- Reference output: `outputs/reference_cases_reviewed/fox_cases.jsonl`, `local_id=fox:incident-127`.
- [Portable audit excerpt with full references and fingerprints](visual_results/tables/real_case_example.json). Full raw outputs are Git-ignored; the committed audit keeps this trace available in a clean checkout.

## Completed work versus unfinished integration

| Area | Current state | Remaining boundary |
| --- | --- | --- |
| Controlled window experiment A | Completed, saved, independently validated; figures read those results | Populations change; new untouched scenarios are needed for confirmatory evaluation |
| Controlled model experiment B | Completed historical measurements, independently validated for reuse | Small aggregate differences and scenario reversals do not establish a consistent winner |
| Reference case/severity export | Completed separately under `outputs/reference_cases_reviewed/*_cases.jsonl`; maximum-known rule and missingness validated | Offline projection, not a native TheHive deployment or full product integration |
| Incident-card viewer and normal scoring path | **Still legacy numeric scoring** | `viewer.py` loads legacy card arrays, sorts by `risk_score`, filters by `risk_level` and displays “Rule-based score / 100”; `summarize.py` still computes the historical formula |
| Ranking usefulness / calibrated risk | **Not established** | Needs analyst dispositions, priorities/outcomes and appropriate held-out evaluation; phase classification does not supply these labels |

The next integration task is to wire the reference categorical severity and complete/partial/unavailable coverage into the card/viewer data path, retaining historical scores only as an explicitly labeled comparator. Unknown cases must remain visible. That integration was not performed by this plotting task. **Do not describe the risk-score replacement as complete.** Current implementation: [reference adapter](../src/triage/reference_cases.py), [viewer](../src/triage/viewer.py), [legacy summarizer](../src/triage/summarize.py).

## Appendix: confusion matrices

![Window confusion matrices](visual_results/05_window_confusion_matrices.png)

[Vector SVG](visual_results/05_window_confusion_matrices.svg)

![Model confusion matrices](visual_results/06_model_confusion_matrices.png)

[Vector SVG](visual_results/06_model_confusion_matrices.svg)

Rows are true proxy phases and columns are predicted phases, in the same ten-class order throughout. Each supported row sums to 100% before display rounding. The diagonal is recall; off-diagonal cells identify confusions. Color always maps 0–1; annotations display percentages. A literal zero is a count of zero; a positive share smaller than 0.1% is labeled `<0.1`. Gray rows are N/A and remain present in the class order. True-class supports appear alongside every row. Window matrices compare changing populations; model matrices compare identical examples.

The most common phase (`dirb`) is classified well while several short/rare phases remain weak. Inspecting the rows prevents the strong common phase or an aggregate score from hiding those failures. Exact integer counts and unrounded row proportions are saved separately in [the tables directory](visual_results/tables/): `confusion_window_1s.csv`, `confusion_window_10s.csv`, `confusion_window_30s.csv`, `confusion_window_60s.csv`, and `confusion_model_*.csv`. Files ending `_row_normalized.csv` store proportions; unsupported entries are empty, never zeros.

## Reproduction, provenance and verification

Install plotting dependencies once into your chosen environment: `.venv/bin/python -m pip install -r requirements-visual.txt`. The existing project environment already supplies NumPy. Then, from the repository root, regenerate every figure, companion table, booklet and this document with **one command**:

```bash
.venv/bin/python scripts/plot_visual_results.py
```

On the current quota-limited host, Matplotlib dependencies were installed under `/tmp/capston-visual-deps`; the equivalent one-command invocation is:

```bash
PYTHONPATH=/tmp/capston-visual-deps .venv/bin/python scripts/plot_visual_results.py
```

The script reads committed machine-readable artifacts directly, computes display summaries from saved counts, and checks them before rendering. It does not import or invoke training code. It writes only `results/visual_results/` and `results/VISUAL_RESULTS.md`; rerunning replaces those derived presentation artifacts. Original results, predictions, frozen configurations, exports and experiment code are preserved. PNGs are 300 dpi; SVGs retain editable vector text; the booklet is vector PDF. No synthetic measurements or illustrative severity examples are used.

- All three saved independent validations pass and match current result SHA-256 hashes.
- Frozen protocol, model parameters and measured A/B/reference implementation hashes match.
- Every plotted pooled/fold metric independently recomputed from confusion counts; supports, means and differences reconcile.
- Severity/coverage/legacy frequency totals reconcile; real case maximum and missingness reconcile.
- Available local B predictions were checked for identical example identities/labels across models and for agreement with plotted matrices; available A prediction hashes were checked. These optional checks are recorded explicitly if local Git-ignored files are absent.
- Every saved chart checks text bounds before export. See [visual review](visual_results/VISUAL_REVIEW.md) for the separate rendered inspection of every figure.
- [Machine-readable verification and provenance](visual_results/verification.json) records input SHA-256 hashes, current Git state, plotting versions, optional local checks and output dimensions. [Chart-ready CSV tables](visual_results/tables/) expose all plotted values, counts and differences.

Primary saved evidence: [controlled-experiment methods](CONTROLLED_EXPERIMENTS.md), [A results](completed_window_comparison.json), [A validation](completed_window_validation.json), [B results](model_comparison.json), [B validation](model_comparison_validation.json), [reference method](REFERENCE_INCIDENT_METHODS.md), [adoption audit](reference_case_adoption.json), [reference validation](reference_case_validation.json), and [frozen protocol](../configs/completed_window_protocol.json).
