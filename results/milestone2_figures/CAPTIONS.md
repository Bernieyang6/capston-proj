# Milestone 2 figure captions

All classification figures show agreement with phase-time proxy labels, not confirmed malicious-alert detection. Eight AIT-ADS scenarios were repeatedly used during development; leave-one-scenario-out folds do not make them a new independent validation set. Unknown targets are excluded, not labeled benign. Pooled macro F1 averages the phase F1 values with positive true support after pooling held-out predictions; it is not mean scenario F1. No significance, calibrated risk, or analyst-time claim is made.

Plot values are calculated at full precision from saved integer confusion matrices; stored six-decimal metrics, per-seed CSVs and summaries are checked within their rounding precision. Seed aggregation is the arithmetic mean of each seed’s pooled macro F1, not an ensemble and not a mean over scenario F1. Sample SD uses ddof=1. This slightly changes sub-microdecimal digits relative to means of already rounded saved scores, while all displayed three-decimal values agree.

All source paths below are relative to the repository root. SHA-256 identities and exact compact plotted values are in `data/source_manifest.json` and `data/figure_data.json`. Report and slide versions use the same functions and values, with separate physical layout and typography.

## 01. Same evidence, clearer incident cards

**Slide takeaway:** The same 204 alerts become 143 navigable groups, with observed severity separated from the old score.

**Report caption:** Reconstructed before/after illustrations for Fox incident-127, using the identical bounded 15-minute candidate and all 204 retained evidence records. The before view shows two members of one repeated observation individually; the after view shows that nine-member group and the next saved three-member group, with remaining records/groups omitted only from the illustration. The maximum observed severity is High, based on 185 known and 19 unknown severities; this is a partial ordinal assessment. The historical 70/100 rule score is preserved as a different, uncalibrated measure. All original evidence remains reachable.

**Exact sources and fields:** `outputs/ait_ads_v3_15m/fox_incidents.json`, first card, `incident_id=incident-127`: `time_start`, `time_end`, `entities`, `risk_score`, `evidence`, `repeated_groups[*].{fields,alert_count,time_first,time_last,member_indices}`, `repeated_group_count`; `results/reference_case_adoption.json: examples['high/partial'].{local_id,legacy_baseline,incident_severity}`; `results/incident_cards_v3_full.json: v2_fields_unchanged, evidence_check`. The corresponding complete case is in `outputs/reference_cases_reviewed/fox_cases.jsonl`, `local_id=fox:incident-127`.

**Population, model, representation and aggregation:** One real candidate, 204 retained alerts, 143 exact-signature presentation groups; bounded/15m/any grouping is unchanged. No ML model applies. Entities are explicitly excerpts of the full saved list. The two group descriptions coincide in short message text, but their full signatures differ and they remain separate.

**Interpretation boundary:** These are illustrations, not screenshots. The historical v2 comparator was temporary and removed after the saved comparison; the before view is reconstructed from the preserved v2 fields in v3, whose equality was audited. This does not compare the older transitive grouping with a different bounded incident. Unknown severity is not Low, and numeric score and ordinal severity are neither equivalent nor calibrated.

**Evidence excerpt locators** (zero-based evidence-array index; raw source record is one-based):

| Evidence index | Timestamp (UTC) | Original source record | Evidence reference |
|---|---|---|---|
| 24 | 2022-01-15T09:07:51Z | `data/raw/ait_ads/fox_wazuh.json` #1234 | `evidence-109f6414a854bda840d9254c5362bd387f48848c155f292aa004d58a9c1d9467` |
| 25 | 2022-01-15T09:07:51Z | `data/raw/ait_ads/fox_wazuh.json` #1227 | `evidence-45176479704649c7a40126eba8826a6e942409363fb45a5fec2c98c91c8259ef` |

Full raw fingerprints, detector IDs, group references, membership indexes and exact messages are retained in `data/figure_data.json: case`. Raw exports were archived in the earlier storage cleanup; their locators are provenance, not a claim that unarchived raw files remain present. The retained normalized card evidence is available at the path above.

## 02. Fewer displayed evidence rows

**Slide takeaway:** Exact repeated-observation grouping yields 77.83% fewer displayed rows.

**Report caption:** Across the same 12,404 bounded candidate cards in eight scenarios, 2,655,236 retained evidence rows are represented by 588,780 repeated-alert groups: 77.83% fewer displayed rows. The reduction is 100 × (1 − groups / retained rows). Every original evidence record remains accessible through group membership.

**Exact sources and fields:** `results/incident_cards_v3_full.json: original_alerts, displayed_groups, card_count, display_row_reduction, partitions[*], group_sizes.histogram, evidence_check, v2_fields_unchanged`.

**Population, model, representation and aggregation:** Full paired-source retained population after the historical exact deduplication, bounded 15-minute/any-entity policy. Sum counts across eight scenarios, independently reconciled with the group-size histogram. No classifier applies.

**Interpretation boundary:** Display compression measures neither fewer attacks, detection quality, nor measured analyst workload/time savings. Raw loaded count 2,655,821 is not the retained-row denominator.

## 03. Different models, same one-second inputs

**Slide takeaway:** MLP and RBF SVM lead this fixed-input comparison; rare-phase limitations remain.

**Report caption:** Pooled macro F1 for every model in the completed model-only study on identical 8,020 one-second targets and the original 21 current-second count features. Bars are sorted by the arithmetic mean across all declared seeds; labels show three decimals. Whiskers denote ±1 sample SD (ddof=1) for three-seed models. Logistic regression, the simple count rule and deterministic RBF SVM have one declared run and no variation whisker; histogram boosting has three identical results and zero seed SD.

**Exact sources and fields:** `results/model_only/metrics.json: classes, runs[model/seed].pooled.{confusion_matrix,n,macro_f1_present_classes}`; `protocol.json: feature_names,models[*].seeds`; cross-checks: `per_seed.csv`, `summary.json: models[*].macro_f1_present_classes`.

**Population, model, representation and aggregation:** Original 21 current-second counts; same nonempty, fully phase-contained one-second targets; eight whole-scenario folds per seed. MLP, random forest, histogram boosting, CatBoost and LightGBM each use seeds 0,1,2. Historical richer-feature comparisons are separate and excluded.

**Interpretation boundary:** Seed SD is algorithmic variation on fixed data, not a confidence interval for new scenarios or evidence of a universally best model. Bar axes start at zero.

## 04. Completed-window performance

**Slide takeaway:** Wider completed windows do not improve pooled F1 under the fixed LR protocol.

**Report caption:** Pooled macro F1 for the existing fixed logistic-regression procedure across 1, 10, 30 and 60-second completed windows. Numerical x spacing reflects elapsed duration. Eligible targets and supported phases change with duration, so the scores are not a matched-population estimate of the effect of more information. The focused vertical score range is 0.28–0.50, shared with Figure 06.

**Exact sources and fields:** `results/completed_window_comparison.json: experiment_a[duration].pooled.{confusion_matrix,n,per_class}, protocol.experiment_a`; `results/CONTROLLED_EXPERIMENTS.md` for design reconciliation.

**Population, model, representation and aggregation:** Disjoint UTC epoch-aligned windows; same 21 count definitions aggregated over the completed window, fixed LR C=1, balanced weights, log1p and training-only scaler, seed 0, whole-scenario folds. Macro denominator is 10/9/9/6 supported phases.

**Interpretation boundary:** Completed-window duration changes the prediction target, class mix and eligibility; it is not preceding temporal context. Prediction requires the completed target’s right boundary.

## 05. Wider windows retain fewer targets

**Slide takeaway:** Target and short-phase coverage shrink as completed windows widen.

**Report caption:** Labeled targets decline from 8,020 to 2,287, 1,145 and 663 at completed durations of 1, 10, 30 and 60 seconds; supported phases decline from ten to nine, nine and six. An interval must fit wholly inside one labeled phase. Wider windows therefore exclude short phases and windows crossing phase boundaries or label gaps. A complete nonempty window need not have an alert in every constituent second.

**Exact sources and fields:** `results/completed_window_comparison.json: experiment_a[duration].pooled.{n,per_class[*].support}; feature_audit.durations[duration].scenarios[*].{class_support,nonempty_by_eligibility}`.

**Population, model, representation and aggregation:** Same duration study as Figure 04; counts sum all eight scenarios. Supported phases have positive pooled true support; partial observation edges, empty windows and wholly unknown windows are also excluded by the saved protocol.

**Interpretation boundary:** These are different eligible populations, not attrition from an otherwise unchanged one-second target cohort. Reduced counts do not imply reduced attack activity.

## 06. Preceding context: model-dependent gains

**Slide takeaway:** Context helps conditionally: SVM gains most at 10s; MLP dips at 10s and gains later.

**Report caption:** Pooled macro F1 versus preceding history H=0,10,30,60 seconds for MLP and RBF SVM on exactly the same 8,020 one-second targets. MLP is the mean of all three seeds; shading is ±1 sample SD (ddof=1). SVM is its declared deterministic seed-0 run. History [t−H,t) precedes the target [t,t+1), which is predicted at t+1; it does not enlarge the target or require an additional H-second collection wait. The focused F1 range 0.28–0.50 matches Figure 04.

**Exact sources and fields:** `results/temporal_final/metrics.json: runs[model/H/seed].pooled.confusion_matrix`; `per_seed.csv`, `summary.json`, `protocol.json`; target identity and current-only equality verified against both studies’ `predictions.jsonl.gz`.

**Population, model, representation and aggregation:** H=0 uses the original 21 current counts; H>0 concatenates 21 preceding aggregate counts for 42 features, including eligible unlabeled observations in history. Fixed model/preprocessing policy, same eight folds, MLP seeds 0/1/2, SVM seed 0. This is aggregated history, not an ordered sequence model.

**Interpretation boundary:** SD is not uncertainty on new scenarios. Longer history is not uniformly better; MLP’s 60s pooled gain accompanies a lower mean scenario F1 than H=0. No universal model or horizon recommendation follows. History construction still has computation cost.

## 07. SVM +10s improves all eight scenarios

**Slide takeaway:** The SVM +10s gain appears in every evaluated scenario.

**Report caption:** Paired scenario macro F1 for deterministic SVM with current-only input (open circles) and ten seconds of preceding context (orange squares). Each row connects results for the same scenario and target identities. All eight scores improve. The focused x range is 0.20–0.72; scenario names remain alphabetical.

**Exact sources and fields:** `results/temporal_final/metrics.json: runs['rbf_svm/0/0' and 'rbf_svm/10/0'].folds[*].{held_out_scenario,metrics.confusion_matrix,metrics.n}`; cross-check `per_scenario.csv`.

**Population, model, representation and aggregation:** The same per-scenario targets under the 21- versus 42-feature representation; eight held-out scenario folds. Each dot is macro F1 within one scenario over its supported phases, not pooled macro F1 or the mean across scenarios.

**Interpretation boundary:** Breadth across these repeatedly studied scenarios is descriptive; it is not independent validation on new scenarios, statistical significance or a guarantee for deployment.

## 08. Phase gains come with tradeoffs

**Slide takeaway:** Context improves several difficult phases, but webshell and other phases regress.

**Report caption:** Per-phase F1 for SVM current-only (open circles) versus SVM +10s (orange squares), with true supports beside all ten phases. The alphabetical phase order matches the saved confusion matrices and Figure 08’s count table. F1 is the harmonic mean of precision and recall; an F1 gain can occur even when true positives fall if false assignments also fall. All regressions are retained. Very small supports—for example service stop n=8 and reverse shell n=20—limit interpretation.

**Exact sources and fields:** `results/temporal_final/metrics.json: classes, runs['rbf_svm/0/0' and 'rbf_svm/10/0'].pooled.confusion_matrix`; `per_phase.csv: support,true_positives,false_assignments,predicted,precision,recall,f1`.

**Population, model, representation and aggregation:** The same 8,020 phase-labeled targets, deterministic SVM, 21 current-only versus 42 current-plus-history counts. True positives are diagonal entries; false assignments are column sum minus diagonal; supports are row sums. Scores use the full 0–1 scale.

**Interpretation boundary:** Cross-phase false assignments are not benign false positives. Phase-time agreement is not confirmed maliciousness. Exact TP, false-assignment, precision and recall values are in `data/phase_counts.csv` and the table below.

| Phase | True support | Current TP | +10s TP | Current false assignments | +10s false assignments | Current F1 | +10s F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| cracking | 959 | 8 | 25 | 40 | 212 | 0.015889 | 0.041806 |
| dirb | 4973 | 4952 | 4951 | 1 | 0 | 0.997784 | 0.997783 |
| dnsteal | 1480 | 1087 | 1093 | 733 | 751 | 0.658788 | 0.657641 |
| network scans | 149 | 57 | 65 | 581 | 315 | 0.144854 | 0.245747 |
| privilege escalation | 60 | 29 | 37 | 14 | 16 | 0.563107 | 0.654867 |
| reverse shell | 20 | 0 | 8 | 17 | 80 | 0.000000 | 0.148148 |
| service scans | 154 | 46 | 59 | 17 | 24 | 0.423963 | 0.497890 |
| service stop | 8 | 7 | 6 | 24 | 16 | 0.358974 | 0.400000 |
| webshell | 30 | 14 | 9 | 225 | 181 | 0.104089 | 0.081818 |
| wpscan | 187 | 166 | 161 | 2 | 11 | 0.935211 | 0.896936 |

## 09. Fewer targets share conflicting inputs

**Slide takeaway:** Longer history reduces affected targets, but does not eliminate input ambiguity.

**Report caption:** Number of labeled targets participating in exact-feature-vector conflicts: 2,746, 2,217, 1,768 and 1,320 at H=0,10,30,60 seconds. A target is counted if another target has identical input features but a different phase label. These are affected target counts, not the number of distinct mixed-label vectors (51,114,166,164), which behaves differently.

**Exact sources and fields:** `results/temporal_final/collisions.json: horizon, windows_in_mixed_vectors`; reconciliation: `mixed_window_phase_support`, `mixed_label_vectors`; method: `results/temporal_final/RESEARCH_NOTE.md`.

**Population, model, representation and aggregation:** All 8,020 labeled targets pooled across scenarios, original 21 counts at H=0 and concatenated 42 current/history counts at H>0. Saved model-independent collision analysis; no new feature construction or collision experiment was run.

**Interpretation boundary:** Fewer observed conflicts do not guarantee better generalization, identify the cause of errors, or establish an F1 ceiling. Each held-out scenario uses a different fitted model; nearly unique vectors may still generalize poorly.

## Optional grouping-distribution appendix: omitted

The saved full grouping audit reconciles the retained population across policies but provides only median/p95/maximum duration and size, not complete distributions. The retained baseline exports are not automatically assumed to match those audited policy partitions. No ECDF was fabricated from quantiles and no grouping experiment was rerun. The separate v2 notes remain the source for bounded-policy findings. More candidate cards under tighter boundaries are not intrinsically worse.
