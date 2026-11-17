# Targeted MLP follow-up: exploratory results
The same eight scenarios have repeatedly informed development. These results measure this controlled comparison; they are not independent validation or a deployment recommendation. No candidate, width, threshold or history length was selected using these held-out scores.
## Frozen comparison
A uses original current-second and ten-second-history counts/detector counts. B adds twelve fixed command-request and CPU columns with hidden layers (64,32). C uses the same enriched input with (60,32), chosen by a predeclared arithmetic rule. All 72 fits use 150 epochs, training-only preprocessing and weights, and seeds 0/1/2. Every one of the 24 baseline predictions/loss curves exactly reproduces the historical matched baseline.
| Condition | Pooled macro F1 mean ± sample SD | Paired Δ mean ± sample SD | Accuracy mean |
|---|---:|---:|---:|
| baseline | 0.508686 ± 0.004732 | +0.000000 ± 0.000000 | 0.796218 |
| targeted | 0.532402 ± 0.015113 | +0.023716 ± 0.017522 | 0.794597 |
| targeted_capacity | 0.526713 ± 0.006969 | +0.018026 ± 0.010620 | 0.799958 |

Pooled F1 is computed from all out-of-fold targets for each seed, then summarized; sample SD uses ddof=1 and measures initialization variability, not a confidence interval. Three seeds and overlapping training folds are not independent scenario replications.
## Difficult phases and small-phase contributions
| Condition | Phase | Support | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|
| baseline | cracking | 959 | 0.26979 | 0.09871 | 0.13923 |
| baseline | network_scans | 149 | 0.07346 | 0.14318 | 0.09657 |
| baseline | reverse_shell | 20 | 0.02909 | 0.28333 | 0.05271 |
| baseline | service_stop | 8 | 0.82738 | 0.79167 | 0.80833 |
| targeted | cracking | 959 | 0.27709 | 0.11262 | 0.16011 |
| targeted | network_scans | 149 | 0.07586 | 0.17226 | 0.10277 |
| targeted | reverse_shell | 20 | 0.06854 | 0.56667 | 0.12223 |
| targeted | service_stop | 8 | 0.79167 | 0.79167 | 0.79167 |
| targeted_capacity | cracking | 959 | 0.29627 | 0.10879 | 0.15506 |
| targeted_capacity | network_scans | 149 | 0.08146 | 0.15660 | 0.10682 |
| targeted_capacity | reverse_shell | 20 | 0.06339 | 0.50000 | 0.11234 |
| targeted_capacity | service_stop | 8 | 0.82143 | 0.75000 | 0.78333 |

targeted: net macro-F1 change +2.3716 percentage points; service stop contributes -0.1667 points (8 targets), privilege escalation +0.1430 (60 targets), other eight phases +2.3953. Equal phase weighting lets small phases materially affect the aggregate. These are arithmetic contributions, not causal attribution.

targeted_capacity: net macro-F1 change +1.8026 percentage points; service stop contributes -0.2500 points (8 targets), privilege escalation -0.2472 (60 targets), other eight phases +2.2998. Equal phase weighting lets small phases materially affect the aggregate. These are arithmetic contributions, not causal attribution.

Complete P/R/F1/support by phase and seed is in `per_phase.csv`; mean values for all ten phases are in `phase_means.csv`.
## Transfer across scenarios
| Scenario | A | B | C | B − A | C − A |
|---|---:|---:|---:|---:|---:|
| fox | 0.54325 | 0.61513 | 0.56889 | +0.07188 | +0.02563 |
| harrison | 0.34595 | 0.38142 | 0.36711 | +0.03547 | +0.02116 |
| russellmitchell | 0.61363 | 0.71368 | 0.70571 | +0.10005 | +0.09208 |
| santos | 0.63772 | 0.69078 | 0.69568 | +0.05306 | +0.05797 |
| shaw | 0.46907 | 0.55568 | 0.56739 | +0.08661 | +0.09833 |
| wardbeck | 0.48375 | 0.50224 | 0.51675 | +0.01850 | +0.03301 |
| wheeler | 0.69363 | 0.71312 | 0.68393 | +0.01949 | -0.00970 |
| wilson | 0.52400 | 0.59760 | 0.60339 | +0.07361 | +0.07939 |

targeted improves the seed-mean scenario score in 8/8 held-out scenarios. `per_scenario.csv` retains each seed; `paired_summary.csv` reports corrections/new errors by scenario and phase.

targeted_capacity improves the seed-mean scenario score in 7/8 held-out scenarios. `per_scenario.csv` retains each seed; `paired_summary.csv` reports corrections/new errors by scenario and phase.

## Training and capacity sensitivity
| Condition | Mean final training macro F1 | Mean training accuracy | Mean final weighted training loss | Lower loss than A (matched fits) |
|---|---:|---:|---:|---:|
| baseline | 0.68333 | 0.86087 | 0.53952 | 0/24 |
| targeted | 0.70422 | 0.86399 | 0.50358 | 24/24 |
| targeted_capacity | 0.70270 | 0.86402 | 0.50704 | 24/24 |

Training scores are unweighted resubstitution metrics, averaged over 24 fits (not pooled held-out scores). Loss is the saved optimization loss with sample weighting and regularization. Loss and test F1 are different quantities; lower loss alone is not evidence of overfitting. `training_diagnostics.csv` saves paired fit details, `training_loss_curves.csv` every epoch, and `training_loss_curves.png` all eight folds.
A input widths are 146–148 with 11,818–11,946 parameters. B widths are 158–160 with 12,586–12,714 parameters. C has those same inputs, 60 first-layer units and 11,822–11,942 parameters: only +4/−4 from its corresponding baseline. `dimensions.csv` records each fit. C changes architecture and initialization as well as parameter count; it is a sensitivity check, not perfect effective-capacity isolation.
## Exact conflicts
| Condition | Overall conflicting targets (range over encodings) | Within-scenario conflicting targets |
|---|---:|---:|
| baseline | 2143–2143 | 1736–1736 |
| targeted | 2122–2122 | 1726–1726 |
| targeted_capacity | 2122–2122 | 1726–1726 |

B and C have identical representations, hence identical conflicts. Fewer identical vectors with different labels is a secondary representation diagnostic, not evidence of generalization. Full per-phase/scenario conflict counts remain in `conflicts.json`.
## Evidence review and limitations
Read `CASE_NOTES.md` for deterministic corrections and regressions with original records, including changed predictions when all added columns are zero. `EVIDENCE_AUDIT.md` establishes that cracking is hash checking rather than repeated online login attempts, that requests do not prove execution, and that ordinary DNS/TLS alerts cannot establish scan actions. No ground-truth field or entity identity is exposed as a predictor.
Alert exports incompletely observe CPU measurements, requests, processes and connections. CPU samples can reflect an internal measurement interval longer than a second; they are observations at their recorded wrapper second, not instantaneous utilization or extra retrieved history. Neither request nor CPU evidence independently confirms the interval label. Unknown seconds are not verified benign. Wrapper/replay timestamps do not establish online arrival latency.
Untouched validation must hold out new scenarios before choosing feature rules, preserve the frozen protocol, verify collection/arrival timing, and add independent process, request-response, packet/flow and listener evidence for the difficult phases. Repeated study of these eight scenarios makes this experiment exploratory even though its outer folds are respected.
