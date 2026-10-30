# Milestone 2 figure collection

Nine figures; each has a 7-inch report layout and a separately rendered 13⅓ × 7½-inch slide layout. Each layout has 300-dpi PNG, editable-text SVG and vector PDF. Use PDF for the academic report and SVG/PNG for slides. Captions and exact provenance are in [CAPTIONS.md](CAPTIONS.md).

[Report contact sheet](CONTACT_SHEET_report.png) · [Slide contact sheet](CONTACT_SHEET_slides.png)

## Recommended narrative

1. **Incident improvements (01–02):** matched evidence, clearer grouping and explicit observed severity; display reduction is a presentation result.
2. **Model choice (03):** compare every completed model on the original fixed one-second representation.
3. **Completed targets (04–05):** show performance together with the changing eligible population and phase coverage.
4. **Preceding context (06–07):** hold targets fixed; gains depend on model/horizon, and SVM +10s improves across these eight scenarios.
5. **Remaining limitations (08–09):** retain phase regressions, rare supports and residual identical-input ambiguity.

## Placement and exports

| Figure | Report | Presentation | Report files | Slide files |
|---|---|---|---|---|
| 01 · Same evidence, clearer incident cards | Main | Main | [PNG](report/01_incident_card.png) · [SVG](report/01_incident_card.svg) · [PDF](report/01_incident_card.pdf) | [PNG](slides/01_incident_card.png) · [SVG](slides/01_incident_card.svg) · [PDF](slides/01_incident_card.pdf) |
| 02 · Fewer displayed evidence rows | Main | Main | [PNG](report/02_displayed_evidence.png) · [SVG](report/02_displayed_evidence.svg) · [PDF](report/02_displayed_evidence.pdf) | [PNG](slides/02_displayed_evidence.png) · [SVG](slides/02_displayed_evidence.svg) · [PDF](slides/02_displayed_evidence.pdf) |
| 03 · Different models, same one-second inputs | Main | Main | [PNG](report/03_model_comparison.png) · [SVG](report/03_model_comparison.svg) · [PDF](report/03_model_comparison.pdf) | [PNG](slides/03_model_comparison.png) · [SVG](slides/03_model_comparison.svg) · [PDF](slides/03_model_comparison.pdf) |
| 04 · Completed-window performance | Main | Main | [PNG](report/04_completed_window_performance.png) · [SVG](report/04_completed_window_performance.svg) · [PDF](report/04_completed_window_performance.pdf) | [PNG](slides/04_completed_window_performance.png) · [SVG](slides/04_completed_window_performance.svg) · [PDF](slides/04_completed_window_performance.pdf) |
| 05 · Wider windows retain fewer targets | Main | Main | [PNG](report/05_completed_window_population.png) · [SVG](report/05_completed_window_population.svg) · [PDF](report/05_completed_window_population.pdf) | [PNG](slides/05_completed_window_population.png) · [SVG](slides/05_completed_window_population.svg) · [PDF](slides/05_completed_window_population.pdf) |
| 06 · Preceding context: model-dependent gains | Main | Main | [PNG](report/06_preceding_context.png) · [SVG](report/06_preceding_context.svg) · [PDF](report/06_preceding_context.pdf) | [PNG](slides/06_preceding_context.png) · [SVG](slides/06_preceding_context.svg) · [PDF](slides/06_preceding_context.pdf) |
| 07 · SVM +10s improves all eight scenarios | Discussion / appendix | Discussion / backup | [PNG](report/07_scenario_breadth.png) · [SVG](report/07_scenario_breadth.svg) · [PDF](report/07_scenario_breadth.pdf) | [PNG](slides/07_scenario_breadth.png) · [SVG](slides/07_scenario_breadth.svg) · [PDF](slides/07_scenario_breadth.pdf) |
| 08 · Phase gains come with tradeoffs | Main | Discussion / backup | [PNG](report/08_phase_tradeoffs.png) · [SVG](report/08_phase_tradeoffs.svg) · [PDF](report/08_phase_tradeoffs.pdf) | [PNG](slides/08_phase_tradeoffs.png) · [SVG](slides/08_phase_tradeoffs.svg) · [PDF](slides/08_phase_tradeoffs.pdf) |
| 09 · Fewer targets share conflicting inputs | Discussion / appendix | Discussion / backup | [PNG](report/09_input_conflicts.png) · [SVG](report/09_input_conflicts.svg) · [PDF](report/09_input_conflicts.pdf) | [PNG](slides/09_input_conflicts.png) · [SVG](slides/09_input_conflicts.svg) · [PDF](slides/09_input_conflicts.pdf) |

Keep 04 and 05 consecutive even in a short talk so performance is not detached from eligibility. Use 07 to discuss scenario breadth, 08 for errors and rare-phase questions, and 09 for representation limits. If slide time allows, include 08 as the final main slide rather than ending on a headline gain.

## Reproduction and validation

```bash
~/.venvs/ait-model-only/bin/python scripts/plot_milestone2_figures.py
```

The script reads saved results, checks saved predictions/metrics and produces only this directory. It does not import training code, fit models, construct features, or change old results. NumPy, Matplotlib and Pillow from the existing study environment suffice; versions are recorded in validation.json. `data/figure_data.json` is the compact plotted dataset; `data/phase_counts.csv` supplies full phase counts. `data/source_manifest.json` records source hashes and `validation.json` records checks and export hashes.

The local Git HEAD was inspected before work; no remote fetch was performed. The supplied reference image was unavailable; the collection follows the written white-background, restrained-color style. The optional grouping-distribution figure is omitted because the saved full audit supplies quantiles rather than a directly reusable full distribution. No required figure is omitted.

## Final export review

The script also requires Ghostscript (`gs`) and librsvg (`rsvg-convert`) to independently rasterize all 18 PDFs and 18 SVGs and compare them with the corresponding PNGs. Results and file hashes are in [data/export_render_check.json](data/export_render_check.json).

Visual inspection is recorded separately in [data/visual_review.json](data/visual_review.json), including all 18 PNG hashes and the plotted-data hash. A rerun retains that review only when those hashes match; changed layouts or data return validation to `pending_visual_review`. Overall `passed` therefore includes both source/export checks and the recorded visual review. No automatic image-similarity check substitutes for inspecting labels and interpretation.
