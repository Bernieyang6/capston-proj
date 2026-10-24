# Rendered figure review

Reviewed October 24, 2026, after generating the final figures from the saved results. Every PNG was opened and visually inspected. SVG and PDF exports use the same figure objects; SVG heatmap cells, color scales and text remain vector elements. The dense confusion matrices are appendix figures intended for full-size viewing or vector zoom.

| Figure | Visual and interpretation checks |
| --- | --- |
| `00_professor_overview` | 16:9 overview; all three topics readable; absolute F1 axes start at zero; changing populations and unfinished viewer integration are explicit. |
| `01_window_overview` | Four aligned panels; categorical window labels evenly spaced; all F1 values and sample sizes labeled; legend separates pooled and scenario means; waiting-time units and distinction from inference runtime visible. |
| `02_window_phase_heatmap` | All 40 cells annotated with F1/support or gray N/A; 0–1 color scale visible; ten phases in fixed order; phase disappearance and the one-example webshell cell remain readable. |
| `03_model_overview` | Separate full-scale F1/accuracy panels; exact signed F1 differences; model colors consistent; historical measurement date shown; title/subtitle spacing corrected. |
| `04_model_scenario_consistency` | All eight scenarios and sample sizes visible; shared signed scale and zero line; Harrison/Santos reversals readable; model names and marker shapes identify alternatives; no confidence intervals. |
| `05_window_confusion_matrices` | Four panels, common class order and color scale; row supports and percentage labels readable at full size; unsupported rows gray and labeled; colorbar has sufficient right margin. |
| `06_model_confusion_matrices` | Three panels, same 8,020 examples and order; consistent model colors in headings; common colorbar; abbreviation key and reading guide included. |
| `07_incident_severity_legacy` | Category and coverage counts labeled; Critical shown as zero; score-frequency panels use common 0–100% vertical axes and 0–100 historical-score axes. Initial clipped frequencies were corrected; highest frequency (94.6%) now fully visible. Category ranges are above the axes, clear of the bars. |
| `08_traceable_case` | Actual case ID, all severity contributions, partial coverage, missing inputs, preserved historical score and source-record locator visible; left margin increased for the unknown-input label. |

No unresolved clipping, overlapping titles, missing comparison legends, unsupported-as-zero cells, truncated absolute bar scales or invented numerical severity scores were found in the final renderings. The heatmap encodings use the color-vision-accessible `cividis` palette. Model identity is also conveyed through text/faceting, and scenario plots use different marker shapes.

The plotting script checks original source hashes, saved validation hashes, metrics reconstructed from integer confusion counts, sample sizes, scenario deltas, case coverage totals, text bounds, and bars staying inside their quantitative axes. It verifies local prediction hashes and identical B example identities when those optional files are present. This is verification of the presentation and saved measurements, not a new training run or ranking-validation study.

See [verification.json](verification.json) for source provenance and [artifact_checks.json](artifact_checks.json) for final PNG dimensions, vector-format checks, table reconciliation and hashes of the reviewed output files. Rerendered or edited figures should be visually checked again; this review documents the delivered versions, not arbitrary future changes.
