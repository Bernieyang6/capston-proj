# Public submission checks

Baseline commit `9988236`. Each numbered step used `PYTHONPATH=src .venv/bin/pytest -q`.

| Checkout | Passed | Failed | Skipped | Setup errors |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 276 | 1 | 6 | 3 |
| Step 1 · README and development log | 276 | 1 | 6 | 3 |
| Step 2 · Frozen model archive | 276 | 1 | 6 | 3 |
| Step 3 · Third-party snapshots | 276 | 1 | 6 | 3 |
| Step 4 · Presentation reference checks | 276 | 1 | 6 | 3 |
| Step 5 · Personal paths | 276 | 1 | 6 | 3 |
| Step 6 · Housekeeping | 279 | 0 | 7 | 0 |
| Fresh local clone, before manually unpacking the archive | 279 | 0 | 7 | 0 |
| Same clone after the README unpack and sample-data commands | 279 | 0 | 7 | 0 |

The fresh clone used the existing dependency environment, with `PYTHONPATH` unset and no local alert exports or outputs. The model integration tests extracted the committed archive into a temporary directory.

## Baseline failure and setup errors

| Test | Baseline | Final disposition |
| --- | --- | --- |
| `tests/test_frozen_candidates.py::test_frozen_configuration_matches_prior_experiment_and_code` | The historical configuration requires Python 3.12.15. The test environment runs 3.12.16. | Skips on a different Python version with the required version in the reason. |
| `tests/test_final_mlp.py::test_batch_individual_mapping_and_evidence` | The working checkout's inference source differs from the packaged checksum. | Passes against the bundled runtime. |
| `tests/test_final_mlp.py::test_feature_order_and_invalid_values_rejected` | Same model fixture error. | Passes against the bundled runtime. |
| `tests/test_final_mlp.py::test_corrupt_artifact_mapping_rejected` | Same model fixture error. | Passes against the bundled runtime. |

All baseline passes were retained at each step. No edit or deletion required a test-driven rollback.

## File decisions

- Removed the six upstream source snapshots. Both upstream projects list GPL-3.0. The suite passed its baseline checks without the copies. The [download instructions](../results/mlp_targeted_behavior_experiment/REPRODUCE.md) restore them into a reproduction directory. Each download matched the retained [source manifest](../results/mlp_targeted_behavior_experiment/source_manifest.json).
- Kept the October materials, visual results, and their scripts and requirements. The [figure preservation inventory](../results/milestone2_figures/data/preservation_baseline.json) records the October and visual outputs, and the [figure generator](../scripts/plot_milestone2_figures.py) checks that inventory. The [presenter guide](../results/OCTOBER_PRESENTER_GUIDE.md) and [visual results report](../results/VISUAL_RESULTS.md) refer to the associated scripts or requirements. The [figure index](../results/milestone2_figures/FIGURE_INDEX.md) links the slides and contact sheets.
- The published model archive matched the [recorded release digest](../results/final_mlp_selection/package.json). The original README was archived byte-for-byte before the requested personal-path cleanup.
- Historical hash inventories retain the digests recorded for the original studies. Use the baseline revision for the pre-cleanup documents and scripts. All experiment measurements were preserved.
