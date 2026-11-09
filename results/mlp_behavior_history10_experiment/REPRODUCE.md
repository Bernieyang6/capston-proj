# Reproduce and inspect

Run from the capston repository root. This study uses the retained historical environment at `/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python`, with unchanged NumPy/SciPy/scikit-learn/threadpoolctl versions. Full package versions are retained in `requirements.lock.txt`; the model settings and implementation/input hashes are frozen in `config.json`. No dependency upgrades or historical-file modifications are required.

For a **fresh** reproduction, choose an empty output directory and pass it with `--out` to every script. Copy this run's predeclared `FEATURE_DEFINITIONS.md` and `AVAILABILITY.md` to the new directory before building features. Do not overwrite the delivered run. The availability screen reads the entire archived raw exports; the reconstruction audit applies the original exact-raw deduplication and retains every source observation in any target's 11-second context.

```bash
# Commands below name the delivered directory; use a different --out for fresh runs.
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/screen_mlp_behavior_availability.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/audit_mlp_behavior.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/build_mlp_behavior_features.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python -m pytest tests/test_mlp_behavior_experiment.py tests/test_mlp_detector_experiment.py tests/test_temporal_context.py -q
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/run_mlp_behavior_experiment.py freeze
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/run_mlp_behavior_experiment.py run
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/validate_mlp_behavior_experiment.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/report_mlp_behavior_experiment.py
/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/notebook_mlp_behavior_experiment.py
/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/validate_mlp_behavior_delivery.py
```

`freeze` rejects an existing configuration. `run` checks code/input/environment hashes and reuses only folds with the same configuration hash. Each fold writes atomically. This run trains every condition including the matched baseline; no zero-history predictions are reused. Five conditions × eight scenarios × three seeds = 120 fits, 150 exact epochs each, one CPU thread per fit. No model checkpoints are retained; saved predictions and reconstruction inputs reproduce evaluation, and commands reproduce training.

The validator can run its raw/feature checks early with `--inputs-only`. The completed check is cached only with exact input and validator-code hashes; the final validator reuses that certified input check and independently reconstructs all prediction metrics.

## Inputs and evidence

- `data/raw/ait_ads_original_exports.tar.gz`: the sixteen original source members, preserved losslessly. No extraction is necessary. The archive is local research data, not fetched from an upstream endpoint.
- `data/processed/windows_1s.jsonl`: original all-window features/labels and fixed target population.
- `data/raw/ait_ads/labels.csv`: original interval labels, used only for target verification/evaluation.
- Historical detector/temporal configurations, audits and hashes remain under their original results directories.
- `availability_screen.csv`: full original-record field/pattern screen by source/scenario; `raw_field_coverage.csv`: all retained nested fields, separately for all raw and target context records; `extracted_field_coverage.csv`: actual parser coverage in the target contexts.
- `context_evidence.jsonl.gz`: each retained observation in the union of target contexts, its original payload, raw fingerprint, scenario, canonical second, detector token, archive member and one-based object position. No evidence was collapsed in this file.
- `context_summaries.jsonl.gz`: parsed relationship inputs and coarse timing/host summaries, with references back to source records.
- `mail_matches.json`: all conservative exact three-log groups; individual originals remain in the evidence file. The saved counts after matching are new quantities, never replacements for baseline counts.

## Feature and evaluation artifacts

- `FEATURE_DEFINITIONS.md`: definitions and rationale frozen before fitting; `AVAILABILITY.md`: source coverage and supported/excluded hypotheses.
- `features.npz`: current original counts, ten-second historical original counts, three fixed behavior matrices, feature names and exact target identities/labels. Load with NumPy `allow_pickle=False`.
- `target_detector_counts.jsonl.gz`: symbolic current/history dictionaries in target order.
- `folds/<scenario>_features.npz`: exact all-target matrices for each condition in that fold's training-fitted vocabulary, column names and train/test indices. Different folds may use different coordinate systems.
- `fold_preprocessing.json`: training membership, vocabulary frequencies, missing/unseen/filtered tokens by split and scope.
- `folds/<condition>_s<seed>_<scenario>.json.gz`: predictions, parameters/dimensions, train/test indices, 150 training losses, scaler values, training-only class weights and timing.
- `predictions.jsonl.gz`: all 120,300 out-of-fold predictions (5 × 3 × 8,020).
- `metrics.json`, `per_seed.csv`, `per_phase.csv`, `per_scenario.csv`: complete metrics. `phase_means.csv`, `scenario_means.csv`, `macro_contributions.csv`, `dimensions.csv` summarize without selecting a seed.
- `confusion_*.csv`: fifteen pooled confusion matrices; `metrics.json` also retains every scenario matrix.
- `paired_targets.csv`, `paired_summary.csv`: 96,240 target/seed/candidate pairings against the matched baseline.
- `conflicts.json` plus three `conflict_*counts.csv` files: exact global, within-scenario and per-phase counts in every fold-specific representation.
- `EXAMPLES.md`, `examples.json`, `example_evidence.jsonl.gz`: deterministic corrected/new-error examples and source evidence. Examples demonstrate observed changes, not causal attribution.
- `validation.json`, `tests.log`: independent arithmetic and boundary/evidence checks. `historical_hashes.json` certifies preserved preexisting tracked files; `artifact_hashes.json` records delivered artifacts and source hashes.
- `delivery_validation.json`: saved metric tables, phase contributions, deterministic examples and every example source record checked against the full context evidence. The artifact manifest excludes itself and mutable execution logs.

The historical zero-history 0.4814 result is context only. Neither this study nor a reproduction constitutes independent validation: these eight scenarios influenced development. The evidence is retrospective event-time data, not verified online-arrival data.

## Companion notebook

`analysis_companion.ipynb` contains source/audit and comparison tables. Rebuild it after validation with:

```bash
/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/notebook_mlp_behavior_experiment.py
```

The frozen environment has no Jupyter packages. Its authoring script executes each code cell sequentially and saves stdout plus an embedded Matplotlib figure, then checks the notebook structure. `comparison.png` is the same figure as a standalone artifact. The notebook also runs in a standard Python Jupyter kernel with Matplotlib; `notebook_validation.json` records the execution/presentation scope. Full notebook-viewer rendering was not checked in this environment. To check it in a Jupyter environment, run `jupyter nbconvert --execute --to html results/mlp_behavior_history10_experiment/analysis_companion.ipynb` from the repository root and inspect the generated HTML.

The interrupted run was resumed from 51 completed fits: all 45 fits for Fox, Harrison and Russellmitchell, plus the six Santos baseline/authentication fits. The remaining 69 fits use the same frozen code, configuration, inputs and package versions. The runner verified the configuration hash on each reused fit. All 120 fits belong to this new ten-second-history experiment; none are predictions from the earlier zero-history experiment.
