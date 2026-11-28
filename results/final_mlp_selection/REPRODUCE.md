# Reproduce and use the final MLP

Completed code and configuration are frozen on November 28, 2026, before December 1. Run repository commands from `capston/`. No historical experiment is retrained by these commands. The final full-data fit is separate from the held-out selection evidence.

## Delivered files

- `configs/final_mlp_v1.json`: selected B, seed 0, all ten classes, fixed epochs and exact dependency versions.
- `models/final_mlp_v1/`: estimator, scaler, vocabulary, feature order, classes, configuration, provenance manifest, pinned requirements, portable inference source and example.
- `models/final_mlp_v1.tar.gz`: portable copy of that directory. `models/` is intentionally ignored by the repository; copy the archive when transferring the model.
- `src/triage/final_mlp.py`: reusable API and CLI. No viewer integration.
- `results/final_mlp_selection/SELECTION.md`: choice, limitations, all-phase comparison, confusions and scenario variation.
- `per_phase_seed.csv`: all 90 pooled phase/seed results. `per_scenario_phase_seed.csv`: all 720 scenario/phase/seed rows, preserving absent phases as null metrics.
- `phase_comparison.csv`: means, sample seed SD/ranges, scenario seed-mean ranges/SD and P/R/F1 changes versus A.
- `confusions.csv`: all 8,100 cells across candidate, seed and pooled/eight-scenario scopes. `paired_changes.csv`: corrections and regressions for each phase, seed and scope.
- `reconstruction.json`, `raw_validation.json`, `validation.json`, `tests.log`: verification evidence. `historical_hashes.json` covers 936 pre-existing source and result files.
- `final_fit_model_scores.npz`: final-fit reproducibility scores on development targets, **not test results**.

## Use the delivered artifact

The current repository `.venv` matches the package's numerical dependencies. From a clean environment use Python 3.12.16 and install `models/final_mlp_v1/requirements-inference.txt`. The full repository's optional UI dependencies are unnecessary for inference. Load only trusted packages: joblib uses pickle, and checksums protect against accidental changes, not a replacement of the entire package.

```bash
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python -m triage.final_mlp \
  --model models/final_mlp_v1 \
  --alerts results/final_mlp_selection/example/alerts.jsonl \
  --targets results/final_mlp_selection/example/targets.jsonl \
  --input-kind complete-context \
  --output /tmp/final-mlp-example.jsonl
```

Choose a new output filename on subsequent invocations; the CLI refuses overwrites. The example includes all retained-export records in one target's complete eleven-second context. Its expected prediction was generated from the full-archive context; feature values and scores agree, while the declared completeness string differs (`complete-export` versus `complete-context`). See `INFERENCE.md` for the complete schema and API.

For a portable copy, extract `final_mlp_v1.tar.gz`, enter `final_mlp_v1/`, set `PYTHONPATH=src`, and invoke the same module with `--model . --alerts example/alerts.jsonl --targets example/targets.jsonl`. Use your pinned Python environment rather than the repository-specific `.venv` path.

## Reconstruct held-out evidence without training

```bash
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python scripts/select_final_mlp.py --out /tmp/final-mlp-comparison
```

This checks the original source/input/delivery hashes, every prediction identity, all existing scenario folds and all saved confusion matrices. It recomputes the three reported macro-F1 means using unrounded per-seed metrics. It does not fit models or alter the historical experiments. Local historical `results/` artifacts and `data/processed/windows_1s.jsonl` are required.

## Refit only the frozen final model in a fresh directory

```bash
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python scripts/train_final_mlp.py --out /tmp/final-mlp-refit
```

The frozen configuration requires Python 3.12.16 and exact recorded packages. There are exactly 150 `partial_fit` epochs, training-only balanced sample weights, a full-development vocabulary and `log1p`/StandardScaler fit. The exporter refuses an existing destination or changed training inputs. It saves only one seed-0 classifier; no best-seed choice, ensemble or capacity substitution occurs. No training accuracy is offered as new evaluation evidence.

Required local inputs are listed with SHA256 in the artifact manifest: cached compatible current/history counts, targeted features and detector dictionaries; the original window/label files; and `data/raw/ait_ads_original_exports.tar.gz`. The raw archive is needed for provenance and full verification. These dataset inputs are not bundled into the portable inference archive.

## Validate a reproduction

```bash
mkdir -p /tmp/final-mlp-check
cp results/final_mlp_selection/historical_hashes.json /tmp/final-mlp-check/historical_hashes.json
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  .venv/bin/python scripts/validate_final_mlp.py \
  --model /tmp/final-mlp-refit --out /tmp/final-mlp-check
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python -m pytest -q tests/test_final_mlp.py tests/test_mlp_targeted_behavior.py
```

The validator streams all 2,655,821 archive records, checks exact-raw retention, rebuilds every target's current/history counts and detector dictionaries plus all twelve targeted columns, and compares them to the historical arrays. It independently rebuilds full-data vocabulary document frequencies and scaler values, verifies class order, compares all 8,020 batch/individual predictions and scores, and checks preservation hashes. The focused integration tests load the delivered `models/final_mlp_v1`; the validator checks the supplied `--model` path. To repeat validation after an unrelated documentation change, `--reuse-raw` accepts only an extraction cache whose archive, source-code and cache hashes still agree.

Historical training used NumPy 2.5.4 and Python 3.12.15; the available final runtime uses NumPy 2.5.3/Python 3.12.16. This difference is explicit in the configuration and manifest. Saved held-out predictions were reused and verified, not retrained under a different runtime. Final refits are pinned to the delivered runtime; cross-platform BLAS differences can still affect floating-point training trajectories.

The full package has no calibration or abstention policy and no independent scenario evaluation. See the selection report for strong, sparse and weak phases and the missing execution/network/timing evidence.

## Package a verified reproduction

After validation and recording the test summary, the packaging helper includes the model, portable source, documentation, example and complete comparison tables. It refuses to overwrite an existing archive.

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/package_final_mlp.py \
  --model models/final_mlp_v1 --results results/final_mlp_selection \
  --archive /tmp/final_mlp_v1.tar.gz
```

`package.json` records the archive, model and manifest hashes. Packaging adds documentation and checksums without fitting or changing estimator weights. Retain `test_summary.json` with its caveats: the 19 focused tests pass; the full repository suite has 265 passed, 3 skipped and one legacy frozen-environment failure. That older manifest requires Python 3.12.15 whereas this environment has 3.12.16. Its source and manifest are preserved, and its version check was not bypassed or rewritten.
