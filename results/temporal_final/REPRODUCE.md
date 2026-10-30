# Reproduction and restoration

Run from `/home/ugrads/majors/ybernie/capston`. The starting commit was `a624fffa155b63a26c5c132213e781dfbfa1f8d4`; the working tree was clean before this task. Existing tracked artifacts and source are preserved byte-for-byte. No model is deployed and incident-card scoring is unchanged.

## Restore inputs only when needed

The original sixteen raw JSON/JSONL exports are preserved losslessly in `data/raw/ait_ads_original_exports.tar.gz`. This is a locally created preservation archive, not an upstream download. `cleanup_manifest.json` records every member size/SHA-256 and the archive hash. Every member was decompressed and hashed against its original before removal. Labels remain at `data/raw/ait_ads/labels.csv`.

```bash
tar -xzf data/raw/ait_ads_original_exports.tar.gz -C .
```

Restore the duplicate files only for historical scripts that require their old paths:

```bash
gzip -dc results/model_only/predictions.jsonl.gz > outputs/model_only/predictions.jsonl
cp data/processed/windows_1s.jsonl outputs/model_only/windows_1s_rebuilt.jsonl
```

The final temporal analysis reads the old compressed predictions directly. No feature-table copy is required. The archive is ignored raw data, so it must be retained with the local research data or transferred explicitly; it is not included in Git. Keep it alongside this manifest. Restoring all raw files requires approximately 2.86 GB of temporary free space; inspect the exact member total in the manifest.

## Environments and strict historical checks

Use `/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python` for the final comparison. `requirements.lock.txt` and `protocol.json` record exact packages, Python, platform, model configurations, seeds and code/input hashes. This is the identical completed model-only study environment. No packages were installed or upgraded for this task.

The original `.venv` remains available for strict historical validation, and `outputs/plotting-venv` retains its separate historical plotting dependencies. The historical frozen manifest passes in `.venv` and intentionally rejects the newer study environment. Those expectations have not been weakened. Restore raw files before rerunning the historical full-source check:

```bash
PYTHONPATH=src .venv/bin/python -c 'import json; from pathlib import Path; from triage.frozen_spec import verify_manifest; verify_manifest(json.loads(Path("results/frozen_candidates_v1.json").read_text()), Path.cwd())'
PYTHONPATH=src .venv/bin/python -m pytest --ignore=tests/test_model_only.py --ignore=tests/test_model_only_resume.py --ignore=tests/test_temporal_final.py -q
```

## Run/resume contract

The following commands document this completed execution; they do not authorize additional experiments. `freeze` refuses to overwrite its existing protocol. The runner reuses each compatible completed fold, rejects a changed protocol/environment/input/implementation, and saves each new fold and its audit in one atomic compressed file. Partial writes are not treated as completed folds. It never refits the 32 completed H=0 reference folds. The fixed new scope is 72 MLP folds and 24 SVM folds.

```bash
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/compare_temporal_final.py freeze
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/compare_temporal_final.py run
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/validate_temporal_final.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/analyze_temporal_final.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/validate_temporal_analysis.py
/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/plot_temporal_final.py
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python -m pytest tests/test_temporal_final.py tests/test_temporal_context.py tests/test_model_only.py tests/test_model_only_resume.py -q
```

For independently authorized reproduction, select a new output directory in memory, without editing the frozen implementation or copying the repository/data:

```bash
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python -c 'from pathlib import Path; from triage import temporal_final as s; s.OUT=Path("outputs/temporal_final_reproduction"); s.freeze(); s.run()'
```

To validate/analyze that directory, set the same `triage.temporal_final.OUT` before calling the corresponding script's function (add `scripts` to `PYTHONPATH`). This task performs no further fits after the declared comparison.

## Read the artifacts without raw extraction

`predictions.jsonl.gz` is an inspectable JSON object per line, keyed by model, horizon, seed, scenario and epoch second. It contains 16 complete prediction runs, including each model's reused current-only references. `metrics.json` contains pooled and every scenario's confusion matrices, per-phase P/R/F1/support, train-only scaler/weight audits and timing samples. `folds/` retains 96 compact atomic new-fold records for recovery. No model checkpoint is stored.

```bash
gzip -dc results/temporal_final/predictions.jsonl.gz | head -n 3
```

`per_seed.csv`, `per_phase.csv`, `per_scenario.csv`, `paired.csv`, `timing.csv`, `boundary.csv`, `boundary_phase.csv`, `scenario_exclusion.csv`, `collisions.json` and `examples.json` are the numerical basis for the note and PNGs. All MLP seeds are included; seed-0 confusion figures and examples were specified before fitting. Figures can be regenerated from these tables without raw extraction. Analysis reconstruction only requires the retained one-second window file and labels; full provenance validation and run/resume require restoring the raw exports.

The cleanup commands were `python3 scripts/cleanup_temporal_storage.py initial`, then `archive`, and finally `final` after validation. Initial cleanup removed only a byte-identical prediction duplicate, a byte-identical rebuilt window duplicate, and the disposable pip download cache. Final cleanup removed the verified archived raw exports and disposable Python/test caches. It retained all incident exports, prior experiments, notes, protocols and recovery evidence.

The October 29 session stopped at its usage limit after fitting, analysis and figure review. The October 30 continuation reran both independent validators and verified all sixteen archive members against the still-extracted originals and frozen hashes before finishing cleanup. No training run was restarted. `completion.json` records the completed scope; `artifact_hashes.json` records sizes and SHA-256 identities for the deliverables and supporting scripts.

Final packaging (after successful validation and archive verification):

```bash
python3 scripts/cleanup_temporal_storage.py final
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/finalize_temporal_final.py
```

## Interpretation and timing scope

Targets remain completed `[t,t+1)` seconds, predicted at `t+1`. Historical sums use all observed windows in `[t-H,t)`, including unknown windows. No supervised example is invented for missing or unlabeled seconds. The verified file identity and prior raw/canonical reconciliation establish compatibility with the documented complete-export contract, not proof of uninterrupted detector collection.

The MLP uses the same 150 fixed `partial_fit` epochs, three seeds, balancing and training-only log1p/scaler procedure. SVM uses its same deterministic configuration; `gamma='scale'` is recomputed by the unchanged fitting procedure on the new 42-column training input. This is a fixed preprocessing/hyperparameter policy, not a frozen numerical kernel bandwidth.

Training times sum eight folds per seed. Batch inference covers held-out feature extraction, transform and prediction. Single-window timing uses prebuilt arrays and preloaded estimators, with one warmup and 32 evenly spaced held-out rows × 3 repetitions. It excludes collection wait, raw parsing, history construction, I/O, loading and incident scoring. Feature-build timing is separately recorded in the input audit. H=0 timings are reused historical measurements; host load and dates differ. No end-to-end operational latency guarantee is inferred.
