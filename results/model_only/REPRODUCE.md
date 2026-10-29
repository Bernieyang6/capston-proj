# Reproduce the fixed-input model study

Run from the `capston` repository root. Original code and data are required; do not overwrite historical result paths. This study adds separate modules and results; it does not replace `requirements.txt`, `.venv`, frozen manifests, or incident scoring.

## Inputs and authority

Repository inspected at `67f3c236f53be3da3620c7b0d54f7f7f361e7ebb` (October 24 plots); the initial `git status --short` was empty. No applicable repository `AGENTS.md` existed. The October 24 `CONTROLLED_EXPERIMENTS.md` is the latest authoritative experiment narrative: its fixed-one-second model comparison revalidated the October 15 `model_comparison.json` and predictions. That original comparison supplies this stage's input, split and metric contract. Its wider-window experiment and earlier temporal/richer-feature experiments are historical evidence for different questions, not new executions in this study. No unfinished sequence checkout was used.

Required local paths:

- `data/raw/ait_ads/{scenario}_{wazuh,aminer}.json` for eight scenarios, plus `labels.csv`.
- `outputs/ait_ads/{scenario}_incidents.json`: original retained evidence, used by the existing one-second builder.
- `data/processed/windows_1s.jsonl`: original table, SHA-256 `27d576930364c5c14d108c9bfd58c2e7afdb69ca53da678a00af97a169794617`.
- Historical `results/model_comparison.json`, `outputs/model_comparison/predictions.jsonl`, `results/frozen_candidates_v1.json`, `results/rich_evidence_audit.json` and the existing frozen manifest's dependencies for its strict check.

The preparation checks all raw hashes against the frozen inventory and all card hashes against the prior complete raw/canonical multiset audit, then reuses that audit's raw/dedup counts. It rebuilds every window from cards using the existing builder, demands byte equality, rechecks every label from the original intervals, and independently validates historical predictions. It does not rebuild incident cards or enrich features. This distinction avoids falsely claiming a fresh full raw deduplication pass. Selected error-example seconds are independently reconstructed from raw records later.

## Environments

The historical `.venv` remains untouched and passes its frozen manifest. The isolated study environment was created at `/home/ugrads/majors/ybernie/.venvs/ait-model-only`. The study uses Python 3.12.15; exact dependency versions are in [requirements.lock.txt](requirements.lock.txt), with all installed distributions and platform details in [protocol.json](protocol.json). Core library changes include NumPy 2.5.3 → 2.5.4. All references were refitted in this same isolated environment.

The strict historical verifier intentionally rejects the new environment with `Dependency versions differ from the frozen environment`; this is recorded, not bypassed. Historical expectations were not edited. Installing dependencies initially failed due to sandbox DNS restrictions; installation succeeded after the required network approval.

```bash
python3 -m venv /tmp/ait-model-only-reproduction
/tmp/ait-model-only-reproduction/bin/python -m pip install -r results/model_only/requirements.lock.txt

# A fresh directory keeps this completed run intact.
PYTHONPATH=src .venv/bin/python scripts/prepare_model_only.py --output-dir outputs/model_only_reproduction
PYTHONPATH=src /tmp/ait-model-only-reproduction/bin/python scripts/compare_model_only.py freeze --output-dir outputs/model_only_reproduction
PYTHONPATH=src /tmp/ait-model-only-reproduction/bin/python scripts/compare_model_only.py run --output-dir outputs/model_only_reproduction
PYTHONPATH=src /tmp/ait-model-only-reproduction/bin/python scripts/validate_model_only.py --output-dir outputs/model_only_reproduction
PYTHONPATH=src /tmp/ait-model-only-reproduction/bin/python scripts/analyze_model_only.py --output-dir outputs/model_only_reproduction --results-dir results/model_only_reproduction
PYTHONPATH=src /tmp/ait-model-only-reproduction/bin/python scripts/report_model_only.py --output-dir outputs/model_only_reproduction --results-dir results/model_only_reproduction
PYTHONPATH=src /tmp/ait-model-only-reproduction/bin/python -m pytest tests/test_model_only.py tests/test_model_only_resume.py -q
PYTHONPATH=src .venv/bin/python -m pytest --ignore=tests/test_model_only.py --ignore=tests/test_model_only_resume.py -q
```

The preparer writes `input_audit.json`; `freeze` exclusively creates `protocol.json` before any fitting. `run` rejects input/config/code/environment drift and exclusively creates a partial prediction file. Only successful full coverage produces final metrics and predictions. An interrupted run remains explicitly partial. For a fresh reproduction use a new output directory. The separate recovery command below can reuse complete seed checkpoints from an interrupted original run without changing its frozen code or protocol. Exact timings depend on host load. A new reproduction freezes its own environment/platform record rather than silently changing this study's recorded manifest.

## Artifacts

- `outputs/model_only/predictions.jsonl`: every labeled held-out prediction, keyed by model, seed, scenario and epoch second; all 18 runs.
- `results/model_only/predictions.jsonl.gz`: deterministic gzip copy for durable transport; decompress to recover the original prediction hash.
- `metrics.json`: all 144 fitted folds, train/test metrics, class weights, scaler statistics, timing samples, loss curves, warning records and identity hashes.
- `protocol.json`, `input_audit.json`, `validation.json`: prefit design, input reconciliation and independent metric recomputation.
- `per_seed.csv`, `per_phase.csv`, `per_scenario.csv`, `paired_seed0.csv`, `phase_attribution.csv`: inspectable tables with all seeds retained.
- `examples.json`: deterministic corrections/regressions/shared failures, count vectors and raw locators. Source record numbers are 1-based JSON object positions (these exports are JSONL). Hashes use the repository's canonical original-payload fingerprint function.
- `NUMERICAL_APPENDIX.md` and `figures/`: complete tables and figures; `RESEARCH_NOTE.md` supplies interpretation; `LITERATURE.md` gives verified primary sources and official implementations.

One earlier attempt in **this** task was deliberately stopped after discovering CatBoost's prediction API defaults to automatic thread selection. Its prefit protocol, progress and partial predictions remain under `outputs/model_only/aborted_auto_thread_prediction/`, with an explicit reason. Every model was rerun after forcing `thread_count=1` at inference. No model budget, training hyperparameter, seed, feature or target changed. Partial scores are not used in the completed comparison.

The optional local visual report is under `outputs/model_only/report-app/`; its compiled artifact uses the same reviewed result tables. No model was deployed and no external site was published.

## October 29 recovery: no duplicate completed runs

The October 28 chat stopped after 15 complete model/seed runs (120 audited folds), plus predictions from MLP seed 0 on Fox and Harrison. `progress.json` had no training metrics, preprocessing audit or timing samples for those two MLP folds because the original runner checkpoints only after all eight scenarios in a seed. Those two folds were necessarily refitted along with the 22 unfinished folds. Their original 4,019 prediction rows remain in the untouched partial file; final validation checks their agreement with the refit.

```bash
# Only for the existing interrupted original runner, with the identical environment:
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/resume_model_only.py --output-dir outputs/model_only
PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/validate_model_only.py --output-dir outputs/model_only
```

The resume command rejects completed output, input/configuration/environment/code drift, incomplete checkpoint coverage, duplicate identities, wrong targets and inconsistent saved metrics. It writes to a separate prediction file and preserves the original `progress.json` and `predictions.jsonl.partial`. It is a one-time recovery tool, not a replacement training pipeline. If recovery itself is interrupted, its exclusive output must be inspected before another recovery; it never silently overwrites partial output. `recovery.json` records original checkpoint hashes, reused runs, recovery-code hash and the timing caveat. The frozen fitting module and original runner are byte-identical to their prefit hashes. `resume_input_check.json` rechecks original raw/card/input hashes; `resume_tests.log` records the new recovery safeguards.

The final study combines October 28 fits with October 29 MLP fits on the recorded platform and package versions. Interpret timing differences as descriptive local measurements with changing host load. No uninterrupted end-to-end wall time is claimed.

After metrics validation, reuse the analysis and rendering commands above. `scripts/package_model_only.py` copies validated metrics, provenance and deterministic gzip predictions into `results/model_only`, checks all original tracked file bytes, and writes `completion.json` and `artifact_hashes.json`. The handwritten interpretation is `RESEARCH_NOTE.md`. Run packaging last, after final report edits, so the artifact hashes describe the delivered files. Inputs and large temporary files remain ignored under `outputs/`; the portable results are ready for Git without adding raw data or environments.

## Optional interactive report

The portable `report.html` is exported from the same reviewed Data app build; `report_build.json` records its runtime/snapshot build identities. The original local preview is `http://127.0.0.1:4173/` while its server is running. No Site was published. Browser rendering and interaction verification were unavailable on this machine; static figure checks and HTTP readiness are separately recorded.

For the existing local app, populate it with `PYTHONPATH=src /home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python scripts/build_model_only_view.py`. Build using the installed Data plugin's `scripts/data-app.mjs build --project-dir <absolute outputs/model_only/report-app> --separate-data`. Export the verified bundle with `data-app.mjs export-offline --project-dir <same app> --output <same app>/.data-app-offline/exports/report.html`, then copy that completed export to `results/model_only/report.html`. The model study and Markdown/PNG deliverables do not require this optional app runtime. To inspect the portable HTML over HTTP after cloning, serve `results/model_only` with a local static server and open `/report.html`.
