# Reproduction and artifact map

Run from `/home/ugrads/majors/ybernie/capston`. The historical environment is `/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python`; package versions are frozen in `config.json` and copied to `requirements.lock.txt`. No dependency upgrade is required. This experiment does not modify historical artifacts, original labels or original windows.

For a fresh reproduction use a new output directory. Copy the predeclared feature definitions and fetch the explanatory source snapshots as data; generate everything else from the unchanged archive and historical baseline artifacts:

```bash
export MLP_PY=/home/ugrads/majors/ybernie/.venvs/ait-model-only/bin/python
export MLP_OUT=results/mlp_targeted_behavior_reproduction
mkdir -p "$MLP_OUT"
cp results/mlp_targeted_behavior_experiment/FEATURE_DEFINITIONS.md "$MLP_OUT/"
.venv/bin/python - "$MLP_OUT" <<'PYTHON'
import hashlib
import json
from pathlib import Path
import sys
from urllib.request import urlopen

source_dir = Path(sys.argv[1]) / "sources"
source_dir.mkdir(exist_ok=True)
manifest = Path("results/mlp_targeted_behavior_experiment/source_manifest.json")
kyoushi = "13fdbac51c63e40718588f469b7844a712ce2eaf"
intervals = "efbb4cbcc0a69cc955216d77a56ad811a80f8550"
for path, entry in json.loads(manifest.read_text())["files"].items():
    url = entry["reference_url"].replace("https://github.com/", "https://raw.githubusercontent.com/")
    url = url.replace("/blob/", "/").replace("alert-data-set/main/", f"alert-data-set/{intervals}/")
    url = url.replace("/trees/main?", f"/trees/{kyoushi}?")
    with urlopen(url, timeout=30) as response:
        data = response.read()
    if Path(path).name == "kyoushi_tree.json":
        # GitHub also serves compact JSON. Restore the recorded formatting.
        data = (json.dumps(json.loads(data), indent=2) + "\n").encode()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError(f"Source checksum mismatch for {path}")
    (source_dir / Path(path).name).write_bytes(data)
PYTHON
```

Continue only once every source checksum passes.

```bash
PYTHONPATH=src "$MLP_PY" scripts/audit_mlp_targeted_behavior.py --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" scripts/report_mlp_targeted_evidence.py --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" scripts/review_mlp_targeted_history.py --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" -m pytest tests/test_mlp_targeted_behavior.py tests/test_mlp_behavior_experiment.py tests/test_temporal_context.py -q
PYTHONPATH=src "$MLP_PY" scripts/run_mlp_targeted_behavior.py freeze --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" scripts/run_mlp_targeted_behavior.py run --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" scripts/validate_mlp_targeted_behavior.py --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" scripts/report_mlp_targeted_behavior.py --out "$MLP_OUT"
PYTHONPATH=src "$MLP_PY" scripts/validate_mlp_targeted_delivery.py --out "$MLP_OUT"
```

`freeze` refuses an existing configuration. `run` verifies source/input/package hashes and resumes only fits with the same configuration hash. All 72 fits are fresh, including the 24 baseline fits, whose held-out predictions and complete loss curves must match history exactly. One computation thread per fit, sequential fits, no early stopping. Exact wall-clock times can differ. No attack script, decoded request, URL or shell payload is executed.

The delivered run was interrupted after 55 completed fits and resumed on November 17, 2026. Those 55 fits were retained after configuration-hash checks; the remaining 17 used the same frozen code, inputs and package versions. This is a continuation of one experiment, not a selection among restarts.

Input dependencies are `data/raw/ait_ads_original_exports.tar.gz`, `data/raw/ait_ads/labels.csv`, `data/processed/windows_1s.jsonl`, and the preserved `results/mlp_behavior_history10_experiment/` configuration, features, detector counts, fold matrices and baseline training records. The older large `context_evidence.jsonl.gz` is not required: the new audit reconstructs from the original archive. All 79 intervals are checked against the downloaded author interval definitions without executing external code.

The original source snapshots were obtained from the public URLs in `source_manifest.json` on November 16, 2026. Attack implementation files are pinned to the recorded Git commit. The upstream `attacktimes.py` snapshot is identified by its saved SHA-256. These are explanatory sources rather than a verified per-run deployment revision.

## Inspectable evidence and protocol

- `EVIDENCE_AUDIT.md`: phase meaning, supporting evidence, unavailable observations, timing and host interpretation.
- `FEATURE_DEFINITIONS.md`, `config.json`: frozen twelve-column candidate and A/B/C protocol, capacity arithmetic, exclusions, preprocessing, versions and input/code hashes.
- `phase_intervals.csv`, `action_host_evidence.csv`: unchanged difficult-phase timing and every recognized request's client/reporting/callback evidence. Identity values occur only in audit artifacts, never predictive columns.
- `extraction_coverage.csv`, `phase_coverage.csv`, `scan_context_coverage.csv`: source/scenario extraction denominators, phase support, and scan-context endpoint coverage. Phase labels are used only for auditing.
- `relevant_evidence.jsonl.gz`, `all_command_evidence.jsonl.gz`, `audit_examples.jsonl.gz`, `representative_evidence.json`: original JSON, archive member, one-based object position, raw hash and parsed evidence. These are sparse evidence extracts; the complete originals remain in the source archive.
- `second_features.json`, `features.npz`, `target_detector_counts.jsonl.gz`: current/history feature construction and exact target alignment. NumPy files use `allow_pickle=False`.
- `audit.json`: full count reconstruction, original archive hash, baseline history and token checks, unknown and cross-phase history coverage.
- `historical_review.json`: independent reconstruction of all 120,300 historical predictions and the 120 historical training records, including the reported baseline/authentication/combined results.

## Predictions and diagnostics

- `folds/*_features.npz`: all-target matrices in each fold's training-fitted vocabulary; coordinate meanings differ across folds.
- `fold_preprocessing.json`: exact train/test indices, train-only document frequencies and selected vocabulary.
- `folds/<condition>_s<seed>_<scenario>.json.gz`: all held-out and final training predictions, scaler, training weights, full 150-epoch loss curve, dimensions, hidden widths and parameter count. No trained model object is retained; these files support metric reconstruction and the runner reproduces fitting.
- `predictions.jsonl.gz`: 72,180 out-of-fold predictions, each with condition, seed, target identity, unchanged label and predicted phase.
- `metrics.json`, `per_seed.csv`, `per_phase.csv`, `per_scenario.csv`, `confusion_*.csv`: pooled and scenario metric reconstruction.
- `phase_means.csv`, `scenario_means.csv`, `macro_contributions.csv`, `dimensions.csv`: seed aggregation, small-phase contributions and exact fit dimensions.
- `training_diagnostics.csv`, `training_loss_curves.csv`, `training_loss_curves.png`: matched training and held-out diagnostic rows and every epoch. Training metrics are unweighted resubstitution; optimization loss is weighted and regularized.
- `paired_targets.csv`, `paired_summary.csv`: all 48,120 candidate/baseline pairings and corrections/new errors by phase and scenario.
- `conflicts.json`, `conflict_counts.csv`: exact-vector conflicts within each fold encoding, including phase and scenario breakdowns. This is secondary to held-out performance.
- `CASE_NOTES.md`, `cases.json`, `case_evidence.jsonl.gz`: predeclared deterministic examples and complete observed current/history source records.
- `case_strata.csv`, `evidence_strata.csv`: example-selection supports, including empty strata, and all-seed paired outcomes split by presence of added evidence.
- `RAW_RECORD_REVIEW.md`, `MANUAL_CASE_REVIEW.md`: human-readable interpretation of the delivered run's original records; these review notes are authored after inspection, not generated by the fitting script.
- `FINDINGS.md`: comparison and limits. `CONCLUSION.md` provides the concise interpretation after validation.

## Checks and scope

`tests.log` covers adversarial command parsing, missing/zero CPU values, malformed payloads, entity renaming, strict boundaries, scenario isolation, unknown-label history, train-only vocabulary behavior, arithmetic capacity and the existing historical temporal tests. `validation.json` independently reconstructs all training and held-out metrics, every paired outcome, train-only scalers/vocabularies/weights, and all candidate cells from source evidence. `delivery_validation.json` verifies raw archive locators and delivered summary/case artifacts. `historical_hashes.json` and final validation certify that all prior experiment files remain unchanged. `artifact_hashes.json` hashes deliverables and implementation files; mutable execution logs and the manifest itself are excluded.

The initial `request_screen.jsonl.gz` is a discovery aid from a narrow AMiner screen, superseded by the full retained-data audit. It is not a predictive input. CPU records report a 45-second sampling period; only records observed within the current/history windows are retrieved. This protocol does not imply instantaneous measurement or verified online arrival.

These scenarios were repeatedly examined before this study. Reproducing them does not create an untouched test set. New scenarios, frozen choices, comparable telemetry and independently checked attack evidence remain required for future validation.
