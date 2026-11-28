# Final MLP inference package

The model is **B / targeted**, version `final-mlp-v1`, hidden layers `(64,32)`, seed `0`, 160 ordered inputs and ten classes. The estimator, fitted StandardScaler and fitted detector vocabulary are in `model.joblib`; JSON sidecars and `manifest.json` record order, configuration, provenance, training scope, versions and limitations. This is a single full-development fit, not an ensemble. Held-out results belong to the separate selection report.

## Input

Alerts are UTF-8 JSONL (or `.jsonl.gz`), one retained-alert envelope per line:

```json
{"scenario":"example","source":"wazuh","raw":{"timestamp":"2022-01-01T00:00:10Z","rule":{"id":"1001","level":5}},"member":"export.jsonl","object_position":1}
```

Required fields are `scenario` (nonempty string), `source` (`wazuh`, `aminer` or `other`), and `raw` (the original sensor object). Existing retained-evidence envelopes with these fields are supported; `canonical`, `second`, `label`, and ground-truth fields outside `raw` do not override extraction. Keep the original raw object intact for exact-raw deduplication. Optional `member`/`object_position` values locate the source record; the CLI supplies the input path/line when absent. SHA256 raw-record references are always returned.

Wazuh timestamps follow the established priority `@timestamp`, `timestamp`, `data.timestamp`, `event.created`. AMiner follows `LogData.Timestamps`, `LogData.DetectionTimestamp`, `timestamp`, `@timestamp`; when timestamps are lists the historical normalizer uses the first. UTC normalization truncates to the recorded whole second; naive timestamps retain the historical UTC assumption. Use explicit offsets. Missing/unparseable timestamps fail explicitly. Missing detector/request/CPU fields are valid. Malformed object/list field types are rejected rather than silently interpreted as absent.

Targets are another JSONL file:

```json
{"scenario":"example","second":1640995210}
```

`second` is an integer Unix epoch. Targets must be unique and current seconds must contain at least one retained alert. Empty-current targets were not evaluated and are rejected. No label is required or used.

Declare `--input-kind complete-export` for a complete scenario export, or `complete-context` for complete observations in the union of all requested `[t-10,t+1)` intervals. Include all sources and unknown-label seconds. A single target row without its preceding history is **not** a complete context. `fixture` is for explicitly synthetic tests. Incomplete/truncated exports are unsupported. Completeness is a caller assertion; the API cannot infer collection gaps or sensor uptime from absent records.

## Protocol and feature interpretation

- Current target: `[t,t+1)`, preceding history: `[t-10,t)`, prediction time: `t+1`.
- Exact raw-object duplicates are removed once per scenario. Scenario IDs group records and appear in output; they are not feature values.
- History crosses phase boundaries and includes observed unknown-label seconds. It does not read labels, borrow another scenario's data, include future records, interpolate missing CPU samples or reset on a phase change.
- Features reproduce the historical extractor: 21 fixed counts and bounded detector counts in current/history scopes, plus twelve request/CPU columns. Fixed missing/unknown detector slots and semantic availability flags remain in the model. Unseen detector categories map to their source's UNKNOWN slot without vocabulary refitting.
- Preprocessing is `log1p` then the saved StandardScaler, in the exact saved feature order. The estimator returns scores in `class_labels.json` order.
- Command requests indicate **intent**, not execution or successful connection. CPU measurements are nonspecific, sparse observations; known samples report 45-second internal measurement periods. Ten seconds bounds retrieved records, not that measurement duration. Missing flags do not imply inactivity or benign behavior.

## CLI and API

From the extracted portable package, with dependencies installed in a Python 3.12.16 environment:

```bash
python -m pip install -r requirements-inference.txt
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python -m triage.final_mlp --model . \
  --alerts example/alerts.jsonl --targets example/targets.jsonl \
  --input-kind complete-context --output /tmp/mlp-prediction.jsonl
```

The output file must not already exist. The loader checks package, source and artifact hashes, feature width/order and class mapping. Only load trusted joblib artifacts; checksums are not signatures.

```python
from triage.final_mlp import load_model, jsonl_records, predict_records

model = load_model("models/final_mlp_v1")  # use "." inside the portable package
targets = [{"scenario": "example", "second": 1640995210}]
results = predict_records(model, jsonl_records("retained_alerts.jsonl"), targets,
                          input_kind="complete-context")
```

For repeated target batches, build one context with `build_context(records, input_kind="complete-export")`, then call `predict_context(model, context, targets)`. This is a batch retrospective interface; it does not establish online arrival timing or implement a streaming watermark.

Each output includes `scenario`, target/history start/end epochs, `prediction_time`, `predicted_phase`, ten `model_scores`, `model_version`, the configuration SHA256, feature availability and evidence references. Scores are uncalibrated model scores. An argmax is always returned for a valid nonempty target; no confidence threshold, abstention, benign classification or display policy is applied.

Availability lists observed seconds/counts, missing/unseen detector counts, parser observations and all twelve semantic values. References include the first three retained records per observed second plus witnesses for nonzero semantic maxima; the output explains this sampling. All records contribute features even when references are sampled. References identify observations, not a causal explanation of the prediction or proof of malicious activity.

## Limits

Directory enumeration is strongest in development evidence. WPScan is relatively strong but scenario-dependent. Privilege escalation is promising with only 60 targets. DNS exfiltration and service scans are inconsistent; service stop has only eight targets. Webshell, cracking, network scans and reverse shells remain weak. There is no untouched validation, evaluated benign false-positive rate, calibrated score, validated abstention policy or verified online timing. Final-fit training predictions are not new test results. Full per-phase evidence, sacrifices and required future observations are in `SELECTION.md`.
