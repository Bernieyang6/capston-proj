# Validation and evidence audit

Ready within the reviewed exploratory scope. All five predeclared conditions completed all eight LOSO folds and three seeds. The one-second targets and ten-second history were unchanged. This is retrospective development evidence, not independent validation or a deployment assessment.

## Preserved inputs and boundaries

- Raw reconstruction matched all 158,025 original nonempty windows and all 8,020 target detector-count vectors. All sixteen original archive-member hashes matched the historical detector audit.
- The input check rehashed 1,764,454 retained context observations and reconstructed original current/history counts by direct same-scenario second lookups. Current is [t,t+1); history is [t-10,t); prediction is at t+1.
- 76 targets include another phase in history, and 8 include unknown-label history. History never resets at a phase boundary. 1,145 targets contain no retained historical observations; this does not verify inactivity or uptime.
- All 2,327 exact mail triplets were checked against original records. Raw payloads and original baseline counts remain intact. Only explicitly named matching-based quantities collapse replicas.
- 563 preexisting inventoried files remain byte-identical. The prefit definitions, configuration, extraction/training code, features and context records match their frozen hashes.

## Fitting and independent evaluation

The validator reconstructed all eight training-only vocabularies and every condition's matrix, scaler and balanced class weights. It checked scenario membership, exact target identities/labels, 150 epochs per fit, finite nonnegative inputs and parameter counts. Missing observations use explicit counts/seen flags; no imputer is learned. Test-only detector categories cannot enter a training vocabulary.

All 120,300 out-of-fold predictions were checked against saved folds. A separate confusion-matrix implementation reconstructed pooled and per-scenario precision, recall, F1, accuracy and support, plus seed means/sample SD and 96,240 paired target outcomes. Exact conflicting-target counts were separately reconstructed in every fold's coordinate system. Per-scenario macro F1 averages classes with positive true support; predictions into absent classes remain in the full confusion matrix.

The 24,060 behavioral vectors were reconstructed from saved context summaries using the feature implementation; that check establishes reconstruction consistency, not independent parser correctness. Adversarial tests separately cover event matching, missing versus zero ports, no inferred process/connection outcomes, simultaneous observations, identity renaming, same-scenario history and the inclusive t-10 boundary. The selected test suite passed 25 tests; see `tests.log`.

## Review limits and traceability

Full-record arithmetic/hashes were checked, but every raw message was not individually semantically adjudicated. Field coverage and extraction examples support the conservative definitions. Authentication failure-to-success features are constant zero, explicit connection outcomes are unsupported, and process/command evidence is too sparse for a feature group. Interval labels do not establish that each observed event caused or expressed the labeled attack.

`validation.json` and `input_validation.json` retain machine-readable checks. `delivery_validation.json` additionally verifies delivered metric tables, phase contributions, deterministic example selection and every saved example record against the complete context file. `artifact_hashes.json` seals delivered artifacts and source scripts, excluding itself and mutable logs. See [AVAILABILITY.md](AVAILABILITY.md), [FEATURE_DEFINITIONS.md](FEATURE_DEFINITIONS.md), [EXAMPLES.md](EXAMPLES.md) and [REPRODUCE.md](REPRODUCE.md).
