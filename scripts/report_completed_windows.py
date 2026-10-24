"""Render the two controlled comparisons from validated machine-readable results."""
import argparse
from collections import Counter
import json
from pathlib import Path

from triage.model_comparison import sha256


def table(headers, rows):
    return "\n".join(["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"] +
                     ["| " + " | ".join(map(str, row)) + " |" for row in rows])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--metrics", type=Path, default=Path("results/completed_window_comparison.json"))
    p.add_argument("--validation", type=Path, default=Path("results/completed_window_validation.json"))
    p.add_argument("--output", type=Path, default=Path("results/CONTROLLED_EXPERIMENTS.md"))
    args = p.parse_args()
    r, validation = json.loads(args.metrics.read_text()), json.loads(args.validation.read_text())
    assert validation["validation_passed"] and validation["metrics_sha256"] == sha256(args.metrics)
    b = json.loads(Path("results/model_comparison.json").read_text())
    a = r["experiment_a"]
    text = ["""# Controlled window and model experiments

Completed October 24, 2026. These are **development comparisons on eight previously used AIT-ADS scenarios**, not evaluation on untouched data. Labels are attack-time phase proxies; neither experiment estimates attack probability, verified maliciousness, benign false-positive rates, or analyst benefit.

## Experimental structure and preservation

The initial working tree was clean at `5d96cbba05e5686084631d02845b98ad8a4b4db5`. Existing code, predictions and result files were inspected. Historical incident scoring, model comparisons, richer-feature experiments and trailing-history results remain unchanged. The new case/scoring adapter is separate from all ML code and inputs.

- **A asks whether the completed observation interval changes classification.** Run one fixed Logistic Regression on disjoint 1/10/30/60-second intervals. Counts, labels, preprocessing procedure, class weighting, seed, folds and metric definitions are fixed. Duration alone changes the observation unit and eligible population.
- **B asks whether the model changes classification on identical data.** Fix one second and the original 21 counts, independently of A's results. Reuse the completed three-model experiment after checking its input/prediction hashes, every pooled/fold metric and full prediction coverage. It directly answers B; repeating those fits solely to get a new date would not add evidence. Its original timings remain labeled historical.
- The previous [temporal experiment](TEMPORAL_CONTEXT_COMPARISON.md) predicts a **one-second target using the preceding 10/30/60 seconds plus current counts**. It neither collects a 30-second target nor waits 30 seconds for that target to close. Preserve its results and conditional recommendations as evidence about a different representation. They do not establish that 30-second disjoint windows are better.

The configuration and input hashes were saved in [completed_window_protocol.json](../configs/completed_window_protocol.json) before A ran. B's one-second choice was already declared there. No model was retuned after the new results.

## Shared methodology

Use the complete retained-alert table: 2,655,236 alerts, 158,025 observed nonempty seconds, eight paired-source scenarios. Summing the existing 21 integer counts exactly recovers wider count features because every target boundary is an integer second. Include **all** one-second rows, even previously unlabeled ones, during feature construction. Recompute each target's label from the original intervals, never from a majority of its constituent labels. The builder verifies every original label against `labels.csv` before proceeding.

Features are alert count; counts by source (Wazuh/AMiner/other); severity (unknown/low/medium/high/critical); and the same 12 fixed event families. Counts are not converted to rates. No identities, absolute time, messages, incident score, phase boundaries, or labels enter the model. Wazuh includes the bundled Suricata records.

Every fold holds out one entire scenario and both sources. LR uses `log1p` then a scaler fitted only on its training scenarios, `C=1`, `lbfgs`, `max_iter=5000`, balanced class weights and seed 0. Training weights are `n/(k*class_count)`; the held-out labels do not affect them. The fitted procedure is the existing `fit_fold` implementation, unchanged. Folds and models run sequentially with one compute thread. No seed search, tuning or early stopping is performed.

Primary macro F1 preserves the historical convention: mean unrounded F1 over classes with positive true support, reported to six decimals. Unsupported class P/R/F1 is null, not a measured zero. All confusion matrices retain the original ten-class order. Pooled metrics use all held-out predictions; mean scenario F1 weights each scenario equally and may average different supported-class sets. Nearby windows are dependent; these are eight reused scenarios, not thousands of independent replications. No significance or seed robustness claim is made.

## A: completed-window policy

Windows are UTC epoch-aligned `[k*d, (k+1)*d)`. Make one prediction at the right boundary for each nonempty, completely observed interval. The offline supervised evaluation scores only wholly labeled intervals; production could not know those labels or exclude boundaries using them. Reported fit/prediction timing therefore covers the labeled evaluation subset, not every operational prediction.

The conservative observed envelope per scenario is `[first observed second, last observed second + 1)`. Exclude any bin crossing that envelope's edges. Complete empty bins within it are counted but yield no prediction or supervised example. Missing seconds contribute zero retained alerts under the complete-export assumption; this does **not** prove sensor uptime, absence of activity, or benignness. No time outside this envelope is counted as observed coverage.

A nonempty complete bin is labeled only if its **entire duration** lies inside a single known interval. Bins crossing a phase boundary, straddling a label gap, or partly overlapping a label are excluded. Entirely unmatched bins remain unknown and are excluded. No majority labeling, splitting, or dropping only the inconvenient alerts within a bin is allowed.

### Main window comparison
"""]
    rows, populations, timings = [], [], []
    for d, e in a.items():
        scenarios = list(r["feature_audit"]["durations"][d]["scenarios"].values())
        reasons, alerts = Counter(), Counter()
        for s in scenarios:
            reasons.update(s["nonempty_by_eligibility"]); alerts.update(s["alerts_by_eligibility"])
        supported = sum(v["support"] > 0 for v in e["pooled"]["per_class"].values())
        coverage = reasons["labeled"] / sum(s["nonempty_complete_bins"] for s in scenarios)
        rows.append([d, e["pooled"]["n"], supported, f"{e['pooled']['macro_f1_present_classes']:.6f}",
                     f"{e['mean_scenario_macro_f1']:.6f}", f"{e['pooled']['accuracy']:.4f}",
                     f"{coverage:.2%}", f"{e['training_seconds']:.3f}", f"{e['prediction_seconds']:.4f}"])
        populations.append([d, sum(s["nonempty_bins"] for s in scenarios), sum(s["empty_complete_bins"] for s in scenarios),
                            reasons["partial_observation_edge"], reasons["outside_labels"], reasons["boundary_or_partial_label"],
                            reasons["labeled"], alerts["labeled"], f"{alerts['labeled']/2655236:.2%}"])
        timings.append([d, f"{r['feature_audit']['durations'][d]['construction_seconds']:.3f}",
                        f"{r['feature_audit']['durations'][d]['construction_and_serialization_seconds']:.3f}",
                        f"{sum(s['labeled_alert_wait_seconds_sum'] for s in scenarios)/alerts['labeled']:.3f}",
                        f"{e['prediction_seconds']/e['pooled']['n']*1e6:.2f}"])
    text.append(table(["Window (s)", "Scored windows", "Supported phases", "Pooled macro F1", "Mean scenario F1", "Accuracy",
                       "Labeled / complete nonempty", "Fit total (s)", "Predict total (s)"], rows))
    text.append("""
One second retains the highest pooled macro F1 and best short-phase coverage. Ten seconds is close in pooled F1 and increases mean scenario F1, but changes the class mix and eliminates service_stop. Thirty and sixty seconds lower pooled F1 while losing most short-phase examples. This is evidence against replacing the one-second reference with larger disjoint windows under this protocol, **not** a causal estimate of model quality on identical evidence.

### Population, exclusions and coverage

Counts below partition the nonempty population into partial edges, outside labels, boundary overlap and scored windows. Empty bins are additional complete bins. The labeled-alert percentage uses all 2,655,236 retained alerts as denominator.
""")
    text.append(table(["Seconds", "All nonempty", "Empty (excluded)", "Partial edges", "Outside labels", "Boundary overlap",
                       "Scored", "Alerts in scored windows", "Alert coverage"], populations))
    text.append("""
For example, dirb contributes 4,973/8,020 one-second examples (62.0%) but only 79/663 sixty-second examples (11.9%). Its dense bursts are compressed much more than sparse phases. Alert coverage falls from about 66.45% to 61.18%, while the scored window count falls sharply. Accuracy therefore changes with the evaluation population as well as predictions. Per-scenario denominators, observed seconds and all exclusion/alert counts are saved in `feature_audit.durations[d].scenarios`.

The primary macro denominator shrinks from 10 phases to 9, 9 and 6. As a **coverage-sensitive descriptive supplement only**, assigning F1=0 to absent phases and dividing by the original ten gives:
""")
    text.append(table(["Seconds", "Fixed ten-class macro (absent=0)"],
                      [[d, f"{v['fixed_ten_class_macro_f1_absent_zero']:.6f}"] for d, v in validation["durations"].items()]))
    text.append("This supplement is not a measured performance estimate for absent phases and does not make the populations identical.")
    text.append("\n### Pooled per-phase precision / recall / F1 and support\n\nEach cell is `precision / recall / F1 (support)`; `— (0)` means not evaluable.")
    class_rows = []
    for label in b["classes"]:
        cells = []
        for e in a.values():
            v = e["pooled"]["per_class"][label]
            cells.append(f"{v['precision']:.3f} / {v['recall']:.3f} / {v['f1']:.3f} ({v['support']})" if v["support"] else "— (0)")
        class_rows.append([label, *cells])
    text.append(table(["Phase proxy", "1s", "10s", "30s", "60s"], class_rows))
    text.append("""
Cracking remains weak: recall is 0.0052, 0.0050, 0.0253 and 0.0874 as support changes from 959 to 183. Ten-second reverse_shell recall rises to 0.50 on just 12 examples, while webshell recall falls from 0.433 to 0.071 on 30 versus 14 examples. Neither is a matched-population result. At sixty seconds, reverse_shell, privilege_escalation, service_stop and wpscan have no eligible examples; the single webshell window is missed. Service_scans recall is zero for all eleven eligible windows.

Some larger-window training folds cannot learn a supported test class at all. At 30 seconds, Wardbeck's privilege_escalation exists only in its held-out fold. At 60 seconds, all service_scans examples are in Harrison and the lone webshell is in Santos. These test-only classes remain in the confusion matrices and count as errors. The run never silently removes their folds or treats these cases as benign.

### Per-scenario results

Each cell is `macro F1 (scored windows)`; supported-class sets vary with duration and scenario.
""")
    text.append(table(["Held-out scenario", "1s", "10s", "30s", "60s"],
        [[fold["held_out_scenario"], *[f"{e['folds'][i]['metrics']['macro_f1_present_classes']:.6f} ({e['folds'][i]['test_windows']})"
                                      for e in a.values()]] for i, fold in enumerate(a["1"]["folds"])]))
    # Derive directional statements instead of maintaining manual scenario lists.
    for d in ("10", "30", "60"):
        gains = [f["held_out_scenario"] for f, baseline in zip(a[d]["folds"], a["1"]["folds"], strict=True)
                 if f["metrics"]["macro_f1_present_classes"] > baseline["metrics"]["macro_f1_present_classes"]]
        losses = [f["held_out_scenario"] for f in a[d]["folds"] if f["held_out_scenario"] not in gains]
        text.append(f"{d}s: higher scenario macro F1 in {len(gains)}/8 ({', '.join(gains)}); lower or tied in {', '.join(losses)}. These compare different eligible windows.")
    text.append("\n### Processing cost and waiting delay\n")
    text.append(table(["Seconds", "Aggregate (s)", "Aggregate + write/hash (s)", "Observed alert-weighted wait (s)",
                       "Batch predict µs/scored window"], timings))
    text.append(f"""
Shared input loading and validation took {r['feature_audit']['load_validate_seconds']:.3f}s; total feature build took {r['feature_audit']['total_seconds']:.3f}s. This builds from cached one-second counts, not from raw JSON ingestion. Fit totals sum eight training folds, including construction, training-only preprocessing and balancing. Prediction totals include test-row extraction, transformation and batch prediction. Neither includes scoring, input loading or serialization. These single wall-clock runs on a shared host are observations, not controlled throughput or streaming-latency benchmarks; historical B timings came from a different run.

A window of d seconds waits d seconds from its left boundary before predicting. An alert at t waits `(window end - t)`, up to d seconds; it is **not** zero added latency as in an already-available trailing-history design. The observed waiting means above weight every alert in scored windows using the existing second-resolution timestamps (one-second windows therefore show 1s). Actual subsecond arrival times, ingestion lag and scheduling overhead were not measured. Batch µs/window is not an online response-time estimate. Larger windows save training work mainly by creating fewer examples, while adding observation delay and discarding short-phase coverage.

## B: fixed one-second window, different models

Reuse [model_comparison.json](model_comparison.json), measured October 15, 2026, after fresh independent validation on October 24. All candidates use the same 8,020 examples, 21 counts, ten proxy classes and eight scenario folds. No result from A selected this representation. The historical unweighted count rule remains in its original report but is not an extra model family in this main comparison.

LR: `log1p` plus training-only StandardScaler, C=1, lbfgs, max_iter=5000. RF: raw counts, 200 trees, max_depth=12, min_samples_leaf=2, max_features=sqrt, n_jobs=1. Histogram boosting: raw counts, 100 iterations, 15 maximum leaves, learning_rate=0.1, min_samples_leaf=20, L2=1, early_stopping=False. Each uses training-derived balanced class weights (sample weights for boosting), seed 0, one fixed configuration and zero tuning candidates. Scaling is appropriate to the model but never fitted on held-out data.
""")
    names = ("logistic_regression", "random_forest", "hist_gradient_boosting")
    text.append(table(["Model", "Pooled macro F1", "Δ versus LR", "Mean scenario F1", "Accuracy", "Fit (s)", "Predict (s)"],
        [[name, f"{b['models'][name]['pooled']['macro_f1_present_classes']:.6f}",
          f"{b['models'][name]['delta_pooled_macro_f1_vs_logistic']:+.6f}",
          f"{b['models'][name]['mean_scenario_macro_f1']:.6f}", f"{b['models'][name]['pooled']['accuracy']:.4f}",
          f"{b['models'][name]['training_seconds']:.3f}", f"{b['models'][name]['prediction_seconds']:.3f}"] for name in names]))
    text.append("""
RF's pooled F1 gain is only 0.003445 and accuracy falls by 3.09 percentage points. Both trees improve six scenario macro scores but regress on Harrison and Santos. RF improves cracking recall (86/959 correct versus LR's 5/959), yet 81 of those 86 successes are in Harrison. Reverse-shell correct counts are LR 2/20, RF 1/20 and boosting 0/20; RF's slightly higher F1 reflects a precision/recall tradeoff, not more recovered examples. Boosting improves pooled network_scans recall, but 35/43 correct predictions occur in Harrison, and it underperforms LR outside that scenario. These failures prevent a defensible blanket model replacement.

The unchanged [full B report](MODEL_COMPARISON.md#pooled-per-class-precision--recall--f1) provides every per-class precision/recall/F1/support, per-scenario result, pooled confusion matrix and weak-phase inspection. Per-fold matrices and fit/scaler/weight audit records are in its JSON. `experiment_b_reuse_validation` in the new results independently rechecks all 32,080 historical predictions (including the old count-rule control). A's one-second LR also reproduces **every historical LR prediction**, all fold matrices and pooled metrics exactly.

## Recommendation and limits

Retain **one-second Logistic Regression as the completed-window reference**. Ten seconds is an optional development tradeoff only if its waiting delay and loss of short phases are acceptable; the present results do not establish a reason to replace the reference. Keep RF and histogram boosting as fixed experimental comparators. Do not choose by accuracy or tiny pooled-F1 differences alone.

The previous trailing-history candidates remain separate hypotheses about using past context. This study does not invalidate their measured gains or transfer them to wider disjoint targets. The next confirmatory study needs genuinely new paired-source scenarios, a frozen protocol and weak-phase coverage criteria. Verified malicious/benign attribution and analyst incident judgments would be needed for detection-risk calibration or ranking validation. No new scenarios or those judgments are available here; no untouched-test or calibrated-risk result is claimed.

## A: pooled confusion matrices

Rows=true phase proxy, columns=prediction. All four retain the same ten-class order, including zero-support rows. Per-scenario matrices are in `experiment_a[d].folds[].metrics.confusion_matrix` in the machine-readable results.
""")
    for d, e in a.items():
        text.append(f"\n### {d}-second completed windows\n")
        text.append(table(["True / predicted", *e["classes"]], [[label, *row] for label, row in zip(e["classes"], e["pooled"]["confusion_matrix"], strict=True)]))
    text.append("""
## Reproduction and validation

Run from the repository root using the pinned environment and available local data. The protocol records exact input hashes; a mismatch stops the run. Existing result/output paths are refused to protect history. For another run, pass new `--output-dir` and `--result` paths, then pass that result to validation/rendering with new output paths.

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \\
  .venv/bin/python scripts/compare_completed_windows.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \\
  .venv/bin/python scripts/validate_completed_windows.py
PYTHONPATH=src .venv/bin/python scripts/report_completed_windows.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \\
  .venv/bin/python -m pytest -q
```

Independent validation reconstructs every one of 358,632 nonempty feature rows using sorted prefix sums and timestamp searches, checks all labels/exclusions, empty-bin counts, source-alert totals, observed-second coverage and waiting-time sums, and reconciles all 12,115 A predictions with sklearn. It recomputes every pooled/fold class metric and matrix and checks training-only scaler/weight statistics. New boundary tests explicitly perturb future observations and prior labels; neither can alter a closed window's features. All 208 tests passed, including the 15 new window/case tests.

Artifacts: [frozen protocol](../configs/completed_window_protocol.json), [results/configuration/timings](completed_window_comparison.json), [independent checks](completed_window_validation.json), and generated feature/prediction JSONL under `outputs/completed_windows/` (Git-ignored). The JSON records environment versions, source-code hashes and input/output hashes. The scoring deliverable is [REFERENCE_INCIDENT_METHODS.md](REFERENCE_INCIDENT_METHODS.md), with its own implementation, exports and checks.

Raw datasets and generated outputs are intentionally Git-ignored. If the one-second table or historical model predictions are absent in a fresh checkout, use the existing rebuilding commands in [MODEL_COMPARISON.md](MODEL_COMPARISON.md#exact-reproduction-commands) and [TEMPORAL_CONTEXT_COMPARISON.md](TEMPORAL_CONTEXT_COMPARISON.md#exact-reproduction-commands). Regenerate model metrics under a new output path while restoring `outputs/model_comparison/predictions.jsonl`; do not replace `results/model_comparison.json`. Original raw inputs are required; no synthetic data is substituted for these results.
""")
    args.output.write_text("\n\n".join(text) + "\n")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
