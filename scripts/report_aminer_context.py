"""Render the fixed semantic-context experiment after independent validation."""
import argparse
import json
from pathlib import Path

from triage.aminer_experiment import PAIRS, METRICS, PREDICTIONS, PROTOCOL
from triage.frozen_spec import FOCUS_PHASES
from triage.model_comparison import sha256

NAMES = {"B": "Enriched LR", "D": "Enriched Forest +10s", "F": "Enriched Forest +30s"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-summary", default="This renderer does not run tests; run the suite command below.")
    args = parser.parse_args()
    r = json.loads(Path(METRICS).read_text())
    v = json.loads(Path("results/aminer_context_validation.json").read_text())
    for key, path in (("metrics_sha256", METRICS), ("predictions_sha256", PREDICTIONS), ("protocol_sha256", PROTOCOL),
                      ("checker_sha256", "src/triage/aminer_checks.py"), ("example_audit_sha256", "results/aminer_context_example_audit.json")):
        if not v["passed"] or v[key] != sha256(Path(path)):
            raise ValueError("Validate current artifacts before rendering")
    audit = json.loads(Path("results/aminer_context_mapping_audit.json").read_text())
    trace = {(e["scenario"], e["window_start_epoch"]): e for e in json.loads(Path("results/aminer_context_example_audit.json").read_text())}
    entries, classes = r["configurations"], r["classes"]
    lines = []

    def add(text=""):
        lines.append(text)

    def table(headers, rows):
        add("| " + " | ".join(headers) + " |")
        add("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows:
            add("| " + " | ".join(str(value).replace("|", " / ") for value in row) + " |")
        add()

    def f(value):
        return "—" if value is None else f"{value:.6f}"

    def count(m):
        return f"{m['correct']}/{m.get('n', m.get('support'))}"

    add("# AMiner semantic context: controlled development comparison\n")
    add("Measured October 18, 2026. **One predefined representation, 24 new fits, no reference refits.** The eight scenarios have already guided development; this is not independent final validation.\n")
    add("The hypothesis receives limited, mixed support. All three pooled macro-F1 values rise slightly, but LR's mean scenario F1 falls; Forest +30s loses 74 correct windows. Weak-phase regressions remain substantial. Most correctness changes occur in windows with no current AMiner alerts, so the results do not establish that the new semantic distinctions themselves explain the aggregate changes.\n")
    add("## What changed and what was reused\n")
    add("The [pre-score analysis](AMINER_CONTEXT_ANALYSIS.md) and [protocol](aminer_context_protocol.json) freeze exact descriptor/type/persistence rules mapping to web, DNS, audit and CPU/system contexts. Generic new-event-type observations remain unknown. Names and basenames are mapping inputs only; no component IDs, arbitrary names, paths, entity values, payload text or attack subtypes become feature categories. Missing and conflicting metadata have explicit bins. The mapping is supported by metadata and representative parser fields, not a separately obtained configuration repository; portability remains unverified.\n")
    add("Reused: hash-validated current-window observations, metadata inventory, earlier inspected examples, temporal arrays, all 8,020 labels/identities, eight scenario folds, training-only rich vocabularies, model parameters and B/D/F predictions. The existing strict source/implementation verifier passed; the rich receipt matches the saved metrics, predictions and checker. Earlier raw conservation and AMiner end-of-second availability audits were reused through unchanged input hashes. No raw reconstruction, old report regeneration or baseline fit was performed.\n")
    add(f"New work: map current AMiner observations, inspect {audit['additional_representatives']} previously unrepresented component descriptions using original records ({audit['representatives_reused']} representatives reused), fit three variants across eight folds, independently verify saved results, and reconcile {v['new_example_windows_reconciled_to_raw']} selected outcome windows to original records. Source object locators/fingerprints are in the mapping and example audits; raw extracts and complete predictions remain Git-ignored.\n")
    add("Append class × context counts while retaining every preexisting rich/current/history column. Each current AMiner record contributes exactly once. There is no context history. Recognized combinations use training-window frequency (minimum two, cap 64, lexical tie-break/order). Thirty fixed class × missing/unknown/ambiguous bins plus UNSEEN preserve unresolved states; most are zero in this dataset. Only 11–12 recognized combinations qualify per fold, giving 42–43 appended columns. The full schema inventory is not the learned vocabulary.\n")
    add("LR keeps C=1, balanced weights, lbfgs, max_iter=5000, seed=0, log1p and training-only column scaling; every old rich column's scaler statistics match. Forests keep 200 trees, depth 12, min_samples_leaf=2, balanced weights, seed=0 and n_jobs=1 with raw counts. max_features remains sqrt, but its effective width changes with appended columns, including fixed bins. Added correlated columns can also change LR's effective regularization. No model search or retuning occurred.\n")
    add("## Before and after\n")
    table(["Model", "Correct before → after / 8020", "Accuracy before → after", "Pooled macro F1 before → after", "Mean scenario F1 before → after"], [
        [NAMES[old], f"{entries[old]['pooled']['correct']} → {entries[new]['pooled']['correct']}",
         f"{f(entries[old]['pooled']['accuracy'])} → {f(entries[new]['pooled']['accuracy'])}",
         f"{f(entries[old]['pooled']['macro_f1_present_classes'])} → {f(entries[new]['pooled']['macro_f1_present_classes'])}",
         f"{f(entries[old]['mean_scenario_macro_f1'])} → {f(entries[new]['mean_scenario_macro_f1'])}"] for old, new in PAIRS])
    add("B/D/F are the most recent enriched references, not the original broad-count models. Suffix `_context` denotes the new variant. Macro F1 averages over classes with positive true support; absent true classes have null P/R/F1, while their prediction columns remain. Mean scenario F1 weights eight folds equally. Nearby windows are correlated; point estimates do not imply statistical significance.\n")
    table(["Phase (support)", *[NAMES[old] for old, _ in PAIRS]], [
        [f"{p} ({entries['B']['phase_details'][p]['support']})", *[f"{entries[old]['phase_details'][p]['correct']} → {entries[new]['phase_details'][p]['correct']}" for old, new in PAIRS]] for p in classes])
    add("LR gains 340 dnsteal windows while losing 80 cracking windows and one reverse-shell window. Forest +10s gains 87 cracking windows but loses 22 network scans. Forest +30s loses 94 cracking windows while gaining eight network scans and one reverse shell. Aggregate accuracy or a small pooled-F1 gain does not resolve weak phases.\n")
    table(["Phase", "Configuration", "Correct / true", "Predicted", "Precision", "Recall", "F1"], [
        [p, c, count(e["phase_details"][p]), e["phase_details"][p]["predicted"], *[f(e["phase_details"][p][k]) for k in ("precision", "recall", "f1")]]
        for p in classes for c, e in entries.items()])
    add("Cracking: LR recall falls from 11.16% to 2.82% despite higher precision; Forest +10s recall rises to 16.48%, with wrong cracking assignments increasing 99→145; Forest +30s recall falls to 5.63%. Reverse shell: Forest +30s recognizes one more window (6→7/20) but wrong assignments grow 96→134, reducing precision to 4.96%. Network scans: Forest +10s loses 22/149 correct windows despite fewer incoming errors; Forest +30s gains eight but still makes 248 incorrect scan assignments. Webshell: +10s recognizes one more window but wrong assignments rise 55→84; +30s loses two. Sparse support (20 reverse-shell and 30 webshell windows) makes single-window changes consequential.\n")
    add("## Paired outcomes and scenario breadth\n")
    table(["Variant", "Both correct", "Corrected", "Regressed", "Both wrong"], [[new, *[r["subsets"]["overall"]["pairs"][new]["overall"][k] for k in ("both_correct", "corrected", "regressed", "both_wrong")]] for _, new in PAIRS])
    table(["Variant", "Weak phase", "Both correct", "Corrected", "Regressed", "Both wrong", "Wrong assignments into phase before → after", "Corrected from", "Regressed to"], [
        [new, p, *[m[k] for k in ("both_correct", "corrected", "regressed", "both_wrong")],
         f"{m['old_wrong_assignments_into_phase']} → {m['new_wrong_assignments_into_phase']}", m["corrected_from"], m["regressed_to"]]
        for _, new in PAIRS for p in FOCUS_PHASES for m in [r["subsets"]["overall"]["pairs"][new]["phases"][p]]])
    table(["Scenario", *[c + " correct; macro F1" for c in entries]], [[name.removeprefix("scenario:"), *[f"{count(s['metrics'][c])}; {f(s['metrics'][c]['macro_f1_present_classes'])}" for c in entries]] for name, s in r["subsets"].items() if name.startswith("scenario:")])
    table(["Scenario", "Variant", "Corrected", "Regressed", "Net correct", "Cracking corrected/regressed", "Reverse corrected/regressed", "Scan corrected/regressed", "Webshell corrected/regressed"], [
        [name.removeprefix("scenario:"), new, pair["overall"]["corrected"], pair["overall"]["regressed"], pair["overall"]["corrected"] - pair["overall"]["regressed"],
         *[f"{pair['phases'][p]['corrected']}/{pair['phases'][p]['regressed']}" for p in ("cracking", "reverse_shell", "network_scans", "webshell")]]
        for name, s in r["subsets"].items() if name.startswith("scenario:") for new, pair in s["pairs"].items()])
    add("Scenario macro F1 improves in 5/8 LR folds (two regress, one ties) and 6/8 folds for each forest. Correct-count effects concentrate in Harrison: +247 of LR's net +261; +67 versus Forest +10s's net +61 after losses elsewhere; −68 of Forest +30s's net −74. Forest +10s corrects 97 cracking windows in Harrison but regresses nine there, and all 22 scan regressions occur there. LR's 80 cracking regressions all occur in Harrison. Broad macro-F1 improvement does not imply broad weak-phase recovery.\n")
    add("## Predefined AMiner populations\n")
    table(["Population", "Windows", "Variant", "Correct before → after", "Macro F1 before → after", "Both correct", "Corrected", "Regressed", "Both wrong"], [
        [name, s["n"], new, f"{s['metrics'][old]['correct']} → {s['metrics'][new]['correct']}",
         f"{f(s['metrics'][old]['macro_f1_present_classes'])} → {f(s['metrics'][new]['macro_f1_present_classes'])}",
         *[s["pairs"][new]["overall"][k] for k in ("both_correct", "corrected", "regressed", "both_wrong")]]
        for name, s in r["subsets"].items() if name in ("with_aminer", "without_aminer", "recognized_only", "unresolved_only", "mixed_context") for old, new in PAIRS])
    add("Of 8,020 windows, 2,440 contain AMiner and 5,580 do not. Within AMiner, 643 are recognized-only, 1,029 unresolved-only and 768 mixed. AMiner-containing net gains are only +11/+2/+6 for LR/+10s/+30s; non-AMiner net changes are +250/+59/−80. These are valid fitted-model effects: new zero-valued columns at prediction time do not force a model trained on additional information to reproduce its old prediction. They do limit causal attribution to semantic recognition.\n")
    add("## Deterministic corrected/regressed examples\n")
    add("The protocol selects one minimum-hash AMiner-containing example per model × weak true phase × direction. Availability counts below include empty strata; no favorable examples were substituted. Actual current counts are taken from the saved observations and independently reconciled to raw AMiner records. Full-source hashes plus one-based object positions and payload fingerprints provide traceability.\n")
    example_rows = []
    for e in r["examples"]:
        if e["available"]:
            key = e["scenario"], e["window_start_epoch"]
            t = trace[key]
            loc = "; ".join(f"{Path(x['source_file']).name}:{x['source_record']} ({x['raw_fingerprint'][:12]})" for x in t["representatives"])
            detail = f"{key[0]}/{key[1]}: {e['previous_prediction']} → {e['new_prediction']}"
            counts = "; ".join(f"{k} ×{n}" for k, n in e["context_counts"].items())
        else:
            detail, counts, loc = "none", "—", "—"
        example_rows.append([e["configuration"], e["phase"], e["direction"], e["available"], detail, counts, loc])
    table(["Variant", "True phase", "Outcome", "Available", "Selected identity and prediction", "Actual current context counts", "Original object; fingerprint"], example_rows)
    add("Russellmitchell cracking corrections (+10s at 1642997677 and +30s at 1642996867) coincide with CPU observations. However, those detector classes already uniquely described CPU in this inventory, so their added context columns carry redundant information: these corrections do not demonstrate newly recovered semantics. Santos reverse_shell 1642420684 changes webshell→reverse_shell with one web-entropy alert, while Wilson cracking 1644232863 changes cracking→webshell with the same class/context count. Russellmitchell reverse_shell 1642999045 regresses to cracking for LR despite three web detectors; Wardbeck webshell 1642939956 regresses to cracking for +30s with a web count-cluster alert. Context describes the monitored activity, not a unique phase; proposed mechanisms remain hypotheses.\n")
    add("## Unknown context, dimensions and runtime\n")
    add(f"All {v['current_aminer_alerts_conserved']:,} current AMiner alerts are conserved. Context totals: `{audit['target_context_alerts']}`. Unknown context is 6,164/46,895 (13.14%); missing and ambiguous are zero here, not omitted from the representation. Unseen recognized class/context categories are a separate vocabulary issue. Some categories occur in all scenarios in the full inventory but are absent from other scenarios' **labeled training windows**.\n")
    table(["Held-out scenario", "New columns", "AMiner alerts", "Unknown context", "Unknown rate", "Missing", "Ambiguous", "Unseen recognized alerts", "Filtered alerts", "OOV windows"], [
        [a["held_out_scenario"], len(a["names"]), a["held_out"]["alerts"], a["held_out"]["unknown"], f(a["held_out"]["unknown"] / a["held_out"]["alerts"]),
         a["held_out"]["missing"], a["held_out"]["ambiguous"], a["held_out"]["unseen_alerts"], a["held_out"]["filtered_alerts"], a["held_out"]["oov_windows"]] for a in r["vocabulary_folds"]])
    table(["Configuration", "Total columns", "Fit seconds", "Predict seconds", "Timing provenance"], [
        [c, f"{min(fold['feature_count'] for fold in e['folds'])}–{max(fold['feature_count'] for fold in e['folds'])}", f(e["training_seconds"]), f(e["prediction_seconds"]),
         "previous experiment; reused" if e["reused_reference"] else "new eight-fold total"] for c, e in entries.items()])
    add(f"New comparison wall time: {r['wall_seconds']:.3f} seconds, including input verification, encoding, fitting and scoring. New fold vocabulary construction totals {sum(a['build_seconds'] for a in r['vocabulary_folds']):.3f} seconds. Full prediction output: {Path(PREDICTIONS).stat().st_size:,} bytes; compact metrics: {Path(METRICS).stat().st_size:,} bytes. Reference runtimes are historical, not matched machine benchmarks. Shared-host timing and serialization costs can vary.\n")
    add("## Consistently ordered confusion matrices\n")
    add("Rows are true proxy labels; columns are predicted labels. Order: `" + ", ".join(classes) + "`. The machine-readable metrics also contain ordered matrices for every scenario and diagnostic population.\n")
    for c, e in entries.items():
        add(f"### {c}\n")
        table(["True / predicted", *classes], [[p, *row] for p, row in zip(classes, e["pooled"]["confusion_matrix"], strict=True)])
    add("## Validation and limitations\n")
    add(f"Independent checks passed for {v['new_predictions_checked']:,} new and {v['reused_predictions_checked']:,} reused predictions, {v['metric_populations_checked']} scored populations, all eight training-only context vocabularies, all 24 new fold preprocessing/weight audits, exact old-column digests, diagnostic partitions and paired error counts. All 8,020 identities/labels and 46,895 AMiner counts are conserved. Six selected outcome windows were reconciled to raw records with eight representative locators. Mapping/source hashes and the frozen pre-score protocol match.\n")
    add(args.test_summary + "\n")
    add("Software checks establish implementation consistency, not model accuracy. Not performed: baseline refits, full raw reconstruction, new history extraction, hyperparameter search, additional feature variants, independent external-scenario validation, model selection/deployment, incident-card integration, relabeling or benign labeling. No changes to cards, grouping, summaries, viewer or priority scoring.\n")
    add("These repeated development scenarios, correlated windows, sparse phases, exact-description mapping and unmeasured ingestion latency limit generalization. Attack-time proxy labels describe active intervals, not proof that each alert was caused by the attack. Generic background observations may be unrelated. Unlabeled windows remain unlabeled; no benign false-positive rate or confirmed malicious-alert detection is claimed.\n")
    add("**One next experiment:** run a dimension-matched **class-only control** for the same three enriched references. Replace the appended semantic counts with allocations derived only from each current AMiner class total and training-fold class/context proportions, keeping the same column count, folds, model settings and preprocessing. This deliberately adds no per-window context information. Comparing it with this frozen semantic variant would test whether changes mostly follow redundant representation/regularization and forest feature sampling, rather than the monitored-context distinction. The concentration of changes outside AMiner windows and corrections on already CPU-specific classes justify this control before adding complexity. It has not been run.\n")
    add("## Exact commands\n")
    add("From the repository root, validate the existing completed result and run the test suite without fitting again:\n")
    add("""```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_aminer_context.py
```

To reproduce extraction/mapping and the 24 new fits without overwriting completed results, choose a **nonexistent directory outside the repository**. The helper copies code/compact references and symlinks the local immutable raw/processed inputs, rich predictions and environment; it does not itself run extraction or fitting:

```bash
.venv/bin/python scripts/prepare_aminer_reproduction.py /tmp/aminer-context-reproduction
cd /tmp/aminer-context-reproduction
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv/bin/python scripts/compare_aminer_context.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_context.py
PYTHONPATH=src .venv/bin/python scripts/report_aminer_context.py
```

On a first run with the prior rich artifacts but no semantic outputs, the final four commands can run directly in the repository root. Preparation refuses changed frozen analysis/protocol content. Comparison refuses existing semantic predictions/metrics; use a fresh reproduction directory rather than deleting references. The report renderer does not run tests; optionally pass `--test-summary` with an actually observed result. All original local inputs/dependency versions must match the frozen manifests; missing or changed inputs fail explicitly. No raw data, large predictions, model binaries or historical references are overwritten or committed.
""")
    Path("results/AMINER_CONTEXT_COMPARISON.md").write_text("\n".join(lines))


if __name__ == "__main__":
    main()
