"""Render the independently validated three-representation control comparison."""
import argparse
import json
from pathlib import Path

from triage.aminer_control_experiment import TRIPLES, METRICS, ALLOCATIONS, PROTOCOL, PREDICTIONS
from triage.frozen_spec import FOCUS_PHASES
from triage.model_comparison import sha256

NAMES = {"B": "LR current", "D": "Forest +10s", "F": "Forest +30s"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-summary", default="This renderer does not run tests; use the suite command below.")
    args = parser.parse_args()
    r = json.loads(Path(METRICS).read_text())
    a = json.loads(Path(ALLOCATIONS).read_text())
    v = json.loads(Path("results/aminer_control_validation.json").read_text())
    for field, path in (("metrics_sha256", METRICS), ("allocation_sha256", ALLOCATIONS), ("protocol_sha256", PROTOCOL),
                        ("predictions_sha256", PREDICTIONS), ("checker_sha256", "src/triage/aminer_control_checks.py")):
        if not v["passed"] or v[field] != sha256(Path(path)):
            raise ValueError("Validate current outputs before reporting")
    entries, classes, lines = r["configurations"], r["classes"], []

    def add(s=""):
        lines.append(s)

    def table(headers, rows):
        add("| " + " | ".join(headers) + " |")
        add("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows:
            add("| " + " | ".join(str(x).replace("|", " / ") for x in row) + " |")
        add()

    def f(x):
        return "—" if x is None else f"{x:.6f}"

    def count(m):
        return f"{m['correct']}/{m.get('n', m.get('support'))}"

    add("# Does AMiner semantic context add useful information?\n")
    add("Measured October 18, 2026. **Predefined, one-seed development control; 24 new fits only.** The same eight scenarios have repeatedly guided development. No independent-validation, statistical-significance or seed-robustness claim.\n")
    add("## Construction, information boundary and reuse\n")
    add("For each held-out scenario, reuse its frozen semantic column names/order. For each AMiner class, aggregate alerts from the other seven scenarios into those columns using the exact semantic encoder routing (including filtered categories → UNSEEN and fixed unresolved bins), then divide by that class's training alert count. A window's class total multiplies this fixed probability vector. Contributions from its classes are summed. These are **fractional control allocations**, not observed context counts. Alert frequency, not window frequency, estimates the proportions; no target label values enter the calculation.\n")
    add("The transform accepts only current AMiner class totals. It cannot accept actual contexts, component descriptions, persistence metadata, phase labels, scenarios or future rows. Class totals come from the already validated detector-identity features; all nine observed classes already have distinct columns in every enriched reference fold. A guard rejects any input population where this would resolve information hidden inside an old unknown bin. A class absent from training sends all its mass to the existing UNSEEN column, without examining held-out context. Missing-class observations use their training distribution if available, otherwise the same fallback.\n")
    add("The [protocol](aminer_control_protocol.json) was frozen before new scoring. Reused, with strict chained hashes: 8,020 target identities/labels, broad/current/history arrays, all eight folds, rich and semantic vocabularies, model configurations and preprocessing, saved enriched and semantic predictions, validation receipts, metadata audit and existing evidence references. No raw extraction, metadata inspection, baseline fits, semantic fits, old report regeneration or vocabulary refitting was performed. Reading hashes and reconstructing saved feature arrays checks compatibility; it does not rerun the completed model experiments.\n")
    add("All old feature columns and scaling statistics remain unchanged. LR applies the same log1p and training-only StandardScaler to new fractional columns. Forest retains raw values, max_features=sqrt, 200 trees, depth 12 and min_samples_leaf=2. All models retain balanced weighting, seed 0 and one thread. The semantic/control variants have identical total dimensions and nominal forest sampling widths. Equal dimensions do **not** make their sparsity, distributions, correlations, regularization or effective tree splits identical; this is a specific negative control, not conclusive causal identification.\n")
    add("## All three representations\n")
    add("B/D/F = enriched reference; `_context` = actual semantic counts; `_control` = fractional class-only allocations. The primary comparison is **actual semantics versus control**. Comparing either with the enriched reference is secondary.\n")
    table(["Model", "Correct: reference / semantics / control (of 8020)", "Pooled macro F1: reference / semantics / control", "Mean scenario F1: reference / semantics / control"], [
        [NAMES[old], " / ".join(str(entries[c]["pooled"]["correct"]) for c in triple),
         " / ".join(f(entries[c]["pooled"]["macro_f1_present_classes"]) for c in triple),
         " / ".join(f(entries[c]["mean_scenario_macro_f1"]) for c in triple)] for triple in TRIPLES for old in [triple[0]]])
    table(["Configuration", "Correct / total", "Accuracy", "Pooled macro F1", "Mean scenario F1", "Columns", "Fit seconds", "Predict seconds", "Executed here?"], [
        [c, count(e["pooled"]), f(e["pooled"]["accuracy"]), f(e["pooled"]["macro_f1_present_classes"]), f(e["mean_scenario_macro_f1"]),
         f"{min(fold['feature_count'] for fold in e['folds'])}–{max(fold['feature_count'] for fold in e['folds'])}", f(e["training_seconds"]), f(e["prediction_seconds"]),
         "new control fit" if e["fit_in_this_experiment"] else "reused historical result/timing"] for c, e in entries.items()])
    add("Macro F1 uses the unchanged present-true-class convention: absent true classes have null P/R/F1 but retain predicted columns. Pooled F1 differs from the unweighted mean of eight scenario scores. Historical runtimes were not remeasured and are not a controlled machine-speed comparison.\n")
    table(["Model", "Semantics minus control: correct", "Semantics minus control: pooled F1", "Semantics minus reference: correct", "Control minus reference: correct"], [
        [NAMES[old], entries[sem]["pooled"]["correct"] - entries[control]["pooled"]["correct"],
         f(entries[sem]["pooled"]["macro_f1_present_classes"] - entries[control]["pooled"]["macro_f1_present_classes"]),
         entries[sem]["pooled"]["correct"] - entries[old]["pooled"]["correct"], entries[control]["pooled"]["correct"] - entries[old]["pooled"]["correct"]] for old, sem, control in TRIPLES])
    add("## Per-phase performance\n")
    table(["Phase (support)", *[NAMES[old] + ": reference / semantics / control" for old, _, _ in TRIPLES]], [
        [f"{p} ({entries['B']['phase_details'][p]['support']})", *[" / ".join(str(entries[c]['phase_details'][p]['correct']) for c in triple) for triple in TRIPLES]] for p in classes])
    table(["Phase", "Configuration", "Correct / true", "Predicted", "Precision", "Recall", "F1"], [
        [p, c, count(e["phase_details"][p]), e["phase_details"][p]["predicted"], *[f(e["phase_details"][p][k]) for k in ("precision", "recall", "f1")]] for p in classes for c, e in entries.items()])
    add("## Primary paired comparison and weak-phase tradeoffs\n")
    table(["Model", "Both correct", "Only semantics correct", "Only control correct", "Both wrong"], [[NAMES[old], *r["subsets"]["overall"]["comparisons"][old]["primary"].values()] for old, _, _ in TRIPLES])
    table(["Model", "Weak phase", "Both correct", "Only semantics correct", "Only control correct", "Both wrong", "Incorrect phase assignments: semantics / control"], [
        [NAMES[old], p, m["both_correct"], m["corrected"], m["regressed"], m["both_wrong"], f"{m['new_wrong_assignments_into_phase']} / {m['old_wrong_assignments_into_phase']}"]
        for old, _, _ in TRIPLES for p in FOCUS_PHASES for m in [r["subsets"]["overall"]["comparisons"][old]["primary_phases"][p]]])
    add("The machine-readable primary phase audit calls semantic-only successes `corrected` and control-only successes `regressed`: its before/after ordering is control→semantics. Old/new incoming assignment counts follow that same ordering. The tables above label the sides explicitly. Both-wrong includes windows where predictions differ but neither matches the proxy label.\n")
    add("## Scenarios and predefined diagnostic populations\n")
    table(["Scenario", "Model", "Correct: reference / semantics / control", "Macro F1: reference / semantics / control", "Only semantics correct", "Only control correct"], [
        [name.split(":", 1)[1], NAMES[old], " / ".join(str(s["metrics"][c]["correct"]) for c in (old, sem, control)),
         " / ".join(f(s["metrics"][c]["macro_f1_present_classes"]) for c in (old, sem, control)),
         s["comparisons"][old]["primary"]["semantic_only_correct"], s["comparisons"][old]["primary"]["control_only_correct"]]
        for name, s in r["subsets"].items() if name.startswith("scenario:") for old, sem, control in TRIPLES])
    table(["Population", "N", "Model", "Correct: reference / semantics / control", "F1: reference / semantics / control", "Both correct", "Only semantics", "Only control", "Both wrong"], [
        [name, s["n"], NAMES[old], " / ".join(str(s["metrics"][c]["correct"]) for c in (old, sem, control)),
         " / ".join(f(s["metrics"][c]["macro_f1_present_classes"]) for c in (old, sem, control)), *s["comparisons"][old]["primary"].values()]
        for name, s in r["subsets"].items() if name in ("with_aminer", "without_aminer", "recognized_only", "unresolved_only", "mixed_context") for old, sem, control in TRIPLES])
    table(["Model", "AMiner-containing weak phase", "Support", "Both correct", "Only semantics", "Only control", "Both wrong"], [
        [NAMES[old], p, m["support"], m["both_correct"], m["corrected"], m["regressed"], m["both_wrong"]]
        for old, _, _ in TRIPLES for p in FOCUS_PHASES for m in [r["subsets"]["with_aminer"]["comparisons"][old]["primary_phases"][p]]])
    table(["Model", "Weak phase", "Harrison support", "Harrison correct: semantics / control", "Other scenarios support", "Other scenarios correct: semantics / control"], [
        [NAMES[old], p, h["support"], f"{h['both_correct'] + h['corrected']} / {h['both_correct'] + h['regressed']}",
         overall["support"] - h["support"],
         f"{overall['both_correct'] + overall['corrected'] - h['both_correct'] - h['corrected']} / {overall['both_correct'] + overall['regressed'] - h['both_correct'] - h['regressed']}"]
        for old, _, _ in TRIPLES for p in FOCUS_PHASES
        for h, overall in [(r["subsets"]["scenario:harrison"]["comparisons"][old]["primary_phases"][p], r["subsets"]["overall"]["comparisons"][old]["primary_phases"][p])]])
    add("Actual context defines only diagnostic populations here: recognized-only, unresolved-only and mixed are disjoint and sum to the AMiner population. Zero-AMiner features are exactly zero for both representations, but refitting can still change predictions on such windows. Scenario-specific and population-specific per-phase metrics/matrices and secondary paired outcomes are saved in the compact JSON.\n")
    table(["Model", "Secondary comparison", "Both correct", "Newly correct", "Newly wrong", "Both wrong"], [
        [NAMES[old], name, *r["subsets"]["overall"]["comparisons"][old][key].values()]
        for old, _, _ in TRIPLES for key, name in (("reference_to_semantic", "reference → semantics"), ("reference_to_control", "reference → control"))])
    add("## Allocation audit\n")
    add("Each fold uses the saved 42–43 semantic output columns. Integer training mass is stored before normalization, allowing exact reconstruction of proportions. Absent classes, including MISSING in these data, use UNSEEN; no absent observed class occurred. All 46,895 held-out AMiner alerts are conserved across the fractional allocations within rtol=1e-12, atol=1e-9.\n")
    table(["Held out", "Columns", "Training alerts", "Absent training classes", "Maximum test conservation error", "Entropy class training proportions"], [
        [v["held_out_scenario"], len(v["names"]), sum(v["training_alerts_by_class"].values()), ", ".join(v["absent_training_classes"]),
         f"{v['max_test_conservation_error']:.3g}", "; ".join(f"{k}={n:.6f}" for k, n in v["proportions"]["EntropyDetector"].items())] for v in a])
    add(f"New comparison wall time: {r['wall_seconds']:.3f}s, including compatibility checks, encoding, fitting and scoring. Allocation/build time summed across folds: {sum(v['build_seconds'] for v in a):.3f}s. Predictions: {Path(PREDICTIONS).stat().st_size:,} bytes (ignored); metrics: {Path(METRICS).stat().st_size:,} bytes; allocation audit: {Path(ALLOCATIONS).stat().st_size:,} bytes. Timing varies on a shared host.\n")
    add("## Predefined disagreement sample using existing evidence\n")
    add("For each model × weak true phase × semantic-only/control-only correct direction, select the minimum hash among windows already in the old rich inspection or semantic evidence ledger. Report all eligible and existing-evidence eligible counts, including empty strata. This intentionally reuses a bounded, nonrepresentative earlier evidence sample; no fresh raw extraction or favorable manual substitution. Fractional control columns below do not claim that those contexts actually occurred.\n")
    rows = []
    for e in r["examples"]:
        if "scenario" in e:
            detail = f"{e['scenario']}/{e['window_start_epoch']}: {e['reference_prediction']} / {e['semantic_prediction']} / {e['control_prediction']}"
            actual_counts = "; ".join(f"{k} ×{n}" for k, n in e["actual_context_counts"].items()) or "no AMiner"
            fractions = "; ".join(f"{k}={n:.6f}" for k, n in e["fractional_control_allocations"].items()) or "all zero"
            refs = "; ".join(f"{Path(x['source_file']).name}:{x['source_record']} ({x['raw_fingerprint'][:12]})" for x in e["evidence_references"])
        else:
            detail, actual_counts, fractions, refs = "none", "—", "—", "—"
        rows.append([NAMES[e["model"]], e["phase"], e["direction"], f"{e['all_eligible']} / {e['existing_evidence_eligible']}", detail, actual_counts, fractions, refs])
    table(["Model", "True phase", "Correct side", "Eligible all / with evidence", "Identity: reference / semantics / control", "Actual AMiner counts", "Fractional control values", "Original references; fingerprint"], rows)
    add("The seven selected cases were reviewed against the existing evidence. Harrison cracking 1644308251, Harrison webshell 1644306972 and Santos reverse_shell 1642420691 each contain only three Dovecot-success observations: the control is correct while actual semantics is wrong, with both new feature blocks zero. Harrison cracking 1644308557 has generic .biz DNS/IDS observations and favors actual semantics for +10s, also with both blocks zero. Wheeler network_scans 1643528158 has TLS/IDS observations and favors actual semantics for +30s. These are changes to fitted decision boundaries, not evidence of per-window semantic recognition.\n")
    add("Russellmitchell reverse_shell 1642999045 contains three web-class AMiner alerts (entropy, event frequency, count cluster). The control allocates fractional DNS as well as web values because of its training proportions; LR control matches reverse_shell, while actual semantics predicts cracking. These allocations are deliberately fictitious context mixtures, not asserted evidence. Russellmitchell cracking 1642996867 contains a CPU ValueRangeDetector: actual semantic and control appended values both equal one CPU count, yet the +10s predictions differ because their models were fitted differently elsewhere. Neither example establishes a causal mechanism or a label error.\n")
    add("## Consistently ordered pooled confusion matrices\n")
    add("Rows = true proxy labels; columns = predictions. Every representation and subset uses the same class order.\n")
    for c, e in entries.items():
        add(f"### {c}\n")
        table(["True / predicted", *classes], [[p, *row] for p, row in zip(classes, e["pooled"]["confusion_matrix"], strict=True)])
    add("## Interpretation and one next step\n")
    add("**This experiment does not establish a consistent benefit from the current semantic representation.** The control exceeds actual semantics in pooled F1 for both forests (0.542468 vs 0.520485 for +10s; 0.550199 vs 0.543090 for +30s) and in mean scenario F1 for all three models. LR actual semantics has a small pooled-F1 advantage (0.495632 vs 0.492316), but its higher correct count comes largely from dnsteal while cracking and reverse-shell recognition regress. This is mixed evidence, not proof that semantic distinctions are intrinsically useless or a reason to select a deployment model.\n")
    add("Relative to the control, LR actual semantics gains 257 correct windows: +336 dnsteal, −80 cracking and −1 reverse shell dominate. Harrison supplies +246 of that net gain. Forest +10s actual semantics gains 84 correct windows but loses pooled/mean F1: cracking improves 36→158/959, while network scans fall 48→22/149 and reverse shell falls 7→6/20. Harrison supplies +62 net correct, +116 cracking and all 26 scan losses; Wilson contributes +29 net correct, offset by losses elsewhere. Forest +30s actual semantics loses 30 correct windows, including 19 cracking and one webshell; Harrison accounts for −22.\n")
    add("The precision/recall tradeoffs matter. +10s semantic cracking improves both precision (0.360000→0.521452) and recall (0.037539→0.164755), but incorrect cracking assignments rise 64→145 and most cracking windows remain missed. Its scan precision and recall both decline (0.129730→0.103774; 0.322148→0.147651). +30s semantic cracking precision and recall both fall (0.317391→0.244344; 0.076121→0.056309); reverse-shell recall ties while precision falls (0.053030→0.049645). LR semantic cracking precision rises while recall collapses (0.111575→0.028154). Fewer or more phase assignments alone is not success.\n")
    add("Actual semantics improves scenario macro F1 over control in 4/8 LR folds, 1/8 +10s folds and 4/8 +30s folds. On the 2,440 AMiner-containing windows, semantic-only/control-only successes are 13/2 for LR, 0/7 for +10s, and 1/6 for +30s. On 5,580 non-AMiner windows, net semantic changes are +246/+91/−25. Among AMiner-containing weak-phase windows, there are **zero semantic-only correct cases across all three models**; the control alone gets one reverse-shell case for LR, three cracking cases for +10s and four cracking cases for +30s. Supports here are only 43 cracking, eight reverse-shell, one network-scan and 11 webshell windows. This is especially weak evidence for evaluating semantic scan detection.\n")
    add("The control reproduces or exceeds several earlier aggregate improvements despite adding no per-window information. Actual semantics still changes predictions, but matching dimensions does not isolate information content perfectly: correlated columns, fractional versus sparse integer distributions, log1p transformations and different learned trees remain possible explanations. One seed and repeated development scenarios cannot separate these conclusively. No reliable universal semantic advantage is demonstrated.\n")
    add("**One next experiment:** a pre-registered paired seed-robustness replication of the two forest **actual-semantic versus class-only** comparisons, using a small fixed seed list declared before execution and reporting every seed and scenario. Keep mappings, folds, allocations, horizons and hyperparameters frozen; do not choose a winning seed. This tests whether the concentrated, opposing cracking/scan changes persist across random tree construction before investing in a more complex representation. It has not been run; no further variants were tried here.\n")
    add("## Verification and limits\n")
    add(f"Independent validation checked {v['new_control_predictions']:,} new predictions and {v['reused_predictions']:,} reused predictions, {v['metric_populations']} scored populations, eight allocation fits, all 24 new-fold preprocessing audits, exact old-feature digests, matched dimensions/order, paired outcomes and deterministic existing-evidence selection. No model refits were used for validation.\n")
    add(args.test_summary + "\n")
    add("Passing software tests establishes implementation consistency, not predictive accuracy. No baseline or semantic refits, new raw extraction/metadata inspection, seed search, tuning, new history, relabeling, incident-card/viewer/priority changes or model integration occurred. Historical references are unchanged. Attack-time labels remain proxies; unmatched windows remain unlabeled, not benign. No confirmed malicious-alert detection, calibrated risk or benign false-positive claim.\n")
    add("## Reproduction commands\n")
    add("Validate completed outputs without fitting again, from the repository root:\n")
    add("""```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python scripts/validate_aminer_control.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python scripts/report_aminer_control.py
```

For a full reproduction of only the 24 control fits, choose a nonexistent destination outside the repository. The helper copies code and compact references, symlinks immutable input artifacts and the environment, and performs no extraction or fitting itself:

```bash
.venv/bin/python scripts/prepare_aminer_control_reproduction.py /tmp/aminer-control-reproduction
cd /tmp/aminer-control-reproduction
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python scripts/prepare_aminer_control.py
.venv/bin/python scripts/compare_aminer_control.py
.venv/bin/python scripts/validate_aminer_control.py
.venv/bin/python scripts/report_aminer_control.py
```

On a first run with both prior reference sets present and no control results, the final four commands can run directly in the repository. The preparation command refuses protocol changes; fitting refuses existing control outputs. Missing or incompatible inputs fail rather than weaken provenance checks. Full predictions remain Git-ignored; no models or large feature tables are saved. Runtime fields can vary. The renderer does not run tests; `--test-summary` may record an actually observed result.
""")
    Path("results/AMINER_CONTEXT_CONTROL.md").write_text("\n".join(lines))


if __name__ == "__main__":
    main()
