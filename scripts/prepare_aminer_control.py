"""Verify reused artifacts and freeze the class-only experiment before scoring."""
import json
from pathlib import Path

from triage import aminer_experiment as semantic
from triage.aminer_control_experiment import load_reused, evidence_ledger, PROTOCOL, IMPLEMENTATION, TRIPLES
from triage.model_comparison import sha256


def prepare(root):
    manifest, rich, actual, data, identities, _, _, _, _ = load_reused(root)
    old_protocol = json.loads((root / semantic.PROTOCOL).read_text())
    paths = list(old_protocol["identities"]) + [semantic.PROTOCOL, semantic.METRICS, semantic.PREDICTIONS,
        "results/aminer_context_validation.json", "results/aminer_context_example_audit.json",
        "results/AMINER_CONTEXT_COMPARISON.md", "src/triage/aminer_checks.py", *IMPLEMENTATION]
    protocol = {"schema_version": 1, "date": "2026-10-18", "development_only": True, "frozen_before_new_scoring": True,
        "control": "training_alert_weighted_class_allocation_v1",
        "construction": "For each detector class, aggregate training alert counts into the exact saved semantic columns (unselected categories route to saved UNSEEN); normalize by that class's training alert count. Multiply current class totals by those frozen proportions. Fractional allocations, not actual observations.",
        "fallback": "Class absent in training sends all mass to the saved UNSEEN column, regardless of actual held-out context.",
        "transformation_inputs": "Only current AMiner detector-class totals from preexisting rich detector identities, immutable training proportions and fixed fallback. No contexts, descriptions, persistence, labels, scenario identity or future rows accepted.",
        "no_new_information_guard": "Every observed class must already have a separate column in each saved enriched reference vocabulary; otherwise fail.",
        "column_policy": "Exact semantic names/order/dimensions per fold; no new vocabulary fit or category filtering",
        "conservation_tolerance": {"rtol": 1e-12, "atol": 1e-9},
        "primary_comparison": "actual semantic context versus class-only control",
        "secondary_comparisons": "actual semantics and class-only control each versus enriched reference",
        "triples": TRIPLES, "models": manifest["candidates"], "versions": manifest["versions"],
        "preprocessing": "Same LR log1p plus training-only per-column StandardScaler on fractional controls; every old column statistic unchanged. Forest raw counts/allocations, unchanged sqrt and matched nominal width.",
        "seed": 0, "threads": 1, "fold_execution": "sequential", "new_fits": 24, "searches": 0,
        "target_count": len(identities), "folds": actual["outer_folds"], "class_order": manifest["class_order"],
        "metrics": "Correct/total, accuracy, pooled and mean/each-scenario macro F1; per-phase predicted counts/P/R/F1; ordered confusion matrices; paired four-way correctness for primary and secondary comparisons; incoming weak-phase errors; runtime/dimensions",
        "macro_f1": "Original present-true-class convention; null P/R/F1 for absent true classes; retain predicted columns",
        "diagnostic_populations": ["overall", "with_aminer", "without_aminer", "recognized_only", "unresolved_only", "mixed_context", "each of the eight scenarios; Harrison separately"],
        "diagnostic_context_use": "Actual contexts may define reporting subsets and examples only; never enter control transform",
        "sample": {"rule": "Per model / weak true phase / semantic-only or control-only correct: minimum SHA256([aminer-control-v1,scenario,second]) among windows already in the old rich inspection or semantic example ledger; report total eligible and existing-evidence eligible, including empty strata",
            "weak_phases": ["cracking", "reverse_shell", "network_scans", "webshell"],
            "existing_evidence_windows": len(evidence_ledger(root)), "maximum_examples": 24,
            "new_raw_records": 0},
        "limitations": "Equal dimensions do not match sparsity, distributions, correlations or effective regularization. One fixed seed on repeatedly studied correlated development scenarios cannot prove causality, seed robustness or statistical significance. Attack-time proxy labels do not establish maliciousness; unlabeled windows are not benign.",
        "identities": {p: sha256(root / p) for p in dict.fromkeys(paths)}}
    path = root / PROTOCOL
    content = json.dumps(protocol, indent=2) + "\n"
    if path.exists() and path.read_text() != content:
        raise ValueError("Refusing to overwrite the frozen control protocol")
    path.write_text(content)
    print(f"Frozen control protocol: {len(identities)} targets; {len(actual['outer_folds'])} folds; 24 planned fits; references reused")


if __name__ == "__main__":
    prepare(Path.cwd())
