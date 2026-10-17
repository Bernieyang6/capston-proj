"""Render the frozen-candidate report from independently checked metrics."""
import argparse
import json
from pathlib import Path

from triage.frozen_spec import CANDIDATES, FOCUS_PHASES, FOCUS_SCENARIOS
from triage.model_comparison import sha256


NAMES = {"lr_current": "LR current", "forest_10s": "Forest +10s", "forest_30s": "Forest +30s"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-summary", default="Tests were not rerun by this report command; run the suite below.")
    args = parser.parse_args()
    path = Path("results/frozen_candidate_diagnostics.json")
    r = json.loads(path.read_text())
    check = json.loads(Path("results/frozen_candidate_validation.json").read_text())
    availability = json.loads(Path("results/frozen_data_availability.json").read_text())
    manifest = json.loads(Path("results/frozen_candidates_v1.json").read_text())
    if not check["passed"] or check["diagnostics_sha256"] != sha256(path):
        raise ValueError("Validate the current metrics before rendering their report")
    if not (r["manifest_sha256"] == check["manifest_sha256"] == availability["manifest_sha256"]
            == sha256(Path("results/frozen_candidates_v1.json"))):
        raise ValueError("Manifest provenance mismatch")
    lines = []
    def add(text=""):
        lines.append(text)
    def table(headers, rows):
        add("| " + " | ".join(headers) + " |")
        add("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows:
            add("| " + " | ".join(str(x) for x in row) + " |")
        add()
    def f(value):
        return "—" if value is None else f"{value:.6f}"
    def ratio(m):
        return f"{m['correct']}/{m.get('n', m.get('support'))}"

    add("# Frozen candidate validation and weak-phase diagnosis\n")
    add("Measured October 17, 2026. **Independent validation was unavailable.** No verified compatible unused scenario was found locally or in the official resources reviewed. All measured scores below are diagnostics of saved, scenario-held-out predictions on the original eight **development** scenarios; candidate selection already used these scenarios. No full-data models were refitted, tuned or searched in this milestone; small fixture fits only test training safeguards.\n")
    add("Both forests remain provisional. +10s has higher overall accuracy and fewer network-scan failures; +30s recognizes more cracking and reverse-shell windows and has higher pooled macro F1. Neither dominates the weak phases or scenarios. These attack-time proxy labels do not establish confirmed malicious-alert detection, benign false-positive rates, calibrated incident risk or analyst time savings.\n")
    add("## Freeze and data availability\n")
    add("[frozen_candidates_v1.json](frozen_candidates_v1.json) was saved before new-data discovery and author-resource review. It records exact estimator defaults, ordered features, preprocessing, balancing, seed, dependency versions, exact phase mapping, development identities, all 16 raw source hashes, window/feature/prediction hashes, prior result hashes and feature/model implementation hashes. Its SHA-256 is `" + r["manifest_sha256"] + "`. The freeze command verifies an existing file instead of overwriting it.\n")
    add(f"The local review inventoried **{len(availability['local_inventory'])} files** under `data/` and `outputs/`, plus README/results documentation. The 16 raw exports are the original eight paired Wazuh/AMiner scenarios. Rebuilt window tables, source-only smoke files, v2/v3 cards and synthetic fixtures are not new scenarios. Scenario and raw-file hash overlap checks reject those exports. No new candidate reached record-level admission: a claim of zero record overlap would be unsupported.\n")
    table(["Official resource reviewed", "Finding"], [
        [f"[{e['title']}]({e['url']})", e["finding"]] for e in availability["official_resource_observations"]])
    add("The web observations are dated October 17, 2026; rerunning the inventory command does not refresh them. No archives were downloaded, credentials used, or costs incurred. This is a bounded search, not proof that no suitable dataset exists anywhere. The review found no compatible independent export ready for evaluation. The v1.1 logs would require a separately approved data-preparation/provenance project; sharing an attack name does not establish equivalent detectors, features or labels.\n")
    add("The reusable overlap checker tests scenario/origin IDs, file hashes, exact original record hashes outside scenario wrappers, and overlapping intervals within the same provenance stream. Native alert IDs alone and equal count vectors are not overlap evidence. Missing provenance checks remain explicitly `not_checked`; a clean fingerprint check alone cannot admit a dataset or detect arbitrary edits/time shifts. Admission also requires detector/schema compatibility, an exact label mapping and complete alert-export provenance. [frozen_data_availability.json](frozen_data_availability.json) stores the inventory and decision.\n")
    add("## Frozen protocol\n")
    table(["Candidate", "Features", "Configuration"], [
        ["LR current", "21 current-second counts", "log1p; training-only StandardScaler; C=1; lbfgs; max_iter=5000; balanced class_weight; seed 0"],
        ["Forest +10s", "21 current + the same 21 preceding-10s sums", "200 trees; max_depth=12; min_samples_leaf=2; max_features=sqrt; balanced class_weight; n_jobs=1; seed 0"],
        ["Forest +30s", "21 current + the same 21 preceding-30s sums", "Same forest parameters; raw count inputs, no scaling"],
    ])
    add("The manifest stores every parameter, including defaults. Training balancing is `n/(k*class_count)`, calculated on training scenarios only. Dependencies: " + ", ".join(f"{k} {v}" for k, v in manifest["versions"].items()) + ". Model execution retains one thread. No new feature, horizon, threshold or tuning was introduced.\n")
    add("Prediction uses the completed current second `[t,t+1)`. History is `[t-H,t)` in the same scenario, includes `t-H`, excludes `t`, and uses **all** observed retained-alert windows, including unlabeled ones. Missing seconds contribute zero only under the documented complete-export assumption; this cannot prove sensor uptime. Scenario beginnings use available history without rescaling or cross-scenario borrowing. Phase boundaries do not reset or filter history.\n")
    add("Current feature order (historical sums repeat this order):\n\n```text\n" + ", ".join(r["feature_names"]) + "\n```\n")
    add(f"The original population remains **{r['population']['labeled']:,} labeled** and **{r['population']['unlabeled']:,} unlabeled** windows. Each candidate has exactly one saved OOF prediction for each labeled `(scenario, window_start_epoch)` identity. Its held-out scenario is excluded from fitting, preprocessing and balancing. All eight scenarios are retained. No resubstitution predictions were produced.\n")
    add("For future independent evaluation, fit each frozen candidate once on the eight original scenarios only. Preserve unknown target phase names and counts; append them to the confusion-matrix order and include supported unknown classes in primary macro F1. Report the known-target subset separately. Explicitly unlabeled windows contribute history but are excluded from scoring, never mapped to benign. These policies and their edge cases are tested; **no independent fitting/evaluation was run**, and no independent-test result file is presented.\n")
    add("Macro F1 averages unrounded F1 over classes with positive true support, then rounds to six decimals. Absent true classes have null P/R/F1, while their predictions remain errors in confusion columns. The unweighted mean of scenario F1 scores is separate from pooled F1. Correlated windows are not 8,020 independent replications.\n")
    add("## Development results recomputed from saved OOF predictions\n")
    table(["Model", "Correct / total", "Accuracy", "Pooled macro F1", "Mean scenario macro F1"], [
        [NAMES[n], ratio(m["overall"]), f(m["overall"]["accuracy"]), f(m["overall"]["macro_f1_present_classes"]), f(m["mean_scenario_macro_f1"])] for n, m in r["metrics"].items()])
    add("These counts reconcile with the earlier temporal report. This milestone reran the scoring and audits, **not the full-data model fits**.\n")
    table(["True phase", *NAMES.values()], [[p, *[ratio(r["metrics"][n]["overall"]["phase_details"][p]) for n in NAMES]] for p in r["classes"]])
    add("### Per-phase precision, recall and confusion\n")
    table(["Phase", "Model", "Correct / true", "Predicted count", "Precision", "Recall", "F1"], [
        [p, NAMES[n], ratio(d), d["predicted"], f(d["precision"]), f(d["recall"]), f(d["f1"])]
        for p in r["classes"] for n in NAMES for d in [r["metrics"][n]["overall"]["phase_details"][p]]])
    add("`Predicted count` includes predictions from all true phases in the evaluated population. The most frequent wrong destinations for each weak true phase follow; all destinations, not only the top three, are retained in JSON.\n")
    table(["True phase", "Model", "Top wrong destinations (windows)"], [
        [p, NAMES[n], "; ".join(f"{label}: {count}" for label, count in list(r["metrics"][n]["overall"]["phase_details"][p]["wrong_destinations"].items())[:3]) or "None"]
        for p in FOCUS_PHASES for n in NAMES])
    add("Cracking remains mostly missed: +30s recovers 146/959, with 664 cracking windows predicted as dnsteal. Its extra cracking correct windows relative to +10s are concentrated in Harrison (113 versus 56); this does not transfer uniformly to Santos (6 versus 7) or Shaw (1 versus 2).\n")
    add("Reverse-shell recall increases from 5/20 to 7/20, but predicted reverse-shell windows increase from 66 to 103: precision falls from 0.075758 to 0.067961 and F1 slightly falls from 0.116279 to 0.113821. +30s improves webshell precision/recall over +10s, yet its precision is still only 0.117117. Both forests correctly recognize fewer network-scan windows than LR (23 and 18 versus 27); +10s has the best network-scan F1 because it also makes fewer incorrect scan predictions.\n")
    add("Full confusion matrices use true rows and predicted columns in this fixed order:\n\n```text\n" + ", ".join(r["classes"]) + "\n```\n")
    add("See `metrics[model][overall].confusion_matrix` and `metrics[model][scenario/<name>].confusion_matrix` in [frozen_candidate_diagnostics.json](frozen_candidate_diagnostics.json). Each population also includes support, predicted counts, P/R/F1 and `phase_details` with correct counts and every wrong destination.\n")
    add("### Scenario breakdown\n")
    table(["Scenario", "LR correct / total; F1", "+10s correct / total; F1", "+30s correct / total; F1"], [
        [s, *[ratio(r["metrics"][n][f"scenario/{s}"]) + "; " + f(r["metrics"][n][f"scenario/{s}"]["macro_f1_present_classes"]) for n in NAMES]] for s in manifest["development_scenarios"]])
    add("Harrison drives much of the accuracy tradeoff: +30s loses 108 correct windows relative to +10s, despite its cracking gain. Santos gains seven overall; Shaw loses three. Shaw remains weak (54/180 with +30s), and its higher macro F1 is not broad recovery: +30s gets one reverse-shell window but neither forest recovers its single webshell window or either network-scan window. Small supports make class percentages unstable.\n")
    add("Weak-phase correct / true counts across every scenario:\n")
    table(["Scenario", "Phase", *NAMES.values()], [
        [s, p, *[ratio(r["metrics"][n][f"scenario/{s}"]["phase_details"][p]) for n in NAMES]]
        for s in manifest["development_scenarios"] for p in FOCUS_PHASES])
    add("Focus-scenario precision/recall, predicted volume and leading confusion (all other scenario details remain in JSON):\n")
    table(["Scenario / phase", "Model", "Correct / true", "Predicted", "P / R / F1", "Most frequent wrong destination"], [
        [f"{s} / {p}", NAMES[n], ratio(d), d["predicted"], " / ".join(f(d[k]) for k in ("precision", "recall", "f1")),
         next((f"{label}: {count}" for label, count in d["wrong_destinations"].items()), "None")]
        for s in FOCUS_SCENARIOS for p in FOCUS_PHASES for n in NAMES for d in [r["metrics"][n][f"scenario/{s}"]["phase_details"][p]]])
    add("### Paired forest comparison\n")
    pair_keys = ["overall", *[f"phase/{p}" for p in FOCUS_PHASES], *[f"scenario/{s}" for s in FOCUS_SCENARIOS]]
    table(["Population", "N", "Both correct", "Only +10s", "Only +30s", "Both wrong"], [
        [g, *[r["paired"][g][k] for k in ("n", "both_correct", "only_10s_correct", "only_30s_correct", "both_wrong")]] for g in pair_keys])
    add("The four cells cover identical identities without omissions. They sum to 8,020 overall; 343 versus 250 one-candidate-correct windows explain +10s' net 93-window advantage. Both forests miss 766 cracking and 122 network-scan windows. The JSON also contains pairs by every phase, scenario, boundary subset and weak-phase/scenario intersection.\n")
    add("## Phase boundaries and observed preceding-phase history\n")
    add("The freeze defines elapsed time **when the current second completes**: `(t+1)-phase_start`. Subsets are `(0,10]`, `(10,30]`, `(30,60]`, and `(60,infinity)` seconds. For an integer start of 100, windows starting 100–109 belong to first_10s, 110–129 to the next, 130–159 to the next, and 160 onward to the last. This removes any gap at exactly ten seconds. Fractional boundaries require full current-second containment.\n")
    add("Only existing eligible nonempty windows are evaluated; short intervals receive no padding and empty subsets retain null scores. A preceding phase is named only for an abutting, differently labeled interval. Gaps remain unknown. Overlapping intervals fail validation rather than choosing a label. Elapsed time is not row count. All 79 real intervals have at least one eligible window; short/gapped/overlapping edge cases are exercised with labeled fixtures. Labels are diagnostic metadata only.\n")
    table(["Subset", "Model", "Correct / N", "Accuracy", "Supported-class macro F1"], [
        [b, NAMES[n], ratio(m), f(m["accuracy"]), f(m["macro_f1_present_classes"])]
        for b in r["boundary_composition"] for n in NAMES for m in [r["metrics"][n][f"boundary/{b}"]]])
    table(["True phase", *r["boundary_composition"]], [[p, *[composition.get(p, 0) for composition in r["boundary_composition"].values()]] for p in r["classes"]])
    add("Different bands have different phase mixtures and sample sizes; their macro F1 values are not directly comparable measures of time-dependent difficulty. The >60s band is dominated by dirb, dnsteal and cracking and has no reverse-shell support. +30s underperforms +10s in the first ten seconds and after sixty seconds, but improves the two middle subsets on both metrics. This is descriptive development evidence.\n")
    table(["Transition subset", "N", "LR correct", "Forest correct", "LR predicts prior phase", "Forest predicts prior phase", "With observed prior-phase history", "Prior predictions with that history"], [
        [NAMES[n] + " within H seconds", *[m[k] for k in ("n", "reference_correct", "candidate_correct", "reference_predicts_previous_phase", "candidate_predicts_previous_phase", "with_observed_previous_phase_history", "previous_phase_prediction_with_observed_history")]] for n, m in r["carryover"].items()])
    add("These transition populations differ (H=10 versus H=30), so compare each forest with LR on its own identical subset, not the raw totals across horizons. The checker directly sums earlier observed windows inside the preceding interval and the frozen history range. For +30s, 29 of its 31 preceding-phase predictions coincide with nonzero observed preceding-phase history; two do not. +10s has 12 regressions and 18 improvements versus LR here; +30s has 32 and 72. Carryover is an association, not a causal diagnosis, and some preceding-phase history accompanies correct predictions.\n")
    add("### Representative saved disagreements\n")
    add("Selection was frozen: first two scenario/time identities for each weak-phase one-forest-correct direction, plus first two new preceding-phase errors versus LR per forest. There is only one +10s-only reverse-shell case, so no second example is invented. These are inspectable examples, not a random sample or a causal feature-ablation experiment. The JSON stores all 21 counts for current, 10s history and 30s history for every selected example. Counts below are observed alert totals.\n")
    table(["Scenario / epoch second", "True phase", "LR / +10s / +30s prediction", "Current / history10 / history30 alerts"], [
        [f"{e['scenario']} / {e['window_start_epoch']}", e["true_proxy_label"], " / ".join(e["predictions"].values()),
         f"{e['current'][0]} / {e['history_10'][0]} / {e['history_30'][0]}"] for e in r["examples"]])
    add("Observed examples and bounded hypotheses:\n")
    add("- Fox `1642509830`: +10s alone recovers cracking with 3 current alerts, 2 in the last ten seconds and 15 in thirty. Older observations may push the thirty-second model toward dnsteal; this is a hypothesis, not proven by a count comparison.\n- Santos `1642418587`: +30s alone recovers webshell with 3 current alerts and 3,252 older alerts, all within the preceding phase; the ten-second history is zero. Prior-phase activity can accompany a correct transition prediction too.\n- Fox `1642507604`: both history totals are 64, yet only +10s gets network_scans correct. Equal observed histories do not imply equal fitted forests: their training feature values and learned splits differ. The discrepancy cannot be explained by extra historical alerts at this window.\n- Harrison `1644305381`: LR correctly predicts dirb, but both forests predict preceding wpscan. There are 278 current alerts, with 105/5,117 alerts from the preceding phase inside the 10s/30s histories. This supports a carryover association, not a claim that history caused the error.\n- Fox `1642508322`: LR and +10s recover dirb; +30s predicts preceding wpscan. Only 965 of the 5,225 thirty-second history alerts are inside the preceding interval; 3,617 ten-second history alerts already come from the current interval. History mixing is observable, but counts alone cannot establish the mechanism.\n")
    add("## Checks, provenance and reproduction\n")
    add(args.test_summary + "\n")
    add(f"The independent checker verified **{check['predictions_checked']:,} saved predictions**, **{check['metric_groups_checked']} metric populations**, **{check['paired_groups_checked']} paired populations**, **{check['examples_checked']} examples** and **{check['training_fold_audits_checked']} stored training audits**. It uses sklearn metrics, separately traversed intervals, boolean paired counts and direct preceding-interval sums instead of the diagnostic builder's calculations. All confusion matrices, correct counts, P/R/F1, scenario means, compositions and wrong destinations match. All 8,020 current vectors and 24,060 saved history vectors (including the prior 60s artifact as an integrity check, not another candidate) were independently reconstructed from 158,025 source windows. Existing scaler statistics and class weights match the held-out training partitions.\n")
    add("The tests cover manifest/configuration drift, renamed records and duplicate files, provenance-time overlaps, repeated native IDs, missing overlap checks, scenario isolation, shuffled/duplicate/missing predictions, training-only fitting/weighting, exact and fractional time boundaries, short intervals, gaps, rejected overlaps, unknown labels, unlabeled history, paired counts and corruption of reported metrics. Fixtures exercise safeguards only; they are not independent performance results.\n")
    add(f"Diagnostic reconstruction took **{r['total_wall_seconds']:.3f}s**, including frozen source hashing; independent validation took **{check['total_wall_seconds']:.3f}s**. These are shared-host wall times, not model-training or controlled performance benchmarks. Original full prediction file: **{r['prediction_source']['bytes']:,} bytes**, SHA-256 `{r['prediction_source']['sha256']}`. It was read without rewriting or duplicating it.\n")
    table(["Compact artifact", "Bytes", "Purpose"], [
        [name, Path("results", name).stat().st_size, purpose] for name, purpose in (
            ("frozen_candidates_v1.json", "Pre-discovery frozen configuration and source identities"),
            ("frozen_data_availability.json", "Local inventory, author-resource observations, admission status"),
            ("frozen_candidate_diagnostics.json", "Metrics, matrices, pairs, boundary populations, bounded examples"),
            ("frozen_candidate_validation.json", "Independent check receipt and implementation hashes"))])
    add("From the repository root, using the original ignored inputs and saved predictions:\n\n```bash\nPYTHONPATH=src .venv/bin/python scripts/freeze_candidates.py\nPYTHONPATH=src .venv/bin/python scripts/audit_frozen_data.py\nOPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \\\n  .venv/bin/python scripts/diagnose_frozen_candidates.py\nOPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \\\n  .venv/bin/python scripts/validate_frozen_candidates.py\nPYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \\\n  .venv/bin/python -m pytest -q\nPYTHONPATH=src .venv/bin/python scripts/report_frozen_candidates.py\n.venv/bin/python -m compileall -q src scripts tests\n.venv/bin/python -m pip check\ngit diff --check\n```\n")
    add("The report renderer does not run tests; optionally pass `--test-summary` with the actual observed test result. `freeze_candidates.py` verifies the existing manifest. A version or input hash mismatch fails closed; do not replace the freeze to make a mismatch pass. This audit needs the original 16 raw exports, label CSV, window JSONL, temporal NPZ, saved OOF predictions and tracked prior result/audit files. These inputs are not bundled into Git. A fresh checkout without them cannot reproduce full-data diagnostics from fixtures. Obtain the original artifacts matching the manifest hashes; the prior [temporal report](TEMPORAL_CONTEXT_COMPARISON.md#exact-reproduction-commands) explains rebuilding features/predictions if necessary. Put regenerated metric/audit reports under ignored output paths and preserve the frozen tracked references: timing fields can change file hashes even when predictions agree. A non-identical rebuild needs a separately documented reproduction audit, not a claim of byte-identical source provenance.\n")
    add("## Decision and remaining evidence needed\n")
    add("Retain **both** forests and current-only LR as frozen provisional candidates. +10s offers the higher observed overall accuracy and better network-scan behavior; +30s improves cracking and webshell recognition, but its reverse-shell recall gain costs precision and does not improve that phase's F1. Neither has adequate weak-phase coverage to justify deployment or card integration from this experiment.\n")
    add("The next concrete step is to obtain complete, provenance-documented **unused** scenarios with compatible detector exports and exact phase intervals, pass scenario/file/record/source-time overlap checks, then fit these same candidates on the eight development scenarios and evaluate once under the frozen policy. Do not use a renamed/source-split original scenario. Seek enough weak-phase and transition support to compare recall and incorrect phase assignments, while reporting unknown classes and excluded unlabeled counts. New scenarios—not another horizon search on these eight—would resolve whether the tradeoff generalizes.\n")
    add("Independent-test conclusion: **no independent validation performed**. Development-only conclusion: the prior counts are verified and the tradeoffs are better characterized. Temporal correlation, sparse reverse-shell/webshell support, scenario-wide rather than entity-scoped features, proxy-label ambiguity, uncertain sensor completeness and candidate-selection reuse remain unresolved. No statistical significance, calibrated risk, causal mechanism or deployment benefit is established. Incident cards, grouping, viewer and priority scoring were unchanged; no data/model binaries were added or pushed.\n")
    Path("results/FROZEN_CANDIDATE_VALIDATION.md").write_text("\n".join(lines))
    print("Wrote results/FROZEN_CANDIDATE_VALIDATION.md from checked metrics")


if __name__ == "__main__":
    main()
