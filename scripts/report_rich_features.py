"""Render the one-family comparison from independently checked saved results."""
import argparse
from collections import Counter
import json
from pathlib import Path

from triage.model_comparison import sha256
from triage.frozen_spec import FOCUS_PHASES
from triage.rich_comparison import PAIRS

NAMES = {"A": "LR current", "B": "LR current + detector identities", "C": "Forest +10s",
         "D": "Forest +10s + detector identities", "E": "Forest +30s", "F": "Forest +30s + detector identities"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-summary", default="This renderer does not run tests; use the suite command below.")
    args = parser.parse_args()
    path = Path("results/rich_feature_comparison.json")
    r = json.loads(path.read_text())
    v = json.loads(Path("results/rich_feature_validation.json").read_text())
    audit = json.loads(Path("results/rich_evidence_audit.json").read_text())
    if not v["passed"] or v["metrics_sha256"] != sha256(path):
        raise ValueError("Independently validate the current saved results first")
    lines = []
    def add(s=""):
        lines.append(s)
    def table(headers, rows):
        add("| " + " | ".join(headers) + " |")
        add("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows:
            add("| " + " | ".join(map(str, row)) + " |")
        add()
    def f(n):
        return "—" if n is None else f"{n:.6f}"
    def correct(d):
        return f"{d['correct']}/{d.get('n', d.get('support'))}"
    entries = r["configurations"]
    scenarios = [fold["held_out_scenario"] for fold in r["outer_folds"]]
    add("# Weak-phase diagnosis and richer alert features: controlled comparison\n")
    add("Measured October 17, 2026. **One pre-specified feature family; development results only.** All eight scenarios already informed feature design and candidate selection. No new independent test set, tuning search, deployment choice or card integration occurred.\n")
    add("Structured current detector identities improve pooled macro F1 for all three models, with higher scenario macro F1 in 8/8 LR folds and 7/8 folds for each forest. They do **not** consistently improve weak-phase recognition: +10s cracking recall decreases, +30s reverse-shell recognition decreases, and forest network-scan gains concentrate in Harrison. The evidence supports retaining this as a useful but limited development experiment.\n")
    add("## Evidence and controls\n")
    add("The pre-fit [error analysis](RICH_FEATURE_ERROR_ANALYSIS.md) records the fixed selection rule, 48 inspected windows/263 alerts, raw-record locators, detector semantics and suspected evidence/label mismatches. All 2,655,236 retained alerts and 158,025 original current vectors were reconciled. Generic mail/ClamAV/DNS observations appear under multiple weak labels, including correctly classified windows. Original messages also contain meaningful detector distinctions alongside environment names, addresses, timestamps, random paths and encoded payloads. No examples were relabeled or removed.\n")
    add("The single family adds current-second categorical counts: source-qualified Wazuh rule IDs, wrapped Suricata gid/signature/revision, and AMiner detector classes. It excludes free text, component numbers, entities, native alert IDs, absolute time, filenames, scenario names and labels. All original records remain traceable. The full-source schema inventory checked semantics; **it was never used as the cross-validation vocabulary**. AMiner classes still merge contexts such as Apache and DNS entropy; component numbers are configuration-local even though their observed mappings are consistent here.\n")
    add("[rich_feature_protocol.json](rich_feature_protocol.json) was written after the initial evidence review and before enriched scores. For each held-out scenario, fit a vocabulary only on the other seven scenarios' labeled windows: minimum two training windows/category, cap 128, descending training-window frequency with lexical tie-breaks and lexical final ordering. Six fixed source-specific MISSING/UNKNOWN bins preserve missing/unseen counts. Training-seen but filtered categories and never-seen categories share an UNKNOWN column but have separate audit counts. No IDF or label-based selection.\n")
    add("All six configurations use exactly the original 8,020 targets, labels, scenario folds and paired sources. Historical 10s/30s count arrays are unchanged and still include unlabeled observations. New detector counts come **only from the current [t,t+1)**; no new historical family was added. AMiner batch/detection times pass current-second availability checks; real arrival latency remains unmeasured.\n")
    add("LR retains C=1, balanced weights, lbfgs, max_iter=5000 and seed 0. Each old and new count column gets log1p then a training-only StandardScaler; the original 21 columns' scaler statistics and transformed values are preserved. Forests retain 200 trees, depth 12, min_samples_leaf=2, max_features=sqrt, balanced weights, seed 0 and n_jobs=1 on raw counts. The effective sqrt feature-sampling width grows with additional columns; that is an intrinsic feature-count effect, not a parameter retune. No material preprocessing change required another control. All fits use one thread.\n")
    add("A/C/E were actually refitted, not merely copied into the table. Every one of their 24,060 predictions matches the saved references. Existing frozen manifests, results, source files and model/feature implementation files remain unchanged. New code/results use separate paths. Full configuration defaults, dependencies, class weights, scalers, vocabulary names/frequencies, fold identity hashes and implementation hashes are stored in the new JSON files.\n")
    add("## Overall results\n")
    table(["Config", "Model", "Correct / total", "Accuracy", "Pooled macro F1", "Mean scenario F1", "Columns", "Fit s", "Predict s"], [
        [c, NAMES[c], correct(e["pooled"]), f(e["pooled"]["accuracy"]), f(e["pooled"]["macro_f1_present_classes"]), f(e["mean_scenario_macro_f1"]),
         f"{min(x['feature_count'] for x in e['folds'])}–{max(x['feature_count'] for x in e['folds'])}", f(e["training_seconds"]), f(e["prediction_seconds"])] for c, e in entries.items()])
    table(["Matched comparison", "Δ correct", "Δ accuracy", "Δ pooled macro F1"], [[f"{old} → {new}", *[f(entries[new]["delta_vs_original"][k]) if k != "correct" else entries[new]["delta_vs_original"][k] for k in ("correct", "accuracy", "macro_f1_present_classes")]] for old, new in PAIRS])
    add("Macro F1 averages unrounded class F1 over positive true support, then rounds to six decimals; absent true classes have null P/R/F1 while their prediction columns remain. The mean scenario score is an unweighted mean of eight fold scores, distinct from pooled F1. Nearby windows are correlated, so no statistical-significance claim follows from these point estimates.\n")
    add("LR's pooled F1 gain accompanies 77 fewer correct windows: cracking improves by 102 but dnsteal loses 220, with 219 fewer correct windows in Harrison. Forest+10s gains 126 correct, including +106 dnsteal and +21 network scans while losing 15 cracking and two webshell windows. Forest+30s gains 183 correct, including +130 dnsteal and +33 dirb; its cracking gain is only two. Better accuracy is not equivalent to resolving weak phases.\n")
    add("## Per-phase correct counts and precision tradeoffs\n")
    table(["True phase", *[f"{old} → {new}" for old, new in PAIRS]], [[p, *[f"{entries[old]['phase_details'][p]['correct']} → {entries[new]['phase_details'][p]['correct']} / {entries[old]['phase_details'][p]['support']}" for old, new in PAIRS]] for p in r["classes"]])
    table(["Phase", "Config", "Correct / true", "Predicted count", "Precision", "Recall", "F1"], [
        [p, c, correct(e["phase_details"][p]), e["phase_details"][p]["predicted"], *[f(e["phase_details"][p][k]) for k in ("precision", "recall", "f1")]] for p in r["classes"] for c, e in entries.items()])
    add("- **Cracking:** enriched LR improves 5→107/959 but predicts cracking 494 times (387 wrong assignments, versus two originally). Its recall gain remains low in absolute terms. Forest+10s falls 86→71 correct despite improved precision; F1 falls 0.139497→0.125775. Forest+30s changes 146→148, with fewer wrong assignments (312→199), improving F1 mainly through precision.\n- **Reverse shell:** enriched LR changes 2→5/20 but 268 of 273 assignments are wrong. Forest+10s changes 5→6 with 74 wrong assignments versus 61; its precision slightly falls. Forest+30s falls 7→6 while still making 96 wrong assignments, so both recall and precision regress.\n- **Network scans:** forests improve 23→44 and 18→29/149, but wrong assignments also rise 193→285 and 208→231. The new distinctions recover some scans but do not make scan assignments reliable; enriched LR regresses 27→23.\n- **Webshell:** Forest+10s recognizes fewer windows (11→9/30), while F1 rises because wrong assignments shrink 224→55. Forest+30s improves 13→15 and reduces wrong assignments 98→44, raising precision to 0.254237; most assignments are still wrong.\n")
    add("### Corrections, regressions and destinations\n")
    table(["Pair", "True phase", "Both correct", "Corrected", "Regressed", "Both wrong", "Wrong incoming assignments before → after", "Corrected from", "Regressed to"], [
        [pair, p, m["both_correct"], m["corrected"], m["regressed"], m["both_wrong"], f"{m['old_wrong_assignments_into_phase']} → {m['new_wrong_assignments_into_phase']}",
         "; ".join(f"{k}:{v}" for k, v in m["corrected_from"].items()) or "none", "; ".join(f"{k}:{v}" for k, v in m["regressed_to"].items()) or "none"]
        for pair, populations in r["changes"].items() for p in FOCUS_PHASES for m in [populations["overall"][p]]])
    add("The four correctness cells sum to true-phase support and compare identical identities. Saved predictions retain every window for inspecting specific changes. `changes[pair][population][phase]` includes all phases and scenarios; `phase_details` stores all incorrect destination counts. No difficult target was dropped.\n")
    add("## Scenario breadth\n")
    table(["Scenario", *[f"{c}: correct / total; macro F1" for c in entries]], [[s, *[correct(m) + "; " + f(m["macro_f1_present_classes"]) for c in entries for m in [next(x["metrics"] for x in entries[c]["folds"] if x["held_out_scenario"] == s)]]] for s in scenarios])
    add("Scenario macro F1 gains are fairly broad (LR 8/8, each forest 7/8); Wheeler's forest macro F1 falls despite unchanged correct counts. Accuracy gains concentrate in Harrison: 96/126 net extra correct windows for +10s and 141/183 for +30s. Most of each forest's additional dnsteal recognition occurs there. These are mixed development gains rather than generalization evidence.\n")
    add("For weak phases, cells below give **corrected / regressed**, preserving changes that cancel in a net total:\n")
    table(["Scenario", "Phase", "A→B", "C→D", "E→F"], [[s, p, *[f"{r['changes'][old+'->'+new][s][p]['corrected']} / {r['changes'][old+'->'+new][s][p]['regressed']}" for old, new in PAIRS]] for s in scenarios for p in FOCUS_PHASES])
    add("Harrison supplies 85 of LR's 102 cracking corrections. It also supplies 22/24 of +10s' network-scan corrections and 9/12 of +30s' corrections. +10s loses 26 previously correct Harrison cracking windows and gains only ten; +30s loses 17 and gains eleven there. Its small pooled cracking net gain instead comes from mixed gains in several other scenarios. +30s webshell corrections occur in Shaw (one) and Wilson (two), offset by one Russellmitchell regression. Its reverse-shell regression is in Santos; +10s' single reverse-shell correction is in Shaw. Weak-phase benefits are more concentrated than the scenario-average F1 table suggests.\n")
    add("## Vocabulary, unseen observations and feature scope\n")
    table(["Held-out scenario", "Learned categories", "New columns including 6 bins", "Held-out alerts", "Never-seen alerts / windows", "Seen but filtered alerts", "Missing alerts"], [
        [x["held_out_scenario"], len(x["names"]) - 6, len(x["names"]), x["held_out"]["alerts"], f"{x['held_out']['unseen_alerts']} / {x['held_out']['windows_with_unseen']}", x["held_out"]["training_seen_but_filtered_alerts"], x["held_out"]["missing_alerts"]] for x in r["vocabulary_folds"]])
    add("New counts have 45–47 learned categories plus six fixed bins: 51–53 added columns, below the fixed maximum 134. Most held-out labeled alerts have known detector IDs. Wilson has four never-seen alerts in four windows; Russellmitchell and Wilson each have one alert in a training-seen category filtered by the two-window requirement. There are no missing selected detector fields in this labeled population; missing/unseen behavior is explicitly fixture-tested. Near-complete vocabulary overlap is a property of these related testbeds, not proof that a new deployment will have the same detectors. No union vocabulary was fitted.\n")
    add("Confusion matrices for all six configurations and all eight folds are in `configurations[letter].pooled.confusion_matrix` and `configurations[letter].folds[*].metrics.confusion_matrix` in [rich_feature_comparison.json](rich_feature_comparison.json). Rows are true labels; columns are predicted labels, in this shared order:\n\n```text\n" + ", ".join(r["classes"]) + "\n```\n")
    add("## Checks and runtime actually observed\n")
    add(args.test_summary + "\n")
    add(f"The independent checker recomputed all **{v['predictions_checked']:,} predictions**, **{v['metric_populations_checked']} pooled/fold metric populations**, eight fold vocabularies, training document frequencies, unknown/missing counts, scaler statistics and class weights. All three refitted originals equal their saved predictions exactly. Boolean comparisons independently verify corrections/regressions and wrong incoming assignments for every phase/scenario. It also re-fetched **{v['original_sample_records_refetched']} original source records by object position**, checked payload equality and fingerprints, reconciled all 48 sampled current windows, and checked event/detection times in all AMiner raw records. [rich_feature_validation.json](rich_feature_validation.json) records hashes and checks.\n")
    add("Tests cover canonical multiset joins with repeated native IDs and different raw detector records, exact current-second boundaries, separate scenario keys, deterministic sample selection, missing fields, training-only vocabulary ordering/frequency/caps, unknown and filtered categories, prohibited field exclusion, preserved LR preprocessing and training weights, future detector/batch rejection, paired error changes and complete six-configuration prediction coverage. Existing tests still verify original folds, feature history causality and frozen references.\n")
    add(f"The full raw/evidence reconciliation took **{audit['wall_seconds']:.3f}s**; the six-configuration comparison took **{r['wall_seconds']:.3f}s** including reference hashing/loading, fold encoding, fitting, prediction and scoring. Fit/predict times in the overall table sum eight folds and exclude vocabulary construction; per-fold vocabulary build times are saved separately. These are shared-host observations, not controlled speed benchmarks. All 48 full-data fits completed without captured warnings or fallback. No other feature family or hyperparameter variant was evaluated.\n")
    table(["Artifact", "Bytes", "Role"], [[str(p), p.stat().st_size, role] for p, role in [
        (Path("results/rich_feature_protocol.json"), "Pre-score configuration and initial-diagnosis hash"),
        (Path("results/rich_evidence_audit.json"), "Full conservation, samples, source-card hashes and vector ambiguity"),
        (Path("results/rich_detector_scope.json"), "Observed detector ID/description/scenario scope; never used as vocabulary"),
        (Path("results/rich_feature_comparison.json"), "Metrics, matrices, folds, vocabulary/scaler/weight audits, paired changes"),
        (Path("results/rich_feature_validation.json"), "Independent validation receipt"),
        (Path("outputs/rich_features/current_detector_observations.jsonl"), "Ignored joined current-second observations"),
        (Path("outputs/rich_features/inspection_examples.jsonl"), "Ignored traceable representative original evidence"),
        (Path("outputs/rich_features/predictions.jsonl"), "Ignored predictions for six configurations")]] )
    add("## Exact reproduction commands\n")
    add("Run from the repository root with the original raw exports, legacy cards, one-second table, temporal arrays and saved OOF references present. They remain Git-ignored. The previous frozen manifest checks their hashes and dependency versions.\n\n```bash\nPYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/inspect_rich_evidence.py\nPYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_rich_experiment.py\nOPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONPATH=src \\\n  .venv/bin/python scripts/compare_rich_features.py\nOPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src \\\n  .venv/bin/python scripts/validate_rich_features.py\nPYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \\\n  .venv/bin/python -m pytest -q\nPYTHONPATH=src .venv/bin/python scripts/report_rich_features.py\n.venv/bin/python -m compileall -q src scripts tests\n.venv/bin/python -m pip check\ngit diff --check\n```\n")
    add("The report renderer does not run tests; optionally pass `--test-summary` with the observed result. Preparation reproduces the reviewed diagnosis and refuses changes to the initial report/protocol. Runtime fields vary across runs. A missing or mismatched original input stops the full experiment rather than replacing it with synthetic results. See the earlier [temporal reproduction requirements](TEMPORAL_CONTEXT_COMPARISON.md#exact-reproduction-commands) for original artifacts; preserve all frozen references when rebuilding ignored inputs. No large source data or model binaries are committed.\n")
    add("## Interpretation, limitations and one next experiment\n")
    add("The hypothesis is partly supported: distinctions discarded by broad counts improve aggregate development scores without changing model families. The effect is not a general weak-phase solution, and a gain in F1 can reflect fewer predictions rather than more recovered windows. Both forests still miss most cracking/network-scan windows; the +30s reverse-shell regression matters even though pooled macro F1 rises. Retain the comparisons and their references without selecting a deployment model.\n")
    add("The eight scenarios informed inspection and design, repeated windows/history are correlated, and sparse classes have very small support. Event-time labels can describe the active attack while the retained alerts describe unrelated activity. Exact-vector collisions document feature ambiguity, not proven label errors. No unmatched window was labeled benign; no benign false-positive rate, malicious-alert detection rate, incident risk or causal improvement is established. The interpretation also depends on complete retained exports, detector-configuration consistency and unmeasured arrival latency.\n")
    add("**One next experiment:** within the same structured family, compare AMiner detector class alone against class plus a vetted semantic component context (for example Apache-request entropy versus DNS-domain entropy), with training-only vocabulary, current-second counts, fixed models and the same matched controls. Do not use numeric component IDs, raw names/paths or payload text as shortcuts. The inspected evidence shows these contexts are currently merged, and the remaining webshell/reverse-shell confusion makes this a specific, testable next question. It was **not run** in this milestone.\n")
    Path("results/RICH_FEATURE_COMPARISON.md").write_text("\n".join(lines))
    print("Wrote results/RICH_FEATURE_COMPARISON.md")


if __name__ == "__main__":
    main()
