"""Inspect reusable metadata and freeze one semantic experiment before scoring."""
from collections import Counter
import json
from pathlib import Path
import time

from triage.aminer_context import RULES, CLASSES, FIXED, semantic_context
from triage.aminer_experiment import load_reused, PROTOCOL, IMPLEMENTATION
from triage.deduplicate import alert_fingerprint
from triage.load_data import iter_raw_records
from triage.model_comparison import sha256
from triage.rich_evidence import detector_fields


def fixed(path, value):
    if path.exists() and path.read_text() != value:
        raise ValueError(f"Refusing to overwrite frozen artifact: {path}")
    path.write_text(value)


def prepare(root):
    start = time.perf_counter()
    manifest, rich, data, identities, _, rows, _ = load_reused(root)
    profiles = [p for p in json.loads((root / "outputs/rich_features/detector_schema_audit.json").read_text()) if p["source"] == "aminer"]
    # Select by metadata only, never labels or new predictions. Reuse an existing
    # representative first; fetch first Fox record only for unrepresented names.
    representatives = {}
    for line in (root / "outputs/rich_features/inspection_examples.jsonl").read_text().splitlines():
        for profile in json.loads(line)["profiles"]:
            if profile["profile"]["source"] == "aminer":
                for e in profile["examples"]:
                    name = e["raw"]["AnalysisComponent"]["AnalysisComponentName"]
                    representatives.setdefault(name, dict(e, reused=True))
    wanted = {p["fields"]["aminer"]["AnalysisComponentName"] for p in profiles} - representatives.keys()
    raw_scanned = 0
    if wanted:
        for position, raw in enumerate(iter_raw_records(root / "data/raw/ait_ads/fox_aminer.json"), 1):
            raw_scanned += 1
            name = raw["AnalysisComponent"]["AnalysisComponentName"]
            if name in wanted:
                representatives[name] = {"source_file": "data/raw/ait_ads/fox_aminer.json", "source_record": position,
                    "raw_fingerprint": alert_fingerprint({"raw": raw}), "raw": raw, "reused": False}
                wanted.remove(name)
            if not wanted:
                break
    if wanted:
        raise ValueError(f"Unrepresented metadata remains: {wanted}")
    output = root / "outputs/aminer_context"
    output.mkdir(parents=True, exist_ok=True)
    sample_path = output / "mapping_examples.jsonl"
    sample_path.write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for _, e in sorted(representatives.items())))
    inventory, summary = [], Counter()
    for p in profiles:
        a = p["fields"]["aminer"]
        context = semantic_context(p["fields"])
        e = representatives[a["AnalysisComponentName"]]
        raw = e["raw"]
        inventory.append({"detector": a["AnalysisComponentType"], "description": a["AnalysisComponentName"],
            "persistence": a["PersistenceFileName"], "context": context, "by_scenario": p["by_scenario"],
            "reference": {k: e[k] for k in ("source_file", "source_record", "raw_fingerprint", "reused")}})
        summary[context] += sum(p["by_scenario"].values())
        # Emit only semantic/parser metadata during inspection, never log values.
        print(a["AnalysisComponentType"], context, e["source_file"], e["source_record"],
              json.dumps({k: raw["AnalysisComponent"].get(k) for k in ("AffectedLogAtomPaths",)})[:650], flush=True)
    target_counts = Counter()
    for row in rows:
        for token, n in row.items():
            target_counts[token.split("|")[1]] += n
    audit = {"schema_version": 1, "metadata_profiles": len(profiles), "component_descriptions": len(representatives),
        "all_profile_scenario_coverage": {str(n): sum(len(p["by_scenario"]) == n for p in profiles) for n in range(1, 9)},
        "full_inventory_context_alerts": dict(summary), "target_context_alerts": dict(target_counts),
        "target_windows_with_aminer": sum(bool(r) for r in rows), "profiles": inventory,
        "representatives_reused": sum(e["reused"] for e in representatives.values()),
        "additional_representatives": sum(not e["reused"] for e in representatives.values()),
        "additional_raw_objects_scanned": raw_scanned, "mapping_examples_sha256": sha256(sample_path)}
    audit_path = root / "results/aminer_context_mapping_audit.json"
    fixed(audit_path, json.dumps(audit, indent=2) + "\n")
    text = """# AMiner semantic context: pre-score analysis

Recorded October 18, 2026, before semantic-context scoring. Development evidence only: all eight scenarios have informed earlier work. No new labels, selection search or final-validation claim.

## Reused evidence and the remaining distinction

The rich experiment preserved Wazuh/Suricata identities but represented AMiner only by detector class. EntropyDetector therefore merges Apache request/referer/user-agent entropy and DNS-domain entropy. Charset, event frequency/count and new-value detectors also span different monitored contexts. These distinctions describe what is monitored, not which attack happened.

Reuse the hash-verified current-window detector observations, original 48-window evidence extract and full metadata inventory, temporal NPZ (8,020 target identities and existing histories), frozen configurations/folds, saved B/D/F predictions, and rich validation receipt. Full source/implementation hashes are checked using the original strict verifier; no evidence rebuild, original report regeneration or reference model fit occurs. Prior availability checks of 55,558 AMiner raw records are reused because the source hashes and extraction code match. Arrival latency remains unmeasured.

## Fixed mapping and supporting evidence

Only `AnalysisComponent.AnalysisComponentType`, `AnalysisComponentName`, and `PersistenceFileName` affect the new extractor. An exact vetted description/type maps to one of **web**, **dns**, **audit**, **system_cpu**. Exact persistence basenames corroborate configuration meaning; they are never emitted as features. The neutral `Default` basename supplies no independent evidence. There is no substring matching, path stripping, payload tokenization or learned full-dataset vocabulary.

The table below lists every observed metadata profile and a representative original object. Additional originals were fetched only for descriptions absent from the existing inspection extract: choose the first matching Fox object, without using attack labels or new scores. Source-file hashes are frozen; full SHA-256 fingerprints and per-scenario profile counts are in `aminer_context_mapping_audit.json`; raw examples remain ignored in `outputs/aminer_context/mapping_examples.jsonl`. Parser paths in those originals corroborate the monitored variables: `/model/fm/request/request` for web entropy, `/model/type/query/domain` and reply/forwarded domain paths for DNS, audit record fields for audit combinations, and `/model/system/cpu/...` for CPU measurements. These parser paths were inspected, but are not model inputs. Local component numbers are ignored.

Mail was a candidate, but there is no dedicated mail description in this inventory. The generic `NewMatchPathDetector` name says only “New event type”; its events span parser contexts. It remains **unknown**, including when an individual raw log appears recognizable. We do not infer a class from arbitrary filenames or message values. Audit subtypes such as service_stop are collapsed to **audit**; the subtype (which overlaps an attack-phase name) never enters the new representation. All emitted names come from a fixed class/context allowlist, not environment identifiers.

Missing descriptions map to **missing**. Unrecognized names, types or nonempty persistence values map to **unknown**. A vetted description with mismatched detector type, or a known persistence basename asserting another class/context, maps to **ambiguous**. Missing persistence is allowed if description/type suffice. No ambiguous or missing contexts were observed in the saved inventory; tests cover them. All 35 metadata profiles occur in all eight scenarios; this observed consistency does not establish portability to other configurations.

| Detector | Exact description | Persistence metadata | Context | Source object; fingerprint prefix |
| --- | --- | --- | --- | --- |
"""
    for p in inventory:
        e = p["reference"]
        text += f'| {p["detector"]} | {p["description"]} | `{p["persistence"]}` | {p["context"]} | {Path(e["source_file"]).name}:{e["source_record"]}; {e["raw_fingerprint"][:16]} |\n'
    text += f"""
There are {len(profiles)} profiles / {len(representatives)} component descriptions. Reused {audit['representatives_reused']} representatives; fetched {audit['additional_representatives']} additional representatives while reading {raw_scanned} Fox objects (not rebuilding alerts). Full-inventory context counts: `{dict(summary)}`. Target counts: `{dict(target_counts)}` across {audit['target_windows_with_aminer']} AMiner-containing windows. Counts refer to retained alert records, not the number of batched log lines inside an alert.

## Predefined experiment

Append current-second `detector class × semantic context` counts to the unchanged enriched references B/D/F. Preserve the old AMiner class counts and all Wazuh, Suricata, broad current and historical columns. Each AMiner alert contributes once; no new semantic history. Fixed unresolved bins retain class × missing/unknown/ambiguous; unseen recognized combinations use one UNSEEN bin. Fit recognized combination vocabulary on labeled training windows only (minimum two windows, cap 64, frequency descending then lexical tie-break, final lexical order). Nine vetted classes plus a MISSING class bound dimensions; there are 31 fixed unresolved/OOV columns. The observed schema inventory is not the fold vocabulary.

Fit only three new variants × eight whole-scenario folds with original model parameters, balanced weights, seed zero and one thread. LR retains per-column log1p and training-only scaling, including identical scaling of every old rich column. Forest keeps raw counts and max_features=sqrt; effective sampling width changes when columns are added. Reuse exact saved reference predictions.

Score pooled and each scenario with the original present-true-class macro-F1 convention, all per-phase counts/P/R/F1 and ordered confusion matrices. Report all four paired correctness outcomes and wrong assignments into weak phases. Predefine slices: with AMiner; without AMiner; recognized-only; unresolved-only (missing/unknown/ambiguous); mixed recognized/unresolved. These partition the AMiner population without double counting. Model refitting may change predictions on zero-AMiner windows.

For each model × weak phase × corrected/regressed direction, select the minimum SHA-256 of `[aminer-context-v1,scenario,second]` among eligible AMiner-containing windows; record availability and actual context counts. Empty strata remain visible. Mapping rules cannot change based on new scores. Inspect breadth and precision tradeoffs before recommending one follow-up.

Attack-time labels are proxies; generic activity in an interval need not be caused by the attack. No relabeling/removal; unmatched windows stay unlabeled, never benign. No claim of confirmed malicious-alert detection or benign false-positive rate. The experiment tests added representation only, not production readiness.
"""
    analysis_path = root / "results/AMINER_CONTEXT_ANALYSIS.md"
    fixed(analysis_path, text)
    inputs = ["results/RICH_FEATURE_ERROR_ANALYSIS.md", "results/RICH_FEATURE_COMPARISON.md",
        "results/rich_feature_protocol.json", "results/rich_feature_validation.json", "results/rich_feature_comparison.json",
        "results/rich_evidence_audit.json", "results/rich_availability_audit.json", "results/rich_detector_scope.json",
        "results/frozen_candidates_v1.json", "results/temporal_feature_audit.json", "data/processed/temporal_context.npz",
        "outputs/rich_features/current_detector_observations.jsonl", "outputs/rich_features/detector_schema_audit.json",
        "outputs/rich_features/inspection_examples.jsonl", "outputs/rich_features/predictions.jsonl",
        "results/AMINER_CONTEXT_ANALYSIS.md", "results/aminer_context_mapping_audit.json", *IMPLEMENTATION]
    protocol = {"schema_version": 1, "date": "2026-10-18", "development_only": True, "frozen_before_scores": True,
        "family": "aminer_class_x_semantic_context_v1", "mapping_rules": RULES, "classes": CLASSES,
        "vocabulary": {"max_features": 64, "min_windows": 2}, "fixed_names": FIXED,
        "allowed_fields": ["AnalysisComponentType", "AnalysisComponentName", "PersistenceFileName"],
        "mapping_policy": "Exact vetted description/type required; missing description=missing; unrecognized metadata=unknown; known contradictory type/context=ambiguous. No component ID, arbitrary string, payload, path or label features.",
        "features": "Append current [t,t+1) AMiner class/context counts only; all rich and temporal columns preserved",
        "preprocessing": "Original log1p/train-only per-column StandardScaler for LR; raw forest counts; old column scaler equality checked",
        "model_configurations": manifest["candidates"], "reference_configurations": ["B", "D", "F"],
        "new_configurations": ["B_context", "D_context", "F_context"], "thread_limit": 1,
        "evaluation": {"targets": 8020, "folds": rich["outer_folds"], "class_order": rich["classes"],
            "macro_f1": "Mean over positive true support; absent true-class P/R/F1 null; pooled distinct from mean scenario",
            "metrics": "Correct/total, accuracy, per-phase predicted counts/P/R/F1, ordered confusion matrices, timing, dimensions, context and vocabulary unknown rates; paired four-way correctness and incoming errors"},
        "slices": ["with_aminer", "without_aminer", "recognized_only", "unresolved_only", "mixed_context"],
        "example_selection": "Each model/weak true phase/corrected or regressed: minimum SHA256([aminer-context-v1,scenario,second]) among AMiner-containing windows; count all eligible",
        "identities": {p: sha256(root / p) for p in inputs}, "variants_tried": 1}
    fixed(root / PROTOCOL, json.dumps(protocol, indent=2) + "\n")
    print(json.dumps({"prepared": True, "seconds": time.perf_counter() - start, "target_context_counts": dict(target_counts),
                      "new_raw_representatives": audit["additional_representatives"]}), flush=True)


if __name__ == "__main__":
    prepare(Path.cwd())
