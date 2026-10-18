"""Record the evidence-based diagnosis and freeze ONE representation before fitting.

This contains the reviewed qualitative findings. Regeneration is deterministic;
an existing protocol/report must match instead of being silently revised.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path

from triage.model_comparison import sha256
from triage.rich_features import detector_token
from triage.rich_checks import check_aminer_availability
from triage.load_data import iter_raw_records


def write_fixed(path, text):
    if path.exists() and path.read_text() != text:
        raise ValueError(f"Existing pre-fit artifact differs; investigate instead of overwriting: {path}")
    if not path.exists():
        path.write_text(text)


def main():
    root = Path.cwd()
    audit = json.loads(Path("results/rich_evidence_audit.json").read_text())
    examples = [json.loads(line) for line in Path("outputs/rich_features/inspection_examples.jsonl").read_text().splitlines()]
    schemas = json.loads(Path("outputs/rich_features/detector_schema_audit.json").read_text())
    tokens, local = {}, defaultdict(set)
    for row in schemas:
        token = detector_token(row["source"], row["fields"])
        item = tokens.setdefault(token, {"scenarios": set(), "count": 0, "descriptions": set()})
        item["scenarios"].update(row["by_scenario"])
        item["count"] += sum(row["by_scenario"].values())
        f = row["fields"]
        description = f["suricata"]["signature"] or f["wazuh_rule"]["description"] or f["aminer"]["AnalysisComponentType"]
        item["descriptions"].add(str(description))
        if row["source"] == "aminer":
            local[str(f["aminer"]["AnalysisComponentIdentifier"])].add((f["aminer"]["AnalysisComponentType"], f["aminer"]["AnalysisComponentName"]))
    scope = {"schema_profiles": len(schemas), "tokens": len(tokens),
        "tokens_single_scenario": sum(len(v["scenarios"]) == 1 for v in tokens.values()),
        "token_scope": {k: dict(v, scenarios=sorted(v["scenarios"]), descriptions=sorted(v["descriptions"])) for k, v in sorted(tokens.items())},
        "aminer_component_id_semantics": {k: sorted(v) for k, v in local.items()}}
    Path("results/rich_detector_scope.json").write_text(json.dumps(scope, indent=2) + "\n")
    time_counts = {}
    for scenario in audit["joins"]:
        count = 0
        for raw in iter_raw_records(root / f"data/raw/ait_ads/{scenario}_aminer.json"):
            check_aminer_availability(raw)
            count += 1
        time_counts[scenario] = count
    Path("results/rich_availability_audit.json").write_text(json.dumps({"checked": time_counts,
        "later_detection_or_batch_timestamps": 0, "meaning": "Event-time availability check, not measured delivery latency. Wazuh retains original @timestamp convention; replay-native alert IDs are excluded."}, indent=2) + "\n")
    lines = ["# Weak-phase evidence inspection and richer-feature rationale\n",
        "Recorded October 17, 2026, **before any enriched-model scores**. These eight scenarios are reused development data. The selection rule is versioned in [rich_inspection_protocol.json](rich_inspection_protocol.json). No labels or difficult windows were changed.\n",
        "## Population and reliable joins\n",
        "All 2,655,821 raw records were reconciled using the existing exact-raw deduplication rule: 585 original duplicates excluded, **2,655,236 retained alerts**, and all **158,025 current count vectors** reproduced. This includes the unchanged **8,020 labeled targets** and 150,005 unlabeled history windows. The old cards lack locators, so each scenario's full canonical evidence multiset (native ID, timestamp, source, event type, severity, exact message) was matched with multiplicity. No raw record was assigned merely from its native ID. No repeated normalized native IDs or ambiguous full canonical keys occurred among retained records in this run; fixtures explicitly exercise those cases. Raw AMiner.ID is a reporting-host identifier and was never used as an alert ID.\n",
        "The new ignored extracts carry source file, 1-based object position, original-payload SHA-256 and deterministic evidence reference. Identical legacy fields, if encountered later, remain a multiset ambiguity rather than an arbitrary one-to-one raw mapping. Full count-vector equality and exact canonical conservation guard the join. Predictions remain joined by (scenario, integer epoch second), with all alerts in [t,t+1) and all sources together.\n",
        "## Fixed sample and inspection scope\n",
        "For each weak phase and each category below, choose at most three eligible scenarios in the fixed order Harrison, Santos, Shaw, Fox, Russellmitchell, Wardbeck, Wheeler, Wilson. Within a scenario choose the smallest SHA-256 of [rich-inspection-v1,scenario,second]. Selection does not change after reading messages. All scenario availability counts, including unselected scenarios, are in [rich_evidence_audit.json](rich_evidence_audit.json). This intentionally emphasizes the known weak scenarios; it is not a random or representative population sample.\n",
        f"There are **{audit['unique_inspected_windows']} unique inspected windows**, **{audit['sampled_alerts_counted']} retained alerts counted**, and **{audit['profiles_inspected']} canonical/structured inspection profiles**. All profiles were enumerated; representative canonical messages and original logs were reviewed by detector type within each selected window, with additional raw examples available in the ignored extract. This is not a claim that every repeated original record was manually read. Up to two original records per exact profile are preserved. Overlapping sample strata share windows.\n",
        "| Phase | Selection category | Available windows | Selected windows |\n| --- | --- | ---: | ---: |"]
    for s in audit["strata"]:
        lines.append(f"| {s['phase']} | {s['category']} | {s['available']} | {s['inspected']} |")
    lines += ["\n## Findings observed before fitting\n",
        "1. **The broad count map discards distinctions that survive normalization.** All nine AMiner detector classes are collapsed into `type_aminer_detector`; entropy, new-path, frequency and CPU-deviation observations then look alike. Wazuh Dovecot success (9701), ClamAV updates (52507), and generic IDS events (20101) often become `type_other`. Wazuh 86601 wraps many Suricata signatures; rule ID alone cannot distinguish them. Structured gid/signature/revision adds that distinction without using the network endpoints.\n",
        "2. **Some distinguishing information exists only in original fields.** The canonical IDS message is just `IDS event.` while full_log includes a Suricata signature and endpoints. Canonical Wazuh event_type includes normalized/truncated raw text, often containing dates, users or addresses; it is not safe as an unrestricted categorical feature. Original AMiner messages contain web paths, random upload basenames, embedded epoch values, query parameters, domain names and IP addresses. A large free-text representation would need a separately specified sanitization experiment.\n",
        "3. **Correct phase agreement can accompany weak causal evidence.** Harrison webshell 1644306972, Santos webshell 1642418587 and reverse_shell 1642420691, and Shaw cracking 1643469297 and reverse_shell 1643469637 contain only three Dovecot-success alerts, yet +30s is correct. Harrison cracking 1644308799 is correctly classified from generic .biz DNS/IDS observations; a nearby cracking window with the same detector makeup is missed. These observations support a hypothesis of substantial unrelated concurrent activity, not confirmation that the interval labels are wrong.\n",
        "4. **There are plausible attack-related observations too.** Fox webshell 1642509509, Russellmitchell webshell 1642996754, Shaw webshell 1643467196 and Wheeler reverse_shell 1643565101 contain AMiner entropy observations for PHP upload requests with encoded query payloads. Russellmitchell reverse_shell 1642999045 combines entropy and frequency/count-cluster detectors. These fit the activity context more plausibly than generic mail events, but entropy itself cannot establish maliciousness or distinguish webshell from reverse shell. Payloads were inspected as text only, never executed or fetched.\n",
        "5. **Misses and incoming errors show the same ambiguity.** Santos cracking 1642419300 has only a ClamAV update; Shaw reverse_shell 1643469615 has an Apache internal dummy OPTIONS connection. Wrong scan/cracking assignments also occur on mail or ClamAV events. Shaw cracking 1643469293 is assigned reverse_shell on a CPU-average-change detector. The observed CPU change could be relevant to cracking, but this is a hypothesis; no label was replaced.\n",
        "## Selected family: structured detector identities in the current second\n",
        "Choose **one family**, categorical counts of source-qualified structured detector identities. Wazuh uses rule.id and, when present, wrapped Suricata gid/signature_id/rev. AMiner uses AnalysisComponentType only. Component numbers are configuration-local, not a universal detector namespace. Their name/type mappings are consistent in these eight exports, but that does not prove portability; excluding component numbers avoids relying on that assumption. AMiner detector class alone still merges contexts such as DNS entropy and Apache entropy, an explicit limitation.\n",
        f"The full-source schema review found {len(schemas)} metadata profiles and {len(tokens)} candidate detector identities, of which {scope['tokens_single_scenario']} occur in only one scenario. No selected qualified identity maps to conflicting observed descriptions/types. This is observed consistency in this dataset, not proof that rule configurations are universal. The metadata inventory is **not the fitted vocabulary**: each outer fold learns its vocabulary independently from labeled training windows only. Full inventory and per-token scenario scope are in [rich_detector_scope.json](rich_detector_scope.json).\n",
        "The family is deliberately conservative. No canonical message, full log, description, component name, persistence path, host, user, IP, session, source filename, native alert ID, absolute timestamp, scenario name or label enters the representation. Rule/signature numeric IDs accept only 1–10 decimal digits; AMiner types must be a bounded class-name string ending in Detector. Missing/invalid values become explicit source-qualified MISSING tokens; partially missing wrapped IDs have literal MISSING components. No numbers or attack content are stripped from stored originals. There is no text tokenizer or sanitization claim: free text is excluded entirely.\n",
        "Before scoring: cap learned categories at 128, require presence in at least two labeled **training windows**, rank by training-window frequency then lexical tie-break, and store final selected names in lexical order. Add six fixed columns: MISSING and UNKNOWN for Wazuh, AMiner and other. Unknown includes test-only and training-seen-but-filtered categories, separately counted in audits. Counts conserve current alerts. Unlabeled windows remain in existing temporal history but do not fit this supervised vocabulary. No IDF, feature selection by labels or dimensionality reduction.\n",
        "Use the original six requested configurations: LR current and +family; Forest+10s and +family; Forest+30s and +family. Add no history for the new family. Existing feature values/order and history arrays remain untouched. LR applies the original per-column log1p and training-only StandardScaler to old and appended count columns; old-column means/scales must match the reference. Forests keep raw counts. Model parameters, seed, class weighting and folds remain fixed. The forest's fixed sqrt max_features naturally sees a larger total width; this is disclosed rather than retuned.\n",
        f"AMiner event and detection timestamps were checked in all {sum(time_counts.values())} source records: no later-second batch or detection was found. Features use the established event-time completed-second convention, not replay IDs or observed wall-clock ingestion. Actual delivery latency is unmeasured. No future second, phase boundary or label contributes to new counts.\n",
        "## Exact-vector ambiguity (diagnostic only)\n",
        "| Existing feature set | Distinct vectors | Vectors shared across labels | Windows in those groups | Retrospective majority-label correct bound |\n| --- | ---: | ---: | ---: | ---: |"]
    for h, m in audit["ambiguity"].items():
        lines.append(f"| current + {h}s | {m['unique_vectors']} | {m['mixed_label_vectors']} | {m['windows_in_mixed_vectors']} | {m['majority_label_correct_upper_bound']}/{m['n']} |")
    lines += ["\nThe majority-label bound is a descriptive maximum for a deterministic mapping of those exact vectors on these combined data. It is not a cross-validation ceiling, fitted classifier, or proof of label error. Current-only ambiguity covers 940/959 cracking, 19/20 reverse-shell, 145/149 network-scan and 29/30 webshell windows. History reduces collisions without eliminating them.\n",
        "## Traceable selected-window ledger\n",
        "Each row summarizes all detector counts in one selected second. The locator identifies one representative; the complete profile/member locators and original fields remain in ignored `outputs/rich_features/inspection_examples.jsonl`. Source file hashes are frozen in the prior manifest. This small ledger commits no full raw records.\n",
        "| Scenario / second | True proxy label | LR / +10s / +30s | All detector counts | Representative source object; fingerprint prefix |\n| --- | --- | --- | --- | --- |"]
    for r in examples:
        counts = Counter()
        for p in r["profiles"]:
            counts[detector_token(p["profile"]["source"], p["profile"]["detector_fields"])] += p["count"]
        a = r["profiles"][0]["examples"][0]
        description = "; ".join(f"{k.replace('|', '/')} ×{v}" for k, v in sorted(counts.items()))
        lines.append(f"| {r['scenario']} / {r['window_start_epoch']} | {r['label']} | {' / '.join(r['predictions'].values())} | {description} | {Path(a['source_file']).name}:{a['source_record']}; {a['raw_fingerprint'][:16]} |")
    lines += ["\n## Reproduction and limits\n",
        "Run from the repository root with original ignored inputs and cards:\n\n```bash\nPYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/inspect_rich_evidence.py\nPYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_rich_experiment.py\n```\n",
        "The second command reproduces the reviewed narrative, schema/time audits and fixed protocol; it refuses to change an existing initial diagnosis or protocol. The all-source schema audit informs field semantics only, not a cross-fold vocabulary. Sample emphasis and reused development labels limit generalization. Structured IDs may still encode testbed behavior, generic detector alerts may be unrelated to the active attack, and AMiner types remain broad. Proceed with exactly this one representation; a poor result is a finding, not a reason to search variants until one wins.\n"]
    report_path = Path("results/RICH_FEATURE_ERROR_ANALYSIS.md")
    write_fixed(report_path, "\n".join(lines))
    manifest = json.loads(Path("results/frozen_candidates_v1.json").read_text())
    protocol = {"schema_version": 1, "date": "2026-10-17", "development_only": True,
        "frozen_before_enriched_scores": True, "family": "structured_detector_identity_v1",
        "initial_error_analysis_sha256": sha256(report_path), "sampling_protocol_sha256": sha256(Path("results/rich_inspection_protocol.json")),
        "frozen_reference_manifest_sha256": sha256(Path("results/frozen_candidates_v1.json")),
        "vocabulary": {"max_features": 128, "min_windows": 2},
        "vocabulary_fit": "Labeled training windows only; document frequency; frequency desc/lexical tie; lexical final order; six fixed missing/unknown source bins",
        "features": "Current second only: Wazuh numeric rule ID plus wrapped Suricata gid/sid/rev when present; AMiner detector class only; no free text or environment/native IDs",
        "preprocessing": "LR log1p and training-only per-column StandardScaler; original columns unchanged. Forest raw counts. Same model factory and training-only balanced weights.",
        "configurations": {"A": "lr_current", "B": "lr_current+family", "C": "forest_10s", "D": "forest_10s+family", "E": "forest_30s", "F": "forest_30s+family"},
        "model_parameters": manifest["candidates"], "versions": manifest["versions"],
        "evaluation": "Identical 8020 targets and eight whole-scenario outer folds; refit A/C/E and require exact prediction equality before accepting enriched results; no search",
        "metrics": ["correct/total", "accuracy", "pooled supported-class macro F1", "mean and individual scenario macro F1",
            "per-phase support, correct, predicted, precision, recall, F1", "confusion matrices", "fit/predict times", "dimensionality", "unseen frequency by held-out scenario",
            "paired corrections/regressions and wrong assignments by phase/scenario"],
        "interpretation": "Weak-phase corrections and regressions, precision tradeoffs and cross-scenario breadth; neither accuracy alone nor tiny F1 changes establish improvement or independent validation",
        "variants_tried": 1}
    write_fixed(Path("results/rich_feature_protocol.json"), json.dumps(protocol, indent=2) + "\n")
    print("Initial diagnosis and one feature-family protocol recorded; ready for the six fixed comparisons")


if __name__ == "__main__":
    main()
