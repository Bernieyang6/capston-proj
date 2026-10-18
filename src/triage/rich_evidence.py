"""Trace retained one-second observations back to original detector payloads.

This module audits evidence, not labels or model features. No existing artifacts
are changed. Legacy cards have no record locators: equality is a multiset join,
never a claim of unique attribution based on a native alert ID.
"""
from collections import Counter, defaultdict
import gc
import hashlib
import json
from pathlib import Path
import time

import numpy as np

from triage.deduplicate import alert_fingerprint
from triage.frozen_spec import CANDIDATES, verify_manifest
from triage.frozen_validation import load_oof
from triage.load_data import iter_raw_records
from triage.ml_features import add_alert, empty_features, timestamp_second
from triage.normalize import normalize_alert
from triage.model_comparison import sha256

CANONICAL = ("alert_id", "timestamp", "source", "event_type", "severity", "message")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def canonical_key(alert):
    return digest([alert.get(k) for k in CANONICAL])


def consume_legacy(remaining, alert):
    """Consume one identical canonical record, retaining native-ID multiplicity."""
    key = canonical_key(alert)
    if remaining[key] <= 0:
        raise ValueError("Raw-to-retained canonical mismatch")
    remaining[key] -= 1
    return key


def detector_fields(raw):
    rule = raw.get("rule") or {}
    suricata = (raw.get("data") or {}).get("alert") or {}
    component = raw.get("AnalysisComponent") or {}
    return {"wazuh_rule": {k: rule.get(k) for k in ("id", "description", "groups")},
            "suricata": {k: suricata.get(k) for k in ("gid", "signature_id", "rev", "signature", "category")},
            "aminer": {k: component.get(k) for k in ("AnalysisComponentIdentifier", "AnalysisComponentType",
                "AnalysisComponentName", "Message", "PersistenceFileName")}}


def select_windows(expected, predictions, protocol):
    selected, strata = {}, []
    order = ("harrison", "santos", "shaw", "fox", "russellmitchell", "wardbeck", "wheeler", "wilson")
    for phase in protocol["phases"]:
        for category in protocol["categories"]:
            eligible = []
            for key, truth in expected.items():
                p10, p30 = predictions["forest_10s"][key], predictions["forest_30s"][key]
                conditions = {"forest30_correct": truth == phase and p30 == truth,
                    "forest30_missed": truth == phase and p30 != truth,
                    "forest30_wrong_into_phase": truth != phase and p30 == phase,
                    "forest10_only_correct": truth == phase and p10 == truth and p30 != truth,
                    "forest30_only_correct": truth == phase and p30 == truth and p10 != truth}
                if conditions[category]:
                    eligible.append(key)
            chosen = []
            by_scenario = {}
            for scenario in order:
                candidates = [k for k in eligible if k[0] == scenario]
                by_scenario[scenario] = len(candidates)
                if candidates and len(chosen) < 3:
                    chosen.append(min(candidates, key=lambda k: digest(["rich-inspection-v1", *k])))
            for key in chosen:
                selected.setdefault(key, []).append(f"{phase}/{category}")
            strata.append({"phase": phase, "category": category, "available": len(eligible),
                           "available_by_scenario": by_scenario, "inspected": len(chosen),
                           "selected": [list(k) for k in chosen]})
    return selected, strata


def ambiguity(data):
    results = {}
    for horizon in (0, 10, 30):
        x = data["current"] if not horizon else np.column_stack((data["current"], data[f"history_{horizon}"]))
        groups = defaultdict(Counter)
        for row, label in zip(x, data["labels"], strict=True):
            groups[tuple(row.tolist())][str(label)] += 1
        mixed = [counts for counts in groups.values() if len(counts) > 1]
        results[str(horizon)] = {"unique_vectors": len(groups), "mixed_label_vectors": len(mixed),
            "windows_in_mixed_vectors": sum(sum(c.values()) for c in mixed),
            "majority_label_correct_upper_bound": sum(max(c.values()) for c in groups.values()),
            "n": len(x), "mixed_label_window_composition": dict(sum(mixed, Counter()))}
    return results


def inspect_evidence(root: Path):
    started = time.perf_counter()
    manifest_path = root / "results/frozen_candidates_v1.json"
    manifest = json.loads(manifest_path.read_text())
    verify_manifest(manifest, root)
    protocol_path = root / "results/rich_inspection_protocol.json"
    protocol = json.loads(protocol_path.read_text())
    prior = json.loads((root / "results/temporal_context_comparison.json").read_text())
    data = np.load(root / "data/processed/temporal_context.npz", allow_pickle=False)
    expected = {(str(s), int(t)): str(y) for s, t, y in zip(data["scenarios"], data["window_start_epoch"], data["labels"], strict=True)}
    predictions = load_oof(root / "outputs/temporal_context/predictions.jsonl", expected, prior["folds"], manifest["development_scenarios"])
    selected, strata = select_windows(expected, predictions, protocol)
    original = defaultdict(dict)
    with (root / "data/processed/windows_1s.jsonl").open() as handle:
        for line in handle:
            r = json.loads(line)
            original[r["scenario"]][r["window_start_epoch"]] = r["features"]
    output_dir = root / "outputs/rich_features"
    output_dir.mkdir(parents=True, exist_ok=True)
    records_path = output_dir / "current_detector_observations.jsonl"
    samples_path = output_dir / "inspection_examples.jsonl"
    audits, schema = {}, {}
    sampled_profiles = defaultdict(dict)
    with records_path.open("w") as observations:
        for scenario in manifest["development_scenarios"]:
            # The legacy canonical multiset supplies an exact retained population
            # contract even when several original payloads have identical fields.
            cards_path = root / f"outputs/ait_ads/{scenario}_incidents.json"
            cards = json.loads(cards_path.read_text())
            legacy = Counter(canonical_key(e) for c in cards for e in c["evidence"])
            card_count = sum(legacy.values())
            card_hash = sha256(cards_path)
            del cards
            gc.collect()
            raw_seen, native_counts, canonical_counts = set(), Counter(), Counter()
            windows = defaultdict(empty_features)
            per_window = defaultdict(Counter)
            counts = Counter()
            for source in ("wazuh", "aminer"):
                source_path = root / f"data/raw/ait_ads/{scenario}_{source}.json"
                for position, raw in enumerate(iter_raw_records(source_path), 1):
                    counts["raw_records"] += 1
                    fingerprint = alert_fingerprint({"raw": raw})
                    if fingerprint in raw_seen:
                        counts["exact_duplicates_excluded_as_in_reference"] += 1
                        continue
                    raw_seen.add(fingerprint)
                    alert = normalize_alert(raw, source, scenario)
                    key = consume_legacy(legacy, alert)
                    canonical_counts[key] += 1
                    native_counts[(source, alert["alert_id"])] += 1
                    second = timestamp_second(alert["timestamp"])
                    add_alert(windows[second], alert)
                    fields = detector_fields(raw)
                    # Collect schemas for observation only; not a feature vocabulary.
                    field_key = json.dumps([source, fields], sort_keys=True, separators=(",", ":"))
                    item = schema.setdefault(field_key, {"source": source, "fields": fields, "by_scenario": Counter()})
                    item["by_scenario"][scenario] += 1
                    identity = (scenario, second)
                    if identity in expected:
                        per_window[second][field_key] += 1
                        counts["labeled_retained_alerts"] += 1
                    if identity in selected:
                        profile = {k: alert[k] for k in ("source", "event_type", "severity", "message")}
                        profile["detector_fields"] = fields
                        profile_key = digest(profile)
                        entry = sampled_profiles[identity].setdefault(profile_key, {"profile": profile, "count": 0, "examples": []})
                        entry["count"] += 1
                        if len(entry["examples"]) < 2:
                            entry["examples"].append({"source_file": str(source_path.relative_to(root)), "source_record": position,
                                "raw_fingerprint": fingerprint, "canonical_key": key,
                                "evidence_ref": "evidence-" + hashlib.sha256(json.dumps((scenario, fingerprint), separators=(",", ":")).encode()).hexdigest(),
                                "canonical": {k: alert[k] for k in CANONICAL}, "raw": raw})
            if any(legacy.values()) or dict(windows) != original[scenario]:
                raise ValueError(f"Retained evidence or full current feature values differ: {scenario}")
            for second, features in sorted(per_window.items()):
                observations.write(json.dumps({"scenario": scenario, "window_start_epoch": second,
                    "detectors": [{"source": json.loads(k)[0], "fields": json.loads(k)[1], "count": n}
                                  for k, n in sorted(features.items())]}, separators=(",", ":")) + "\n")
            audits[scenario] = {**dict(counts), "retained_alerts": card_count, "window_count": len(windows),
                "canonical_multiset_match": True, "all_current_vectors_match": True,
                "repeated_native_id_groups": sum(n > 1 for n in native_counts.values()),
                "ambiguous_canonical_groups": sum(n > 1 for n in canonical_counts.values()),
                "cards_sha256": card_hash}
            print(f"{scenario}: verified {card_count} retained alerts and {len(windows)} windows", flush=True)
    with samples_path.open("w") as out:
        for key, reasons in sorted(selected.items()):
            profiles = list(sampled_profiles[key].values())
            profiles.sort(key=lambda p: (-p["count"], digest(p["profile"])))
            total = sum(p["count"] for p in profiles)
            if total != original[key[0]][key[1]][0]:
                raise ValueError("Incomplete sampled window evidence")
            out.write(json.dumps({"scenario": key[0], "window_start_epoch": key[1], "label": expected[key],
                "predictions": {n: p[key] for n, p in predictions.items()}, "selection_reasons": reasons,
                "alert_count": total, "profiles": profiles}, separators=(",", ":")) + "\n")
    schema_path = output_dir / "detector_schema_audit.json"
    schema_path.write_text(json.dumps(list(schema.values()), indent=2) + "\n")
    result = {"schema_version": 1, "development_only": True, "protocol_sha256": sha256(protocol_path),
        "frozen_manifest_sha256": sha256(manifest_path), "strata": strata, "unique_inspected_windows": len(selected),
        "sampled_alerts_counted": sum(sum(p["count"] for p in profiles.values()) for profiles in sampled_profiles.values()),
        "profiles_inspected": sum(len(p) for p in sampled_profiles.values()), "joins": audits,
        "ambiguity": ambiguity(data), "artifacts": {str(p.relative_to(root)): {"sha256": sha256(p), "bytes": p.stat().st_size}
            for p in (records_path, samples_path, schema_path)}, "wall_seconds": time.perf_counter() - started}
    (root / "results/rich_evidence_audit.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
