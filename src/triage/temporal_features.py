"""Elapsed-time history of alert counts; no labels enter history construction."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import time

import numpy as np

from triage.ml_features import FEATURE_NAMES
from triage.model_comparison import load_windows, sha256


HORIZONS = (10, 30, 60)


def feature_names(horizon: int) -> list[str]:
    if horizon not in (0, *HORIZONS):
        raise ValueError("Supported horizons are 0, 10, 30, 60 seconds")
    return list(FEATURE_NAMES) + ([f"past_{horizon}s_sum_{name}" for name in FEATURE_NAMES] if horizon else [])


def array_digest(values: np.ndarray) -> str:
    """Hash shape, dtype and values, avoiding pickle or object-array addresses."""
    contiguous = np.ascontiguousarray(values)
    digest = hashlib.sha256(str((contiguous.shape, contiguous.dtype.str)).encode())
    digest.update(contiguous.tobytes())
    return digest.hexdigest()


def historical_sums(scenarios: list[str], seconds: np.ndarray, counts: np.ndarray,
                    horizons: tuple[int, ...] = HORIZONS) -> tuple[dict[int, np.ndarray], dict]:
    """Prefix sums + timestamp search; return rows in their original input order.

    Prefix at i excludes row i; left search includes t-H. Missing seconds add
    nothing under the complete-export assumption. Scenario prefixes are separate.
    Labels are deliberately not accepted by this function.
    """
    if counts.ndim != 2 or len(scenarios) != len(seconds) or len(seconds) != len(counts):
        raise ValueError("Mismatched scenario, timestamp, and count arrays")
    if any(type(h) is not int or h <= 0 for h in horizons) or len(set(horizons)) != len(horizons):
        raise ValueError("History horizons must be distinct positive integer seconds")
    if (not np.issubdtype(counts.dtype, np.integer) or np.any(counts < 0)
            or not np.issubdtype(seconds.dtype, np.integer)):
        raise ValueError("History requires integer timestamps and nonnegative integer counts")
    histories = {h: np.zeros_like(counts, dtype=np.int64) for h in horizons}
    audit = {"shared_prefix_seconds": 0.0, "horizon_seconds": {str(h): 0.0 for h in horizons}, "scenarios": {}}
    positions = {}
    for i, scenario in enumerate(scenarios):
        positions.setdefault(scenario, []).append(i)
    for scenario, indices in sorted(positions.items()):
        started = time.perf_counter()
        order = np.asarray(indices)[np.argsort(seconds[indices], kind="stable")]
        ordered_seconds = seconds[order]
        if np.any(np.diff(ordered_seconds) <= 0):
            raise ValueError(f"Duplicate window timestamp in {scenario}")
        prefix = np.vstack([np.zeros((1, counts.shape[1]), dtype=np.int64),
                            np.cumsum(counts[order], axis=0, dtype=np.int64)])
        if np.any(np.diff(prefix, axis=0) < 0):
            raise ValueError("Integer overflow in historical count sums")
        audit["shared_prefix_seconds"] += time.perf_counter() - started
        audit["scenarios"][scenario] = {
            "all_windows": len(order), "first_observed_second": int(ordered_seconds[0]),
            "last_observed_second": int(ordered_seconds[-1]),
            "partial_history_windows": {},
        }
        for horizon in horizons:
            started = time.perf_counter()
            left = np.searchsorted(ordered_seconds, ordered_seconds - horizon, side="left")
            histories[horizon][order] = prefix[:-1] - prefix[left]
            audit["horizon_seconds"][str(horizon)] += time.perf_counter() - started
            audit["scenarios"][scenario]["partial_history_windows"][str(horizon)] = int(
                np.sum(ordered_seconds - horizon < ordered_seconds[0]))
    return histories, audit


def build_temporal_features(windows_path: Path, output_path: Path, input_kind: str) -> dict:
    """Read all windows before selecting labeled output rows; preserve old files."""
    if input_kind not in ("complete-export", "fixture"):
        raise ValueError("Incomplete/truncated exports cannot establish zero-count missing seconds; supply a complete export or explicitly labeled fixture")
    if windows_path.resolve() == output_path.resolve():
        raise ValueError("Temporal output must not overwrite the original window table")
    started = time.perf_counter()
    original = load_windows(windows_path)  # Validates every row, including unlabeled rows.
    rows = [json.loads(line) for line in windows_path.open(encoding="utf-8")]
    scenarios = [row["scenario"] for row in rows]
    seconds = np.asarray([row["window_start_epoch"] for row in rows], dtype=np.int64)
    counts = np.asarray([row["features"] for row in rows], dtype=np.int64)
    selected = np.asarray([i for i, row in enumerate(rows) if row["label"] is not None], dtype=np.int64)
    labels = [rows[i]["label"] for i in selected]
    load_seconds = time.perf_counter() - started
    started_history = time.perf_counter()
    histories, history_audit = historical_sums(scenarios, seconds, counts)
    history_seconds = time.perf_counter() - started_history
    arrays = {
        "scenarios": np.asarray(scenarios)[selected], "window_start_epoch": seconds[selected],
        "labels": np.asarray(labels), "current": counts[selected],
        **{f"history_{h}": values[selected] for h, values in histories.items()},
    }
    if (arrays["scenarios"].tolist() != original.scenarios
            or arrays["window_start_epoch"].tolist() != original.identifiers
            or labels != original.labels or not np.array_equal(arrays["current"], original.x)):
        raise ValueError("Current-window identities, labels, or feature values changed")
    identity_rows = list(zip(original.scenarios, original.identifiers, original.labels, strict=True))
    audit = {
        "input_kind": input_kind, "windows_path": str(windows_path), "windows_sha256": sha256(windows_path),
        "definition": "Current [t,t+1) plus same-scenario historical feature sums [t-H,t), H=10/30/60 seconds. Include t-H; exclude t and all future windows.",
        "missing_seconds": "Absent seconds are zero only under the declared complete alert-export (or controlled fixture) assumption; incomplete/truncated inputs are unsupported, not proof of inactivity.",
        "partial_history": "Use available prior windows only; no borrowing or rescaling. Partial flags are relative to earliest observed window, not a verified collection start, and are audit metadata only.",
        "all_windows": len(rows), "labeled_windows": len(selected), "unlabeled_history_windows": len(rows) - len(selected),
        "window_population": dict(Counter(row["label"] or "unlabeled" for row in rows)),
        "current_identity_labels_features_equal_existing_loader": True,
        "evaluation_identity_labels_sha256": hashlib.sha256(json.dumps(identity_rows).encode()).hexdigest(),
        "array_sha256": {key: array_digest(value) for key, value in arrays.items()},
        "feature_sets": {str(h): feature_names(h) for h in (0, *HORIZONS)},
        "load_and_validation_seconds": load_seconds, "history_construction_seconds": history_seconds,
        **history_audit,
    }
    for scenario, item in audit["scenarios"].items():
        times = arrays["window_start_epoch"][arrays["scenarios"] == scenario]
        item["partial_history_labeled_windows"] = {str(h): int(np.sum(times - h < item["first_observed_second"])) for h in HORIZONS}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    serialization_start = time.perf_counter()
    temporary = output_path.with_suffix(output_path.suffix + ".partial")
    with temporary.open("wb") as handle:
        np.savez_compressed(handle, **arrays)
    temporary.replace(output_path)
    audit["serialization_seconds"] = time.perf_counter() - serialization_start
    audit["total_feature_build_seconds"] = time.perf_counter() - started
    audit["artifact"] = {"path": str(output_path), "bytes": output_path.stat().st_size, "sha256": sha256(output_path)}
    return audit


def load_temporal_features(path: Path, audit: dict) -> dict[str, np.ndarray]:
    if sha256(path) != audit["artifact"]["sha256"]:
        raise ValueError("Temporal feature artifact hash differs from its audit")
    with np.load(path, allow_pickle=False) as data:
        arrays = {key: data[key] for key in data.files}
    if {key: array_digest(value) for key, value in arrays.items()} != audit["array_sha256"]:
        raise ValueError("Temporal feature arrays differ from their audit")
    return arrays
