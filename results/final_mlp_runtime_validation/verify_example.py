"""Compare a fresh demo.sh run with the frozen example and an independent API call."""
import hashlib
import importlib.metadata
import json
import os
import platform
import socket
import sys
from pathlib import Path

import numpy as np
from triage import final_mlp


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def save(path, value):
    with path.open("x") as stream:
        print(json.dumps(value, indent=2, allow_nan=False), file=stream)


def main(package, cli_path):
    package = package.resolve()
    example = package / "example"
    require(Path(final_mlp.__file__).resolve() == package / "src/triage/final_mlp.py",
            "API import is outside the extracted package")
    model = final_mlp.load_model(package)
    manifest = model["manifest"]
    require(platform.python_version() == manifest["python"], "Python version mismatch")
    targets = read_rows(example / "targets.jsonl")
    cli = read_rows(cli_path)
    saved = read_rows(example / "expected_prediction.jsonl")
    api = final_mlp.predict_records(model, final_mlp.jsonl_records(example / "alerts.jsonl"),
                                    targets, input_kind="complete-context")
    with cli_path.with_name("api.jsonl").open("x") as stream:
        for row in api:
            print(json.dumps(row, allow_nan=False), file=stream)
    tolerance = json.loads((package / "validation.json").read_text())["score_comparison_tolerance"]
    classes = json.loads((package / "class_labels.json").read_text())
    config = json.loads((package / "configuration.json").read_text())
    require(len(set(classes)) == len(classes) == 10, "Expected ten distinct classes")
    require(len(model["feature_names"]) == 160, "Expected 160 feature names")
    require(len(targets) > 0, "Missing example targets")
    checks = []
    for target, actual, other, expected in zip(targets, cli, api, saved, strict=True):
        t = target["second"]
        require(actual["scenario"] == target["scenario"], "Scenario mismatch")
        require((actual["history_start"], actual["history_end"], actual["target_start"],
                 actual["target_end"], actual["prediction_time"]) == (t-10, t, t, t+1, t+1),
                "Target, history, or prediction time mismatch")
        require(actual["model_version"] == expected["model_version"] == "final-mlp-v1", "Version mismatch")
        require(actual["predicted_phase"] == expected["predicted_phase"], "Saved phase mismatch")
        require(actual == other, "API and CLI output differ")
        scores, reference = actual["model_scores"], expected["model_scores"]
        require(list(scores) == list(reference) == classes, "Score class order mismatch")
        observed, baseline = [scores[k] for k in classes], [reference[k] for k in classes]
        np.testing.assert_allclose(observed, baseline, equal_nan=False, **tolerance)
        refs = actual["evidence_references"]
        require(refs and refs == expected["evidence_references"], "Missing or changed evidence references")
        availability = actual["feature_availability"]
        declaration = "input_completeness_declaration"
        require(availability[declaration] == "complete-context", "Input mode mismatch")
        require(expected["feature_availability"][declaration] == "complete-export", "Unexpected saved input mode")
        require(availability == {**expected["feature_availability"], declaration: "complete-context"},
                "Feature availability mismatch")
        require(set(availability["semantic_features"]) == set(config["additional_features"]),
                "Incomplete semantic features")
        checks.append(dict(scenario=target["scenario"], target=[t, t+1], history=[t-10, t],
                           prediction_time=t+1, phase=actual["predicted_phase"], scores=len(classes),
                           max_abs_delta_saved=max(abs(a-b) for a,b in zip(observed, baseline)),
                           max_abs_delta_cli_api=0, evidence_references=len(refs),
                           semantic_features=len(availability["semantic_features"])))
    save(cli_path.with_name("checks.json"), dict(
        passed=True, host=socket.gethostname(), platform=platform.platform(), python=platform.python_version(),
        executable=sys.executable, packages={k: importlib.metadata.version(k) for k in manifest["packages"]},
        threads={k: os.environ[k] for k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS")},
        manifest_sha256=hashlib.sha256((package/"manifest.json").read_bytes()).hexdigest(),
        verified_artifacts=len(manifest["artifact_sha256"]), verified_inference_sources=len(manifest["inference_source_sha256"]),
        bundle_types={k:type(model[k]).__name__ for k in ("estimator", "scaler", "vocabulary")},
        features=len(model["feature_names"]), tolerance=tolerance, targets=checks))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
