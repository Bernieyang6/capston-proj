"""Run pre-specified Experiment A and validate/reuse historical Experiment B."""
import argparse
import json
from pathlib import Path
import platform
import subprocess

import numpy as np
import scipy
import sklearn
import threadpoolctl

from triage.completed_windows import build, evaluate
from triage.model_comparison import sha256, make_model
from validate_model_comparison import validate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=Path("configs/completed_window_protocol.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/completed_windows"))
    parser.add_argument("--result", type=Path, default=Path("results/completed_window_comparison.json"))
    args = parser.parse_args()
    if args.output_dir.exists() or args.result.exists():
        parser.error("Use new output paths to preserve completed runs")
    protocol = json.loads(args.protocol.read_text())
    for path, digest in protocol["inputs"].items():
        if sha256(Path(path)) != digest:
            raise ValueError(f"Frozen input changed: {path}")
    assert protocol["experiment_a"]["parameters"] == make_model("logistic_regression").get_params()
    for name, params in protocol["experiment_b"]["models"].items():
        assert params == make_model(name).get_params()
    # These files are read only; original predictions and timings remain historical.
    b = validate(Path("data/processed/windows_1s.jsonl"), Path("results/model_comparison.json"),
                 Path("outputs/model_comparison/predictions.jsonl"))
    reference = json.loads(Path("results/model_comparison.json").read_text())
    audit = build(Path("data/processed/windows_1s.jsonl"), Path("data/raw/ait_ads/labels.csv"), args.output_dir)
    result = {"status": "complete", "protocol": protocol, "protocol_sha256": sha256(args.protocol),
              "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "versions": {"python": platform.python_version(), "numpy": np.__version__,
                           "scipy": scipy.__version__, "sklearn": sklearn.__version__,
                           "threadpoolctl": threadpoolctl.__version__},
              "platform": platform.platform(), "feature_audit": audit,
              "experiment_b_reuse_validation": b, "experiment_a": {}}
    for duration, item in audit["durations"].items():
        result["experiment_a"][duration] = evaluate(Path(item["path"]),
            args.output_dir / f"predictions_{duration}s.jsonl", reference["classes"])
    new = result["experiment_a"]["1"]
    assert new["pooled"] == reference["models"]["logistic_regression"]["pooled"]
    for old, fresh in zip(reference["folds"], new["folds"], strict=True):
        assert old["held_out_scenario"] == fresh["held_out_scenario"]
        assert old["models"]["logistic_regression"]["metrics"] == fresh["metrics"]
    result["one_second_baseline_metrics_match"] = True
    sources = ["src/triage/completed_windows.py", "src/triage/model_comparison.py",
               "src/triage/ml_evaluation.py", "src/triage/ml_features.py", "src/triage/label.py",
               "scripts/compare_completed_windows.py", "scripts/validate_model_comparison.py"]
    result["code_sha256"] = {p: sha256(Path(p)) for p in sources}
    args.result.parent.mkdir(parents=True, exist_ok=True)
    args.result.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Wrote {args.result}")


if __name__ == "__main__":
    main()
