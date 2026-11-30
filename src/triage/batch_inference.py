"""Score one scenario in a separate interpreter using only the shipped MLP package."""
from itertools import batched
import json
from pathlib import Path
import sys

from triage.final_mlp import build_context, load_model, predict_context


def main(package):
    model = load_model(package)
    context = build_context(map(json.loads, sys.stdin.buffer), input_kind="complete-export")
    targets = (dict(scenario=scenario, second=second) for scenario, second in context["seconds"])
    for chunk in batched(targets, 512):
        for row in predict_context(model, context, chunk):
            # The UI indexes all current records through the incident evidence pages.
            # Keep one score vector per target rather than duplicating sampled history.
            fields = ("target_start", "prediction_time", "predicted_phase", "model_scores")
            print(json.dumps({key: row[key] for key in fields}, separators=(",", ":")))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
