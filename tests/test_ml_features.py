"""Focused checks for window labels, source-time features, and fold isolation."""

from __future__ import annotations

import json
import importlib.util
from pathlib import Path

from triage.ml_features import FEATURE_NAMES, add_alert, empty_features, window_label


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _script(name: str):
    spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_short_phase_boundaries_and_unknown_windows() -> None:
    intervals = {"fox": [(100.0, 102.0, "service_stop"), (102.0, 105.0, "dnsteal")]}
    assert window_label("fox", 100, intervals) == "service_stop"
    assert window_label("fox", 101, intervals) == "service_stop"
    assert window_label("fox", 102, intervals) == "dnsteal"
    assert window_label("fox", 104, intervals) == "dnsteal"
    assert window_label("fox", 105, intervals) is None
    assert window_label("shaw", 100, intervals) is None


def test_features_ignore_scenario_labels_future_fields_and_volatile_text() -> None:
    base = {
        "source": "wazuh", "severity": "high",
        "event_type": "web_server_400_error_code_192_0_2_4_18_jan_2022",
    }
    tainted = {
        **base, "event_type": "web_server_400_error_code_203_0_113_9_02_feb_2022",
        "scenario": "fox", "label": "dirb", "timestamp": "2022-01-01T00:00:00Z",
        "alert_id": "secret-id", "message": "future outcome", "risk_score": 100,
        "future_alerts": ["attack"] * 100,
    }
    left, right = empty_features(), empty_features()
    add_alert(left, base)
    add_alert(right, tainted)
    assert left == right
    assert len(left) == len(FEATURE_NAMES)
    assert all("fox" not in name and "label" not in name and "timestamp" not in name
               for name in FEATURE_NAMES)


def test_mixed_incident_creates_separate_window_labels(tmp_path: Path) -> None:
    labels = tmp_path / "labels.csv"
    labels.write_text("scenario,attack,start,end\nfox,service_stop,1640995200,1640995202\nfox,dnsteal,1640995202,1640995204\n")
    cards_dir = tmp_path / "cards"
    cards_dir.mkdir()
    card = {"risk_score": 99, "incident_id": "incident-001", "evidence": [
        {"timestamp": "2022-01-01T00:00:01Z", "source": "wazuh", "severity": "high", "event_type": "failed_login"},
        {"timestamp": "2022-01-01T00:00:02Z", "source": "aminer", "severity": None, "event_type": "NewMatchPathDetector"},
    ]}
    (cards_dir / "fox_incidents.json").write_text(json.dumps([card]))
    output = tmp_path / "windows.jsonl"
    summary = _script("build_window_features").build(cards_dir, labels, output)
    rows = [json.loads(line) for line in output.read_text().splitlines()]
    assert [row["label"] for row in rows] == ["service_stop", "dnsteal"]
    assert all(sum(row["features"][1:4]) == 1 for row in rows)
    assert summary["fox"]["alerts"] == 2


def test_fold_split_and_zero_support_metrics() -> None:
    scenarios = ["fox", "shaw", "fox", "harrison"]
    evaluation = _script("train_baseline")
    train, test = evaluation.scenario_split_indices(scenarios, "fox")
    assert train.tolist() == [1, 3]
    assert test.tolist() == [0, 2]
    result = evaluation.score(["dirb"], ["dnsteal"], ["dirb", "dnsteal"])
    assert result["confusion_matrix"] == [[0, 1], [0, 0]]
    assert result["per_class"]["dnsteal"]["support"] == 0
    assert result["per_class"]["dnsteal"]["f1"] is None
