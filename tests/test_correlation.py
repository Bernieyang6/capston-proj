"""Behavioral checks for indexed, scenario-isolated correlation."""

from __future__ import annotations

import json
from pathlib import Path

from triage.correlate import correlate_alerts
from triage.main import run_directory


def _groups(alerts: list[dict], window: int = 15) -> set[frozenset[str]]:
    return {frozenset(str(alert["alert_id"]) for alert in group)
            for group in correlate_alerts(alerts, window_minutes=window)}


def test_shared_entities_transitively_connect_within_one_scenario() -> None:
    alerts = [
        {"alert_id": "a", "timestamp": "2022-01-01T00:00:00Z", "scenario": "fox", "host": "one", "user": "alice"},
        {"alert_id": "b", "timestamp": "2022-01-01T00:10:00Z", "scenario": "fox", "user": "alice", "source_ip": "192.0.2.1"},
        {"alert_id": "c", "timestamp": "2022-01-01T00:20:00Z", "scenario": "fox", "source_ip": "192.0.2.1"},
    ]
    assert _groups(alerts) == {frozenset({"a", "b", "c"})}
    assert _groups(list(reversed(alerts))) == {frozenset({"a", "b", "c"})}


def test_window_boundary_is_inclusive_and_one_second_later_is_separate() -> None:
    alerts = [
        {"alert_id": "a", "timestamp": "2022-01-01T00:00:00Z", "scenario": "fox", "host": "one"},
        {"alert_id": "b", "timestamp": "2022-01-01T00:15:00Z", "scenario": "fox", "host": "one"},
        {"alert_id": "c", "timestamp": "2022-01-01T00:30:01Z", "scenario": "fox", "host": "one"},
    ]
    assert _groups(alerts) == {frozenset({"a", "b"}), frozenset({"c"})}


def test_missing_entities_or_timestamps_remain_singletons() -> None:
    alerts = [
        {"alert_id": "a", "timestamp": "2022-01-01T00:00:00Z", "scenario": "fox"},
        {"alert_id": "b", "timestamp": "2022-01-01T00:01:00Z", "scenario": "fox", "host": ""},
        {"alert_id": "c", "timestamp": "bad", "scenario": "fox", "host": "one"},
        {"alert_id": "d", "timestamp": "2022-01-01T00:02:00Z", "scenario": "fox", "host": "one"},
    ]
    assert _groups(alerts) == {frozenset({"a"}), frozenset({"b"}), frozenset({"c"}), frozenset({"d"})}


def test_same_entity_and_time_cannot_merge_different_scenarios() -> None:
    alerts = [
        {"alert_id": "a", "timestamp": "2022-01-01T00:00:00Z", "scenario": "fox", "host": "mail"},
        {"alert_id": "b", "timestamp": "2022-01-01T00:00:00Z", "scenario": "shaw", "host": "mail"},
    ]
    assert _groups(alerts) == {frozenset({"a"}), frozenset({"b"})}


def test_directory_runner_combines_sources_within_each_scenario(tmp_path: Path) -> None:
    input_dir = tmp_path / "raw"
    input_dir.mkdir()
    for scenario in ("fox", "shaw"):
        (input_dir / f"{scenario}_wazuh.json").write_text(json.dumps({
            "id": f"{scenario}-w", "@timestamp": "2022-01-01T00:00:00Z",
            "agent": {"ip": "192.0.2.10"}, "rule": {"level": 3, "description": "event"},
        }) + "\n")
        (input_dir / f"{scenario}_aminer.json").write_text(json.dumps({
            "AMiner": {"ID": "192.0.2.10"},
            "LogData": {"Timestamps": [1640995260], "RawLogData": ["event"]},
            "AnalysisComponent": {"AnalysisComponentType": "NewMatchPathDetector"},
        }) + "\n")
    summaries = run_directory(input_dir, tmp_path / "out")
    assert [(row["scenario"], row["loaded"], row["incidents"]) for row in summaries] == [
        ("fox", 2, 1), ("shaw", 2, 1)
    ]
    assert all(len(json.loads((tmp_path / "out" / f"{scenario}_incidents.json").read_text())) == 1
               for scenario in ("fox", "shaw"))
