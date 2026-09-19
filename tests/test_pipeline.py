from __future__ import annotations

import json
from pathlib import Path

from triage.correlate import correlate_alerts
from triage.deduplicate import deduplicate_alerts
from triage.load_data import infer_metadata, load_alerts
from triage.main import run_pipeline
from triage.normalize import normalize_alert


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_demo_pipeline_removes_one_exact_duplicate_and_explains_top_incident() -> None:
    raw_count, unique_count, cards = run_pipeline(PROJECT_ROOT / "data/sample_alerts.json")

    assert raw_count == 6
    assert unique_count == 5
    assert len(cards) == 2
    assert cards[0]["alert_count"] == 4
    assert {item["id"] for item in cards[0]["attack_mappings"]} >= {"T1110", "T1059.001"}
    assert cards[0]["risk_score"] > cards[1]["risk_score"]


def test_loader_supports_json_lines_and_infers_ait_ads_filename(tmp_path: Path) -> None:
    path = tmp_path / "fox_wazuh.json"
    path.write_text(
        '{"id":"one","@timestamp":"2022-01-15T02:32:32Z","agent":{"name":"mail"},'
        '"rule":{"level":8,"description":"PowerShell command"}}\n',
        encoding="utf-8",
    )

    alerts = load_alerts(path)
    assert infer_metadata(path) == ("wazuh", "fox")
    assert alerts[0]["source"] == "wazuh"
    assert alerts[0]["scenario"] == "fox"
    assert alerts[0]["host"] == "mail"
    assert alerts[0]["event_type"] == "powershell"


def test_aminer_mapping_uses_observed_logdata_and_component_fields() -> None:
    raw = {
        "AMiner": {"ID": "172.17.129.140"},
        "LogData": {
            "Timestamps": [1642204801.16],
            "RawLogData": ['type=USER_ACCT acct="www-data" addr=192.0.2.10'],
        },
        "AnalysisComponent": {"AnalysisComponentName": "AMiner: New event type.", "Message": "New path(es) detected"},
    }
    alert = normalize_alert(raw, source="aminer", scenario="fox")

    assert alert["host"] == "172.17.129.140"
    assert alert["alert_id"].startswith("aminer-")
    assert alert["user"] == "www-data"
    assert alert["source_ip"] == "192.0.2.10"
    assert alert["timestamp"] == "2022-01-15T00:00:01Z"
    assert alert["raw"] == raw


def test_correlation_requires_a_shared_named_entity_within_the_window() -> None:
    alerts = [
        {"alert_id": "a", "timestamp": "2026-01-01T00:00:00Z", "host": "one"},
        {"alert_id": "b", "timestamp": "2026-01-01T00:10:00Z", "host": "two"},
        {"alert_id": "c", "timestamp": "2026-01-01T00:11:00Z", "host": "one"},
    ]
    incidents = correlate_alerts(alerts)
    assert sorted(len(incident) for incident in incidents) == [1, 2]
