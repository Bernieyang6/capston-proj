"""Small anonymized fixtures following observed AIT-ADS records."""

import json
from pathlib import Path

from triage.label import attack_label, load_intervals
from triage.load_data import load_alerts
from triage.normalize import normalize_alert, normalize_timestamp


WAZUH = {
    "id": "1686151580.106246",
    "@timestamp": "2022-01-15T03:45:39.681006Z",
    "agent": {"ip": "10.35.32.1", "name": "wazuh-client", "id": "29"},
    "predecoder": {"timestamp": "01/15/2022-03:45:39.681006"},
    "rule": {"id": "20101", "level": 6, "description": "IDS event.", "groups": ["ids"]},
    "data": {"srcip": "192.0.2.4", "dstip": "198.51.100.85:80"},
    "full_log": "IDS event from 192.0.2.4 to 198.51.100.85:80",
}
AMINER = {
    "AnalysisComponent": {
        "AnalysisComponentType": "NewMatchPathDetector",
        "AnalysisComponentName": "AMiner: New event type.",
        "Message": "New path(es) detected",
        "TrainingMode": True,
    },
    "LogData": {
        "RawLogData": ['type=USER_ACCT acct="www-data" addr=? hostname=? res=success'],
        "Timestamps": [1642204801.16],
        "DetectionTimestamp": [1642204801.16],
    },
    "AMiner": {"ID": "192.0.2.140"},
}


def test_real_shape_wazuh_mapping_retains_raw_and_strips_ip_port() -> None:
    alert = normalize_alert(WAZUH, source="wazuh", scenario="fox")
    assert alert["alert_id"] == WAZUH["id"]
    assert alert["timestamp"] == "2022-01-15T03:45:39Z"
    assert alert["host"] == "10.35.32.1"
    assert alert["source_ip"] == "192.0.2.4"
    assert alert["destination_ip"] == "198.51.100.85"
    assert alert["severity"] == "medium"
    assert alert["raw"] == WAZUH


def test_wazuh_wrapped_ids_uses_specific_signature() -> None:
    record = {**WAZUH, "data": {**WAZUH["data"], "alert": {"signature": "SURICATA TLS invalid record/traffic"}}}
    assert normalize_alert(record, source="wazuh")["message"] == "SURICATA TLS invalid record/traffic"


def test_real_shape_aminer_unavailable_fields_are_not_invented() -> None:
    alert = normalize_alert(AMINER, source="aminer", scenario="fox")
    assert alert["timestamp"] == "2022-01-15T00:00:01Z"
    assert alert["event_type"] == "NewMatchPathDetector"
    assert alert["severity"] is None
    assert alert["destination_ip"] is None
    assert alert["source_ip"] is None
    assert alert["user"] == "www-data"
    assert alert["host"] == "192.0.2.140"
    assert alert["alert_id"].startswith("aminer-")
    assert alert["raw"] == AMINER


def test_invalid_timestamp_is_missing_and_loader_is_bounded(tmp_path: Path) -> None:
    assert normalize_timestamp("not a timestamp") is None
    path = tmp_path / "fox_wazuh.json"
    path.write_text("\n".join(json.dumps(WAZUH) for _ in range(3)) + "\n")
    assert len(load_alerts(path, max_records=2)) == 2


def test_label_join_uses_scenario_and_half_open_utc_intervals(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    path.write_text("scenario,attack,start,end\nfox,network_scans,1642507140.0,1642508220.0\nfox,service_scans,1642508220.0,1642508267.0\n")
    intervals = load_intervals(path)
    assert attack_label({"scenario": "fox", "timestamp": "2022-01-18T11:59:00Z"}, intervals) == "network_scans"
    assert attack_label({"scenario": "fox", "timestamp": "2022-01-18T12:17:00Z"}, intervals) == "service_scans"
    assert attack_label({"scenario": "shaw", "timestamp": "2022-01-18T11:59:00Z"}, intervals) is None
    assert attack_label({"scenario": "fox", "timestamp": "2022-01-15T00:00:01Z"}, intervals) is None
