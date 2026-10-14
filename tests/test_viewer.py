"""Exercise actual Streamlit widgets, pagination and legacy/empty outputs."""
import json
from pathlib import Path

from streamlit.testing.v1 import AppTest

from triage.correlate import GroupingConfig
from triage.main import run_pipeline

VIEWER = Path(__file__).resolve().parents[1] / "src/triage/viewer.py"
ROOT = VIEWER.parents[2]


def open_app(path):
    app = AppTest.from_file(str(VIEWER), default_timeout=15).run()
    app.sidebar.text_input[0].set_value(str(path)).run()
    assert not app.exception
    return app


def test_viewer_filter_and_attack_evidence(tmp_path):
    _, _, cards = run_pipeline(ROOT / "data/sample_alerts.json", config=GroupingConfig("bounded", 15))
    path = tmp_path / "cards.json"
    path.write_text(json.dumps(cards))
    app = open_app(path)
    assert "Candidate incident review" == app.title[0].value
    assert len(app.dataframe[0].value) == 2
    app.selectbox(key="technique-0").set_value("T1059.001").run()
    assert not app.exception
    assert len(app.dataframe[-1].value) == 1
    app.sidebar.text_input[1].set_value("no-such-host").run()
    assert any("No candidates match" in item.value for item in app.info)
    app.sidebar.text_input[1].set_value("").run()
    app.sidebar.multiselect[1].set_value(["low"]).run()
    assert len(app.dataframe[0].value) == 1
    app.sidebar.text_input[2].set_value("invalid").run()
    assert app.error and not app.exception


def test_viewer_paginates_all_evidence_and_cards(tmp_path):
    evidence = [{"alert_id": str(i), "timestamp": "2026-01-01T00:00:00Z"} for i in range(205)]
    cards = [{"incident_id": f"c{i:03d}", "evidence": evidence if i == 0 else []} for i in range(26)]
    path = tmp_path / "large.json"
    path.write_text(json.dumps(cards))
    app = open_app(path)
    assert len(app.dataframe[0].value) == 25
    assert len(app.dataframe[-1].value) == 100
    app.number_input(key="evidence-0").set_value(3).run()
    assert len(app.dataframe[-1].value) == 5
    app.sidebar.number_input[0].set_value(2).run()
    assert len(app.dataframe[0].value) == 1
    assert not app.exception


def test_viewer_empty_missing_invalid_and_null_fields(tmp_path):
    path = tmp_path / "cards.json"
    path.write_text("[]")
    app = open_app(path)
    assert any("no candidate incidents" in item.value for item in app.info)
    missing = open_app(tmp_path / "missing.json")
    assert missing.error and not missing.exception
    path.write_text('[{"entities": null, "evidence": null, "attack_mappings": null}]')
    app = open_app(path)
    assert not app.exception
    path.write_text('{"wrong": "schema"}')
    app = open_app(path)
    assert app.error and not app.exception
