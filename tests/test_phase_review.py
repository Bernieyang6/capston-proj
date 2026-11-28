"""Interval fixtures and the opt-in, on-host Fox demonstration through Streamlit."""
import io
import json
import os
from pathlib import Path
import tarfile

import pytest
from streamlit.testing.v1 import AppTest

from triage.deduplicate import alert_fingerprint
from triage.phase_review import load_predictions, matching_predictions, resolve_evidence, utc

ROOT = Path(__file__).resolve().parents[1]
VIEWER = ROOT / "src/triage/viewer.py"


def card(scenario="fixture", start=20, end=20):
    return dict(incident_id="fixture-card", scenario=scenario, time_start=utc(start),
                time_end=utc(end), evidence=[])


def prediction(second=20):
    return dict(scenario="fixture", target_start=second, target_end=second+1,
                history_start=second-10, history_end=second, model_version="fixture-model",
                predicted_phase="fixture-phase", evidence_references=[])


@pytest.mark.parametrize(("candidate", "matches"), [
    (card("other"), False), (card(start=10, end=19), False),
    (card(), True), (card(start=21, end=30), False),
    (card(start=10, end=20), True),
])
def test_fixture_card_interval(candidate, matches):
    assert bool(matching_predictions(candidate, {"fixture": [prediction()]})) == matches


def test_fixture_gaps_and_no_prediction_in_viewer(tmp_path, monkeypatch):
    cards = tmp_path / "cards.json"
    cards.write_text(json.dumps([card(start=19, end=30), dict(card(start=22, end=22), incident_id="gap")]))
    predictions = tmp_path / "predictions.jsonl"
    unresolved = dict(scenario="fixture", scope="current", second=25, source="wazuh",
                      raw_sha256="0"*64, member=None, object_position=None)
    later = dict(prediction(25), evidence_references=[unresolved])
    predictions.write_text(json.dumps(later) + "\n" + json.dumps(prediction(20)))
    monkeypatch.setenv("TRIAGE_CARD_FILE", str(cards))
    monkeypatch.setenv("TRIAGE_PREDICTIONS", str(predictions))
    app = AppTest.from_file(str(VIEWER)).run()
    intervals = next(d.value for d in app.dataframe if "Target interval (UTC)" in d.value)
    assert intervals["Target interval (UTC)"].tolist() == [f"[{utc(t)}, {utc(t+1)})" for t in [20, 25]]
    control = next(box for box in app.selectbox if box.label == "Inspect predicted interval")
    control.select_index(1).run()
    assert utc(15) in " ".join(x.value for x in app.caption)
    assert any("Unresolved reference" in x.value for x in app.warning)
    app.selectbox(key="candidate-choice").select_index(1).run()
    assert any(x.value == "No phase prediction available for this interval." for x in app.info)
    assert app.selectbox(key="technique-1") and not app.exception


def test_fixture_identity_and_unresolved_references(tmp_path):
    raw = {"@timestamp": utc(20), "id": "alert"}
    digest = alert_fingerprint({"raw": raw})
    name = "data/raw/ait_ads/fixture_wazuh.json"
    archive = tmp_path / "source.tar.gz"
    content = json.dumps(raw).encode() + b"\n"
    with tarfile.open(archive, "w:gz") as tar:
        member = tarfile.TarInfo(name)
        member.size = len(content)
        tar.addfile(member, io.BytesIO(content))
    other = dict(card(), incident_id="peer", evidence=[
        dict(source="wazuh", source_file=name, source_record=1, raw_fingerprint=digest)])
    ref = dict(scenario="fixture", scope="current", second=20, source="wazuh",
               member=name, object_position=1, raw_sha256=digest)
    row = dict(prediction(), evidence_references=[
        ref, dict(ref, member=None, object_position=None), dict(ref, raw_sha256="0"*64),
        dict(ref, object_position=2), dict(ref, member="fixture_aminer.json"),
        dict(ref, scope="history"), dict(ref, scenario="other")])
    entries = resolve_evidence([card(), other], row, archive)
    for entry in entries[:2]:
        assert entry["raw"] == raw and entry["cards"] == ["peer"] and entry["error"] is None
    assert "SHA256 differs" in entries[2]["error"]
    assert "missing at the source locator" in entries[3]["error"]
    assert all(x["error"] and "raw" not in x for x in entries[2:])


@pytest.mark.skipif(not os.getenv("FOX_DEMO_PREDICTIONS"), reason="requires fresh local Fox demo and exports")
def test_real_fox_demo(monkeypatch):
    predictions = Path(os.environ["FOX_DEMO_PREDICTIONS"]).resolve()
    row, = load_predictions(predictions)["fox"]
    assert (row["target_start"], row["target_end"]) == (1642509551, 1642509552)
    assert (row["history_start"], row["history_end"]) == (1642509541, 1642509551)
    alerts = ROOT / "results/final_mlp_runtime_validation/extracted/final_mlp_v1/example/alerts.jsonl"
    expected = {(e["member"], e["object_position"]): e["raw"]
                for e in map(json.loads, alerts.read_text().splitlines())}
    monkeypatch.setenv("TRIAGE_CARD_FILE", "outputs/ait_ads_v3_15m/fox_incidents.json")
    monkeypatch.setenv("TRIAGE_PREDICTIONS", str(predictions))
    app = AppTest.from_file(str(VIEWER), default_timeout=90).run()
    choice = app.selectbox(key="candidate-choice")
    choice.select_index(choice.options.index("incident-1016 · fox")).run()
    assert not app.exception
    intervals = next(d.value for d in app.dataframe if "Candidate phase" in d.value)
    assert intervals.to_dict("records") == [{
        "Target interval (UTC)": "[2022-01-18T12:39:11Z, 2022-01-18T12:39:12Z)",
        "Candidate phase": "cracking", "Model version": "final-mlp-v1"}]
    assert any(x.value == "Fox development demonstration" for x in app.caption)
    assert any("9 of 9 references resolved" in x.value for x in app.markdown)
    refs = row["evidence_references"]
    assert [r["object_position"] for r in refs] == [10410]*3 + list(range(446597, 446603))
    for i, ref in enumerate(refs):
        control = next(box for box in app.selectbox if box.label == "Inspect prediction evidence")
        assert ("Target second" if i < 3 else "Preceding history") in control.options[i]
        assert ("Scenario context · incident-1017" if 3 <= i < 6 else "This card") in control.options[i]
        control.select_index(i).run()
        raw = expected[ref["member"], ref["object_position"]]
        assert alert_fingerprint({"raw": raw}) == ref["raw_sha256"]
        assert any(json.loads(x.value) == raw for x in app.json)
        assert any(json.loads(x.value) == ref for x in app.json)
        assert not app.exception
    # Filter the actual card timeline to the retained alert used for the demonstration.
    next(x for x in app.text_input if x.label == "Evidence ID, reference, or message contains").set_value(
        "aminer-5049c3fee5bb60e9").run()
    target, = app.dataframe[-1].value.to_dict("records")
    assert target["timestamp"] == utc(1642509551) and target["source"] == "aminer"
    retained = next(json.loads(x.value) for x in app.json
                    if '"raw_fingerprint"' in x.value and json.loads(x.value).get("alert_id") == target["alert_id"])
    assert (retained["source_file"], retained["source_record"], retained["raw_fingerprint"]) == (
        refs[0]["member"], 10410, refs[0]["raw_sha256"])
    for label in ["Start UTC (inclusive, optional)", "End UTC (inclusive, optional)"]:
        next(x for x in app.sidebar.text_input if x.label == label).set_value(utc(1642509551)).run()
    choice = app.selectbox(key="candidate-choice")
    assert set(choice.options) == {f"incident-{i} · fox" for i in [1013, 1015, 1016, 1017, 1018]}
    choice.select_index(choice.options.index("incident-1017 · fox")).run()
    control = next(box for box in app.selectbox if box.label == "Inspect prediction evidence")
    assert "Scenario context · incident-1016" in control.options[0]
    assert "This card" in control.options[3]
    assert not app.exception
