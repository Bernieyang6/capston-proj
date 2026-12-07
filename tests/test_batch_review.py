"""Exercise batch review through Streamlit widgets and the stored source locators."""
import json
from pathlib import Path
import tarfile
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from triage import batch

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "src/triage/pages/Batch_alert_review.py"


@pytest.fixture(autouse=True)
def local_exports(tmp_path, monkeypatch, model_package):
    # Routine page tests never scan the real server archive.
    monkeypatch.setattr(batch, "RAW_DIR", tmp_path)
    monkeypatch.setattr(batch, "PACKAGE", model_package)


def start():
    return AppTest.from_file(str(PAGE), default_timeout=30).run()


def click(app, name):
    next(b for b in app.button if b.label == name).click().run()
    assert not app.exception


def has_text(app, text):
    return any(text in item.value for item in app.markdown)


def test_upload_review_filters_pages_and_verified_original():
    app = start()
    assert app.title[0].value == "Review alerts" and not app.file_uploader
    app.radio[0].set_value("Upload files").run()
    # Both files have the same client filename. IDs repeat between scenarios.
    # Twelve alerts coalesce into one high card, then 14 singletons rank below.
    top = [dict(id=i, host="target", event_type="failed_login", severity="high",
                scenario="alpha", timestamp=100 + i, original={"position": i}) for i in range(12)]
    others = [dict(id=i, host=f"other-{i}", event_type=f"event-{i}", scenario="beta",
                   timestamp=200 + i, source_ip=f"10.0.0.{i}", user=f"user-{i}") for i in range(14)]
    upload = app.file_uploader[0]
    upload.set_value([("mixed.json", json.dumps(top + [top[0], others[0]]).encode(), "application/json"),
                      ("mixed.json", "\n\n".join(map(json.dumps, others)).encode(), "application/json")]).run()
    with patch.object(batch, "analyze", wraps=batch.analyze) as analyze:
        click(app, "Analyze alerts")
        result = app.session_state["br-result"]
        assert (result.received, result.retained, len(result.cards)) == (28, 26, 15)
        assert len(app.toggle) == 12
        # The high card changes phase partway through its 12 target seconds.
        # A phase absent from its first second must still find that card.
        card = result.cards[0]
        predictions = result.predictions["alpha"]
        first_phase = predictions[next(iter(card["targets"]))]["predicted_phase"]
        later = next(t for t in card["targets"] if predictions[t]["predicted_phase"] != first_phase)
        app.selectbox(key="br-phase").set_value(predictions[later]["predicted_phase"]).run()
        with patch.object(batch.Batch, "alerts", autospec=True, side_effect=batch.Batch.alerts) as details:
            app.selectbox(key="br-priority").set_value("high").run()
            assert has_text(app, "**1** matching incident")
            assert details.call_count == 0
            app.toggle[0].set_value(True).run()
            assert details.call_count == 1
        next(w for w in app.selectbox if w.label.startswith("Target second")).set_value(later).run()
        click(app, "View supporting original alert")
        assert json.loads(app.json[0].value) == top[predictions[later]["target_start"] - 100]
        app.number_input[0].set_value(2).run()
        app.radio[-1].set_value(1).run()
        click(app, "View original alert")
        assert json.loads(app.json[0].value) == top[11]
        assert any("record 12" in c.value for c in app.caption)
        app.toggle[0].set_value(False).run()
        assert app.selectbox(key="br-priority").value == "high"
        click(app, "Clear filters")
        click(app, "Next")
        assert has_text(app, "Page 2 of 2") and len(app.toggle) == 3
        app.toggle[-1].set_value(True).run()
        click(app, "View original alert")
        assert json.loads(app.json[0].value) == others[13]
        app.toggle[-1].set_value(False).run()
        assert has_text(app, "Page 2 of 2")
        click(app, "Previous")
        # Match a card whose unfiltered position is on the second page.
        app.text_input(key="br-entity").set_value("USER-13").run()
        app.selectbox(key="br-scenario").set_value("beta").run()
        app.selectbox(key="br-event").set_value("event-13").run()
        assert has_text(app, "**1** matching incident")
        app.text_input(key="br-entity").set_value("unseen").run()
        assert not app.toggle and app.info
        click(app, "Clear filters")
        assert len(app.toggle) == 12 and analyze.call_count == 1


def test_failed_replacement_keeps_result_and_empty_batch_is_valid():
    app = start()
    app.radio[0].set_value("Upload files").run()
    app.file_uploader[0].set_value([("sample.json", (ROOT / "data/sample_alerts.json").read_bytes(),
                                     "application/json")]).run()
    click(app, "Analyze alerts")
    original = app.session_state["br-result"]
    for files in ([], [("bad.jsonl", b'{"id":1}\ninvalid', "application/json")],
                  [("array.json", b'[1]', "application/json")],
                  [("foo_wazuh.json", b'{"timestamp":10,"rule":"invalid"}', "application/json")]):
        app.file_uploader[0].set_value(files).run()
        click(app, "Analyze alerts")
        assert app.error and app.session_state["br-result"] is original
        assert len(app.toggle) == 2
    app.file_uploader[0].set_value([("empty.json", b"[]", "application/json")]).run()
    click(app, "Analyze alerts")
    assert not app.error and not app.toggle
    assert app.info[0].value == "This batch contains no alerts."


def test_full_coverage_groups_each_scenario_and_reads_archive(tmp_path, monkeypatch):
    loose = tmp_path / "ait_ads"
    loose.mkdir()
    def source(name, record):
        p = loose / name
        p.write_text(json.dumps(record, indent=2))
        return p
    low = source("bravo_wazuh.json", dict(id="x", host="shared", timestamp=100, severity="low"))
    high = source("alpha_wazuh.jsonl", dict(id="x", host="shared", timestamp=100, severity="critical"))
    archive = tmp_path / "ait_ads_original_exports.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for p in (low, high):
            tar.add(p, arcname=f"exports/{p.name}")
    low.unlink()
    choices = batch.server_catalog(loose, archive)
    assert choices["alpha"] == [batch.Source(high)]
    assert choices["bravo"] == [batch.Source(archive, "exports/bravo_wazuh.json")]
    monkeypatch.setattr(batch, "RAW_DIR", tmp_path)
    app = start()
    assert app.button[0].disabled
    assert all(f"{s} · {d}" in app.error[0].value for s in batch.AIT_SCENARIOS for d in batch.DETECTORS)
    monkeypatch.setattr(batch, "AIT_SCENARIOS", ("alpha", "bravo"))
    app.run()
    assert "alpha · aminer" in app.error[0].value and "bravo · aminer" in app.error[0].value
    assert "wazuh" not in app.error[0].value and app.button[0].disabled
    for scenario in batch.AIT_SCENARIOS:
        source(f"{scenario}_aminer.json", {"AMiner": {"ID": "shared"}, "timestamp": 100})
    app.run()
    assert not app.file_uploader and not app.multiselect and not app.button[0].disabled
    click(app, "Analyze alerts")
    result = app.session_state["br-result"]
    assert [(c["scenario"], c["incident_id"]) for c in result.cards] == [
        ("alpha", "incident-001"), ("bravo", "incident-001")]
    assert result.label == "Full dataset" and result.eligible == result.scored == 2
    for i, level in enumerate(("critical", "low")):
        evidence = next(a for a in result.alerts(result.cards[i], 0) if a["source"] == "wazuh")
        assert batch.original_alert(evidence)["severity"] == level
    app.toggle[0].set_value(True).run()
    wazuh_index = next(i for i, a in enumerate(result.alerts(result.cards[0], 0)) if a["source"] == "wazuh")
    app.radio[-1].set_value(wazuh_index).run()
    high.write_text('{"id":"replacement"}')
    click(app, "View original alert")
    assert "fingerprint" in app.error[0].value and not app.json
    high.unlink()
    click(app, "View original alert")
    assert "source location" in app.error[0].value and not app.json
    # A file can still exist after the indexed record is removed.
    high.write_text("[]")
    with pytest.raises(ValueError, match="missing"):
        batch.original_alert(result.alerts(result.cards[0], 0)[wazuh_index])


def test_target_evidence_spans_and_ineligible_card():
    app = start()
    app.radio[0].set_value("Upload files").run()
    # A spans t=100. B and C own separate current records at t=100.
    # Five B records also exercise evidence beyond the package's sample of three.
    rows = [dict(timestamp=t, host="A", scenario="s") for t in [90, 110]]
    rows.extend(dict(timestamp=100, host=h, scenario="s", id=i) for i, h in enumerate("BBBBBC"))
    rows += [rows[-1], dict(host="undated", scenario="s"), dict(timestamp=100, host="unassigned")]
    app.file_uploader[0].set_value([("alerts.json", json.dumps(rows).encode(), "application/json")]).run()
    with patch.object(batch, "inference_worker", wraps=batch.inference_worker) as worker:
        click(app, "Analyze alerts")
        run = app.session_state["br-result"]
        calls = worker.call_count
        assert (run.received, run.retained, run.eligible, run.scored) == (11, 10, 3, 3)
        cards = {c["entities"]["host"][0]: c for c in run.cards}
        assert list(cards["A"]["targets"]) == [batch.utc(90), batch.utc(110)]
        for host, count in [("B", 5), ("C", 1)]:
            assert cards[host]["targets"] == {batch.utc(100): (0, count)}
            assert all(a["host"] == host for a in run.alerts(cards[host], 0))
        phase = run.predictions["s"][batch.utc(100)]["predicted_phase"]
        app.selectbox(key="br-phase").set_value(phase).run()
        app.text_input(key="br-entity").set_value("B").run()
        app.toggle[0].set_value(True).run()
        next(w for w in app.number_input if w.label.startswith("Supporting target")).set_value(5).run()
        click(app, "View supporting original alert")
        assert json.loads(app.json[0].value) in [r for r in rows if r["host"] == "B"]
        click(app, "Clear filters")
        for host in ["undated", "unassigned"]:
            app.text_input(key="br-entity").set_value(host).run()
            app.toggle[0].set_value(True).run()
            assert app.info[0].value == "No eligible prediction for this incident."
            click(app, "View original alert")
            assert json.loads(app.json[0].value)["host"] == host
        assert worker.call_count == calls


def test_empty_export_cannot_complete_full_run(tmp_path, monkeypatch):
    monkeypatch.setattr(batch, "AIT_SCENARIOS", ("example",))
    sources = []
    for detector in batch.DETECTORS:
        path = tmp_path / f"example_{detector}.json"
        path.write_text("[]")
        sources.append(batch.Source(path))
    with pytest.raises(ValueError, match="Empty detector export"):
        batch.analyze(sources, full=True)


def test_model_observes_the_first_retained_raw_record(tmp_path):
    # Same raw JSON, conflicting detector timestamp rules. AMiner owns the
    # retained copy here. Its missing time cannot seed a Wazuh prediction.
    raw = '{"data":{"timestamp":100},"id":"same"}'
    paths = [tmp_path / f"fox_{detector}.json" for detector in ("aminer", "wazuh")]
    for path in paths:
        path.write_text(raw)
    result = batch.analyze([batch.Source(p) for p in paths])
    try:
        assert (result.received, result.retained, result.scored) == (2, 1, 0)
        assert result.cards[0]["targets"] == {}
    finally:
        result.files.cleanup()
