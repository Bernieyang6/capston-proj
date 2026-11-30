"""Opt-in, end-to-end presenter rehearsal using the server's original exports."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from triage import batch
from triage.ml_features import timestamp_second

PAGE = Path(batch.__file__).with_name("pages") / "Batch_alert_review.py"


@pytest.mark.skipif(os.environ.get("RUN_FULL_BATCH") != "1", reason="requires the full AIT server dataset")
def test_full_batch_demo(tmp_path):
    app = AppTest.from_file(str(PAGE), default_timeout=1800).run()
    assert app.radio[0].value == "Full dataset · Wazuh + AMiner"
    button, = app.button
    assert button.label == "Analyze alerts" and not button.disabled
    analyze = batch.analyze
    sources_used = []

    def timed_run(sources, uploads, progress, *, full):
        sources_used.extend(sources)
        def report(value, msg):
            print(msg, flush=True)
            progress(value, msg)
        return analyze(sources, uploads, report, full=full)

    with (patch.object(batch, "analyze", side_effect=timed_run) as analysis,
          patch.object(batch, "normalized", wraps=batch.normalized) as ingestion,
          patch.object(batch, "inference_worker", wraps=batch.inference_worker) as inference):
        start = time.monotonic()
        button.click().run()
        elapsed = time.monotonic() - start
        assert not app.exception and not app.error, [x.value for x in app.error]
        run = app.session_state["br-result"]
        assert run.label == "Full dataset"
        assert run.scenarios == list(batch.AIT_SCENARIOS)
        assert len(sources_used) == 16
        assert run.scored == run.eligible > 0
        print(json.dumps(dict(coverage=[s.name for s in sources_used], received=run.received,
                              retained=run.retained, incidents=len(run.cards), eligible=run.eligible,
                              successful=run.scored, elapsed_seconds=elapsed,
                              cards_without_targets=sum(not c["targets"] for c in run.cards))), flush=True)

        # Use the first ranked card so the example is easy to reach during a talk.
        card = run.cards[0]
        scenario = card["scenario"]
        stamp = next(iter(card["targets"]))
        row = run.predictions[scenario][stamp]
        app.selectbox(key="br-phase").set_value(row["predicted_phase"]).run()
        matches = sum(row["predicted_phase"] in c["phases"] for c in run.cards)
        assert any(f"**{matches:,}** matching" in x.value for x in app.markdown)
        next(b for b in app.button if b.label == "Clear filters").click().run()
        assert app.selectbox(key="br-phase").value is None
        next(b for b in app.button if b.label == "Next").click().run()
        next(b for b in app.button if b.label == "Previous").click().run()
        app.toggle[0].set_value(True).run()
        target = next(s for s in app.selectbox if s.label.startswith("Target second"))
        assert target.options[0] == f"{stamp} · {row['predicted_phase']}"
        next(b for b in app.button if b.label == "View supporting original alert").click().run()
        assert not app.exception and not app.error
        raw = json.loads(app.json[0].value)
        page, offset = divmod(card["targets"][stamp][0], batch.ALERT_PAGE_SIZE)
        evidence = run.alerts(card, page)[offset]
        assert evidence["timestamp"] == stamp and evidence["scenario"] == scenario
        assert batch.alert_fingerprint({"raw": raw}) == evidence["raw_fingerprint"]
        assert (analysis.call_count, ingestion.call_count, inference.call_count) == (1, 16, 8)

    # Rebuild this interval from both original scenario exports for an independent
    # single-target invocation of the portable CLI, including out-of-card history.
    srcs = [p for p in Path(run.files.name).glob("source-*/*") if batch.infer_metadata(p)[1] == scenario]
    srcs += [s.path for s in sources_used if s.member is None and batch.infer_metadata(s.name)[1] == scenario]
    assert len(srcs) == 2
    alerts = tmp_path / "context.jsonl"
    target = tmp_path / "target.jsonl"
    output = tmp_path / "prediction.jsonl"
    t = row["target_start"]
    target.write_text(json.dumps(dict(scenario=scenario, second=t)) + "\n")
    verified_original = False
    with alerts.open("w") as out:
        for path in srcs:
            for alert in batch.normalized(path):
                if alert["timestamp"] and t - 10 <= timestamp_second(alert["timestamp"]) <= t:
                    print(json.dumps(dict(scenario=scenario, source=alert["source"], raw=alert["raw"])), file=out)
                    if str(path) == evidence["source_file"] and alert["source_record"] == evidence["source_record"]:
                        assert alert["raw"] == raw
                        verified_original = True
    assert verified_original
    subprocess.run([sys.executable, "-BsP", "-m", "triage.final_mlp", "--model", str(batch.PACKAGE),
                    "--alerts", str(alerts), "--targets", str(target), "--input-kind", "complete-context",
                    "--output", str(output)], check=True, env=dict(os.environ, PYTHONPATH=str(batch.PACKAGE / "src")))
    expected = json.loads(output.read_text())
    assert row["predicted_phase"] == expected["predicted_phase"]
    assert row["model_scores"] == pytest.approx(expected["model_scores"], rel=1e-12, abs=1e-14)
    print(json.dumps(dict(scenario=scenario, card=card["incident_id"], score=card["risk_score"],
                          stamp=stamp, prediction_time=batch.utc(row["prediction_time"]),
                          phase=row["predicted_phase"], file=Path(evidence["source_file"]).name,
                          record=evidence["source_record"], sha256=evidence["raw_fingerprint"],
                          max_score_difference=max(abs(v - expected["model_scores"][k])
                                                   for k, v in row["model_scores"].items()))), flush=True)
