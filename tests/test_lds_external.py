"""External source routing and opt-in rehearsal of the published cup examples."""
import json
import os
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from triage import batch


def test_external_routing_is_scoped_to_its_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(batch, 'LDS_DIR', tmp_path / 'external')
    sources = batch.lds_sources('cup')
    assert [batch.batch_metadata(s.path) for s in sources] == [('aminer', 'cup'), ('wazuh', 'cup')]
    assert batch.batch_metadata(tmp_path / 'ossec_cup.json') == ('unknown', None)
    assert batch.batch_metadata(tmp_path / 'fox_wazuh.json') == ('wazuh', 'fox')


@pytest.mark.skipif(os.getenv('RUN_LDS_VIEWER') != '1', reason='requires pinned external exports')
def test_external_cup_viewer():
    page = Path(batch.__file__).with_name('pages') / 'Batch_alert_review.py'
    app = AppTest.from_file(str(page), default_timeout=180).run()
    assert app.radio[0].value == 'Full dataset · Wazuh + AMiner'
    full, missing = batch.full_sources(batch.server_catalog(
        batch.RAW_DIR / 'ait_ads', batch.RAW_DIR / 'ait_ads_original_exports.tar.gz'))
    assert not missing and len(set(full)) == 16
    app.radio[0].set_value('AIT-LDS v1.1').run()
    assert app.selectbox[0].value == 'cup'
    next(b for b in app.button if b.label == 'Analyze alerts').click().run()
    assert not app.error and not app.exception
    result = app.session_state['br-result']
    assert result.received == 21723 and result.scored == 139
    # These exhibit the upload disagreement followed by two predictions on the same escalation card.
    with (batch.LDS_DIR / 'ossec_cup.json').open() as f:
        expected = {i: json.loads(line) for i, line in enumerate(f, 1) if i in (7922, 7923, 7925)}
    for index, card_id, time, phase, pos in [
        (1, 'incident-005', '19:32:44', 'cracking', 7922),
        (2, 'incident-13260', '19:37:19', 'service_stop', 7923),
        (2, 'incident-13260', '19:38:27', 'privilege_escalation', 7925),
    ]:
        card = result.cards[index]
        assert card['incident_id'] == card_id
        app.toggle[index].set_value(True).run()
        stamp = f'2020-03-04T{time}Z'
        widget = next(s for s in app.selectbox if s.label.startswith('Target second'))
        assert f'{stamp} · {phase}' in widget.options
        widget.set_value(stamp).run()
        next(b for b in app.button if b.label == 'View supporting original alert').click().run()
        assert not app.error and not app.exception
        assert json.loads(app.json[0].value) == expected[pos]
        assert any(f'Fingerprint verified · ossec_cup.json · record {pos:,}' in c.value for c in app.caption)
        p, off = divmod(card['targets'][stamp][0], batch.ALERT_PAGE_SIZE)
        assert result.alerts(card, p)[off]['raw_fingerprint'] == batch.alert_fingerprint({'raw': expected[pos]})
        print(f"{card_id} {stamp} {phase} {pos} {card['risk_score']}/100", flush=True)
        app.toggle[index].set_value(False).run()

    # An AMiner locator refers to its array element, independent of physical line breaks.
    with (batch.LDS_DIR / 'aminer_cup.txt').open() as f:
        first_aminer = json.load(f)[0]
    stamp = '2020-03-04T19:17:33Z'
    for index, card in enumerate(result.cards[:12]):
        if stamp not in card['targets']:
            continue
        first, stop = card['targets'][stamp]
        for i in range(first, stop):
            p, off = divmod(i, batch.ALERT_PAGE_SIZE)
            a = result.alerts(card, p)[off]
            if a['source'] == 'aminer' and a['source_record'] == 1:
                app.toggle[index].set_value(True).run()
                next(s for s in app.selectbox if s.label.startswith('Target second')).set_value(stamp).run()
                if stop - first > 1:
                    next(w for w in app.number_input if w.label.startswith('Supporting target')).set_value(i-first+1).run()
                next(b for b in app.button if b.label == 'View supporting original alert').click().run()
                assert not app.error and not app.exception
                assert json.loads(app.json[0].value) == first_aminer
                assert any('Fingerprint verified · aminer_cup.txt · record 1' in c.value for c in app.caption)
                print(f"{card['incident_id']} {stamp} AMiner array record 1", flush=True)
                return
    pytest.fail('Cup AMiner example was missing from the first page')
