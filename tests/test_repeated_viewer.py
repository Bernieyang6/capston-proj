"""Exercise group and member pagination in the actual Streamlit application."""
import json
from pathlib import Path

from streamlit.testing.v1 import AppTest
from triage.repeated import add_repeated_groups

VIEWER=Path(__file__).resolve().parents[1]/'src/triage/viewer.py'


def open_app(path):
    app=AppTest.from_file(str(VIEWER),default_timeout=15).run()
    app.sidebar.text_input[0].set_value(str(path)).run()
    assert not app.exception
    return app


def test_all_group_pages_and_all_member_pages_are_reachable(tmp_path):
    evidence=[{'alert_id':'reused','evidence_ref':f'r{i:04}', 'timestamp':'2026-01-01T00:00:00Z',
               'message':'repeated' if i<205 else f'rare observation {i}'} for i in range(409)]
    card=add_repeated_groups({'incident_id':'dense','evidence':evidence,'alert_count':409})
    path=tmp_path/'v3.json';path.write_text(json.dumps([card]))
    app=open_app(path)
    group=card['repeated_groups'][0]
    seen_members=[]
    for page in (1,2,3):
        app.number_input(key=f"member-page-0-{group['group_ref']}").set_value(page).run()
        assert not app.exception
        seen_members.extend(app.dataframe[2].value['evidence_ref'].tolist())
        assert len(app.dataframe[2].value)<=100
    assert seen_members==[e['evidence_ref'] for e in evidence[:205]]
    app.selectbox(key=f"member-detail-0-{group['group_ref']}").set_value(4).run()
    assert any('r0204' in element.value for element in app.json)
    seen_groups=[]
    for page in (1,2,3):
        app.number_input(key='group-page-0').set_value(page).run()
        assert not app.exception
        seen_groups.extend(app.dataframe[1].value['Group'].tolist())
        assert len(app.dataframe[1].value)<=100
    assert seen_groups==[g['group_ref'] for g in card['repeated_groups']]
    app.selectbox(key='group-choice-0').set_value(204).run()
    expected=card['evidence'][card['repeated_groups'][204]['member_indices'][0]]['evidence_ref']
    assert app.dataframe[2].value['evidence_ref'].tolist()==[expected]
    # Rare-first access does not remove the complete independent timeline.
    app.selectbox(key='group-order-0').set_value('Rare observations first').run()
    app.number_input(key='group-page-0').set_value(1).run()
    assert app.dataframe[1].value['Original alerts'].iloc[0]==1
    assert len(app.dataframe[-1].value)==100
    app.number_input(key='evidence-0').set_value(5).run()
    assert len(app.dataframe[-1].value)==9
    assert not app.exception


def test_legacy_v2_computes_groups_without_writing_file_and_keeps_native_id_collisions(tmp_path):
    evidence=[{'alert_id':'same','source':None,'message':'identical'} for _ in range(102)]
    path=tmp_path/'v2.json';path.write_text(json.dumps([{'schema_version':2,'evidence':evidence}]))
    before=path.read_bytes()
    app=open_app(path)
    app.checkbox(key='show-groups-0').set_value(True).run()
    assert not app.exception
    assert app.dataframe[1].value['Original alerts'].tolist()==[102]
    member_control=next(w for w in app.number_input if w.label.startswith('Group member page'))
    member_control.set_value(2).run()
    assert len(app.dataframe[2].value)==2
    assert any('Legacy file' in x.value for x in app.info)
    assert path.read_bytes()==before


def test_v3_empty_card_missing_presentation_fields(tmp_path):
    path=tmp_path/'empty.json'
    path.write_text('[{"schema_version":3,"alert_count":0,"evidence":null,"repeated_groups":null}]')
    app=open_app(path)
    assert not app.exception
    assert any('no original alerts' in x.value for x in app.info)
