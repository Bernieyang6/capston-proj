"""Local-only Streamlit review of candidate incident JSON outputs."""
from __future__ import annotations

import json
import math
from pathlib import Path

from triage.correlate import ENTITY_FIELDS, _parse_timestamp


def load_cards(path: str) -> list[dict]:
    with Path(path).open(encoding="utf-8") as handle:
        cards = json.load(handle)
    if not isinstance(cards, list) or not all(isinstance(card, dict) for card in cards):
        raise ValueError("Expected a JSON array of incident cards")
    if any(card.get("evidence") is not None and not isinstance(card["evidence"], list) for card in cards):
        raise ValueError("Card evidence must be an array")
    return sorted(cards, key=lambda card: (-float(card.get("risk_score") or 0), str(card.get("time_start") or ""), str(card.get("incident_id") or "")))


def scenario_name(card: dict) -> str:
    return str(card.get("scenario") or "unknown")


def filter_cards(cards: list[dict], scenarios: list[str], priorities: list[str], entity: str = "",
                 start=None, end=None, include_unknown_time: bool = True) -> list[tuple[int, dict]]:
    selected = []
    for index, card in enumerate(cards):
        if scenario_name(card) not in scenarios or (card.get("risk_level") or "unknown") not in priorities:
            continue
        if entity and not any(entity.casefold() in str(value).casefold()
                              for values in (card.get("entities") or {}).values() for value in (values or [])):
            continue
        lo, hi = _parse_timestamp(card.get("time_start")), _parse_timestamp(card.get("time_end"))
        if lo is None or hi is None:
            if not include_unknown_time:
                continue
        elif (start and hi < start) or (end and lo > end):
            continue
        selected.append((index, card))
    return selected


def main() -> None:
    import streamlit as st

    st.set_page_config(page_title="Candidate incident review", layout="wide")
    st.title("Candidate incident review")
    st.caption("Offline prototype • Rule-based priorities are not attack probabilities • ATT&CK marker matches are not confirmed attacks")
    path_text = st.sidebar.text_input("Card file or directory", "outputs/demo_v2.json")
    path = Path(path_text).expanduser()
    if path.is_dir():
        files = sorted(path.glob("*.json"))
        if not files:
            st.info("No JSON card files in this directory.")
            return
        path = Path(st.sidebar.selectbox("Scenario output file", [str(p) for p in files]))
        st.sidebar.caption("One file is loaded at a time to bound memory. Select another file to review its evidence.")
    try:
        # Resource cache avoids copying huge evidence arrays on every interaction.
        cached_load = st.cache_resource(max_entries=1)(lambda name, modified, size: load_cards(name))
        stat = path.stat()
        cards = cached_load(str(path.resolve()), stat.st_mtime_ns, stat.st_size)
    except (OSError, ValueError, TypeError) as error:
        st.error(f"Cannot load cards: {error}")
        return
    if not cards:
        st.info("This output contains no candidate incidents.")
        return
    scenarios = sorted({scenario_name(c) for c in cards})
    priorities = [p for p in ("critical", "high", "medium", "low", "unknown") if any((c.get("risk_level") or "unknown") == p for c in cards)]
    selected_scenarios = st.sidebar.multiselect("Scenario", scenarios, default=scenarios)
    selected_priorities = st.sidebar.multiselect("Rule-based priority", priorities, default=priorities)
    entity = st.sidebar.text_input("Entity contains")
    start_text = st.sidebar.text_input("Start UTC (inclusive, optional)", placeholder="2026-01-01T00:00:00Z")
    end_text = st.sidebar.text_input("End UTC (inclusive, optional)", placeholder="2026-01-02T00:00:00Z")
    include_unknown = st.sidebar.checkbox("Include unknown time ranges", value=True)
    start, end = _parse_timestamp(start_text), _parse_timestamp(end_text)
    if (start_text and start is None) or (end_text and end is None) or (start and end and start > end):
        st.error("Enter valid ISO timestamps with start no later than end. Times are interpreted in UTC.")
        return
    filtered = filter_cards(cards, selected_scenarios, selected_priorities, entity, start, end, include_unknown)
    st.write(f"{len(filtered):,} of {len(cards):,} candidate incidents match. Time filters use overlapping card ranges.")
    if not filtered:
        st.info("No candidates match these filters.")
        return
    page_size = st.sidebar.selectbox("Cards per page", [10, 25, 50], index=1)
    pages = max(1, math.ceil(len(filtered) / page_size))
    page = int(st.sidebar.number_input("Card page", min_value=1, max_value=pages, value=1))
    visible = filtered[(page - 1) * page_size:page * page_size]
    st.dataframe([{"ID": c.get("incident_id", "unknown"), "Scenario": scenario_name(c),
                   "Rule-based score / 100": c.get("risk_score"), "Priority": c.get("risk_level"),
                   "Alerts": c.get("alert_count", len(c.get("evidence") or [])),
                   "Start": c.get("time_start"), "End": c.get("time_end"), "Duration (s)": c.get("duration_seconds")}
                  for _, c in visible], hide_index=True)
    selected = st.selectbox("Inspect candidate on this page", [index for index, _ in visible],
                            format_func=lambda i: f"{cards[i].get('incident_id', 'unknown')} · {scenario_name(cards[i])}")
    card = cards[selected]
    with st.expander("Candidate summary and evidence", expanded=True):
        st.write(card.get("summary") or "Legacy card: no readable summary was saved. Review the supporting evidence below.")
        st.write("Score ingredients")
        st.json(card.get("risk_reason") or {})
        st.write("Grouping settings")
        st.json(card.get("grouping") or {"policy": "unknown (legacy output)"})
        st.write("Missing fields (alert counts)")
        st.json(card.get("missing_fields") or {})
        entities = [{"Field": field, "Observed value": value}
                    for field in ENTITY_FIELDS for value in ((card.get("entities") or {}).get(field) or ["unknown"])]
        entity_page = int(st.number_input("Entity page (100 per page)", min_value=1,
                                         max_value=max(1, math.ceil(len(entities) / 100)), value=1, key=f"entities-{selected}"))
        st.dataframe(entities[(entity_page - 1) * 100:entity_page * 100], hide_index=True)
        mappings = card.get("attack_mappings") or []
        st.write("ATT&CK annotations — marker matches with supporting evidence")
        st.dataframe([{"Technique": m.get("id"), "Name": m.get("name"),
                       "Supporting alerts": len(m.get("evidence_refs") or m.get("evidence_alert_ids") or [])}
                      for m in mappings], hide_index=True)
        technique = st.selectbox("Timeline technique filter", ["All evidence"] + [m["id"] for m in mappings if m.get("id")], key=f"technique-{selected}")
        query = st.text_input("Evidence ID, reference, or message contains", key=f"query-{selected}").casefold()
        evidence = card.get("evidence") or []
        if technique != "All evidence":
            mapping = next(m for m in mappings if m.get("id") == technique)
            refs = set(mapping.get("evidence_refs") or [])
            ids = set(mapping.get("evidence_alert_ids") or [])
            evidence = [a for a in evidence if a.get("evidence_ref") in refs] if refs else [a for a in evidence if a.get("alert_id") in ids]
            if not refs:
                st.warning("Legacy annotation uses native IDs only; repeated IDs may be ambiguous.")
        if query:
            evidence = [a for a in evidence if any(query in str(a.get(k) or "").casefold() for k in ("alert_id", "evidence_ref", "message"))]
        evidence = sorted(evidence, key=lambda a: (_parse_timestamp(a.get("timestamp")) is None,
                          str(_parse_timestamp(a.get("timestamp")) or ""), str(a.get("evidence_ref") or a.get("alert_id") or "")))
        st.write(f"Chronological evidence timeline: {len(evidence):,} matching alerts; unknown times last.")
        evidence_page = int(st.number_input("Evidence page (100 per page)", min_value=1,
                                           max_value=max(1, math.ceil(len(evidence) / 100)), value=1, key=f"evidence-{selected}"))
        rows = evidence[(evidence_page - 1) * 100:evidence_page * 100]
        st.dataframe([{k: a.get(k) for k in ("timestamp", "alert_id", "source", "event_type", "severity", "evidence_ref")} for a in rows], hide_index=True)
        if rows:
            detail = st.selectbox("Alert detail within this evidence page", list(range(len(rows))),
                                  format_func=lambda i: f"{rows[i].get('timestamp') or 'unknown time'} · {rows[i].get('alert_id') or 'unknown ID'} · row {i+1}", key=f"detail-{selected}")
            st.json(rows[detail])
            st.caption("Source record numbers are 1-based JSON object positions. Full raw objects remain in the local source file; the fingerprint identifies retained raw content.")


if __name__ == "__main__":
    main()
