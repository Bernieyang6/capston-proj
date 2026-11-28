"""Local-only Streamlit review of candidate incident JSON outputs."""
from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path

from triage.correlate import ENTITY_FIELDS, _parse_timestamp
from triage.phase_review import load_predictions, matching_predictions, resolve_evidence, utc
from triage.repeated import add_repeated_groups, chronological_indices, member_page


def discover_card_files(output_dir: Path) -> list[str]:
    """Find likely card exports using small headers, not full evidence loads."""
    matches = []
    if output_dir.is_dir():
        for path in output_dir.rglob("*.json"):
            try:
                with path.open(encoding="utf-8") as handle:
                    prefix = handle.read(16384).lstrip()
                if prefix.startswith("[") and re.search(r'"incident_id"\s*:', prefix):
                    matches.append(str(path.resolve()))
            except (OSError, UnicodeError):
                continue
    return sorted(matches)


def load_sample_cards(path: str) -> list[dict]:
    """Use the repository's existing small sample, without writing outputs."""
    from triage.main import run_pipeline

    _, _, cards = run_pipeline(path)
    return sorted(cards, key=lambda card: -float(card.get("risk_score") or 0))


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


def timeline_selection(evidence: list[dict], order: list[int], mappings: list[dict],
                       technique: str, query: str) -> list[int]:
    """Filter locators, never copy full records; the unfiltered path is O(1)."""
    refs = ids = None
    if technique != "All evidence":
        mapping = next(m for m in mappings if m.get("id") == technique)
        refs = set(mapping.get("evidence_refs") or [])
        ids = set(mapping.get("evidence_alert_ids") or [])
    if refs is None and not query:
        return order
    return [i for i in order if
            (refs is None or (evidence[i].get("evidence_ref") in refs if refs else evidence[i].get("alert_id") in ids))
            and (not query or any(query in str(evidence[i].get(k) or "").casefold()
                                  for k in ("alert_id", "evidence_ref", "message")))]


def render_repeated(st, card: dict, selected: int) -> None:
    """Render at most 100 groups and 100 member rows, with full detail on request."""
    groups = card["repeated_groups"]
    st.write(card["repeated_summary"])
    if not groups:
        st.info("This card has no original alerts or observation groups.")
        return
    sort_order = st.selectbox("Observation group order", ["Most frequent first", "Rare observations first"], key=f"group-order-{selected}")
    # Stored order is (-count, ref). Reverse traversal exposes rare observations
    # without allocating another list of potentially hundreds of thousands.
    pages = math.ceil(len(groups) / 100)
    page = int(st.number_input("Observation group page (100 per page)", min_value=1, max_value=pages,
                               value=1, key=f"group-page-{selected}"))
    start, end = (page-1)*100, min(page*100, len(groups))
    indices = list(range(start, end)) if sort_order == "Most frequent first" else [len(groups)-1-i for i in range(start,end)]
    st.dataframe([{"Group": groups[i]["group_ref"], "Original alerts": groups[i]["alert_count"],
                   "First": groups[i]["time_first"], "Last": groups[i]["time_last"],
                   "Source": groups[i]["fields"].get("source"),
                   "Event type": groups[i]["fields"].get("event_type"),
                   "Message excerpt": str(groups[i]["fields"].get("message"))[:120]}
                  for i in indices], hide_index=True)
    choice = st.selectbox("Inspect observation group on this page", indices,
                          format_func=lambda i: f"{groups[i]['alert_count']:,} original alerts · {groups[i]['group_ref']}",
                          key=f"group-choice-{selected}")
    group = groups[choice]
    st.write(f"Selected group: {group['alert_count']:,} original alerts. Exact matching fields:")
    st.json(group["fields"])
    st.caption(f"Unknown timestamps: {group['unknown_timestamp_count']:,}. Representative evidence references:")
    st.json(group["representative_evidence_refs"])
    member_page_number = int(st.number_input("Group member page (100 original alerts per page)", min_value=1,
                                             max_value=max(1, math.ceil(group['alert_count']/100)), value=1,
                                             key=f"member-page-{selected}-{group['group_ref']}"))
    rows = member_page(card, group, member_page_number)
    st.dataframe([{k: row.get(k) for k in ("timestamp", "alert_id", "source", "event_type", "severity", "evidence_ref")}
                  for row in rows], hide_index=True)
    if rows:
        detail = st.selectbox("Original alert detail within this group page", list(range(len(rows))),
                              format_func=lambda i: f"{rows[i].get('timestamp') or 'unknown time'} · {rows[i].get('alert_id') or 'unknown ID'} · row {i+1}",
                              key=f"member-detail-{selected}-{group['group_ref']}")
        st.json(rows[detail])


def render_experiment_results(st) -> None:
    """Display saved milestone figures without loading incident outputs."""
    st.header("Milestone 2: What we tested")
    st.write(
        "These comparisons examine model choice, completed observation "
        "windows, and preceding alert history."
    )
    figures = (
        Path(__file__).resolve().parents[2]
        / "results/milestone2_figures/report"
    )
    sections = [
        (
            "Model comparison",
            "03_model_comparison.png",
            "We compared models using the same one-second inputs. "
            "More flexible models helped, but difficult phases remained.",
        ),
        (
            "Completed-window comparison",
            "04_completed_window_performance.png",
            "We compared 1, 10, 30, and 60-second observation windows. "
            "Longer windows did not improve performance in this study "
            "and changed which targets could be evaluated.",
        ),
        (
            "Preceding-history comparison",
            "06_preceding_context.png",
            "We kept the same one-second targets and added preceding alerts. "
            "SVM performed best with 10 seconds of history; "
            "more history was not always better.",
        ),
    ]
    for title, filename, explanation in sections:
        st.subheader(title)
        image_path = figures / filename
        if image_path.is_file():
            st.image(str(image_path))
        else:
            st.info(
                f"Missing plot: {filename}. Add the saved plot under "
                "results/milestone2_figures/report to display it here."
            )
        st.write(explanation)
    st.caption(
        "These are saved research results on phase-time proxy labels. "
        "They do not determine the selected incident's severity."
    )


def render_phase_review(st, root, prediction_file, cards, selected, source_identity):
    st.subheader("Candidate phase")
    predictions = {}
    if prediction_file:
        path = root / Path(prediction_file).expanduser()
        try:
            stat = path.stat()
            cached_load = st.cache_resource(max_entries=2)(
                lambda path, modified, size: load_predictions(path))
            predictions = cached_load(path, stat.st_mtime_ns, stat.st_size)
        except (OSError, ValueError) as error:
            st.warning(f"Cannot load saved phase predictions: {error}")
            return
    card = cards[selected]
    matches = matching_predictions(card, predictions)
    if not matches:
        st.info("No phase prediction available for this interval.")
        return
    st.caption("Scenario-level context for analyst review")
    intervals = [f"[{utc(row['target_start'])}, {utc(row['target_end'])})" for row in matches]
    st.dataframe([{"Target interval (UTC)": interval, "Candidate phase": row["predicted_phase"],
                   "Model version": row["model_version"]} for interval, row in zip(intervals, matches)],
                 hide_index=True)
    index = st.selectbox("Inspect predicted interval", range(len(matches)),
                         format_func=intervals.__getitem__) if len(matches) > 1 else 0
    row = matches[index]
    if (row["scenario"], row["target_start"], row["target_end"], row["model_version"]) == (
            "fox", 1642509551, 1642509552, "final-mlp-v1"):
        st.caption("Fox development demonstration")
    st.caption(f"Preceding history (UTC) [{utc(row['history_start'])}, {utc(row['history_end'])})")
    archive = root / "data/raw/ait_ads_original_exports.tar.gz"
    # Card membership and archive reads are independent of the selected card and its filters.
    try:
        stat = archive.stat()
        signature = (stat.st_mtime_ns, stat.st_size)
    except OSError:
        signature = None
    cached_evidence = st.cache_resource(max_entries=4)(
        lambda source_identity, archive, signature, row, _cards: resolve_evidence(_cards, row, archive))
    entries = cached_evidence(source_identity, archive, signature, row, cards)
    resolved = sum(entry["error"] is None for entry in entries)
    st.write(f"Prediction evidence · {resolved} of {len(entries)} references resolved")
    if not entries:
        return

    def label(i):
        entry = entries[i]
        ref = entry["reference"]
        if not isinstance(ref, dict):
            return f"{i+1}. Unresolved reference"
        scope = {"current": "Target second", "history": "Preceding history"}.get(ref.get("scope"), "Unknown scope")
        locator = entry.get("locator", (ref.get("member"), ref.get("object_position")))
        if entry["error"]:
            membership = "Unresolved"
        elif card.get("incident_id") in entry["cards"]:
            membership = "This card"
        else:
            membership = "Scenario context"
            if entry["cards"]:
                membership += " · " + ", ".join(entry["cards"])
        field = f" · {ref['field']}" if ref.get("field") else ""
        return f"{i+1}. {scope} · {ref.get('source')} object {locator[1]}{field} · {membership}"

    choice = st.selectbox("Inspect prediction evidence", range(len(entries)), format_func=label)
    entry = entries[choice]
    st.json(entry["reference"])
    if entry["error"]:
        st.warning(f"Unresolved reference · {entry['error']}")
    else:
        member, position = entry["locator"]
        st.caption(f"Original record · {member} · object {position} · raw SHA256 verified")
        st.json(entry["raw"])


def main() -> None:
    import streamlit as st

    st.set_page_config(page_title="Candidate incident review", layout="wide")
    st.title("Candidate incident review")
    st.caption("Offline prototype • Rule-based priorities are not attack probabilities • ATT&CK marker matches are not confirmed attacks")
    selected_page = st.sidebar.radio(
        "Page", ["Incident explorer", "Experiment results"]
    )
    if selected_page == "Experiment results":
        render_experiment_results(st)
        return

    root = Path(__file__).resolve().parents[2]
    source_mode = st.sidebar.selectbox(
        "Data source", ["Saved incident cards", "Sample alerts (small demo)"],
        key="source-mode",
    )
    if source_mode == "Sample alerts (small demo)":
        path = root / "data/sample_alerts.json"
        st.info("Small demonstration from the repository's sample alerts. These are demo incidents, not the full dataset.")
    else:
        found = st.cache_data(ttl=30, show_spinner=False)(discover_card_files)(root / "outputs")
        chosen_file = st.sidebar.selectbox(
            "Saved card file", ["Enter a path below"] + found,
            format_func=lambda p: str(Path(p).relative_to(root)) if Path(p).is_relative_to(root) else p,
            key="saved-card-file",
        )
        if chosen_file == "Enter a path below":
            path_text = st.sidebar.text_input("Card file or directory", os.environ.get("TRIAGE_CARD_FILE", "outputs/demo_v3.json"))
            path = Path(path_text).expanduser()
            if not path.is_absolute():
                path = root / path
        else:
            path = Path(chosen_file)
        if path.is_dir():
            files = sorted(path.glob("*.json"))
            if not files:
                st.info("No JSON card files in this directory. Choose another source or Sample alerts (small demo).")
                return
            path = Path(st.sidebar.selectbox("Scenario output file", [str(p) for p in files]))
            st.sidebar.caption("One file is loaded at a time. Select another file to review more incidents.")
    try:
        # Resource cache avoids copying huge evidence arrays on every interaction.
        cached_load = st.cache_resource(max_entries=1)(
            lambda name, modified, size, sample: load_sample_cards(name) if sample else load_cards(name))
        stat = path.stat()
        cards = cached_load(str(path.resolve()), stat.st_mtime_ns, stat.st_size,
                            source_mode == "Sample alerts (small demo)")
    except (OSError, ValueError, TypeError) as error:
        st.error(f"Cannot load cards: {error}")
        st.info("Choose another saved card file, or select Sample alerts (small demo) in Data source.")
        return
    # A different source must not inherit the previous source's selected rows or pages.
    source_identity = (source_mode, str(path.resolve()), stat.st_mtime_ns, stat.st_size)
    if st.session_state.get("loaded-source") != source_identity:
        for key in list(st.session_state):
            if key in {"scenario-filter", "priority-filter", "card-page", "candidate-choice"} or key.startswith((
                "show-groups-", "group-", "member-", "entities-", "technique-", "query-", "evidence-", "detail-"
            )):
                del st.session_state[key]
        st.session_state["loaded-source"] = source_identity
    if not cards:
        st.info("This output contains no candidate incidents.")
        return
    scenarios = sorted({scenario_name(c) for c in cards})
    priorities = ["critical", "high", "medium", "low", "unknown"]
    counts = {p: sum((c.get("risk_level") or "unknown") == p for c in cards) for p in priorities}
    st.caption(f"Loaded {len(cards):,} incidents from {path.name}. " + " · ".join(f"{p}: {n:,}" for p, n in counts.items()))
    if len(cards) == 1:
        st.info("This file contains only one incident. To browse more, choose another Saved card file or select Sample alerts (small demo).")
    selected_scenarios = st.sidebar.multiselect("Scenario", scenarios, default=scenarios, key="scenario-filter")
    selected_priorities = st.sidebar.multiselect(
        "Rule-based priority", priorities, default=priorities, key="priority-filter",
        format_func=lambda p: f"{p} ({counts[p]:,} in loaded file)",
    )
    st.sidebar.caption("Priority filters which incidents are shown; it does not change their rating. Clear the selection, then choose low to view only low-priority incidents.")
    entity = st.sidebar.text_input("Entity contains")
    start_text = st.sidebar.text_input("Start UTC (inclusive, optional)", placeholder="2026-01-01T00:00:00Z")
    end_text = st.sidebar.text_input("End UTC (inclusive, optional)", placeholder="2026-01-02T00:00:00Z")
    prediction_file = st.sidebar.text_input("Saved phase predictions (optional JSONL)",
                                            os.environ.get("TRIAGE_PREDICTIONS", "")).strip()
    include_unknown = st.sidebar.checkbox("Include unknown time ranges", value=True)
    start, end = _parse_timestamp(start_text), _parse_timestamp(end_text)
    if (start_text and start is None) or (end_text and end is None) or (start and end and start > end):
        st.error("Enter valid ISO timestamps with start no later than end. Times are interpreted in UTC.")
        return
    filtered = filter_cards(cards, selected_scenarios, selected_priorities, entity, start, end, include_unknown)
    st.write(f"{len(filtered):,} of {len(cards):,} candidate incidents match. Time filters use overlapping card ranges.")
    if not filtered:
        st.info("No candidates match these filters in the loaded file. Select a priority with a nonzero count, clear other filters, or load another card file.")
        return
    page_size = st.sidebar.selectbox("Cards per page", [10, 25, 50], index=1)
    pages = max(1, math.ceil(len(filtered) / page_size))
    st.session_state["card-page"] = min(max(int(st.session_state.get("card-page", 1)), 1), pages)
    page = int(st.sidebar.number_input("Card page", min_value=1, max_value=pages, value=1, key="card-page"))
    visible = filtered[(page - 1) * page_size:page * page_size]
    st.dataframe([{"ID": c.get("incident_id", "unknown"), "Scenario": scenario_name(c),
                   "Rule-based score / 100": c.get("risk_score"), "Priority": c.get("risk_level"),
                   "Original alerts": c.get("alert_count", len(c.get("evidence") or [])),
                   "Displayed groups": c.get("repeated_group_count"),
                   "Start": c.get("time_start"), "End": c.get("time_end"), "Duration (s)": c.get("duration_seconds")}
                  for _, c in visible], hide_index=True)
    visible_indices = [index for index, _ in visible]
    if st.session_state.get("candidate-choice") not in visible_indices:
        st.session_state["candidate-choice"] = visible_indices[0]
    selected = st.selectbox("Inspect candidate on this page", visible_indices, key="candidate-choice",
                            format_func=lambda i: f"{cards[i].get('incident_id', 'unknown')} · {scenario_name(cards[i])}")
    card = cards[selected]
    with st.expander("Candidate summary and evidence", expanded=True):
        st.write(card.get("summary") or "Legacy card: no readable summary was saved. Review the supporting evidence below.")
        st.caption("Observation groups are a presentation layer. Every original alert remains available; scores and incident boundaries are unchanged.")
        render_phase_review(st, root, prediction_file, cards, selected, source_identity)
        if st.checkbox("Show repeated observations", value=card.get("schema_version", 2) >= 3, key=f"show-groups-{selected}"):
            cached_groups = st.cache_resource(max_entries=1)(
                lambda name, modified, size, index, _card: _card
                if isinstance(_card.get("repeated_groups"), list) and isinstance(_card.get("repeated_summary"), str)
                else add_repeated_groups(_card))
            presentation = cached_groups(str(path.resolve()), stat.st_mtime_ns, stat.st_size, selected, card)
            if "repeated_groups" not in card:
                st.info("Legacy file: presentation groups are computed locally from its available fields. The file is unchanged; absent detector identifiers remain unknown.")
            render_repeated(st, presentation, selected)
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
        cached_order = st.cache_resource(max_entries=1)(
            lambda name, modified, size, index, _evidence: chronological_indices(_evidence))
        order = cached_order(str(path.resolve()), stat.st_mtime_ns, stat.st_size, selected, evidence)
        cached_selection = st.cache_resource(max_entries=4)(
            lambda name, modified, size, index, technique, query, _evidence, _order, _mappings:
                timeline_selection(_evidence, _order, _mappings, technique, query))
        selected_indices = cached_selection(str(path.resolve()), stat.st_mtime_ns, stat.st_size, selected,
                                             technique, query, evidence, order, mappings)
        if technique != "All evidence" and not next(m for m in mappings if m.get("id") == technique).get("evidence_refs"):
            st.warning("Legacy annotation uses native IDs only; repeated IDs may be ambiguous.")
        st.write(f"Complete chronological evidence timeline: {len(selected_indices):,} matching original alerts; unknown times last. Group selection does not filter this timeline.")
        evidence_page = int(st.number_input("Evidence page (100 per page)", min_value=1,
                                           max_value=max(1, math.ceil(len(selected_indices) / 100)), value=1, key=f"evidence-{selected}"))
        rows = [evidence[i] for i in selected_indices[(evidence_page - 1) * 100:evidence_page * 100]]
        st.dataframe([{k: a.get(k) for k in ("timestamp", "alert_id", "source", "event_type", "severity", "evidence_ref")} for a in rows], hide_index=True)
        if rows:
            detail = st.selectbox("Alert detail within this evidence page", list(range(len(rows))),
                                  format_func=lambda i: f"{rows[i].get('timestamp') or 'unknown time'} · {rows[i].get('alert_id') or 'unknown ID'} · row {i+1}", key=f"detail-{selected}")
            st.json(rows[detail])
            st.caption("Source record numbers are 1-based JSON object positions. Full raw objects remain in the local source file; the fingerprint identifies retained raw content.")


if __name__ == "__main__":
    main()
