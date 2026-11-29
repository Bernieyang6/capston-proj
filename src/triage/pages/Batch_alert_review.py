"""Streamlit page for the offline batch review workflow."""
from html import escape
from pathlib import Path
import re
import tarfile
import textwrap

import streamlit as st

from triage import batch

ROOT = Path(__file__).resolve().parents[3]
PER_PAGE = 12
FILTERS = ("priority", "scenario", "event", "entity")
POINTS = {
    "severity_points": "Highest alert severity",
    "alert_volume_points": "Alert count",
    "entity_points": "Observed entity fields",
    "attack_mapping_points": "ATT&CK marker matches",
}


def event_name(value):
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", value).replace("_", " ")
    text = re.sub(r"\bids suricata\b", "", text, flags=re.I)
    # Some normalized event names include a copy of the log after the rule text.
    log_detail = (r"\b(?:\d+ ){3}\d+\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec) \d"
                  r"|[/\\]|\b[0-9a-f]{12,}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-")
    text = re.split(log_detail, text, maxsplit=1, flags=re.I)[0]
    words = {"tls": "TLS", "dns": "DNS", "http": "HTTP", "ip": "IP", "sshd": "SSHD",
             "suricata": "Suricata", "powershell": "PowerShell"}
    text = " ".join(words.get(word.lower(), word.lower()) for word in text.split())
    return text[:1].upper() + text[1:] if text else "Other event"


def card_title(card):
    counts = {}
    for event, count in card["event_type_counts"].items():
        name = event_name(event)
        counts[name] = counts.get(name, 0) + count
    names = sorted(counts, key=lambda name: (-counts[name], name))[:2]
    return " · ".join(textwrap.shorten(name, width=44, placeholder="…") for name in names)


def time_range(card):
    start, end = card["time_start"], card["time_end"]
    if not start or not end:
        return "Time unknown"
    start = start.rstrip("Z").replace("T", " ")
    end = end.rstrip("Z").replace("T", " ")
    if start == end:
        return start + " UTC"
    return f"{start} – {end[11:] if start[:10] == end[:10] else end} UTC"


def clear_filters():
    for name in FILTERS:
        st.session_state["br-" + name] = "" if name == "entity" else None
    first_page()


def first_page():
    st.session_state["br-page"] = 0


def move_page(delta):
    st.session_state["br-page"] += delta


@st.cache_data(show_spinner="Finding server scenarios…", max_entries=4)
def catalog(directory, archive, version):
    return batch.server_catalog(directory, archive)


def version(path):
    try:
        stat = path.stat()
        return stat.st_mtime_ns, stat.st_size
    except FileNotFoundError:
        return None


def load_controls():
    mode = st.radio("Alert source", ["Use sample data", "Upload files", "Choose a server dataset"],
                    horizontal=True, label_visibility="collapsed")
    sources, uploads = [], []
    action = st
    if mode == "Use sample data":
        sources = [batch.Source(ROOT / "data/sample_alerts.json")]
    elif mode == "Upload files":
        uploads = st.file_uploader("Alert files", type=["json", "jsonl"], accept_multiple_files=True)
    else:
        directory = batch.RAW_DIR / "ait_ads"
        archive = batch.RAW_DIR / "ait_ads_original_exports.tar.gz"
        try:
            choices = catalog(directory, archive, (version(directory), version(archive)))
        except (OSError, EOFError, tarfile.TarError) as error:
            st.error(f"Could not read the server dataset. {error}")
            choices = {}
        if choices:
            picker, action = st.columns([3, 2], vertical_alignment="bottom")
            chosen = picker.multiselect("Server scenarios", sorted(choices), format_func=str.capitalize,
                                    default=["russellmitchell"] if "russellmitchell" in choices else [],
                                    placeholder="Choose one or more scenarios", select_all=True)
            sources = [src for scenario in chosen for src in choices[scenario]]
        else:
            st.info("No server scenarios are available. You can upload files or use the sample.")
    if action.button("Analyze alerts", type="primary"):
        progress = st.empty()
        try:
            result = batch.analyze(sources, uploads, progress.progress)
        except (OSError, ValueError, EOFError, tarfile.TarError) as error:
            st.error(f"Analysis could not finish. {error}")
            if "br-result" in st.session_state:
                st.info("Showing the last successful analysis.")
        else:
            st.session_state["br-result"] = result
            clear_filters()
        finally:
            progress.empty()


def show_details(result, card, key):
    st.write(card["incident_id"])
    st.text(card["summary"])
    points = card["risk_reason"]
    st.markdown("**Score breakdown**")
    st.write(" + ".join(f"{points[field]} ({label})" for field, label in POINTS.items())
             + f" = {card['risk_score']}/{points['cap']}")
    pages = len(card["pages"])
    st.markdown("**Alerts in time order**")
    page = 1
    if pages > 1:
        page = st.number_input(f"Alert page (1–{pages})", min_value=1, max_value=pages, key=key + "-page")
    try:
        alerts = result.alerts(card, page - 1)
    except (OSError, ValueError):
        st.error("This page of alert evidence could not be read. Analyze the source again to rebuild it.")
        return
    start = (page - 1) * batch.ALERT_PAGE_SIZE
    def alert_label(i):
        alert = alerts[i]
        return (f"{start + i + 1}. {alert['timestamp'] or 'Time unknown'} · "
                f"{alert['source']} · {event_name(alert['event_type'])}")
    choice = st.radio("Select an alert", range(len(alerts)), format_func=alert_label,
                      key=f"{key}-alert-{page}", label_visibility="collapsed")
    if st.button("View original alert", key=key + "-original"):
        alert = alerts[choice]
        try:
            raw = batch.original_alert(alert)
        except ValueError as error:
            st.error(str(error))
        else:
            st.caption(f"Fingerprint verified · {Path(alert['source_file']).name} · record {alert['source_record']:,}")
            st.json(raw)


def show_card(result, card, index):
    key = f"br-{Path(result.files.name).name}-{index}"
    points = card["risk_reason"]
    strongest = sorted(POINTS, key=lambda k: -points[k])[:2]
    why = " and ".join(f"{POINTS[k]} (+{points[k]})" for k in strongest if points[k])
    scenario = card["scenario"] or "Unassigned"
    count = card["alert_count"]
    with st.container(border=True, gap="xsmall"):
        st.html(f"<strong>{card['risk_level'].title()} · {card['risk_score']}/100</strong>"
                f"<h3 style='font-size:1.2rem;margin:0.2rem 0;padding:0'>{escape(card_title(card))}</h3>")
        st.caption(f"{scenario.capitalize()} · {time_range(card)} · {count:,} {'alert' if count == 1 else 'alerts'}")
        st.write("Why this ranks here — " + why + ".")
        if st.toggle("Show details", key=key):
            show_details(result, card, key)


def show_results(result):
    cards = result.cards
    st.subheader("Ranked incidents")
    st.markdown(f"**{result.received:,}** records received　·　**{result.retained:,}** after deduplication　·　"
                f"**{len(cards):,}** incident cards")
    if not cards:
        st.info("This batch contains no alerts.")
        return
    a, b, c, d = st.columns([1, 1.2, 1.8, 1.4])
    def select(column, label, key, choices, fmt):
        return column.selectbox(label, choices, index=None, placeholder="All", format_func=fmt,
                                key="br-" + key, on_change=first_page)
    priority = select(a, "Priority", "priority", ["critical", "high", "medium", "low"], str.title)
    scenario = select(b, "Scenario", "scenario", result.scenarios, str.capitalize)
    event = select(c, "Event type", "event", result.events,
                   lambda value: value.replace("_", " "))
    query = d.text_input("Host, user, or IP", key="br-entity", on_change=first_page).strip().casefold()
    matches = [(index, card) for index, card in enumerate(cards)
               if (not priority or card["risk_level"] == priority)
               and (not scenario or (card["scenario"] or "Unassigned") == scenario)
               and (not event or event in card["event_type_counts"])
               and (not query or any(query in value.casefold() for values in card["entities"].values() for value in values))]
    page = st.session_state.setdefault("br-page", 0)
    pages = (len(matches) + PER_PAGE - 1) // PER_PAGE
    with st.container(horizontal=True, vertical_alignment="center"):
        count = len(matches)
        st.markdown(f"**{count:,}** matching {'incident' if count == 1 else 'incidents'}"
                    + (f" · Page {page + 1} of {pages}" if pages > 1 else ""))
        st.button("Clear filters", on_click=clear_filters, type="tertiary")
        if pages > 1:
            st.button("Previous", disabled=page == 0, on_click=move_page, args=(-1,))
            st.button("Next", disabled=page + 1 >= pages, on_click=move_page, args=(1,))
    if not matches:
        st.info("No incidents match these filters.")
    for index, card in matches[page * PER_PAGE:(page + 1) * PER_PAGE]:
        show_card(result, card, index)


st.set_page_config(page_title="Batch alert review", layout="wide", initial_sidebar_state="collapsed")
st.html("<style>[data-testid='stMainBlockContainer'] {padding-top:3.5rem}</style>")
with st.container(width=1100):
    st.title("Review alerts")
    load_controls()
    if "br-result" in st.session_state:
        show_results(st.session_state["br-result"])
