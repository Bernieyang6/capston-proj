"""Session-local batch analysis and verified access to the selected source records."""
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import chain, islice
import json
from pathlib import Path
import shutil
import tarfile
from tempfile import TemporaryDirectory

from triage.correlate import GroupingConfig, correlate_alerts
from triage.deduplicate import alert_fingerprint, deduplicate_alerts
from triage.load_data import infer_metadata, iter_raw_records
from triage.normalize import normalize_alert
from triage.summarize import summarize_incidents


GROUPING = GroupingConfig("bounded", 15, 15, "any")
ALERT_PAGE_SIZE = 10
RAW_DIR = Path(__file__).resolve().parents[2] / "data/raw"


@dataclass(frozen=True)
class Source:
    path: Path
    member: str | None = None

    @property
    def name(self):
        return Path(self.member or self.path).name


def server_catalog(directory, archive):
    """Prefer loose exports where both the directory and archive contain a detector."""
    files = {}
    if archive.is_file():
        with tarfile.open(archive, "r|gz") as tar:
            for info in tar:
                detector, scenario = infer_metadata(info.name)
                if info.isfile() and scenario and Path(info.name).suffix.lower() in {".json", ".jsonl"}:
                    files[scenario, detector] = Source(archive, info.name)
    if directory.is_dir():
        for path in sorted(directory.iterdir()):
            detector, scenario = infer_metadata(path)
            if scenario and path.suffix.lower() in {".json", ".jsonl"} and path.is_file():
                files[scenario, detector] = Source(path)
    catalog = defaultdict(list)
    for (scenario, _), source in sorted(files.items()):
        catalog[scenario].append(source)
    return dict(catalog)


def materialize_sources(sources, uploads, folder):
    """Own uploads and selected archive members for the lifetime of this result."""
    paths = []
    archives = defaultdict(dict)
    for i, src in enumerate(sources):
        if src.member is None:
            paths.append(src.path)
        else:
            dest = folder / f"source-{i}" / src.name
            archives[src.path][src.member] = dest
            paths.append(dest)
    for archive, wanted in archives.items():
        with tarfile.open(archive, "r|gz") as tar:
            for info in tar:
                if info.isfile() and info.name in wanted:
                    dest = wanted.pop(info.name)
                    dest.parent.mkdir()
                    with tar.extractfile(info) as src, dest.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if not wanted:
                        break
        if wanted:
            raise ValueError("A selected scenario file is missing from the server archive.")
    for i, upload in enumerate(uploads):
        name = Path(upload.name.replace("\\", "/")).name
        if Path(name).suffix.lower() not in {".json", ".jsonl"}:
            raise ValueError("Choose JSON or JSONL alert files.")
        dest = folder / f"upload-{i}" / name
        dest.parent.mkdir()
        dest.write_bytes(upload.getbuffer())
        paths.append(dest)
    return paths


@dataclass
class Batch:
    files: TemporaryDirectory = field(default_factory=lambda: TemporaryDirectory(prefix="alert-review-"))
    cards: list = field(default_factory=list)
    received: int = 0
    retained: int = 0
    scenarios: list = field(default_factory=list)
    events: list = field(default_factory=list)

    @property
    def evidence_file(self):
        return Path(self.files.name) / "evidence.jsonl"

    def alerts(self, card, page):
        with self.evidence_file.open("rb") as handle:
            handle.seek(card["pages"][page])
            return json.loads(handle.readline())


def normalized(path):
    detector, scenario = infer_metadata(path)
    for number, raw in enumerate(iter_raw_records(path), 1):
        source = detector
        if detector == "unknown":
            source = raw.get("source")
            if "AnalysisComponent" in raw and "LogData" in raw:
                source = "aminer"
            elif "rule" in raw and "agent" in raw:
                source = "wazuh"
            elif isinstance(source, dict):
                # ECS records can supply source.ip in place of a detector name.
                source = "unknown"
        if source is not None and not isinstance(source, str):
            raise ValueError(f"{path.name}, record {number}: expected a source name.")
        alert = normalize_alert(raw, source=source, scenario=scenario)
        alert.update(source_file=str(path), source_record=number)
        yield alert


def analyze_scenario(rows, evidence, batch, update):
    def counted():
        for alert in rows:
            batch.received += 1
            yield alert

    update(0.1, "Reading and deduplicating")
    unique = deduplicate_alerts(counted(), keep_raw=False)
    batch.retained += len(unique)
    update(0.55, "Grouping alerts")
    groups = correlate_alerts(unique, config=GROUPING)
    del unique
    update(0.75, "Scoring incidents")
    cards = summarize_incidents(groups, config=GROUPING, include_repeated=False)
    del groups
    update(0.9, "Indexing evidence")
    for card in cards:
        offsets = []
        alerts = card.pop("evidence")
        for start in range(0, len(alerts), ALERT_PAGE_SIZE):
            offsets.append(evidence.tell())
            page = alerts[start:start + ALERT_PAGE_SIZE]
            evidence.write(json.dumps(page, separators=(",", ":")).encode() + b"\n")
        card["pages"] = offsets
        for key in ("timeline", "attack_mappings", "missing_fields", "grouping"):
            del card[key]
    batch.cards.extend(cards)


def analyze(sources, uploads=(), progress=lambda fraction, message: None):
    if not (sources or uploads):
        raise ValueError("Select at least one scenario or upload an alert file.")
    batch = Batch()
    try:
        progress(0, "Opening selected files…")
        paths = materialize_sources(sources, uploads, Path(batch.files.name))
        by_scenario = defaultdict(list)
        embedded = defaultdict(list)
        for path in paths:
            _, scenario = infer_metadata(path)
            if scenario is not None:
                by_scenario[scenario].append(path)
            else:
                # Generic uploads may mix scenarios in one file, even sharing
                # a scenario with a detector-named file in this same batch.
                for alert in normalized(path):
                    embedded[alert["scenario"]].append(alert)
        scenarios = sorted(by_scenario.keys() | embedded.keys(), key=lambda s: (s is None, s or ""))
        with batch.evidence_file.open("wb") as evidence:
            for index, scenario in enumerate(scenarios):
                def update(fraction, stage):
                    progress((index + fraction) / len(scenarios),
                             f"{stage} · {scenario or 'Unassigned'} ({index + 1} of {len(scenarios)})")

                streams = (normalized(path) for path in by_scenario[scenario])
                rows = chain(embedded.pop(scenario, []), chain.from_iterable(streams))
                analyze_scenario(rows, evidence, batch, update)
        batch.cards.sort(key=lambda c: (-c["risk_score"], c["time_start"] or "", c["scenario"] or "", c["incident_id"]))
        batch.scenarios = sorted({c["scenario"] or "Unassigned" for c in batch.cards})
        batch.events = sorted({e for c in batch.cards for e in c["event_type_counts"]})
        progress(1.0, "Analysis complete")
        return batch
    except BaseException:
        batch.files.cleanup()
        raise


def original_alert(alert):
    """Only display the one-based source object if its canonical content still matches."""
    pos = alert["source_record"]
    try:
        records = iter_raw_records(alert["source_file"])
        try:
            raw = next(islice(records, pos - 1, pos), None)
        finally:
            records.close()
    except (OSError, ValueError) as error:
        raise ValueError("The original alert could not be read at its source location.") from error
    if raw is None:
        raise ValueError("The original alert is missing at its source location.")
    if alert_fingerprint({"raw": raw}) != alert["raw_fingerprint"]:
        raise ValueError("The original alert could not be verified. Its fingerprint has changed.")
    return raw
