"""Session-local batch analysis and verified access to the selected source records."""
from collections import defaultdict
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from itertools import chain, groupby, islice
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory, TemporaryFile

from triage.correlate import GroupingConfig, correlate_alerts
from triage.deduplicate import alert_fingerprint, iter_unique_alerts
from triage.load_data import infer_metadata, iter_raw_records
from triage.normalize import normalize_alert
from triage.phase_review import utc
from triage.summarize import summarize_incidents


GROUPING = GroupingConfig("bounded", 15, 15, "any")
ALERT_PAGE_SIZE = 10
RAW_DIR = Path(__file__).resolve().parents[2] / "data/raw"
AIT_SCENARIOS = ("fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson")
DETECTORS = ("aminer", "wazuh")
LDS_DIR = RAW_DIR.parent / "external/ait_lds_v11"
LDS_SERVERS = ("cup", "onion", "insect", "spiral")
LDS_FILES = {
    name: (source, server)
    for server in LDS_SERVERS
    for source, name in (("aminer", f"aminer_{server}.txt"), ("wazuh", f"ossec_{server}.json"))
}
PACKAGE = Path(__file__).resolve().parents[2] / "models/final_mlp_v1"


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


def full_sources(catalog):
    sources, missing = [], []
    for scenario in AIT_SCENARIOS:
        available = {infer_metadata(src.name)[0]: src for src in catalog.get(scenario, [])}
        for detector in DETECTORS:
            if detector in available:
                sources.append(available[detector])
            else:
                missing.append(f"{scenario} · {detector}")
    return sources, missing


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
    scenario_count: int = 0
    predictions: dict = field(default_factory=dict)
    eligible: int = 0
    label: str = "Uploaded files"

    @property
    def scored(self):
        return sum(map(len, self.predictions.values()))

    @property
    def evidence_file(self):
        return Path(self.files.name) / "evidence.jsonl"

    def alerts(self, card, page):
        with self.evidence_file.open("rb") as handle:
            handle.seek(card["pages"][page])
            return json.loads(handle.readline())


def batch_metadata(path):
    if path.parent == LDS_DIR and path.name in LDS_FILES:
        return LDS_FILES[path.name]
    return infer_metadata(path)


def lds_sources(server):
    if server not in LDS_SERVERS:
        raise ValueError(f"Unknown AIT-LDS v1.1 server: {server}")
    return [Source(LDS_DIR / name) for name, (_, owner) in LDS_FILES.items() if owner == server]


def normalized(path, *, require_records=False):
    detector, scenario = batch_metadata(path)
    number = 0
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
    if not number and (require_records or path.parent == LDS_DIR):
        raise ValueError(f"Empty detector export: {path.name}")


@contextmanager
def inference_worker(scenario, output):
    """Stream the same input to the frozen runtime while processing the cards."""
    if not scenario:
        yield None
        return
    env = dict(os.environ, PYTHONPATH=str(PACKAGE / "src"), OPENBLAS_NUM_THREADS="1",
               OMP_NUM_THREADS="1", MKL_NUM_THREADS="1")
    with TemporaryFile() as errors:
        with subprocess.Popen(
            [sys.executable, "-BsP", str(Path(__file__).with_name("batch_inference.py")), str(PACKAGE)],
            env=env, stdin=subprocess.PIPE, stdout=output, stderr=errors,
        ) as worker:
            try:
                yield worker.stdin
                worker.stdin.close()
                if worker.wait() != 0:
                    raise BrokenPipeError
            except BrokenPipeError:
                worker.wait()
                errors.seek(0)
                detail = errors.read().decode(errors="replace").strip().splitlines()
                raise ValueError(f"Phase inference failed for {scenario}. "
                                 + (detail[-1] if detail else "The model worker stopped.")) from None
            finally:
                if worker.poll() is None:
                    worker.kill()
                # A failed worker may have exited before its pipe buffer flushed.
                with suppress(BrokenPipeError):
                    worker.stdin.close()


def analyze_scenario(scenario, rows, evidence, batch, update):
    def counted():
        for alert in rows:
            batch.received += 1
            if batch.received % 25000 == 0:
                update(0.1, f"Reading and deduplicating · {batch.received:,} records")
            yield alert

    update(0.1, "Reading and deduplicating")
    predictions = {}
    unique = []
    with TemporaryFile() as output:
        with inference_worker(scenario, output) as stream:
            for alert in iter_unique_alerts(counted()):
                raw = alert.pop("raw")
                if stream is not None and alert["timestamp"]:
                    source = alert["source"] if alert["source"] in DETECTORS else "other"
                    envelope = dict(scenario=scenario, source=source, raw=raw,
                                    member=alert["source_file"], object_position=alert["source_record"])
                    stream.write(json.dumps(envelope, separators=(",", ":")).encode() + b"\n")
                unique.append(alert)
            batch.retained += len(unique)
            update(0.45, "Scoring one-second targets")
        output.seek(0)
        for row in map(json.loads, output):
            predictions[utc(row["target_start"])] = row
    batch.predictions[scenario] = predictions
    update(0.55, "Grouping alerts")
    groups = correlate_alerts(unique, config=GROUPING)
    del unique
    update(0.75, "Scoring incidents")
    cards = summarize_incidents(groups, config=GROUPING, include_repeated=False)
    del groups
    update(0.9, "Indexing evidence")
    target_seconds = set()
    for card in cards:
        offsets = []
        alerts = card.pop("evidence")
        # Evidence is sorted by UTC second. Each span points only to actual
        # retained records on this card, including records beyond model samples.
        spans = {}
        index = 0
        for stamp, group in groupby(alerts, key=lambda a: a["timestamp"]):
            end = index + sum(1 for _ in group)
            if scenario and stamp:
                spans[stamp] = (index, end)
            index = end
        card["targets"] = spans
        target_seconds.update(spans)
        for start in range(0, len(alerts), ALERT_PAGE_SIZE):
            offsets.append(evidence.tell())
            page = alerts[start:start + ALERT_PAGE_SIZE]
            evidence.write(json.dumps(page, separators=(",", ":")).encode() + b"\n")
        card["pages"] = offsets
        for key in ("timeline", "attack_mappings", "missing_fields", "grouping"):
            del card[key]
    if target_seconds != predictions.keys():
        raise ValueError(f"{scenario}: eligible incident evidence and frozen model targets differ "
                         f"({len(target_seconds):,} eligible, {len(predictions):,} scored).")
    batch.eligible += len(target_seconds)
    for card in cards:
        card["phases"] = {predictions[t]["predicted_phase"] for t in card["targets"]}
    batch.cards.extend(cards)


def analyze(sources, uploads=(), progress=lambda fraction, message: None, *, full=False):
    if not (sources or uploads):
        raise ValueError("Choose at least one alert file.")
    if full:
        pairs = [infer_metadata(src.name) for src in sources]
        expected = {(d, s) for s in AIT_SCENARIOS for d in DETECTORS}
        if uploads or len(pairs) != len(expected) or set(pairs) != expected:
            raise ValueError("Full dataset requires one Wazuh and one AMiner export for each AIT scenario.")
    batch = Batch()
    try:
        progress(0, "Opening selected files…")
        paths = materialize_sources(sources, uploads, Path(batch.files.name))
        by_scenario = defaultdict(list)
        embedded = defaultdict(list)
        for path in paths:
            _, scenario = batch_metadata(path)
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

                streams = (normalized(path, require_records=full) for path in by_scenario[scenario])
                rows = chain(embedded.pop(scenario, []), chain.from_iterable(streams))
                analyze_scenario(scenario, rows, evidence, batch, update)
        batch.cards.sort(key=lambda c: (-c["risk_score"], c["time_start"] or "", c["scenario"] or "", c["incident_id"]))
        batch.scenario_count = len({c["scenario"] for c in batch.cards if c["scenario"]})
        batch.scenarios = sorted({c["scenario"] or "Unassigned" for c in batch.cards})
        batch.events = sorted({e for c in batch.cards for e in c["event_type_counts"]})
        batch.label = "Full dataset" if full else "Uploaded files"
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
