"""Review saved phase predictions against incident intervals and original AIT-ADS records."""
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import tarfile

from triage.correlate import _parse_timestamp
from triage.deduplicate import alert_fingerprint
from triage.load_data import infer_metadata
from triage.normalize import normalize_alert


def utc(second: int) -> str:
    return datetime.fromtimestamp(second, timezone.utc).isoformat().replace("+00:00", "Z")


def load_predictions(path: Path) -> dict[str, list[dict]]:
    by_scenario = defaultdict(list)
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                for field in ("scenario", "predicted_phase", "model_version"):
                    if not isinstance(row[field], str) or not row[field].strip():
                        raise ValueError(f"missing {field}")
                for field in ("target_start", "target_end", "history_start", "history_end"):
                    if type(row[field]) is not int:
                        raise ValueError(f"expected integer {field}")
                    utc(row[field])
                if not row["history_start"] <= row["history_end"] <= row["target_start"] < row["target_end"]:
                    raise ValueError("invalid history or target interval")
                if not isinstance(row["evidence_references"], list):
                    raise ValueError("expected evidence reference list")
            except (KeyError, TypeError, ValueError, OverflowError, OSError) as error:
                raise ValueError(f"Prediction line {number}: {error}") from error
            by_scenario[row["scenario"]].append(row)
    for rows in by_scenario.values():
        rows.sort(key=lambda row: (row["target_start"], row["target_end"]))
    return dict(by_scenario)


def matching_predictions(card: dict, predictions: dict) -> list[dict]:
    first = _parse_timestamp(card.get("time_start"))
    last = _parse_timestamp(card.get("time_end"))
    if first is None or last is None or last < first:
        return []
    # Cards include their last alert. Only the prediction's right edge is open.
    start, end = first.timestamp(), last.timestamp()
    return [row for row in predictions.get(card.get("scenario"), ())
            if row["target_start"] <= end and start < row["target_end"]]


def original_records(archive: Path, locators: set[tuple]) -> dict:
    """Read requested one-based JSONL positions from the archive in one pass."""
    wanted = defaultdict(set)
    for name, position in locators:
        wanted[name].add(position)
    originals = {}
    if wanted:
        with tarfile.open(archive, "r|gz") as tar:
            for member in tar:
                name = member.name.removeprefix("./")
                if name not in wanted or not member.isfile():
                    continue
                positions = wanted.pop(name)
                with tar.extractfile(member) as handle:
                    for position, line in enumerate(handle, 1):
                        if position in positions:
                            originals[name, position] = json.loads(line)
                            positions.remove(position)
                            if not positions:
                                break
                if not wanted:
                    break
    return originals


def resolve_evidence(cards: list[dict], prediction: dict, archive: Path) -> list[dict]:
    """Keep every supplied reference, including multiple witnesses to one object."""
    scenario = prediction["scenario"]
    refs = prediction["evidence_references"]
    hashes = {r["raw_sha256"] for r in refs if isinstance(r, dict) and isinstance(r.get("raw_sha256"), str)}
    owners = defaultdict(lambda: defaultdict(set))
    for card in cards:
        if card.get("scenario") != scenario:
            continue
        for alert in card.get("evidence") or ():
            digest = alert.get("raw_fingerprint")
            if digest in hashes:
                locator = (alert.get("source_file"), alert.get("source_record"))
                owners[alert.get("source"), digest][locator].add(card.get("incident_id", "unknown"))

    entries = []
    for ref in refs:
        entry = {"reference": ref, "error": "Invalid reference identity or interval."}
        entries.append(entry)
        if not isinstance(ref, dict) or ref.get("scenario") != scenario:
            continue
        scope = ref.get("scope")
        if scope not in ("current", "history") or type(ref.get("second")) is not int:
            continue
        prefix = "target" if scope == "current" else "history"
        if not prediction[prefix + "_start"] <= ref["second"] < prediction[prefix + "_end"]:
            continue
        if not all(isinstance(ref.get(k), str) for k in ("source", "raw_sha256")):
            continue
        member, pos = ref.get("member"), ref.get("object_position")
        if ((member is not None and not isinstance(member, str)) or
                (pos is not None and (type(pos) is not int or pos < 1))):
            continue
        candidates = owners[ref["source"], ref["raw_sha256"]]
        if member is None or pos is None:
            matches = [(m, p) for m, p in candidates if m and p and
                       (member is None or m == member) and (pos is None or p == pos)]
            if len(matches) != 1:
                entry["error"] = "No unique source locator in the loaded evidence."
                continue
            member, pos = matches[0]
        if infer_metadata(member) != (ref["source"], scenario):
            entry["error"] = "Source member disagrees with scenario or source."
            continue
        entry.update(locator=(member, pos), cards=sorted(candidates.get((member, pos), ())))
    try:
        originals = original_records(archive, {e["locator"] for e in entries if "locator" in e})
    except (OSError, ValueError, EOFError, tarfile.TarError) as error:
        for entry in entries:
            if "locator" in entry:
                entry["error"] = f"Cannot read original evidence: {error}"
        return entries
    for entry in entries:
        if "locator" not in entry:
            continue
        raw = originals.get(entry["locator"])
        ref = entry["reference"]
        if raw is None:
            entry["error"] = "Original record missing at the source locator."
        elif alert_fingerprint({"raw": raw}) != ref["raw_sha256"]:
            entry["error"] = "Raw SHA256 differs at the source locator."
        else:
            timestamp = _parse_timestamp(normalize_alert(raw, ref["source"], scenario)["timestamp"])
            if timestamp is None or not ref["second"] <= timestamp.timestamp() < ref["second"] + 1:
                entry["error"] = "Original timestamp differs from the referenced second."
            else:
                entry.update(raw=raw, error=None)
    return entries
