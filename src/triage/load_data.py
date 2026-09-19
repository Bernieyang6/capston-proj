"""Read alert files and infer AIT-ADS source/scenario metadata from filenames."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Iterator, Mapping

from .normalize import normalize_alert


def infer_metadata(path: str | Path) -> tuple[str, str | None]:
    """Infer ``(source, scenario)`` from names such as ``fox_wazuh.json``."""
    stem = Path(path).stem.lower()
    match = re.match(r"^(?P<scenario>.+)_(?P<source>wazuh|aminer|suricata)$", stem)
    if match:
        return match.group("source"), match.group("scenario")
    return "unknown", None


def iter_raw_records(path: str | Path) -> Iterator[Mapping[str, Any]]:
    """Yield objects from either a JSON array/object or a JSON-lines alert file."""
    file_path = Path(path)
    with file_path.open(encoding="utf-8") as handle:
        first_nonspace = next((character for character in iter(lambda: handle.read(1), "") if not character.isspace()), "")
        handle.seek(0)
        if first_nonspace == "[":
            payload = json.load(handle)
            if not isinstance(payload, list):
                raise ValueError(f"Expected a JSON array in {file_path}")
            for record in payload:
                if not isinstance(record, Mapping):
                    raise ValueError(f"Expected JSON objects in {file_path}")
                yield record
            return
        if first_nonspace == "{":
            # A single JSON object is valid, but AIT-ADS itself is JSON-lines.
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Invalid JSON on line {line_number} of {file_path}") from error
                if not isinstance(record, Mapping):
                    raise ValueError(f"Expected a JSON object on line {line_number} of {file_path}")
                yield record
            return
    raise ValueError(f"No JSON data found in {file_path}")


def load_alerts(path: str | Path) -> list[dict[str, Any]]:
    """Load and normalize alerts, applying metadata inferred from an AIT-ADS filename."""
    source, scenario = infer_metadata(path)
    alerts = []
    for record in iter_raw_records(path):
        record_source = source if source != "unknown" else None
        alerts.append(normalize_alert(record, source=record_source, scenario=scenario))
    return alerts
