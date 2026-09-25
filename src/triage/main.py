"""Command-line entry point for the offline security alert triage baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .correlate import correlate_alerts
from .deduplicate import deduplicate_alerts
from .load_data import load_alerts
from .summarize import summarize_incidents


def run_pipeline(input_path: str | Path, window_minutes: int = 15, max_records: int | None = None) -> tuple[int, int, list[dict[str, object]]]:
    """Load, normalize, exactly deduplicate, correlate, and summarize one file."""
    normalized = load_alerts(input_path, max_records=max_records)
    unique = deduplicate_alerts(normalized)
    cards = summarize_incidents(correlate_alerts(unique, window_minutes=window_minutes))
    return len(normalized), len(unique), cards


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline, explainable security-alert triage prototype")
    parser.add_argument("--input", required=True, help="JSON array or JSON-lines alert file")
    parser.add_argument("--max-records", type=int, help="Read only the first N alerts (recommended for raw AIT-ADS smoke tests)")
    parser.add_argument("--output", default="outputs/incidents.json", help="Path for the incident-card JSON output")
    parser.add_argument("--window-minutes", type=int, default=15, help="Correlation window (default: 15)")
    args = parser.parse_args()

    input_count, unique_count, cards = run_pipeline(args.input, args.window_minutes, args.max_records)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(cards, indent=2) + "\n", encoding="utf-8")
    print(f"Loaded {input_count} alerts; retained {unique_count} exact-unique alerts.")
    print(f"Wrote {len(cards)} incident cards to {output_path}")
    for card in cards:
        techniques = ", ".join(mapping["id"] for mapping in card["attack_mappings"]) or "none"
        print(f"{card['incident_id']}: {card['risk_level']} ({card['risk_score']}/100), ATT&CK: {techniques}")


if __name__ == "__main__":
    main()
