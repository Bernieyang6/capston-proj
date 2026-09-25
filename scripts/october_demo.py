"""Concise, bounded AIT-ADS demonstration for the October presentation."""

from __future__ import annotations

import argparse
from pathlib import Path

from triage.main import run_pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/raw/ait_ads/fox_wazuh.json"))
    parser.add_argument("--max-records", type=int, default=1000)
    args = parser.parse_args()
    loaded, unique, cards = run_pipeline(args.input, max_records=args.max_records)
    print(f"Input: {args.input} (first {args.max_records:,} records)")
    print(f"Loaded: {loaded:,}; exact-unique: {unique:,}; candidate cards: {len(cards):,}")
    if cards:
        top = cards[0]
        mappings = ", ".join(item["id"] for item in top["attack_mappings"]) or "none"
        print(
            f"Top-ranked card: {top['incident_id']}; {top['alert_count']:,} alerts; "
            f"heuristic risk {top['risk_score']}/100 ({top['risk_level']}); "
            f"{top['time_start']} to {top['time_end']}"
        )
        print(f"ATT&CK mappings: {mappings}")
        print(f"Risk ingredients: {top['risk_reason']}")
    print("Cards are candidates, not verified incidents; the score is rule-based.")


if __name__ == "__main__":
    main()
