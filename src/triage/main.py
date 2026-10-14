"""Command-line entry point for the offline security alert triage baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .correlate import GroupingConfig, correlate_alerts
from .deduplicate import deduplicate_alerts
from .load_data import infer_metadata, load_alerts
from .summarize import summarize_incidents


def run_pipeline_paths(
    input_paths: list[Path], window_minutes: int = 15, max_records: int | None = None,
    *, config: GroupingConfig | None = None,
) -> tuple[int, int, list[dict[str, object]]]:
    """Process one scenario's source files together, bounding memory by scenario."""
    normalized = []
    for path in input_paths:
        normalized.extend(load_alerts(path, max_records=max_records))
    input_count = len(normalized)
    unique = deduplicate_alerts(normalized)
    del normalized
    unique_count = len(unique)
    # Cards preserve canonical evidence, fingerprints and source locators, so
    # raw payloads need not coexist with the complete exported evidence arrays.
    for alert in unique:
        alert.pop("raw", None)
    config = config or GroupingConfig(inactivity_minutes=window_minutes)
    cards = summarize_incidents(correlate_alerts(unique, config=config), config=config)
    return input_count, unique_count, cards


def run_pipeline(
    input_path: str | Path, window_minutes: int = 15, max_records: int | None = None,
    *, config: GroupingConfig | None = None,
) -> tuple[int, int, list[dict[str, object]]]:
    """Load, normalize, exactly deduplicate, correlate, and summarize one file."""
    return run_pipeline_paths([Path(input_path)], window_minutes, max_records, config=config)


def _write_cards(cards: list[dict[str, object]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(cards, handle, indent=2)
        handle.write("\n")


def run_directory(
    input_dir: str | Path, output_dir: str | Path,
    window_minutes: int = 15, max_records: int | None = None,
    *, config: GroupingConfig | None = None,
) -> list[dict[str, object]]:
    """Process complete scenarios separately; combine Wazuh and AMiner per scenario."""
    by_scenario: dict[str, dict[str, Path]] = {}
    for path in sorted(Path(input_dir).glob("*.json")):
        source, scenario = infer_metadata(path)
        if source not in {"wazuh", "aminer"} or scenario is None:
            raise ValueError(f"Unexpected AIT-ADS filename: {path}")
        by_scenario.setdefault(scenario, {})[source] = path
    if not by_scenario:
        raise ValueError(f"No AIT-ADS JSON files in {input_dir}")
    summaries: list[dict[str, object]] = []
    for scenario, paths in sorted(by_scenario.items()):
        if set(paths) != {"wazuh", "aminer"}:
            raise ValueError(f"Missing Wazuh or AMiner file for scenario {scenario}")
        count, unique_count, cards = run_pipeline_paths(
            [paths["wazuh"], paths["aminer"]], window_minutes, max_records, config=config
        )
        output_path = Path(output_dir) / f"{scenario}_incidents.json"
        _write_cards(cards, output_path)
        summaries.append({
            "scenario": scenario,
            "loaded": count,
            "unique": unique_count,
            "incidents": len(cards),
            "output": str(output_path),
        })
        del cards
    return summaries


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline, explainable security-alert triage prototype")
    parser.add_argument("--input", required=True, help="JSON Lines file or AIT-ADS directory")
    parser.add_argument(
        "--max-records", type=int,
        help="Read only the first N alerts per file for a bounded test",
    )
    parser.add_argument("--output", help="Output JSON file, or output directory for directory input")
    parser.add_argument("--window-minutes", type=int, default=15, help="Correlation window (default: 15)")
    parser.add_argument("--policy", choices=["baseline", "bounded"], default="baseline")
    parser.add_argument("--max-duration-minutes", type=float, help="Explicit experimental cap; required for bounded")
    parser.add_argument("--inactivity-minutes", type=float, help="Inclusive matching-link gap; overrides --window-minutes")
    parser.add_argument("--entity-policy", choices=["any", "two_fields"], default="any")
    args = parser.parse_args()
    try:
        config = GroupingConfig(args.policy, args.max_duration_minutes,
                                args.inactivity_minutes if args.inactivity_minutes is not None else args.window_minutes,
                                args.entity_policy)
    except ValueError as error:
        parser.error(str(error))

    if Path(args.input).is_dir():
        output_dir = Path(args.output or "outputs/ait_ads")
        if output_dir.suffix:
            parser.error("Directory input requires an output directory")
        for summary in run_directory(args.input, output_dir, args.window_minutes, args.max_records, config=config):
            print(
                f"{summary['scenario']}: loaded {summary['loaded']}, unique {summary['unique']}, "
                f"incidents {summary['incidents']} -> {summary['output']}"
            )
        return

    input_count, unique_count, cards = run_pipeline(args.input, args.window_minutes, args.max_records, config=config)
    output_path = Path(args.output or "outputs/incidents.json")
    _write_cards(cards, output_path)
    print(f"Loaded {input_count} alerts; retained {unique_count} exact-unique alerts.")
    print(f"Wrote {len(cards)} incident cards to {output_path}")
    for card in cards:
        techniques = ", ".join(mapping["id"] for mapping in card["attack_mappings"]) or "none"
        print(f"{card['incident_id']}: {card['risk_level']} ({card['risk_score']}/100), ATT&CK: {techniques}")


if __name__ == "__main__":
    main()
