"""Measure v3 presentation on unchanged v2 incidents, with per-scenario checkpoints."""
from __future__ import annotations

import argparse
from collections import Counter
import gc
import hashlib
from itertools import islice
import json
import math
from pathlib import Path
import tempfile
from time import perf_counter

from triage.correlate import GroupingConfig, correlate_alerts
from triage.deduplicate import deduplicate_alerts
from triage.load_data import infer_metadata, load_alerts
from triage.repeated import add_repeated_groups, validate_repeated_groups
from triage.summarize import summarize_incidents


def distribution(histogram: Counter) -> dict:
    total = sum(histogram.values())
    if not total:
        return {"median": None, "p95": None, "max": None, "histogram": {}}

    def ranked(rank):
        running = 0
        for size, count in sorted(histogram.items()):
            running += count
            if rank < running:
                return size

    return {"median": (ranked((total - 1) // 2) + ranked(total // 2)) / 2,
            "p95": ranked(math.ceil(.95 * total) - 1), "max": max(histogram),
            "histogram": dict(sorted(histogram.items()))}


def example(card: dict) -> dict:
    groups = card['repeated_groups']
    selected = groups[:3] + list(islice((g for g in reversed(groups) if g['alert_count'] == 1), 2))
    return {
        "incident_id": card['incident_id'], "scenario": card.get('scenario'),
        "original_alerts": card['alert_count'], "displayed_groups": len(groups),
        "display_row_reduction": 1 - len(groups) / card['alert_count'] if card['alert_count'] else 0,
        "group_sizes": distribution(Counter(g['alert_count'] for g in groups)),
        "selected_groups": [{k: v for k, v in g.items() if k != 'member_indices'} | {
            "representative_details": [card['evidence'][g['member_indices'][j]] for j in
                                       sorted({0, len(g['member_indices']) // 2, len(g['member_indices']) - 1})]}
                            for g in selected],
    }


def file_signature(path: Path) -> dict:
    stat = path.stat()
    return {'path': str(path.resolve()), 'bytes': stat.st_size, 'mtime_ns': stat.st_mtime_ns}


def measure_partition(scenario, paths, output, config, max_records):
    start = perf_counter()
    normalized = [a for path in paths for a in load_alerts(path, max_records)]
    loaded = len(normalized)
    retained = deduplicate_alerts(normalized)
    del normalized
    for alert in retained:
        alert.pop('raw', None)
    groups = correlate_alerts(retained, config=config)
    cards = summarize_incidents(groups, config=config, include_repeated=False)
    assert sum(c['alert_count'] for c in cards) == len(retained)
    retained_count = len(retained)
    del retained, groups
    preparation = perf_counter() - start
    histogram, checks = Counter(), Counter()
    extra_splits = with_identity = 0
    grouping_seconds = validation_seconds = serialization_seconds = 0
    original_count = group_count = 0
    largest = None
    partial = output.with_suffix('.json.partial')
    # Real v2 serialization measures bytes without keeping a second large copy.
    # Both versions use identical JSON formatting; raw evidence is unchanged.
    with tempfile.TemporaryDirectory(prefix='incident-v3-') as temp:
        before = Path(temp) / 'v2.json'
        with before.open('w', encoding='utf-8') as old, partial.open('w', encoding='utf-8') as new:
            old.write('[\n')
            new.write('[\n')
            for number, card in enumerate(cards):
                tick = perf_counter()
                v3 = add_repeated_groups(card)
                grouping_seconds += perf_counter() - tick
                tick = perf_counter()
                check = validate_repeated_groups(v3)
                assert check['passed'], check
                assert all(v3[k] == v for k, v in card.items() if k != 'schema_version')
                checks.update({k: int(v) for k, v in check.items() if k != 'passed'})
                validation_seconds += perf_counter() - tick
                original_count += card['alert_count']
                group_count += len(v3['repeated_groups'])
                histogram.update(r['alert_count'] for r in v3['repeated_groups'])
                base_signatures = set()
                for row in v3['repeated_groups']:
                    base_signatures.add(json.dumps({k: v for k, v in row['fields'].items()
                                                    if k != 'detector_ids'}, sort_keys=True))
                    identifiers = row['fields'].get('detector_ids')
                    if identifiers and any(v is not None for v in identifiers.values()):
                        with_identity += row['alert_count']
                extra_splits += len(v3['repeated_groups']) - len(base_signatures)
                if largest is None or card['alert_count'] > largest['original_alerts']:
                    largest = example(v3)
                tick = perf_counter()
                if number:
                    old.write(',\n')
                    new.write(',\n')
                json.dump(card, old, indent=2)
                json.dump(v3, new, indent=2)
                serialization_seconds += perf_counter() - tick
            old.write('\n]\n')
            new.write('\n]\n')
        before_bytes = before.stat().st_size
    assert original_count == retained_count
    partial.replace(output)
    return {
        'scenario': scenario, 'loaded_alerts': loaded, 'original_alerts': original_count,
        'card_count': len(cards), 'displayed_groups': group_count,
        'display_row_reduction': 1 - group_count / original_count if original_count else 0,
        'group_sizes': distribution(histogram), 'v2_output_bytes': before_bytes,
        'v3_output_bytes': output.stat().st_size, 'preparation_seconds': preparation,
        'repeated_grouping_seconds': grouping_seconds, 'validation_seconds': validation_seconds,
        'serialization_seconds': serialization_seconds, 'wall_seconds': perf_counter() - start,
        'evidence_check': {'passed': not any(checks.values()), **dict(checks)},
        'evidence_conservation_and_reference_integrity': True, 'v2_fields_unchanged': True,
        'alerts_with_detector_ids': with_identity, 'additional_groups_due_to_detector_ids': extra_splits,
        'largest_card': largest, 'output': str(output), 'output_signature': file_signature(output),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=Path('data/sample_alerts.json'))
    parser.add_argument('--output', type=Path, default=Path('results/incident_cards_v3_demo.json'))
    parser.add_argument('--cards-dir', type=Path, default=Path('outputs/repeated_comparison'))
    parser.add_argument('--max-records', type=int)
    parser.add_argument('--resume', action='store_true', help='Reuse completed checkpoints when code, inputs and outputs match')
    parser.add_argument('--policy', choices=['baseline', 'bounded'], default='bounded',
                        help='Experiment setting only; pipeline default remains baseline')
    parser.add_argument('--max-duration-minutes', type=float, default=15)
    parser.add_argument('--inactivity-minutes', type=float, default=15)
    parser.add_argument('--entity-policy', choices=['any', 'two_fields'], default='any')
    args = parser.parse_args()
    config = GroupingConfig(args.policy, args.max_duration_minutes if args.policy == 'bounded' else None,
                            args.inactivity_minutes, args.entity_policy)
    inputs = {}
    if args.input.is_dir():
        for path in sorted(args.input.glob('*.json')):
            source, scenario = infer_metadata(path)
            if source not in {'wazuh', 'aminer'} or scenario is None:
                raise ValueError(f'Unexpected filename: {path}')
            inputs.setdefault(scenario, []).append(path)
        if not inputs:
            raise ValueError('No input JSON files')
        for scenario, paths in inputs.items():
            if {infer_metadata(p)[0] for p in paths} != {'wazuh', 'aminer'}:
                raise ValueError(f'Missing paired source: {scenario}')
    else:
        inputs[args.input.stem] = [args.input]
    args.cards_dir.mkdir(parents=True, exist_ok=True)
    code_paths = sorted((Path(__file__).resolve().parents[1] / 'src/triage').glob('*.py')) + [Path(__file__)]
    run_key = {'config': config.as_dict(), 'max_records': args.max_records,
               'inputs': [file_signature(p) for paths in inputs.values() for p in paths],
               'code_sha256': hashlib.sha256(b''.join(p.read_bytes() for p in code_paths)).hexdigest()}
    checkpoint_path = args.cards_dir / '.comparison-checkpoint'
    checkpoint = {'run_key': run_key, 'partitions': {}}
    if args.resume and checkpoint_path.exists():
        checkpoint = json.loads(checkpoint_path.read_text())
        if checkpoint['run_key'] != run_key:
            raise ValueError('Checkpoint code/config/input changed; omit --resume to start a new measurement')
    partitions = []
    invocation_start = perf_counter()
    for scenario, paths in sorted(inputs.items()):
        output = args.cards_dir / f'{scenario}_incidents.json'
        saved = checkpoint['partitions'].get(scenario)
        if saved and output.exists() and saved['output_signature'] == file_signature(output):
            part = saved
            print(f'{scenario}: resumed completed measurement', flush=True)
        else:
            part = measure_partition(scenario, paths, output, config, args.max_records)
            checkpoint['partitions'][scenario] = part
            checkpoint_temp = checkpoint_path.with_suffix('.partial')
            checkpoint_temp.write_text(json.dumps(checkpoint, indent=2) + '\n')
            checkpoint_temp.replace(checkpoint_path)
            print(f"{scenario}: {part['original_alerts']:,} original alerts -> {part['displayed_groups']:,} groups; "
                  f"{part['display_row_reduction']:.1%} fewer rows; {part['v3_output_bytes']:,} bytes", flush=True)
        partitions.append(part)
        gc.collect()
    histogram, checks = Counter(), Counter()
    for part in partitions:
        histogram.update({int(k): v for k, v in part['group_sizes']['histogram'].items()})
        checks.update({k: v for k, v in part['evidence_check'].items() if k != 'passed'})
    total = lambda key: sum(p[key] for p in partitions)
    original_count, group_count = total('original_alerts'), total('displayed_groups')
    report = {
        'scope': 'full supplied paired directory' if args.input.is_dir() and args.max_records is None else 'limited demo, file or prefix',
        'input': str(args.input), 'max_records_per_file': args.max_records, 'config': config.as_dict(),
        'loaded_alerts': total('loaded_alerts'), 'original_alerts': original_count, 'card_count': total('card_count'),
        'displayed_groups': group_count, 'display_row_reduction': 1 - group_count / original_count if original_count else 0,
        'group_sizes': distribution(histogram), 'evidence_check': {'passed': not any(checks.values()), **dict(checks)},
        'v2_fields_unchanged': True,
        **{key: total(key) for key in ('v2_output_bytes', 'v3_output_bytes', 'preparation_seconds',
                                      'repeated_grouping_seconds', 'validation_seconds', 'serialization_seconds',
                                      'wall_seconds', 'alerts_with_detector_ids', 'additional_groups_due_to_detector_ids')},
        'current_invocation_seconds': perf_counter() - invocation_start, 'partitions': partitions,
        'definitions': {
            'original_alerts': 'retained evidence after existing exact deduplication; no new deduplication',
            'distribution': 'group-weighted sizes; median midpoint, p95 nearest rank',
            'bytes': 'actual UTF-8 JSON file bytes, same indent=2 per-card encoder; v2 files temporary, v3 persisted; v2 includes new detector metadata for like-for-like comparison',
            'runtime': 'single measured pass per partition; wall is sum of partition times, excluding interruptions; preparation includes loading through v2 summarization; grouping, validation, serialization measured separately',
            'limitation': 'fewer displayed rows is not measured analyst time savings or better detection',
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'Saved {args.output}', flush=True)


if __name__ == '__main__':
    main()
