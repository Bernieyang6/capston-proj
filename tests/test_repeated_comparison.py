"""Comparison CLI persists trustworthy measurements across interruptions."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def command(tmp_path, records):
    source = tmp_path / 'alerts.json'
    source.write_text(json.dumps(records))
    return [sys.executable, str(ROOT / 'scripts/compare_repeated.py'), '--input', str(source),
            '--cards-dir', str(tmp_path / 'cards'), '--output', str(tmp_path / 'report.json')]


def run(args):
    return subprocess.run(args, env={**os.environ, 'PYTHONPATH': str(ROOT / 'src')},
                          text=True, capture_output=True)


def test_comparison_checkpoint_resume_and_changed_input_rejection(tmp_path):
    args = command(tmp_path, [
        {'id': str(i), 'source': 'synthetic', 'timestamp': f'2026-01-01T00:00:0{i}Z',
         'host': 'h', 'message': 'same observation'} for i in range(2)])
    first = run(args)
    assert first.returncode == 0, first.stderr
    report = json.loads((tmp_path / 'report.json').read_text())
    assert report['original_alerts'] == 2 and report['displayed_groups'] == 1
    assert report['evidence_check']['passed']
    output = tmp_path / 'cards/alerts_incidents.json'
    modification_time = output.stat().st_mtime_ns
    second = run(args + ['--resume'])
    assert second.returncode == 0 and 'resumed completed' in second.stdout
    assert output.stat().st_mtime_ns == modification_time
    assert json.loads((tmp_path / 'report.json').read_text())['wall_seconds'] == report['wall_seconds']
    # A completed but changed output must be recomputed, not silently trusted.
    with output.open('a') as handle:
        handle.write(' ')
    third = run(args + ['--resume'])
    assert third.returncode == 0 and 'resumed completed' not in third.stdout
    assert output.stat().st_size == report['v3_output_bytes']
    (tmp_path / 'alerts.json').write_text('[]')
    fourth = run(args + ['--resume'])
    assert fourth.returncode != 0 and 'Checkpoint code/config/input changed' in fourth.stderr


def test_empty_input_comparison_has_no_missing_or_phantom_evidence(tmp_path):
    result = run(command(tmp_path, []))
    assert result.returncode == 0, result.stderr
    report = json.loads((tmp_path / 'report.json').read_text())
    assert report['original_alerts'] == report['displayed_groups'] == report['card_count'] == 0
    assert report['group_sizes']['max'] is None and report['evidence_check']['passed']
    assert json.loads((tmp_path / 'cards/alerts_incidents.json').read_text()) == []
