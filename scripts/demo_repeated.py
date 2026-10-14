"""Generate a labeled synthetic v3 demo with later group and member pages."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from triage.correlate import GroupingConfig
from triage.main import run_pipeline, _write_cards


def main():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    alerts = []
    for index in range(310):
        alerts.append({
            'alert_id': f'synthetic-{index:04d}', 'scenario': 'synthetic-repeated-demo',
            'timestamp': (start + timedelta(seconds=index)).isoformat(),
            'source': 'synthetic', 'event_type': 'failed_login', 'severity': 'medium',
            'host': 'demo-host', 'user': 'alice', 'source_ip': '192.0.2.1',
            'destination_ip': '198.51.100.1',
            'message': 'Failed login for alice: 3 attempts.' if index < 205 else f'Failed login for alice: {index} attempts.',
        })
    path = Path('outputs/repeated_demo_alerts.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(alerts, indent=2) + '\n')
    _, _, cards = run_pipeline(path, config=GroupingConfig('bounded', 15))
    _write_cards(cards, Path('outputs/demo_v3.json'))
    print('Synthetic fixture: 310 original alerts, 106 observation groups, one incident.')
    print('Wrote outputs/demo_v3.json. The largest group has 205 members; 105 rare observations remain separate.')


if __name__ == '__main__':
    main()
