"""Save a small, source-backed inspection of one dense card's repeated groups."""
import argparse
import json
from pathlib import Path


def inspect(card):
    evidence = card.get('evidence') or []
    groups = card.get('repeated_groups') or []
    def describe(group):
        return {k: v for k, v in group.items() if k != 'member_indices'} | {
            'first_member': evidence[group['member_indices'][0]]}
    pair = []
    seen = {}
    for group in groups:
        fields = group['fields']
        other_fields = json.dumps({k: v for k, v in fields.items() if k != 'message'}, sort_keys=True)
        previous = seen.get(other_fields)
        if previous is not None and previous['fields']['message'] != fields['message']:
            pair = [describe(previous), describe(group)]
            break
        seen[other_fields] = group
    return {'scenario': card.get('scenario'), 'incident_id': card.get('incident_id'),
            'original_alerts': len(evidence), 'displayed_groups': len(groups),
            'most_frequent': [describe(group) for group in groups[:3]],
            'same_other_fields_different_exact_messages': pair,
            'interpretation': 'Matching canonical observations may have different raw payloads. No claim of identical underlying events.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cards', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    cards = json.loads(args.cards.read_text())
    report = inspect(max(cards, key=lambda c: len(c.get('evidence') or []))) if cards else {'empty': True}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'Saved {args.output}')


if __name__ == '__main__':
    main()
