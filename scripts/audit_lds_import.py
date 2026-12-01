"""Audit each published detector export with the shipped extractor, without scoring."""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path

from triage import final_mlp
from triage.load_data import iter_raw_records

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'models/final_mlp_v1'
DATA = ROOT / 'data/external/ait_lds_v11'
RESULTS = ROOT / 'results/ait_lds_v11'


def inspect(path, server, source, vocab):
    samples = {}
    clocks = Counter()

    def envelopes():
        for pos, raw in enumerate(iter_raw_records(path), 1):
            if source == 'wazuh':
                instant = datetime.fromisoformat(raw['timestamp'])
                assert instant.utcoffset() is not None
                epoch = instant.timestamp()
            else:
                stamps = raw['LogData']['Timestamps']
                clocks[f'{len(stamps)} timestamp(s)'] += 1
                epoch = stamps[0]
            row = final_mlp.normalize_alert(raw, source, server)
            assert final_mlp.timestamp_second(row['timestamp']) == int(epoch)
            if pos == 1:
                samples.update(record=pos, utc=row['timestamp'], epoch=epoch,
                               raw_sha256=final_mlp.alert_fingerprint(row),
                               token=final_mlp.detector_token(source, final_mlp.detector_fields(raw)))
            yield dict(raw=raw, scenario=server, source=source, member=path.name, object_position=pos)

    ctx = final_mlp.build_context(envelopes(), input_kind='complete-export')
    families, tokens, semantic, parsing = Counter(), Counter(), Counter(), Counter()
    for sec in ctx['seconds'].values():
        families.update(dict(zip(final_mlp.FEATURE_NAMES, sec['counts'], strict=True)))
        tokens.update(sec['tokens'])
        semantic.update(k for k, v in sec['targeted'].items() if v)
        parsing.update(sec['parse_counts'])
    _, audit = vocab.transform([tokens])
    for k in ('windows_with_unseen', 'windows_with_out_of_vocabulary'):
        del audit[k]  # transform was given one aggregate histogram
    return dict(file=path.name, sample=samples, clock_checks=clocks, records=ctx['audit'],
                detector_counts=tokens, vocabulary=audit, current_counts=families,
                semantic_nonzero_seconds=semantic, parsing=parsing)


if __name__ == '__main__':
    assert Path(final_mlp.__file__).resolve().is_relative_to(PACKAGE)
    model = final_mlp.load_model(PACKAGE)
    imports = []
    for server in ('cup', 'onion', 'insect', 'spiral'):
        for source, name in [('aminer', f'aminer_{server}.txt'), ('wazuh', f'ossec_{server}.json')]:
            row = inspect(DATA / name, server, source, model['vocabulary'])
            imports.append(row)
            print(name, row['records'], row['vocabulary'], flush=True)
    (RESULTS / 'import.json').write_text(json.dumps(imports, indent=2) + '\n')
