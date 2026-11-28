"""Reconstruct the existing experiment; no training or model search."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from triage.model_comparison import load_windows, sha256

EXPERIMENT = Path('results/mlp_targeted_behavior_experiment')
CONDITIONS = ('baseline', 'targeted', 'targeted_capacity')


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')


def write_csv(path, rows):
    with path.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def reconstruct(out):
    out.mkdir(parents=True, exist_ok=True)
    cfg = json.loads((EXPERIMENT / 'config.json').read_text())
    for name in ('validation.json', 'delivery_validation.json'):
        if not json.loads((EXPERIMENT / name).read_text())['passed']:
            raise ValueError(f'Historical validation did not pass: {name}')
    # Verify original inputs/extraction and the completed delivery, without
    # calling historical validators that overwrite historical validation files.
    checked = {}
    for manifest in ('config.json', 'artifact_hashes.json', 'historical_hashes.json'):
        values = json.loads((EXPERIMENT / manifest).read_text())
        if manifest == 'config.json':
            values = values['source_sha256']
        for path, expected in values.items():
            if path not in checked:
                actual = sha256(Path(path))
                if actual != expected:
                    raise ValueError(f'Historical provenance mismatch: {path}')
                checked[path] = actual
    data = load_windows(Path('data/processed/windows_1s.jsonl'))
    y, scenarios = np.array(data.labels), np.array(data.scenarios)
    classes = cfg['classes']
    assert len(y) == 8020 and sorted(set(y)) == classes
    assert sorted(set(scenarios)) == cfg['scenarios'] and cfg['seeds'] == [0, 1, 2]
    pred = defaultdict(dict)
    for line in gzip.open(EXPERIMENT / 'predictions.jsonl.gz', 'rt'):
        r = json.loads(line)
        key, i = (r['condition'], r['seed']), r['index']
        assert key[0] in CONDITIONS and key[1] in cfg['seeds']
        assert i not in pred[key] and 0 <= i < len(y)
        assert (r['scenario'], r['second'], r['label']) == (scenarios[i], data.identifiers[i], y[i])
        assert r['prediction'] in classes
        pred[key][i] = r['prediction']
    assert len(pred) == 9
    predictions = {}
    for key, rows in pred.items():
        assert set(rows) == set(range(len(y)))
        predictions[key] = np.array([rows[i] for i in range(len(y))])
    old = json.loads((EXPERIMENT / 'metrics.json').read_text())
    phase_rows, scenario_rows, seed_rows, confusion_rows, paired_rows = [], [], [], [], []
    for (condition, seed), p in sorted(predictions.items()):
        for scenario in ['ALL', *cfg['scenarios']]:
            mask = np.ones(len(y), dtype=bool) if scenario == 'ALL' else scenarios == scenario
            actual, predicted = y[mask], p[mask]
            cm = confusion_matrix(actual, predicted, labels=classes)
            precision, recall, f1, support = precision_recall_fscore_support(
                actual, predicted, labels=classes, zero_division=0)
            saved = old['runs'][f'{condition}/{seed}']
            saved = saved['pooled'] if scenario == 'ALL' else saved['scenarios'][scenario]
            np.testing.assert_array_equal(cm, saved['confusion_matrix'])
            macro, accuracy = float(f1[support > 0].mean()), float(np.mean(actual == predicted))
            np.testing.assert_allclose([macro, accuracy], [saved['macro_f1'], saved['accuracy']], rtol=0, atol=1e-12)
            if scenario == 'ALL':
                seed_rows.append(dict(condition=condition, seed=seed, macro_f1=macro, accuracy=accuracy, targets=len(actual)))
            else:
                fold = json.load(gzip.open(EXPERIMENT / 'folds' / f'{condition}_s{seed}_{scenario}.json.gz', 'rt'))
                assert fold['config_sha256'] == sha256(EXPERIMENT / 'config.json')
                assert fold['test_indices'] == np.flatnonzero(mask).tolist()
                assert fold['train_indices'] == np.flatnonzero(~mask).tolist()
                assert fold['predictions'] == predicted.tolist()
            for j, phase in enumerate(classes):
                row = dict(condition=condition, seed=seed, scenario=scenario, phase=phase,
                           support=int(support[j]), predicted_support=int(cm[:, j].sum()),
                           precision=float(precision[j]) if support[j] else None,
                           recall=float(recall[j]) if support[j] else None,
                           f1=float(f1[j]) if support[j] else None)
                (phase_rows if scenario == 'ALL' else scenario_rows).append(row)
                if support[j]:
                    np.testing.assert_allclose([precision[j], recall[j], f1[j]],
                        [saved['per_phase'][phase][k] for k in ('precision', 'recall', 'f1')], rtol=0, atol=1e-12)
                for k, destination in enumerate(classes):
                    confusion_rows.append(dict(condition=condition, seed=seed, scenario=scenario,
                        true_phase=phase, predicted_phase=destination, count=int(cm[j, k])))
                if condition != 'baseline':
                    baseline = predictions['baseline', seed][mask]
                    pm = actual == phase
                    paired_rows.append(dict(condition=condition, seed=seed, scenario=scenario, phase=phase,
                        support=int(pm.sum()), corrections=int(np.sum(pm & (baseline != actual) & (predicted == actual))),
                        regressions=int(np.sum(pm & (baseline == actual) & (predicted != actual)))))
    means = []
    for condition in CONDITIONS:
        for phase in classes:
            rows = [r for r in phase_rows if r['condition'] == condition and r['phase'] == phase]
            sr = [r for r in scenario_rows if r['condition'] == condition and r['phase'] == phase and r['support']]
            baseline = [r for r in phase_rows if r['condition'] == 'baseline' and r['phase'] == phase]
            row = dict(condition=condition, phase=phase, support=rows[0]['support'],
                       scenarios=len(set(scenarios[y == phase])))
            for metric in ('precision', 'recall', 'f1'):
                vals = [r[metric] for r in rows]
                row.update({metric + '_mean': float(np.mean(vals)), metric + '_seed_sd': float(np.std(vals, ddof=1)),
                            metric + '_seed_min': min(vals), metric + '_seed_max': max(vals),
                            metric + '_delta_baseline': float(np.mean(vals) - np.mean([r[metric] for r in baseline]))})
                sm = [np.mean([r[metric] for r in sr if r['scenario'] == s]) for s in cfg['scenarios']
                      if any(r['scenario'] == s for r in sr)]
                row.update({metric + '_scenario_mean_min': float(min(sm)), metric + '_scenario_mean_max': float(max(sm)),
                            metric + '_scenario_mean_sd': float(np.std(sm, ddof=1))})
            means.append(row)
    summaries = {}
    for c in CONDITIONS:
        rs = [r for r in seed_rows if r['condition'] == c]
        summaries[c] = dict(macro_f1_mean=float(np.mean([r['macro_f1'] for r in rs])),
                            macro_f1_seed_sd=float(np.std([r['macro_f1'] for r in rs], ddof=1)),
                            accuracy_mean=float(np.mean([r['accuracy'] for r in rs])))
        assert abs(summaries[c]['macro_f1_mean'] - old['summary'][c]['mean']) < 1e-12
    for name, rows in [('per_phase_seed', phase_rows), ('per_scenario_phase_seed', scenario_rows),
                       ('per_seed', seed_rows), ('confusions', confusion_rows), ('paired_changes', paired_rows),
                       ('phase_comparison', means)]:
        write_csv(out / f'{name}.csv', rows)
    write_json(out / 'reconstruction.json', dict(passed=True, targets=8020, predictions=72180,
        folds=72, classes=classes, scenarios=cfg['scenarios'], source_files_verified=len(checked), summary=summaries,
        predictions_sha256=sha256(EXPERIMENT / 'predictions.jsonl.gz'),
        metric_convention='Pooled per seed, then arithmetic mean and sample SD. Scenario ranges use seed means, positive true support only; absent-class metrics null, confusions retained.'))
    render(out, means, phase_rows, scenario_rows, confusion_rows, summaries, cfg)
    print(json.dumps(summaries, indent=2))


def render(out, means, phase_rows, scenario_rows, confusion_rows, summaries, cfg):
    lines = ['# Final MLP selection: development evidence', '',
        'Select **B / targeted**, hidden layers **(64,32)**, all twelve additions, final seed **0**. '
        'No candidate dominates. B best preserves the relatively strong WPScan and privilege-escalation results while '
        'directory enumeration remains strong. It sacrifices DNS-exfiltration precision/recall and service-stop precision; '
        'its seed variability and parameter count exceed C. The choice is an exploratory compromise on repeatedly examined '
        'development scenarios, not independent validation. No new search, seed selection, ensemble, reduced-class score or abstention policy is used.', '',
        'All 8,020 targets, ten classes, eight scenario folds and three seeds were reconstructed from the saved 72,180 '
        'predictions and reconciled to all 72 fold records and saved confusion matrices. Earlier artifacts remain intact.', '',
        '| Candidate | Macro F1 mean ± seed SD | Accuracy mean |', '|---|---:|---:|']
    for c, s in summaries.items():
        lines.append(f"| {c} | {s['macro_f1_mean']:.6f} ± {s['macro_f1_seed_sd']:.6f} | {s['accuracy_mean']:.6f} |")
    lines += ['', '## What this choice supports and sacrifices', '',
        '- **Directory enumeration (dirb): strongest result**, 4,973 targets across eight scenarios. B has P=.9996/R=.9937, '
        'but loses recall relative to A (.9955) and has a Wardbeck F1 regression (.9220→.8800; only 14 targets). '
        'C preserves this phase better. Large pooled support must not conceal these small-scenario regressions.',
        '- **WPScan: relatively strong**, 187 targets, P=.8730/R=.9127 under B; F1 improves .8576→.8922 with lower seed SD. '
        'It is not uniformly reliable: Shaw F1=.6124 and Wilson falls .8030→.7512; C is stronger in Wilson.',
        '- **Privilege escalation: encouraging but sparse**, 60 targets, P=.9638/R=.8833, scenario F1=.8750–1.0000. '
        'B improves pooled F1 .9075→.9218 while C regresses to .8828 (Harrison .8693→.7857 under C). '
        'B still loses in Russellmitchell and Wheeler. This phase is a reason to prefer B, not evidence of broad independent reliability.',
        '- **DNS exfiltration (dnsteal): moderate and unstable**, 1,480 targets. B sacrifices both P (.5763→.5634) '
        'and R (.6966→.6633); F1 falls .6292→.6087. Wardbeck is near failure (.0346); Harrison, Russellmitchell, Santos and Wilson also regress. '
        'There are 148 fewer correct DNS-exfiltration predictions across three runs, averaging 49.33 lost per seed. '
        'C retains more recall (.6908) but still lowers pooled F1 versus A.',
        '- **Service scans: inconsistent**, 154 targets. B recall is only .4091 with P=.6811; '
        'Harrison contains 90 targets and F1=.1365, whereas Shaw has just two and F1=1.0000. '
        'The pooled improvement is small and Wilson regresses .7186→.6731; C has somewhat better pooled precision/F1.',
        '- **Service stop: too sparse to call dependable**, eight targets, one per scenario. B has P=R=.7917; '
        'Harrison fails at every seed, Fox succeeds at only one of three, and Shaw misses one. '
        'B preserves A’s mean recall but lowers precision/F1; C has still lower recall (.7500). '
        'A perfect result in several one-target scenarios is very limited evidence.',
        '- **Webshell remains weak**, 30 targets: B P=.1552/R=.3778/F1=.2190. '
        'Its +.1180 F1 change contributes about 1.18 percentage points (roughly half) of B’s net macro-F1 gain; '
        'Wheeler nevertheless regresses .5556→.4889. This is a sparse gain, not a solved phase.',
        '- **Cracking remains weak**, 959 targets in seven scenarios: B P=.2771/R=.1126/F1=.1601. '
        'Most misses become DNS exfiltration; Shaw and Wardbeck regress. Wheeler has no labeled cracking interval and none is invented.',
        '- **Network scans remain weak**, 149 targets: B P=.0759/R=.1723/F1=.1028. '
        'Four scenarios have zero F1 at all seeds. No targeted added feature is nonzero at a network-scan target; '
        'the small change cannot be attributed to newly observed scan behavior.',
        '- **Reverse shells remain weak**, 20 targets: B recall rises .2833→.5667 but P=.0685/F1=.1222. '
        'Wardbeck still has zero F1, and Harrison is only .0421. High scenario scores on one or two targets do not resolve the many false positives.', '',
        'B’s rare-phase gains do come with losses in previously stronger behavior, particularly DNS exfiltration, '
        'service-stop precision and directory-enumeration recall. Overall accuracy drops .796218→.794597. '
        'C has higher accuracy (.799958), lower macro-F1 seed SD and better directory-enumeration preservation, '
        'but sacrifices privilege-escalation performance and more service-stop recall. '
        'B’s pooled macro F1 improves at every seed and its mean scenario macro F1 improves in all eight scenarios; '
        'that aggregate consistency does not override the phase-specific regressions above.', '',
        'Historical input widths are A=146–148 and B/C=158–160. A has 11,818–11,946 parameters, '
        'B 12,586–12,714 (768 extra), and C 11,822–11,942 under the frozen capacity rule. '
        'B’s roughly 6.4–6.5% parameter increase over A is small in absolute terms. The final full-data B model has '
        '160 inputs and 12,714 parameters; C is not substituted at deployment. Actual local transform/score latency '
        'is recorded in validation.json; no unmeasured end-to-end latency comparison is claimed.', '',
        '## Evidence limits and final-fit boundary', '',
        'All labels are attack-interval proxies, not proof that each alert is malicious. There is no verified benign class, '
        'no benign false-positive evaluation and no evaluation of empty-current seconds. The package returns ten raw model scores '
        '(uncalibrated); no threshold, display or abstention policy has been validated. Repeatedly inspected LOSO folds remain '
        'exploratory. The single final seed-0 fit uses all development targets, and its predictions are reproducibility artifacts, '
        'not additional test evidence.', '',
        'Only 83 targets contain any nonzero added feature. Command requests show intent, not execution or successful callbacks. '
        'All 14 qualifying target-context CPU observations report 45,000 ms measurement periods; they are sparse, nonspecific '
        'measurements observed at wrapper time, not instantaneous values or process attribution. The ten-second bound applies '
        'to retrieving records, not their internal measurement duration. Missing seen flags do not prove inactivity. '
        'Complete exports/context are caller-declared; sensor uptime and online arrival timing cannot be verified from this data.', '',
        'Needed evidence: untouched compatible scenarios; independent attacker actions and tool responses; process/audit and '
        'socket/listener evidence for cracking and reverse shells; packet/flow or DNS request-response evidence for scans; '
        'complete monitoring and verified sensor clock/replay/arrival timing. Additional examples are especially necessary '
        'for service stop, webshell, reverse shells and privilege escalation. No difficult class is removed or relabeled.', '',
        'The final runtime is pinned separately (NumPy 2.5.3 / Python 3.12.16 versus historical 2.5.4 / 3.12.15). '
        'Saved historical predictions are rescored without retraining; the final fit is not presented as an exact historical refit. '
        'The raw feature equivalence and all final checks are in validation.json, with reproduction commands in REPRODUCE.md.', '',
        '## Complete phase comparison', '',
        'P/R/F1 below are pooled seed means. SD is sample SD across three initializations, not a confidence interval. '
        'Scenario F1 range is the min–max of scenario seed means; it is not weighted by target count. '
        'All per-seed P/R/F1 and per-scenario P/R/F1 (including their seed/scenario variation) are in the CSVs. '
        'Support is unique targets, never multiplied by seeds.', '',
        '| Phase | Targets / scenarios | Candidate | Precision | Recall | F1 ± seed SD | Δ F1 vs A | Scenario F1 range |',
        '|---|---:|---|---:|---:|---:|---:|---:|']
    for phase in cfg['classes']:
        for c in CONDITIONS:
            r = next(r for r in means if r['condition'] == c and r['phase'] == phase)
            lines.append(f"| {phase} | {r['support']} / {r['scenarios']} | {c} | {r['precision_mean']:.4f} | {r['recall_mean']:.4f} | {r['f1_mean']:.4f} ± {r['f1_seed_sd']:.4f} | {r['f1_delta_baseline']:+.4f} | {r['f1_scenario_mean_min']:.4f}–{r['f1_scenario_mean_max']:.4f} |")
    lines += ['', '## Confusions and scenario variation for every phase', '',
        'Counts below sum the three prediction runs (three predictions per target); they are not independent examples. '
        'Each candidate’s three most frequent outgoing errors are shown with changes against the same baseline confusion. '
        'The complete confusion CSV also retains incoming false positives, every scenario, every seed and all zero cells.', '']
    for phase in cfg['classes']:
        lines += [f'### {phase}', '', '| Candidate | Frequent errors: predicted phase = count (Δ vs A) |', '|---|---|']
        for c in CONDITIONS:
            counts = Counter()
            baseline = Counter()
            for r in confusion_rows:
                if r['scenario'] == 'ALL' and r['true_phase'] == phase and r['predicted_phase'] != phase:
                    if r['condition'] == c:
                        counts[r['predicted_phase']] += r['count']
                    if r['condition'] == 'baseline':
                        baseline[r['predicted_phase']] += r['count']
            errors = '; '.join(f'{p} = {n} ({n-baseline[p]:+d})' for p, n in counts.most_common(3) if n)
            lines.append(f'| {c} | {errors or "none"} |')
        lines += ['', '| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |', '|---|---:|---:|---:|---:|---:|---:|']
        for s in cfg['scenarios']:
            rows = [r for r in scenario_rows if r['scenario'] == s and r['phase'] == phase]
            support = rows[0]['support']
            if not support:
                lines.append(f'| {s} | 0 | — | — | — | — | — |')
                continue
            vals = [float(np.mean([r['f1'] for r in rows if r['condition'] == c])) for c in CONDITIONS]
            lines.append(f'| {s} | {support} | {vals[0]:.4f} | {vals[1]:.4f} | {vals[2]:.4f} | {vals[1]-vals[0]:+.4f} | {vals[2]-vals[0]:+.4f} |')
        lines.append('')
    (out / 'SELECTION.md').write_text('\n'.join(lines) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=Path('results/final_mlp_selection'))
    reconstruct(parser.parse_args().out)
