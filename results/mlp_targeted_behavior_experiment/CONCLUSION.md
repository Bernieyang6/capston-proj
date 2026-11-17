# Interpretation of the completed follow-up

The small representation improves the measured exploratory comparison. The improvement remains when the enriched model has approximately the baseline parameter count, but the difficult phases remain poorly classified. This is support for a frozen candidate to validate on untouched scenarios, not a deployment result or proof of a single causal mechanism.

| Condition | Pooled macro F1, mean ± sample SD | Change from baseline | Scenario means improved |
|---|---:|---:|---:|
| A: baseline, (64,32) | 0.508686 ± 0.004732 | — | — |
| B: +12 targeted features, (64,32) | 0.532402 ± 0.015113 | +2.3716 percentage points | 8/8 |
| C: same features, (60,32) | 0.526713 ± 0.006969 | +1.8026 percentage points | 7/8 |

Both candidates beat the matched baseline in all three pooled seed comparisons. B's accuracy decreases from 0.796218 to 0.794597; C's increases to 0.799958. Thus the macro-F1 gain does not mean every operating metric improves. The smaller capacity-check gain is about 0.5690 percentage points below B, but still positive. C differs from its baseline by only +4 or −4 parameters. The observed benefit does not disappear under this parameter-count check; changing hidden width also changes architecture and initialization, so this does not isolate semantic information perfectly.

The three difficult phases improve in seed-mean F1 under both conditions:

| Phase | Support | A F1 | B F1 | C F1 |
|---|---:|---:|---:|---:|
| Cracking | 959 | 0.13923 | 0.16011 | 0.15506 |
| Network scans | 149 | 0.09657 | 0.10277 | 0.10682 |
| Reverse shell | 20 | 0.05271 | 0.12223 | 0.11234 |

B's cracking recall is still only 0.11262. Reverse-shell recall rises from 0.28333 to 0.56667, but precision remains 0.06854; C has recall 0.50000 and precision 0.06339. These results do not resolve reliable reverse-shell identification. There is no added evidence at any network-scan target; its small F1 gain is a change in the retrained classifier, not newly established scan observation.

The gain is not driven by service stop: that eight-target phase contributes **−0.1667** percentage points to B and **−0.2500** to C. However, other small phases matter substantially. Webshell's 30 targets contribute +1.1795 points to B (about half its net gain) and +1.1015 to C (about three-fifths). Reverse shell's 20 targets contribute +0.6952 and +0.5963 respectively. Read the full phase decomposition in `macro_contributions.csv`; equal class weighting makes these contributions large despite small support.

Both candidates lower final training loss in all 24 matched fits. Mean final training macro F1 rises from 0.68333 to 0.70422 (B) and 0.70270 (C). These unweighted resubstitution scores and the weighted optimization loss describe training fit; neither establishes overfitting or explains the held-out change by itself. Exact conflicts fall only from 2,143 to 2,122 targets, a secondary diagnostic that does not account for transfer performance.

The evidence-supported additions are sparse: only 83 targets have any nonzero added feature. At seed 0, all eight reverse-shell corrections under B and all seven under C have added observations; their one reverse-shell regression each has none. This association is compatible with useful request semantics, but it is not feature-level causal attribution. A cracking regression occurs even with a recent cracking request in history. `MANUAL_CASE_REVIEW.md` explains these records alongside the deterministic `CASE_NOTES.md` inventory.

Validation reconstructed all 72,180 held-out predictions, all 48,120 paired outcomes, training metrics and training-only preprocessing. All 24 baseline predictions and complete loss curves exactly match history. The archive audit reconstructs every original observed-second count and preserves all 8,020 targets. Twenty-six parser/temporal tests passed. Historical artifact hashes verify that all 205 prior experiment files are unchanged. The eight-panel loss figure was visually inspected: shared scales, epoch boundaries, legends and labels are present without clipping; complete numerical curves remain in CSV.

The remaining uncertainty is material. Command requests do not prove execution; CPU measurements are sparse, nonspecific and report 45-second sampling periods. Full attacker transcripts, process/socket evidence, packet/flow records and sensor-arrival timing are absent. Wheeler's missing cracking interval remains unchanged. These eight scenarios have repeatedly informed development, so LOSO results remain exploratory. Future evaluation requires untouched scenarios, this frozen extraction/training protocol, comparable collection coverage and independent attack-action evidence. Do not tune further against these outer folds or claim deployment readiness.
