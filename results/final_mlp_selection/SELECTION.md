# Final MLP selection: development evidence

Select **B / targeted**, hidden layers **(64,32)**, all twelve additions, final seed **0**. No candidate dominates. B best preserves the relatively strong WPScan and privilege-escalation results while directory enumeration remains strong. It sacrifices DNS-exfiltration precision/recall and service-stop precision; its seed variability and parameter count exceed C. The choice is an exploratory compromise on repeatedly examined development scenarios, not independent validation. No new search, seed selection, ensemble, reduced-class score or abstention policy is used.

All 8,020 targets, ten classes, eight scenario folds and three seeds were reconstructed from the saved 72,180 predictions and reconciled to all 72 fold records and saved confusion matrices. Earlier artifacts remain intact.

| Candidate | Macro F1 mean ± seed SD | Accuracy mean |
|---|---:|---:|
| baseline | 0.508686 ± 0.004732 | 0.796218 |
| targeted | 0.532402 ± 0.015113 | 0.794597 |
| targeted_capacity | 0.526713 ± 0.006969 | 0.799958 |

## What this choice supports and sacrifices

- **Directory enumeration (dirb): strongest result**, 4,973 targets across eight scenarios. B has P=.9996/R=.9937, but loses recall relative to A (.9955) and has a Wardbeck F1 regression (.9220→.8800; only 14 targets). C preserves this phase better. Large pooled support must not conceal these small-scenario regressions.
- **WPScan: relatively strong**, 187 targets, P=.8730/R=.9127 under B; F1 improves .8576→.8922 with lower seed SD. It is not uniformly reliable: Shaw F1=.6124 and Wilson falls .8030→.7512; C is stronger in Wilson.
- **Privilege escalation: encouraging but sparse**, 60 targets, P=.9638/R=.8833, scenario F1=.8750–1.0000. B improves pooled F1 .9075→.9218 while C regresses to .8828 (Harrison .8693→.7857 under C). B still loses in Russellmitchell and Wheeler. This phase is a reason to prefer B, not evidence of broad independent reliability.
- **DNS exfiltration (dnsteal): moderate and unstable**, 1,480 targets. B sacrifices both P (.5763→.5634) and R (.6966→.6633); F1 falls .6292→.6087. Wardbeck is near failure (.0346); Harrison, Russellmitchell, Santos and Wilson also regress. There are 148 fewer correct DNS-exfiltration predictions across three runs, averaging 49.33 lost per seed. C retains more recall (.6908) but still lowers pooled F1 versus A.
- **Service scans: inconsistent**, 154 targets. B recall is only .4091 with P=.6811; Harrison contains 90 targets and F1=.1365, whereas Shaw has just two and F1=1.0000. The pooled improvement is small and Wilson regresses .7186→.6731; C has somewhat better pooled precision/F1.
- **Service stop: too sparse to call dependable**, eight targets, one per scenario. B has P=R=.7917; Harrison fails at every seed, Fox succeeds at only one of three, and Shaw misses one. B preserves A’s mean recall but lowers precision/F1; C has still lower recall (.7500). A perfect result in several one-target scenarios is very limited evidence.
- **Webshell remains weak**, 30 targets: B P=.1552/R=.3778/F1=.2190. Its +.1180 F1 change contributes about 1.18 percentage points (roughly half) of B’s net macro-F1 gain; Wheeler nevertheless regresses .5556→.4889. This is a sparse gain, not a solved phase.
- **Cracking remains weak**, 959 targets in seven scenarios: B P=.2771/R=.1126/F1=.1601. Most misses become DNS exfiltration; Shaw and Wardbeck regress. Wheeler has no labeled cracking interval and none is invented.
- **Network scans remain weak**, 149 targets: B P=.0759/R=.1723/F1=.1028. Four scenarios have zero F1 at all seeds. No targeted added feature is nonzero at a network-scan target; the small change cannot be attributed to newly observed scan behavior.
- **Reverse shells remain weak**, 20 targets: B recall rises .2833→.5667 but P=.0685/F1=.1222. Wardbeck still has zero F1, and Harrison is only .0421. High scenario scores on one or two targets do not resolve the many false positives.

B’s rare-phase gains do come with losses in previously stronger behavior, particularly DNS exfiltration, service-stop precision and directory-enumeration recall. Overall accuracy drops .796218→.794597. C has higher accuracy (.799958), lower macro-F1 seed SD and better directory-enumeration preservation, but sacrifices privilege-escalation performance and more service-stop recall. B’s pooled macro F1 improves at every seed and its mean scenario macro F1 improves in all eight scenarios; that aggregate consistency does not override the phase-specific regressions above.

Historical input widths are A=146–148 and B/C=158–160. A has 11,818–11,946 parameters, B 12,586–12,714 (768 extra), and C 11,822–11,942 under the frozen capacity rule. B’s roughly 6.4–6.5% parameter increase over A is small in absolute terms. The final full-data B model has 160 inputs and 12,714 parameters; C is not substituted at deployment. Actual local transform/score latency is recorded in validation.json; no unmeasured end-to-end latency comparison is claimed.

## Evidence limits and final-fit boundary

All labels are attack-interval proxies, not proof that each alert is malicious. There is no verified benign class, no benign false-positive evaluation and no evaluation of empty-current seconds. The package returns ten raw model scores (uncalibrated); no threshold, display or abstention policy has been validated. Repeatedly inspected LOSO folds remain exploratory. The single final seed-0 fit uses all development targets, and its predictions are reproducibility artifacts, not additional test evidence.

Only 83 targets contain any nonzero added feature. Command requests show intent, not execution or successful callbacks. All 14 qualifying target-context CPU observations report 45,000 ms measurement periods; they are sparse, nonspecific measurements observed at wrapper time, not instantaneous values or process attribution. The ten-second bound applies to retrieving records, not their internal measurement duration. Missing seen flags do not prove inactivity. Complete exports/context are caller-declared; sensor uptime and online arrival timing cannot be verified from this data.

Needed evidence: untouched compatible scenarios; independent attacker actions and tool responses; process/audit and socket/listener evidence for cracking and reverse shells; packet/flow or DNS request-response evidence for scans; complete monitoring and verified sensor clock/replay/arrival timing. Additional examples are especially necessary for service stop, webshell, reverse shells and privilege escalation. No difficult class is removed or relabeled.

The final runtime is pinned separately (NumPy 2.5.3 / Python 3.12.16 versus historical 2.5.4 / 3.12.15). Saved historical predictions are rescored without retraining; the final fit is not presented as an exact historical refit. The raw feature equivalence and all final checks are in validation.json, with reproduction commands in REPRODUCE.md.

## Complete phase comparison

P/R/F1 below are pooled seed means. SD is sample SD across three initializations, not a confidence interval. Scenario F1 range is the min–max of scenario seed means; it is not weighted by target count. All per-seed P/R/F1 and per-scenario P/R/F1 (including their seed/scenario variation) are in the CSVs. Support is unique targets, never multiplied by seeds.

| Phase | Targets / scenarios | Candidate | Precision | Recall | F1 ± seed SD | Δ F1 vs A | Scenario F1 range |
|---|---:|---|---:|---:|---:|---:|---:|
| cracking | 959 / 7 | baseline | 0.2698 | 0.0987 | 0.1392 ± 0.0185 | +0.0000 | 0.0510–0.2952 |
| cracking | 959 / 7 | targeted | 0.2771 | 0.1126 | 0.1601 ± 0.0030 | +0.0209 | 0.0679–0.3776 |
| cracking | 959 / 7 | targeted_capacity | 0.2963 | 0.1088 | 0.1551 ± 0.0059 | +0.0158 | 0.0691–0.3924 |
| dirb | 4973 / 8 | baseline | 0.9971 | 0.9955 | 0.9963 ± 0.0010 | +0.0000 | 0.9117–1.0000 |
| dirb | 4973 / 8 | targeted | 0.9996 | 0.9937 | 0.9966 ± 0.0008 | +0.0003 | 0.8800–1.0000 |
| dirb | 4973 / 8 | targeted_capacity | 0.9996 | 0.9972 | 0.9984 ± 0.0000 | +0.0021 | 0.9364–1.0000 |
| dnsteal | 1480 / 8 | baseline | 0.5763 | 0.6966 | 0.6292 ± 0.0674 | +0.0000 | 0.0405–0.8961 |
| dnsteal | 1480 / 8 | targeted | 0.5634 | 0.6633 | 0.6087 ± 0.0472 | -0.0206 | 0.0346–0.8557 |
| dnsteal | 1480 / 8 | targeted_capacity | 0.5624 | 0.6908 | 0.6184 ± 0.0803 | -0.0108 | 0.0620–0.8740 |
| network_scans | 149 / 8 | baseline | 0.0735 | 0.1432 | 0.0966 ± 0.0197 | +0.0000 | 0.0000–0.3563 |
| network_scans | 149 / 8 | targeted | 0.0759 | 0.1723 | 0.1028 ± 0.0043 | +0.0062 | 0.0000–0.3559 |
| network_scans | 149 / 8 | targeted_capacity | 0.0815 | 0.1566 | 0.1068 ± 0.0134 | +0.0102 | 0.0000–0.4016 |
| privilege_escalation | 60 / 8 | baseline | 0.9460 | 0.8722 | 0.9075 ± 0.0136 | +0.0000 | 0.8693–1.0000 |
| privilege_escalation | 60 / 8 | targeted | 0.9638 | 0.8833 | 0.9218 ± 0.0080 | +0.0143 | 0.8750–1.0000 |
| privilege_escalation | 60 / 8 | targeted_capacity | 0.8994 | 0.8722 | 0.8828 ± 0.0669 | -0.0247 | 0.7857–1.0000 |
| reverse_shell | 20 / 8 | baseline | 0.0291 | 0.2833 | 0.0527 ± 0.0201 | +0.0000 | 0.0000–0.5778 |
| reverse_shell | 20 / 8 | targeted | 0.0685 | 0.5667 | 0.1222 ± 0.0149 | +0.0695 | 0.0000–0.9333 |
| reverse_shell | 20 / 8 | targeted_capacity | 0.0634 | 0.5000 | 0.1123 ± 0.0153 | +0.0596 | 0.0000–1.0000 |
| service_scans | 154 / 8 | baseline | 0.7011 | 0.3874 | 0.4983 ± 0.0167 | +0.0000 | 0.1183–1.0000 |
| service_scans | 154 / 8 | targeted | 0.6811 | 0.4091 | 0.5090 ± 0.0391 | +0.0107 | 0.1365–1.0000 |
| service_scans | 154 / 8 | targeted_capacity | 0.7031 | 0.4091 | 0.5172 ± 0.0185 | +0.0189 | 0.1314–1.0000 |
| service_stop | 8 / 8 | baseline | 0.8274 | 0.7917 | 0.8083 ± 0.0629 | +0.0000 | 0.0000–1.0000 |
| service_stop | 8 / 8 | targeted | 0.7917 | 0.7917 | 0.7917 ± 0.0722 | -0.0167 | 0.0000–1.0000 |
| service_stop | 8 / 8 | targeted_capacity | 0.8214 | 0.7500 | 0.7833 ± 0.0289 | -0.0250 | 0.0000–1.0000 |
| webshell | 30 / 8 | baseline | 0.0738 | 0.1667 | 0.1010 ± 0.0018 | +0.0000 | 0.0000–0.5556 |
| webshell | 30 / 8 | targeted | 0.1552 | 0.3778 | 0.2190 ± 0.0196 | +0.1180 | 0.0796–0.5238 |
| webshell | 30 / 8 | targeted_capacity | 0.1524 | 0.3444 | 0.2112 ± 0.0153 | +0.1102 | 0.0856–0.5556 |
| wpscan | 187 / 8 | baseline | 0.8682 | 0.8503 | 0.8576 ± 0.0544 | +0.0000 | 0.6187–0.9589 |
| wpscan | 187 / 8 | targeted | 0.8730 | 0.9127 | 0.8922 ± 0.0155 | +0.0345 | 0.6124–1.0000 |
| wpscan | 187 / 8 | targeted_capacity | 0.8811 | 0.8824 | 0.8816 ± 0.0152 | +0.0239 | 0.6061–0.9752 |

## Confusions and scenario variation for every phase

Counts below sum the three prediction runs (three predictions per target); they are not independent examples. Each candidate’s three most frequent outgoing errors are shown with changes against the same baseline confusion. The complete confusion CSV also retains incoming false positives, every scenario, every seed and all zero cells.

### cracking

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | dnsteal = 1852 (+0); reverse_shell = 365 (+0); network_scans = 250 (+0) |
| targeted | dnsteal = 1879 (+27); reverse_shell = 279 (-86); network_scans = 276 (+26) |
| targeted_capacity | dnsteal = 1924 (+72); reverse_shell = 274 (-91); network_scans = 236 (-14) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 79 | 0.2734 | 0.3406 | 0.3241 | +0.0672 | +0.0507 |
| harrison | 278 | 0.0510 | 0.0679 | 0.0691 | +0.0169 | +0.0181 |
| russellmitchell | 12 | 0.2952 | 0.3776 | 0.3924 | +0.0824 | +0.0971 |
| santos | 147 | 0.1890 | 0.2469 | 0.2335 | +0.0578 | +0.0444 |
| shaw | 108 | 0.1960 | 0.1639 | 0.1585 | -0.0321 | -0.0375 |
| wardbeck | 129 | 0.1775 | 0.1682 | 0.1727 | -0.0092 | -0.0048 |
| wheeler | 0 | — | — | — | — | — |
| wilson | 206 | 0.1617 | 0.1725 | 0.1546 | +0.0109 | -0.0070 |

### dirb

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | service_scans = 25 (+0); cracking = 16 (+0); wpscan = 13 (+0) |
| targeted | service_scans = 32 (+7); wpscan = 24 (+11); network_scans = 21 (+10) |
| targeted_capacity | service_scans = 12 (-13); cracking = 10 (-6); network_scans = 9 (-2) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 1161 | 0.9994 | 0.9993 | 0.9994 | -0.0001 | +0.0000 |
| harrison | 1572 | 0.9958 | 0.9970 | 0.9982 | +0.0013 | +0.0024 |
| russellmitchell | 14 | 0.9117 | 0.9344 | 0.9364 | +0.0227 | +0.0247 |
| santos | 12 | 0.9867 | 0.9722 | 1.0000 | -0.0145 | +0.0133 |
| shaw | 13 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| wardbeck | 14 | 0.9220 | 0.8800 | 0.9744 | -0.0420 | +0.0523 |
| wheeler | 984 | 0.9970 | 0.9983 | 0.9981 | +0.0013 | +0.0012 |
| wilson | 1203 | 0.9953 | 0.9943 | 0.9988 | -0.0010 | +0.0035 |

### dnsteal

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | cracking = 756 (+0); network_scans = 447 (+0); webshell = 97 (+0) |
| targeted | cracking = 749 (-7); network_scans = 590 (+143); webshell = 105 (+8) |
| targeted_capacity | cracking = 757 (+1); network_scans = 475 (+28); webshell = 86 (-11) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 109 | 0.5966 | 0.6237 | 0.6017 | +0.0270 | +0.0050 |
| harrison | 510 | 0.4966 | 0.4645 | 0.4799 | -0.0321 | -0.0167 |
| russellmitchell | 136 | 0.8961 | 0.8557 | 0.8740 | -0.0404 | -0.0221 |
| santos | 163 | 0.6413 | 0.6237 | 0.6488 | -0.0176 | +0.0075 |
| shaw | 33 | 0.3320 | 0.3471 | 0.3649 | +0.0151 | +0.0329 |
| wardbeck | 12 | 0.0405 | 0.0346 | 0.0620 | -0.0059 | +0.0215 |
| wheeler | 69 | 0.6894 | 0.7019 | 0.6949 | +0.0126 | +0.0056 |
| wilson | 448 | 0.7459 | 0.7414 | 0.7342 | -0.0046 | -0.0118 |

### network_scans

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | dnsteal = 232 (+0); reverse_shell = 98 (+0); cracking = 29 (+0) |
| targeted | dnsteal = 234 (+2); reverse_shell = 83 (-15); cracking = 32 (+3) |
| targeted_capacity | dnsteal = 240 (+8); reverse_shell = 79 (-19); cracking = 32 (+3) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 39 | 0.1787 | 0.1843 | 0.1594 | +0.0056 | -0.0193 |
| harrison | 60 | 0.0675 | 0.0839 | 0.0901 | +0.0164 | +0.0226 |
| russellmitchell | 7 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | +0.0000 |
| santos | 9 | 0.0804 | 0.0899 | 0.1066 | +0.0095 | +0.0262 |
| shaw | 2 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | +0.0000 |
| wardbeck | 1 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | +0.0000 |
| wheeler | 24 | 0.3563 | 0.3559 | 0.4016 | -0.0004 | +0.0453 |
| wilson | 7 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | +0.0000 |

### privilege_escalation

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | dnsteal = 21 (+0); network_scans = 2 (+0) |
| targeted | dnsteal = 19 (-2); cracking = 2 (+2) |
| targeted_capacity | dnsteal = 22 (+1); cracking = 1 (+1) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 5 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| harrison | 15 | 0.8693 | 0.9179 | 0.7857 | +0.0486 | -0.0836 |
| russellmitchell | 3 | 1.0000 | 0.9524 | 1.0000 | -0.0476 | +0.0000 |
| santos | 9 | 0.8750 | 0.8750 | 0.8750 | +0.0000 | +0.0000 |
| shaw | 7 | 0.8773 | 0.9333 | 0.9333 | +0.0560 | +0.0560 |
| wardbeck | 6 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| wheeler | 6 | 0.9091 | 0.8838 | 0.8838 | -0.0253 | -0.0253 |
| wilson | 9 | 0.8750 | 0.8750 | 0.8750 | +0.0000 | +0.0000 |

### reverse_shell

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | dnsteal = 19 (+0); webshell = 12 (+0); network_scans = 5 (+0) |
| targeted | dnsteal = 16 (-3); network_scans = 6 (+1); service_scans = 4 (+1) |
| targeted_capacity | dnsteal = 20 (+1); network_scans = 4 (-1); service_scans = 2 (-1) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 1 | 0.2667 | 0.6111 | 0.6111 | +0.3444 | +0.3444 |
| harrison | 5 | 0.0285 | 0.0421 | 0.0392 | +0.0136 | +0.0107 |
| russellmitchell | 1 | 0.0000 | 0.6667 | 0.4444 | +0.6667 | +0.4444 |
| santos | 2 | 0.5778 | 0.9333 | 1.0000 | +0.3556 | +0.4222 |
| shaw | 3 | 0.0000 | 0.5000 | 0.5000 | +0.5000 | +0.5000 |
| wardbeck | 2 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | +0.0000 |
| wheeler | 3 | 0.3333 | 0.5000 | 0.4667 | +0.1667 | +0.1333 |
| wilson | 3 | 0.0000 | 0.8000 | 0.6000 | +0.8000 | +0.6000 |

### service_scans

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | reverse_shell = 93 (+0); dnsteal = 86 (+0); network_scans = 73 (+0) |
| targeted | reverse_shell = 85 (-8); network_scans = 82 (+9); dnsteal = 79 (-7) |
| targeted_capacity | dnsteal = 99 (+13); reverse_shell = 76 (-17); network_scans = 68 (-5) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 12 | 0.8343 | 0.8732 | 0.8499 | +0.0389 | +0.0156 |
| harrison | 90 | 0.1183 | 0.1365 | 0.1314 | +0.0182 | +0.0132 |
| russellmitchell | 14 | 0.8457 | 0.8262 | 0.8792 | -0.0195 | +0.0334 |
| santos | 9 | 0.8971 | 0.9063 | 0.8971 | +0.0093 | +0.0000 |
| shaw | 2 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| wardbeck | 7 | 0.9139 | 0.8944 | 0.9333 | -0.0194 | +0.0194 |
| wheeler | 9 | 0.4954 | 0.5431 | 0.4657 | +0.0477 | -0.0297 |
| wilson | 11 | 0.7186 | 0.6731 | 0.8026 | -0.0455 | +0.0840 |

### service_stop

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | cracking = 3 (+0); network_scans = 2 (+0) |
| targeted | cracking = 3 (+0); dnsteal = 2 (+2) |
| targeted_capacity | dnsteal = 3 (+3); cracking = 2 (-1); network_scans = 1 (-1) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 1 | 0.3333 | 0.3333 | 0.0000 | +0.0000 | -0.3333 |
| harrison | 1 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | +0.0000 |
| russellmitchell | 1 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| santos | 1 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| shaw | 1 | 0.6667 | 0.6667 | 0.6667 | +0.0000 | +0.0000 |
| wardbeck | 1 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| wheeler | 1 | 1.0000 | 1.0000 | 1.0000 | +0.0000 | +0.0000 |
| wilson | 1 | 0.8889 | 0.8889 | 0.8889 | +0.0000 | +0.0000 |

### webshell

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | dnsteal = 30 (+0); cracking = 20 (+0); reverse_shell = 16 (+0) |
| targeted | dnsteal = 25 (-5); cracking = 18 (-2); network_scans = 7 (+2) |
| targeted_capacity | dnsteal = 30 (+0); cracking = 15 (-5); network_scans = 7 (+2) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 2 | 0.0370 | 0.2778 | 0.2290 | +0.2407 | +0.1920 |
| harrison | 6 | 0.0000 | 0.1433 | 0.1508 | +0.1433 | +0.1508 |
| russellmitchell | 2 | 0.2286 | 0.5238 | 0.5556 | +0.2952 | +0.3270 |
| santos | 5 | 0.2160 | 0.2837 | 0.2404 | +0.0677 | +0.0244 |
| shaw | 1 | 0.0000 | 0.3333 | 0.4444 | +0.3333 | +0.4444 |
| wardbeck | 6 | 0.0000 | 0.2444 | 0.1939 | +0.2444 | +0.1939 |
| wheeler | 3 | 0.5556 | 0.4889 | 0.4333 | -0.0667 | -0.1222 |
| wilson | 5 | 0.0516 | 0.0796 | 0.0856 | +0.0280 | +0.0340 |

### wpscan

| Candidate | Frequent errors: predicted phase = count (Δ vs A) |
|---|---|
| baseline | dirb = 38 (+0); cracking = 20 (+0); dnsteal = 10 (+0) |
| targeted | cracking = 16 (-4); dnsteal = 11 (+1); reverse_shell = 6 (-1) |
| targeted_capacity | cracking = 24 (+4); service_scans = 14 (+9); dnsteal = 12 (+2) |

| Held-out scenario | Targets | A F1 | B F1 | C F1 | B − A | C − A |
|---|---:|---:|---:|---:|---:|---:|
| fox | 24 | 0.9130 | 0.9080 | 0.9143 | -0.0050 | +0.0012 |
| harrison | 49 | 0.8325 | 0.9611 | 0.9267 | +0.1286 | +0.0942 |
| russellmitchell | 20 | 0.9589 | 1.0000 | 0.9752 | +0.0411 | +0.0163 |
| santos | 22 | 0.9139 | 0.9767 | 0.9555 | +0.0628 | +0.0416 |
| shaw | 10 | 0.6187 | 0.6124 | 0.6061 | -0.0063 | -0.0126 |
| wardbeck | 11 | 0.7836 | 0.8007 | 0.8312 | +0.0171 | +0.0476 |
| wheeler | 29 | 0.9067 | 0.9461 | 0.8112 | +0.0394 | -0.0955 |
| wilson | 22 | 0.8030 | 0.7512 | 0.8943 | -0.0518 | +0.0912 |

