# Numerical appendix

All tables and JSON retain every declared seed. Means below summarize MLP seeds without pooling them into an artificial 24,060-target population. TP/false-assignment ranges are min–max across seeds; support counts each target once.

## Focus phases

| Phase | Support | Model | History | Mean F1 | Mean Δ F1 | TP | False assignments |
| --- | --- | --- | --- | --- | --- | --- | --- |
| cracking | 959 | MLP | 0 | 0.0707 | +0.0000 | 21–92 | 35–385 |
| cracking | 959 | MLP | 10 | 0.0810 | +0.0103 | 45–59 | 184–377 |
| cracking | 959 | MLP | 30 | 0.0823 | +0.0116 | 40–60 | 225–316 |
| cracking | 959 | MLP | 60 | 0.1435 | +0.0728 | 69–117 | 259–306 |
| cracking | 959 | RBF SVM | 0 | 0.0159 | +0.0000 | 8 | 40 |
| cracking | 959 | RBF SVM | 10 | 0.0418 | +0.0259 | 25 | 212 |
| cracking | 959 | RBF SVM | 30 | 0.0322 | +0.0163 | 20 | 263 |
| cracking | 959 | RBF SVM | 60 | 0.0444 | +0.0286 | 26 | 185 |
| reverse_shell | 20 | MLP | 0 | 0.0145 | +0.0000 | 0–1 | 25–64 |
| reverse_shell | 20 | MLP | 10 | 0.0304 | +0.0159 | 4–6 | 309–345 |
| reverse_shell | 20 | MLP | 30 | 0.0418 | +0.0273 | 6–7 | 242–337 |
| reverse_shell | 20 | MLP | 60 | 0.0447 | +0.0302 | 4–5 | 95–296 |
| reverse_shell | 20 | RBF SVM | 0 | 0.0000 | +0.0000 | 0 | 17 |
| reverse_shell | 20 | RBF SVM | 10 | 0.1481 | +0.1481 | 8 | 80 |
| reverse_shell | 20 | RBF SVM | 30 | 0.1045 | +0.1045 | 7 | 107 |
| reverse_shell | 20 | RBF SVM | 60 | 0.0794 | +0.0794 | 5 | 101 |
| network_scans | 149 | MLP | 0 | 0.1341 | +0.0000 | 50–52 | 529–593 |
| network_scans | 149 | MLP | 10 | 0.1514 | +0.0174 | 30–35 | 229–265 |
| network_scans | 149 | MLP | 30 | 0.1463 | +0.0122 | 37–46 | 294–482 |
| network_scans | 149 | MLP | 60 | 0.0524 | -0.0817 | 11–16 | 282–373 |
| network_scans | 149 | RBF SVM | 0 | 0.1449 | +0.0000 | 57 | 581 |
| network_scans | 149 | RBF SVM | 10 | 0.2457 | +0.1009 | 65 | 315 |
| network_scans | 149 | RBF SVM | 30 | 0.2158 | +0.0709 | 78 | 496 |
| network_scans | 149 | RBF SVM | 60 | 0.0731 | -0.0718 | 16 | 273 |
| webshell | 30 | MLP | 0 | 0.0905 | +0.0000 | 11–13 | 216–227 |
| webshell | 30 | MLP | 10 | 0.0851 | -0.0054 | 7–9 | 124–178 |
| webshell | 30 | MLP | 30 | 0.1501 | +0.0596 | 5–10 | 28–78 |
| webshell | 30 | MLP | 60 | 0.5131 | +0.4226 | 12–19 | 11–18 |
| webshell | 30 | RBF SVM | 0 | 0.1041 | +0.0000 | 14 | 225 |
| webshell | 30 | RBF SVM | 10 | 0.0818 | -0.0223 | 9 | 181 |
| webshell | 30 | RBF SVM | 30 | 0.1791 | +0.0750 | 6 | 31 |
| webshell | 30 | RBF SVM | 60 | 0.5000 | +0.3959 | 15 | 15 |
| service_stop | 8 | MLP | 0 | 0.4286 | +0.0000 | 6 | 14 |
| service_stop | 8 | MLP | 10 | 0.3018 | -0.1267 | 4–5 | 15–17 |
| service_stop | 8 | MLP | 30 | 0.4519 | +0.0233 | 4–5 | 5–8 |
| service_stop | 8 | MLP | 60 | 0.3415 | -0.0871 | 4–5 | 9–20 |
| service_stop | 8 | RBF SVM | 0 | 0.3590 | +0.0000 | 7 | 24 |
| service_stop | 8 | RBF SVM | 10 | 0.4000 | +0.0410 | 6 | 16 |
| service_stop | 8 | RBF SVM | 30 | 0.3571 | -0.0018 | 5 | 15 |
| service_stop | 8 | RBF SVM | 60 | 0.3077 | -0.0513 | 4 | 14 |

## Phase-age strata

| Model | History | Prediction elapsed band | Support | Mean macro F1 | Mean Δ |
| --- | --- | --- | --- | --- | --- |
| MLP | 0 | first_10s | 190 | 0.4293 | +0.0000 |
| MLP | 0 | over_10_through_30s | 341 | 0.4625 | +0.0000 |
| MLP | 0 | over_30_through_60s | 218 | 0.4764 | +0.0000 |
| MLP | 0 | over_60s | 7271 | 0.2605 | +0.0000 |
| MLP | 10 | first_10s | 190 | 0.4514 | +0.0221 |
| MLP | 10 | over_10_through_30s | 341 | 0.4778 | +0.0153 |
| MLP | 10 | over_30_through_60s | 218 | 0.4588 | -0.0176 |
| MLP | 10 | over_60s | 7271 | 0.3116 | +0.0510 |
| MLP | 30 | first_10s | 190 | 0.4254 | -0.0039 |
| MLP | 30 | over_10_through_30s | 341 | 0.4960 | +0.0335 |
| MLP | 30 | over_30_through_60s | 218 | 0.5657 | +0.0892 |
| MLP | 30 | over_60s | 7271 | 0.3062 | +0.0456 |
| MLP | 60 | first_10s | 190 | 0.4250 | -0.0043 |
| MLP | 60 | over_10_through_30s | 341 | 0.5107 | +0.0482 |
| MLP | 60 | over_30_through_60s | 218 | 0.5316 | +0.0551 |
| MLP | 60 | over_60s | 7271 | 0.2536 | -0.0070 |
| RBF SVM | 0 | first_10s | 190 | 0.4337 | +0.0000 |
| RBF SVM | 0 | over_10_through_30s | 341 | 0.4372 | +0.0000 |
| RBF SVM | 0 | over_30_through_60s | 218 | 0.4720 | +0.0000 |
| RBF SVM | 0 | over_60s | 7271 | 0.2612 | +0.0000 |
| RBF SVM | 10 | first_10s | 190 | 0.4812 | +0.0475 |
| RBF SVM | 10 | over_10_through_30s | 341 | 0.5204 | +0.0832 |
| RBF SVM | 10 | over_30_through_60s | 218 | 0.4659 | -0.0061 |
| RBF SVM | 10 | over_60s | 7271 | 0.3101 | +0.0489 |
| RBF SVM | 30 | first_10s | 190 | 0.4097 | -0.0240 |
| RBF SVM | 30 | over_10_through_30s | 341 | 0.4879 | +0.0507 |
| RBF SVM | 30 | over_30_through_60s | 218 | 0.4948 | +0.0228 |
| RBF SVM | 30 | over_60s | 7271 | 0.3291 | +0.0680 |
| RBF SVM | 60 | first_10s | 190 | 0.4325 | -0.0012 |
| RBF SVM | 60 | over_10_through_30s | 341 | 0.5218 | +0.0845 |
| RBF SVM | 60 | over_30_through_60s | 218 | 0.5029 | +0.0309 |
| RBF SVM | 60 | over_60s | 7271 | 0.2485 | -0.0127 |

## Complete machine-readable results

- [per_seed.csv](per_seed.csv): pooled scores, paired deltas, scenario means and costs for every seed.
- [per_phase.csv](per_phase.csv): every phase × model × horizon × seed, including precision/recall/TP/false assignments/support.
- [per_scenario.csv](per_scenario.csv): every held-out scenario and paired delta.
- [metrics.json](metrics.json): pooled and every fold confusion matrix, preprocessing and fit audits.
- [paired.csv](paired.csv): exhaustive corrections/regressions/shared failures, globally and by phase/scenario.
- [boundary.csv](boundary.csv) and [boundary_phase.csv](boundary_phase.csv): every seed and full class composition.
- [scenario_exclusion.csv](scenario_exclusion.csv): no-refit sensitivity to removing each scored scenario.
- [timing.csv](timing.csv): fold-level training, batch inference, and single-window median/p95.
- [summary.json](summary.json), [collisions.json](collisions.json), [examples.json](examples.json).

## Pooled confusion matrices

All plots use seed 0, fixed before fitting, consistent 0–1 row-fraction color scales and integer-count annotations. All seeds and scenario matrices remain in metrics.json.

![MLP, 0s, seed 0](figures/04_confusion_mlp_0s.png)

![MLP, 10s, seed 0](figures/04_confusion_mlp_10s.png)

![MLP, 30s, seed 0](figures/04_confusion_mlp_30s.png)

![MLP, 60s, seed 0](figures/04_confusion_mlp_60s.png)

![RBF SVM, 0s, seed 0](figures/04_confusion_rbf_svm_0s.png)

![RBF SVM, 10s, seed 0](figures/04_confusion_rbf_svm_10s.png)

![RBF SVM, 30s, seed 0](figures/04_confusion_rbf_svm_30s.png)

![RBF SVM, 60s, seed 0](figures/04_confusion_rbf_svm_60s.png)
