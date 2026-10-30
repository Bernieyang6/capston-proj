# Milestone 2 handoff

The experimental sequence is complete. No further experiment, model deployment or incident-score change was started after this final temporal comparison.

| Question | Evidence and finding | Interpretation boundary |
| --- | --- | --- |
| Model choice on fixed one-second counts | The completed model-only study found MLP pooled macro F1 **0.431223 ± 0.007490** across three seeds; RBF SVM **0.420266**; logistic regression **0.390493**. MLP and SVM each improved seven scenario scores versus LR. | Model families were compared at fixed declared budgets; these are not each family’s best tuned results. See [completed study](../model_only/RESEARCH_NOTE.md). |
| Completed-window duration | The existing fixed-LR study scored **8,020 / 2,287 / 1,145 / 663** targets at 1/10/30/60 seconds, with pooled macro F1 **0.390493 / 0.387957 / 0.348446 / 0.304056**. Longer windows lost short phases and changed class composition. | This changes the target population and waiting policy. It is not a matched-target context comparison. The study was preserved and **not rerun**. See [controlled experiments](../CONTROLLED_EXPERIMENTS.md). |
| Preceding aggregate context, new final experiment | Same 8,020 one-second targets at every horizon. MLP mean pooled F1 at 0/10/30/60 seconds: **0.431223 / 0.426363 / 0.447248 / 0.450018**. SVM: **0.420266 / 0.462264 / 0.452391 / 0.454313**. | Context helps conditionally. SVM 10s improves all eight scenario scores; MLP 30s improves six scenario means, while MLP 60s reduces the overall mean scenario score despite its higher pooled score. All seeds and conditions are retained. |

The strongest broad context result is SVM at 10 seconds: **+0.041998 pooled macro F1**, with 248 corrections and 200 regressions relative to its own current-only predictions. Its advantage remains positive when any one scenario is excluded from scoring. This is an observed result within the declared matrix, not a newly validated production choice.

Longer context is not uniformly helpful. At 60 seconds, both models improve webshell F1 markedly, largely alongside fewer false assignments, but lose network-scan and wpscan performance. The eight service-stop targets make its scores fragile. Reverse-shell and cracking remain weak, and some recall gains require many additional false assignments. MLP gains vary appreciably by seed; its 30-second improvement is much larger at seed 0 than at seeds 1 and 2.

History reduces the number of targets in identical-vector label conflicts from **2,746** at H=0 to **1,320** at H=60. That establishes additional distinguishing information, not a causal mechanism or guaranteed generalization. The earlier LR/forest temporal study remains historical background with its own models/environment; it is not mixed into this final ranking.

All studies remain **development evidence on eight repeatedly used scenarios**. Phase-time labels are proxies; there are no verified benign labels, no independent validation scenarios, and no measured analyst or deployment benefit. Unknown windows remain unknown. Complete-export provenance does not prove sensor uptime. Seed variation is not uncertainty about future scenarios, and neighboring seconds are dependent.

Future work, recorded only: obtain compatible unused scenarios and more rare-phase evidence; distinguish proxy-label ambiguity from detector/representation limits; compare aggregated history with genuinely ordered sequences under a separate prespecified protocol; evaluate operational and analyst outcomes before considering deployment. No such work was started here.

Use [RESEARCH_NOTE.md](RESEARCH_NOTE.md) for phase/scenario interpretation, [NUMERICAL_APPENDIX.md](NUMERICAL_APPENDIX.md) and the adjacent CSV/JSON files for exact values, and [the summary PNG](figures/05_milestone_summary.png) for a milestone slide. All 12 PNGs were visually inspected. [validation.json](validation.json) and [analysis_validation.json](analysis_validation.json) record independent checks; [REPRODUCE.md](REPRODUCE.md) records commands and restoration; [CLEANUP.md](CLEANUP.md) records storage savings and preservation decisions.

Completion scope: **72 new MLP folds + 24 new SVM folds**, **32 compatible reference folds reused**, **128,320 saved predictions**, **24,060 independently reconstructed history vectors**, **208 historical tests and 43 targeted tests passing**. Source, Git history, historical research artifacts and incident-card behavior are preserved.
