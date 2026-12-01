# The top ten cards covered 19 of 23 executed steps. The MLP matched 1 of 28 comparable seconds.

**AIT-LDS v1.1 external evaluation · 30 November 2026 · `hostname` output: `redbud.rlogin`**

Every executed step had a Wazuh or AMiner alert in its published interval. An analyst reviewing ten cards per server would encounter evidence from all executed steps on cup and onion. On insect and spiral, the first Nmap and VRFY cards ranked 903rd or later. The model suggested webshell on none of the 12 eligible upload seconds and privilege escalation on one of 16 eligible escalation seconds. The paper’s timeline supplies phase proxies. An alert occurring during a step does not establish its cause. [Section 6.2 and Figure 7, Landauer et al.](https://www.skopik.at/ait/2022_tops.pdf)

## A. Time-window coverage

Each step cell gives the **first within-server card rank / detector(s)** with a retained member strictly inside the interval. A = AMiner, W = Wazuh. Card bounds alone never qualify. Ranks use the existing rule score and tie-breaks. Several steps can first appear on the same card. Counts, card IDs and exact UTC bounds are in the [per-step results](steps.csv).

| Server | Nmap | Nikto | VRFY | Hydra | Upload | Exim | Executed steps in top ten | All cards | All scored seconds |
|---|---|---|---|---|---|---|---:|---:|---:|
| cup | 6 / A | 2 / AW | 2 / AW | 1 / AW | 2 / AW | 3 / AW | 6/6 | 13,266 | 139 |
| onion | 7 / A | 2 / AW | Omitted | 1 / AW | 2 / AW | 3 / AW | 5/5 | 12,664 | 37 |
| insect | 910 / A | 2 / AW | 1,193 / A | 1 / AW | 3 / AW | 3 / AW | 4/6 | 1,617 | 889 |
| spiral | 903 / A | 2 / AW | 1,200 / A | 1 / AW | 1 / AW | 3 / AW | 4/6 | 1,884 | 928 |

Detector codes describe the whole interval. Onion’s metadata includes a VRFY interval with zero alerts, and the authors explicitly report that this step was omitted. Figure 7 also shows much longer Nikto activity on insect and spiral. Here those scans occupied 829 and 821 scored seconds, versus 15 and 21 on cup and onion. Insect’s only outside second, 14:29:43 UTC, contains Wazuh records 496–497 for a ClamAV database update, consistent with the authors’ post-Exim observation. Its prediction was dnsteal and it is excluded from phase agreement. [Figure 7](https://www.skopik.at/ait/2022_tops.pdf) · [Published interval code](https://github.com/ait-aecid/aecid-alert-aggregation/blob/4a6aa599a455d6bffc226f48bbc3ee493f546bfa/attacktimes.py)

## B. Phase agreement

Before inference, we mapped Horde webshell upload to `webshell` and Exim escalation to `privilege_escalation`. Nmap has two plausible scan classes, Nikto lacks a direct counterpart, and SMTP user enumeration has no class. Hydra guesses live logins, while the development cracking class uses John the Ripper. We assessed these four steps for coverage only. [Pre-inference protocol](PROTOCOL.md) · [Development dataset definitions](https://zenodo.org/records/8263181)

| Published phase | Complete clock seconds | No alert | Eligible | Scored | Unusable | Agreed | Other predictions |
|---|---:|---:|---:|---:|---:|---:|---|
| Webshell upload | 356 | 344 | 12 | 12 | 0 | 0 | cracking 4, reverse_shell 3, wpscan 3, service_stop 2 |
| Privilege escalation | 1,196 | 1,180 | 16 | 16 | 0 | 1 | service_stop 10, service_scans 4, reverse_shell 1 |

Each target is one nonempty UTC server-second, counted once across cards. Its entire second must be inside the authors’ strict interval. History includes all retained records in the preceding ten seconds on the same server. Of 1,993 scored targets, 28 were comparable, 1,964 belonged to other documented steps, one was outside and zero occupied an opening-boundary second. All 28 comparable inputs were usable, giving 27 disagreements. The limited support constrains conclusions about other attacks or servers. The authors’ grouped meta-alert evaluation has a different task and denominator. Their directly comparable raw export total, **57,766**, matches ours. [All target seconds](targets.csv) · [Per-server results](servers.csv) · [Paper](https://www.skopik.at/ait/2022_tops.pdf)

## Evidence for a presentation

Select **AIT-LDS v1.1 → cup → Analyze alerts**. With filters cleared, open **Show details** on the third card, **incident-13260**, score **38/100**. Select the target and click **View supporting original alert**. Both examples below use supporting alert 1 on 2020-03-04. The viewer verified the original object and SHA-256 at each position.

| Card and rank | UTC target | Published → predicted | Original evidence and interpretation |
|---|---|---|---|
| cup incident-13260, #3 | 19:38:27Z | Exim escalation → privilege_escalation | `ossec_cup.json` #7925, rule 20101, carries a Suricata fast-log signature reporting an identity check that returned root. This supports investigating elevated identity. The record alone cannot establish the route or cause. |
| cup incident-13260, #3 | 19:37:19Z | Exim escalation → service_stop | `ossec_cup.json` #7923, rule 86601, wraps the same signature in a structured network event. The record supports the same investigative lead and supplies no evidence of a stopped service. |
| cup incident-005, #2 | 19:32:44Z | Webshell upload → cracking | `ossec_cup.json` #7922 flags a cleartext password field in an HTTP request. That observation alone establishes neither a webshell upload nor password cracking. |

[Full fingerprints and evidence references](examples.csv) · [Viewer and reproduction commands](REPRODUCE.md)

## Input and model checks

The eight originals are in `data/external/ait_lds_v11/` at source revision `4a6aa599a455d6bffc226f48bbc3ee493f546bfa`. All eight exports and the interval file matched the published Git blob IDs. The SHA-256 manifest also covers the paper. Only filename routing needed an adapter. Every retained card member was independently joined to its original 1-based object position, canonical fingerprint and event time. Exact within-server deduplication reduced 57,766 records to 46,783 and grouping yielded 29,431 cards, including 29,410 singletons. Each server had its own frozen worker. The model, vocabulary, grouping and rule scoring were used as shipped. [Pinned repository](https://github.com/ait-aecid/aecid-alert-aggregation/tree/4a6aa599a455d6bffc226f48bbc3ee493f546bfa) · [File hashes](SHA256SUMS)

- **Cup Wazuh.** `ossec_cup.json` contains 7,926 JSON Lines objects. Record 1’s offset-bearing wrapper time `2020-03-04T19:18:35.196472+0000` agrees with the fast log, giving target 19:18:35Z. The model recognized `wazuh:rule=20101`. The fast-log signature embedded in text does not populate the structured signature fields. Structured `data.alert` records do populate them.
- **Cup AMiner.** `aminer_cup.txt` is a pretty-printed JSON array of 13,797 objects. Element 1 records an IMAP disconnect with no authentication attempts. Its `LogData.Timestamps[0]` is 1583349453, matching the log’s 19:17:33 and the UTC target. The frozen extractor recognized `NewMatchPathDetector` from the component type. The local component identifier is 1. The viewer reopened this original as cup incident-001. Across all exports, every AMiner object had one timestamp and every source clock agreed with the frozen normalized second. [Authors’ parser](https://github.com/ait-aecid/aecid-alert-aggregation/blob/4a6aa599a455d6bffc226f48bbc3ee493f546bfa/preprocessing/preprocess.py)
- **Feature availability.** All 29,625 retained AMiner records had a recognized detector class and unknown severity. All 17,158 retained Wazuh records yielded detector identities, but 10,714 mapped to the frozen unknown-vocabulary bucket, including 5,299 of 7,926 on cup. None lacked an identity field. The extractor recognized 74 request lines, all on cup. No decoded command, hash-cracking request, shell-TCP request or CPU observation activated its semantic features in current or history windows. Feature non-observation does not establish host inactivity. [Per-file frozen extractor audit and sample hashes](import.json)

The frozen package verified its inference source, artifact hashes, feature order, classes and dependencies at load time. Model SHA-256 is `bc7659671f61935666b3bcc4c1aeeb611d352ce877ed4d0263743adc1647457c`. Streamlit widget tests opened the external cards and verified original JSON. The default full-demo discovery returned exactly the original 16 exports, two for each of the eight original scenarios. Across the focused pipeline, grouping, batch, viewer and frozen-model checks, **42 passed**. One optional historical Fox rehearsal was skipped because its fresh prediction/export fixture was unavailable in the test invocation. The multi-million-record original demo was checked for discovery, without rerunning its full inference. [Exact checks](REPRODUCE.md)

## Storage on redbud.rlogin

The checkout started clean on `main` at `69132e386713af9c27d9ca4e4132ba6aeaaeef3e`. Checkout allocation fell from **7,753,648,128** to **7,751,535,616 bytes** immediately after deleting only the project pytest cache and three project bytecode caches. **2,112,512 bytes (2.01 MiB) reclaimed.** With external inputs and results the checkout occupies about **7.43 GiB**. The external inputs use 212 MiB.

| Measurement | Before cleanup | After cleanup | After evaluation |
|---|---:|---:|---:|
| Checkout allocated (`du`) | 7.22 GiB | 7.22 GiB | 7.43 GiB |
| Remaining user quota (25 GiB home limit) | 5.40 GiB | 5.37 GiB | 5.16 GiB |
| Free on shared /home filesystem | 31.69 TiB | — | 31.69 TiB |

The `quota -s` command returned no figure. Ceph exposed the home-directory limit and recursive usage through `ceph.quota.max_bytes` and `ceph.dir.rbytes`. Home usage includes concurrent writes elsewhere, so the checkout allocation difference measures cleanup. The available quota was sufficient.

Initial top-level allocation was outputs 6.3 GiB, .venv 561 MiB, .git 203 MiB, data 127 MiB, results 96 MiB, models 2.1 MiB, scripts 1.3 MiB, tests 1.1 MiB, src 1.0 MiB, configs 9.5 KiB, .pytest_cache 27.5 KiB and .streamlit 512 bytes. Preserved `outputs/ait_ads_v3_15m/` (3.1 GiB, includes the 724 MiB Wilson card file) and `outputs/reference_cases_reviewed/` (2.1 GiB), which supply case adoption and milestone figures. `outputs/ait_ads/` (807 MiB) supplies historical incident evidence. `outputs/model_only/aborted_auto_thread_prediction/` (11 MiB) is cited in the model-only reproduction history. The extracted validation runtime, model packages, original archive, Git objects and working environments were retained.
