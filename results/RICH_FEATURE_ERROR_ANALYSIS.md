# Weak-phase evidence inspection and richer-feature rationale

Recorded October 17, 2026, **before any enriched-model scores**. These eight scenarios are reused development data. The selection rule is versioned in [rich_inspection_protocol.json](rich_inspection_protocol.json). No labels or difficult windows were changed.

## Population and reliable joins

All 2,655,821 raw records were reconciled using the existing exact-raw deduplication rule: 585 original duplicates excluded, **2,655,236 retained alerts**, and all **158,025 current count vectors** reproduced. This includes the unchanged **8,020 labeled targets** and 150,005 unlabeled history windows. The old cards lack locators, so each scenario's full canonical evidence multiset (native ID, timestamp, source, event type, severity, exact message) was matched with multiplicity. No raw record was assigned merely from its native ID. No repeated normalized native IDs or ambiguous full canonical keys occurred among retained records in this run; fixtures explicitly exercise those cases. Raw AMiner.ID is a reporting-host identifier and was never used as an alert ID.

The new ignored extracts carry source file, 1-based object position, original-payload SHA-256 and deterministic evidence reference. Identical legacy fields, if encountered later, remain a multiset ambiguity rather than an arbitrary one-to-one raw mapping. Full count-vector equality and exact canonical conservation guard the join. Predictions remain joined by (scenario, integer epoch second), with all alerts in [t,t+1) and all sources together.

## Fixed sample and inspection scope

For each weak phase and each category below, choose at most three eligible scenarios in the fixed order Harrison, Santos, Shaw, Fox, Russellmitchell, Wardbeck, Wheeler, Wilson. Within a scenario choose the smallest SHA-256 of [rich-inspection-v1,scenario,second]. Selection does not change after reading messages. All scenario availability counts, including unselected scenarios, are in [rich_evidence_audit.json](rich_evidence_audit.json). This intentionally emphasizes the known weak scenarios; it is not a random or representative population sample.

There are **48 unique inspected windows**, **263 retained alerts counted**, and **156 canonical/structured inspection profiles**. All profiles were enumerated; representative canonical messages and original logs were reviewed by detector type within each selected window, with additional raw examples available in the ignored extract. This is not a claim that every repeated original record was manually read. Up to two original records per exact profile are preserved. Overlapping sample strata share windows.

| Phase | Selection category | Available windows | Selected windows |
| --- | --- | ---: | ---: |
| cracking | forest30_correct | 146 | 3 |
| cracking | forest30_missed | 813 | 3 |
| cracking | forest30_wrong_into_phase | 312 | 3 |
| cracking | forest10_only_correct | 47 | 3 |
| cracking | forest30_only_correct | 107 | 3 |
| reverse_shell | forest30_correct | 7 | 3 |
| reverse_shell | forest30_missed | 13 | 3 |
| reverse_shell | forest30_wrong_into_phase | 96 | 3 |
| reverse_shell | forest10_only_correct | 1 | 1 |
| reverse_shell | forest30_only_correct | 3 | 3 |
| network_scans | forest30_correct | 18 | 3 |
| network_scans | forest30_missed | 131 | 3 |
| network_scans | forest30_wrong_into_phase | 208 | 3 |
| network_scans | forest10_only_correct | 9 | 3 |
| network_scans | forest30_only_correct | 4 | 3 |
| webshell | forest30_correct | 13 | 3 |
| webshell | forest30_missed | 17 | 3 |
| webshell | forest30_wrong_into_phase | 98 | 3 |
| webshell | forest10_only_correct | 4 | 3 |
| webshell | forest30_only_correct | 6 | 3 |

## Findings observed before fitting

1. **The broad count map discards distinctions that survive normalization.** All nine AMiner detector classes are collapsed into `type_aminer_detector`; entropy, new-path, frequency and CPU-deviation observations then look alike. Wazuh Dovecot success (9701), ClamAV updates (52507), and generic IDS events (20101) often become `type_other`. Wazuh 86601 wraps many Suricata signatures; rule ID alone cannot distinguish them. Structured gid/signature/revision adds that distinction without using the network endpoints.

2. **Some distinguishing information exists only in original fields.** The canonical IDS message is just `IDS event.` while full_log includes a Suricata signature and endpoints. Canonical Wazuh event_type includes normalized/truncated raw text, often containing dates, users or addresses; it is not safe as an unrestricted categorical feature. Original AMiner messages contain web paths, random upload basenames, embedded epoch values, query parameters, domain names and IP addresses. A large free-text representation would need a separately specified sanitization experiment.

3. **Correct phase agreement can accompany weak causal evidence.** Harrison webshell 1644306972, Santos webshell 1642418587 and reverse_shell 1642420691, and Shaw cracking 1643469297 and reverse_shell 1643469637 contain only three Dovecot-success alerts, yet +30s is correct. Harrison cracking 1644308799 is correctly classified from generic .biz DNS/IDS observations; a nearby cracking window with the same detector makeup is missed. These observations support a hypothesis of substantial unrelated concurrent activity, not confirmation that the interval labels are wrong.

4. **There are plausible attack-related observations too.** Fox webshell 1642509509, Russellmitchell webshell 1642996754, Shaw webshell 1643467196 and Wheeler reverse_shell 1643565101 contain AMiner entropy observations for PHP upload requests with encoded query payloads. Russellmitchell reverse_shell 1642999045 combines entropy and frequency/count-cluster detectors. These fit the activity context more plausibly than generic mail events, but entropy itself cannot establish maliciousness or distinguish webshell from reverse shell. Payloads were inspected as text only, never executed or fetched.

5. **Misses and incoming errors show the same ambiguity.** Santos cracking 1642419300 has only a ClamAV update; Shaw reverse_shell 1643469615 has an Apache internal dummy OPTIONS connection. Wrong scan/cracking assignments also occur on mail or ClamAV events. Shaw cracking 1643469293 is assigned reverse_shell on a CPU-average-change detector. The observed CPU change could be relevant to cracking, but this is a hypothesis; no label was replaced.

## Selected family: structured detector identities in the current second

Choose **one family**, categorical counts of source-qualified structured detector identities. Wazuh uses rule.id and, when present, wrapped Suricata gid/signature_id/rev. AMiner uses AnalysisComponentType only. Component numbers are configuration-local, not a universal detector namespace. Their name/type mappings are consistent in these eight exports, but that does not prove portability; excluding component numbers avoids relying on that assumption. AMiner detector class alone still merges contexts such as DNS entropy and Apache entropy, an explicit limitation.

The full-source schema review found 94 metadata profiles and 68 candidate detector identities, of which 9 occur in only one scenario. No selected qualified identity maps to conflicting observed descriptions/types. This is observed consistency in this dataset, not proof that rule configurations are universal. The metadata inventory is **not the fitted vocabulary**: each outer fold learns its vocabulary independently from labeled training windows only. Full inventory and per-token scenario scope are in [rich_detector_scope.json](rich_detector_scope.json).

The family is deliberately conservative. No canonical message, full log, description, component name, persistence path, host, user, IP, session, source filename, native alert ID, absolute timestamp, scenario name or label enters the representation. Rule/signature numeric IDs accept only 1–10 decimal digits; AMiner types must be a bounded class-name string ending in Detector. Missing/invalid values become explicit source-qualified MISSING tokens; partially missing wrapped IDs have literal MISSING components. No numbers or attack content are stripped from stored originals. There is no text tokenizer or sanitization claim: free text is excluded entirely.

Before scoring: cap learned categories at 128, require presence in at least two labeled **training windows**, rank by training-window frequency then lexical tie-break, and store final selected names in lexical order. Add six fixed columns: MISSING and UNKNOWN for Wazuh, AMiner and other. Unknown includes test-only and training-seen-but-filtered categories, separately counted in audits. Counts conserve current alerts. Unlabeled windows remain in existing temporal history but do not fit this supervised vocabulary. No IDF, feature selection by labels or dimensionality reduction.

Use the original six requested configurations: LR current and +family; Forest+10s and +family; Forest+30s and +family. Add no history for the new family. Existing feature values/order and history arrays remain untouched. LR applies the original per-column log1p and training-only StandardScaler to old and appended count columns; old-column means/scales must match the reference. Forests keep raw counts. Model parameters, seed, class weighting and folds remain fixed. The forest's fixed sqrt max_features naturally sees a larger total width; this is disclosed rather than retuned.

AMiner event and detection timestamps were checked in all 55558 source records: no later-second batch or detection was found. Features use the established event-time completed-second convention, not replay IDs or observed wall-clock ingestion. Actual delivery latency is unmeasured. No future second, phase boundary or label contributes to new counts.

## Exact-vector ambiguity (diagnostic only)

| Existing feature set | Distinct vectors | Vectors shared across labels | Windows in those groups | Retrospective majority-label correct bound |
| --- | ---: | ---: | ---: | ---: |
| current + 0s | 3055 | 51 | 2746 | 6926/8020 |
| current + 10s | 5860 | 114 | 2217 | 7239/8020 |
| current + 30s | 6285 | 166 | 1768 | 7423/8020 |

The majority-label bound is a descriptive maximum for a deterministic mapping of those exact vectors on these combined data. It is not a cross-validation ceiling, fitted classifier, or proof of label error. Current-only ambiguity covers 940/959 cracking, 19/20 reverse-shell, 145/149 network-scan and 29/30 webshell windows. History reduces collisions without eliminating them.

## Traceable selected-window ledger

Each row summarizes all detector counts in one selected second. The locator identifies one representative; the complete profile/member locators and original fields remain in ignored `outputs/rich_features/inspection_examples.jsonl`. Source file hashes are frozen in the prior manifest. This small ledger commits no full raw records.

| Scenario / second | True proxy label | LR / +10s / +30s | All detector counts | Representative source object; fingerprint prefix |
| --- | --- | --- | --- | --- |
| fox / 1642507603 | network_scans | network_scans / dnsteal / network_scans | wazuh:rule=20101 ×16; wazuh:rule=86601/suricata=1:2230003:1 ×8; wazuh:rule=86601/suricata=1:2230010:1 ×8 | fox_wazuh.json:35364; 9cb1506ae3f17daa |
| fox / 1642507626 | network_scans | network_scans / network_scans / dnsteal | wazuh:rule=20101 ×8; wazuh:rule=86601/suricata=1:2230003:1 ×4; wazuh:rule=86601/suricata=1:2230010:1 ×4 | fox_wazuh.json:35447; ece109f90e523609 |
| fox / 1642509509 | webshell | webshell / reverse_shell / cracking | aminer:type=EntropyDetector ×1 | fox_aminer.json:10409; a8c3fa2ec54e433c |
| harrison / 1644304056 | network_scans | reverse_shell / cracking / cracking | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2 | harrison_wazuh.json:152083; 4f2434307270f169 |
| harrison / 1644304144 | network_scans | network_scans / network_scans / network_scans | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2; wazuh:rule=9701 ×3 | harrison_wazuh.json:152122; 313964db96e915d1 |
| harrison / 1644304638 | service_scans | network_scans / reverse_shell / reverse_shell | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2; wazuh:rule=9701 ×6 | harrison_wazuh.json:152372; 968e4f1503c3c11c |
| harrison / 1644304839 | service_scans | dnsteal / cracking / cracking | wazuh:rule=9701 ×3 | harrison_wazuh.json:152453; fbfe32fab24f3fbd |
| harrison / 1644306972 | webshell | dnsteal / webshell / webshell | wazuh:rule=9701 ×3 | harrison_wazuh.json:569374; d48fcf8970607b2f |
| harrison / 1644306987 | webshell | reverse_shell / dnsteal / dnsteal | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2 | harrison_wazuh.json:569398; d6050cfe7d332341 |
| harrison / 1644306991 | webshell | webshell / webshell / reverse_shell | aminer:type=EntropyDetector ×1 | harrison_aminer.json:10084; 578cfa60c43f558d |
| harrison / 1644308251 | cracking | dnsteal / dnsteal / cracking | wazuh:rule=9701 ×3 | harrison_wazuh.json:570071; 90bd9c44ebe70231 |
| harrison / 1644308557 | cracking | reverse_shell / webshell / webshell | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2 | harrison_wazuh.json:570198; 50549076f6ebc0a1 |
| harrison / 1644308799 | cracking | reverse_shell / cracking / cracking | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2 | harrison_wazuh.json:570287; ed6bca7c6a877ab0 |
| harrison / 1644308850 | cracking | reverse_shell / cracking / dnsteal | wazuh:rule=20101 ×2; wazuh:rule=86601/suricata=1:2027863:4 ×2 | harrison_wazuh.json:570337; 3de2c6e492f1895f |
| harrison / 1644309372 | reverse_shell | webshell / dnsteal / reverse_shell | wazuh:rule=20101 ×4; wazuh:rule=86601/suricata=1:2230003:1 ×2; wazuh:rule=86601/suricata=1:2230010:1 ×2 | harrison_wazuh.json:570658; 92db80846452bbd0 |
| harrison / 1644309374 | reverse_shell | dnsteal / dnsteal / cracking | wazuh:rule=9701 ×3 | harrison_wazuh.json:570664; deaac27b94c8e7c0 |
| harrison / 1644314097 | dnsteal | dnsteal / dnsteal / network_scans | wazuh:rule=9701 ×6 | harrison_wazuh.json:573815; 7b86df9b10d73911 |
| russellmitchell / 1642996754 | webshell | webshell / reverse_shell / webshell | aminer:type=EntropyDetector ×1 | russellmitchell_aminer.json:3876; cab4985a53ec1369 |
| russellmitchell / 1642999045 | reverse_shell | service_stop / service_stop / service_stop | aminer:type=EntropyDetector ×1; aminer:type=EventCountClusterDetector ×1; aminer:type=EventFrequencyDetector ×1 | russellmitchell_aminer.json:3881; 7820ae3f15951485 |
| santos / 1642317632 | dnsteal | dnsteal / network_scans / network_scans | wazuh:rule=9701 ×3 | santos_wazuh.json:88170; 489fe3b84a60ccb2 |
| santos / 1642317933 | dnsteal | webshell / network_scans / cracking | wazuh:rule=52507 ×1 | santos_wazuh.json:88284; ceb4b9f50ae6614f |
| santos / 1642418324 | network_scans | network_scans / network_scans / network_scans | wazuh:rule=20101 ×15; wazuh:rule=20152 ×1; wazuh:rule=86601/suricata=1:2230003:1 ×8; wazuh:rule=86601/suricata=1:2230010:1 ×8 | santos_wazuh.json:107961; 035a1767da247d78 |
| santos / 1642418326 | network_scans | webshell / network_scans / dnsteal | wazuh:rule=20101 ×4; wazuh:rule=86601/suricata=1:2230003:1 ×2; wazuh:rule=86601/suricata=1:2230010:1 ×2 | santos_wazuh.json:108025; 6278e423b4cdca84 |
| santos / 1642418434 | network_scans | dnsteal / dnsteal / dnsteal | wazuh:rule=9701 ×9 | santos_wazuh.json:108038; 4c79084aea05d9de |
| santos / 1642418505 | service_scans | webshell / privilege_escalation / reverse_shell | aminer:type=NewMatchPathDetector ×1 | santos_aminer.json:797; acec857f4a3d1841 |
| santos / 1642418587 | webshell | dnsteal / dnsteal / webshell | wazuh:rule=9701 ×3 | santos_wazuh.json:115876; cb54901b6edefd1c |
| santos / 1642418605 | webshell | dnsteal / webshell / dnsteal | wazuh:rule=9701 ×3 | santos_wazuh.json:115886; 2f7d366296176e46 |
| santos / 1642418656 | cracking | webshell / reverse_shell / webshell | aminer:type=EntropyDetector ×1 | santos_aminer.json:4158; f4af3c0fb6efe575 |
| santos / 1642418665 | cracking | dnsteal / cracking / privilege_escalation | wazuh:rule=9701 ×3 | santos_wazuh.json:115889; 1ef104220118af30 |
| santos / 1642419300 | cracking | webshell / network_scans / dnsteal | wazuh:rule=52507 ×1 | santos_wazuh.json:116066; d1c0ed19dd43c9cf |
| santos / 1642419871 | cracking | network_scans / dnsteal / cracking | wazuh:rule=20101 ×4; wazuh:rule=86601/suricata=1:2230003:1 ×2; wazuh:rule=86601/suricata=1:2230010:1 ×2; wazuh:rule=9701 ×3 | santos_wazuh.json:116278; ef5dbbd1ae6b3061 |
| santos / 1642420691 | reverse_shell | dnsteal / cracking / reverse_shell | wazuh:rule=9701 ×3 | santos_wazuh.json:116662; 11a3bb60a3047fb9 |
| shaw / 1643407638 | dnsteal | webshell / network_scans / network_scans | wazuh:rule=52507 ×1 | shaw_wazuh.json:38280; 89eb76eeb46d7460 |
| shaw / 1643467034 | network_scans | service_stop / service_stop / service_scans | aminer:type=CharsetDetector ×6 | shaw_aminer.json:733; bc20dc64e1ac9578 |
| shaw / 1643467132 | wpscan | wpscan / wpscan / webshell | aminer:type=NewMatchPathValueDetector ×1; wazuh:rule=31101 ×1 | shaw_aminer.json:737; 64b30ce0007bce03 |
| shaw / 1643467196 | webshell | webshell / reverse_shell / service_scans | aminer:type=EntropyDetector ×1 | shaw_aminer.json:1549; ae26c8aeedec45e8 |
| shaw / 1643467955 | cracking | network_scans / cracking / dnsteal | wazuh:rule=20101 ×8; wazuh:rule=86601/suricata=1:2230003:1 ×4; wazuh:rule=86601/suricata=1:2230010:1 ×4 | shaw_wazuh.json:49754; f8f1c28d261f238e |
| shaw / 1643468995 | cracking | dnsteal / dnsteal / dnsteal | wazuh:rule=9701 ×6 | shaw_wazuh.json:49970; bef11a6b543135c6 |
| shaw / 1643469293 | cracking | webshell / reverse_shell / reverse_shell | aminer:type=MatchValueAverageChangeDetector ×1 | shaw_aminer.json:1554; bb132fad4fd52a43 |
| shaw / 1643469297 | cracking | dnsteal / privilege_escalation / cracking | wazuh:rule=9701 ×3 | shaw_wazuh.json:50021; 79e9deb2ce1590cd |
| shaw / 1643469615 | reverse_shell | webshell / webshell / privilege_escalation | aminer:type=EventFrequencyDetector ×1 | shaw_aminer.json:1656; f7de9429afe652b3 |
| shaw / 1643469637 | reverse_shell | dnsteal / dnsteal / reverse_shell | wazuh:rule=9701 ×3 | shaw_wazuh.json:50063; 0a0b16eba9750d1f |
| wardbeck / 1642939956 | webshell | webshell / reverse_shell / webshell | aminer:type=EventCountClusterDetector ×1 | wardbeck_aminer.json:2961; 7a9e3daca8fc74f4 |
| wheeler / 1643528158 | network_scans | dnsteal / cracking / network_scans | wazuh:rule=20101 ×4; wazuh:rule=86601/suricata=1:2230003:1 ×2; wazuh:rule=86601/suricata=1:2230010:1 ×2 | wheeler_wazuh.json:151096; c945d6fbd27057c5 |
| wheeler / 1643528193 | network_scans | dnsteal / network_scans / dnsteal | wazuh:rule=20101 ×4; wazuh:rule=86601/suricata=1:2230003:1 ×2; wazuh:rule=86601/suricata=1:2230010:1 ×2 | wheeler_wazuh.json:151344; 979eea85d651dd7b |
| wheeler / 1643529412 | webshell | webshell / webshell / wpscan | aminer:type=EntropyDetector ×1 | wheeler_aminer.json:12158; 5ece64ef1bbd0e47 |
| wheeler / 1643565101 | reverse_shell | webshell / reverse_shell / webshell | aminer:type=EntropyDetector ×1 | wheeler_aminer.json:12170; 842e7b874bb5421d |
| wilson / 1644231499 | network_scans | network_scans / dnsteal / network_scans | wazuh:rule=20101 ×4; wazuh:rule=86601/suricata=1:2230003:1 ×2; wazuh:rule=86601/suricata=1:2230010:1 ×2 | wilson_wazuh.json:152229; eef1259154adba25 |

## Reproduction and limits

Run from the repository root with original ignored inputs and cards:

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/inspect_rich_evidence.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 .venv/bin/python scripts/prepare_rich_experiment.py
```

The second command reproduces the reviewed narrative, schema/time audits and fixed protocol; it refuses to change an existing initial diagnosis or protocol. The all-source schema audit informs field semantics only, not a cross-fold vocabulary. Sample emphasis and reused development labels limit generalization. Structured IDs may still encode testbed behavior, generic detector alerts may be unrelated to the active attack, and AMiner types remain broad. Proceed with exactly this one representation; a poor result is a finding, not a reason to search variants until one wins.
