# AMiner semantic context: pre-score analysis

Recorded October 18, 2026, before semantic-context scoring. Development evidence only: all eight scenarios have informed earlier work. No new labels, selection search or final-validation claim.

## Reused evidence and the remaining distinction

The rich experiment preserved Wazuh/Suricata identities but represented AMiner only by detector class. EntropyDetector therefore merges Apache request/referer/user-agent entropy and DNS-domain entropy. Charset, event frequency/count and new-value detectors also span different monitored contexts. These distinctions describe what is monitored, not which attack happened.

Reuse the hash-verified current-window detector observations, original 48-window evidence extract and full metadata inventory, temporal NPZ (8,020 target identities and existing histories), frozen configurations/folds, saved B/D/F predictions, and rich validation receipt. Full source/implementation hashes are checked using the original strict verifier; no evidence rebuild, original report regeneration or reference model fit occurs. Prior availability checks of 55,558 AMiner raw records are reused because the source hashes and extraction code match. Arrival latency remains unmeasured.

## Fixed mapping and supporting evidence

Only `AnalysisComponent.AnalysisComponentType`, `AnalysisComponentName`, and `PersistenceFileName` affect the new extractor. An exact vetted description/type maps to one of **web**, **dns**, **audit**, **system_cpu**. Exact persistence basenames corroborate configuration meaning; they are never emitted as features. The neutral `Default` basename supplies no independent evidence. There is no substring matching, path stripping, payload tokenization or learned full-dataset vocabulary.

The table below lists every observed metadata profile and a representative original object. Additional originals were fetched only for descriptions absent from the existing inspection extract: choose the first matching Fox object, without using attack labels or new scores. Source-file hashes are frozen; full SHA-256 fingerprints and per-scenario profile counts are in `aminer_context_mapping_audit.json`; raw examples remain ignored in `outputs/aminer_context/mapping_examples.jsonl`. Parser paths in those originals corroborate the monitored variables: `/model/fm/request/request` for web entropy, `/model/type/query/domain` and reply/forwarded domain paths for DNS, audit record fields for audit combinations, and `/model/system/cpu/...` for CPU measurements. These parser paths were inspected, but are not model inputs. Local component numbers are ignored.

Mail was a candidate, but there is no dedicated mail description in this inventory. The generic `NewMatchPathDetector` name says only “New event type”; its events span parser contexts. It remains **unknown**, including when an individual raw log appears recognizable. We do not infer a class from arbitrary filenames or message values. Audit subtypes such as service_stop are collapsed to **audit**; the subtype (which overlaps an attack-phase name) never enters the new representation. All emitted names come from a fixed class/context allowlist, not environment identifiers.

Missing descriptions map to **missing**. Unrecognized names, types or nonempty persistence values map to **unknown**. A vetted description with mismatched detector type, or a known persistence basename asserting another class/context, maps to **ambiguous**. Missing persistence is allowed if description/type suffice. No ambiguous or missing contexts were observed in the saved inventory; tests cover them. All 35 metadata profiles occur in all eight scenarios; this observed consistency does not establish portability to other configurations.

| Detector | Exact description | Persistence metadata | Context | Source object; fingerprint prefix |
| --- | --- | --- | --- | --- |
| NewMatchPathDetector | AMiner: New event type. | `nmpd` | unknown | santos_aminer.json:797; acec857f4a3d1841 |
| NewMatchPathValueComboDetector | AMiner: New user_acct parameter combination in Audit logs. | `nmpvcd_user_acct` | audit | fox_aminer.json:2; 5e1cd3c4c4e73013 |
| NewMatchPathValueComboDetector | AMiner: New cred_acq parameter combination in Audit logs. | `nmpvcd_cred_acq` | audit | fox_aminer.json:4; 9a18976b8f382b7e |
| NewMatchPathValueComboDetector | AMiner: New login parameter combination in Audit logs. | `nmpvcd_login` | audit | fox_aminer.json:6; 3f5800d688dd5ccf |
| NewMatchPathValueComboDetector | AMiner: New user_start parameter combination in Audit logs. | `nmpvcd_user_start` | audit | fox_aminer.json:8; d28231ea22201086 |
| NewMatchPathValueDetector | AMiner: New ip address in DNS logs. | `nmpvd_dns_ip` | dns | fox_aminer.json:11; 572b227148e644f6 |
| NewMatchPathValueComboDetector | AMiner: New query record in DNS logs. | `nmpvcd_dns_record` | dns | fox_aminer.json:12; ca87e8241e91a781 |
| EntropyDetector | AMiner: High entropy in DNS domain. | `entropy_dns_domain` | dns | fox_aminer.json:13; 8d420b5617d0434a |
| NewMatchPathValueComboDetector | AMiner: New cred_disp parameter combination in Audit logs. | `nmpvcd_cred_disp` | audit | fox_aminer.json:20; 101e5fbaa07b26c9 |
| NewMatchPathValueComboDetector | AMiner: New user_end parameter combination in Audit logs. | `nmpvcd_user_end` | audit | fox_aminer.json:22; 143a60a5b1a7ce6a |
| ValueRangeDetector | AMiner: CPU value out of expected range in monitoring logs. | `range_cpu` | system_cpu | fox_aminer.json:28; 404a23ffeb1087a8 |
| NewMatchPathValueComboDetector | AMiner: New service_start parameter combination in Audit logs. | `nmpvcd_service_start` | audit | fox_aminer.json:34; b8c806dda0f480f5 |
| NewMatchPathValueComboDetector | AMiner: New service_stop parameter combination in Audit logs. | `nmpvcd_service_stop` | audit | fox_aminer.json:35; ae88c8d8bdef5a9d |
| NewMatchPathValueComboDetector | AMiner: New cred_refr parameter combination in Audit logs. | `nmpvcd_cred_refr` | audit | fox_aminer.json:37; c398b8c94d12d243 |
| NewMatchPathValueComboDetector | AMiner: New user_auth parameter combination in Audit logs. | `nmpvcd_user_auth` | audit | fox_aminer.json:40; b7ae605e21ce03cb |
| NewMatchPathValueComboDetector | AMiner: New user_login parameter combination in Audit logs. | `nmpvcd_user_login` | audit | fox_aminer.json:41; 48f4d90ec20f5abf |
| NewMatchPathValueComboDetector | AMiner: New user_cmd parameter combination in Audit logs. | `nmpvcd_user_cmd` | audit | fox_aminer.json:44; c9fc90adcb202f35 |
| NewMatchPathValueComboDetector | AMiner: New apparmor parameter combination in Audit logs. | `nmpvcd_avc` | audit | fox_aminer.json:46; db4bc41b7e3c9a70 |
| EventCountClusterDetector | AMiner: Unusual occurrence frequencies of DNS log events. | `eccd_dns` | dns | fox_aminer.json:64; be5ee1a5fe72c0a0 |
| CharsetDetector | AMiner: New characters in DNS domain. | `charset_dns_domain` | dns | shaw_aminer.json:733; bc20dc64e1ac9578 |
| EventCountClusterDetector | AMiner: Unusual occurrence frequencies of DNS query IPs. | `eccd_query_ip` | dns | fox_aminer.json:95; e15256d7dc84aa8d |
| EventCountClusterDetector | AMiner: Unusual occurrence frequencies of DNS query records. | `eccd_dns_record` | dns | fox_aminer.json:96; b52a04559bfc8971 |
| MatchValueAverageChangeDetector | AMiner: CPU value deviates from average in monitoring logs. | `Default` | system_cpu | shaw_aminer.json:1554; bb132fad4fd52a43 |
| EventFrequencyDetector | AMiner: Unusual occurrence frequencies of query records in DNS logs. | `efd_dns_record` | dns | fox_aminer.json:147; 8d4bc06d751e2dc6 |
| EventFrequencyDetector | AMiner: Unusual occurrence frequencies of query records in DNS logs. | `efd_dns_record` | dns | fox_aminer.json:147; 8d4bc06d751e2dc6 |
| NewMatchPathValueComboDetector | AMiner: New syscall parameter combination in Audit logs. | `nmpvcd_syscall` | audit | fox_aminer.json:228; ae56780c08acaba1 |
| NewMatchPathValueDetector | AMiner: New status code in Apache Access log. | `nmpvd_status_code` | web | fox_aminer.json:277; 8af27086b7f26526 |
| NewMatchPathValueDetector | AMiner: New request method in Apache Access log. | `nmpvd_request_method` | web | shaw_aminer.json:737; 64b30ce0007bce03 |
| EntropyDetector | AMiner: High entropy in Apache Access request. | `entropy_request` | web | fox_aminer.json:10409; a8c3fa2ec54e433c |
| EntropyDetector | AMiner: High entropy in Apache Access referer. | `entropy_referer` | web | fox_aminer.json:280; 23d8557e7fb766f7 |
| EntropyDetector | AMiner: High entropy in Apache Access user agent. | `entropy_agent` | web | fox_aminer.json:281; 69a014f1aa35443f |
| CharsetDetector | AMiner: New characters in Apache Access request. | `charset_request` | web | fox_aminer.json:285; 3fd547605d0e96f3 |
| CharsetDetector | AMiner: New characters in Apache Access referer. | `charset_referer` | web | fox_aminer.json:300; 8a298c49609ff6bc |
| EventCountClusterDetector | AMiner: Unusual occurrence frequencies of Apache Access request methods. | `eccd_request_method` | web | russellmitchell_aminer.json:3882; aa866a6697a10d8c |
| EventFrequencyDetector | AMiner: Unusual occurrence frequencies of Apache Access logs. | `efd_access` | web | russellmitchell_aminer.json:3883; 9ec076e82730cea2 |

There are 35 profiles / 34 component descriptions. Reused 7 representatives; fetched 27 additional representatives while reading 300 Fox objects (not rebuilding alerts). Full-inventory context counts: `{'unknown': 7538, 'audit': 1509, 'dns': 4249, 'system_cpu': 342, 'web': 41335}`. Target counts: `{'audit': 133, 'dns': 83, 'unknown': 6164, 'web': 40501, 'system_cpu': 14}` across 2440 AMiner-containing windows. Counts refer to retained alert records, not the number of batched log lines inside an alert.

## Predefined experiment

Append current-second `detector class × semantic context` counts to the unchanged enriched references B/D/F. Preserve the old AMiner class counts and all Wazuh, Suricata, broad current and historical columns. Each AMiner alert contributes once; no new semantic history. Fixed unresolved bins retain class × missing/unknown/ambiguous; unseen recognized combinations use one UNSEEN bin. Fit recognized combination vocabulary on labeled training windows only (minimum two windows, cap 64, frequency descending then lexical tie-break, final lexical order). Nine vetted classes plus a MISSING class bound dimensions; there are 31 fixed unresolved/OOV columns. The observed schema inventory is not the fold vocabulary.

Fit only three new variants × eight whole-scenario folds with original model parameters, balanced weights, seed zero and one thread. LR retains per-column log1p and training-only scaling, including identical scaling of every old rich column. Forest keeps raw counts and max_features=sqrt; effective sampling width changes when columns are added. Reuse exact saved reference predictions.

Score pooled and each scenario with the original present-true-class macro-F1 convention, all per-phase counts/P/R/F1 and ordered confusion matrices. Report all four paired correctness outcomes and wrong assignments into weak phases. Predefine slices: with AMiner; without AMiner; recognized-only; unresolved-only (missing/unknown/ambiguous); mixed recognized/unresolved. These partition the AMiner population without double counting. Model refitting may change predictions on zero-AMiner windows.

For each model × weak phase × corrected/regressed direction, select the minimum SHA-256 of `[aminer-context-v1,scenario,second]` among eligible AMiner-containing windows; record availability and actual context counts. Empty strata remain visible. Mapping rules cannot change based on new scores. Inspect breadth and precision tradeoffs before recommending one follow-up.

Attack-time labels are proxies; generic activity in an interval need not be caused by the attack. No relabeling/removal; unmatched windows stay unlabeled, never benign. No claim of confirmed malicious-alert detection or benign false-positive rate. The experiment tests added representation only, not production readiness.
