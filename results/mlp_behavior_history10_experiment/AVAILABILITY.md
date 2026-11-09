# Feature availability audit (before feature scoring)

Full raw-export screen: 2,600,263 Wazuh and 55,558 AMiner records across eight scenarios. The table counts records with a field/pattern, not independent events or malicious actions. `availability_screen.csv` gives numerator, denominator, missing count and coverage for each source/scenario. `raw_field_coverage.csv` additionally profiles every populated nested field after historical exact-raw retention, for all records and for the union of target contexts. An absent field is not an observed zero outcome.

| Evidence / field screen | Wazuh present / records | AMiner present / records | Scenarios with presence W / A |
|---|---:|---:|---:|
| timestamp | 2,600,263 / 2,600,263 (100.00%) | 55,558 / 55,558 (100.00%) | 8 / 8 |
| subsecond_timestamp | 616,049 / 2,600,263 (23.69%) | 7,527 / 55,558 (13.55%) | 8 / 8 |
| raw_log | 2,293,628 / 2,600,263 (88.21%) | 55,558 / 55,558 (100.00%) | 8 / 8 |
| single_embedded_log | 2,600,263 / 2,600,263 (100.00%) | 55,558 / 55,558 (100.00%) | 8 / 8 |
| auth_outcome | 279,327 / 2,600,263 (10.74%) | 309 / 55,558 (0.56%) | 8 / 8 |
| account | 279,034 / 2,600,263 (10.73%) | 1,013 / 55,558 (1.82%) | 8 / 8 |
| network_endpoints | 614,492 / 2,600,263 (23.63%) | 0 / 55,558 (0.00%) | 8 / 0 |
| network_ports | 613,358 / 2,600,263 (23.59%) | 8 / 55,558 (0.01%) | 8 / 8 |
| network_protocol | 613,358 / 2,600,263 (23.59%) | 8 / 55,558 (0.01%) | 8 / 8 |
| explicit_connection_outcome_field | 0 / 2,600,263 (0.00%) | 0 / 55,558 (0.00%) | 0 / 0 |
| host | 2,600,263 / 2,600,263 (100.00%) | 55,558 / 55,558 (100.00%) | 8 / 8 |
| sudo | 89 / 2,600,263 (0.00%) | 0 / 55,558 (0.00%) | 8 / 0 |
| command | 35 / 2,600,263 (0.00%) | 0 / 55,558 (0.00%) | 8 / 0 |
| process | 112 / 2,600,263 (0.00%) | 1,582 / 55,558 (2.85%) | 8 / 8 |
| session | 278,101 / 2,600,263 (10.70%) | 1,777 / 55,558 (3.20%) | 8 / 8 |
| aminer_detection_later | 0 / 2,600,263 (0.00%) | 0 / 55,558 (0.00%) | 0 / 0 |

## Extraction decisions and limitations

- Authentication: structured Wazuh outcome groups and explicit Dovecot login/disconnect text recur across all scenarios. Accounts and remote/local IPs often live only in raw text. PAM session-open is separated from authentication success. AMiner USER_AUTH can be parsed, but remains an alert observation; independent attempt coverage is unknown. Account identifiers are used only for equality/counts.
- Network: directional Suricata JSON and IDS fast.log endpoint/port tuples exist throughout all scenarios. AMiner has only eight matching IDS-looking lines and inconsistent general endpoint structure; this experiment excludes it from network tuple features. No `conn_state`/`connection_state` fields were found. The reviewed structured Suricata action is a detector disposition, not connection success. Connection-failure features are unsupported and omitted.
- Host/user relationships: reporting host is available in both sources. Source IP/account presence is conditional on event type. Host-account and source-destination relationships use equality only. Reporting hosts are not assumed to be destination hosts; IP/hostname aliases are not inferred.
- Processes/commands: only 35 Wazuh records expose commands by this screen, versus 2.6 million Wazuh records; 89 have explicit sudo program names. AMiner has 1,582 pid/ppid/exe/comm-bearing audit records, not a complete process-execution feed. These fields exist but do not support a generally available process-chain group here. TLS/DNS alerts and encoded web requests do not establish command execution.
- Timestamp/order: all exports expose timestamps. About 23.69% of Wazuh and 13.55% of AMiner records have nonzero subsecond digits. AMiner has one embedded raw log per record, and no later DetectionTimestamp than Timestamps in this screen. This does not establish online arrival times or globally synchronized sensor clocks. Use frozen canonical seconds, strict earlier-second transitions, no within-second sequence. Raw and wrapper timestamps can differ; the target protocol remains anchored to the existing wrapper timestamp.
- Replication: Dovecot mail.info/mail.log/syslog copies have matching full_log/session/user/time/host. Only exact three-log groups meeting the predeclared rule are collapsed in separately named new quantities. Fast/eve pairs and cross-source observations remain untouched; repeated network observations are not independent attempts.
- Missingness: zero counts mean no qualifying retained observation in a window. Missing-field counts and observation/seen flags distinguish unavailable fields from observed values. No sensor uptime or known-benign label is inferred.

The three selected groups are authentication, network relationships, and timing/rate/host continuity. Exact definitions and exclusions were written in `FEATURE_DEFINITIONS.md` before training. The model-free screen and preserved source locators are the evidence for these choices; no feature group was selected from current model outcomes.

## Per-scenario field coverage

| Scenario/source | Records | Auth outcome | Account | Network endpoints | Network ports | Host | Command | Process |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fox/wazuh | 462,523 | 28,412 (6.14%) | 28,393 (6.14%) | 22,369 (4.84%) | 22,168 (4.79%) | 462,523 (100.00%) | 6 (0.00%) | 24 (0.01%) |
| fox/aminer | 10,581 | 15 (0.14%) | 69 (0.65%) | 0 (0.00%) | 1 (0.01%) | 10,581 (100.00%) | 0 (0.00%) | 141 (1.33%) |
| harrison/wazuh | 583,754 | 32,464 (5.56%) | 32,413 (5.55%) | 134,903 (23.11%) | 134,795 (23.09%) | 583,754 (100.00%) | 4 (0.00%) | 4 (0.00%) |
| harrison/aminer | 10,194 | 10 (0.10%) | 56 (0.55%) | 0 (0.00%) | 1 (0.01%) | 10,194 (100.00%) | 0 (0.00%) | 123 (1.21%) |
| russellmitchell/wazuh | 41,488 | 14,598 (35.19%) | 14,580 (35.14%) | 18,468 (44.51%) | 18,372 (44.28%) | 41,488 (100.00%) | 2 (0.00%) | 24 (0.06%) |
| russellmitchell/aminer | 4,056 | 7 (0.17%) | 45 (1.11%) | 0 (0.00%) | 1 (0.02%) | 4,056 (100.00%) | 0 (0.00%) | 110 (2.71%) |
| santos/wazuh | 126,513 | 29,753 (23.52%) | 29,704 (23.48%) | 88,320 (69.81%) | 88,224 (69.74%) | 126,513 (100.00%) | 4 (0.00%) | 4 (0.00%) |
| santos/aminer | 4,266 | 12 (0.28%) | 76 (1.78%) | 0 (0.00%) | 1 (0.02%) | 4,266 (100.00%) | 0 (0.00%) | 153 (3.59%) |
| shaw/wazuh | 68,539 | 28,579 (41.70%) | 28,530 (41.63%) | 33,634 (49.07%) | 33,400 (48.73%) | 68,539 (100.00%) | 3 (0.00%) | 4 (0.01%) |
| shaw/aminer | 2,243 | 93 (4.15%) | 236 (10.52%) | 0 (0.00%) | 1 (0.04%) | 2,243 (100.00%) | 0 (0.00%) | 303 (13.51%) |
| wardbeck/wazuh | 88,204 | 32,617 (36.98%) | 32,594 (36.95%) | 49,092 (55.66%) | 49,020 (55.58%) | 88,204 (100.00%) | 5 (0.01%) | 4 (0.00%) |
| wardbeck/aminer | 3,053 | 142 (4.65%) | 394 (12.91%) | 0 (0.00%) | 1 (0.03%) | 3,053 (100.00%) | 0 (0.00%) | 487 (15.95%) |
| wheeler/wazuh | 603,939 | 46,053 (7.63%) | 45,986 (7.61%) | 137,465 (22.76%) | 137,303 (22.73%) | 603,939 (100.00%) | 3 (0.00%) | 24 (0.00%) |
| wheeler/aminer | 12,222 | 14 (0.11%) | 62 (0.51%) | 0 (0.00%) | 1 (0.01%) | 12,222 (100.00%) | 0 (0.00%) | 115 (0.94%) |
| wilson/wazuh | 625,303 | 66,851 (10.69%) | 66,834 (10.69%) | 130,241 (20.83%) | 130,076 (20.80%) | 625,303 (100.00%) | 8 (0.00%) | 24 (0.00%) |
| wilson/aminer | 8,943 | 16 (0.18%) | 75 (0.84%) | 0 (0.00%) | 1 (0.01%) | 8,943 (100.00%) | 0 (0.00%) | 150 (1.68%) |
