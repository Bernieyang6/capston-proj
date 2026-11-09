# Parser support check before model training

All 1,764,454 retained context observations parsed without nonfinite feature values. The three groups contain 40 authentication, 38 network and 63 dynamics columns. This support check was recorded after deterministic construction and before running any model fits; no conditions are changed.

- Authentication: 7,034 Wazuh and 252 AMiner observations qualify; 6,974 Wazuh and 12 AMiner observations have explicit success; only 30 Wazuh and zero AMiner observations have explicit failure. The remaining authentication observations have unknown outcome, including session/open or no-attempt records.
- Network: 12,060 Wazuh IDS observations qualify, all with extractable source/destination/port/protocol. This is alert evidence, not a census of connections or attempts. The selected representation has no explicit connection-outcome evidence.
- Exact mail matching: 2,327 qualified triplets (6,981 raw observations), representing 2,327 matched events under the documented rule. Only new matching-based quantities collapse the 4,654 replicated observations. The full raw evidence, original 21 counts and detector counts remain untouched.
- Process evidence in the target contexts: 24 Wazuh command-bearing observations and 56 sudo-program observations. No process group is fitted.
- **Unsupported transition hypothesis:** both authentication failure-to-success columns are all zero. Current-second repeat-failure-by-account/source columns are also all zero. Those prespecified columns remain present; this run cannot estimate a benefit from an event pattern that is never observed. Absence of that pattern in the alert export is not evidence it never happened.
- All network missing-field columns are zero for this selected IDS subset because those fields are complete. ICMP and equal source/destination columns are also zero. These results do not extend to non-IDS observations. Reporting-host missingness columns are zero in these contexts.
- The fixed original-feature rate columns inherit some original all-zero columns. They add no information where constant. No all-zero column was removed after looking at model performance.

`feature_build.json` lists every constant-zero column. `extracted_field_coverage.csv` gives the parser's presence and missing/not-applicable counts by source and scenario. The full raw source screen includes observations outside these target contexts and therefore has different denominators.
