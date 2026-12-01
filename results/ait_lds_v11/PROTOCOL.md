# Comparison fixed before inference on redbud.rlogin

| Published step | Decision for phase agreement | Reason |
|---|---|---|
| Horde webshell upload | webshell | Both datasets document uploading a webshell. Applications and vulnerabilities differ. |
| Exim exploit | privilege_escalation | Both document an attempt to gain higher privileges. |
| Nmap | Coverage only | The paper gives one scan interval. The model separates network_scans and service_scans, and the tool name does not distinguish them. |
| Nikto | Coverage only | Broad web vulnerability scanning has no single counterpart among wpscan, dirb and service_scans. |
| VRFY | Coverage only | SMTP account enumeration has no corresponding class. The onion interval is listed in code, but Section 6.2 says the step was omitted. Report its interval separately and exclude it from executed-step denominators. |
| Hydra | Coverage only | Online login guessing differs from the development dataset's John the Ripper hash cracking. |

The release has no separate reference interval for reverse_shell, service_stop or dnsteal. Only the six steps in Section 6.2 and Figure 7 have intervals for these exports. Use the remaining labels only as possible model outputs. Sources: [paper, Section 6.2 and Figure 7](https://www.skopik.at/ait/2022_tops.pdf), [development phase definitions](https://zenodo.org/records/8263181), [reference interval code](https://github.com/ait-aecid/aecid-alert-aggregation/blob/4a6aa599a455d6bffc226f48bbc3ee493f546bfa/attacktimes.py).

For coverage, apply the authors' strict lower and upper bounds to each retained member's original event time, including fractional seconds. Rank cards within each server using the normal rule-based order. Count each executed step once in the top ten. A card may contain alerts from several intervals.

For phase agreement, require the entire completed target second [t,t+1) to lie inside a single comparable open interval (start < t and t+1 <= end). Exclude the second beginning at the opening endpoint even if some fractional timestamps lie inside. Report the number of full clock seconds, nonempty eligible seconds, scored seconds and matches. Use each server-second once regardless of the number of cards. Keep other documented intervals, partial boundary seconds and outside seconds separate. A target may draw on all retained observations from the same server in [t-10,t). Preserve the complete export for this history. No reference label enters grouping, ranking or prediction. No fitting, vocabulary changes, threshold selection or model tuning.
