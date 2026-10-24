# Reference incident representation and severity method

Implemented October 24, 2026, independently of the ML experiments. The reference export uses **TheHive's investigation case, linked alerts and observables** and **Kaspersky EDR Expert's maximum linked-alert severity rule**. It preserves the existing candidate groups and historical numeric scores. No risk probability, business impact, confidence or analyst judgment is fabricated.

## Research and input suitability

Primary sources reviewed on October 24, 2026:

| Reference | Required information and suitability |
| --- | --- |
| [TheHive: About Cases](https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/about-cases/) | Cases collect investigation information and observables and may concern suspicious activity. This fits an unconfirmed correlated group without asserting that an attack occurred. Adopt the case/linked-alert/observable structure. |
| [TheHive: About Alerts](https://docs.strangebee.com/thehive/user-guides/analyst-corner/alerts/about-alerts/) | Alert identity uses type, source and source reference; alerts can be associated with investigations. Our event type, detector source and evidence references supply these fields. |
| [Kaspersky EDR Expert: About incidents, “Incident severity”](https://support.kaspersky.com/kedr-expert/221314) | Documents Low, Medium, High, Critical and maximum severity across linked alerts. Requires only categorical alert severities. Adopt the aggregation rule, with missingness and cross-product normalization explicitly disclosed below. The same page distinguishes severity from manually assigned incident priority. |
| [Google Security Operations: Risk Analytics, risk-score calculation](https://docs.cloud.google.com/chronicle/docs/detection/risk-analytics-overview) | Publishes `max(finding risk) + weight * sum(other finding risks)` and separate entity-wide normalization. Our alerts lack those finding risk scores and the entity-scoring context. Substituting Wazuh levels or AMiner confidence would invent a new score scale. Not selected. |
| [Elastic Security: Entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring) | Aggregates alert risk scores per entity; additional criticality inputs may adjust them. Missing criticality alone need not block scoring, but our alerts also lack `kibana.alert.risk_score`. Detector severity is not a measured Elastic risk score. Not selected. |

The project has normalized severity, timestamps, detector identity, messages, host/user/IP observations, grouping metadata, evidence references and original record locators. **54,973 AMiner alerts have no severity**; their detector outputs are not treated as comparable Wazuh severity. No analyst-confirmed incident disposition, asset inventory criticality or business-loss labels are available. More elaborate formulas would require unsupported inputs. Choosing an ordinal severity rating avoids inventing a continuous 0–100 formula.

## Adopted method and adaptations

The source states: “An incident's severity corresponds to the highest severity of the linked alerts and cannot be changed manually.” [Kaspersky specification](https://support.kaspersky.com/kedr-expert/221314)

For fully known inputs, the implementation selects the maximum in `Low < Medium < High < Critical`. It adds no volume, entity-count, technique, ML or confidence terms. Repetition cannot raise severity. The field is named **incident severity**, preserving the source terminology. It is neither attack probability nor the source product's distinct analyst-assigned incident priority. A deterministic severity sort is useful for browsing; it is not validated investigation utility.

Two necessary adaptations are explicit:

1. **Source-normalized input categories.** The project already converts Wazuh rule levels to low (0–3), medium (4–7), high (8–11) and critical (12–15). We reuse these existing categories unchanged. These thresholds are a project normalization convention, not a Kaspersky rule-level mapping, and cannot establish equivalent vendor impact calibration. The maximum aggregation is adopted faithfully; the detector-to-category mapping is inherited and separately identified.
2. **Incomplete severity.** With some known values, report their maximum with `coverage=partial`, known/unknown counts and the adaptation text. With no known values, severity is null and `coverage=unavailable`. Unknown never becomes Low, zero or a fabricated average. Partial severity is only the maximum **observed** category; an unmeasured alert could change it. Unavailable records form an unscored queue; their placement after rated rows in the export is serialization order, not evidence that they deserve less attention.

The unit is the existing bounded candidate group, not a claim to reproduce Kaspersky correlation, its product limits or its full incident-management service. This is a reference severity aggregation on project candidates. Adoption alone supplies no ranking-accuracy result.

## Case representation and field mapping

The exporter implements an **offline projection of TheHive concepts**, not a native server import payload or a new incident definition. It preserves case metadata, linked source alerts, typed observables and separate assessment/workflow information. Deployment-specific organization IDs, TLP/PAP policy and server metadata are not available, so full API import and product conformance are not claimed. No external TheHive instance is contacted.

| Existing evidence | Export mapping | Meaning / boundary |
| --- | --- | --- |
| Scenario + incident ID | `local_id`, `case.title`, scenario tag | Disambiguates IDs reused across scenario files |
| Automatic group | `case.status=New`, candidate tag; `assessment.confirmation=unconfirmed` | An investigation record, not a confirmed malicious incident |
| First observed time | `case.startDate`, epoch milliseconds | Observed event start |
| Last observed time | `observed_time_end` | Last retained alert is not proof that an incident ended or an investigation closed |
| Event type, source, stable evidence reference | Linked alert `type`, `source`, `sourceRef` | Reference is a deterministic scenario/evidence hash; stable under regrouping |
| Alert timestamp and exact message | Linked alert `date`, `description` | Original observation, with no generated causal explanation |
| Host, user, source/destination IP | `observables` with `dataType`, `data`, role tags | IP-valued hosts use IP type; users use `other` with user role. No observed entity is automatically marked an IOC |
| Evidence refs and raw provenance | Per-alert `evidence_locator` | Card file/hash, incident ID, evidence index/ref, raw file/record/fingerprint |
| Existing ATT&CK annotations | `unconfirmed_technique_annotations` | Existing marker-based annotations are retained, not promoted to confirmed TTP execution |
| Grouping configuration | `grouping` | Correlation assumptions remain inspectable |
| Original score, level, reasons, method and summary | `legacy_baseline` | Historical values preserved exactly; no overwrite or mixing with new severity |
| Missing owner, disposition, confidence, impact, criticality, priority | Null assessment fields / unavailable-field list | No invented analyst decision |

TheHive distinguishes event occurrence from record creation and workflow dates. We map observed event time accordingly, and leave closure/end-of-incident claims unset. [Date-field definitions](https://docs.strangebee.com/thehive/user-guides/date-field-definitions-alerts-cases/)

## Full-data inspection

Applied to the existing eight bounded 15-minute v3 exports, preserving **12,404 candidate groups and 2,655,236 original alert links**. The ML inputs remain the original independent one-second counts; changing this representation does not rebuild those features or change any model input.

| Maximum observed severity | Cases | Historical numeric-score range within this group |
| --- | ---: | ---: |
| High | 2,441 | 42–80 |
| Medium | 1,741 | 24–68 |
| Low | 6,717 | 10–44 |
| Unavailable | 1,505 | 6–40 |
| Critical | 0 | Not observed |

There are **10,418 complete**, **481 partial**, and **1,505 unavailable** severity assessments. All 54,973 missing-severity alerts are AMiner; 2,600,263 Wazuh alerts have known normalized severity. These are retained-alert counts after the project's historical exact deduplication, not the raw published dataset counts.

The old score rewarded volume/entities/technique markers and assigned points even to unknown severity. The new rule leaves 1,505 groups unscored and creates large severity ties. A medium group can have an old score as high as 68 while a high group can have an old score as low as 42. This illustrates changed ordering, not improved accuracy. No extra score breaks those ties; stable IDs only make serialization deterministic.

Representative actual cases, selected deterministically by severity/coverage combination rather than by alleged success:

| Case | Alerts | New severity / coverage | Historical score | Inspection |
| --- | ---: | --- | ---: | --- |
| fox:incident-127 | 204 | High / partial | 70 | Missing-severity members remain disclosed; known maximum retained |
| fox:incident-184 | 26 | High / complete | 70 | Different evidence volume ties under maximum severity |
| fox:incident-118 | 33 | Medium / partial | 58 | No imputation for missing source severity |
| fox:incident-069 | 47 | Low / partial | 44 | Volume does not promote a Low source category |
| fox:incident-823 | 12 | Unavailable | 40 | Historical score was numeric despite no known alert severity |
| fox:incident-822 | 65 | Low / complete | 34 | Many Low alerts remain Low |

The audit additionally retains medium/complete `fox:incident-204` and the first three exact alert locators for every representative case. Full evidence links remain in the exported JSONL and original files. No critical-severity project example was found; critical behavior is covered by clearly synthetic unit fixtures.

## Verification and reproduction

The cited maximum-rule documentation has no worked numerical example to replay. Tests therefore use **specification-derived fixtures**, explicitly not vendor-published cases: Low/High/Medium → High, Critical/Low → Critical, 1,000 Low alerts → Low. Additional tests cover unknown-only and partial inputs, invalid categories, duplicate/missing evidence references, stable identity under regrouping, timestamp conversion, observable typing, unchanged historical values and unconfirmed status.

The independent validator checks every exported case against the original card, recomputes maximum severity and missingness, verifies unique source references, all alert locators/messages, exact historical scores/reasons/summaries and complete conservation. This verifies implementation and provenance, **not the substantive correctness of groupings or severity rankings**. No analyst-labeled ranking evaluation is available.

```bash
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python scripts/adopt_reference_cases.py
PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  .venv/bin/python scripts/validate_reference_cases.py
PYTHONPATH=src .venv/bin/python -m pytest -q tests/test_reference_cases.py
```

Defaults read `outputs/ait_ads_v3_15m/*_incidents.json` and write new `outputs/reference_cases_reviewed/*_cases.jsonl`. Existing export/audit paths are refused; for a repeat, use new `--output-dir` and `--audit` paths, and pass the new audit and a new `--output` to validation. If the v3 exports are absent, recreate them using the existing bounded 15-minute, entity-policy commands in the README from the available raw paired sources. Inputs without explicit scenarios or evidence references are rejected rather than given invented provenance.

Implementation: [reference_cases.py](../src/triage/reference_cases.py). Machine-readable coverage, source/output/code hashes, baseline score distributions and inspected cases: [reference_case_adoption.json](reference_case_adoption.json). Independent conservation and severity checks: [reference_case_validation.json](reference_case_validation.json). Historical `triage.main`, `summarize.py`, the viewer and all previous result files retain their original behavior for comparison; use the new export command for the adopted reference representation.

Recommendation: use this transparent severity view as the new reproducible reference, keep unknown/partial cases visible for review, and retain the original formula solely as a historical comparator. Stronger priority ranking requires evidence about analyst decisions and outcomes; it should not be inferred from phase-classification F1.
