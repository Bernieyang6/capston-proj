# Frozen candidate: requested commands and observed CPU utilization

Written before scoring the candidate. Exactly two mechanisms, twelve additional nonnegative scalar columns. No feature selection, threshold search, constant-column removal, history search or outer-fold tuning. Source investigation is exploratory on already examined scenarios; it is not an untouched validation set.

## Mechanism 1: requested command behavior (six columns)

Original alerts contain HTTP requests whose query values decode as base64-encoded JSON argument lists. The author's `actions.py` (`encode_cmd`, `send_request`, `WPHashCrack`, `OpenReverseShell`) specifies this encoding. We parse the request field only, not user-agent/referrer, detector descriptions, ground-truth fields or whole-record keyword matches. A successful HTTP response is not proof of command execution.

Source: Wazuh `full_log`, or AMiner `LogData.RawLogData[0]` only when exactly one string is present. Extract the quoted HTTP request; URL-decode query values once, strictly base64-decode them and JSON-parse. Require a nonempty list of strings. Parameter names, resource paths, accounts, hosts, addresses, ports and filenames never become predictors. No payload is executed or fetched. Reject invalid, oversized (>16,384 encoded characters), nested/non-string, or ambiguous payloads. At most 128 query parameters are parsed.

| Suffix | Definition in each scope | Missingness and rationale |
|---|---|---|
| `decoded_request_seen` | 1 iff at least one query value decodes to an argument list | 0 means no valid decoded command observation, including absent/malformed data. Provides availability for the two intent flags; unrelated decoded commands keep both intent flags zero. |
| `hash_crack_request` | 1 iff such a list requests a program whose executable basename is `john`, `hashcat`, or `wphashcrack.sh` | 0 when unavailable or no qualifying invocation. Downloading a tool, naming it in an argument, or a login failure does not qualify. Tool operation is the semantic category; neither literal executable path nor argument values are retained. Locally observed support is WPHashCrack; other two names are prespecified semantic aliases, not observed coverage claims. |
| `shell_tcp_request` | 1 iff a decoded `bash`, `sh`, `dash`, `zsh` or `ksh` invocation has `-c`, an `exec` file-descriptor read/write redirection to `/dev/tcp/host/port`, and a `sh`/`bash` command with input/output descriptor redirections | 0 when unavailable or pattern absent. No fixed host, port, descriptor number or filename is matched as an identity. This is a narrowly recognized reverse-shell request pattern, not exhaustive reverse-shell detection or evidence of a connection. |

These indicators can separate cracking requests from reverse-shell requests despite shared entropy/frequency detector types. They are sparse; requests may be logged on completion or sensor replay rather than start. Availability does not mean the underlying action is absent elsewhere. Every count of malformed/ambiguous input is retained in audit outputs; absent and invalid inputs share `seen=0` in the model.

## Mechanism 2: CPU utilization (six columns)

Source: JSON within the same single embedded original log (or Wazuh `full_log`), specifically `system.cpu.total.norm.pct` and `system.cpu.user.norm.pct`. Both must be finite numbers (booleans excluded) in [0,1]. No host identity or monitoring filename is required. Anomaly scores, training-mode metadata, rolling detector means and sensor configuration never enter the feature; they may summarize older data beyond the permitted history.

| Suffix | Definition in each scope | Missingness and rationale |
|---|---|---|
| `cpu_seen` | 1 iff at least one valid pair of normalized CPU measurements is present | Distinguishes observed zero utilization from missing/invalid measurements. |
| `cpu_total_max` | Maximum valid normalized total utilization, otherwise 0 | Magnitude contains evidence absent from detector identity/counts. CPU load can accompany server-side hash cracking but is nonspecific. |
| `cpu_user_max` | Maximum valid normalized user-space utilization, otherwise 0 | User-space computation can differ from system/I/O load. No cutoff is learned or tuned. Total/user maxima may come from different measurements; no process association is inferred. |

The paper identifies monitoring data as a cracking observation source, and retained CPU JSON establishes extraction feasibility. The mechanism is a hypothesis about useful distinctions, not proof that a CPU increase was caused by cracking. All 14 qualifying target-context CPU observations report `metricset.period=45000` ms. These are measurements observed at their wrapper second, not instantaneous CPU values; their internal measurement period can exceed ten seconds. The ten-second rule bounds which observed records are retrieved, not the physical integration interval of an individual sensor measurement. Alert selection and sparse measurement cadence restrict coverage; no interpolation or carry-forward beyond the ten seconds is allowed.

## Scope, aggregation and missingness

Each of the six suffixes has `current_` and `history_` versions. Current is [t,t+1), history is [t-10,t), and prediction is at t+1. Canonical wrapper seconds follow the historical normalization exactly. Within a scope use maximum/any, making repeated alerts for the same observation unable to inflate the new quantities. Original baseline counts and detector counts retain their historical exact-raw deduplication; they are not collapsed by the new rule.

Same-scenario records only; unknown-label seconds supply history, and phase boundaries never reset it. No observed value is inferred for missing seconds. Zero seen flags do not establish sensor uptime or benign behavior. All twelve columns are fixed even if a training fold has a constant column. Zero is deterministic missingness handling, with explicit seen indicators, not learned imputation.

## Frozen comparison and capacity arithmetic

8,020 unchanged one-second targets, ten unchanged classes, eight leave-one-scenario-out folds, seeds 0/1/2. Train-only detector vocabulary (max 128, minimum two training target documents, six missing/unknown slots); current/history union supplies document frequency. Refit log1p/StandardScaler and balanced n/(K*n_class) sample weights on training targets only. Exactly 150 partial-fit epochs, Adam, ReLU, alpha=.001, learning rate=.001, batch 256; historical settings otherwise unchanged.

- A `baseline`: original 21 counts and detector counts, separately current/history; hidden layers (64,32).
- B `targeted`: A plus these 12 columns; hidden layers (64,32).
- C `targeted_capacity`: same enriched input; h1=max(1,floor(64*(D+33)/(D+12+33)+0.5)), h2=32, where D is that fold's baseline input width. Nearest integer, ties upward. Parameter count is (input_width+33)*h1+32+33*K. No score enters this rule.

For D=146/148 and K=10 the rule gives h1=60. A has 11,818/11,946 parameters, B 12,586/12,714, C 11,822/11,942 (C differs from A by +4/-4). Changing width changes architecture and initialization, so this is capacity sensitivity, not perfect isolation. No zero-padding claim.

All 72 fits are run afresh to obtain final unweighted training macro F1/accuracy and training predictions. Require every baseline held-out prediction and 150-point training loss curve to reproduce the historical run exactly. Save per-phase and per-scenario metrics, paired errors, and exact conflicts. Compute pooled F1 separately by seed, then mean and sample SD (ddof=1); scenario F1 uses classes with positive true support. No seed selection.

Examples are fixed before scoring: seed 0, first scenario/second per candidate × difficult phase × correction/new-error, plus first such example with any added feature nonzero if available. Retain stratum sizes and all supporting raw observations. Examples demonstrate prediction changes, not causal feature attribution.

## Exclusions and future validation

No new scan mechanism is claimed from ordinary DNS/TLS alerts. No failure-to-success pattern, generic count collection, rates restating baseline counts, literal entity category, absolute time, phase boundary or label-derived predictor. No ground-truth host lookup in extraction. Untouched scenarios with comparable collection and independently checked command/process/network evidence are required before claims of transfer or deployment suitability.
