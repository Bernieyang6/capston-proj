"""Conservative, finite semantic mapping; never tokenize names or log values."""
from collections import Counter

import numpy as np

# These exact configuration descriptions were reviewed before scoring. The
# description and persistence basename are inspection inputs, never categories.
RULES = []


def _rule(detector, description, persistence, context):
    RULES.append(dict(detector=detector, description="AMiner: " + description,
                      persistence=persistence, context=context))


for field in ("request", "referer", "user agent"):
    _rule("EntropyDetector", f"High entropy in Apache Access {field}.",
          "entropy_" + ("agent" if field == "user agent" else field), "web")
for field in ("request", "referer"):
    _rule("CharsetDetector", f"New characters in Apache Access {field}.", "charset_" + field, "web")
for field in ("status code", "request method"):
    _rule("NewMatchPathValueDetector", f"New {field} in Apache Access log.",
          "nmpvd_" + field.replace(" ", "_"), "web")
_rule("EventCountClusterDetector", "Unusual occurrence frequencies of Apache Access request methods.", "eccd_request_method", "web")
_rule("EventFrequencyDetector", "Unusual occurrence frequencies of Apache Access logs.", "efd_access", "web")
_rule("EntropyDetector", "High entropy in DNS domain.", "entropy_dns_domain", "dns")
_rule("CharsetDetector", "New characters in DNS domain.", "charset_dns_domain", "dns")
_rule("NewMatchPathValueDetector", "New ip address in DNS logs.", "nmpvd_dns_ip", "dns")
_rule("NewMatchPathValueComboDetector", "New query record in DNS logs.", "nmpvcd_dns_record", "dns")
for field, persistence in (("log events", "eccd_dns"), ("query IPs", "eccd_query_ip"), ("query records", "eccd_dns_record")):
    _rule("EventCountClusterDetector", f"Unusual occurrence frequencies of DNS {field}.", persistence, "dns")
_rule("EventFrequencyDetector", "Unusual occurrence frequencies of query records in DNS logs.", "efd_dns_record", "dns")
for field in ("syscall", "service_start", "service_stop", "login", "cred_refr", "user_start", "user_acct",
              "user_auth", "user_login", "cred_disp", "user_end", "user_cmd", "cred_acq", "apparmor"):
    _rule("NewMatchPathValueComboDetector", f"New {field} parameter combination in Audit logs.",
          "nmpvcd_" + ("avc" if field == "apparmor" else field), "audit")
_rule("ValueRangeDetector", "CPU value out of expected range in monitoring logs.", "range_cpu", "system_cpu")
_rule("MatchValueAverageChangeDetector", "CPU value deviates from average in monitoring logs.", "Default", "system_cpu")

CLASSES = tuple(sorted({r["detector"] for r in RULES} | {"NewMatchPathDetector"}))
CONTEXTS = ("audit", "dns", "system_cpu", "web")
UNRESOLVED = ("missing", "unknown", "ambiguous")
BY_NAME = {r["description"]: r for r in RULES}
# "Default" has no independent semantic meaning; never infer CPU from it.
BY_PERSISTENCE = {r["persistence"]: r for r in RULES if r["persistence"] != "Default"}


def semantic_context(fields):
    """Require a vetted description/type; conflicting corroboration is ambiguous.

    Arbitrary/unrecognized names or basenames are unknown, not substring matches.
    Missing persistence is allowed when description/type are vetted. An unknown
    nonempty persistence value is unresolved, not silently trusted. Generic
    NewMatchPathDetector observations remain unknown even if raw logs look clear.
    """
    a = fields.get("aminer") or {}
    name, persistence = a.get("AnalysisComponentName"), a.get("PersistenceFileName")
    detector = a.get("AnalysisComponentType")
    if not name:
        return "missing"
    if not isinstance(name, str) or not isinstance(detector, str):
        return "unknown"
    rule = BY_NAME.get(name)
    if rule is None:
        return "unknown"
    if detector != rule["detector"]:
        return "ambiguous"
    if persistence is None or persistence == "":
        return rule["context"]
    if not isinstance(persistence, str):
        return "unknown"
    other = BY_PERSISTENCE.get(persistence)
    if other and (other["context"] != rule["context"] or other["detector"] != detector):
        return "ambiguous"
    if persistence != rule["persistence"]:
        return "unknown"
    return rule["context"]


def context_token(fields):
    detector = (fields.get("aminer") or {}).get("AnalysisComponentType")
    if detector not in CLASSES:
        detector = "MISSING"
    return f"{detector}|{semantic_context(fields)}"


def context_counts(observation):
    """Input is one verified (scenario, second) observation, never history."""
    result = Counter()
    for item in observation["detectors"]:
        if item["source"] == "aminer":
            n = item["count"]
            if type(n) is not int or n <= 0:
                raise ValueError("AMiner counts must be positive integers")
            result[context_token(item["fields"])] += n
    return dict(sorted(result.items()))


FIXED = tuple(f"{c}|{s}" for c in (*CLASSES, "MISSING") for s in UNRESOLVED) + ("UNSEEN",)
ALLOWED = set(FIXED) | {f"{c}|{s}" for c in (*CLASSES, "MISSING") for s in CONTEXTS}


class ContextVocabulary:
    """Training-window frequency; fixed unresolved class/context bins plus OOV."""
    def __init__(self, max_features=64, min_windows=2):
        if max_features < 1 or min_windows < 1:
            raise ValueError("Positive vocabulary bounds required")
        self.max_features, self.min_windows = max_features, min_windows

    @staticmethod
    def check(row):
        if any(k not in ALLOWED or k == "UNSEEN" or type(n) is not int or n <= 0 for k, n in row.items()):
            raise ValueError("Invalid semantic category or count")

    def fit(self, rows):
        df = Counter()
        for row in rows:
            self.check(row)
            df.update(k for k in row if k not in FIXED)
        self.document_frequency = dict(sorted(df.items()))
        selected = sorted((k for k, n in df.items() if n >= self.min_windows), key=lambda k: (-df[k], k))[:self.max_features]
        self.names = list(FIXED) + sorted(selected)
        return self

    def transform(self, rows):
        index = {k: j for j, k in enumerate(self.names)}
        x = np.zeros((len(rows), len(index)), dtype=float)
        stats = Counter({k: 0 for k in ("alerts", "missing", "unknown", "ambiguous", "recognized",
            "unseen_alerts", "filtered_alerts", "oov_windows")})
        for i, row in enumerate(rows):
            self.check(row)
            oov = False
            for token, n in row.items():
                context = token.split("|")[1]
                stats["alerts"] += n
                stats[context if context in UNRESOLVED else "recognized"] += n
                if token not in index:
                    stats["filtered_alerts" if token in self.document_frequency else "unseen_alerts"] += n
                    oov = True
                x[i, index.get(token, index["UNSEEN"]) ] += n
            stats["oov_windows"] += oov
        return x, dict(stats)
