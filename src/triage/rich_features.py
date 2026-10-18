"""Bounded, training-only categorical detector counts for the current second.

The extractor is deliberately structured: free text, component numbers, entity
values, alert IDs and timestamps cannot enter a feature name or value.
"""
from collections import Counter
import re

import numpy as np

SOURCES = ("wazuh", "aminer", "other")
MISSING = tuple(f"{s}:MISSING" for s in SOURCES)
UNKNOWN = tuple(f"{s}:UNKNOWN" for s in SOURCES)


class DetectorVocabulary:
    """Document frequency means labeled training windows, not alert volume."""
    def __init__(self, max_features=128, min_windows=2):
        if max_features < 1 or min_windows < 1:
            raise ValueError("Vocabulary bounds must be positive")
        self.max_features, self.min_windows = max_features, min_windows

    def fit(self, rows):
        frequency = Counter()
        for row in rows:
            if any(type(v) is not int or v <= 0 for v in row.values()):
                raise ValueError("Detector counts must be positive integers")
            frequency.update(k for k in row if k not in MISSING)
        ordered = sorted((k for k, n in frequency.items() if n >= self.min_windows),
                         key=lambda k: (-frequency[k], k))[:self.max_features]
        self.known = set(frequency)
        self.document_frequency = dict(sorted(frequency.items()))
        self.names = list(MISSING + UNKNOWN) + sorted(ordered)
        self.index = {name: i for i, name in enumerate(self.names)}
        return self

    def transform(self, rows):
        x = np.zeros((len(rows), len(self.names)), dtype=np.float64)
        counts = Counter()
        for i, row in enumerate(rows):
            unseen = dropped = False
            for key, n in row.items():
                if type(n) is not int or n <= 0:
                    raise ValueError("Detector counts must be positive integers")
                source = key.split(":", 1)[0]
                if source not in SOURCES:
                    raise ValueError("Unqualified detector feature")
                counts["alerts"] += n
                if key in MISSING:
                    counts["missing_alerts"] += n
                if key not in self.index:
                    x[i, self.index[f"{source}:UNKNOWN"]] += n
                    counts["out_of_vocabulary_alerts"] += n
                    dropped = True
                    if key not in self.known:
                        counts["unseen_alerts"] += n
                        unseen = True
                    else:
                        counts["training_seen_but_filtered_alerts"] += n
                else:
                    x[i, self.index[key]] += n
            counts["windows_with_unseen"] += unseen
            counts["windows_with_out_of_vocabulary"] += dropped
        for k in ("alerts", "missing_alerts", "out_of_vocabulary_alerts", "unseen_alerts",
                  "training_seen_but_filtered_alerts", "windows_with_unseen", "windows_with_out_of_vocabulary"):
            counts[k] += 0
        return x, dict(counts)


def numeric_id(value):
    """Detector identifiers only: never accept arbitrary strings/entity values."""
    text = str(value) if value is not None else ""
    return text if re.fullmatch(r"[0-9]{1,10}", text) else None


def detector_token(source, fields):
    """One categorical detector identity per retained alert; no vocabulary here.

    Wazuh qualifies its rule ID with wrapped Suricata gid/sid/revision when
    present. AMiner uses its detector class, never configuration-local component
    IDs or message/log values. Missing fields have explicit tokens/components.
    """
    if source == "wazuh":
        rule = numeric_id(fields["wazuh_rule"].get("id"))
        wrapped = fields["suricata"]
        signature = numeric_id(wrapped.get("signature_id"))
        if signature:
            return f"wazuh:rule={rule or 'MISSING'}|suricata={numeric_id(wrapped.get('gid')) or 'MISSING'}:{signature}:{numeric_id(wrapped.get('rev')) or 'MISSING'}"
        return f"wazuh:rule={rule}" if rule else "wazuh:MISSING"
    if source == "aminer":
        detector = fields["aminer"].get("AnalysisComponentType")
        if isinstance(detector, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,78}Detector", detector):
            return "aminer:type=" + detector
        return "aminer:MISSING"
    return "other:MISSING"


def window_tokens(observation):
    result = Counter()
    for item in observation["detectors"]:
        result[detector_token(item["source"], item["fields"])] += item["count"]
    return dict(result)
