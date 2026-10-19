"""Fractional, class-only negative control for the frozen semantic encoder."""
from collections import Counter

import numpy as np

from triage.aminer_context import CLASSES, ContextVocabulary, ALLOWED

CLASS_ORDER = (*CLASSES, "MISSING")


def class_totals(rich_detector_counts):
    """Read only previously extracted detector identities, never descriptions."""
    result = Counter()
    for token, count in rich_detector_counts.items():
        if not token.startswith("aminer:"):
            continue
        detector = "MISSING" if token == "aminer:MISSING" else token.removeprefix("aminer:type=")
        if detector not in CLASS_ORDER or type(count) is not int or count <= 0:
            raise ValueError("Unrepresented AMiner class or invalid count")
        result[detector] += count
    return dict(sorted(result.items()))


class ClassOnlyAllocation:
    """Fit on training context counts; transform accepts class totals ONLY.

    Proportions are alert-weighted, not window-frequency-weighted. Categories
    absent from the saved encoder go to its UNSEEN column before aggregation.
    A class with no training alerts allocates everything to UNSEEN, regardless
    of the test window's real context. Allocations are fractional control values,
    not reconstructed evidence counts.
    """
    def fit(self, training_context_rows, semantic_names):
        names = tuple(semantic_names)
        if len(set(names)) != len(names) or "UNSEEN" not in names or not set(names) <= ALLOWED:
            raise ValueError("Invalid semantic column inventory")
        self.names = names
        self.class_order = CLASS_ORDER
        index = {name: i for i, name in enumerate(names)}
        mass = np.zeros((len(CLASS_ORDER), len(names)), dtype=np.int64)
        for row in training_context_rows:
            ContextVocabulary.check(row)
            for token, count in sorted(row.items()):
                detector = token.split("|", 1)[0]
                mass[CLASS_ORDER.index(detector), index.get(token, index["UNSEEN"])] += count
        self.training_mass = mass
        self.training_totals = mass.sum(axis=1)
        weights = np.zeros(mass.shape, dtype=np.float64)
        for i, count in enumerate(self.training_totals):
            if count:
                weights[i] = mass[i] / count
            else:
                weights[i, index["UNSEEN"]] = 1.0
        np.testing.assert_allclose(weights.sum(axis=1), 1, rtol=1e-12, atol=1e-12)
        self.proportions = weights
        for a in (self.proportions, self.training_mass, self.training_totals):
            a.setflags(write=False)
        return self

    def transform(self, current_class_totals):
        """No context, scenario, timestamp or label argument is accepted."""
        totals = np.zeros((len(current_class_totals), len(CLASS_ORDER)), dtype=np.float64)
        for i, row in enumerate(current_class_totals):
            for detector, count in row.items():
                if detector not in CLASS_ORDER or type(count) is not int or count < 0:
                    raise ValueError("Transform accepts nonnegative integer class totals only")
                totals[i, CLASS_ORDER.index(detector)] = count
        output = totals @ self.proportions
        np.testing.assert_allclose(output.sum(axis=1), totals.sum(axis=1), rtol=1e-12, atol=1e-9)
        return output

    def audit(self):
        return {"names": list(self.names), "class_order": list(self.class_order),
            "training_alerts_by_class": dict(zip(CLASS_ORDER, self.training_totals.tolist(), strict=True)),
            "training_mass": {c: {self.names[j]: int(n) for j, n in enumerate(self.training_mass[i]) if n}
                              for i, c in enumerate(CLASS_ORDER)},
            "proportions": {c: {self.names[j]: float(n) for j, n in enumerate(self.proportions[i]) if n}
                            for i, c in enumerate(CLASS_ORDER)},
            "absent_training_classes": [c for i, c in enumerate(CLASS_ORDER) if not self.training_totals[i]],
            "fallback": "All mass to saved UNSEEN column for absent training classes"}
