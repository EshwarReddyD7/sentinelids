"""IsolationForest-based anomaly detector over simple flow features."""
from __future__ import annotations
import numpy as np
from sklearn.ensemble import IsolationForest


FEATURES = ["bytes", "packets", "dport", "sport"]


def _vec(flow: dict) -> list[float]:
    return [float(flow.get(f, 0) or 0) for f in FEATURES]


class AnomalyModel:
    def __init__(self, contamination: float = 0.05, random_state: int = 42):
        self.model = IsolationForest(contamination=contamination, random_state=random_state)
        self.fitted = False

    def fit(self, flows: list[dict]) -> "AnomalyModel":
        X = np.array([_vec(f) for f in flows]) if flows else np.zeros((0, len(FEATURES)))
        if len(X) > 0:
            self.model.fit(X)
            self.fitted = True
        return self

    def score(self, flow: dict) -> float:
        if not self.fitted:
            return 0.0
        return float(self.model.decision_function([_vec(flow)])[0])

    def is_anomalous(self, flow: dict) -> bool:
        if not self.fitted:
            return False
        return bool(self.model.predict([_vec(flow)])[0] == -1)
