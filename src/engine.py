"""Detection engine — combines signature + anomaly outputs into alerts."""
from __future__ import annotations
import time
from typing import Iterator, List

from .rules import Rule, load_rules, match_all
from .anomaly import AnomalyModel


class Engine:
    def __init__(self, rules: List[Rule], model: AnomalyModel | None = None):
        self.rules = rules
        self.model = model or AnomalyModel()

    @classmethod
    def from_files(cls, rules_path: str, baseline: list[dict] | None = None) -> "Engine":
        rules = load_rules(rules_path)
        model = AnomalyModel().fit(baseline or [])
        return cls(rules, model)

    def process_flow(self, flow: dict) -> Iterator[dict]:
        ts = time.time()
        # Signature alerts
        for r in match_all(self.rules, flow):
            yield {
                "ts": ts, "type": "signature", "rule_id": r.id, "name": r.name,
                "technique": r.technique, "severity": r.severity, "flow": flow,
            }
        # Anomaly alert
        if self.model.is_anomalous(flow):
            yield {
                "ts": ts, "type": "anomaly", "score": self.model.score(flow),
                "severity": "medium", "flow": flow,
            }
