"""Signature rule parsing and matching.

Rule format (YAML list):
- id: 1001
  name: SSH brute force probe
  proto: TCP
  src: any
  sport: any
  dst: any
  dport: 22
  flags: S
  technique: T1110
  severity: medium
"""
from __future__ import annotations
import yaml
from dataclasses import dataclass
from typing import List, Optional, Iterable


@dataclass
class Rule:
    id: int
    name: str
    proto: str = "any"
    src: str = "any"
    sport: str = "any"
    dst: str = "any"
    dport: str = "any"
    flags: str = ""
    technique: str = ""
    severity: str = "low"

    def matches(self, flow: dict) -> bool:
        if self.proto != "any" and flow.get("proto") != self.proto:
            return False
        if self.src != "any" and flow.get("src") != self.src:
            return False
        if self.dst != "any" and flow.get("dst") != self.dst:
            return False
        if self.sport != "any" and str(flow.get("sport")) != str(self.sport):
            return False
        if self.dport != "any" and str(flow.get("dport")) != str(self.dport):
            return False
        if self.flags and self.flags not in (flow.get("flags") or ""):
            return False
        return True


def load_rules(path: str) -> List[Rule]:
    with open(path) as fh:
        data = yaml.safe_load(fh) or []
    return [Rule(**r) for r in data]


def match_all(rules: Iterable[Rule], flow: dict) -> List[Rule]:
    return [r for r in rules if r.matches(flow)]
