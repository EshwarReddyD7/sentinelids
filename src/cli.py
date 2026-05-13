"""CLI: replay CSV flows through the engine."""
from __future__ import annotations
import csv, sys, json
from .engine import Engine


def replay(rules_path: str, csv_path: str) -> int:
    eng = Engine.from_files(rules_path)
    alerts = 0
    with open(csv_path) as fh:
        for row in csv.DictReader(fh):
            for k in ("sport", "dport", "bytes", "packets"):
                if k in row:
                    try: row[k] = int(row[k])
                    except ValueError: row[k] = 0
            for alert in eng.process_flow(row):
                alerts += 1
                print(json.dumps(alert))
    return alerts


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "replay" and len(sys.argv) >= 3:
        n = replay("rules/default.yaml", sys.argv[2])
        print(f"# {n} alerts", file=sys.stderr)
    else:
        print("usage: python -m src.cli replay <flows.csv>")
