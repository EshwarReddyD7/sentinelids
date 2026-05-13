# SentinelIDS

Hybrid signature + ML intrusion detection system. Combines Snort-style rule matching with an `IsolationForest` anomaly detector over NetFlow-like features. Replay pcaps or feed live flows to see alerts with MITRE ATT&CK tags.

![status](https://img.shields.io/badge/status-active-success) ![python](https://img.shields.io/badge/python-3.11-blue) ![license](https://img.shields.io/badge/license-MIT-blue)

## Features
- YAML signature rules with `alert proto src_ip src_port -> dst_ip dst_port`
- Anomaly model (IsolationForest) over packet rate, byte volume, port entropy
- MITRE ATT&CK technique tags per alert
- FastAPI alert stream + CLI replay

## Architecture
```mermaid
flowchart LR
  pcap[(pcap / live flows)] --> eng[Detection Engine]
  rules[(YAML rules)] --> eng
  model[(IsolationForest)] --> eng
  eng --> alerts[Alert Bus]
  alerts --> api[FastAPI /alerts]
  alerts --> store[(SQLite)]
```

## Quick start
```bash
docker compose up --build
# replay a sample attack
docker exec sentinelids-api python -m src.cli replay tests/fixtures/scan.csv
```

## Usage
```python
from src.engine import Engine
e = Engine.from_files("rules/default.yaml")
for alert in e.process_flow({"src":"10.0.0.1","dst":"10.0.0.2","sport":12345,"dport":22,"proto":"TCP","bytes":40,"packets":1,"flags":"S"}):
    print(alert)
```

## License
MIT
