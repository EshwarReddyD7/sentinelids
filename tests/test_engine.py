from src.engine import Engine
from src.rules import Rule


def test_engine_yields_signature_alert():
    e = Engine(rules=[Rule(id=1, name="ssh", proto="TCP", dport=22, flags="S", technique="T1110", severity="medium")])
    alerts = list(e.process_flow({"proto":"TCP","src":"a","dst":"b","sport":1,"dport":22,"flags":"S"}))
    assert any(a["type"] == "signature" and a["rule_id"] == 1 for a in alerts)
