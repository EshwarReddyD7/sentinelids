from src.rules import Rule, match_all, load_rules


def test_ssh_probe_matches():
    rule = Rule(id=1, name="ssh", proto="TCP", dport=22, flags="S")
    assert rule.matches({"proto":"TCP","src":"10.0.0.1","dst":"10.0.0.2","sport":12345,"dport":22,"flags":"S"})


def test_dport_mismatch_no_match():
    rule = Rule(id=1, name="ssh", proto="TCP", dport=22)
    assert not rule.matches({"proto":"TCP","sport":1,"dport":80})


def test_load_default_rules():
    rules = load_rules("rules/default.yaml")
    assert any(r.dport == 22 for r in rules)


def test_match_all_returns_multiple():
    rules = [Rule(id=1, name="a", proto="TCP", dport=22), Rule(id=2, name="b", proto="TCP", flags="S")]
    matches = match_all(rules, {"proto":"TCP","sport":1,"dport":22,"flags":"S"})
    assert len(matches) == 2
