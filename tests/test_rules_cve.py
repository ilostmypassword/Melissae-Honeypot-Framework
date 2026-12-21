from pathlib import Path

import yaml
from rule_engine import compile_query, _eval_query

RULES = Path(__file__).resolve().parent.parent / "rules"


def rule(rule_id):
    return compile_query(yaml.safe_load((RULES / f"{rule_id}.yml").read_text())["mql"])


def test_mls001_only_on_exploitation():
    mls001, mls013 = rule("MLS001"), rule("MLS013")
    failed_new = {"protocol": "telnet", "action": "Login failed", "user": "root"}
    failed_legacy = dict(failed_new, cve="CVE-2026-24061")
    bypass = {"protocol": "telnet", "action": "Root login successful", "user": "root", "cve": "CVE-2026-24061"}
    command = {"protocol": "telnet", "action": "id", "kind": "command", "cve": "CVE-2026-24061"}
    assert not _eval_query(mls001, failed_new)
    assert not _eval_query(mls001, failed_legacy)
    assert _eval_query(mls001, bypass)
    assert _eval_query(mls001, command)
    assert _eval_query(mls013, failed_new) and _eval_query(mls013, failed_legacy)
