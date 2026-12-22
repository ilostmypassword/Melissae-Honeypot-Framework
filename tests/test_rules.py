import re
import uuid
from datetime import timedelta

import pytest
import yaml

import rule_engine
from conftest import REPO
from mql import _KNOWN_FIELDS, _tokenize, to_mongo

RULES_DIR = REPO / "rules"
FILES = sorted(p for p in RULES_DIR.iterdir() if p.suffix in (".yml", ".yaml"))
RULES = {rule["id"]: rule for rule in rule_engine.load_rules(str(RULES_DIR))}
EVENTS = yaml.safe_load((REPO / "tests" / "rule_events.yml").read_text(encoding="utf-8"))


def cases(kind):
    return [pytest.param(rule_id, event, id=f"{rule_id}-{index}")
            for rule_id, events in sorted(EVENTS.items())
            for index, event in enumerate(events.get(kind) or [])]


def alerts(db, now, rule_id, event, count):
    step = rule_engine.parse_lookback(RULES[rule_id]["lookback"]) / (2 * count)
    db["logs"].insert_many([{
        "ip": "203.0.113.10",
        "sensor_id": "sensor-1",
        **event,
        "_id": uuid.uuid4().hex,
        "timestamp": rule_engine._format_utc_iso(now - step * index),
    } for index in range(count)])
    emitted, _ = rule_engine.execute_rule(RULES[rule_id], db, now)
    return emitted


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_rule_file(path):
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert raw["id"] == path.stem
    assert raw["id"] in RULES, "the rule engine skips this file"
    rule = RULES[raw["id"]]
    assert rule["source_file"] == path.name
    for field in ("name", "severity", "enabled", "threshold", "score"):
        assert raw[field] == rule[field], f"the rule engine does not accept this {field}"
    assert raw["description"].strip()
    assert rule_engine._LOOKBACK_RE.match(raw["lookback"])
    assert rule_engine.parse_lookback(raw["lookback"]) > timedelta(0)
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in raw["mitre"])


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_rule_query(rule_id):
    query = RULES[rule_id]["mql"]
    assert query.count('"') % 2 == 0, "unclosed quote"
    tokens = _tokenize(query)
    depth = 0
    for token in tokens:
        depth += {"(": 1, ")": -1}.get(token, 0)
        assert depth >= 0, "unexpected closing parenthesis"
        field = re.match(r"([A-Za-z_][\w-]*):", token)
        assert not field or field.group(1).lower() in _KNOWN_FIELDS, f"unknown field in {token}"
    assert depth == 0, "missing closing parenthesis"


def test_rule_ids_are_unique():
    ids = [yaml.safe_load(p.read_text(encoding="utf-8"))["id"] for p in FILES]
    assert len(ids) == len(set(ids))


def test_every_rule_has_events():
    assert set(EVENTS) == set(RULES), "tests/rule_events.yml must list every rule, and only existing rules"
    for rule_id, events in EVENTS.items():
        assert events.get("match") and events.get("ignore"), f"{rule_id} needs match and ignore events"


@pytest.mark.parametrize("rule_id, event", cases("match"))
def test_rule_triggers(db, now, rule_id, event):
    threshold = RULES[rule_id]["threshold"]
    assert alerts(db, now, rule_id, event, threshold) == threshold
    assert db["logs"].count_documents(to_mongo(RULES[rule_id]["mql"])) == threshold


@pytest.mark.parametrize("rule_id, event", cases("ignore"))
def test_rule_does_not_trigger(db, now, rule_id, event):
    assert alerts(db, now, rule_id, event, RULES[rule_id]["threshold"]) == 0
    assert db["logs"].count_documents(to_mongo(RULES[rule_id]["mql"])) == 0


@pytest.mark.parametrize("rule_id", sorted(r for r in RULES if RULES[r]["threshold"] > 1))
def test_rule_waits_for_its_threshold(db, now, rule_id):
    event = EVENTS[rule_id]["match"][0]
    assert alerts(db, now, rule_id, event, RULES[rule_id]["threshold"] - 1) == 0
