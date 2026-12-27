import re
import uuid
from datetime import timedelta

import pytest
import yaml

import log_parser
import rule_engine
import threatIntel
from conftest import REPO
from mql import _KNOWN_FIELDS, _eval, _tokenize, compile_query, to_mongo

RULES_DIR = REPO / "rules"
FILES = sorted(p for p in RULES_DIR.iterdir() if p.suffix in (".yml", ".yaml"))
RULES = {rule["id"]: rule for rule in rule_engine.load_rules(str(RULES_DIR))}
EVENTS = yaml.safe_load((REPO / "tests" / "rule_events.yml").read_text(encoding="utf-8"))


DECOYS = tuple(log_parser.MODULE_PARSERS)
CVE_DECOYS = {"cve-2026-24061": ("telnet", "CVE-2026-24061"), "cve-2021-41773": ("http", "CVE-2021-41773"),
              "cve-2025-55182": ("http", "CVE-2025-55182")}
CVE_NAMES = {"CVE-2021-42013": "cve-2021-41773", **{cve: decoy for decoy, (_, cve) in CVE_DECOYS.items()}}
MAX_QUERY = 1900  # the search accepts 2000 characters, and a link of the dashboard adds the address


# The events of rule_events.yml with the decoy that records them
def expand(event):
    if "decoys" not in event:
        return [(CVE_NAMES.get(event.get("cve"), event["protocol"]), event)]
    common = {key: value for key, value in event.items() if key != "decoys"}
    out = []
    for decoy in event["decoys"]:
        protocol, cve = CVE_DECOYS.get(decoy, (decoy, None))
        # The MCP decoy also gets ordinary web requests
        if decoy == "mcp" and event["action"] in ("GET", "POST"):
            protocol = "http"
        out.append((decoy, {"protocol": protocol, **({"cve": cve} if cve and event.get("kind") == "command" else {}),
                            **common}))
    return out


def cases(kind):
    return [pytest.param(rule_id, event, id=f"{rule_id}-{index}-{decoy}")
            for rule_id, events in sorted(EVENTS.items())
            for index, raw in enumerate(events.get(kind) or [])
            for decoy, event in expand(raw)]


def matching(event):
    return {rule_id for rule_id, rule in RULES.items() if _eval(compile_query(rule["mql"]), event)}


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
    for field in ("name", "category", "severity", "enabled", "threshold", "score"):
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
    assert len(query) <= MAX_QUERY, "too long for the search"


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_rule_category(rule_id):
    category = RULES[rule_id]["category"]
    assert category == [decoy for decoy in DECOYS if decoy in category], f"known decoys, in this order: {DECOYS}"
    covered = {decoy for raw in EVENTS[rule_id]["match"] for decoy, _ in expand(raw)}
    assert covered == set(category), "the match events must cover exactly the decoys of the category"


# No rule may trigger on a decoy that its category leaves out
def test_categories_cover_every_event():
    for events in EVENTS.values():
        for raw in events["match"] + events["ignore"]:
            for decoy, event in expand(raw):
                for rule_id in matching(event):
                    assert decoy in RULES[rule_id]["category"], f"{rule_id} triggers on {decoy}: {event}"


@pytest.mark.parametrize("decoy", DECOYS)
def test_categories_cover_the_sample_logs(decoy):
    events = log_parser.parse_all_modules(str(REPO / "tests" / "samples"), {decoy: "enabled"}, {})
    assert events
    for event in events:
        for rule_id in matching(event):
            assert decoy in RULES[rule_id]["category"], f"{rule_id} triggers on {decoy}: {event}"
    assert any(decoy in rule["category"] for rule in RULES.values())


def test_the_two_shell_rules_look_for_the_same_commands():
    ssh, telnet = (RULES[rule_id]["mql"].partition("kind:command")[2] for rule_id in ("MLS009", "MLS015"))
    assert ssh == telnet


SCORES = {"low": (1, 10), "medium": (15, 35), "high": (35, 60), "critical": (70, 100)}


# The verdict of an address that raises this rule once, and nothing else
@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_rule_score_follows_its_severity(rule_id):
    rule = RULES[rule_id]
    lowest, highest = SCORES[rule["severity"]]
    assert lowest <= rule["score"] <= highest
    first = threatIntel._base_score({"rules": {rule_id: {**rule, "count": rule["threshold"]}}})
    if rule["severity"] == "low":
        assert first < threatIntel.VERDICT_SUSPICIOUS
    if rule["severity"] == "high":
        assert threatIntel.VERDICT_SUSPICIOUS <= first < threatIntel.VERDICT_MALICIOUS


@pytest.mark.parametrize("same", [("MLS002", "MLS008", "MLS013", "MLS033"), ("MLS004", "MLS010", "MLS011", "MLS034"),
                                  ("MLS009", "MLS015"), ("MLS016", "MLS024"), ("MLS018", "MLS025")])
def test_the_same_act_has_the_same_score(same):
    assert len({(RULES[rule_id]["severity"], RULES[rule_id]["score"]) for rule_id in same}) == 1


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


# What the API keeps of the event is what the rules read
@pytest.mark.parametrize("rule_id, event", cases("match"))
def test_rule_triggers_after_ingestion(client, db, now, rule_id, event):
    db["sensors"].insert_one({"sensor_id": "sensor-1"})
    log = {"ip": "203.0.113.10", **event, "timestamp": rule_engine._format_utc_iso(now)}
    response = client.post("/api/ingest", json={"sensor_id": "sensor-1", "batch": [log]},
                           headers={"X-SSL-Client-CN": "sensor-1"})
    assert response.get_json()["ingested"] == 1
    assert rule_id in matching(db["logs"].find_one())


@pytest.mark.parametrize("rule_id, event", cases("ignore"))
def test_rule_does_not_trigger(db, now, rule_id, event):
    assert alerts(db, now, rule_id, event, RULES[rule_id]["threshold"]) == 0
    assert db["logs"].count_documents(to_mongo(RULES[rule_id]["mql"])) == 0


@pytest.mark.parametrize("rule_id", sorted(r for r in RULES if RULES[r]["threshold"] > 1))
def test_rule_waits_for_its_threshold(db, now, rule_id):
    event = EVENTS[rule_id]["match"][0]
    assert alerts(db, now, rule_id, event, RULES[rule_id]["threshold"] - 1) == 0
