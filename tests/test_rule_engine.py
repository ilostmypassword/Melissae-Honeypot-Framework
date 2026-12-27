import json
from datetime import timedelta

import pytest

import rule_engine


def iso(dt):
    return rule_engine._format_utc_iso(dt)


def rule(tmp_path, name, **fields):
    lines = {"id": name, "name": name, "severity": "high", "schedule": "'*/1 * * * *'", "lookback": "5m",
             "mql": "'protocol:ssh'", "threshold": 1, "score": 50, **fields}
    (tmp_path / f"{name}.yml").write_text("".join(f"{k}: {v}\n" for k, v in lines.items()))


def event(index, at, **fields):
    return {"_id": f"{index:064x}", "ip": "203.0.113.1", "protocol": "http", "action": "GET",
            "timestamp": iso(at), "ingested_at": iso(at), **fields}


def run(tmp_path, now):
    return rule_engine.run_due_rules(now, rules_dir=str(tmp_path), db_name="melissae_tests")


def test_a_flood_does_not_hide_the_other_events(db, now, tmp_path, monkeypatch):
    monkeypatch.setattr(rule_engine, "MAX_LOGS_PER_RUN", 20)
    rule(tmp_path, "LOGIN", mql="'protocol:ssh AND action:\"Login successful\"'")
    rule(tmp_path, "BURST", mql="'protocol:http'", threshold=15)
    db["logs"].insert_one(event(0, now - timedelta(minutes=3), ip="198.51.100.7", protocol="ssh",
                                action="Login successful"))
    db["logs"].insert_many([event(n, now - timedelta(seconds=n)) for n in range(1, 60)])
    run(tmp_path, now)
    assert db["alerts"].count_documents({"rule_id": "LOGIN", "ip": "198.51.100.7"}) == 1
    assert db["alerts"].count_documents({"rule_id": "BURST"}) == 20


@pytest.mark.parametrize("lookback", ["99999999999d", "9999999999999999999s", "900000d"])
def test_an_absurd_lookback_does_not_stop_the_other_rules(db, now, tmp_path, lookback):
    rule(tmp_path, "HUGE", lookback=lookback)
    rule(tmp_path, "GOOD")
    db["logs"].insert_one(event(1, now - timedelta(minutes=1), protocol="ssh"))
    assert run(tmp_path, now)["executed"] == 2
    assert db["alerts"].count_documents({"rule_id": "GOOD"}) == 1


@pytest.mark.parametrize("enabled, expected", [
    ("true", True), ("'true'", True), ("'on'", True), ("1", True),
    ("false", False), ("'false'", False), ("'no'", False), ("'off'", False), ("0", False), ("'0'", False), ("", False),
])
def test_enabled_accepts_quoted_values(client, tmp_path, monkeypatch, enabled, expected):
    import api
    monkeypatch.setattr(api, "RULES_DIR", str(tmp_path))
    rule(tmp_path, "R1", enabled=enabled)
    assert rule_engine.load_rules(str(tmp_path))[0]["enabled"] is expected
    assert client.get("/api/rules").get_json()[0]["enabled"] is expected


@pytest.mark.parametrize("category, expected", [
    ("[http, mcp]", ["http", "mcp"]), ("ssh", ["ssh"]), ("[SSH, ssh, ' Ssh ']", ["ssh"]), ("[]", []), ("", []),
    ("[" + "a" * 100 + "]", ["a" * 32]), (json.dumps([f"d{n}" for n in range(100)]), [f"d{n}" for n in range(32)]),
])
def test_category(client, tmp_path, monkeypatch, category, expected):
    import api
    monkeypatch.setattr(api, "RULES_DIR", str(tmp_path))
    rule(tmp_path, "R1", category=category)
    rule(tmp_path, "R2")
    first, second = client.get("/api/rules").get_json()
    assert first["category"] == expected and first["error"] is None
    assert second["category"] == []


BAD_RULES = {
    "tags": "id: BAD\nmql: protocol:ssh\ntags: 5\n",
    "tags-text": "id: BAD\nmql: protocol:ssh\ntags: text\nmitre: {a: b}\n",
    "score": "id: BAD\nmql: protocol:ssh\nscore: .inf\nthreshold: .nan\n",
    "encoding": b"id: BAD\nmql: protocol:ssh\nname: \xe9\xff\n",
    "yaml": "id: [BAD\n",
    "nested": "[" * 5000,
    "list": "- id: BAD\n",
    "id": "id: 'BAD ID'\nmql: protocol:ssh\n",
    "no-id": "mql: protocol:ssh\n",
    "no-mql": "id: BAD\n",
    "mql": "id: BAD\nmql: '" + "(" * 60 + "a'\n",
    "schedule": "id: BAD\nmql: protocol:ssh\nschedule: never\n",
    "duplicate": "id: GOOD\nmql: protocol:ftp\n",
    "category": "id: BAD\nmql: protocol:ssh\ncategory: {a: b}\n",
    "category-mixed": "id: BAD\nmql: protocol:ssh\ncategory: [5, null, [ssh], {a: b}, ' ', '<b>x</b>']\n",
    "objects": "id: BAD\nmql: protocol:ssh\nname: {a: b}\ndescription: [1, 2]\nseverity: [high]\n",
}


@pytest.mark.parametrize("query", [
    "(", "NOT", "protocol:ssh AND", "protocol:ssh OR (", "(protocol:ssh", "protocol:ssh)", "a ) ( b", "() OR a", "a AND OR b",
])
def test_an_incomplete_query_is_not_a_rule(db, now, tmp_path, query):
    rule(tmp_path, "BAD", mql=json.dumps(query))
    db["logs"].insert_one(event(1, now - timedelta(minutes=1), protocol="ssh"))
    run(tmp_path, now)
    assert db["alerts"].count_documents({}) == 0
    assert rule_engine.read_rules(str(tmp_path))[0]["error"].startswith("incomplete mql")


@pytest.mark.parametrize("query", ['NOT (a OR b)', 'path:"/a(b" AND !c', "a b", "((a))"])
def test_a_complete_query_is_a_rule(tmp_path, query):
    rule(tmp_path, "GOOD", mql=json.dumps(query))
    assert rule_engine.read_rules(str(tmp_path))[0]["error"] is None


@pytest.mark.parametrize("content, error", [
    (b"id: X\n\tmql: a\n", "found character '\\t' that cannot start any token, line 2"),
    (b"id: X\nmql: *nope\n", "found undefined alias 'nope', line 2"),
    (b"id: \xff\n", "it is not UTF-8 text"), (b"id: \x07\n", "it is not UTF-8 text"),
    (b"id: 2026-13-45\n", "invalid content"), (b"[" * 5000, "invalid content"),
])
def test_an_unreadable_file_says_why(tmp_path, content, error):
    (tmp_path / "bad.yml").write_bytes(content)
    assert rule_engine.read_rules(str(tmp_path))[0]["error"] == f"unreadable file: {error}"


def test_the_log_of_a_flood_names_the_rule_and_not_its_query(db, now, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rule_engine, "MAX_LOGS_PER_RUN", 2)
    rule(tmp_path, "FLOOD", mql="'password:Hunter2'")
    db["logs"].insert_many([event(i, now - timedelta(minutes=1), password="Hunter2") for i in range(5)])
    run(tmp_path, now)
    output = capsys.readouterr().out
    assert "for FLOOD: only the newest" in output and "Hunter2" not in output


@pytest.mark.parametrize("bad", BAD_RULES)
def test_a_broken_rule_does_not_stop_the_others(client, db, now, tmp_path, monkeypatch, bad):
    import api
    monkeypatch.setattr(api, "RULES_DIR", str(tmp_path))
    rule(tmp_path, "GOOD")
    content = BAD_RULES[bad]
    (tmp_path / "bad.yml").write_bytes(content if isinstance(content, bytes) else content.encode())
    db["logs"].insert_one(event(1, now - timedelta(minutes=1), protocol="ssh"))
    run(tmp_path, now)
    assert db["alerts"].count_documents({"rule_id": "GOOD"}) == 1

    active = [r["id"] for r in rule_engine.load_rules(str(tmp_path))]
    shown = client.get("/api/rules").get_json()
    assert len(shown) == 2
    assert [r["id"] for r in shown if not r["error"]] == active
    for row in shown:
        assert all(isinstance(row[k], str) for k in ("id", "name", "description", "severity", "mql", "source_file"))
        assert row["category"] in ([], ["5", "<b>x</b>"])
        assert row["tags"] in ([], ["5"], ["text"]) and row["mitre"] == []
        assert str(tmp_path) not in json.dumps(row)
