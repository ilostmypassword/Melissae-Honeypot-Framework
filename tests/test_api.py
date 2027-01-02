import base64
import io
import json
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from pymongo import MongoClient

import api
import rule_engine

CSRF = {"X-Melissae-Request": "1"}
SENSOR = "sensor-1"
CERT = {"X-SSL-Client-CN": SENSOR}
ALERT_ID = "a" * 64


def iso(dt):
    return rule_engine._format_utc_iso(dt)


@pytest.fixture
def logs(db, now):
    db["logs"].insert_many([{
        "_id": f"{index:064x}", "hash": "h", "ip": f"203.0.113.{index}", "action": f"event-{index}",
        "protocol": "ssh" if index % 2 else "http",
        "sensor_id": SENSOR if index < 6 else "sensor-2",
        "timestamp": iso(now - timedelta(days=index)),
    } for index in range(10)])


@pytest.fixture
def alerts(db, now):
    severities = ["critical", "high", "medium", "low"]
    db["alerts"].insert_many([{
        "_id": f"{index:064x}", "ip": f"203.0.113.{index % 2}", "rule_id": f"MLS00{index % 4}",
        "rule_name": "Rule", "severity": severities[index % 4], "status": "new" if index < 6 else "resolved",
        "sensor_id": SENSOR, "created_at": iso(now - timedelta(hours=index * 10)),
    } for index in range(8)])


def actions(response):
    assert response.status_code == 200
    body = response.get_json()
    return [row["action"] for row in (body["results"] if isinstance(body, dict) else body)]


def ids(response):
    assert response.status_code == 200
    return [int(row["_id"], 16) for row in response.get_json()]


def events(*indexes):
    return [f"event-{index}" for index in indexes]


@pytest.mark.parametrize("query, expected", [
    ("", range(10)),
    ("?limit=3", range(3)),
    ("?limit=3&skip=8", [8, 9]),
    ("?limit=0", [0]),
    ("?limit=-5&skip=-5", [0]),
    ("?limit=99999999999999999999", range(10)),
    ("?skip=99999999999999999999", []),
    ("?sensor_id=sensor-2", range(6, 10)),
    (f"?log_id={2:064x}", [2]),
])
def test_logs(client, logs, query, expected):
    assert actions(client.get(f"/api/logs{query}")) == events(*expected)


@pytest.mark.parametrize("query, expected, total", [
    ("?q=protocol:ssh", [1, 3, 5, 7, 9], 5),
    ("?q=protocol:ssh&limit=2&skip=1", [3, 5], 5),
    ("?q=protocol:ssh&order=asc&limit=2", [9, 7], 5),
    ("?q=protocol:ssh&sensor_id=sensor-2", [7, 9], 2),
    ("?range=7d&q=NOT protocol:http", [1, 3, 5], 3),
    ("?q=event-4 OR ip:203.0.113.2", [2, 4], 2),
    ("?limit=1", [0], 10),
])
def test_search(client, logs, query, expected, total):
    response = client.get(f"/api/logs/search{query}")
    assert actions(response) == events(*expected)
    assert response.get_json()["total"] == total
    assert not {"_id", "hash"} & set(response.get_json()["results"][0])


def test_search_explains_an_unfinished_query(client, logs):
    assert client.get("/api/logs/search?q=protocol:ssh").get_json()["notice"] is None
    assert "incomplete" in client.get("/api/logs/search?q=protocol:ssh OR").get_json()["notice"]


def test_export(client, logs):
    response = client.get("/api/logs/export?q=protocol:http")
    assert "attachment" in response.headers["Content-Disposition"]
    assert actions(response) == events(0, 2, 4, 6, 8)
    assert client.get("/api/logs/export?q=user:nobody").get_json() == []


@pytest.mark.parametrize("query, expected", [
    ("", range(8)),
    ("?limit=2&skip=1", [1, 2]),
    ("?status=resolved", [6, 7]),
    ("?status=new,resolved&severity=low", [3, 7]),
    ("?severity=critical,high", [0, 1, 4, 5]),
    ("?rule_id=MLS002", [2, 6]),
    ("?ip=203.0.113.1&status=new", [1, 3, 5]),
    ("?ip=::ffff:203.0.113.1&status=resolved", [7]),
    ("?sensor_id=unknown", []),
    ("?range=24h", [0, 1, 2]),
])
def test_alerts(client, alerts, query, expected):
    assert ids(client.get(f"/api/alerts{query}")) == list(expected)


def test_alert_counts(client, alerts):
    counts = client.get("/api/alerts/count").get_json()
    assert (counts["total"], counts["new"], counts["resolved"]) == (8, 6, 2)
    assert counts["severity"] == {"critical": 2, "high": 2, "medium": 2, "low": 2}
    assert (counts["groups"], counts["new_attackers"]) == (4, 2)
    counts = client.get("/api/alerts/count?status=resolved&ip=203.0.113.1").get_json()
    assert (counts["total"], counts["new_attackers"]) == (1, 1)


@pytest.fixture
def attackers(db, now):
    rows = [  # ip, rule, severity, status, age in hours
        ("203.0.113.1", "MLS001", "medium", "new", 1),
        ("203.0.113.2", "MLS002", "critical", "new", 30),
        ("203.0.113.2", "MLS001", "medium", "new", 2),
        ("203.0.113.2", "MLS001", "medium", "new", 3),
        ("203.0.113.3", "MLS002", "critical", "resolved", 1),
        ("203.0.113.3", "MLS003", "low", "new", 1),
        ("203.0.113.4", "MLS002", "critical", "new", 40),
    ]
    db["alerts"].insert_many([{
        "_id": f"{index:064x}", "ip": ip, "rule_id": rule, "rule_name": f"Rule {rule}", "severity": severity,
        "status": status, "sensor_id": SENSOR, "created_at": iso(now - timedelta(hours=age)),
    } for index, (ip, rule, severity, status, age) in enumerate(rows)])
    db["threats"].insert_one({"ip": "203.0.113.2", "protocol-score": 90, "verdict": "malicious"})


@pytest.mark.parametrize("query, expected", [
    ("?status=new", [2, 4, 1, 3]),
    ("", [3, 2, 4, 1]),
    ("?status=new&limit=1", [2]),
    ("?status=new&range=24h", [1, 2, 3]),
    ("?ip=203.0.113.4", [4]),
    ("?rule_id=MLS003", [3]),
    ("?sensor_id=unknown", []),
])
def test_alert_attackers_are_sorted_by_severity_then_date(client, attackers, query, expected):
    rows = client.get(f"/api/alerts/attackers{query}").get_json()["attackers"]
    assert [int(row["ip"].rsplit(".", 1)[1]) for row in rows] == expected


def test_alert_attacker_sums_up_its_rules(client, attackers, now):
    body = client.get("/api/alerts/attackers?status=new&limit=3").get_json()
    assert body["total"] == 4
    assert body["attackers"][0] == {
        "ip": "203.0.113.2", "severity": "critical", "rule_id": "MLS002", "rule_name": "Rule MLS002", "rules": 2,
        "count": 3, "last_seen": iso(now - timedelta(hours=2)), "score": 90, "verdict": "malicious"}
    assert (body["attackers"][1]["score"], body["attackers"][1]["verdict"]) == (None, None)


def test_alert_status(client, db, alerts):
    first, second = f"{0:064x}", f"{1:064x}"
    response = client.post(f"/api/alerts/{first}/status", json={"status": "acknowledged"}, headers=CSRF)
    assert response.status_code == 200
    response = client.post("/api/alerts/bulk-status", headers=CSRF,
                           json={"ids": [first, second, "not an id"], "status": "resolved"})
    assert response.get_json() == {"status": "ok", "updated": 2}
    assert db["alerts"].count_documents({"status": "resolved"}) == 4


@pytest.mark.parametrize("query, expected", [
    ("", ["203.0.113.3", "203.0.113.1", "203.0.113.2"]),
    ("?limit=1&skip=1", ["203.0.113.1"]),
    ("?verdict=malicious", ["203.0.113.3"]),
    ("?verdict=unknown", ["203.0.113.3", "203.0.113.1", "203.0.113.2"]),
])
def test_threats(client, db, query, expected):
    db["threats"].insert_many([
        {"ip": "203.0.113.2", "protocol-score": 40, "verdict": "suspicious"},
        {"ip": "203.0.113.1", "protocol-score": 40, "verdict": "suspicious"},
        {"ip": "203.0.113.3", "protocol-score": 90, "verdict": "malicious"},
    ])
    assert [t["ip"] for t in client.get(f"/api/threats{query}").get_json()] == expected


def test_rules(client):
    rules = client.get("/api/rules").get_json()
    assert [r["id"] for r in rules] == [r["id"] for r in rule_engine.load_rules()]


@pytest.mark.parametrize("path, status", [
    ("/api/logs?limit=abc", 400),
    ("/api/logs?skip=1.5", 400),
    ("/api/logs?log_id=xyz", 400),
    ("/api/logs/search?limit=abc", 400),
    ("/api/logs/search?q=" + "(" * 60 + "a", 400),
    ("/api/logs/export?q=" + "(" * 60 + "a", 400),
    ("/api/alerts?limit=abc", 400),
    ("/api/alerts?ip=abc", 400),
    ("/api/alerts/count?ip=abc", 400),
    ("/api/alerts/attackers?limit=abc", 400),
    ("/api/alerts/attackers?ip=abc", 400),
    ("/api/threats?limit=abc", 400),
    ("/api/attackers/abc", 400),
    ("/api/attackers/203.0.113.1", 404),
    ("/api/campaigns/1", 404),
    ("/api/campaigns/99999999999999999999", 404),
    ("/api/unknown", 404),
    ("/api/ingest", 405),
])
def test_get_errors(client, path, status):
    response = client.get(path)
    assert response.status_code == status
    assert response.get_json()["error"]


@pytest.mark.parametrize("path, body, status", [
    (f"/api/alerts/{ALERT_ID}/status", {"status": "new"}, 404),
    (f"/api/alerts/{ALERT_ID}/status", {"status": "closed"}, 400),
    (f"/api/alerts/{ALERT_ID}/status", ["new"], 400),
    ("/api/alerts/xyz/status", {"status": "new"}, 400),
    ("/api/alerts/bulk-status", {"status": "new"}, 400),
    ("/api/alerts/bulk-status", {"status": "closed", "ids": [ALERT_ID]}, 400),
    ("/api/alerts/bulk-status", {"status": "new", "ids": ["xyz"]}, 400),
    ("/api/alerts/bulk-status", {"status": "new", "ids": [ALERT_ID] * 1001}, 413),
    ("/api/attackers/abc/note", {"text": "note"}, 400),
    ("/api/attackers/203.0.113.1/note", {"text": 1}, 400),
])
def test_post_errors(client, path, body, status):
    assert client.post(path, json=body).status_code == 403
    response = client.post(path, json=body, headers=CSRF)
    assert response.status_code == status
    assert response.get_json()["error"]


@pytest.mark.parametrize("path", ["/api/logs", "/api/logs/search", "/api/logs/export", "/api/alerts",
                                  "/api/alerts/count", "/api/alerts/attackers", "/api/threats", "/api/sensors", "/api/campaigns"])
def test_database_down(client, monkeypatch, path):
    down = MongoClient("mongodb://127.0.0.1:1", serverSelectionTimeoutMS=20)
    monkeypatch.setattr(api, "get_db", lambda: down["melissae_tests"])
    response = client.get(path)
    assert response.status_code == 500
    assert response.get_json()["error"].startswith("Database error")


def event(**fields):
    return {"protocol": "ssh", "ip": "203.0.113.10", "action": "Login failed", "timestamp": "2026-06-01T10:00:00Z",
            **fields}


@pytest.mark.parametrize("path", ["/api/logs", "/api/threats", "/api/alerts", "/api/tokens", "/api/health", "/api/nope"])
def test_answers_are_never_stored_by_a_browser(client, path):
    assert client.get(path).headers["Cache-Control"] == "no-store"


@pytest.fixture
def sensor(client, db):
    db["sensors"].insert_one({"sensor_id": SENSOR})

    def push(*batch):
        response = client.post("/api/ingest", json={"sensor_id": SENSOR, "batch": list(batch)}, headers=CERT)
        assert response.status_code == 200
        body = response.get_json()
        return body["ingested"], body["duplicates"]

    return push


def test_ingest_ignores_duplicates(db, sensor):
    assert sensor(event(), event(), event(occurrence=2), event(action="Login successful")) == (3, 1)
    assert sensor(event(), event(occurrence=2)) == (0, 2)
    stats = db["ip_stats"].find_one({"_id": "203.0.113.10"})
    assert (stats["count"], stats["sensors"], stats["protocols"]) == (3, [SENSOR], ["ssh"])


def test_ingest_cleans_events(db, sensor):
    assert sensor(event(**{"ip": "::ffff:203.0.113.10", "action": "$where\x00\x1b[31m", "timestamp":
                           "2026-06-01T12:00:00+02:00", "sensor_id": "other", "_id": "x", "$set": "x", "a.b": 1,
                           "user": {"$gt": ""}})) == (1, 0)
    log = db["logs"].find_one({}, {"_id": 0, "ingested_at": 0})
    assert log == {"protocol": "ssh", "ip": "203.0.113.10", "action": "where[31m", "sensor_id": SENSOR,
                   "timestamp": "2026-06-01T10:00:00.000000Z", "date": "2026-06-01", "hour": "10:00:00"}


def test_ingest_skips_invalid_events(db, sensor):
    assert sensor("text", {}, event(ip="abc"), event(action=""), event(action=1), event(timestamp="abc"),
                  event(**{f"k{i}": i for i in range(40)}), event()) == (1, 0)


def test_ingest_dates_events_from_the_future_at_their_arrival(db, sensor, now):
    future = event(timestamp="9999-12-31T23:59:59Z")
    assert sensor(future) == (1, 0)
    assert sensor(future) == (0, 1)
    ahead = iso(now + timedelta(minutes=3))
    assert sensor(event(timestamp=ahead)) == (1, 0)
    dates = sorted(log["timestamp"] for log in db["logs"].find())
    assert iso(now) <= dates[0] < iso(now + timedelta(minutes=2))
    assert dates[1] == ahead
    assert db["ip_stats"].find_one()["last_seen"] == ahead


def test_ingest_refuses_field_names_with_a_line_break(db, sensor):
    assert sensor(event(**{"extra\n": 1, "extra": 2})) == (1, 0)
    assert "extra\n" not in db["logs"].find_one()


@pytest.mark.parametrize("body, headers, status", [
    ({"sensor_id": SENSOR, "batch": []}, {}, 401),
    ({"sensor_id": "sensor-3", "batch": []}, CERT, 403),
    ({"sensor_id": "sensor-2", "batch": []}, {"X-SSL-Client-CN": "sensor-2"}, 403),
    ([1], CERT, 400),
    ({"sensor_id": SENSOR, "batch": {}}, CERT, 400),
    ({"sensor_id": SENSOR, "batch": [{}] * 501}, CERT, 413),
])
def test_ingest_errors(client, db, sensor, body, headers, status):
    db["sensors"].insert_one({"sensor_id": "sensor-3"})
    response = client.post("/api/ingest", json=body, headers=headers)
    assert response.status_code == status
    assert response.get_json()["error"]


@pytest.fixture
def token(db, now, tmp_path, monkeypatch):
    monkeypatch.setenv("MELISSAE_CERTS_DIR", str(tmp_path))
    bundle = tmp_path / SENSOR
    bundle.mkdir()
    for name in (f"{SENSOR}.crt", f"{SENSOR}.key", "ca.crt"):
        (bundle / name).write_text(name)

    def create(**fields):
        db["enrollment_tokens"].insert_one({"token": "b" * 64, "sensor_id": SENSOR, "cert_dir": str(bundle),
                                            "expires_at": iso(now + timedelta(hours=1)), **fields})
        return {"token": "b" * 64}

    return create


def test_enroll_token_works_once(client, db, token):
    body = token()
    response = client.post("/api/enroll", json=body)
    assert response.status_code == 200
    assert base64.b64decode(response.get_json()["sensor_key"]) == f"{SENSOR}.key".encode()
    assert db["sensors"].count_documents({"sensor_id": SENSOR}) == 1
    assert client.post("/api/enroll", json=body).status_code == 403


@pytest.mark.parametrize("fields, status", [
    ({"expires_at": "2026-01-01T00:00:00.000000Z"}, 403),
    ({"cert_dir": "/etc"}, 403),
    ({"sensor_id": "manager"}, 403),
    ({"sensor_id": "../ca"}, 500),
])
def test_enroll_refuses_unsafe_tokens(client, db, token, fields, status):
    assert client.post("/api/enroll", json=token(**fields)).status_code == status
    assert db["sensors"].count_documents({}) == 0


def test_enroll_token_survives_a_missing_bundle(client, db, token, tmp_path):
    body = token()
    key = tmp_path / SENSOR / f"{SENSOR}.key"
    key.unlink()
    assert client.post("/api/enroll", json=body).status_code == 500
    assert db["sensors"].count_documents({}) == 0
    key.write_text("key")
    assert client.post("/api/enroll", json=body).status_code == 200


def test_enroll_explains_an_unreadable_key(client, db, token, tmp_path):
    body = token()
    key = tmp_path / SENSOR / f"{SENSOR}.key"
    key.chmod(0)
    response = client.post("/api/enroll", json=body)
    assert response.status_code == 500 and "cannot read the certificates" in response.get_json()["error"]
    key.chmod(0o600)
    assert client.post("/api/enroll", json=body).status_code == 200


def test_enroll_token_is_not_shared_by_simultaneous_requests(db, token):
    body = token()
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: api.app.test_client().post("/api/enroll", json=body).status_code, range(8)))
    assert sorted(codes) == [200] + [403] * 7


@pytest.mark.parametrize("body, status", [([], 400), ({}, 400), ({"token": {"$ne": ""}}, 400), ({"token": "abc"}, 403),
                                          ({"token": "c" * 64}, 403)])
def test_enroll_errors(client, token, body, status):
    token()
    assert client.post("/api/enroll", json=body).status_code == status


@pytest.mark.parametrize("address", ["10.0.0.1", "127.0.0.1", "0.0.0.0", "240.0.0.1", "::", "ff02::1"])
def test_geoip_never_sends_reserved_addresses(client, address):
    assert client.get(f"/api/geoip/{address}").get_json() == {"public": False}
    assert client.post("/api/geoip", json={"ips": [address]}, headers=CSRF).get_json() == {}


def test_geoip_retries_a_failed_lookup_after_a_day(client, db, now, monkeypatch):
    answers = [{"query": "8.8.8.8", "countryCode": "US", "country": "United States"}]
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(json.dumps(answers).encode()))
    empty = {"country": "??", "country_name": "", "region_name": "", "city": ""}
    db["geoip_cache"].insert_one({"_id": "8.8.8.8", **empty, "cached_at": iso(now - timedelta(hours=1))})
    assert client.get("/api/geoip/8.8.8.8").get_json()["country"] == "??"
    db["geoip_cache"].update_one({}, {"$set": {"cached_at": iso(now - timedelta(days=2))}})
    assert client.post("/api/geoip", json={"ips": ["8.8.8.8"]}, headers=CSRF).get_json() == {"8.8.8.8": "US"}
    assert client.get("/api/geoip/8.8.8.8").get_json()["country_name"] == "United States"


def test_notes(client):
    path = "/api/attackers/203.0.113.10/note"
    assert client.post(path, json={"text": " Known\nscanner\x00 "}, headers=CSRF).get_json()["text"] == "Known\nscanner"
    assert client.get("/api/notes").get_json()["203.0.113.10"]["text"] == "Known\nscanner"
    client.post(path, json={"text": ""}, headers=CSRF)
    assert client.get("/api/notes").get_json() == {}
