from datetime import datetime, timedelta, timezone

import api_tokens
import rule_engine
import threatIntel

IPS = ["10.1.0.1", "10.1.0.2", "10.1.0.3"]


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt):
    return rule_engine._format_utc_iso(dt)


def alert(db, ip, at):
    db["alerts"].insert_one({"_id": f"{ip}-{iso(at)}", "ip": ip, "rule_id": "MLS001", "rule_name": "Rule", "severity": "high", "score": 40,
                             "status": "new", "sensor_id": "sensor-1", "created_at": iso(at)})


def seen(db, ip, first, last=None):
    db["ip_stats"].replace_one({"_id": ip}, {"_id": ip, "count": 1, "first_seen": iso(first), "last_seen": iso(last or first),
                                             "sensors": ["sensor-1"], "protocols": ["ssh"]}, upsert=True)
    db["meta"].update_one({"_id": "ip_stats"}, {"$set": {"rebuilt_at": iso(first)}}, upsert=True)


def score(db):
    threatIntel.recompute_threats(db)
    return {t["ip"]: t for t in db["threats"].find()}


def test_creation_date_is_the_first_activity(db):
    now = utcnow()
    alert(db, IPS[0], now - timedelta(days=5))
    seen(db, IPS[0], now - timedelta(days=9))
    alert(db, IPS[1], now - timedelta(days=60))
    seen(db, IPS[1], now - timedelta(days=9))
    seen(db, IPS[2], now - timedelta(days=2))
    threats = score(db)
    assert [threats[ip]["created_at"] for ip in IPS] == [iso(now - timedelta(days=d)) for d in (9, 60, 2)]
    assert all(t["created_at"] <= t["first_seen"] and t["created_at"] <= t["updated_at"] for t in threats.values())


def test_creation_date_never_moves(db):
    now = utcnow()
    alert(db, IPS[0], now - timedelta(days=89))
    seen(db, IPS[0], now - timedelta(days=20))
    before = score(db)[IPS[0]]
    db["alerts"].delete_many({})
    alert(db, IPS[0], now)
    after = score(db)[IPS[0]]
    assert after["first_seen"] == iso(now) > before["first_seen"]
    assert after["created_at"] == before["created_at"] == iso(now - timedelta(days=89))
    assert after["updated_at"] > before["updated_at"]


def test_update_from_an_older_version(db):
    now = utcnow()
    seen(db, IPS[0], now - timedelta(days=3))
    score(db)
    db["threats"].update_one({"ip": IPS[0]}, {"$unset": {"created_at": ""}})
    first = score(db)[IPS[0]]
    assert first["created_at"] == iso(now - timedelta(days=3))
    assert score(db)[IPS[0]] == first


def test_api(db, client):
    now = utcnow()
    for ip in IPS:
        alert(db, ip, now)
    db["campaigns"].insert_one({"_id": 7, "name": "C", "members": IPS[:2], "size": 2, "updated_at": iso(now)})
    threats = score(db)
    ips = lambda value: sorted(t["ip"] for t in client.get(f"/api/threats?campaign={value}").get_json())
    assert ips(7) == IPS[:2]
    assert ips("") == IPS
    for value in ("8", "x", "-7", "$ne", "9" * 40):
        assert ips(value) == []
    headers = {"Authorization": f"Bearer {api_tokens.create(db, 'tool', None, now)}"}
    rows = client.get("/api/v1/threats", headers=headers).get_json()["threats"]
    assert {t["ip"]: t["created_at"] for t in rows} == {ip: threats[ip]["created_at"] for ip in IPS}
    assert client.get("/api/v1/threats?campaign=7", headers=headers).status_code == 400
    profile = client.get(f"/api/attackers/{IPS[0]}").get_json()["threat"]
    listed = next(t for t in client.get("/api/threats").get_json() if t["ip"] == IPS[0])
    assert profile == {k: v for k, v in listed.items() if k != "geo"}
