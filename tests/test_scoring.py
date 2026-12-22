from datetime import timedelta

import pytest

import threatIntel
from threatIntel import _campaign_links, _compute_threat, _format_utc_iso, _new_bucket

IP = "203.0.113.10"
PEER = "203.0.113.11"


def bucket(*rules):
    out = _new_bucket()
    for index, (score, count) in enumerate(rules):
        out["rules"][f"R{index}"] = {"name": f"Rule {index}", "score": score, "severity": "medium",
                                     "count": count, "last_seen": None}
        out["alert_count"] += count
    return out


def alert(ip, score, at, rule="R1", **fields):
    return {"_id": f"{ip}-{rule}-{at.isoformat()}", "ip": ip, "rule_id": rule, "rule_name": rule, "score": score,
            "severity": "high", "sensor_id": "sensor-1", "tags": ["tag"], "mitre": ["T1110"],
            "created_at": _format_utc_iso(at), **fields}


def threats(db):
    threatIntel.recompute_threats(db)
    return {t["ip"]: t for t in db["threats"].find({}, {"_id": 0})}


@pytest.mark.parametrize("score, verdict", [
    (0, "benign"), (29, "benign"), (30, "suspicious"), (69, "suspicious"), (70, "malicious"), (100, "malicious"),
])
def test_verdict_thresholds(score, verdict):
    threat = _compute_threat(IP, bucket((score, 1)))
    assert (threat["protocol-score"], threat["verdict"]) == (score, verdict)


@pytest.mark.parametrize("rules, score", [
    ([], 0),
    ([(10, 1), (15, 1)], 25),
    ([(40, 2)], 45),
    ([(40, 8)], 55),
    ([(10, 1), (15, 4)], 35),
    ([(85, 1), (70, 1)], 100),
    ([(40, 10 ** 9)], 100),
])
def test_score_adds_rules_and_repetitions(rules, score):
    assert _compute_threat(IP, bucket(*rules))["protocol-score"] == score


@pytest.mark.parametrize("peer_score, cohesion, boost", [
    (70, "high", 20), (69, "high", 0), (100, "low", 0), (70, None, 20),
])
def test_campaign_boost_needs_a_malicious_peer(peer_score, cohesion, boost):
    campaign = {"_id": 7, "name": "Campaign", "members": [IP, PEER]}
    if cohesion:
        campaign["cohesion"] = {"level": cohesion}
    links = _campaign_links([campaign], {IP: 50, PEER: peer_score}, 20)
    assert links[IP]["boost"] == boost
    assert links[PEER]["boost"] == 0
    threat = _compute_threat(IP, bucket((50, 1)), links[IP])
    assert threat["base-score"] == 50
    assert threat["protocol-score"] == 50 + boost
    assert threat["verdict"] == ("malicious" if boost else "suspicious")


def test_boosted_member_does_not_boost_the_others():
    scores = {"203.0.113.1": 70, "203.0.113.2": 60, "203.0.113.3": 10}
    links = _campaign_links([{"_id": 1, "members": list(scores)}], scores, 20)
    assert {ip: link["boost"] for ip, link in links.items()} == {
        "203.0.113.1": 0, "203.0.113.2": 20, "203.0.113.3": 20}
    assert links["203.0.113.3"]["peer_max_score"] == 70


def test_boost_never_exceeds_100():
    threat = _compute_threat(IP, bucket((95, 1)), {"id": 1, "boost": 20})
    assert threat["protocol-score"] == 100
    assert threat["campaign"]["boost"] == 5


@pytest.mark.parametrize("value, boost", [(None, 20), ("0", 0), ("50", 50), ("51", 20), ("-1", 20), ("abc", 20)])
def test_boost_setting(monkeypatch, value, boost):
    monkeypatch.delenv("MELISSAE_CAMPAIGN_BOOST", raising=False)
    if value is not None:
        monkeypatch.setenv("MELISSAE_CAMPAIGN_BOOST", value)
    assert threatIntel._campaign_boost() == boost


def test_threats_follow_alerts_and_campaigns(db, now):
    db["alerts"].insert_many([
        alert(IP, 40, now - timedelta(minutes=5)),
        alert(IP, 40, now),
        alert(IP, 10, now, rule="R2", tags=["other"]),
        alert(PEER, 85, now),
        alert("203.0.113.12", 85, now - timedelta(days=threatIntel.ALERTS_LOOKBACK_DAYS + 1)),
    ])
    db["campaigns"].insert_one({"_id": 3, "name": "Campaign", "members": [IP, PEER]})
    result = threats(db)
    assert set(result) == {IP, PEER}
    assert result[IP]["base-score"] == 55
    assert result[IP]["protocol-score"] == 75
    assert result[IP]["verdict"] == "malicious"
    assert result[IP]["alert_count"] == 3
    assert result[IP]["tags"] == ["other", "tag"]
    assert result[IP]["first_seen"] == _format_utc_iso(now - timedelta(minutes=5))
    assert result[IP]["last_seen"] == _format_utc_iso(now)

    db["campaigns"].delete_many({})
    result = threats(db)
    assert result[IP]["protocol-score"] == 55
    assert result[IP]["verdict"] == "suspicious"
    assert "campaign" not in result[IP]

    db["alerts"].delete_many({"ip": IP})
    assert set(threats(db)) == {PEER}


def test_address_without_alert_is_benign(db, now):
    db["logs"].insert_one({"_id": "a", "ip": IP, "protocol": "http", "sensor_id": "sensor-1",
                           "timestamp": _format_utc_iso(now)})
    threat = threats(db)[IP]
    assert (threat["protocol-score"], threat["verdict"], threat["passive"]) == (0, "benign", True)
    assert threat["protocols"] == ["http"]


def test_idle_benign_addresses_are_removed_on_request(db, now, monkeypatch):
    db["logs"].insert_one({"_id": "a", "ip": IP, "protocol": "http", "timestamp": _format_utc_iso(now - timedelta(hours=3))})
    db["alerts"].insert_one(alert(PEER, 85, now - timedelta(hours=3)))
    monkeypatch.setenv("MELISSAE_BENIGN_IDLE_HOURS", "2")
    assert set(threats(db)) == {PEER}
    monkeypatch.setenv("MELISSAE_BENIGN_IDLE_HOURS", "4")
    assert set(threats(db)) == {IP, PEER}
