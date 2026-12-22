import io
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone

import pytest

import api_tokens
import rule_engine
import threatIntel

IPS = [f"45.33.32.{n}" for n in range(1, 11)]
PLACE = {"status": "success", "country": "France", "countryCode": "FR", "city": "Paris", "lat": 48.8, "lon": 2.3,
         "isp": "Example ISP", "org": "Example Org", "as": "AS64500 Example Networks", "asname": "EXAMPLE-AS"}
OLD_GEO = {"country": "Old country", "country_code": "XX", "city": "Old city", "lat": 1.0, "lon": 1.0, "isp": "Old",
           "org": "Old"}


def utcnow():
    return datetime.now(timezone.utc)


class Service:
    def __init__(self):
        self.requests, self.answers, self.left, self.error_at = [], {}, 14, None

    def __call__(self, request, timeout):
        if self.error_at == len(self.requests):
            self.requests.append([])
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, io.BytesIO())
        batch = json.loads(request.data)
        assert len(batch) <= 100
        assert all({"as", "asname"} <= set(row["fields"].split(",")) for row in batch)
        self.requests.append([row["query"] for row in batch])
        body = [{"query": row["query"], **self.answers.get(row["query"], PLACE)} for row in batch]
        response = io.BytesIO(json.dumps(body).encode())
        response.headers = {"X-Rl": str(self.left), "X-Ttl": "60"}
        return response

    @property
    def asked(self):
        return [ip for batch in self.requests for ip in batch]


@pytest.fixture
def service(monkeypatch):
    fake = Service()
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    monkeypatch.setattr(threatIntel.time, "sleep", lambda seconds: None)
    return fake


def attack(db, ips, score=40):
    db["alerts"].insert_many([{"_id": f"a-{ip}", "ip": ip, "rule_id": "MLS001", "rule_name": "Rule", "severity": "high",
                               "score": score, "status": "new", "sensor_id": "sensor-1",
                               "created_at": rule_engine._format_utc_iso(utcnow())} for ip in ips])


def geo(db, ip):
    return db["threats"].find_one({"ip": ip}).get("geo")


def many(count):
    return [f"45.{n >> 8}.{n & 255}.1" for n in range(count)]


@pytest.mark.parametrize("text, name, expected", [
    ("AS15169 Google LLC", "GOOGLE", (15169, "GOOGLE")),
    ("AS15169 Google LLC", "", (15169, "Google LLC")),
    ("AS15169 Google LLC", None, (15169, "Google LLC")),
    ("AS15169", "", (15169, "")),
    ("AS4294967295 Last", "LAST", (4294967295, "LAST")),
    ("AS4294967296 Too big", "X", (None, "")),
    ("AS99999999999 Too long", "X", (None, "")),
    ("AS0", "X", (None, "")),
    ("", "", (None, "")),
    ("", "ORPHAN", (None, "")),
    (None, None, (None, "")),
    (15169, 1, (None, "")),
    ("Google LLC", "GOOGLE", (None, "")),
    ("AS64500 <script>$x</script>\n", "", (64500, "scriptx/script")),
    ("AS64500 X", "A" * 500, (64500, "A" * 128)),
])
def test_as_field(text, name, expected):
    assert tuple(threatIntel._parse_as(text, name).values()) == expected


def test_new_attacker_gets_its_network(db, service):
    attack(db, [IPS[0], "192.168.1.4", "fd00::1"])
    threatIntel.recompute_threats(db)
    place = geo(db, IPS[0])
    assert (place["country"], place["asn"], place["as_name"]) == ("France", 64500, "EXAMPLE-AS")
    assert service.asked == [IPS[0]]
    assert geo(db, "192.168.1.4") is None
    threatIntel.recompute_threats(db)
    assert service.asked == [IPS[0]]


def test_attacker_without_a_network(db, service):
    for ip, extra in zip(IPS, ({"as": "", "asname": ""}, {"as": None, "asname": None}, {"as": 5, "asname": []})):
        service.answers[ip] = {**PLACE, **extra}
    service.answers[IPS[3]] = {k: v for k, v in PLACE.items() if k not in ("as", "asname")}
    attack(db, IPS[:4])
    for _ in range(3):
        threatIntel.recompute_threats(db)
    for ip in IPS[:4]:
        assert (geo(db, ip)["country"], geo(db, ip)["asn"], geo(db, ip)["as_name"]) == ("France", None, "")
    assert len(service.asked) == 4


def test_located_attackers_are_completed(db, service):
    attack(db, IPS[:3])
    db["threats"].insert_many([{"ip": ip, "geo": OLD_GEO} for ip in IPS[:2]])
    service.answers[IPS[1]] = {"status": "fail", "message": "reserved range"}
    threatIntel.recompute_threats(db)
    assert geo(db, IPS[0]) == {**OLD_GEO, "asn": 64500, "as_name": "EXAMPLE-AS"}
    assert geo(db, IPS[1]) == OLD_GEO
    assert geo(db, IPS[2])["country"] == "France"
    threatIntel.recompute_threats(db)
    assert sorted(service.asked) == IPS[:3]


def test_completion_is_gradual_and_new_attackers_come_first(db, service):
    old, new = many(450)[:430], many(450)[430:]
    db["threats"].insert_many([{"ip": ip, "geo": OLD_GEO} for ip in old])
    attack(db, old)
    attack(db, new, score=5)
    done = lambda: db["threats"].count_documents({"geo.asn": 64500})
    threatIntel.recompute_threats(db)
    assert set(service.asked[:20]) == set(new)
    counts = [done()]
    for _ in range(3):
        threatIntel.recompute_threats(db)
        counts.append(done())
    assert counts == [220, 420, 450, 450]
    assert len(service.requests) == 3 + 2 + 1
    assert len(service.asked) == len(set(service.asked)) == 450


def test_requests_per_run_are_limited(db, service):
    attack(db, many(900))
    threatIntel.recompute_threats(db)
    assert len(service.requests) == 5


@pytest.mark.parametrize("limit, requests, located", [("header", 1, 100), ("error", 2, 100)])
def test_stops_when_the_service_limit_is_reached(db, service, limit, requests, located):
    if limit == "header":
        service.left = 0
    else:
        service.error_at = 1
    attack(db, many(400))
    threatIntel.recompute_threats(db)
    assert len(service.requests) == requests
    assert db["threats"].count_documents({"geo.asn": 64500}) == located
    assert db["threats"].count_documents({}) == 400
    assert db["geoip_failures"].count_documents({}) == 0


@pytest.mark.parametrize("answer", [b"", b"{}", b"null", b"[null, 1, {}]", b"<html>", b'[{"query": ["x"]}]'])
def test_broken_answers(db, monkeypatch, answer):
    def broken(request, timeout):
        response = io.BytesIO(answer)
        response.headers = {}
        return response
    monkeypatch.setattr(urllib.request, "urlopen", broken)
    attack(db, IPS[:1])
    db["threats"].insert_one({"ip": IPS[0], "geo": OLD_GEO})
    threatIntel.recompute_threats(db)
    assert geo(db, IPS[0]) == OLD_GEO


def test_api(db, client, service):
    service.answers[IPS[1]] = {**PLACE, "as": "", "asname": ""}
    attack(db, [*IPS[:2], "192.168.1.4"])
    threatIntel.recompute_threats(db)
    db["threats"].insert_one({"ip": IPS[2], "protocol-score": 1, "geo": OLD_GEO})
    db["campaigns"].insert_one({"_id": 1, "name": "C", "members": IPS[:3], "size": 3})
    headers = {"Authorization": f"Bearer {api_tokens.create(db, 'tool', None, utcnow())}"}
    get = lambda path: client.get(path, headers=headers).get_json()
    networks = [(64500, "EXAMPLE-AS"), (None, ""), (None, "")]

    threats = {t["ip"]: t["geo"] for t in get("/api/v1/threats")["threats"]}
    assert [(threats[ip]["asn"], threats[ip]["as_name"]) for ip in IPS[:3]] == networks
    assert threats["192.168.1.4"] is None
    for prefix in ("/api/v1", "/api"):
        assert get(f"{prefix}/attackers/{IPS[0]}")["geo"]["asn"] == 64500
        members = {m["ip"]: (m["asn"], m["as_name"]) for m in get(f"{prefix}/campaigns/1")["members"]}
        assert [members[ip] for ip in IPS[:3]] == networks
    assert {t["ip"]: t.get("geo", {}).get("asn") for t in get("/api/threats")}[IPS[0]] == 64500


def test_completion_is_seen_by_external_tools(db, client, service):
    attack(db, IPS[:1])
    threatIntel.recompute_threats(db)
    headers = {"Authorization": f"Bearer {api_tokens.create(db, 'tool', None, utcnow())}"}
    db["threats"].update_one({"ip": IPS[0]}, {"$set": {"geo": OLD_GEO}})
    since = client.get("/api/v1/threats", headers=headers).get_json()["next_updated_since"]
    changed = lambda: client.get(f"/api/v1/threats?updated_since={since}", headers=headers).get_json()["threats"]
    assert changed() == []
    threatIntel.recompute_threats(db)
    assert [t["geo"]["asn"] for t in changed()] == [64500]
