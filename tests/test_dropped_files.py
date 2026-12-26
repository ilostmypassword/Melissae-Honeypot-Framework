import pytest

import campaigns

X, Y = "ab" * 32, "cd" * 32
SINCE = "2026-05-01T00:00:00.000000Z"


def drop(ip, sha256=X, path="/tmp/bot", size=900, protocol="ssh", kind="elf-arm", minute=0):
    return {"timestamp": f"2026-06-01T10:{minute:02d}:00.000000Z", "ip": ip, "sensor_id": "s1", "protocol": protocol,
            "action": "File dropped", "kind": "file", "path": path, "sha256": sha256, "size": size, "file_type": kind}


def kinds(db, events):
    db["logs"].insert_many(events)
    return {ip: sorted(k for k, _ in p.tokens if k in ("file_hash", "ftp_payload", "ftp_file"))
            for ip, p in campaigns.collect_profiles(db, SINCE).items()}


def test_same_file_links_two_addresses(db):
    db["logs"].insert_many([drop("198.51.100.1"), drop("203.0.113.9", path="/up/other-name", protocol="ftp", minute=3)])
    profiles = campaigns.collect_profiles(db, SINCE)
    clusters, shared, graph = campaigns.cluster(profiles)
    assert clusters == [["198.51.100.1", "203.0.113.9"]]
    evidence = campaigns.evidence_by_cluster(clusters, shared, len(profiles))[0]
    doc = campaigns.describe(clusters[0], profiles, evidence, graph)
    assert doc["title"]["kind"] == "Dropped file" and doc["stage"] == "payload"
    row, = [e for e in doc["evidence"] if e["kind"] == "file_hash"]
    assert row["strength"] == "strong" and "elf-arm, 900 bytes" in row["display"]
    # A dropped file is not a command typed in the shell
    assert not doc["commands"] and "cmd" not in [e["kind"] for e in doc["evidence"]]
    assert [(f["value"], f["type"], f["members"]) for f in doc["iocs"]["files"]] == [(X, "elf-arm", 2)]


def test_small_files_do_not_link(db):
    assert kinds(db, [drop("192.0.2.1", size=5), drop("192.0.2.2", size=5)]) == {"192.0.2.1": [], "192.0.2.2": []}


def test_name_and_size_do_not_repeat_the_hash(db):
    put = {"timestamp": "2026-06-01T10:00:00.000000Z", "sensor_id": "s1", "protocol": "ftp",
           "action": "PUT /d/bot (900 bytes)"}
    assert kinds(db, [{**put, "ip": "192.0.2.1"}, {**put, "ip": "192.0.2.2"},
                      drop("192.0.2.1", path="/data/d/bot", protocol="ftp")]) == {
        "192.0.2.1": ["file_hash", "ftp_file"], "192.0.2.2": ["ftp_file", "ftp_payload"]}


def test_a_bait_read_by_many_links_nobody(db):
    def read(n):
        return {"timestamp": f"2026-06-01T10:{n:02d}:00.000000Z", "ip": f"192.0.2.{n + 1}", "sensor_id": "s1",
                "protocol": "http", "action": "GET", "path": "/.env", "status": 200, "kind": "lure", "bait": "svc-a"}
    used = {**read(40), "ip": "203.0.113.7", "protocol": "ssh", "action": "Login successful", "kind": "bait"}
    db["logs"].insert_many([read(n) for n in range(campaigns.MAX_BAIT_READERS)] + [used])

    def linked():
        profiles = campaigns.collect_profiles(db, SINCE)
        return {ip for ip, p in profiles.items() for kind, _ in p.tokens if kind.startswith("bait")}
    assert len(linked()) == campaigns.MAX_BAIT_READERS + 1
    db["logs"].insert_one(read(30))
    assert linked() == set()


def test_profile_and_external_api(db, client):
    db["logs"].insert_many([drop("192.0.2.1"), drop("192.0.2.1", path="/tmp/again", minute=2),
                            drop("192.0.2.1", Y, "/tmp/z", minute=4), drop("192.0.2.2"), drop("192.0.2.3")])
    profile = client.get("/api/attackers/192.0.2.1").get_json()
    assert [(f["sha256"], f["paths"], f["drops"], f["other_ips"]) for f in profile["files"]] == [
        (Y, ["/tmp/z"], 1, 0), (X, ["/tmp/again", "/tmp/bot"], 2, 2)]
    # A dropped file is not a login
    assert [(s["failed_logins"], s["successful_logins"]) for s in profile["sessions"]] == []


def test_bait_panel_tells_where_it_was_read(db, client):
    base = {"ip": "192.0.2.1", "sensor_id": "s1", "bait": "svc-a"}
    db["logs"].insert_many([
        {**base, "timestamp": "2026-06-01T10:00:00.000000Z", "protocol": "http", "action": "GET", "path": "/.env", "kind": "lure"},
        {**base, "timestamp": "2026-06-01T10:05:00.000000Z", "protocol": "ssh", "action": "Login successful", "kind": "bait"}])
    bait, = client.get("/api/attackers/192.0.2.1").get_json()["bait"]
    assert (bait["read_on"], bait["protocols"], bool(bait["used_at"])) == ("http", ["ssh"], True)


@pytest.mark.parametrize("sent, stored", [(X, X), (X.upper(), None), ("zz", None), ({"$gt": ""}, None), (5, None)])
def test_hash_is_checked(sent, stored):
    import api
    clean = api._sanitize_log_entry({**drop("192.0.2.1"), "sha256": sent, "size": -1})
    assert clean.get("sha256") == stored and "size" not in clean


def test_search_by_hash(db, client):
    db["logs"].insert_many([drop("192.0.2.1"), drop("192.0.2.2", Y, kind="script")])
    for query, ip in ((f"sha256:{X}", "192.0.2.1"), ("file_type:script", "192.0.2.2")):
        found = client.get("/api/logs/search", query_string={"q": query, "range": "all"}).get_json()
        assert [row["ip"] for row in found["results"]] == [ip]


def test_using_sftp_links_nobody(db):
    start = {"timestamp": "2026-06-01T10:00:00.000000Z", "sensor_id": "s1", "protocol": "ssh", "kind": "command",
             "action": "/usr/lib/openssh/sftp-server"}
    db["logs"].insert_many([{**start, "ip": "192.0.2.1"}, {**start, "ip": "192.0.2.2"}])
    tokens = [kind for p in campaigns.collect_profiles(db, SINCE).values() for kind, _ in p.tokens]
    assert "cmd" not in tokens
