import json

import pytest

import campaigns
import log_parser
import persona
from conftest import REPO

BAIT = "svc-report"


def log(minute, ip, **fields):
    return {"timestamp": f"2026-06-01T10:{minute:02d}:00.000000Z", "ip": ip, "sensor_id": "s1", **fields}


def read(minute, ip, **fields):
    return log(minute, ip, protocol="mcp", action="read_file", kind="command", bait=BAIT, **fields)


def used(minute, ip, **fields):
    return log(minute, ip, protocol="ssh", action="Login successful with user", user=BAIT, kind="bait", bait=BAIT,
               **fields)


def bait_links(db, events):
    db["logs"].insert_many(events)
    profiles = campaigns.collect_profiles(db, "2026-05-01T00:00:00.000000Z")
    return {(ip, kind) for ip, p in profiles.items() for kind, _ in p.tokens if kind.startswith("bait")}


def test_reader_and_user_are_linked(db):
    assert bait_links(db, [read(0, "192.0.2.1"), used(5, "192.0.2.2"), used(6, "192.0.2.1")]) == {
        ("192.0.2.1", "bait"), ("192.0.2.2", "bait")}


def test_several_readers_give_a_weaker_link(db):
    assert {kind for _, kind in bait_links(db, [read(0, "192.0.2.1"), read(1, "192.0.2.3"),
                                                used(5, "192.0.2.2")])} == {"bait_shared"}


def test_unrelated_logins_are_not_linked(db):
    assert bait_links(db, [used(0, "192.0.2.2"), read(1, "192.0.2.1"),
                           used(5, "192.0.2.4", sensor_id="s2")]) == set()


def test_tool_calls_are_not_shell_commands(db):
    db["logs"].insert_many([read(0, "192.0.2.1", client="probe 3.1")])
    p = campaigns.collect_profiles(db, "2026-05-01T00:00:00.000000Z")["192.0.2.1"]
    assert (p.tool_calls, p.raw_commands, p.gaps) == (1, 0, [])
    assert campaigns._stage([p]) == "access"
    assert ("client", "probe 3.1") in p.tokens


def test_logins_are_tagged(tmp_path):
    entries = [{"protocol": "ssh", "action": "Login failed with user", "user": BAIT},
               {"protocol": "ssh", "action": "Login failed with user", "user": "root"},
               {"protocol": "ssh", "action": "id", "user": BAIT, "kind": "command"},
               {"protocol": "http", "action": "Login ", "user": BAIT}]
    tagged = log_parser.tag_bait_logins([dict(e) for e in entries], BAIT)
    assert [e.get("bait") for e in tagged] == [BAIT, None, None, None]
    assert all("bait" not in e for e in log_parser.tag_bait_logins([dict(e) for e in entries], None))


def test_persona_draws_a_stable_bait(tmp_path):
    env, web = tmp_path / ".env", tmp_path / "web"
    env.write_text("SHELL_USER=admin\nSHELL_PASSWORD=admin123\n")
    values, _, errors = persona.ensure(env, web)
    assert not errors and values["BAIT_USER"] and values["BAIT_PASSWORD"]
    assert values["SHELL_USER"] == "admin"
    assert values["BAIT_USER"] not in (values["SHELL_USER"], values["FTP_USER"], "root")
    rotated = persona.ensure(env, web, rotate=True)[0]
    assert (rotated["BAIT_USER"], rotated["BAIT_PASSWORD"]) == (values["BAIT_USER"], values["BAIT_PASSWORD"])


@pytest.mark.parametrize("line", ["BAIT_USER=", "BAIT_USER=admin", "BAIT_PASSWORD=", "BAIT_PASSWORD=a$b"])
def test_invalid_bait_is_refused(tmp_path, line):
    env = tmp_path / ".env"
    env.write_text(f"SHELL_USER=admin\nSHELL_PASSWORD=admin123\n{line}\n")
    assert persona.ensure(env, tmp_path / "web")[2], json.dumps(line)


def test_an_old_sensor_can_build_before_it_has_a_bait_account():
    compose = (REPO / "sensor" / "docker-compose.yml").read_text()
    assert compose.count("${BAIT_USER:-}") == compose.count("${BAIT_PASSWORD:-}") == 3
    assert "BAIT_USER:?" not in compose and "BAIT_PASSWORD:?" not in compose
