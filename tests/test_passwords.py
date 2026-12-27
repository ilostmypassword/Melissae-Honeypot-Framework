import json
import re
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

import api_tokens
import campaigns
import log_parser
import rule_engine
from conftest import REPO

SECRET = "S3cr3t-ZZ"
CERT = {"X-SSL-Client-CN": "sensor-1"}
IP = "203.0.113.10"


def attempt(user, password=None, port=40001, ip=IP):
    encode = lambda value: (value if isinstance(value, bytes) else value.encode()).hex()
    return (f"attempt from={ip}{f' port={port}' if port else ''} user={encode(user)}"
            + ("" if password is None else f" secret={encode(password)}"))


def ssh(second, message, proc="sshd"):
    return f"2026-06-01T10:00:{second:02}.000000+00:00 web-01 {proc}[101]: {message}"


def telnet(second, message, pid=50):
    return f"2026-06-01T10:00:{second:02}.000000+00:00 srv-01 login[{pid}]: {message}"


def ftp(second, message, pid=26):
    return f"Mon Jun  1 10:00:{second:02} 2026 [pid {pid}] {message}"


SOURCES = {"ssh": "ssh/sshd.log", "telnet": "telnet/auth.log", "ftp": "ftp/vsftpd.log",
           "cve-2026-24061": "telnetd/auth.log"}


@pytest.fixture
def parse(tmp_path, monkeypatch):
    state = {}

    def run(module, *lines, wait=False):
        monkeypatch.setattr(log_parser, "_PENDING_TTL", timedelta(minutes=1) if wait else timedelta(seconds=-1))
        path = tmp_path / SOURCES[module]
        path.parent.mkdir(exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            f.writelines(f"{line}\n" for line in lines)
        events = log_parser.parse_all_modules(str(tmp_path), {module: "enabled"}, state)
        assert not any(key.startswith("_") for event in events for key in event)
        return [(e.get("user"), e.get("password"), e["action"]) for e in events if e["action"].startswith(("Login", "Root"))]

    return run


@pytest.mark.parametrize("raw, shown", [
    ("p w ", "p w "),
    ("$ecret", "$ecret"),
    ("é€漢😀", "é€漢😀"),
    ("a\nb\t\x1b[0m\x7f", "a\\x0ab\\x09\\x1b[0m\\x7f"),
    (b"\xff\x80z", "\\xff\\x80z"),
    ("a\u202eb\u2028", "a\\u202eb\\u2028"),
    ("é" * 64, "é" * 64),
    (("z" + "é" * 64).encode()[:128], "z" + "é" * 63),
    ("DOM\\bob", "DOM\\bob"),
    ("", ""),
])
def test_exact_values(parse, raw, shown):
    name, user = ("x", "x") if len(raw) > 120 or not raw else (raw, shown)
    assert parse("ssh", ssh(1, attempt(name, raw)), ssh(2, f"Failed password for x from {IP} port 40001 ssh2")) \
        == [(user, shown, "Login failed")]
    assert parse("telnet", telnet(1, f"pam_audit(login:auth): {attempt(name, raw, None)}"),
                 telnet(2, f"FAILED LOGIN (1) on '/dev/pts/0' from '{IP}' FOR 'x', Authentication failure")) \
        == [(user, shown, "Login failed")]
    assert parse("ftp", ftp(1, attempt(name, raw, None)), ftp(2, f'[??] FAIL LOGIN: Client "{IP}"')) \
        == [(user, shown, "Login failed")]


@pytest.mark.parametrize("password", [None, "pw"])
@pytest.mark.parametrize("module, lines, users", [
    ("ssh", lambda a: [ssh(1, a("unknown")), ssh(2, f"Accepted password for unknown from {IP} port 40001 ssh2")],
     "Login successful"),
    ("telnet", lambda a: [telnet(1, "pam_audit(login:auth): " + a("unknown", None)),
                          telnet(2, "pam_warn(login:session): function=[pam_sm_open_session] flags=0 service=[login] "
                                    f"terminal=[/dev/pts/0] user=[unknown] ruser=[<unknown>] rhost=[{IP}]")],
     "Login successful"),
    ("telnet", lambda a: [telnet(1, "pam_audit(login:auth): " + a("unknown", None)),
                          telnet(2, f"ROOT LOGIN  on '/dev/pts/0' from '{IP}'")], "Root login successful"),
    ("ftp", lambda a: [ftp(1, a("unknown", None)), ftp(2, f'[unknown] OK LOGIN: Client "{IP}"')], "Login successful"),
    ("cve-2026-24061", lambda a: [telnet(1, "pam_audit(login:auth): " + a("unknown", None)),
                                  telnet(2, f"FAILED LOGIN (1) on '/dev/pts/0' from '{IP}' FOR 'unknown', "
                                            "Authentication failure")], "Login failed"),
])
def test_every_result_with_and_without_passwords(parse, module, lines, users, password):
    build = lambda user, port=40001: attempt(user, password, port)
    assert parse(module, *lines(build)) == [("unknown", password, users)]


def test_several_attempts_on_one_connection(parse):
    failed = f"Failed password for invalid user ghost from {IP} port 40001 ssh2"
    assert parse("ssh", ssh(1, f"Invalid user ghost from {IP} port 40001"), ssh(2, attempt("ghost", "")),
                 ssh(3, attempt("ghost", "one")), ssh(4, failed), ssh(5, attempt("ghost", "two")), ssh(6, failed)) \
        == [("ghost", "", "Login failed"), ("ghost", "one", "Login failed"), ("ghost", "two", "Login failed")]
    assert parse("ftp", ftp(1, attempt("p", "one", None)), ftp(1, attempt("q", "two", None), 27),
                 ftp(2, f'[q] OK LOGIN: Client "{IP}"', 27), ftp(2, f'[p] FAIL LOGIN: Client "{IP}"')) \
        == [("q", "two", "Login successful"), ("p", "one", "Login failed")]


def test_repeated_attempts(parse):
    assert parse("ssh", ssh(1, attempt("root", "")), ssh(2, f"message repeated 2 times: [ {attempt('root', '')}]")) \
        == [("root", "", "Login failed")] * 3


def test_result_read_later(parse):
    assert parse("ssh", ssh(1, attempt("root", "pw")), wait=True) == []
    assert parse("ssh", ssh(2, f"Accepted password for root from {IP} port 40001 ssh2"), wait=True) \
        == [("root", "pw", "Login successful")]
    assert parse("telnet", telnet(1, f"pam_audit(login:auth): {attempt('gone', 'pw', None)}"), wait=True) == []
    assert parse("telnet") == [("gone", "pw", "Login failed")]
    assert parse("telnet") == []


def test_other_login_methods_do_not_take_the_password(parse):
    assert parse("ssh", ssh(1, attempt("root", "")), ssh(2, f"Accepted publickey for root from {IP} port 40001 ssh2: RSA x")) \
        == [("root", "", "Login failed"), ("root", None, "Login successful")]


@pytest.mark.parametrize("module, line", [
    ("ssh", ssh(1, attempt("a", "b"), "bash")),
    ("ssh", ssh(1, f"Connection closed by invalid user {attempt('a', 'b')} 203.0.113.9 port 5 [preauth]")),
    ("ssh", ssh(1, f"{attempt('a', 'b')} x")),
    ("ssh", ssh(1, f"attempt from={IP} port=1 user=zz secret=61")),
    ("ssh", ssh(1, f"attempt from={IP} port=1 user=61 secret={'61' * 129}")),
    ("telnet", telnet(1, attempt("a", "b", None))),
    ("telnet", telnet(1, f"FAILED x pam_audit(login:auth): {attempt('a', 'b', None)}")),
    ("ftp", ftp(1, f'[x] FTP command: Client "{IP}", "USER {attempt("a", "b", None)}"')),
    ("ftp", ftp(1, f"[{attempt('a', 'b', None)}")),
    ("telnet", telnet(1, "x " + telnet(1, f"pam_audit(login:auth): {attempt('a', 'b', None)}"))),
    ("ftp", ftp(1, "[" + ftp(1, attempt("a", "b", None)))),
])
def test_forged_lines_are_ignored(parse, module, line):
    assert parse(module, line) == []


@pytest.mark.parametrize("logged, user", [
    ("\\303\\251't\\303\\251", "é'té"), ("DOM\\\\bob", "DOM\\bob"), ("a\\\\303", "a\\303"), ("unknown", "unknown"),
    ("root from 6.6.6.6 port 22", "root from 6.6.6.6 port 22"),
])
def test_ssh_usernames_without_password_attempt(parse, logged, user):
    assert parse("ssh", ssh(1, f"Invalid user {logged} from {IP} port 40001")) == [(user, None, "Login failed")]


def test_telnet_bruteforce_with_one_attempt_per_connection(parse):
    passwords = ["123456", "babygirl", "p w", "", "uest"]
    started = [telnet(n, f"pam_audit(login:auth): {attempt('guest', p, None)}", pid=60 + n)
               for n, p in enumerate(passwords)]
    refused = [telnet(n + 10, message, pid=60 + n) for n in reversed(range(len(passwords))) for message in (
        f"FAILED LOGIN (1) on '/dev/pts/{n}' from '{IP}' FOR 'UNKNOWN', Authentication failure",
        f"TOO MANY LOGIN TRIES (1) on '/dev/pts/{n}' from '{IP}' FOR 'UNKNOWN'",
        "pam_unix(login:session): session closed for user guest",
        "pam_warn(login:session): function=[pam_sm_close_session] flags=0 service=[login] "
        f"terminal=[/dev/pts/{n}] user=[guest] ruser=[<unknown>] rhost=[{IP}]")]
    assert parse("telnet", *started, wait=True) == []
    assert parse("telnet", *refused, wait=True) == [("guest", p, "Login failed") for p in reversed(passwords)]
    assert parse("telnet") == []


@pytest.mark.parametrize("logged, user", [
    ("admin'; x", "admin'; x"), ("x' FOR 'y', z", "x' FOR 'y', z"), ("unknown", "unknown"), ("UNKNOWN", None),
])
def test_telnet_usernames_of_older_images(parse, logged, user):
    assert parse("telnet", telnet(1, f"FAILED LOGIN (1) on '/dev/pts/0' from '{IP}' FOR '{logged}', "
                                     "Authentication failure")) == [(user, None, "Login failed")]


def test_event_identity_does_not_depend_on_the_password():
    when = log_parser.parse_iso8601_ts("2026-06-01T10:00:00Z")
    entries = [log_parser.create_entry("ftp", when, IP, "Login failed", user="root", password=p) for p in ("a", "b", None)]
    assert len({entry["hash"] for entry in entries}) == 1
    assert [e.get("occurrence") for e in log_parser.number_identical_events(entries, {})] == [None, 2, 3]


def login(password, user="root", ip=IP, second=0, action="Login failed", protocol="ssh", **fields):
    return {"protocol": protocol, "ip": ip, "action": action, "user": user, "password": password,
            "timestamp": f"2026-06-01T10:{second // 60:02}:{second % 60:02}Z", **fields}


@pytest.fixture
def push(client, db):
    db["sensors"].insert_one({"sensor_id": "sensor-1"})

    def run(*batch):
        response = client.post("/api/ingest", json={"sensor_id": "sensor-1", "batch": list(batch)}, headers=CERT)
        assert response.status_code == 200
        return response.get_json()["ingested"]

    return run


@pytest.mark.parametrize("sent, stored", [
    ("$ecret", "$ecret"), ("", ""), (" p ", " p "), ("a\nb\u202e\x00", "ab"), ("x" * 600, "x" * 512),
    (12, None), ({"$gt": ""}, None), (None, None),
])
def test_stored_values(db, push, sent, stored):
    assert push(login(sent, user=sent)) == 1
    log = db["logs"].find_one()
    assert log.get("password") == stored
    assert log.get("user") == ("x" * 600 if stored == "x" * 512 else stored)


def test_insights_and_profile(client, push):
    assert push(login("a", second=1), login("a", second=2, protocol="ftp"), login("", second=3), login("a", "admin", second=4),
                login("ok", second=5, action="Login successful"), login("b", "", second=6),
                {**login("c", second=7, action="id"), "kind": "command"}, login("a", ip="203.0.113.11", second=8),
                {"protocol": "ssh", "ip": IP, "action": "Login failed", "user": "root",
                 "timestamp": "2026-06-01T10:09:00Z"}) == 9
    insights = client.get("/api/insights?range=all").get_json()
    assert insights["top_passwords"] == [{"value": "a", "count": 4}, {"value": "", "count": 1},
                                         {"value": "b", "count": 1}, {"value": "ok", "count": 1}]
    assert insights["top_logins"][0] == {"user": "root", "password": "a", "count": 3}
    assert {(r["user"], r["password"]) for r in insights["top_logins"][1:]} \
        == {("root", ""), ("admin", "a"), ("root", "ok"), ("", "b")}
    profile = client.get(f"/api/attackers/{IP}").get_json()
    assert profile["passwords"] == [{"value": "a", "count": 3}, {"value": "", "count": 1}, {"value": "b", "count": 1},
                                    {"value": "ok", "count": 1}]
    assert profile["logins"][:2] == [
        {"user": "root", "password": "ok", "protocols": ["ssh"], "attempts": 1, "success": True},
        {"user": "root", "password": "a", "protocols": ["ftp", "ssh"], "attempts": 2, "success": False}]
    assert "password" not in json.dumps(profile["credentials"])


@pytest.fixture
def linked(db, now):
    def rebuild(logins, ips=("203.0.113.10", "198.51.100.10"), others=30, action="Login failed"):
        stamp = lambda n: (now - timedelta(minutes=n)).isoformat().replace("+00:00", "Z")
        logs = [login(password, user, ip, action=action) for ip in ips for user, password in logins]
        logs += [login(f"other-{n}", f"other-{n}", f"192.0.2.{n + 1}") for n in range(others)]
        for n, log in enumerate(logs):
            log.update(timestamp=stamp(n % 50 + 1), sensor_id="sensor-1")
        db["logs"].insert_many(logs)
        campaigns.rebuild_campaigns(db)
        return list(db["campaigns"].find())

    return rebuild


PAIRS = [("root", SECRET), ("admin", f"{SECRET}-2"), ("root", f"{SECRET}-3")]


def test_rare_pairs_link_attackers(linked):
    [campaign] = linked(PAIRS)
    assert campaign["members"] == ["198.51.100.10", "203.0.113.10"]
    rows = [row for row in campaign["evidence"] if row["kind"] == "login"]
    assert {(row["value"], row["display"], row["password"]) for row in rows} == {(u, u, p) for u, p in PAIRS}
    assert campaign["title"]["kind"] == "Credential spraying"
    assert SECRET not in campaign["name"]


@pytest.mark.parametrize("logins, options", [
    ([("root", "123456"), ("admin", "Admin"), ("ubnt", "ubnt"), ("zed", "ZED")], {}),
    (PAIRS, {"action": "Login successful"}),
    (PAIRS[:1], {}),
    (PAIRS, {"ips": [f"203.0.{n // 200}.{n % 200 + 1}" for n in range(campaigns.MAX_PAIR_DF + 1)], "others": 0}),
])
def test_common_pairs_do_not_link_attackers(linked, logins, options):
    assert not [row for doc in linked(logins, **options) for row in doc["evidence"] if row["kind"] == "login"]


def test_pairs_leave_room_for_other_evidence(linked):
    [campaign] = linked([(f"user{n % 4}", f"{SECRET}-{n}") for n in range(400)])
    kinds = [row["kind"] for row in campaign["evidence"]]
    assert kinds.count("login") == campaigns.MAX_LOGIN_EVIDENCE
    assert {"userset", "user"} <= set(kinds)


@pytest.fixture
def campaign(db, linked):
    linked(PAIRS)
    # A form sent to a site without a sign-in page keeps its whole body
    db["logs"].insert_one({"protocol": "http", "ip": IP, "action": "POST", "path": "/login", "status": 404,
                           "body": f"username=root&password={SECRET}", "timestamp": "2026-06-01T10:00:00Z"})
    db["threats"].insert_many([{"ip": ip, "verdict": "malicious", "protocol-score": 80, "updated_at": "x",
                                "last_seen": "2026-06-01T10:00:00Z"} for ip in ("203.0.113.10", "198.51.100.10")])
    [cid] = db["campaigns"].distinct("_id")
    return cid


def test_passwords_stay_out_of_the_external_api(client, db, campaign):
    for path in (f"campaigns/{campaign}", f"attackers/{IP}"):
        assert SECRET in client.get(f"/api/{path}").get_data(as_text=True)
    headers = {"Authorization": f"Bearer {api_tokens.create(db, 'siem', None, datetime.now(timezone.utc))}"}
    bodies = {path: client.get(f"/api/v1/{path}", headers=headers).get_data(as_text=True)
              for path in ("threats", f"attackers/{IP}", "campaigns", f"campaigns/{campaign}")}
    assert IP in bodies["threats"] and '"credentials"' in bodies[f"attackers/{IP}"]
    assert "Username and password pair" in bodies["campaigns"] and IP in bodies[f"campaigns/{campaign}"]
    for body in bodies.values():
        assert SECRET not in body and '"password"' not in body


def test_passwords_stay_out_of_alerts(db, linked, now):
    linked(PAIRS)
    db["logs"].insert_one({"protocol": "http", "ip": IP, "action": "POST", "path": "/login", "sensor_id": "sensor-1",
                           "body": f"password={SECRET}", "timestamp": rule_engine._format_utc_iso(now)})
    rule = {"id": "T1", "name": "t", "mql": f"password:{SECRET} OR body:{SECRET}", "group_by": "ip", "threshold": 1, "score": 5,
            "severity": "low", "tags": [], "mitre": [], "lookback": "2h", "enabled": True}
    assert rule_engine.execute_rule(rule, db, now)[0] >= 7
    assert SECRET not in json.dumps([{**alert, "rule_mql": ""} for alert in db["alerts"].find()], default=str)


def test_passwords_stay_out_of_inspektor(db, campaign, monkeypatch):
    fake = types.ModuleType("langchain_core.tools")
    fake.tool = lambda function: setattr(function, "name", function.__name__) or function
    monkeypatch.setitem(sys.modules, "langchain_core", types.ModuleType("langchain_core"))
    monkeypatch.setitem(sys.modules, "langchain_core.tools", fake)
    import tools
    monkeypatch.setattr(tools, "DB", db)
    answers = [tools.get_campaign(str(campaign)), tools.list_campaigns(), tools.get_killchain(IP),
               tools.search_logs("ip", IP), tools.search_logs("user", "root")]
    assert "Username and password pair" in answers[0] and "root" in answers[2] and IP in answers[3]
    assert not any(SECRET in answer for answer in answers)
    assert "not searchable" in tools.search_logs("password", SECRET) and "not searchable" in tools.search_logs("body", SECRET)


# The name of the module and the texts of the programs are drawn or read while the images
# are built: the parser must know what comes out
def test_the_parser_reads_what_the_images_write(parse):
    texts = dict(line.split("=", 1) for line in (REPO / "modules/logins/texts.txt").read_text().splitlines())
    script = (REPO / "modules/shell/install.sh").read_text()
    first, second = re.search(r"module=pam_\$\(draw ([a-z ]+)\)\$\(draw ([a-z ]+)\)", script).groups()
    account = texts["USER"] + "root".encode().hex() + texts["SECRET"] + "toor".encode().hex()
    for name in {f"pam_{a}{b}" for a in first.split() for b in second.split()}:
        line = telnet(1, f"{name}(login:auth): {texts['TELNET'] % (IP, account)}")
        assert parse("telnet", line) == [("root", "toor", "Login failed")], name
    assert log_parser.SSH_ATTEMPT_RE.search(texts["SSH"] % (IP, 4000, account))
    assert log_parser.FTP_ATTEMPT_RE.search(texts["FTP"].replace("%u", "%d") % ("Mon Jun  1 10:05:00 2026", 7, IP, account))
