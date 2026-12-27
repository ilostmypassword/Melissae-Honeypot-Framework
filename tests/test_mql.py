import pytest

from mql import MAX_DEPTH, QueryError, _eval, compile_query, query_notice, search_terms, to_mongo

LOGS = {
    "ssh-failed": {"protocol": "ssh", "action": "Login failed", "user": "root", "ip": "203.0.113.1", "port": 40022,
                   "password": "(É) $ecret:1\\x0a",
                   "date": "2026-06-01", "hour": "09:15:00", "sensor_id": "paris"},
    "ssh-ok": {"protocol": "ssh", "action": "Login successful", "user": "android", "ip": "203.0.113.10",
               "port": 51000, "date": "2026-06-01", "hour": "19:00:00", "sensor_id": "lyon"},
    "ssh-command": {"protocol": "ssh", "action": 'echo "(a | b)" AND done', "kind": "command", "user": "user",
                    "ip": "203.0.113.10", "date": "2026-06-02", "hour": "19:00:01", "sensor_id": "lyon"},
    "http": {"protocol": "http", "action": "GET", "path": "/a.b?u=http://x:80/", "status": 404,
             "user-agent": "curl/8.5.0", "ip": "198.51.100.7", "date": "2026-06-02", "hour": "23:59:59",
             "sensor_id": "paris"},
    "http-cve": {"protocol": "http", "action": "GET", "path": "/cgi-bin/.%2e/etc/passwd", "status": 200,
                 "cve": "CVE-2021-41773", "ip": "2001:db8::1", "date": "2026-06-03", "hour": "00:00:00",
                 "sensor_id": "paris"},
}
ALL = set(LOGS)
SSH = {"ssh-failed", "ssh-ok", "ssh-command"}
HTTP = {"http", "http-cve"}

QUERIES = [
    ("", ALL),
    ("   ", ALL),
    ("protocol:ssh", SSH),
    ("PROTOCOL:SSH", SSH),
    ("protocol:ssh AND user:root", {"ssh-failed"}),
    ("protocol:ssh user:root", {"ssh-failed"}),
    ("protocol:ssh and user:root", {"ssh-failed"}),
    ("user:root OR protocol:http", {"ssh-failed"} | HTTP),
    ("NOT protocol:ssh", HTTP),
    ("!protocol:ssh", HTTP),
    ("NOT NOT protocol:ssh", SSH),
    ("protocol:ssh AND NOT kind:command", {"ssh-failed", "ssh-ok"}),
    ("protocol:http OR protocol:ssh AND user:root", HTTP | {"ssh-failed"}),
    ("(protocol:http OR protocol:ssh) AND user:root", {"ssh-failed"}),
    ("NOT (protocol:http OR user:root)", {"ssh-ok", "ssh-command"}),
    ("NOT protocol:http AND NOT user:root", {"ssh-ok", "ssh-command"}),
    ("((protocol:ssh))", SSH),
    ('action:"Login failed"', {"ssh-failed"}),
    ('"login successful"', {"ssh-ok"}),
    ('action:"b)"', {"ssh-command"}),
    ('action:"b) AND"', set()),
    ('action:"| b)"', {"ssh-command"}),
    ('action:"AND done"', {"ssh-command"}),
    ("user:android", {"ssh-ok"}),
    ("password:ecret", {"ssh-failed"}),
    ('password:"(é) $ECRET:1"', {"ssh-failed"}),
    ("password:$ecret:1\\x0a", {"ssh-failed"}),
    ("password:.*", set()),
    ("password:", set()),
    ("NOT password:ecret", ALL - {"ssh-failed"}),
    ("$ecret", {"ssh-failed"}),
    ("android", {"ssh-ok"}),
    ("ip:203.0.113.1", {"ssh-failed"}),
    ("ip:203.0.113.", SSH),
    ("ip:2001:DB8::1", {"http-cve"}),
    ("port:40022", {"ssh-failed"}),
    ("port:400", {"ssh-failed"}),
    ("status:404", {"http"}),
    ("status:4", {"http"}),
    ("404", {"http"}),
    ("hour:9", {"ssh-failed"}),
    ("hour:19", {"ssh-ok", "ssh-command"}),
    ("date:2026-06-02", {"ssh-command", "http"}),
    ("sensor:paris", {"ssh-failed"} | HTTP),
    ("sensor_id:lyon", {"ssh-ok", "ssh-command"}),
    ("user-agent:curl", {"http"}),
    ("cve:CVE-2021-41773", {"http-cve"}),
    ("path:/a.b", {"http"}),
    ("path:/aXb", set()),
    ("path:.*", set()),
    ("http://x:80/", {"http"}),
    ("path:.%2e", {"http-cve"}),
    ("unknown:value", set()),
    ("user:", set()),
    ("user:=root", {"ssh-failed"}),
    ("user:=ROOT", {"ssh-failed"}),
    ("user:=roo", set()),
    ("user:=android", {"ssh-ok"}),
    ("user:=and", set()),
    ("user:=", set()),
    ('user:=""', set()),
    ("NOT user:=root", ALL - {"ssh-failed"}),
    ('action:="login failed"', {"ssh-failed"}),
    ('action:="login"', set()),
    ('(action:="Login failed" OR action:="Login successful") AND NOT user:=android', {"ssh-failed"}),
    ("status:=404", {"http"}),
    ("status:=40", set()),
    ("port:=40022", {"ssh-failed"}),
    ("port:=4002", set()),
    ("hour:=9", {"ssh-failed"}),
    ("ip:=203.0.113.1", {"ssh-failed"}),
    ("ip:=203.0.113.", set()),
    ("path:u=http", {"http"}),
    ('path:"=http"', {"http"}),
    ('path:=".*"', set()),
    ("=http", {"http"}),
    ('""', set()),
    ("protocol:ssh AND", SSH),
    ("(protocol:ssh", SSH),
    ("protocol:ssh)", SSH),
    ('action:"Login failed', set()),
    (" OR ".join(["user:nobody"] * 1000 + ["protocol:http"]), HTTP),
    (" AND ".join(["protocol:ssh"] * 1000), SSH),
]


@pytest.mark.parametrize("query, expected", QUERIES, ids=[q[:50] or "empty" for q, _ in QUERIES])
def test_rules_and_search_agree(db, query, expected):
    tree = compile_query(query)
    assert {name for name, log in LOGS.items() if _eval(tree, log)} == expected
    db["logs"].insert_many([{"_id": name, **log} for name, log in LOGS.items()])
    assert {doc["_id"] for doc in db["logs"].find(to_mongo(query), {"_id": 1})} == expected


@pytest.mark.parametrize("log, query, expected", [
    ({"port": 0}, "port:0", True),
    ({"port": None}, "port:0", False),
    ({"user": "İstanbul"}, "user:İstanbul", True),
    ({"user": "İstanbul"}, "İSTANBUL", True),
    ({"user": "root\n"}, "user:=root", False),
    ({"user": "a\nroot"}, "user:=root", False),
    ({"user": None}, "user:=root", False),
    ({"user": "=root"}, 'user:"=root"', True),
    ({"user": "=root"}, "user:==root", True),
    ({"port": 0}, "port:=0", True),
    ({"port": 8080}, "port:=80", False),
    ({"hour": ""}, "hour::", False),
    ({"hour": "09:00:00"}, "hour::1", False),
])
def test_rules_and_search_agree_on_edge_values(db, log, query, expected):
    assert _eval(compile_query(query), log) is expected
    db["logs"].insert_one(dict(log))
    assert (db["logs"].count_documents(to_mongo(query)) == 1) is expected


def test_nesting_limit():
    allowed = MAX_DEPTH - 1
    assert compile_query("(" * allowed + "user:root" + ")" * allowed) == ("TERM", "user:root")
    for query in ("(" * MAX_DEPTH + "user:root" + ")" * MAX_DEPTH, "NOT " * MAX_DEPTH + "user:root"):
        with pytest.raises(QueryError):
            compile_query(query)


def test_search_terms():
    assert search_terms('protocol:ssh AND (action:"Login failed" OR NOT root)') == ["ssh", "login failed", "root"]
    assert search_terms('user:=root path:="a b" "=x"') == ["root", "a b", "=x"]
    assert search_terms("") == []


@pytest.mark.parametrize("query, part", [
    ("", None),
    ("protocol:ssh AND (user:root OR NOT ip:1.2.3.4)", None),
    ('action:"Login failed" kinsing', None),
    ("http://198.51.100.7/x.sh", None),
    ("Protocol:ssh", None),
    ("a OR", "incomplete"),
    ("((bad", "incomplete"),
    ("protocol:ssh AND AND ip:1", "incomplete"),
    ('user:"root', "quote"),
    ("protocol:ssh AND protcol:http", "'protcol' is not a field"),
    ("NOT user:", "'user:' has no value"),
    ("user:=", "'user:' has no value"),
    ('user:="root"', None),
])
def test_query_notice(query, part):
    notice = query_notice(query)
    assert notice is None if part is None else part in notice
