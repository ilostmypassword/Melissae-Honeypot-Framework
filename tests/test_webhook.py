import json
import re
import socket
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import rule_engine
import threatIntel
import trusted_ips
import webhook

IP = "203.0.113.50"
ENV = ("WEBHOOK_URL", "WEBHOOK_FORMAT", "WEBHOOK_SEVERITY", "WEBHOOK_REPEAT_MINUTES", "DASHBOARD_URL")


class Endpoint:
    def __init__(self):
        self.messages, self.requests, self.answers = [], [], []
        self.delay = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                time.sleep(outer.delay)
                code = outer.answers.pop(0) if outer.answers else 204
                outer.requests.append((self.path, dict(self.headers)))
                if code < 300:
                    outer.messages.append(json.loads(body))
                self.send_response(code)
                if 300 <= code < 400:
                    self.send_header("Location", "/elsewhere")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook/s3cr3t-token"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def take(self):
        messages, self.messages = self.messages, []
        return messages


@pytest.fixture
def endpoint(monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(webhook, "SEND_INTERVAL", 0)
    server = Endpoint()
    monkeypatch.setenv("WEBHOOK_URL", server.url)
    monkeypatch.setenv("DASHBOARD_URL", "https://hive.example.com")
    yield server
    server.server.shutdown()
    server.server.server_close()


def iso(dt):
    return rule_engine._format_utc_iso(dt)


def attempts(db, now, count, ip=IP, start=0, **fields):
    db["logs"].insert_many([{
        "_id": f"{ip}-{now.timestamp()}-{start + i}", "protocol": "ssh", "action": "Login failed", "ip": ip,
        "user": f"user{i}", "sensor_id": "paris", "timestamp": iso(now - timedelta(seconds=50, milliseconds=-i)),
        "ingested_at": iso(now), **fields} for i in range(count)])


def notify(db, now):
    return webhook.run(db, webhook.load_config(), now, now)


def minute(db, now):
    rule_engine.run_due_rules(now)
    return notify(db, now)


def alert(db, now, ip=IP, rule="MLS008", name="SSH brute-force attempt", severity="high", at=None, **log):
    db["alerts"].insert_one({
        "rule_id": rule, "rule_name": name, "severity": severity, "ip": ip, "sensor_id": "paris",
        "created_at": iso(at or now), "detected_at": iso(now),
        "log": {"protocol": "ssh", "action": "Login failed", **log}})


def sensor(db, status, checked, name="paris"):
    db["sensors"].update_one({"sensor_id": name}, {"$set": {
        "host": "192.0.2.1", "status": status, "last_check": iso(checked)}}, upsert=True)


def test_brute_force_sends_one_message(db, now, endpoint):
    for i in range(5):
        at = now + timedelta(minutes=i)
        attempts(db, at, 120)
        minute(db, at)
    messages = endpoint.take()
    assert len(messages) == 1
    assert messages[0]["rule"]["id"] == "MLS008"
    assert messages[0]["events"] == 120
    assert messages[0]["ip"] == IP
    assert messages[0]["sensors"] == ["paris"]
    assert messages[0]["url"] == f"https://hive.example.com/attackers/{IP}"


def test_same_rule_and_ip_is_notified_again_after_the_delay(db, now, endpoint, monkeypatch):
    monkeypatch.setenv("WEBHOOK_REPEAT_MINUTES", "30")
    alert(db, now)
    notify(db, now)
    for minutes in (1, 10, 29):
        alert(db, now + timedelta(minutes=minutes))
        notify(db, now + timedelta(minutes=minutes))
    notify(db, now + timedelta(minutes=45))
    assert [m["events"] for m in endpoint.take()] == [1]
    alert(db, now + timedelta(minutes=50))
    notify(db, now + timedelta(minutes=50))
    assert [m["events"] for m in endpoint.take()] == [4]


def test_each_rule_and_ip_has_its_own_message(db, now, endpoint):
    alert(db, now)
    alert(db, now, ip="203.0.113.51")
    alert(db, now, rule="MLS010", name="Successful SSH login", severity="critical")
    notify(db, now)
    assert [(m["rule"]["id"], m["ip"]) for m in endpoint.take()][0] == ("MLS010", IP)
    notify(db, now + timedelta(minutes=1))
    assert endpoint.take() == []


@pytest.mark.parametrize("chosen, expected", [
    ("low", {"low", "medium", "high", "critical"}),
    ("critical", {"critical"}),
    ("", {"high", "critical"}),
    ("typo", {"high", "critical"}),
])
def test_severity(db, now, endpoint, monkeypatch, chosen, expected):
    monkeypatch.setenv("WEBHOOK_SEVERITY", chosen)
    for name in webhook.SEVERITIES:
        alert(db, now, rule=name, severity=name)
    notify(db, now)
    assert {m["severity"] for m in endpoint.take()} == expected


def test_many_attackers_do_not_flood(db, now, endpoint):
    for i in range(60):
        alert(db, now, ip=f"198.51.100.{i}")
    notify(db, now)
    messages = endpoint.take()
    assert len(messages) == webhook.MAX_MESSAGES + 1
    assert messages[-1]["type"] == "summary"
    assert messages[-1]["addresses"] == 60 - webhook.MAX_MESSAGES
    notify(db, now + timedelta(minutes=1))
    assert endpoint.take() == []


def test_old_events_are_summed_up(db, now, endpoint):
    notify(db, now - timedelta(hours=20))
    for i in range(40):
        alert(db, now, ip=f"198.51.100.{i}", at=now - timedelta(hours=2 + i % 15))
    alert(db, now, ip="203.0.113.9")
    notify(db, now)
    recent, late = endpoint.take()
    assert (recent["type"], recent["ip"]) == ("alert", "203.0.113.9")
    assert (late["type"], late["late"], late["events"], late["addresses"]) == ("summary", True, 40, 40)
    notify(db, now + timedelta(minutes=1))
    assert endpoint.take() == []


def test_nothing_older_than_the_configuration(db, now, endpoint):
    alert(db, now - timedelta(minutes=5))
    notify(db, now)
    assert endpoint.take() == []


def test_alerts_of_a_run_in_progress_are_not_lost(db, now, endpoint):
    notify(db, now)
    after = now + timedelta(minutes=1)
    alert(db, after)
    webhook.run(db, webhook.load_config(), now, after)
    assert endpoint.take() == []
    alert(db, after, ip="203.0.113.51")
    notify(db, after)
    assert {m["ip"] for m in endpoint.take()} == {IP, "203.0.113.51"}


def test_retried_until_delivered(db, now, endpoint):
    endpoint.answers = [500, 429]
    alert(db, now)
    assert notify(db, now) == (0, "HTTP 500")
    alert(db, now + timedelta(minutes=1))
    sent, error = notify(db, now + timedelta(minutes=1))
    assert (sent, error[:8]) == (0, "HTTP 429")
    assert notify(db, now + timedelta(minutes=2)) == (1, "")
    assert [m["events"] for m in endpoint.take()] == [2]
    assert db["webhook_state"].find_one({"_id": "status"})["last_error"] is None


def test_unreachable_for_hours_sends_no_burst(db, now, endpoint, monkeypatch):
    working = endpoint.url
    monkeypatch.setenv("WEBHOOK_URL", "http://127.0.0.1:9/hook")
    for i in range(30):
        alert(db, now, ip=f"198.51.100.{i}")
    assert notify(db, now) == (0, "connection refused")
    monkeypatch.setenv("WEBHOOK_URL", working)
    notify(db, now + timedelta(hours=3))
    messages = endpoint.take()
    assert [(m["type"], m["addresses"]) for m in messages] == [("summary", 30)]


def test_refused_content_is_sent_without_details(db, now, endpoint):
    endpoint.answers = [400]
    alert(db, now, action="evil", kind="command")
    assert notify(db, now) == (1, "")
    assert endpoint.take()[0]["last_event"] == {}


def test_trusted_address_is_not_notified(db, now, endpoint):
    endpoint.answers = [500]
    alert(db, now)
    notify(db, now)
    trusted_ips.add(db, trusted_ips.parse_entry(IP))
    notify(db, now + timedelta(minutes=1))
    assert endpoint.take() == []


def test_sensor_down_then_up_sends_two_messages(db, now, endpoint):
    sensor(db, "healthy", now)
    notify(db, now)
    for i in range(1, 11):
        sensor(db, "unreachable", now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i, seconds=20))
    for i in range(11, 14):
        sensor(db, "healthy", now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i))
    down, back = endpoint.take()
    assert (down["type"], down["sensor"]) == ("sensor_unreachable", "paris")
    assert (back["type"], back["unreachable_since"]) == ("sensor_back", iso(now + timedelta(minutes=1)))


def test_single_missed_check_is_ignored(db, now, endpoint):
    for i, status in enumerate(["healthy", "unreachable", "degraded", "unreachable", "healthy"]):
        sensor(db, status, now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i, seconds=30))
    assert endpoint.take() == []


def test_revoked_sensor_is_forgotten(db, now, endpoint):
    for i in range(3):
        sensor(db, "unreachable", now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i))
    db["sensors"].delete_many({})
    notify(db, now + timedelta(minutes=4))
    assert len(endpoint.take()) == 1
    assert db["webhook_state"].count_documents({"_id": {"$regex": "^sensor"}}) == 0


def test_sensor_back_is_announced_after_an_outage_of_the_webhook(db, now, endpoint):
    for i in range(3):
        sensor(db, "unreachable", now + timedelta(minutes=i))
        notify(db, now + timedelta(minutes=i))
    endpoint.take()
    endpoint.answers = [503]
    sensor(db, "healthy", now + timedelta(minutes=5))
    notify(db, now + timedelta(minutes=5))
    notify(db, now + timedelta(minutes=6))
    assert [m["type"] for m in endpoint.take()] == ["sensor_back"]


HOSTILE = [
    "@everyone @here <@123> <@&456> <#789>", "<!channel> <!here> <!everyone|x> <@U123>",
    "[click](https://evil.example)", "<https://evil.example|click>", "```\n@everyone\n```", "`` ` ``",
    "a\nb\rc\x00d\x1b[31m", "\u202egpj.exe", "\ud800", "é日本😀", "\\", "*bold* _it_ ||s||", "x" * 5000, " ", "&lt;&amp;",
]


@pytest.mark.parametrize("fmt", webhook.FORMATS)
@pytest.mark.parametrize("text", HOSTILE)
def test_attacker_text_is_neutralised(endpoint, monkeypatch, now, fmt, text):
    monkeypatch.setenv("WEBHOOK_FORMAT", fmt)
    cfg = webhook.load_config()
    doc = {"rule_id": "MLS009", "rule_name": "Post-compromise <SSH> *command*", "severity": "critical", "ip": text,
           "count": 3, "first_at": iso(now), "last_at": iso(now), "sensors": ["paris"],
           "last": {"kind": "command", "action": text, "user": text, "path": text}}
    webhook.deliver(cfg, webhook.alert_message(cfg, doc))
    message = endpoint.take()[0]
    raw = json.dumps(message, ensure_ascii=False)
    assert "\x1b" not in raw and "\\u001b" not in raw and "\u202e" not in raw
    if fmt == "json":
        assert len(message["last_event"]["command"]) <= webhook.MAX_TEXT
        return
    if fmt == "discord":
        assert message["allowed_mentions"] == {"parse": []}
        assert "content" not in message
        embed = message["embeds"][0]
        assert "url" not in embed
        values = {f["name"]: f["value"] for f in embed["fields"]}
        assert embed["title"] == "Post-compromise \\<SSH\\> \\*command\\*"
        assert len(raw) < 6000
    else:
        values = dict(re.fullmatch(r"\*(.+?)\*\n(.*)", f["text"], re.S).groups()
                      for f in message["attachments"][0]["blocks"][0]["fields"])
        assert not re.search(r"[<>]", message["text"] + "".join(values.values()))
    for label in ("Command", "User", "Path"):
        value = values[label]
        assert value == "-" or (value[0] == value[-1] == "`" and not set("`\n\r") & set(value[1:-1]))


@pytest.mark.parametrize("fmt", webhook.FORMATS)
def test_every_message_in_every_format(endpoint, monkeypatch, now, fmt):
    monkeypatch.setenv("WEBHOOK_FORMAT", fmt)
    cfg = webhook.load_config()
    docs = [{"rule_id": f"R{i}", "rule_name": f"Rule {i}", "severity": "low", "ip": f"2001:db8::{i}", "count": 1000,
             "first_at": iso(now), "last_at": iso(now), "sensors": list("abcde"), "last": {}} for i in range(5)]
    built = [webhook.test_message(cfg), webhook.alert_message(cfg, docs[1]),
             webhook.summary_message(cfg, docs, late=True), webhook.sensor_message(cfg, "paris", iso(now), None),
             webhook.sensor_message(cfg, "paris", iso(now), iso(now + timedelta(hours=3)))]
    for message in built:
        webhook.deliver(cfg, message)
    sent = endpoint.take()
    assert len(sent) == 5
    assert "https://hive.example.com/attackers/2001%3Adb8%3A%3A1" in json.dumps(sent[1])
    for message in sent:
        assert "s3cr3t" not in json.dumps(message)
        for field in message["embeds"][0]["fields"] if fmt == "discord" else []:
            assert field["value"] and len(field["value"]) <= 1024


@pytest.mark.parametrize("url, expected", [
    ("https://discord.com/api/webhooks/1/abc", "discord"),
    ("https://ptb.discord.com/api/webhooks/1/abc", "discord"),
    ("https://discord.com.evil.example/x", "json"),
    ("https://hooks.slack.com/services/T/B/x", "slack"),
    ("http://10.0.0.5:8080/melissae", "json"),
])
def test_format_detection(url, expected):
    assert webhook.detect_format(webhook.parse_url(f"  {url}\n")) == expected


@pytest.mark.parametrize("url", ["", "discord.com/api", "ftp://x/y", "file:///etc/passwd", "https://", "https://a b/",
                                 "https://user:pass@host/x", "https://host:port/x", "https://hôte/x",
                                 "https://host/a\nMONGO_AUTH=", "https://host/" + "x" * 3000])
def test_invalid_urls(url):
    with pytest.raises(ValueError) as error:
        webhook.parse_url(url)
    assert "pass" not in str(error.value).replace("password", "")


@pytest.mark.parametrize("answer, expected", [
    (404, "HTTP 404: the URL is wrong or the webhook was deleted"),
    (302, "HTTP 302: the URL redirects elsewhere, use the final one"),
    (500, "HTTP 500"),
])
def test_errors_never_show_the_url(db, now, endpoint, capsys, answer, expected):
    endpoint.answers = [answer]
    assert webhook.main(["test"]) == 2
    assert capsys.readouterr().out.strip() == expected
    assert len(endpoint.requests) == 1


def test_endless_answer_is_abandoned(db, now, endpoint, monkeypatch, capsys):
    monkeypatch.setattr(webhook, "TIMEOUT", 1)
    server = socket.create_server(("127.0.0.1", 0))

    def drip():
        connection, _ = server.accept()
        with connection:
            connection.sendall(b"HTTP/1.1 200 OK\r\n")
            for i in range(100):
                try:
                    connection.sendall(b"X: 1\r\n")
                except OSError:
                    return
                time.sleep(0.2)

    threading.Thread(target=drip, daemon=True).start()
    monkeypatch.setenv("WEBHOOK_URL", f"http://127.0.0.1:{server.getsockname()[1]}/")
    alert(db, now)
    start = time.monotonic()
    assert notify(db, now) == (0, "no answer within 1 seconds")
    assert time.monotonic() - start < 3
    server.close()


def test_command_line(db, now, endpoint, capsys, monkeypatch):
    assert webhook.main(["show"]) == 0
    shown = capsys.readouterr().out
    assert shown.splitlines() == ["json|127.0.0.1|high|1 h|https://hive.example.com", "|"]
    assert webhook.main(["test"]) == 0
    assert endpoint.take()[0]["type"] == "test"
    alert(db, now)
    notify(db, now)
    webhook.main(["show"])
    assert capsys.readouterr().out.splitlines()[1].startswith("20")
    assert webhook.main(["reset"]) == 0
    assert "webhook_state" not in db.list_collection_names()
    monkeypatch.delenv("WEBHOOK_URL")
    assert webhook.main(["show"]) == 2


def test_rules_do_not_wait_for_the_webhook(db, now, endpoint, monkeypatch):
    endpoint.delay = 3
    monkeypatch.setattr(threatIntel, "_maybe_start_campaigns", lambda db: None)
    monkeypatch.setattr(threatIntel, "recompute_threats", lambda db: 0)
    attempts(db, now, 50)
    start = time.monotonic()
    threatIntel.main()
    assert time.monotonic() - start < 2.5
    assert db["alerts"].count_documents({"rule_id": "MLS008"}) == 50
    assert endpoint.messages == []
    while not db["webhook_state"].find_one({"_id": "status"}) and time.monotonic() - start < 20:
        time.sleep(0.1)
    assert [m["events"] for m in endpoint.take()] == [50]


def test_nothing_starts_without_a_webhook(db, now, endpoint, monkeypatch):
    started = []
    monkeypatch.setattr(threatIntel.subprocess, "Popen", lambda command, **kwargs: started.append(command))
    monkeypatch.setattr(threatIntel, "_maybe_start_campaigns", lambda db: None)
    attempts(db, now, 50)
    monkeypatch.delenv("WEBHOOK_URL")
    threatIntel.main()
    assert started == []
    monkeypatch.setenv("WEBHOOK_URL", endpoint.url)
    threatIntel.main()
    assert len(started) == 1
    assert "s3cr3t" not in " ".join(started[0])


def test_no_link_without_a_dashboard_address(db, now, endpoint, monkeypatch, tmp_path):
    monkeypatch.delenv("DASHBOARD_URL")
    monkeypatch.setattr(webhook, "FQDN_FILE", str(tmp_path / "missing"))
    alert(db, now)
    notify(db, now)
    assert endpoint.take()[0]["url"] == ""


def test_dashboard_address(tmp_path, monkeypatch):
    monkeypatch.delenv("DASHBOARD_URL", raising=False)
    path = tmp_path / "manager.fqdn"
    monkeypatch.setattr(webhook, "FQDN_FILE", str(path))
    assert webhook.dashboard_url() == ""
    for content, expected in [("hive.example.com\n", "https://hive.example.com"), ("10.0.0.1", "https://10.0.0.1"),
                              ("2001:db8::1", "https://[2001:db8::1]"), ("a b/c", "")]:
        path.write_text(content)
        assert webhook.dashboard_url() == expected
