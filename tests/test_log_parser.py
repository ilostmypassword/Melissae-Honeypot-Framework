import os

import pytest
import yaml

import log_parser
from conftest import REPO

SAMPLES = REPO / "tests" / "samples"
EXPECTED = yaml.safe_load((REPO / "tests" / "expected_events.yml").read_text(encoding="utf-8"))


def parse(module, logs_dir=SAMPLES, state=None):
    return log_parser.parse_all_modules(str(logs_dir), {module: "enabled"}, {} if state is None else state)


def test_every_module_has_a_sample():
    assert set(EXPECTED) == set(log_parser.MODULE_PARSERS), \
        "tests/expected_events.yml must list every module of MODULE_PARSERS"


@pytest.mark.parametrize("module", sorted(EXPECTED))
def test_sample(module):
    events = parse(module)
    assert all(len(event["hash"]) == 64 for event in events)
    assert all(f"{event['date']}T{event['hour']}" == event["timestamp"][:19] for event in events)
    derived = ("hash", "date", "hour")
    assert [{k: v for k, v in event.items() if k not in derived} for event in events] == EXPECTED[module]


def test_lines_are_read_once(tmp_path):
    log = tmp_path / "modbus" / "modbus.log"
    log.parent.mkdir()
    state = {}
    log.write_text("2026-06-01 10:00:00 | 203.0.113.40 | first\n2026-06-01 10:00:01 | 203.0.113.40 | sec")
    assert [e["action"] for e in parse("modbus", tmp_path, state)] == ["first"]
    assert parse("modbus", tmp_path, state) == []
    with log.open("a") as f:
        f.write("ond\n")
    assert [e["action"] for e in parse("modbus", tmp_path, state)] == ["second"]
    log.write_text("2026-06-01 10:00:02 | 203.0.113.40 | new\n")
    assert [e["action"] for e in parse("modbus", tmp_path, state)] == ["new"]


@pytest.mark.parametrize("module", sorted(EXPECTED))
def test_garbage_is_ignored(tmp_path, module):
    for sample in SAMPLES.rglob("*.log"):
        target = tmp_path / sample.relative_to(SAMPLES)
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(b"\n\xff\xfe\x00garbage | | |\n" + b"9" * 5000 + b"\n")
    assert parse(module, tmp_path) == []


def test_a_clock_moved_back_does_not_read_the_log_twice(tmp_path):
    log = tmp_path / "ssh" / "sshd.log"
    log.parent.mkdir()
    log.write_bytes((SAMPLES / "ssh" / "sshd.log").read_bytes())
    state = {}
    assert parse("ssh", tmp_path, state)
    os.utime(log, (1, 1))
    assert parse("ssh", tmp_path, state) == []


@pytest.mark.parametrize("logged, path", [
    (r"/caf\xC3\xA9", "/café"),
    (r"/%C3%A9?q=\xE2\x82\xAC", "/%C3%A9?q=€"),
    (r"/latin\xE9", r"/latin\xe9"),
    (r"/a\x22b\x5Cc", r'/a"b\c'),
    (r"/a\x16\x00b", r"/a\x16\x00b"),
])
def test_http_paths_are_read_as_utf8(tmp_path, logged, path):
    log = tmp_path / "web" / "access.log"
    log.parent.mkdir()
    log.write_text(f'203.0.113.5 - - [01/Jun/2026:10:00:00 +0000] "GET {logged} HTTP/1.1" 404 0 "-" "{logged}"\n')
    event, = parse("http", tmp_path)
    assert (event["path"], event["user-agent"]) == (path, path)


@pytest.mark.parametrize("module, source, login", [
    ("ssh", "ssh/sshd.log", "sshd[7]: Accepted password for root from 203.0.113.9 port 4000 ssh2"),
    ("telnet", "telnet/auth.log", "login[7]: ROOT LOGIN  on '/dev/pts/0' from '203.0.113.9'"),
    ("cve-2026-24061", "telnetd/auth.log", "login[7]: ROOT LOGIN  on '/dev/pts/0' from '203.0.113.9'")])
def test_commands_grouped_by_rsyslog_are_all_counted(tmp_path, module, source, login):
    log = tmp_path / source
    log.parent.mkdir()
    log.write_text(f"2026-06-01T09:00:00.100000+00:00 srv {login}\n")
    log.with_name("commands.log").write_text(
        "2026-06-01T09:00:01.500000+00:00 | 203.0.113.9 | root | uptime\n"
        "2026-06-01T09:00:04.500000+00:00 | message repeated 3 times: [ 203.0.113.9 | root | uptime]\n"
        "2026-06-01T09:00:05.500000+00:00 | message repeated 9999999 times: [ 203.0.113.9 | root | w]\n"
        "2026-06-01T09:00:06.500000+00:00 | message repeated 2 times: [ broken\n")
    commands = [e for e in parse(module, tmp_path) if e.get("kind") == "command"]
    assert [e["action"] for e in commands] == ["uptime"] * 4 + ["w"] * log_parser.MAX_REPEATED
    # The manager tells identical events apart by their rank
    assert len({(e["timestamp"], e.get("occurrence")) for e in commands}) == len(commands)


@pytest.mark.parametrize("module, source", [("telnet", "telnet/auth.log"), ("cve-2026-24061", "telnetd/auth.log")])
@pytest.mark.parametrize("stamp", ["2026-13-45T99:99:99.000000+00:00", "0001-01-01T00:00:00.000000+14:00"])
def test_a_line_with_a_wrong_date_does_not_lose_the_others(tmp_path, module, source, stamp):
    failed = "{} host login[{}]: FAILED LOGIN (1) on '/dev/pts/0' from '203.0.113.7' FOR 'root', Authentication failure\n"
    log = tmp_path / source
    log.parent.mkdir()
    log.write_text(failed.format("2026-06-01T10:00:00.000000+00:00", 1) + failed.format(stamp, 2)
                   + f"{stamp} host login[3]: pam_audit(login:auth): attempt from=203.0.113.7 user=61 secret=62\n"
                   + failed.format("2026-06-01T10:00:02.000000+00:00", 4))
    assert [e["timestamp"][17:19] for e in parse(module, tmp_path)] == ["00", "02"]
