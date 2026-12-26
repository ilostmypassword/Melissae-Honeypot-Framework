import json
from datetime import datetime, timedelta, timezone

import pytest

import file_drops
import log_parser
from conftest import REPO

T0 = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
A, B, C = "203.0.113.1", "203.0.113.2", "203.0.113.3"
HASH = "ab" * 32


def at(seconds):
    return (T0 + timedelta(seconds=seconds)).isoformat(timespec="microseconds")


class Sensor:
    def __init__(self, root):
        self.root, self.state = root, {}

    def write(self, name, line):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a") as f:
            f.write(line + "\n")

    def login(self, seconds, ip, pid):
        self.write("ssh/sshd.log", f"{at(seconds)} srv sshd[{pid}]: Accepted password for pi from {ip} port 4{pid} ssh2")

    def logout(self, seconds, pid):
        self.write("ssh/sshd.log", f"{at(seconds)} srv sshd[{pid}]: pam_unix(sshd:session): session closed for user pi")

    def command(self, seconds, ip, text):
        self.write("ssh/commands.log", f"{at(seconds)} | {ip} | pi | {text}")

    def sftp(self, seconds, pid, text):
        self.write("ssh/transfers.log", f"{at(seconds)} srv sftp-server[{pid}]: {text}")

    def drop(self, seconds, path, module="ssh", size=9, sha256=HASH, kind="script"):
        self.write("files/files.log", json.dumps({"ts": at(seconds), "module": module, "path": path, "size": size,
                                                  "sha256": sha256, "type": kind}))

    def parse(self, now=60, known=()):
        logs = []
        real = file_drops.parse_drops
        moment = T0 + timedelta(seconds=now)
        file_drops.parse_drops = lambda *args: real(*args, now=moment)
        try:
            logs = log_parser.parse_all_modules(str(self.root), {"ssh": 1, "ftp": 1, "telnet": 1}, self.state,
                                                known_files=lambda module: known)
        finally:
            file_drops.parse_drops = real
        self.state = json.loads(json.dumps(self.state))
        return [(e["ip"], e["path"]) for e in logs if e.get("kind") == "file"]


@pytest.fixture
def sensor(tmp_path):
    return Sensor(tmp_path)


def test_event_fields(sensor):
    sensor.login(0, A, 10)
    sensor.command(1, A, "sh setup")
    sensor.drop(2, "/tmp/x")
    events = log_parser.parse_all_modules(str(sensor.root), {"ssh": 1}, {})
    event, = [e for e in events if e.get("kind") == "file"]
    assert {k: event[k] for k in ("protocol", "ip", "action", "path", "user", "sha256", "size", "file_type")} == {
        "protocol": "ssh", "ip": A, "action": "File dropped", "path": "/tmp/x", "user": "pi", "sha256": HASH, "size": 9,
        "file_type": "script"}


def test_only_visitor_connected(sensor):
    sensor.login(0, A, 10)
    sensor.logout(5, 10)
    sensor.login(20, B, 11)
    sensor.drop(25, "/tmp/x")
    assert sensor.parse() == [(B, "/tmp/x")]


def test_named_in_a_command_when_several_are_connected(sensor):
    sensor.login(0, A, 10)
    sensor.login(1, B, 11)
    sensor.command(2, A, "ls -la; uname -a")
    sensor.command(3, B, "cat > /tmp/run.sh; chmod +x /tmp/run.sh")
    sensor.drop(4, "/tmp/run.sh")
    assert sensor.parse() == [(B, "/tmp/run.sh")]


@pytest.mark.parametrize("command", ["cat /tmp/my-x", "cat x.sh", "xx > /tmp/ax", "echo x-y"])
def test_a_longer_name_does_not_count(sensor, command):
    sensor.login(0, A, 10)
    sensor.login(1, B, 11)
    sensor.command(3, B, command)
    sensor.drop(4, "/tmp/x")
    assert sensor.parse() == []


def test_nobody_is_accused_without_proof(sensor, capsys):
    sensor.login(0, A, 10)
    sensor.login(1, B, 11)
    sensor.drop(4, "/tmp/hidden")
    for ip in (A, B):
        sensor.command(5, ip, "wget http://192.0.2.9/same")
    sensor.drop(6, "/tmp/same")
    sensor.drop(7, "/up/x", module="ftp")
    assert sensor.parse(now=20) == [] and len(sensor.state["drop_notes"]["waiting"]) == 3
    assert sensor.parse(now=120) == [] and not sensor.state["drop_notes"]["waiting"]
    assert "3 file(s) with no certain author" in capsys.readouterr().out


def test_a_command_logged_late_is_waited_for(sensor):
    sensor.login(0, A, 10)
    sensor.login(1, B, 11)
    sensor.drop(4, "/tmp/late")
    assert sensor.parse(now=10) == []
    sensor.command(3, A, "echo > /tmp/late")
    assert sensor.parse(now=20) == [(A, "/tmp/late")]
    assert sensor.parse(now=30) == []


def test_sftp_and_scp_uploads(sensor):
    sensor.login(0, A, 10)
    sensor.login(0, B, 11)
    sensor.sftp(1, 20, f"session opened for local user pi from [{A}]")
    sensor.sftp(1, 21, f"session opened for local user pi from [{B}]")
    sensor.sftp(2, 20, 'close "/tmp/a b" bytes read 0 written 9')
    sensor.sftp(2, 21, 'close "/tmp/part" bytes read 0 written 9')
    sensor.sftp(3, 21, 'posix-rename old "/tmp/part" new "/tmp/final"')
    sensor.drop(3, "/tmp/a b")
    sensor.drop(4, "/tmp/final")
    assert sensor.parse() == [(A, "/tmp/a b"), (B, "/tmp/final")]


def test_a_visitor_cannot_blame_an_address_that_never_logged_in(sensor):
    sensor.login(0, A, 10)
    sensor.sftp(1, 20, f"session opened for local user pi from [{C}]")
    sensor.sftp(2, 20, 'close "/tmp/x" bytes read 0 written 9')
    sensor.drop(3, "/tmp/x")
    assert sensor.parse() == [(A, "/tmp/x")]


def test_ftp_upload(sensor):
    line = '[pid {}] [data] OK UPLOAD: Client "{}", "{}", 9 bytes, 1.00Kbyte/sec'
    for pid, ip, path in ((5, A, "/d/x"), (6, B, "/y")):
        sensor.write("ftp/vsftpd.log", f'Mon Jun  1 10:00:01 2026 [pid {pid}] CONNECT: Client "{ip}"')
        sensor.write("ftp/vsftpd.log", "Mon Jun  1 10:00:02 2026 " + line.format(pid, ip, path))
    sensor.drop(2.4, "/data/d/x", module="ftp")
    sensor.drop(2.4, "/data/y", module="ftp")
    sensor.drop(2.4, "/data/y", module="ftp", size=10)
    assert sensor.parse() == [(A, "/data/d/x"), (B, "/data/y")]


def test_files_of_the_decoy_are_left_out(sensor):
    sensor.login(0, A, 10)
    sensor.drop(2, "/tmp/copy-of-ls")
    assert sensor.parse(known={HASH}) == []


def test_restart_closes_the_sessions(sensor):
    sensor.login(0, A, 10)
    sensor.write("ssh/sshd.log", f"{at(10)} srv sshd[1]: Server listening on 0.0.0.0 port 22.")
    sensor.login(20, B, 10)
    sensor.login(21, C, 12)
    sensor.logout(22, 12)
    sensor.drop(30, "/tmp/x")
    assert sensor.parse() == [(B, "/tmp/x")]


def test_broken_lines_do_not_stop_the_parser(sensor):
    sensor.login(0, A, 10)
    for line in ("", "{", "[]", '{"ts": 1}', json.dumps({"ts": "x", "module": "ssh", "path": "/a", "size": 1,
                                                         "sha256": HASH, "type": "text"})):
        sensor.write("files/files.log", line)
    sensor.sftp(1, 1, "session opened for local user")
    sensor.drop(2, "/tmp/ok")
    assert sensor.parse() == [(A, "/tmp/ok")]


def test_options_of_the_sftp_server_are_not_shown_as_typed(sensor):
    dockerfile = (REPO / "modules" / "ssh" / "Dockerfile").read_text()
    assert f"{log_parser.SFTP_SERVER}{log_parser.SFTP_OPTIONS}#" in dockerfile
    sensor.login(0, A, 10)
    sensor.command(1, A, log_parser.SFTP_SERVER + log_parser.SFTP_OPTIONS)
    events = log_parser.parse_all_modules(str(sensor.root), {"ssh": 1}, {})
    assert [e["action"] for e in events if e.get("kind") == "command"] == [log_parser.SFTP_SERVER]
