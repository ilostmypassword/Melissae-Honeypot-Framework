import contextlib
import io
import json
import sqlite3
import subprocess
import sys
import time

import pytest

import sensor_daemon
from conftest import REPO

EVENT = "2026-06-01 10:00:{:02d} | 203.0.113.40 | Connection established\n"


def wait_for(check, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(sqlite3.Error):
            if check():
                return True
        time.sleep(0.1)
    return False


@pytest.fixture
def daemon(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=s1",
                    "-keyout", str(tmp_path / "key"), "-out", str(tmp_path / "crt")], check=True, capture_output=True)
    (tmp_path / "logs" / "modbus").mkdir(parents=True)
    (tmp_path / "config.yml").write_text(json.dumps({
        "sensor_id": "s1", "logs_dir": "logs", "state_path": "state.json",
        "manager": {"url": "https://127.0.0.1:1", "ca_cert": "crt", "expected_cn": "manager"},
        "sensor": {"cert": "crt", "key": "key", "health_port": 0},
        "push": {"interval_seconds": 1, "batch_size": 500, "retry_max_seconds": 300},
        "buffer": {"db_path": "buffer.db", "max_size_mb": 16},
        "modules": {"modbus": {"enabled": True, "log_path": "modbus/modbus.log"}},
    }))
    process = subprocess.Popen([sys.executable, "-B", str(REPO / "sensor" / "daemon" / "sensor_daemon.py"),
                                "--config", str(tmp_path / "config.yml")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def pending():
        with contextlib.closing(sqlite3.connect(tmp_path / "buffer.db")) as conn:
            return conn.execute("SELECT COUNT(*) FROM pending_logs").fetchone()[0]

    process.log = tmp_path / "logs" / "modbus" / "modbus.log"
    process.pending = pending
    yield process
    process.kill()
    process.wait()


def test_events_are_still_read_while_the_manager_is_down(daemon):
    daemon.log.write_text(EVENT.format(1))
    assert wait_for(lambda: daemon.pending() == 1, 10)
    time.sleep(7)
    with daemon.log.open("a") as log:
        log.write(EVENT.format(2))
    assert wait_for(lambda: daemon.pending() == 2, 3)
    daemon.terminate()
    assert daemon.wait(5) == 0


@pytest.mark.parametrize("content", [b"not a database" * 100, b"SQLite format 3\0" + b"\xff" * 4096])
def test_a_damaged_buffer_is_replaced(tmp_path, content):
    path = tmp_path / "buffer.db"
    path.write_bytes(content)
    buffer = sensor_daemon.LogBuffer(str(path))
    buffer.insert([{"n": 1}])
    assert buffer.pending_count() == 1
    assert [p.read_bytes() for p in tmp_path.glob("buffer.db.damaged*")] == [content]


def test_a_buffer_damaged_while_running_is_replaced(tmp_path):
    path = tmp_path / "buffer.db"
    buffer = sensor_daemon.LogBuffer(str(path))
    buffer.insert([{"n": n} for n in range(5000)])
    with path.open("r+b") as f:
        f.write(b"\xff" * path.stat().st_size)
    with pytest.raises(sqlite3.DatabaseError) as failure:
        buffer.insert([{"n": n} for n in range(5000)])
    assert buffer.replace_if_damaged(failure.value)
    buffer.insert([{"n": 1}])
    assert buffer.pending_count() == 1
    assert not buffer.replace_if_damaged(sqlite3.OperationalError("database is locked"))


@pytest.mark.parametrize("action, module, targets, warned", [
    ("start", "all", ["melissae_proxy", "melissae_ssh", "melissae_web"], False),
    ("restart", "all", ["melissae_proxy", "melissae_ssh", "melissae_web"], False),
    ("stop", "all", ["melissae_cve_2025_55182", "melissae_proxy", "melissae_ssh", "melissae_web"], False),
    ("start", "ssh", ["melissae_ssh"], False),
    ("start", "cve-2025-55182", ["melissae_cve_2025_55182"], True),
    ("stop", "cve-2025-55182", ["melissae_cve_2025_55182"], False),
])
def test_remote_commands_leave_disabled_modules_stopped(monkeypatch, action, module, targets, warned):
    present = ["melissae_ssh", "melissae_web", "melissae_proxy", "melissae_cve_2025_55182",
               "melissae_guard", "melissae_mongo"]
    ran = []

    def run(cmd, **_):
        ran.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "\n".join(present) if cmd[1] == "ps" else "", "")

    monkeypatch.setattr(sensor_daemon.subprocess, "run", run)
    monkeypatch.setattr(sensor_daemon.HealthHandler, "enabled_modules", {"ssh": "", "http": "", "ftp": ""})
    handler = sensor_daemon.HealthHandler.__new__(sensor_daemon.HealthHandler)
    result = handler._exec_compose(["docker"], action, module)
    assert result["success"] and ("warning" in result) == warned
    assert ran[-1][1] == action and [arg for arg in ran[-1] if arg.startswith("melissae_")] == targets


@pytest.mark.parametrize("target, status", [({}, 200), ({"sensor_id": "s1"}, 200), ({"sensor_id": "s2"}, 409)])
def test_remote_commands_for_another_sensor_are_refused(monkeypatch, target, status):
    answers = []
    body = json.dumps({"action": "stop", "module": "all", **target}).encode()

    class Handler(sensor_daemon.HealthHandler):
        path, headers, rfile = "/command", {"Content-Length": str(len(body))}, io.BytesIO(body)
        sensor_state, compose_cmd = {"sensor_id": "s1"}, ["docker"]

        def __init__(self):
            pass

        def _is_manager(self):
            return True

        def _exec_compose(self, *args):
            return {"success": True}

        def _json_response(self, code, data):
            answers.append(code)

    Handler().do_POST()
    assert answers == [status]


def test_a_relay_left_behind_by_its_server_is_started(monkeypatch):
    started = []
    monkeypatch.setattr(sensor_daemon.subprocess, "run", lambda cmd, **_: started.append(cmd[-1]))
    lost = [{"container": "melissae_mysql", "status": "running"}, {"container": "melissae_mysql_relay", "status": "stopped"},
            {"container": "melissae_redis", "status": "stopped"}, {"container": "melissae_redis_relay", "status": "stopped"},
            {"container": "melissae_ssh", "status": "stopped"}]
    missing = sensor_daemon.start_lost_relays(lost, set())
    assert missing == {"melissae_mysql_relay"} and not started
    sensor_daemon.start_lost_relays(lost, missing)
    assert started == ["melissae_mysql_relay"]
    assert not sensor_daemon.start_lost_relays([{**c, "status": "running"} for c in lost], missing) and len(started) == 1
