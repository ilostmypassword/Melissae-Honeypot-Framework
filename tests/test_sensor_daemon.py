import contextlib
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
