import json

import pytest
import requests

import sensor_daemon

API = "application/json"
NGINX = "text/html"


class Manager:
    def __init__(self, answer):
        self.answer = answer
        self.stored = []

    def push_batch(self, batch):
        logs = [json.loads(row[1]) for row in batch]
        status, content_type = self.answer(logs)
        if status == 200:
            self.stored += [log["n"] for log in logs]
            return
        response = requests.Response()
        response.status_code = status
        response.headers["Content-Type"] = content_type
        response.raise_for_status()


@pytest.fixture
def buffer(tmp_path):
    logs = sensor_daemon.LogBuffer(str(tmp_path / "buffer.db"))
    logs.insert([{"n": n} for n in range(20)])
    return logs


def drain(buffer, manager):
    for _ in range(50):
        if not buffer.pending_count():
            return
        list(sensor_daemon.drain_buffer(buffer, manager, 500))


def test_logs_are_sent_in_order(buffer):
    manager = Manager(lambda logs: (200, API))
    drain(buffer, manager)
    assert manager.stored == list(range(20))


def test_only_the_refused_log_is_dropped(buffer):
    manager = Manager(lambda logs: (400, API) if any(log["n"] == 7 for log in logs) else (200, API))
    drain(buffer, manager)
    assert manager.stored == [n for n in range(20) if n != 7]


def test_a_batch_too_large_for_nginx_is_split(buffer):
    manager = Manager(lambda logs: (413, NGINX) if len(logs) > 3 else (200, API))
    drain(buffer, manager)
    assert manager.stored == list(range(20))


@pytest.mark.parametrize("status", [400, 403, 429, 502, 503])
def test_logs_are_kept_when_the_manager_refuses_the_sensor(buffer, status):
    with pytest.raises(requests.HTTPError):
        drain(buffer, Manager(lambda logs: (status, NGINX)))
    assert buffer.pending_count() == 20


def test_an_expired_certificate_is_named_and_logs_leave_once_renewed(buffer):
    with pytest.raises(requests.HTTPError, match="expired or revoked"):
        drain(buffer, Manager(lambda logs: (400, NGINX)))
    manager = Manager(lambda logs: (200, API))
    drain(buffer, manager)
    assert manager.stored == list(range(20))
