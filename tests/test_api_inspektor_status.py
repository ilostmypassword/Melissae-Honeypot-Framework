import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

api = pytest.importorskip("api")


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch):
    api._forget_inspektor_status()
    yield
    api._forget_inspektor_status()


def test_hung_dns_is_bounded_and_cached(monkeypatch):
    real = socket.getaddrinfo

    def hang(host, *a, **k):
        if host == "melissae_inspektor":
            time.sleep(8)
        return real(host, *a, **k)

    monkeypatch.setattr(api.socket, "getaddrinfo", hang)
    monkeypatch.setattr(api, "INSPEKTOR_URL", "http://melissae_inspektor:8088")
    start = time.monotonic()
    status = api._inspektor_status(refresh=True)
    assert time.monotonic() - start < api.INSPEKTOR_DNS_TIMEOUT + 0.5
    assert status == {"enabled": False, "ready": False, "configured": False}
    start = time.monotonic()
    assert api._inspektor_status() == status
    assert time.monotonic() - start < 0.05

    client = api.app.test_client()
    start = time.monotonic()
    res = client.post("/api/inspektor/chat", json={"message": "hi"}, headers={"X-Melissae-Request": "1"})
    assert res.status_code == 503
    assert time.monotonic() - start < api.INSPEKTOR_DNS_TIMEOUT + 0.5


def test_reachable_inspektor(monkeypatch):
    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"status": "ok", "configured": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Health)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(api, "INSPEKTOR_URL", f"http://localhost:{server.server_port}")
        res = api.app.test_client().get("/api/inspektor/status?refresh=1")
        assert res.get_json() == {"enabled": True, "ready": True, "configured": True}
    finally:
        server.shutdown()


def test_stale_status_refreshes_in_background(monkeypatch):
    calls = []
    monkeypatch.setattr(api, "_probe_inspektor", lambda: calls.append(1) or dict(api._INSPEKTOR_DOWN))
    api._inspektor_status(refresh=True)
    api._inspektor_status_cache["expires"] = 0
    start = time.monotonic()
    assert api._inspektor_status().get("stale") is True
    assert time.monotonic() - start < 0.05
    deadline = time.monotonic() + 2
    while len(calls) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(calls) == 2
    time.sleep(0.05)
    assert "stale" not in api._inspektor_status()


def test_campaign_title_fallback_for_stored_campaigns():
    assert api._campaign_title({"name": "Shell dropper · bins.example.net"}) == {
        "kind": "Shell dropper", "focus": "bins.example.net"}
    assert api._campaign_title({"name": "Linked activity"}) == {"kind": "Linked activity", "focus": ""}
    assert api._campaign_title({"title": {"kind": "HTTP tool", "focus": "zgrab"}, "name": "x"}) == {
        "kind": "HTTP tool", "focus": "zgrab"}
    assert api._campaign_title({"title": {"kind": 3}, "name": None})["kind"] == "Linked activity"
