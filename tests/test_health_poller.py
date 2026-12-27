import http.server
import json
import ssl
import subprocess
import threading
import time

import pytest

import health_poller
import sensor_link

HEALTH = {"sensor_id": "s1", "status": "healthy", "modules": []}


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    folder = tmp_path_factory.mktemp("certs")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=s1",
                    "-keyout", str(folder / "key"), "-out", str(folder / "crt")], check=True, capture_output=True)
    return str(folder / "crt"), str(folder / "key")


@pytest.fixture
def poll(certs, monkeypatch):
    monkeypatch.setattr(health_poller, "CA_CERT", certs[0])
    servers, seen = [], []

    def start(answer):
        class Sensor(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                answer(self)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sensor)
        server.daemon_threads = True
        server.handle_error = lambda *args: None
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(*certs)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        client = sensor_link.create_ssl_context(*certs, certs[0])
        return health_poller.poll_sensor({"sensor_id": "s1", "host": "127.0.0.1", "status": "healthy",
                                          "health_port": server.server_address[1]}, client)

    start.seen = seen
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def send(handler, status, body=b"", **headers):
    handler.send_response(status)
    for name, value in {"Content-Length": len(body), **headers}.items():
        handler.send_header(name, str(value))
    handler.end_headers()
    handler.wfile.write(body)


def test_a_healthy_sensor_is_reported(poll):
    result = poll(lambda handler: send(handler, 200, json.dumps(HEALTH).encode()))
    assert (result["status"], result["error"]) == ("healthy", None)


def test_the_answer_of_another_sensor_is_refused(poll):
    result = poll(lambda handler: send(handler, 200, json.dumps({**HEALTH, "sensor_id": "s2"}).encode()))
    assert result["status"] == "unreachable"
    assert "another sensor: s2" in result["error"]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_refused(poll, status):
    def answer(handler):
        if handler.path == "/health":
            send(handler, status, Location="/elsewhere")
        else:
            send(handler, 200, json.dumps(HEALTH).encode())

    assert poll(answer)["status"] == "unreachable"
    assert poll.seen == ["/health"]


@pytest.mark.parametrize("start", [b"HTTP/1.0 200 OK\r\nContent-Length: 1000\r\n\r\n", b"HTTP/1.0 200 OK\r\nX: "])
def test_an_answer_sent_drop_by_drop_does_not_hold_the_poller(poll, monkeypatch, start):
    monkeypatch.setattr(health_poller, "TIMEOUT", 1)

    def answer(handler):
        handler.wfile.write(start)
        for _ in range(40):
            handler.wfile.write(b" ")
            handler.wfile.flush()
            time.sleep(0.2)

    started = time.monotonic()
    result = poll(answer)
    assert (result["status"], result["error"]) == ("unreachable", "the sensor answers too slowly")
    assert time.monotonic() - started < 3


def test_an_oversized_report_is_refused(poll):
    body = b"[" + b"1," * sensor_link.ANSWER_MAX_BYTES + b"1]"
    assert poll(lambda handler: send(handler, 200, body))["status"] == "unreachable"
