import json
import socket
import ssl
import subprocess
import sys
import threading

import pytest

import sensor_daemon
import sensor_link


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pki")

    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=folder)

    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
            "-subj", "/CN=Example Authority", "-keyout", "ca.key", "-out", "ca.crt")
    for name in ("dmz-1", "manager.example.org", "dmz-2"):
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", f"/CN={name}",
                "-keyout", f"{name}.key", "-out", f"{name}.csr")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                "-days", "2", "-out", f"{name}.crt")
    return folder


@pytest.fixture
def sensor(pki, monkeypatch):
    monkeypatch.setattr(sensor_daemon.ipaddress, "ip_address",
                        lambda text: type("Address", (), {"is_loopback": False})())
    servers = []

    def start(manager_url="https://192.0.2.1:8443"):
        config = {"sensor_id": "dmz-1", "manager": {"url": manager_url, "ca_cert": str(pki / "ca.crt"),
                                                     "expected_cn": "manager.example.org"},
                  "sensor": {"cert": str(pki / "dmz-1.crt"), "key": str(pki / "dmz-1.key"), "health_port": 0}}
        server = sensor_daemon.start_health_server(config, {"sensor_id": "dmz-1", "status": "healthy"})
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def scan(port, name=None, version=None):
    seen = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version:
        ctx.maximum_version = version
    with socket.create_connection(("127.0.0.1", port), timeout=5) as plain:
        try:
            with ctx.wrap_socket(plain, server_hostname=name) as sock:
                seen.append(sock.getpeercert(binary_form=True))
        except ssl.SSLError as e:
            return e.reason, seen
    return None, seen


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
@pytest.mark.parametrize("name", [None, "dmz-1", "example.org", "0123456789abcdef0123456789abcdef.internal"])
def test_a_scan_does_not_see_the_certificate(sensor, name, version):
    reason, seen = scan(sensor(), name, version)
    assert not seen
    assert reason == "TLSV1_UNRECOGNIZED_NAME"


def ask(pki, port, sensor_id="dmz-1", method="GET", path="/health", body=None):
    ctx = sensor_link.create_ssl_context(str(pki / "manager.example.org.crt"), str(pki / "manager.example.org.key"),
                                         str(pki / "ca.crt"))
    return sensor_link.ask("127.0.0.1", port, sensor_id, str(pki / "ca.crt"), ctx, method, path, body)


def test_the_manager_is_answered_from_any_address(sensor, pki):
    status, raw = ask(pki, sensor())
    assert (status, json.loads(raw)["sensor_id"]) == (200, "dmz-1")


# A manager from before 2.17 asks for the address of the sensor, or for nothing
@pytest.mark.parametrize("name", [None, "sensor.example.org"])
def test_an_older_manager_is_known_by_its_address(sensor, name):
    reason, seen = scan(sensor("https://127.0.0.1:8443"), name, ssl.TLSVersion.TLSv1_2)
    assert reason != "TLSV1_UNRECOGNIZED_NAME"
    assert not seen     # it has no certificate of the manager


def test_another_sensor_of_the_same_authority_is_not_taken_for_this_one(sensor, pki, monkeypatch):
    port = sensor()
    monkeypatch.setattr(sensor_link, "control_name", lambda ca, name: sensor_daemon.control_name(ca, "dmz-1"))
    with pytest.raises(ValueError, match="another sensor: 'dmz-1'"):
        ask(pki, port, "dmz-2")


def test_both_sides_make_the_same_name(pki):
    names = {module.control_name(str(pki / "ca.crt"), name) for module in (sensor_daemon, sensor_link)
             for name in ("dmz-1", "dmz-2")}
    assert len(names) == 2


@pytest.mark.parametrize("port, last", [(None, "403"), (1, "000")])
def test_the_command_line_prints_the_answer_then_the_status(sensor, pki, port, last):
    # No Docker in the tests: the sensor refuses the command, the manager still reads why
    port = port or sensor()
    out = subprocess.run([sys.executable, sensor_link.__file__, "--host", "127.0.0.1", "--port", str(port),
                          "--sensor", "dmz-1", "--cert", str(pki / "dmz-2.crt"), "--key", str(pki / "dmz-2.key"),
                          "--cacert", str(pki / "ca.crt"), "status", "all"], capture_output=True, text=True, timeout=30).stdout
    assert out.splitlines()[-1] == last
