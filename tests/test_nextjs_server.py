import http.client
import importlib.util
import json
import socket
import threading
import time

import pytest

import log_parser
from conftest import REPO

SERVER = REPO / "modules" / "cve" / "CVE-2025-55182" / "server" / "server.py"
CVE = "CVE-2025-55182"


@pytest.fixture
def decoy(tmp_path, monkeypatch):
    log = tmp_path / "nextjs" / "access.log"
    monkeypatch.setenv("NEXTJS_LOG_FILE", str(log))
    monkeypatch.setenv("DECOY_BRAND", "Acme <Labs>")
    spec = importlib.util.spec_from_file_location("nextjs_server", SERVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.open_log()
    module.shell = module.Shell()
    server = module.Server(("127.0.0.1", 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    module.port = server.server_address[1]
    module.logs_dir = tmp_path
    module.events = lambda: [json.loads(line) for line in log.read_text().splitlines()]
    yield module
    server.shutdown()
    server.server_close()
    module.shell.control.close()


def ask(decoy, method="GET", path="/", body=None, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", decoy.port, timeout=10)
    try:
        connection.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        response = connection.getresponse()
        return response, response.read().decode()
    finally:
        connection.close()


def raw(decoy, data):
    with socket.create_connection(("127.0.0.1", decoy.port), timeout=10) as s:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: s.recv(65536), b""))


def test_home_looks_like_next(decoy):
    response, page = ask(decoy)
    assert response.status == 200
    assert response.headers["X-Powered-By"] == "Next.js"
    assert response.headers["Server"] is None
    assert "Acme &lt;Labs&gt;" in page and "self.__next_f" in page
    for path in decoy.CHUNKS:
        assert path in page
        assert ask(decoy, path=path)[0].status == 200
    assert ask(decoy, path="/admin")[0].status == 404


def test_probe_is_answered_and_tagged(decoy):
    response, text = ask(decoy, "POST", body='["$1:a:a"]', Next_Action="x")
    assert response.status == 500
    assert response.headers["Content-Type"] == "text/x-component"
    assert '1:E{"digest":"' in text
    events = log_parser.parse_all_modules(str(decoy.logs_dir), {"cve-2025-55182": "enabled"}, {})
    assert [(e["action"], e["status"], e["cve"]) for e in events] == [("POST", 500, CVE)]


def test_unknown_action_and_login_are_not_tagged(decoy):
    assert ask(decoy, "POST", body="[]", Next_Action="x")[0].status == 404
    assert ask(decoy, "POST", body="email=a%40b.c&password=x$1")[0].status == 200
    events = log_parser.parse_all_modules(str(decoy.logs_dir), {"cve-2025-55182": "enabled"}, {})
    assert len(events) == 2 and not any("cve" in e for e in events)


def inert(note):
    return json.dumps({"ref": "$1:inert:x", "note": note})


def run(decoy, note):
    response, text = ask(decoy, "POST", body=inert(note))
    assert response.status == 500
    return json.loads(text.split("1:E", 1)[1])["digest"]


def test_commands_run_and_answer(decoy, tmp_path):
    assert run(decoy, "execSync('echo hello; echo world')") == "hello\nworld\n"
    assert run(decoy, "spawnSync('sh', ['-c', 'echo $PORT'])") == "80\n"
    assert run(decoy, "execSync('missing-tool')").endswith("not found\n")
    assert run(decoy, "spawnSync('missing-tool')") == "No such file or directory\n"
    run(decoy, f"execSync('touch {tmp_path}/kept')")
    assert run(decoy, f"execSync('ls {tmp_path}/kept')") == f"{tmp_path}/kept\n"
    events = log_parser.parse_all_modules(str(decoy.logs_dir), {"cve-2025-55182": "enabled"}, {})
    commands = [e for e in events if e.get("kind") == "command"]
    assert [e["action"] for e in commands][:2] == ["echo hello; echo world", "sh -c echo $PORT"]
    assert all(e["user"] == "nextjs" and e["cve"] == CVE for e in commands)


def test_output_in_the_redirect(decoy):
    note = "execSync('echo a b'); `NEXT_REDIRECT;push;/x?r=${v};307;`"
    response, _ = ask(decoy, "POST", body=inert(note))
    assert response.status == 303
    assert response.headers["x-action-redirect"] == "/x?r=a%20b;push"


def test_event_is_logged_before_the_command_ends(decoy):
    decoy.COMMAND_SECONDS = 1
    seen = []
    original = decoy.shell.run
    decoy.shell.run = lambda calls: (seen.extend(decoy.events()), original(calls))[1]
    start = time.monotonic()
    assert run(decoy, "execSync('echo first; sleep 30')") == "first\n"
    assert time.monotonic() - start < 5
    assert [e["command"] for e in seen] == ["echo first; sleep 30"]


def test_output_is_limited(decoy):
    assert len(run(decoy, "execSync('yes')")) == decoy.COMMAND_OUTPUT


def test_other_code_is_only_recorded(decoy):
    assert run(decoy, "process.version").isdigit()
    assert "process.version" in decoy.events()[0]["command"]


def test_chunked_and_truncated_bodies_are_logged(decoy):
    head = b"POST / HTTP/1.1\r\nHost: x\r\n"
    assert b" 500 " in raw(decoy, head + b'Transfer-Encoding: chunked\r\n\r\na\r\n["$1:a:a"]\r\n0\r\n\r\n')
    assert b" 400 " in raw(decoy, head + b'Content-Length: 500\r\n\r\n["$1:a:a"]')
    assert b" 413 " in raw(decoy, head + b"Content-Length: 99999999\r\n\r\n")
    assert [e["body"] for e in decoy.events()] == ['["$1:a:a"]', '["$1:a:a"]', ""]


@pytest.mark.parametrize("data", [b"\x16\x03\x01garbage\r\n\r\n", b"NOPE / HTTP/1.1\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n", b"GET /\r\n\r\n"])
def test_errors_do_not_reveal_python(decoy, data):
    answer = raw(decoy, data)
    assert answer.startswith(b"HTTP/1.1 400 Bad Request\r\n")
    assert b"ython" not in answer
    assert decoy.events()[0]["status"] == 400


def test_binary_probe_is_refused_at_once_and_stays_readable(decoy):
    for data in (b"\x16\x03\x01\x00\x05\xff", b"\x00\x01", b"HELP"):
        with socket.create_connection(("127.0.0.1", decoy.port), timeout=3) as s:
            s.sendall(data)
            assert s.recv(100).startswith(b"HTTP/1.1 400 Bad Request\r\n")
    events = log_parser.parse_all_modules(str(decoy.logs_dir), {"cve-2025-55182": "enabled"}, {})
    assert [(e["action"], e["path"]) for e in events] == [
        ("INVALID", "\\x16\\x03\\x01\\x00\\x05\\xff"), ("INVALID", "\\x00\\x01"), ("INVALID", "HELP")]


def test_request_sent_in_pieces_is_served(decoy):
    with socket.create_connection(("127.0.0.1", decoy.port), timeout=5) as s:
        for part in (b"\r\n", b"G", b"ET / HT", b"TP/1.1\r\nHost: x\r\n\r\n"):
            s.sendall(part)
            time.sleep(0.1)
        assert s.recv(100).startswith(b"HTTP/1.1 200 OK\r\n")


def test_a_bad_request_does_not_repeat_the_previous_one(decoy):
    body = b'["$1:a:a"]'
    raw(decoy, b"POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s\x01bad\r\n" % (len(body), body))
    assert [(e["method"], e["path"], e["exploit"]) for e in decoy.events()] == [
        ("POST", "/first", True), ("INVALID", "\x01bad", False)]


def test_other_methods_are_not_malformed(decoy):
    assert [ask(decoy, m)[0].status for m in ("PROPFIND", "TRACE", "M-SEARCH")] == [405] * 3
    assert b" 404 " in raw(decoy, "GET /café HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert decoy.events()[-1]["path"] == "/café"


def test_one_client_cannot_block_the_others(decoy):
    flood = [socket.create_connection(("127.0.0.1", decoy.port)) for _ in range(80)]
    try:
        connection = http.client.HTTPConnection("127.0.0.1", decoy.port, timeout=10, source_address=("127.0.0.2", 0))
        connection.request("GET", "/")
        assert connection.getresponse().status == 200
        connection.close()
    finally:
        for s in flood:
            s.close()


@pytest.mark.parametrize("payload, calls", [
    ("execSync('id')", [["/bin/sh", "-c", "id"]]),
    ('exec("echo a; echo b")', [["/bin/sh", "-c", "echo a; echo b"]]),
    ("execSync('id', 'x')", [["/bin/sh", "-c", "id"]]),
    ("spawnSync('sh', ['-c', 'id'])", [["sh", "-c", "id"]]),
    ("execSync('echo \\'a\\'')", [["/bin/sh", "-c", "echo 'a'"]]),
    ("execSync('a\\\\')", [["/bin/sh", "-c", "a\\"]]),
    ("execSync('open\\')", []),
    ("nothing here", []),
])
def test_attempted_commands(decoy, payload, calls):
    assert decoy.attempted_commands(payload) == calls


def test_escaped_payload(decoy):
    payload = decoy.plain_payload(rb'{"a":"\u00241:a:a","b":"\ud800","c":"x(\"id\")\\n"}')
    assert decoy.FLIGHT_REFERENCE.search(payload)
    payload.encode()


def test_broken_lines_are_ignored(tmp_path):
    log = tmp_path / "nextjs" / "access.log"
    log.parent.mkdir()
    row = {"ts": "2026-06-01T10:00:00.000000+00:00", "ip": "203.0.113.9", "status": 500, "method": "POST",
           "path": "/", "exploit": True, "command": "id\n\n uname"}
    log.write_text("\n".join(["[]", "3", '{"ts":1}', json.dumps(row)]) + "\n")
    events = log_parser.parse_all_modules(str(tmp_path), {"cve-2025-55182": "enabled"}, {})
    assert [e["action"] for e in events] == ["POST", "id ; uname"]


def test_hostile_payload_is_parsed_quickly(decoy):
    start = time.monotonic()
    for body in (b"exec('" * 170000, b"$1:" * 340000, b"exec(['a'," * 100000, b"\\" * 1000000,
                 b"NEXT_REDIRECT;push;" * 50000,
                 b"exec('" + b"\\a" * 500000, b"exec('" + b"\\\\" * 250000, b"NEXT_REDIRECT;push;${" * 50000,
                 b"$" * 1000000, b"$" + b"a" * 1000000):
        payload = decoy.plain_payload(body)
        decoy.FLIGHT_REFERENCE.search(payload)
        decoy.attempted_commands(payload)
        decoy.REDIRECT.search(payload)
        decoy.JS_CODE.search(payload)
    assert time.monotonic() - start < 5
