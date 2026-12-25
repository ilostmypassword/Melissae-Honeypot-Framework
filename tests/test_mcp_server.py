import importlib.util
import json
import socket
import threading
import time

import pytest

import log_parser
from conftest import REPO
from test_nextjs_server import ask, raw

SERVER = REPO / "modules" / "mcp" / "server" / "server.py"
BAIT, SECRET = "svc-report", "Tidal-Copper-41"
CLIENT = {"name": "probe", "version": "3.1"}
JSON = {"Content_Type": "application/json", "Accept": "application/json, text/event-stream"}


@pytest.fixture
def decoy(tmp_path, monkeypatch):
    log = tmp_path / "mcp" / "access.log"
    for key, value in {"MCP_LOG_FILE": str(log), "DECOY_BRAND": "Acme Labs", "BAIT_NAME": BAIT,
                       "BAIT_SECRET": SECRET}.items():
        monkeypatch.setenv(key, value)
    spec = importlib.util.spec_from_file_location("mcp_server", SERVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.open_log()
    server = module.Server(("127.0.0.1", 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    module.port = server.server_address[1]
    module.parsed = lambda: log_parser.parse_all_modules(str(tmp_path), {"mcp": "enabled"}, {})
    yield module
    server.shutdown()
    server.server_close()


def rpc(decoy, method, params=None, **extra):
    message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}, **extra}
    response, text = ask(decoy, "POST", "/mcp", json.dumps(message), **JSON)
    return response.status, json.loads(text) if text else None


def call(decoy, tool, **arguments):
    result = rpc(decoy, "tools/call", {"name": tool, "arguments": arguments})[1]["result"]
    return result["isError"], "\n".join(part["text"] for part in result["content"])


def test_session_from_handshake_to_bait(decoy):
    status, reply = rpc(decoy, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                              "clientInfo": CLIENT})
    assert status == 200 and reply["result"]["protocolVersion"] == "2025-06-18"
    tools = rpc(decoy, "tools/list")[1]["result"]["tools"]
    assert [tool["name"] for tool in tools] == list(decoy.TOOLS)
    assert SECRET not in json.dumps(tools)
    error, text = call(decoy, "read_file", path="inventory.ini")
    assert not error and BAIT in text and SECRET in text
    events = decoy.parsed()
    assert [(e["protocol"], e["action"], e.get("kind"), e.get("bait"), e["client"]) for e in events] == [
        ("mcp", "initialize", None, None, "probe 3.1"), ("mcp", "tools/list", None, None, "probe 3.1"),
        ("mcp", 'read_file {"path": "inventory.ini"}', "command", BAIT, "probe 3.1")]


def test_every_tool_answers(decoy):
    assert call(decoy, "list_tables") == (False, "customers\ninvoices\njobs\nstaff")
    assert len(json.loads(call(decoy, "run_query", sql="SELECT * FROM customers LIMIT 3")[1])) == 3
    assert json.loads(call(decoy, "run_query", sql="select count(*) from staff")[1]) == [{"count": 24}]
    assert "inventory.ini" in call(decoy, "list_files")[1]
    assert BAIT in call(decoy, "list_servers")[1]
    assert call(decoy, "read_file", path=f"{decoy.ROOT}/README.md")[0] is False


@pytest.mark.parametrize("tool, arguments", [
    ("run_query", {"sql": "DROP TABLE staff"}),
    ("run_query", {"sql": "select * from secrets"}),
    ("run_query", {}),
    ("run_query", {"sql": ["x"], "limit": "many"}),
    ("read_file", {"path": "/etc/passwd"}),
    ("read_file", {"path": "../../etc/passwd"}),
    ("list_files", {"path": "nowhere"}),
    ("no_such_tool", {"x": 1}),
])
def test_refused_calls_are_errors_and_logged(decoy, tool, arguments):
    error, text = call(decoy, tool, **arguments)
    assert error and "root:" not in text and SECRET not in text
    event = decoy.parsed()[0]
    assert event["kind"] == "command" and event["action"].startswith(tool) and "bait" not in event


@pytest.mark.parametrize("body, code", [
    ("", -32700), ("{", -32700), ("[" * 200000, -32700), ("[]", -32602), ('{"a":1}', -32602), ("\udcff", -32700),
    ('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"x":"\\ud800"}}', None),
    ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":{},"arguments":3}}', None),
])
def test_invalid_messages_never_break_the_server(decoy, body, code):
    response, text = ask(decoy, "POST", "/mcp", body.encode("utf-8", "surrogateescape"), **JSON)
    assert json.loads(text)["error"]["code"] == (code or -32602)
    assert response.status == (400 if code else 200)
    assert rpc(decoy, "ping")[1]["result"] == {}


def test_http_errors(decoy):
    assert ask(decoy)[0].status == 404
    assert ask(decoy, "GET", "/mcp")[0].status == 406
    assert ask(decoy, "POST", "/mcp", "{}", Content_Type="text/plain")[0].status == 400
    assert ask(decoy, "POST", "/mcp/", "{}", Host="a\tb")[0].headers["location"] == "http://ab/mcp"
    assert ask(decoy, "POST", "/messages/?session_id=" + "0" * 32, "{}")[0].status == 404
    big = b"POST /mcp HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999\r\n\r\n"
    assert raw(decoy, big).startswith(b"HTTP/1.1 413")
    assert b"Invalid HTTP request" in raw(decoy, b"\x16\x03\x01\r\n\r\n")
    assert {e["protocol"] for e in decoy.parsed()} == {"http"}


def read_until(s, marker):
    data = b""
    while marker not in data:
        part = s.recv(65536)
        assert part, data
        data += part
    return data


def test_legacy_stream(decoy):
    with socket.create_connection(("127.0.0.1", decoy.port), timeout=10) as s:
        s.sendall(b"GET /sse HTTP/1.1\r\nHost: a\r\n\r\n")
        endpoint = read_until(s, b"session_id=")
        endpoint += b"" if endpoint.endswith(b"\r\n\r\n") else s.recv(4096)
        path = endpoint.split(b"data: ")[1].split(b"\r\n")[0].decode()
        message = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_tables"}}
        response, text = ask(decoy, "POST", path, json.dumps(message), **JSON)
        assert (response.status, text) == (202, "Accepted")
        assert b"customers" in read_until(s, b"isError")
    assert [e["action"] for e in decoy.parsed()] == ["Stream opened", "list_tables"]


def test_streams_are_bounded(decoy):
    sockets = []
    try:
        for _ in range(decoy.MAX_STREAMS_PER_IP + 3):
            s = socket.create_connection(("127.0.0.1", decoy.port), timeout=10)
            s.sendall(b"GET /sse HTTP/1.1\r\nHost: a\r\n\r\n")
            sockets.append(s)
        deadline = time.monotonic() + 5
        while len(decoy.streams.queues) < decoy.MAX_STREAMS_PER_IP and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.2)
        assert len(decoy.streams.queues) == decoy.MAX_STREAMS_PER_IP
        assert rpc(decoy, "ping")[0] == 200
    finally:
        for s in sockets:
            s.close()


def test_secrets_leave_the_environment(decoy):
    assert not {"BAIT_NAME", "BAIT_SECRET", "DECOY_BRAND"} & set(decoy.os.environ)
