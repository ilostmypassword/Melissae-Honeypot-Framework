import importlib.util
import json
import socket
import threading
import time

import pytest

import log_parser
from conftest import REPO
from test_nextjs_server import ask, raw
from test_web_lures import WORDS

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


# Names are drawn: a test asks for what a tool does
def named(decoy, function):
    return next(name for name, tool in decoy.TOOLS.items() if tool[0].__name__ == function)


def parameters(decoy, function):
    return list(decoy.TOOLS[named(decoy, function)][2])


def use(decoy, function, *values):
    return call(decoy, named(decoy, function), **dict(zip(parameters(decoy, function), values)))


def test_session_from_handshake_to_bait(decoy):
    status, reply = rpc(decoy, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                              "clientInfo": CLIENT})
    assert status == 200 and reply["result"]["protocolVersion"] == "2025-06-18"
    tools = rpc(decoy, "tools/list")[1]["result"]["tools"]
    assert [tool["name"] for tool in tools] == list(decoy.TOOLS)
    assert SECRET not in json.dumps(tools)
    given = next(name for name, data in decoy.FILES.items() if SECRET in str(data))
    error, text = use(decoy, "read_file", given)
    assert not error and BAIT in text and SECRET in text
    shown = f'{named(decoy, "read_file")} {json.dumps({parameters(decoy, "read_file")[0]: given})}'
    events = decoy.parsed()
    assert [(e["protocol"], e["action"], e.get("kind"), e.get("bait"), e["client"]) for e in events] == [
        ("mcp", "initialize", None, None, "probe 3.1"), ("mcp", "tools/list", None, None, "probe 3.1"),
        ("mcp", shown, "command", BAIT, "probe 3.1")]


def test_every_tool_answers(decoy):
    names = decoy.COMPANY.names
    error, tables = use(decoy, "list_tables")
    assert not error and set(names.values()) <= set(tables.split("\n"))
    assert len(json.loads(use(decoy, "run_query", f"SELECT * FROM {names['customers']} LIMIT 3")[1])) == 3
    staff = len(decoy.COMPANY.rows["staff"])
    assert json.loads(use(decoy, "run_query", f"select count(*) from {names['staff']}")[1]) == [{"count(*)": staff}]
    assert use(decoy, "list_files")[0] is False and BAIT in use(decoy, "list_servers")[1]
    assert use(decoy, "read_file", f"{decoy.ROOT}/{sorted(decoy.FILES)[0]}")[0] is False


def test_a_query_gets_what_it_asks_for(decoy):
    def query(sql):
        return json.loads(use(decoy, "run_query", sql)[1])
    table = decoy.COMPANY.names["customers"]
    key, other, *_ = decoy.TABLES[table][0]
    rows = decoy.TABLES[table][:decoy.MAX_ROWS]
    assert query("SELECT 1 AS one") == [{"one": 1}]
    assert query(f"SELECT {other} FROM {table}") == [{other: row[other]} for row in rows]
    assert query(f"SELECT {other} FROM {table} WHERE {key} = {rows[1][key]}") == [{other: rows[1][other]}]
    assert query(f"SELECT * FROM {table} WHERE {key} = -1") == []
    assert query(f"SELECT max({key}) AS top FROM {table}") == [{"top": max(row[key] for row in decoy.TABLES[table])}]
    for name in decoy.TABLES:
        assert query(f"SELECT * FROM {name}") == json.loads(json.dumps(decoy.TABLES[name][:decoy.MAX_ROWS]))


@pytest.mark.parametrize("sql, answer", [
    ("SELECT * FROM nowhere", "no such table: nowhere"),
    ("SELECT missing", "no such column: missing"),
    ("SELECT 1; SELECT 2", "one statement at a time"),
    ("DELETE FROM {table}", "attempt to write a readonly database"),
    ("DROP TABLE {table}", "attempt to write a readonly database"),
    ("ATTACH '/etc/passwd' AS other", "not authorized"),
    ("PRAGMA query_only = 0", "not authorized"),
    ("PRAGMA database_list", "not authorized"),
    ("SELECT load_extension('/tmp/x')", "not authorized"),
    ("SELECT zeroblob(999999999)", "too big"),
    ("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT hex(zeroblob(40000)) FROM n", "too big"),
])
def test_the_database_refuses_by_itself(decoy, sql, answer):
    table = decoy.COMPANY.names["customers"]
    decoy.MAX_ROWS = 500
    error, text = use(decoy, "run_query", sql.format(table=table), 500)
    assert error and answer in text
    assert len(json.loads(use(decoy, "run_query", f"SELECT * FROM {table}", 3)[1])) == 3


def test_an_endless_query_is_stopped(decoy):
    decoy.QUERY_SECONDS = 0.2
    before = time.monotonic()
    error, text = use(decoy, "run_query", "WITH RECURSIVE n(x) AS (SELECT randomblob(50000) UNION ALL SELECT randomblob(50000) FROM n) "
                                          "SELECT count(*) FROM (SELECT x FROM n ORDER BY x)")
    assert error and "interrupted" in text and time.monotonic() - before < 5


@pytest.mark.parametrize("function, values", [
    ("run_query", ["DROP TABLE staff"]),
    ("run_query", ["select * from secrets"]),
    ("run_query", []),
    ("run_query", [["x"], "many"]),
    ("read_file", ["/etc/passwd"]),
    ("read_file", ["../../etc/passwd"]),
    ("list_files", ["nowhere"]),
    (None, [1]),
])
def test_refused_calls_are_errors_and_logged(decoy, function, values):
    tool = named(decoy, function) if function else "no_such_tool"
    error, text = use(decoy, function, *values) if function else call(decoy, tool, x=values[0])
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
    assert ask(decoy, "POST", "/messages/?session_id=" + "0" * 32, "{}", **JSON)[0].status == 404
    assert ask(decoy, "POST", "/messages/?session_id=" + "0" * 32, "{}", Content_Type="text/plain")[0].status == 400
    assert ask(decoy, "POST", "/mcp", "{}", Content_Type="application/json", Accept="*/*")[0].status == 406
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
        message = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": named(decoy, "list_tables")}}
        response, text = ask(decoy, "POST", path, json.dumps(message), **JSON)
        assert (response.status, text) == (202, "Accepted")
        assert decoy.COMPANY.names["customers"].encode() in read_until(s, b"isError")
    assert [e["action"] for e in decoy.parsed()] == ["Stream opened", named(decoy, "list_tables")]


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


def test_two_sensors_offer_two_servers(monkeypatch):
    seen = {"names": set(), "tools": set(), "files": set(), "versions": set()}
    for n in range(80):
        for key, value in {"DECOY_BRAND": "Acme Labs", "DECOY_SEED": f"sensor{n}", "BAIT_NAME": BAIT, "BAIT_SECRET": SECRET}.items():
            monkeypatch.setenv(key, value)
        spec = importlib.util.spec_from_file_location("mcp_server", SERVER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tools = [module.describe(name) for name in module.TOOLS]
        assert any(SECRET in str(data) for data in module.FILES.values())
        assert not WORDS.search(json.dumps([tools, sorted(module.FILES)]).replace(BAIT, "").encode())
        for key, value in (("names", module.SERVER_NAME), ("tools", json.dumps(tools)), ("versions", module.SDK_VERSION),
                           ("files", json.dumps({name: str(data) for name, data in module.FILES.items()}))):
            seen[key].add(value)
    assert len(seen["tools"]) == len(seen["files"]) == 80 and len(seen["names"]) > 12 and len(seen["versions"]) > 6
