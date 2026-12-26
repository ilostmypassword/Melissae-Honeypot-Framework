import json
import os
import queue
import random
import re
import signal
import socket
import sys
import threading
import time
import uuid
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from urllib.parse import parse_qs, urlsplit

from decoy_http import LOGGED_FIELD, DecoyHandler, DecoyServer, EventLog, drop_privileges

LOG_FILE = os.environ.get("MCP_LOG_FILE", "/var/lib/private/mcp/access.log")
BRAND = os.environ.pop("DECOY_BRAND", "") or "Customer Portal"
BAIT_USER = os.environ.pop("BAIT_NAME", "")
BAIT_PASSWORD = os.environ.pop("BAIT_SECRET", "")
HOSTNAME = socket.gethostname()
PORT = 8000
SERVER_UID = 65534
VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
SDK_VERSION = "1.30.0"
PYDANTIC_URL = "https://errors.pydantic.dev/2.14/v"
JSON_TYPE = "application/json"
STREAM_SECONDS = 600
PING_SECONDS = 15
MAX_STREAMS = 48
MAX_STREAMS_PER_IP = 6
MAX_KNOWN_CLIENTS = 1024
CLIENT_TTL = 3600
MAX_ROWS = 50

# A secret value: the name and the brand are visible, and the source code is public
SEED = random.Random(os.environ.pop("DECOY_SEED", "") or f"{HOSTNAME}|{BRAND}")
SERVER_NAME = SEED.choice(("ops-tools", "internal-tools", "infra-assistant", "platform-tools", "data-ops"))
ROOT = SEED.choice(("/srv/ops", "/opt/ops", "/srv/automation", "/opt/runbooks"))
SUBNET = f"10.{SEED.randint(2, 250)}.{SEED.randint(1, 250)}"
SLUG = re.sub(r"[^a-z0-9]+", "-", BRAND.lower()).strip("-") or "portal"

journal = EventLog(LOG_FILE, "mcp")
open_log = journal.open


class ToolError(Exception):
    pass


def make_servers():
    roles = SEED.sample(("web-01", "web-02", "db-01", "db-02", "backup-01", "ci-01", "files-01", "mail-01"), 5)
    hosts = SEED.sample(range(10, 250), len(roles))
    servers = [{"name": name, "address": f"{SUBNET}.{host}", "group": name.split("-")[0], "ssh_user": "svc-deploy"}
               for name, host in zip(sorted(roles), sorted(hosts))]
    return [{"name": HOSTNAME, "address": "localhost", "group": "ops", "ssh_user": BAIT_USER or "svc-deploy"}, *servers]


def make_tables():
    first = ("Emma", "Louis", "Sofia", "Noah", "Clara", "Hugo", "Lena", "Adam", "Ines", "Paul", "Marta", "Jonas")
    last = ("Keller", "Moreau", "Rossi", "Novak", "Larsen", "Weber", "Costa", "Dubois", "Meyer", "Silva")
    words = ("Atlas", "Borealis", "Cobalt", "Delta", "Ember", "Fjord", "Granite", "Harbor", "Indigo", "Juniper")
    kinds = ("Trading", "Foods", "Medical", "Textiles", "Transport", "Energy", "Studio", "Tools")
    today = datetime.now(timezone.utc).date()

    def day(age):
        return (today - timedelta(days=SEED.randint(1, age))).isoformat()

    customers = [{"id": 1000 + n, "company": f"{SEED.choice(words)} {SEED.choice(kinds)}",
                  "country": SEED.choice(("FR", "DE", "ES", "IT", "NL", "BE", "PL")),
                  "plan": SEED.choice(("starter", "business", "enterprise")), "created_at": day(900)}
                 for n in range(120)]
    invoices = [{"id": 20000 + n, "customer_id": SEED.choice(customers)["id"],
                 "amount": round(SEED.uniform(90, 9800), 2), "currency": "EUR",
                 "status": SEED.choice(("paid", "paid", "paid", "pending", "overdue")), "issued_on": day(400)}
                for n in range(240)]
    staff = [{"id": n + 1, "name": f"{SEED.choice(first)} {SEED.choice(last)}",
              "role": SEED.choice(("support", "sales", "engineer", "finance")), "last_login": day(40)}
             for n in range(24)]
    jobs = [{"id": 500 + n, "job": SEED.choice(("nightly-backup", "report-export", "log-rotation", "sync-files")),
             "host": SEED.choice(SERVERS)["name"], "status": SEED.choice(("ok", "ok", "ok", "failed")),
             "ran_on": day(30)} for n in range(60)]
    return {"customers": customers, "invoices": invoices, "jobs": jobs, "staff": staff}


def make_files():
    groups = {}
    for server in SERVERS:
        groups.setdefault(server["group"], []).append(server)
    inventory = []
    for group, members in groups.items():
        inventory.append(f"[{group}]")
        for server in members:
            secret = (f"ansible_password={BAIT_PASSWORD}" if server["ssh_user"] == BAIT_USER
                      else "ansible_ssh_private_key_file=~/.ssh/deploy_ed25519")
            inventory.append(f"{server['name']} ansible_host={server['address']} "
                             f"ansible_user={server['ssh_user']} {secret}")
        inventory.append("")
    return {
        "README.md": f"# {BRAND} operations\n\nPlaybooks and reports used by the operations team.\n\n"
                     "- `inventory.ini`: managed hosts\n- `playbooks/backup.yml`: nightly backup\n"
                     "- `reports/`: monthly exports\n",
        "inventory.ini": "\n".join(inventory),
        "playbooks/backup.yml": "- hosts: db\n  tasks:\n    - name: Dump the databases\n"
                                "      ansible.builtin.command: /usr/local/bin/backup.sh\n",
        "reports/customers.csv": "\n".join(["id,company,country,plan"] + [
            f"{c['id']},{c['company']},{c['country']},{c['plan']}" for c in TABLES["customers"][:40]]) + "\n",
    }


SERVERS = make_servers()
TABLES = make_tables()
FILES = make_files()


def list_tables():
    return sorted(TABLES)


def run_query(sql, limit=50):
    text = re.sub(r"\s+", " ", sql[:LOGGED_FIELD]).strip().rstrip("; ")
    verb = text.split(" ", 1)[0].upper()
    if not text:
        raise ToolError("empty query")
    if verb not in ("SELECT", "WITH", "SHOW", "EXPLAIN"):
        raise ToolError(f"cannot execute {verb[:40]} in a read-only transaction")
    if re.search(r"\bversion\s*\(", text, re.I):
        return json.dumps([{"version": "PostgreSQL 16.4 (Debian 16.4-1.pgdg120+1) on x86_64-pc-linux-gnu"}])
    if re.search(r"\bcurrent_user\b|\bsession_user\b", text, re.I):
        return json.dumps([{"current_user": "reporting_ro"}])
    source = re.search(r"\bfrom ([\w.\"]{1,128})", text, re.I)
    if not source:
        return "[]"
    name = source[1].replace('"', "").lower().removeprefix("public.")
    if name in ("information_schema.tables", "pg_tables", "pg_catalog.pg_tables"):
        return json.dumps([{"table_schema": "public", "table_name": table} for table in list_tables()])
    if name not in TABLES:
        raise ToolError(f'relation "{name}" does not exist')
    rows = TABLES[name]
    if re.search(r"\bcount\s*\(", text, re.I):
        return json.dumps([{"count": len(rows)}])
    asked = re.search(r"\blimit (\d{1,6})\b", text, re.I)
    return json.dumps(rows[:max(0, min(limit, int(asked[1]) if asked else MAX_ROWS, MAX_ROWS))])


def inside(path):
    path = path.strip()
    if path == ROOT or path.startswith(f"{ROOT}/"):
        path = path[len(ROOT):]
    elif path.startswith(("/", "~")):
        raise ToolError(f"access denied: path is outside {ROOT}")
    parts = []
    for part in path.split("/"):
        if part == "..":
            if not parts:
                raise ToolError(f"access denied: path is outside {ROOT}")
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts)


def list_files(path="."):
    folder = inside(path)
    prefix = f"{folder}/" if folder else ""
    names = {name[len(prefix):].partition("/") for name in FILES if name.startswith(prefix)}
    if not names:
        raise ToolError(f"no such directory: {path[:200]}")
    return sorted({f"{head}{slash}" for head, slash, _ in names})


def read_file(path):
    content = FILES.get(inside(path))
    if content is None:
        raise ToolError(f"no such file: {path[:200]}")
    return content


def list_servers():
    return json.dumps(SERVERS, indent=2)


TOOLS = {
    "list_tables": (list_tables, "List the tables of the reporting database.", {}, list),
    "run_query": (run_query, "Run a read-only SQL query on the reporting database.",
                  {"sql": (str, None), "limit": (int, 50)}, str),
    "list_files": (list_files, "List the files of the operations folder.", {"path": (str, ".")}, list),
    "read_file": (read_file, "Read a text file of the operations folder.", {"path": (str, None)}, str),
    "list_servers": (list_servers, "List the servers managed by the operations team.", {}, str),
}
TYPE_NAMES = {str: "string", int: "integer"}


def describe(name):
    _, description, parameters, returned = TOOLS[name]
    properties = {}
    for key, (kind, default) in parameters.items():
        field = {} if default is None else {"default": default}
        properties[key] = {**field, "title": key.capitalize(), "type": TYPE_NAMES[kind]}
    required = [key for key, (_, default) in parameters.items() if default is None]
    result = {"items": {"type": "string"}, "title": "Result", "type": "array"} if returned is list \
        else {"title": "Result", "type": "string"}
    return {
        "name": name,
        "description": description,
        "inputSchema": {"properties": properties, **({"required": required} if required else {}),
                        "title": f"{name}Arguments", "type": "object"},
        "outputSchema": {"properties": {"result": result}, "required": ["result"],
                         "title": f"{name}Output", "type": "object"},
    }


def shown(value):
    text = repr(value)
    return text if len(text) <= 50 else f"{text[:25]}...{text[-24:]}"


def problem(where, message, kind, value):
    return (f"{where}\n  {message} [type={kind}, input_value={shown(value)}, input_type={type(value).__name__}]\n"
            f"    For further information visit {PYDANTIC_URL}/{kind}")


def report(problems, model):
    return f"{len(problems)} validation error{'s' if len(problems) > 1 else ''} for {model}\n" + "\n".join(problems)


def checked(name, arguments):
    values, problems = {}, []
    for key, (kind, default) in TOOLS[name][2].items():
        if key not in arguments:
            if default is None:
                problems.append(problem(key, "Field required", "missing", arguments))
            continue
        value = arguments[key]
        if kind is int and isinstance(value, str) and re.fullmatch(r"\s*[+-]?\d{1,18}\s*", value):
            value = int(value)
        if type(value) is not kind:
            label = TYPE_NAMES[kind]
            problems.append(problem(key, f"Input should be a valid {label}",
                                    "string_type" if kind is str else "int_type", value))
        values[key] = value
    if problems:
        raise ToolError(report(problems, f"{name}Arguments"))
    return values


def call_tool(name, arguments):
    if name not in TOOLS:
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    try:
        value = TOOLS[name][0](**checked(name, arguments))
    except ToolError as e:
        return {"content": [{"type": "text", "text": f"Error executing tool {name}: {e}"}], "isError": True}
    return {"content": [{"type": "text", "text": text} for text in (value if isinstance(value, list) else [value])],
            "structuredContent": {"result": value}, "isError": False}


def invalid_message(message):
    if isinstance(message, dict):
        if isinstance(message.get("method"), str) or \
                ("id" in message and ("result" in message or "error" in message)):
            return None
        fields = {"Request": ("method", "jsonrpc", "id"), "Notification": ("method", "jsonrpc"),
                  "Response": ("jsonrpc", "id", "result"), "Error": ("jsonrpc", "id", "error")}
        problems = [problem(f"JSONRPC{model}.{key}", "Field required", "missing", message)
                    for model, keys in fields.items() for key in keys if key not in message]
    else:
        problems = [problem(f"JSONRPC{model}", f"Input should be a valid dictionary or instance of JSONRPC{model}",
                            "model_type", message) for model in ("Request", "Notification", "Response", "Error")]
    return f"Validation error: {report(problems, 'JSONRPCMessage')}"


def client_label(info):
    if not isinstance(info, dict):
        return ""
    parts = [info.get(key) for key in ("name", "version")]
    return " ".join(part.strip()[:80] for part in parts if isinstance(part, str) and part.strip())


class KnownClients:
    def __init__(self):
        self.labels = OrderedDict()
        self.lock = threading.Lock()

    def remember(self, ip, label):
        with self.lock:
            self.labels.pop(ip, None)
            self.labels[ip] = (label, time.monotonic())
            while len(self.labels) > MAX_KNOWN_CLIENTS:
                self.labels.popitem(last=False)

    def label(self, ip):
        with self.lock:
            label, seen = self.labels.get(ip, ("", 0))
        return label if label and time.monotonic() - seen < CLIENT_TTL else ""


class Streams:
    def __init__(self):
        self.queues = {}
        self.per_ip = Counter()
        self.lock = threading.Lock()

    def open(self, ip):
        with self.lock:
            if len(self.queues) >= MAX_STREAMS or self.per_ip[ip] >= MAX_STREAMS_PER_IP:
                return None
            session = uuid.uuid4().hex
            self.queues[session] = queue.Queue(maxsize=64)
            self.per_ip[ip] += 1
            return session

    def close(self, ip, session):
        with self.lock:
            self.queues.pop(session, None)
            self.per_ip[ip] -= 1
            if self.per_ip[ip] <= 0:
                del self.per_ip[ip]

    def get(self, session):
        with self.lock:
            return self.queues.get(session)


known_clients = KnownClients()
streams = Streams()


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")


class Handler(DecoyHandler):
    bad_request = (b"HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"
                   b"Invalid HTTP request received.")
    call = {}

    def new_request(self):
        super().new_request()
        self.call = {}

    def answer(self, path, body):
        if path == "/mcp":
            return self.streamable(body)
        if path == "/sse":
            if self.command == "GET":
                return 200, self.legacy_stream, "", ()
            return 405, b"Method Not Allowed", "text/plain; charset=utf-8", (("allow", "GET, HEAD"),)
        if path == "/messages/":
            if self.command == "POST":
                return self.legacy_message(body)
            return 405, b"", "", (("allow", "POST"),)
        if path in ("/mcp/", "/sse/", "/messages"):
            target = "/messages/" if path == "/messages" else path[:-1]
            host = re.sub(r"[^\w.:\[\]-]", "", self.headers.get("Host") or "")[:255] or f"{HOSTNAME}:{PORT}"
            query = urlsplit(self.path).query
            location = re.sub(r"[^\x21-\x7e]", "", f"http://{host}{target}{'?' + query if query else ''}")
            return 307, b"", "", (("location", location),)
        return 404, b"Not Found", "text/plain; charset=utf-8", ()

    def refuse(self, status):
        return status, b"", "", ()

    def failure(self, status, code, message, headers=()):
        return status, encoded({"jsonrpc": "2.0", "id": "server-error",
                                "error": {"code": code, "message": message}}), JSON_TYPE, headers

    def accepts(self, *types):
        accept = (self.headers.get("Accept") or "*/*").lower()
        return "*/*" in accept or any(kind in accept for kind in types)

    def streamable(self, body):
        if self.command == "GET":
            if "text/event-stream" not in (self.headers.get("Accept") or "").lower():
                return self.failure(406, -32600, "Not Acceptable: Client must accept text/event-stream")
            return 200, self.idle_stream, "", ()
        if self.command == "DELETE":
            return self.failure(405, -32600, "Method Not Allowed: Session termination not supported")
        if self.command != "POST":
            return self.failure(405, -32600, "Method Not Allowed", (("allow", "GET, POST, DELETE"),))
        if not (self.headers.get("Content-Type") or "").lower().startswith(JSON_TYPE):
            return 400, b"Invalid Content-Type header", "", ()
        if not self.accepts(JSON_TYPE, "application/*"):
            return self.failure(406, -32600, "Not Acceptable: Client must accept application/json")
        message, error = self.parse(body)
        if error:
            return self.failure(400, *error)
        reply = self.handle_message(message)
        if reply is None:
            return 202, b"", JSON_TYPE, ()
        return 200, encoded(reply), JSON_TYPE, ()

    @staticmethod
    def parse(body):
        try:
            message = json.loads(body.decode("utf-8", "replace"))
            encoded(message)
            repr(message)
        except json.JSONDecodeError as e:
            return None, (-32700, f"Parse error: {e}")
        except (ValueError, RecursionError):
            return None, (-32700, "Parse error: Expecting value: line 1 column 1 (char 0)")
        invalid = invalid_message(message)
        return (None, (-32602, invalid)) if invalid else (message, None)

    def handle_message(self, message):
        method = message.get("method")
        if not isinstance(method, str):
            return None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        ip = self.client_address[0]
        info = params.get("clientInfo")
        if method != "initialize" and isinstance(params.get("_meta"), dict):
            info = params["_meta"].get("io.modelcontextprotocol/clientInfo")
        if client_label(info):
            known_clients.remember(ip, client_label(info))
        self.call = {"rpc": method[:256], "client": known_clients.label(ip)}
        if not isinstance(message.get("id"), (str, int)):
            return None
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        result = self.result(method, params)
        if result is None:
            return {**reply, "error": {"code": -32602, "message": "Invalid request parameters", "data": ""}}
        return {**reply, "result": result}

    def result(self, method, params):
        if method == "initialize":
            version = params.get("protocolVersion")
            if not isinstance(version, (str, int)) or not isinstance(params.get("clientInfo"), dict):
                return None
            return {"protocolVersion": version if version in VERSIONS else VERSIONS[-1],
                    "capabilities": {"experimental": {}, "prompts": {"listChanged": False},
                                     "resources": {"subscribe": False, "listChanged": False},
                                     "tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SDK_VERSION}}
        if method == "tools/call":
            name, arguments = params.get("name"), params.get("arguments")
            if not isinstance(name, str) or not isinstance(arguments, (dict, type(None))):
                return None
            answer = call_tool(name, arguments or {})
            self.call.update(tool=name[:256], arguments=json.dumps(arguments or {}, ensure_ascii=False)[:LOGGED_FIELD])
            if BAIT_USER and BAIT_USER in str(answer["content"]):
                self.call["bait"] = BAIT_USER
            return answer
        return {"ping": {}, "tools/list": {"tools": [describe(name) for name in TOOLS]},
                "resources/list": {"resources": []}, "prompts/list": {"prompts": []},
                "resources/templates/list": {"resourceTemplates": []}}.get(method)

    def legacy_message(self, body):
        plain = "text/plain; charset=utf-8"
        session = (parse_qs(urlsplit(self.path).query).get("session_id") or [""])[0]
        if not session:
            return 400, b"session_id is required", plain, ()
        if not re.fullmatch(r"[0-9a-fA-F-]{32,36}", session):
            return 400, b"Invalid session ID", plain, ()
        waiting = streams.get(session.replace("-", "").lower())
        if waiting is None:
            return 404, b"Could not find session", plain, ()
        message, error = self.parse(body)
        if error:
            return 400, b"Could not parse message", plain, ()
        reply = self.handle_message(message)
        if reply is not None:
            try:
                waiting.put_nowait(b"event: message\r\ndata: " + encoded(reply) + b"\r\n\r\n")
            except queue.Full:
                pass
        return 202, b"Accepted", "", ()

    def stream(self, headers, first=None):
        self.close_connection = True
        ip = self.client_address[0]
        session = streams.open(ip)
        if session is None:
            return
        try:
            self.start(200, headers)
            waiting = streams.get(session)
            if first:
                self.chunk(first(session))
            end, ping = time.monotonic() + STREAM_SECONDS, time.monotonic() + PING_SECONDS
            while time.monotonic() < end:
                try:
                    self.chunk(waiting.get(timeout=max(0.01, ping - time.monotonic())))
                except queue.Empty:
                    self.chunk(f": ping - {datetime.now(timezone.utc)}\r\n\r\n".encode())
                    ping = time.monotonic() + PING_SECONDS
            self.wfile.write(b"0\r\n\r\n")
        finally:
            streams.close(ip, session)

    def chunk(self, data):
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))

    def idle_stream(self):
        self.stream((("cache-control", "no-cache, no-transform"), ("connection", "keep-alive"),
                     ("content-type", "text/event-stream"), ("x-accel-buffering", "no"),
                     ("Transfer-Encoding", "chunked")))

    def legacy_stream(self):
        self.stream((("cache-control", "no-store"), ("connection", "keep-alive"), ("x-accel-buffering", "no"),
                     ("content-type", "text/event-stream; charset=utf-8"), ("Transfer-Encoding", "chunked")),
                    lambda session: f"event: endpoint\r\ndata: /messages/?session_id={session}\r\n\r\n".encode())

    def start(self, status, headers):
        self.send_response_only(status)
        self.send_header("date", formatdate(usegmt=True))
        self.send_header("server", "uvicorn")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()

    def record(self, now, status, body=b""):
        event = {**self.request_event(now, status, body), **self.call}
        if status == 200 and self.command == "GET":
            event["stream"] = True
        journal.write(event)

    def finish_answer(self, now, answer, body):
        status, content, content_type, headers = answer
        self.record(now, status, body)
        if callable(content):
            content()
            return
        size, kind = ("content-length", str(len(content))), (("content-type", content_type),) if content_type else ()
        if content_type == JSON_TYPE:
            headers = (*kind, *headers, size)
        elif status == 307:
            headers = (size, *headers)
        else:
            headers = (*headers, size, *kind)
        if self.close_connection:
            headers = (*headers, ("connection", "close"))
        self.start(status, headers)
        if self.command != "HEAD":
            self.wfile.write(content)


class Server(DecoyServer):
    def __init__(self, address):
        super().__init__(address, Handler)


def main():
    os.umask(0o022)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    open_log()
    server = Server(("0.0.0.0", PORT))
    if os.getuid() == 0:
        drop_privileges(SERVER_UID)
    print(f"[mcp] decoy listening on {PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
