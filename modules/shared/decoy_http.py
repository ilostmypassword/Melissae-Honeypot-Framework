import ctypes
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1024 * 1024
MAX_CLIENTS = 128
MAX_CLIENTS_PER_IP = 32
IO_TIMEOUT = 15
REQUEST_DEADLINE = 30
LOGGED_BODY = 16 * 1024
LOGGED_FIELD = 4096
METHODS = ("GET HEAD POST PUT DELETE PATCH OPTIONS CONNECT TRACE COPY LOCK MKCOL MOVE PROPFIND PROPPATCH SEARCH UNLOCK "
           "BIND REBIND UNBIND ACL REPORT MKACTIVITY CHECKOUT MERGE M-SEARCH NOTIFY SUBSCRIBE UNSUBSCRIBE PURGE "
           "MKCALENDAR LINK UNLINK SOURCE QUERY").split()


def starts_like_http(data):
    return not data or any(f"{method} ".encode().startswith(data[:len(method) + 1]) for method in METHODS)


def as_utf8(text):
    return text.encode("latin-1", "replace").decode("utf-8", "backslashreplace")


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class EventLog:
    def __init__(self, path, name):
        self.path, self.name = path, name
        self.fd = -1
        self.lock = threading.Lock()

    def open(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o644)

    def write(self, event):
        line = (json.dumps(event, separators=(",", ":")) + "\n").encode("ascii")
        with self.lock:
            try:
                os.write(self.fd, line)
            except OSError as e:
                print(f"[{self.name}] log write failed: {e}", file=sys.stderr)


class BadBody(Exception):
    def __init__(self, status, received=b""):
        super().__init__(status)
        self.status = status
        self.received = received


class DecoyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = IO_TIMEOUT
    bad_request = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        for name in METHODS:
            if name != "CONNECT":
                setattr(cls, f"do_{name}", cls.serve)

    def log_message(self, *args):
        pass

    def new_request(self):
        self.command = self.path = self.headers = None

    def handle_one_request(self):
        self.new_request()
        data = self.rfile.peek(1)
        for _ in range(64):
            if data[:1] not in (b"\r", b"\n"):
                break
            self.rfile.read(1)
            data = self.rfile.peek(1)
        if starts_like_http(data):
            super().handle_one_request()
            return
        self.raw_requestline = data.split(b"\n", 1)[0]
        self.send_error(400)

    def receive(self, body, size):
        while size:
            if time.monotonic() > self.deadline:
                raise BadBody(408)
            part = self.rfile.read1(min(size, 65536))
            if not part:
                raise BadBody(400)
            body += part
            size -= len(part)

    def receive_chunks(self, body):
        while True:
            raw = self.rfile.readline(1024).split(b";")[0].strip()
            if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", raw):
                raise BadBody(400)
            size = int(raw, 16)
            if len(body) + size > MAX_BODY:
                raise BadBody(413)
            if size == 0:
                break
            self.receive(body, size)
            self.rfile.readline(8)
        for _ in range(100):
            if self.rfile.readline(1024) in (b"\r\n", b"\n", b""):
                return
        raise BadBody(400)

    def read_body(self):
        body = bytearray()
        try:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                self.receive_chunks(body)
            else:
                length = (self.headers.get("Content-Length") or "0").strip()
                if not re.fullmatch(r"[0-9]{1,12}", length):
                    raise BadBody(400)
                if int(length) > MAX_BODY:
                    raise BadBody(413)
                self.receive(body, int(length))
        except BadBody as e:
            raise BadBody(e.status, bytes(body)) from None
        except OSError:
            raise BadBody(408, bytes(body)) from None
        return bytes(body)

    def request_event(self, now, status, body=b""):
        headers = self.headers or {}
        path = self.path or self.raw_requestline.strip(b"\r\n").decode("latin-1") or "-"
        return {
            "ts": now,
            "ip": self.client_address[0],
            "status": status,
            "method": self.command or "INVALID",
            "path": as_utf8(path[:LOGGED_FIELD]),
            "ua": as_utf8((headers.get("User-Agent") or "")[:LOGGED_FIELD]),
            "body": body[:LOGGED_BODY].decode("utf-8", "backslashreplace"),
            "body_size": len(body),
        }

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self.record(timestamp(), 400)
        self.wfile.write(self.bad_request)

    def serve(self):
        if self.request_version == "HTTP/0.9":
            self.send_error(400)
            return
        now = timestamp()
        self.deadline = time.monotonic() + REQUEST_DEADLINE
        body = b""
        try:
            if (self.headers.get("Expect") or "").lower() == "100-continue":
                self.send_response_only(100)
                self.end_headers()
            body = self.read_body()
            answer = self.answer(self.path.split("?", 1)[0], body)
        except BadBody as e:
            self.close_connection = True
            body = e.received
            answer = self.refuse(e.status)
        self.finish_answer(now, answer, body)


class DecoyServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, handler):
        self.clients = Counter()
        self.clients_lock = threading.Lock()
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self.clients_lock:
            refused = self.clients.total() >= MAX_CLIENTS or self.clients[ip] >= MAX_CLIENTS_PER_IP
            if not refused:
                self.clients[ip] += 1
        if refused:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:
            self.release(ip)
            self.shutdown_request(request)

    def release(self, ip):
        with self.clients_lock:
            self.clients[ip] -= 1
            if self.clients[ip] <= 0:
                del self.clients[ip]

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(IO_TIMEOUT)
            self.finish_request(request, client_address)
        except (OSError, ValueError):
            pass
        finally:
            self.shutdown_request(request)
            self.release(client_address[0])


def drop_privileges(uid):
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)


def rename_process(title):
    try:
        with open("/proc/self/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        start, end = int(fields[45]), int(fields[46])
        ctypes.memmove(start, title[:end - start - 1].ljust(end - start, b"\0"), end - start)
        with open("/proc/self/comm", "w") as f:
            f.write(title[:15].decode())
    except (OSError, ValueError, IndexError):
        pass
