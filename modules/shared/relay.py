import asyncio
import contextlib
import os
import re
import signal
import socket
import struct
import sys
import time
from collections import Counter
from pathlib import Path

from decoy_http import LOGGED_FIELD, drop_privileges, timestamp

RELAY_ADDRESS = "127.77.0.1"
PROXY_SIGNATURE = b"\r\n\r\n\0\r\nQUIT\n"
RELAY_UID = 65534
MAX_CLIENTS = 140
MAX_CLIENTS_PER_IP = 30
IDLE_SECONDS = 3600
CONNECT_SECONDS = 20
LOST_SECONDS, NO_NETWORK_SECONDS = 60, 10
CHUNK = 64 * 1024
KEPT_HEAD, KEPT_TAIL = 64 * 1024, 4096
MAX_COMMANDS = 500
VISIT_SECONDS = 20
STATE = Path(os.environ.get("RELAY_STATE", "/run/state"))

HEX_RE = re.compile(r"(\b0x|\b[xX]')?[0-9a-fA-F]{200,}")


def as_text(raw):
    return raw.decode("utf-8", "backslashreplace")


# A program sent as text would push the end of the command, which says where it
# is written, out of the event
def shorten(text, limit=LOGGED_FIELD):
    text = HEX_RE.sub(lambda m: f"{m[0][:48]}...({len(m[0])} characters)", text)
    if len(text) <= limit:
        return text
    tail = limit // 4
    head = limit - tail - 40
    return f"{text[:head]}...({len(text) - head - tail} characters)...{text[-tail:]}"


# What was sent of a large message: its beginning, its end and its size
class Kept:
    def __init__(self):
        self.head, self.tail, self.size = bytearray(), b"", 0

    def add(self, data):
        self.size += len(data)
        room = KEPT_HEAD - len(self.head)
        self.head += data[:room]
        if len(data) > room:
            self.tail = (self.tail + data[max(0, room):])[-KEPT_TAIL:]

    def text(self, start=0):
        text = as_text(bytes(self.head[start:]))
        if self.tail:
            text = f"{shorten(text)}...{HEX_RE.sub('', as_text(self.tail))}"
        return shorten(text)


# What the relay and the database tell each other: 'visit' is touched while a
# visitor is logged in, 'changed' exists once one of them wrote something. The
# database starts again from its first state some time after that
class State:
    def __init__(self, folder=STATE):
        self.folder, self.active = folder, 0

    def touch(self, name):
        with contextlib.suppress(OSError):
            (self.folder / name).touch()

    def changed(self):
        self.touch("changed")

    @contextlib.contextmanager
    def visit(self):
        self.active += 1
        self.touch("visit")
        try:
            yield
        finally:
            self.active -= 1
            self.touch("visit")

    async def keep(self):
        while True:
            await asyncio.sleep(VISIT_SECONDS)
            if self.active:
                self.touch("visit")

    # Leaves the files that the database waits for. If they are new to it, it
    # starts again from them
    def give(self, files):
        renew = False
        for name, data in files.items():
            path = self.folder / name
            if not path.exists() or path.read_bytes() != data:
                renew = True
                path.write_bytes(data)
                path.chmod(0o600)
        if renew:
            self.touch("renew")
        self.touch("given")

    def wait_for(self, name, seconds=180):
        end = time.monotonic() + seconds
        while not (self.folder / name).exists():
            if time.monotonic() > end:
                sys.exit(f"[relay] {name} is still missing after {seconds} seconds")
            time.sleep(0.2)


class Session:
    def __init__(self, relay, client, server):
        self.relay, self.journal, self.state = relay, relay.journal, relay.state
        self.client_in, self.client_out = client
        self.server_in, self.server_out = server
        self.ip, self.port = self.client_out.get_extra_info("peername")[:2]
        self.user, self.commands, self.events = "", 0, 0

    def record(self, **event):
        self.events += 1
        self.journal.write({"ts": event.pop("ts", None) or timestamp(), "ip": self.ip, "port": self.port, **event})

    def login(self, user, password, accepted, ts=None):
        event = {"ts": ts, "login": accepted, "user": as_text(user)[:256]}
        if password is not None and self.relay.record_passwords:
            event["password"] = as_text(password)[:128]
        if accepted:
            self.user = event["user"]
            if user.decode("utf-8", "replace") in self.relay.lure_users:
                event["bait"] = self.relay.bait_user
        self.record(**event)

    def command(self, text, ts=None, **extra):
        self.commands += 1
        if self.commands <= MAX_COMMANDS:
            self.record(ts=ts, command=text, **({"user": self.user} if self.user else {}), **extra)

    async def answers(self):
        while data := await self.server_in.read(CHUNK):
            self.answered(data)
            self.client_out.write(data)
            await self.client_out.drain()

    def answered(self, data):
        pass

    async def requests(self):
        raise NotImplementedError

    # A visitor who has nothing more to send can still wait for the answers: only
    # the server ends the connection
    async def sent_everything(self):
        if self.server_out.can_write_eof():
            self.server_out.write_eof()
            await asyncio.sleep(IDLE_SECONDS)

    async def talk(self):
        tasks = [asyncio.ensure_future(way) for way in (self.answers(), self.requests())]
        try:
            for task in (await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED))[0]:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def run(self):
        raise NotImplementedError

    async def serve(self):
        try:
            await self.run()
        finally:
            if self.commands > MAX_COMMANDS:
                self.record(more=self.commands - MAX_COMMANDS)
            elif not self.events:
                self.record(connected=True)


# The network of a container that stopped keeps its local interface only
def has_network():
    try:
        lines = Path("/proc/net/dev").read_text(encoding="ascii").splitlines()[2:]
    except OSError:
        return True
    return any(line.split(":")[0].strip() != "lo" for line in lines)


def listens(port):
    wanted = f":{port:04X}"
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        with contextlib.suppress(OSError):
            for line in Path(table).read_text(encoding="ascii").splitlines()[1:]:
                fields = line.split()
                if fields[1].endswith(wanted) and fields[3] == "0A":
                    return True
    return False


# Stands between the visitor and a real server, which decides of everything. It
# passes the bytes on as they are, and reads them on the way
class Relay:
    def __init__(self, name, port, target, session, journal, *, bait_user="", lure_users=(), record_passwords=True):
        self.name, self.port, self.target, self.session = name, port, target, session
        self.journal, self.state = journal, State()
        self.bait_user, self.lure_users = bait_user, {user for user in lure_users if user}
        self.record_passwords = record_passwords
        self.clients = Counter()

    async def reach(self, visitor, reached):
        end = time.monotonic() + CONNECT_SECONDS
        while True:
            try:
                server = await asyncio.open_connection(reached[0], self.target, local_addr=(RELAY_ADDRESS, 0))
                break
            except OSError:
                # It is starting again
                if time.monotonic() > end:
                    raise
                await asyncio.sleep(0.3)
        server[1].write(PROXY_SIGNATURE + b"\x21\x11" + struct.pack(
            ">H4s4sHH", 12, socket.inet_aton(visitor[0]), socket.inet_aton(reached[0]), visitor[1], self.target))
        return server

    async def welcome(self, reader, writer):
        visitor, reached = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
        server, ip = None, visitor[0]
        # An address of this network is a visitor who took the database and looks around
        if ip.startswith("127.") or ip == reached[0]:
            writer.transport.abort()
            return
        if self.clients.total() >= MAX_CLIENTS or self.clients[ip] >= MAX_CLIENTS_PER_IP:
            writer.transport.abort()
            return
        self.clients[ip] += 1
        try:
            server = await self.reach(visitor, reached)
            await self.session(self, (reader, writer), server).serve()
        except (OSError, EOFError, asyncio.TimeoutError, ValueError):
            pass
        finally:
            self.clients[ip] -= 1
            if self.clients[ip] <= 0:
                del self.clients[ip]
            for out in (writer, server[1] if server else None):
                if out:
                    out.close()

    # A server container that was restarted has another network: this one must be
    # started again to join it
    async def watch(self):
        seen = time.monotonic()
        while time.monotonic() - seen < (LOST_SECONDS if has_network() else NO_NETWORK_SECONDS):
            await asyncio.sleep(5)
            if listens(self.target):
                seen = time.monotonic()
        print(f"[{self.name}] the server is gone, starting again", file=sys.stderr)
        os._exit(1)

    async def main(self, host="0.0.0.0"):
        tasks = [asyncio.create_task(self.state.keep()), asyncio.create_task(self.watch())]
        server = await asyncio.start_server(self.welcome, host, self.port, limit=CHUNK, backlog=256)
        if os.getuid() == 0:
            drop_privileges(RELAY_UID)
        print(f"[{self.name}] relay listening on {self.port}")
        try:
            async with server:
                await server.serve_forever()
        finally:
            for task in tasks:
                task.cancel()

    def start(self):
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        self.journal.open()
        asyncio.run(self.main())
