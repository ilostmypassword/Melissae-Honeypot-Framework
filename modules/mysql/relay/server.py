import asyncio
import base64
import ctypes
import hashlib
import os
import random
import re
import ssl
import struct
import time
from pathlib import Path

from company import Company
from decoy_http import EventLog
from relay import CHUNK, IDLE_SECONDS, Kept, Relay, Session, shorten, timestamp
from site_data import make_database, make_settings

LOG_FILE = os.environ.get("MYSQL_LOG_FILE", "/var/lib/private/mysql/access.log")
KEYS = Path(os.environ.get("MYSQL_KEYS", "/keys"))
KEY_FILES = ("ca.pem", "ca-key.pem", "server-cert.pem", "server-key.pem", "client-cert.pem", "client-key.pem",
             "private_key.pem", "public_key.pem", "auto.cnf")
PORT, SERVER_PORT = 33060, 3306

WITH_DATABASE, PROTOCOL_41, TLS, SECURE_CONNECTION = 1 << 3, 1 << 9, 1 << 11, 1 << 15
PLUGIN_AUTH, LENGTH_ENCODED, QUERY_ATTRIBUTES = 1 << 19, 1 << 21, 1 << 27
NATIVE, CACHING = "mysql_native_password", "caching_sha2_password"
OK, MORE, SWITCH, REFUSED = 0x00, 0x01, 0xfe, 0xff
# The password was right, but not the database asked for with it (1044: no access, 1049: unknown)
WRONG_DATABASE = (1044, 1049)
FAST_OK, FULL_LOGIN, ASK_KEY = b"\x03", b"\x04", b"\x02"
MAX_LOGIN_PACKET = 64 * 1024
# Share of the time that the relay may spend looking for a password
GUESS_SHARE, GUESS_RESERVE = 0.2, 3.0
ENDS = ("", "1", "12", "123", "1234", "12345", "123456", "@123", "!", "!@#", "2024", "2025", "2026", "@2025", "@2026")

QUERY, PREPARE, USE, CREATE, DROP, SHUTDOWN, CHANGE_USER, BINLOG = 0x03, 0x16, 0x02, 0x05, 0x06, 0x08, 0x11, 0x12
NAMED = {USE: "USE ", CREATE: "CREATE DATABASE ", DROP: "DROP DATABASE "}
COMMENT_RE = re.compile(r"/\*(?!!).*?\*/|(?:--\s|#)[^\n]*(?:\n|$)", re.S)
READ_RE = re.compile(r"[\s(]*(?:select|show|set|use|desc|describe|explain|help|begin|start|commit|rollback|kill|do)\b", re.I)
WRITE_RE = re.compile(r"\binto\s+(?:out|dump)file\b|\bset\s+(?:global|persist)|@@(?:global|persist)\b[^=]*=|;\s*\w", re.I)


def number(data, size=None):
    return int.from_bytes(data[:size], "little")


# Integer or string whose length comes first, and what follows
def length_encoded(data):
    first = data[0]
    if first < 0xfb:
        return first, data[1:]
    size = {0xfc: 2, 0xfd: 3, 0xfe: 8}[first]
    return number(data[1:], size), data[1 + size:]


def cut(data):
    head, _, rest = data.partition(b"\0")
    return head, rest


def mix(one, other):
    return bytes(a ^ b for a, b in zip(one, other))


class Greeting:
    def __init__(self, payload):
        self.version, rest = cut(payload[1:])
        self.scramble = rest[4:12]
        self.flags = number(rest[13:15]) | number(rest[18:20]) << 16
        tail = rest[31:]
        size = max(13, rest[20] - 8)
        self.scramble = (self.scramble + tail[:size])[:20]
        self.plugin = cut(tail[size:])[0].decode("latin-1") or NATIVE


# Name, answer to the challenge and authentication method given by a client
def read_login(payload):
    flags = number(payload, 4)
    if len(payload) < 33:
        raise ValueError("too short")
    if not flags & PROTOCOL_41:
        user, rest = cut(payload[5:])
        return flags & 0xffff, user, cut(rest)[0], "mysql_old_password"
    user, rest = cut(payload[32:])
    if flags & LENGTH_ENCODED:
        size, rest = length_encoded(rest)
        answer, rest = rest[:size], rest[size:]
    elif flags & SECURE_CONNECTION:
        answer, rest = rest[1:1 + rest[0]], rest[1 + rest[0]:]
    else:
        answer, rest = cut(rest)
    if flags & WITH_DATABASE:
        rest = cut(rest)[1]
    return flags, user, answer, cut(rest)[0].decode("latin-1") if flags & PLUGIN_AUTH else NATIVE


# An old client only sends a proof that it knows the password. Most of those tried
# are common ones: the proof tells which
class Guesser:
    HASHES = {NATIVE: hashlib.sha1, CACHING: hashlib.sha256}

    def __init__(self, words):
        words = dict.fromkeys(words)
        self.known = {plugin: [self.prepare(plugin, word) for word in words] for plugin in self.HASHES}
        self.reserve, self.counted_at = GUESS_RESERVE, time.monotonic()

    @classmethod
    def prepare(cls, plugin, word):
        first = cls.HASHES[plugin](word.encode()).digest()
        return word, int.from_bytes(first, "big"), cls.HASHES[plugin](first).digest()

    @classmethod
    def search(cls, plugin, scramble, proof, prepared):
        make, wanted = cls.HASHES[plugin], int.from_bytes(proof, "big")
        before, after = (scramble, b"") if plugin == NATIVE else (b"", scramble)
        for word, first, second in prepared:
            if int.from_bytes(make(before + second + after).digest(), "big") ^ first == wanted:
                return word.encode()
        return None

    def find(self, plugin, scramble, proof, user):
        if proof in (b"", b"\0"):
            return b""
        if plugin not in self.HASHES or len(proof) != self.HASHES[plugin]().digest_size or len(scramble) != 20:
            return None
        start, name = time.monotonic(), user.decode("utf-8", "ignore")[:64]
        near = {form + end for form in (name, name.capitalize(), name[::-1]) for end in ENDS}
        found = self.search(plugin, scramble, proof, (self.prepare(plugin, word) for word in near))
        self.reserve = min(GUESS_RESERVE, self.reserve + (start - self.counted_at) * GUESS_SHARE)
        self.counted_at = start
        if found is None and self.reserve > 0:
            found = self.search(plugin, scramble, proof, self.known[plugin])
        self.reserve -= time.monotonic() - start
        return found


def read_der(data):
    size, rest = data[1], data[2:]
    if size & 0x80:
        count = size & 0x7f
        size, rest = int.from_bytes(rest[:count], "big"), rest[count:]
    return rest[:size], rest[size:]


# The RSA key with which clients encrypt their password when the connection is not
class LoginKey:
    def __init__(self, pem):
        lines = [line for line in pem.splitlines() if line and not line.startswith("-----")]
        body = read_der(base64.b64decode("".join(lines)))[0]
        if "BEGIN PRIVATE KEY" in pem:
            wrapped = read_der(read_der(body)[1])[1]
            body = read_der(read_der(wrapped)[0])[0]
        numbers = []
        while body and len(numbers) < 4:
            value, body = read_der(body)
            numbers.append(int.from_bytes(value, "big"))
        _, self.modulus, _, self.secret = numbers
        self.size = (self.modulus.bit_length() + 7) // 8

    @staticmethod
    def mask(seed, size):
        return b"".join(hashlib.sha1(seed + n.to_bytes(4, "big")).digest() for n in range(size // 20 + 1))[:size]

    def read(self, sent, scramble):
        if len(sent) != self.size:
            return None
        block = pow(int.from_bytes(sent, "big"), self.secret, self.modulus).to_bytes(self.size, "big")
        seed, data = block[1:21], block[21:]
        seed = mix(seed, self.mask(data, 20))
        data = mix(data, self.mask(seed, len(data)))
        if block[0] or data[:20] != hashlib.sha1(b"").digest():
            return None
        message = data[20:].lstrip(b"\0")[1:]
        return mix(message, scramble * (len(message) // len(scramble) + 1)).split(b"\0")[0]


def read_switch(data):
    name, rest = cut(data)
    return name.decode("latin-1") or "mysql_old_password", rest.rstrip(b"\0")[:20]


def statement(kept, flags):
    kind, body = kept.head[0], bytes(kept.head[1:])
    if kind in NAMED:
        return NAMED[kind] + shorten(body.decode("utf-8", "backslashreplace"))
    if kind == SHUTDOWN:
        return "SHUTDOWN"
    if kind == BINLOG:
        return "BINLOG DUMP"
    if kind not in (QUERY, PREPARE):
        return None
    start = 1
    if kind == QUERY and flags & QUERY_ATTRIBUTES and body:
        count, rest = length_encoded(body)
        rest = length_encoded(rest)[1]
        if count:
            rest = after_attributes(rest, count)
        start = 1 + len(body) - len(rest)
    return kept.text(start).strip().rstrip(";").rstrip()


def after_attributes(data, count):
    nulls, rest = data[:(count + 7) // 8], data[(count + 7) // 8 + 1:]
    kinds = []
    for _ in range(count):
        kinds.append(rest[0])
        size, rest = length_encoded(rest[2:])
        rest = rest[size:]
    for at, kind in enumerate(kinds):
        if nulls[at // 8] >> at % 8 & 1 or kind == 6:
            continue
        size = {1: 1, 2: 2, 13: 2, 3: 4, 4: 4, 9: 4, 5: 8, 8: 8}.get(kind)
        if size is None:
            size, rest = (rest[0], rest[1:]) if kind in (7, 10, 11, 12) else length_encoded(rest)
        rest = rest[size:]
    return rest


def writes(text):
    text = COMMENT_RE.sub(" ", text)
    return bool(text.strip()) and (not READ_RE.match(text) or bool(WRITE_RE.search(text)))


class NotEncrypted(ConnectionError):
    pass


# TLS over a connection, seen as the reader and the writer that it replaces. The
# ones of asyncio close it without a word when the visitor speaks another version
class Encrypted:
    def __init__(self, reader, writer, context, server_side):
        self.reader, self.writer = reader, writer
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=server_side)
        self.close, self.drain, self.get_extra_info = writer.close, writer.drain, writer.get_extra_info

    def flush(self):
        if self.outgoing.pending:
            self.writer.write(self.outgoing.read())

    async def receive(self):
        data = await self.reader.read(CHUNK)
        if data:
            self.incoming.write(data)
        else:
            self.incoming.write_eof()
        return data

    # Raises NotEncrypted with what was received if nothing was answered yet
    async def negotiate(self):
        received, answered = b"", False
        while True:
            try:
                self.tls.do_handshake()
                self.flush()
                return self
            except ssl.SSLWantReadError:
                answered = answered or bool(self.outgoing.pending)
                self.flush()
                await self.drain()
                received += await self.receive()
            except ssl.SSLError as error:
                raise NotEncrypted(b"" if answered else received) from error

    async def read(self, size):
        while True:
            try:
                return self.tls.read(size)
            except ssl.SSLWantReadError:
                self.flush()
                await self.receive()
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""
            except ssl.SSLError as error:
                raise ConnectionError(str(error)) from error

    async def readexactly(self, size):
        data = bytearray()
        while len(data) < size:
            part = await self.read(size - len(data))
            if not part:
                raise asyncio.IncompleteReadError(bytes(data), size)
            data += part
        return bytes(data)

    def write(self, data):
        if data:
            self.tls.write(data)
            self.flush()

    def can_write_eof(self):
        return False


def logged_in(kind, data):
    return kind == OK or (kind == REFUSED and number(data, 2) in WRONG_DATABASE)


class MysqlSession(Session):
    accounts, guesser, key, tls = {}, None, None, None
    to_server = None

    def __init__(self, *args):
        super().__init__(*args)
        self.flags, self.order, self.secure = 0, 0, False
        self.changing = None

    async def packet(self, source, target):
        head = await source.readexactly(4)
        size = number(head, 3)
        if size > MAX_LOGIN_PACKET or head[3] != self.order % 256:
            target.write(head)
            raise ValueError("not a login")
        self.order += 1
        body = await source.readexactly(size) if size else b""
        target.write(head + body)
        await target.drain()
        return body

    def from_client(self):
        return asyncio.wait_for(self.packet(self.client_in, self.server_out), 60)

    def from_server(self):
        return asyncio.wait_for(self.packet(self.server_in, self.client_out), 60)

    # The two sides of the relay are encrypted, or none: the server then knows how
    # the visitor is connected
    async def encrypt(self):
        client = Encrypted(self.client_in, self.client_out, self.tls, True)
        await asyncio.wait_for(client.negotiate(), 60)
        server = Encrypted(self.server_in, self.server_out, self.to_server, False)
        await asyncio.wait_for(server.negotiate(), 15)
        self.client_in = self.client_out = client
        self.server_in = self.server_out = server
        self.secure = True

    async def run(self):
        greeting = await self.from_server()
        if greeting[:1] != b"\x0a":
            return
        greeting = Greeting(greeting)
        try:
            body = await self.from_client()
            if len(body) == 32 and number(body, 4) & TLS:
                await self.encrypt()
                body = await self.from_client()
            flags, user, proof, plugin = read_login(body)
        except NotEncrypted as error:
            # The server answers what it wants to the same words
            self.server_out.write(error.args[0] or b"\0" * 8)
            await self.answers()
            return
        except (ValueError, IndexError, KeyError):
            # Not a login: the server says so itself
            await self.answers()
            return
        self.flags = flags & greeting.flags
        if await self.authenticate(user, [(plugin, greeting.scramble, proof)]):
            with self.state.visit():
                await self.talk()

    async def authenticate(self, user, proofs):
        password, accepted, right, now = None, False, False, timestamp()
        try:
            while True:
                body = await self.from_server()
                kind, data = body[0] if body else REFUSED, body[1:]
                if kind in (OK, REFUSED):
                    accepted, right = kind == OK, logged_in(kind, data)
                    break
                if kind == SWITCH:
                    proofs.append((*read_switch(data), await self.from_client()))
                elif kind == MORE and data == FULL_LOGIN:
                    sent = await self.from_client()
                    if not self.secure and sent == ASK_KEY:
                        await self.from_server()
                        sent = await self.from_client()
                    password = sent.split(b"\0")[0] if self.secure else self.key.read(sent, proofs[-1][1])
                elif kind == MORE and data != FAST_OK:
                    await self.from_client()
        except (OSError, EOFError, ValueError, IndexError, asyncio.TimeoutError):
            pass
        self.settle(user, password, proofs, right, now)
        return accepted

    def settle(self, user, password, proofs, accepted, now):
        if password is None and accepted:
            password = self.accounts.get(user.decode("utf-8", "replace"), "").encode() or None
        # Before it is told which method to use, a client may send an empty proof
        for number_left, proof in enumerate(() if password is not None else reversed(proofs)):
            if number_left == 0 or proof[2].strip(b"\0"):
                password = self.guesser.find(*proof, user)
            if password is not None:
                break
        self.login(user, password, accepted, now)

    # Only to follow a visitor who changes account during the session
    def answered(self, data):
        if not self.changing or len(data) < 5:
            return
        change, kind = self.changing, data[4]
        if kind == SWITCH:
            change["challenge"] = read_switch(data[5:])
        elif kind in (OK, REFUSED):
            self.changing = None
            self.settle(change["user"], change["password"], change["proofs"], logged_in(kind, data[5:]),
                        change["now"])

    async def requests(self):
        while True:
            try:
                await self.request()
            except asyncio.IncompleteReadError:
                break
        await self.sent_everything()

    async def request(self):
        kept, now, order = Kept(), None, 0
        while True:
            head = await asyncio.wait_for(self.client_in.readexactly(4), IDLE_SECONDS)
            if now is None:
                now, order = timestamp(), head[3]
            left = size = number(head, 3)
            self.server_out.write(head)
            while left:
                data = await self.client_in.read(min(left, CHUNK))
                if not data:
                    raise asyncio.IncompleteReadError(b"", left)
                left -= len(data)
                kept.add(data)
                # Written before it is carried out: it may stop the server
                if not left and size < 0xffffff:
                    self.note(kept, order, now)
                self.server_out.write(data)
                await self.server_out.drain()
            if size < 0xffffff:
                return

    # The parts that follow the first one, such as the content of a local file,
    # are not commands
    def note(self, kept, order, now):
        if order:
            if self.changing and order == 2 and self.changing["challenge"]:
                self.changing["proofs"].append((*self.changing["challenge"], bytes(kept.head)))
            elif self.changing and self.secure:
                self.changing["password"] = bytes(kept.head).split(b"\0")[0]
            return
        try:
            if kept.head[0] == CHANGE_USER:
                self.changing = {"user": cut(bytes(kept.head[1:]))[0], "password": None, "challenge": None,
                                 "proofs": [], "now": now}
                return
            text = statement(kept, self.flags)
        except (IndexError, KeyError):
            text = kept.text(1)
        if text:
            self.command(text, now)
            if writes(text):
                self.state.changed()


# What mysqld 8.0 accepts, in its order (status variable Ssl_cipher_list), and its
# way to choose: a scanner that compares the TLS of servers must find the usual one
CIPHERS = """
ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES128-SHA256
ECDHE-RSA-AES128-SHA256 ECDHE-RSA-AES256-GCM-SHA384 ECDHE-ECDSA-AES256-SHA384 ECDHE-RSA-AES256-SHA384
DHE-RSA-AES128-GCM-SHA256 DHE-DSS-AES128-GCM-SHA256 DHE-RSA-AES128-SHA256 DHE-DSS-AES128-SHA256
DHE-DSS-AES256-GCM-SHA384 DHE-RSA-AES256-SHA256 DHE-DSS-AES256-SHA256 DHE-RSA-AES256-GCM-SHA384
ECDHE-RSA-AES128-SHA ECDHE-ECDSA-AES128-SHA ECDHE-RSA-AES256-SHA ECDHE-ECDSA-AES256-SHA DHE-DSS-AES128-SHA
DHE-RSA-AES128-SHA DHE-DSS-AES256-SHA DHE-RSA-AES256-SHA AES256-SHA CAMELLIA256-SHA CAMELLIA128-SHA
AES128-GCM-SHA256 AES256-GCM-SHA384 AES128-SHA256 AES256-SHA256 AES128-SHA
"""


# mysqld keeps its sessions for 300 seconds, OpenSSL for 7200, and Python has no
# setting for it. The structure of OpenSSL is the first field of the Python object
def keep_sessions(context, seconds, usual=7200):
    library = ctypes.CDLL("libssl.so.3")
    library.SSL_CTX_get_timeout.restype = ctypes.c_long
    inside = ctypes.c_void_p(ctypes.c_void_p.from_address(id(context) + object.__basicsize__).value)
    if library.SSL_CTX_get_timeout(inside) != usual:
        raise RuntimeError("this version of Python stores its TLS settings elsewhere")
    library.SSL_CTX_set_timeout(inside, ctypes.c_long(seconds))


def server_context(keys):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers(":".join(CIPHERS.split()))
    context.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
    context.load_dh_params(Path(__file__).parent / "dh.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(keys / "server-cert.pem", keys / "server-key.pem")
    context.load_verify_locations(keys / "ca.pem")
    context.verify_mode = ssl.CERT_OPTIONAL
    keep_sessions(context, 300)
    return context


def client_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def common_passwords():
    words = (Path(__file__).parent / "passwords.txt").read_text(encoding="utf-8").split()
    return [form + end for word in words for form in dict.fromkeys((word, word.capitalize())) for end in ENDS]


# The keys that the server made for itself on the first start are kept: a visitor
# who comes back finds the same server
def exchange_keys(state, keys, files):
    saved = {name: (keys / name).read_bytes() for name in KEY_FILES if (keys / name).is_file()}
    if len(saved) < len(KEY_FILES):
        saved = {}
        for name in ("keys-ready", *KEY_FILES):
            (state.folder / name).unlink(missing_ok=True)
    state.give({**files, **saved})
    state.wait_for("keys-ready")
    for name in KEY_FILES if not saved else ():
        path = keys / name
        path.touch(0o600)
        path.write_bytes((state.folder / name).read_bytes())


def main():
    os.umask(0o022)
    env = os.environ
    seed, brand = env.pop("DECOY_SEED", ""), env.pop("DECOY_BRAND", "") or "Customer Portal"
    bait_user, bait_password = env.pop("BAIT_NAME", ""), env.pop("BAIT_SECRET", "")
    account, secret = env.pop("ACCOUNT_NAME", ""), env.pop("ACCOUNT_SECRET", "")
    app_user, app_secret = env.pop("APP_NAME", ""), env.pop("APP_SECRET", "")
    database, stack = env.pop("APP_DATABASE", "") or "app", env.pop("APP_STACK", "")
    accounts = {name: word for name, word in ((account, secret), (bait_user, bait_password)) if name and word}
    company = Company(seed, os.uname().nodename, brand, bait_user)
    relay = Relay("mysql", PORT, SERVER_PORT, MysqlSession, EventLog(LOG_FILE, "mysql"), bait_user=bait_user,
                  lure_users=(app_user,), record_passwords=env.pop("LOGIN_TRACE", "").lower() in ("yes", "true", "on", "1"))
    rng = random.Random(f"mysql|{seed or company.slug}")
    settings = make_settings(rng)
    data = make_database(company, stack, database, accounts, (app_user, app_secret), rng)
    exchange_keys(relay.state, KEYS, {"settings.cnf": settings.encode(), "data.sql": data.encode()})
    MysqlSession.accounts = {**accounts, app_user: app_secret}
    MysqlSession.guesser = Guesser([*MysqlSession.accounts.values(), *common_passwords()])
    MysqlSession.key = LoginKey((KEYS / "private_key.pem").read_text(encoding="ascii"))
    MysqlSession.tls, MysqlSession.to_server = server_context(KEYS), client_context()
    relay.start()


if __name__ == "__main__":
    main()
