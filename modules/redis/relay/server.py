import asyncio
import hashlib
import json
import os
import random
import re
import shlex
import time

from company import Company
from decoy_http import EventLog
from relay import CHUNK, IDLE_SECONDS, KEPT_HEAD, Kept, Relay, Session, as_text, shorten, timestamp

LOG_FILE = os.environ.get("REDIS_LOG_FILE", "/var/lib/private/redis/access.log")
PORT, SERVER_PORT = 16379, 6379
MAX_ARGUMENTS = 64
READS = set("PING ECHO INFO CLIENT COMMAND SELECT HELLO AUTH QUIT RESET GET MGET STRLEN GETRANGE EXISTS TYPE TTL PTTL KEYS "
            "SCAN RANDOMKEY DBSIZE LASTSAVE TIME ROLE HGET HMGET HGETALL HKEYS HVALS HLEN HSCAN LRANGE LLEN LINDEX "
            "SMEMBERS SCARD SSCAN SISMEMBER ZRANGE ZCARD ZSCAN ZSCORE XRANGE XLEN XINFO OBJECT MEMORY SLOWLOG LATENCY "
            "MONITOR SUBSCRIBE PSUBSCRIBE UNSUBSCRIBE WAIT DUMP READONLY".split())


# Reads the commands in a stream that may be cut anywhere, without keeping more
# than the beginning and the end of a large value
class Commands:
    def __init__(self):
        self.buffer = bytearray()
        self.arguments, self.missing, self.count = [], 0, 0
        self.value, self.left = None, 0
        self.lost = False

    def feed(self, data):
        if self.lost:
            return
        self.buffer += data
        while not self.lost:
            if self.value is not None:
                part = self.buffer[:self.left]
                del self.buffer[:self.left]
                self.value.add(bytes(part[:max(0, self.left - 2)]))
                self.left -= len(part)
                if self.left:
                    return
                self.add(self.value.text())
                self.value = None
            else:
                end = self.buffer.find(b"\n")
                if end < 0:
                    self.lost = len(self.buffer) > KEPT_HEAD
                    return
                line = bytes(self.buffer[:end]).rstrip(b"\r")
                del self.buffer[:end + 1]
                self.read(line)
            if self.arguments and not self.missing:
                yield self.arguments, self.count
                self.arguments = []

    def add(self, text):
        self.count += 1
        self.missing -= 1
        if len(self.arguments) < MAX_ARGUMENTS:
            self.arguments.append(text)

    def read(self, line):
        if self.missing:
            if re.fullmatch(rb"\$\d{1,9}", line):
                self.value, self.left = Kept(), int(line[1:]) + 2
            else:
                self.lost = True
        elif line.startswith(b"*"):
            if re.fullmatch(rb"\*-?\d{1,7}", line):
                self.arguments, self.missing, self.count = [], max(0, int(line[1:])), 0
            else:
                self.lost = True
        elif line.strip():
            try:
                self.arguments = [shorten(word) for word in shlex.split(as_text(line))][:MAX_ARGUMENTS]
            except ValueError:
                self.arguments = [shorten(word) for word in as_text(line).split()][:MAX_ARGUMENTS]
            self.count = len(self.arguments)


# On one line, as a crontab put in a key would otherwise hide its command
def quoted(text):
    text = " ; ".join(line.strip() for line in text.splitlines() if line.strip()) if "\n" in text else text
    if text and not re.search(r"[\s\"']", text):
        return text
    return '"' + text.replace('"', '\\"') + '"'


def written(arguments, count):
    more = f" ...({count - len(arguments)} more)" if count > len(arguments) else ""
    return shorten(" ".join(map(quoted, arguments)) + more)


class RedisSession(Session):
    accounts, password = {}, ""

    def __init__(self, *args):
        super().__init__(*args)
        self.reader = Commands()
        self.logged_in = not self.password

    async def run(self):
        with self.state.visit():
            await self.talk()

    async def requests(self):
        while data := await asyncio.wait_for(self.client_in.read(CHUNK), IDLE_SECONDS):
            now = timestamp()
            for arguments, count in self.reader.feed(data):
                self.note(arguments, count, now)
            self.server_out.write(data)
            await self.server_out.drain()
        await self.sent_everything()

    # As the server does: without a password, the default user accepts anything
    # when it is named, and refuses a password alone
    def accepted(self, user, password):
        if user is None:
            return bool(self.password) and password == self.password
        if user == "default":
            return not self.password or password == self.password
        return self.accounts.get(user) == password

    def note(self, arguments, count, now):
        name = arguments[0].upper()
        # The headers of a web request, or a scan for another protocol: no such command exists
        if not name.isprintable() or name.endswith(":"):
            return
        if re.match(r"(GET|HEAD|POST|OPTIONS|PUT) \S+ HTTP/\d", " ".join(arguments[:3]), re.I):
            self.record(ts=now, web=written(arguments, count))
            return
        login = None
        if name == "AUTH" and count in (2, 3):
            login = (arguments[1] if count == 3 else None, arguments[-1])
        elif name == "HELLO":
            words = [word.upper() for word in arguments]
            at = words.index("AUTH") if "AUTH" in words else count
            if at + 2 < len(arguments):
                login = tuple(arguments[at + 1:at + 3])
        if login:
            ok = self.accepted(*login)
            self.logged_in = self.logged_in or ok
            self.login((login[0] or "default").encode(), login[1].encode(), ok, now)
            return
        # Every client says so when it leaves
        if name in ("QUIT", "HELLO"):
            return
        if name == "RESET":
            self.logged_in = not self.password
        if self.logged_in:
            self.command(written(arguments, count), now)
            if name not in READS and [name, *arguments[1:2]] != ["CONFIG", "GET"]:
                self.state.changed()
        else:
            self.record(ts=now, refused=written(arguments, count))


def token(rng, size, alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
    return "".join(rng.choice(alphabet) for _ in range(size))


# The cache of the application that the web decoy speaks of
def make_keys(company, stack, database, rng):
    keys, short = [], company.short
    rows = {topic: company.renamed(topic) for topic in company.rows}
    plural = company.names["customers"]
    customers = rng.sample(rows["customers"], rng.randint(12, 60))
    staff = rng.sample(company.rows["staff"], rng.randint(3, 9))
    one = f"{plural[:-3]}y" if plural.endswith("ies") else plural.removesuffix("s")

    def text(value):
        return json.dumps(value, separators=(",", ":"))

    if stack == "laravel":
        join = rng.choice("_-")
        name = company.slug.replace("-", join)
        prefix, cache = f"{name}{join}database{join}", f"{name}{join}cache{join}{rng.choice((':', ''))}"
        for row in customers:
            keys.append(("SET", f"{prefix}{cache}{one}.{row['id']}", text(row)))
        for person in staff:
            keys.append(("SET", f"{prefix}{cache}{token(rng, 40)}", f's:{len(text(person))}:"{text(person)}";'))
        keys.append(("SET", f"{prefix}{cache}illuminate:queue:restart",
                     str(int(time.mktime(company.today.timetuple())) - rng.randint(900, 900_000))))
    elif stack == "django":
        prefix = rng.choice(("", "", short, "site"))
        for row in customers:
            keys.append(("SET", f"{prefix}:1:{one}:{row['id']}", text(row)))
        for person in staff:
            keys.append(("SET", f"{prefix}:1:django.contrib.sessions.cache{token(rng, 32).lower()}",
                         text({"_auth_user_id": str(person["id"])})))
        for queue in ("celery", "celery.pidbox", "celeryev"):
            keys.append(("SADD", f"_kombu.binding.{queue}", f"{queue}\x06\x16\x06\x16{queue}"))
    elif stack == "symfony":
        space = token(rng, 10)
        for row in customers:
            keys.append(("SET", f"{space}:{one}_{row['id']}", text(row)))
        for person in staff:
            keys.append(("SET", f"sf_s{token(rng, 26).lower()}", f'_sf2_attributes|a:1:{{s:7:"user_id";i:{person["id"]};}}'))
        for n in range(rng.randint(2, 6)):
            keys.append(("XADD", "messages", "*", "message", text({"body": f"a:1:{{s:2:\"id\";i:{rng.randint(1, 900)};}}", "headers": []})))
    elif stack == "rails":
        for row in customers:
            keys.append(("SET", f"{rng.choice(('cache', short))}:{plural}/{row['id']}", text(row)))
        for person in staff:
            keys.append(("SET", f"session:2::{token(rng, 64, '0123456789abcdef')}", text({"warden.user.user.key": [[person["id"]]]})))
        queues = ("default", rng.choice(("mailers", "low", "critical", "exports")))
        keys += [("SADD", "queues", *queues), ("SET", "stat:processed", str(rng.randint(2000, 900000))),
                 ("SET", "stat:failed", str(rng.randint(0, 400))),
                 ("SET", f"stat:processed:{company.today.isoformat()}", str(rng.randint(40, 4000)))]
    elif stack == "spring":
        for row in customers:
            keys.append(("SET", f"{plural}::{row['id']}", text(row)))
        for person in staff:
            digits = token(rng, 32, "0123456789abcdef")
            session = "-".join((digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:]))
            keys.append(("HSET", f"spring:session:sessions:{session}", "maxInactiveInterval", "1800", "sessionAttr:USER_ID",
                         str(person["id"])))
    else:
        cache, session = rng.choice(("cache", short, "app", "api")), rng.choice(("sess", "session", f"{short}:sess"))
        for row in customers:
            keys.append(("SET", f"{cache}:{plural}:{row['id']}", text(row)))
        for person in staff:
            keys.append(("SET", f"{session}:{token(rng, 32)}", text(
                {"cookie": {"originalMaxAge": rng.choice((3600000, 86400000, 604800000)), "httpOnly": True, "path": "/"},
                 "userId": person["id"], "role": person["role"]})))
        keys.append(("SET", f"bull:{rng.choice((f'{short}-mail', 'mail', 'reports', 'jobs'))}:id", str(rng.randint(200, 20000))))
    figures = {plural: str(len(rows["customers"])), company.names["invoices"]: str(len(rows["invoices"])),
               rng.choice(("refreshed_on", "updated", "date", "last_run")): company.today.isoformat()}
    keys.append(("HSET", f"{database}:{rng.choice(('stats', 'counters', 'summary', 'metrics', 'dashboard', 'totals'))}",
                 *(word for pair in figures.items() for word in pair)))
    return keys


def as_protocol(commands):
    out = bytearray()
    for words in commands:
        out += b"*%d\r\n" % len(words)
        for word in words:
            raw = word.encode()
            out += b"$%d\r\n%s\r\n" % (len(raw), raw)
    return bytes(out)


def make_settings(rng, password, accounts):
    lines = [f"databases {rng.choice((16, 16, 16, 4, 8, 20, 32, 64))}",
             f"maxmemory {rng.choice((48, 56, 64, 72, 80, 96, 100, 120))}mb",
             f"maxmemory-policy {rng.choice(('noeviction', 'allkeys-lru', 'volatile-lru', 'allkeys-lfu', 'volatile-ttl', 'allkeys-random'))}",
             f"tcp-keepalive {rng.choice((30, 60, 120, 180, 240, 300))}",
             f"slowlog-max-len {rng.choice((100, 128, 200, 256, 500, 512, 1000, 1024))}",
             f"slowlog-log-slower-than {rng.choice((1000, 5000, 10000, 20000, 50000))}",
             f"hz {rng.choice((10, 10, 15, 20, 50))}",
             f"tcp-backlog {rng.choice((128, 256, 511, 511, 1024))}",
             rng.choice(("save 900 1 300 10 60 10000", "save 3600 1 300 100 60 10000", "save 900 1", "save 1800 1",
                         "save 600 1 60 1000", "save 3600 1", "save 300 10"))]
    if password:
        lines.append(f"requirepass {password}")
    lines += [f"user {name} on #{hashlib.sha256(secret.encode()).hexdigest()} ~* &* +@all"
              for name, secret in accounts.items()]
    return "\n".join(lines) + "\n"


def main():
    os.umask(0o022)
    seed, brand = os.environ.pop("DECOY_SEED", ""), os.environ.pop("DECOY_BRAND", "")
    bait_user, bait_password = os.environ.pop("BAIT_NAME", ""), os.environ.pop("BAIT_SECRET", "")
    company = Company(seed, os.uname().nodename, brand or "Customer Portal", bait_user)
    RedisSession.password = os.environ.pop("ACCOUNT_SECRET", "")
    RedisSession.accounts = {bait_user: bait_password} if bait_user and bait_password else {}
    relay = Relay("redis", PORT, SERVER_PORT, RedisSession, EventLog(LOG_FILE, "redis"), bait_user=bait_user,
                  record_passwords=os.environ.pop("LOGIN_TRACE", "").lower() in ("yes", "true", "on", "1"))
    rng = random.Random(f"redis|{seed or company.slug}")
    settings = make_settings(rng, RedisSession.password, RedisSession.accounts)
    keys = make_keys(company, os.environ.pop("APP_STACK", ""), os.environ.pop("APP_DATABASE", "") or "app", rng)
    relay.state.give({"settings.conf": settings.encode(), "data": as_protocol(keys)})
    relay.start()


if __name__ == "__main__":
    main()
