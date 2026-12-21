from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import math
import os
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from pymongo import MongoClient, ReturnDocument, UpdateOne
from pymongo.errors import PyMongoError

from melissae_config import mongo_uri, setting

MONGO_URI = mongo_uri()
DB_NAME = os.getenv("MONGO_DB", "melissae")

COLLECTION = "campaigns"
META_COLLECTION = "meta"
META_ID = "campaigns"
LOCK_PATH = "/tmp/melissae-campaigns.lock"

SHELL_PROTOCOLS = ("ssh", "telnet")
AUTH_PROTOCOLS = ("ssh", "ftp", "telnet")
SESSION_GAP = timedelta(minutes=30)

STRONG, MEDIUM, WEAK = "strong", "medium", "weak"
WEIGHTS = {MEDIUM: 0.6, WEAK: 0.3}
LINK_THRESHOLD = 1.0
MAX_PAIR_DF = 200
COMMON_MIN_DF = 20
COMMON_DF_RATIO = 0.1
STRONG_DF_RATIO = 0.8
STRONG_GUARD_MIN_IPS = 50
PAIR_BUDGET = 5_000_000
MAX_TOKENS_PER_KIND = 300
MIN_SEQUENCE = 4

KIND_LABELS = {
    "dl_host": "Payload host",
    "dl_url": "Payload URL",
    "cmdseq": "Identical shell script",
    "cmd": "Command",
    "ua": "User-agent",
    "userset": "Credential dictionary",
    "pathset": "HTTP path set",
    "ftp_file": "FTP upload",
    "mqtt_topic": "MQTT topic",
    "ref_ip": "Referenced IP",
    "user": "Username",
    "path": "HTTP path",
    "tempo": "Request rhythm",
}
KIND_STRENGTH = {
    "dl_host": STRONG, "dl_url": STRONG, "cmdseq": STRONG,
    "cmd": MEDIUM, "ua": MEDIUM, "userset": MEDIUM, "pathset": MEDIUM,
    "ftp_file": MEDIUM, "mqtt_topic": MEDIUM, "ref_ip": MEDIUM,
    "user": WEAK, "path": WEAK, "tempo": WEAK,
}

COMMON_HOSTS = {
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.githubusercontent.com",
    "gitlab.com", "bitbucket.org", "pastebin.com", "transfer.sh", "google.com", "www.google.com",
    "ifconfig.me", "ifconfig.co", "ipinfo.io", "api.ipify.org", "icanhazip.com", "ipecho.net",
    "checkip.amazonaws.com", "ident.me", "ip.sb", "myip.ipip.net", "api.ip.sb", "wtfismyip.com",
    "example.com", "localhost",
}
TRIVIAL_COMMANDS = {
    "uname -a", "uname -m", "uname -r", "uname -s", "uname -n", "uname -v", "uname -o", "uname -p",
    "cat /etc/passwd", "cat /etc/issue", "cat /etc/os-release", "cat /proc/cpuinfo", "cat /proc/meminfo",
    "cat /proc/version", "free -m", "free -h", "free -g", "df -h", "ps aux", "ps -ef", "ps -aux",
    "ls -la", "ls -al", "ls -l", "ls -a", "ls /tmp", "cd /tmp", "cd ~", "uptime", "nproc", "lscpu",
    "ifconfig", "ip a", "ip addr", "ip route", "netstat -an", "netstat -tulpn", "netstat -antp",
    "whoami", "hostname", "history", "logout", "exit", "clear", "echo $shell", "echo $path",
    "crontab -l", "last", "lspci", "top", "env", "export", "sudo -l", "id",
}

_AUTH_ACTION_RE = re.compile(
    r"^(login (successful|failed)|root login successful|accepted |failed |invalid user|session opened)", re.I)
_SUCCESS_RE = re.compile(r"successful|accepted|session opened", re.I)
_FAILED_AUTH_RE = re.compile(r"^(login failed|failed |invalid user)", re.I)
_URL_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>|;`)]+", re.I)
_IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_HOST_RE = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}$", re.I)
_TRANSFER_RE = re.compile(r"\b(?:wget|curl|tftp|ftpget|nc|ncat|netcat|socat)\b|/dev/(?:tcp|udp)/", re.I)
_BYTES_RE = re.compile(r"(?:\\x[0-9a-f]{2}){2,}", re.I)
_BLOB_RE = re.compile(r"[a-z0-9+/=]{40,}", re.I)
_HEX_RE = re.compile(r"\b[0-9a-f]{8,}\b", re.I)
_RAND_RE = re.compile(r"\b(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{10,}\b", re.I)
_DIGITS_RE = re.compile(r"\d+")
_SPACE_RE = re.compile(r"\s+")
_MQTT_TOPIC_RE = re.compile(r'^(?:subscribe to|publish to) "(.{1,200})"', re.I)
_FTP_PUT_RE = re.compile(r"^put /?(.{1,200}?)(?: \((?:\d+ bytes|failed|refused)\))?$", re.I)
_LOGIN_ACTION_PATTERN = r"^(login (successful|failed)|root login successful)"


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_iso(value) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00").replace(" ", "T", 1))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _int_setting(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(setting(name, str(default)))))
    except ValueError:
        return default


def lookback_days() -> int:
    return _int_setting("MELISSAE_CAMPAIGN_LOOKBACK_DAYS", 30, 1, 365)


def interval_minutes() -> int:
    return _int_setting("MELISSAE_CAMPAIGN_INTERVAL_MINUTES", 10, 1, 1440)


def _digest(parts: Iterable[str]) -> str:
    return hashlib.sha1("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def _clip(value: str, limit: int = 300) -> str:
    return value if len(value) <= limit else value[:limit]


def _url_host(url: str) -> str:
    rest = re.sub(r"^[a-z]+://", "", url, flags=re.I)
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    authority = authority.rsplit("@", 1)[-1]
    if authority.startswith("["):
        return authority[1:].split("]", 1)[0].lower()
    return authority.split(":", 1)[0].lower().rstrip(".")


def _mask_url(match: "re.Match[str]") -> str:
    url = match.group(0)
    scheme, _, rest = url.partition("://")
    authority, sep, tail = rest.partition("/")
    port = ""
    host_part = authority.rsplit("@", 1)[-1]
    if not host_part.startswith("[") and ":" in host_part:
        port = ":" + host_part.rsplit(":", 1)[1]
    return f"{scheme.lower()}://<host>{port}{sep}{tail}"


def _mask_blob(match: "re.Match[str]") -> str:
    value = match.group(0)
    if any(c.isdigit() for c in value) and value.count("/") * 8 < len(value):
        return "<blob>"
    return value


def normalize_command(raw: str) -> str:
    text = _SPACE_RE.sub(" ", str(raw or "")).strip().lower()
    if not text:
        return ""
    text = _URL_RE.sub(_mask_url, text)
    text = _IPV4_RE.sub("<ip>", text)
    text = _BYTES_RE.sub("<bytes>", text)
    text = _BLOB_RE.sub(_mask_blob, text)
    text = _HEX_RE.sub(lambda m: m.group(0) if m.group(0).isalpha() else "<hex>", text)
    text = _RAND_RE.sub("<rand>", text)
    text = _DIGITS_RE.sub("<n>", text)
    return _clip(text)


def is_trivial(normalized: str) -> bool:
    return len(normalized) < 8 or normalized in TRIVIAL_COMMANDS


def _routable_host(host: str) -> bool:
    if not host or host == "localhost":
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return bool(_HOST_RE.match(host))
    return not (addr.is_loopback or addr.is_unspecified or addr.is_private
                or addr.is_link_local or addr.is_multicast or addr.is_reserved)


def extract_iocs(command: str, attacker_ip: str) -> Tuple[Set[str], Set[str], Set[str]]:
    urls, hosts, ips = set(), set(), set()
    for url in _URL_RE.findall(command):
        url = url.rstrip(".,")
        host = _url_host(url)
        if not _routable_host(host) or host == attacker_ip:
            continue
        urls.add(_clip(url, 500))
        hosts.add(host)
    transfer = bool(_TRANSFER_RE.search(command))
    for found in _IPV4_RE.findall(command):
        if found == attacker_ip or found in hosts or not _routable_host(found):
            continue
        (hosts if transfer else ips).add(found)
    return urls, hosts, ips


def _is_command(doc: Dict) -> bool:
    if doc.get("kind") == "command":
        return True
    return doc.get("protocol") in SHELL_PROTOCOLS and not _AUTH_ACTION_RE.match(str(doc.get("action") or ""))


class Profile:
    __slots__ = ("ip", "tokens", "first_seen", "last_seen", "protocols", "sensors", "events",
                 "commands", "raw_commands", "users", "uas", "paths", "urls", "hosts", "ips",
                 "logins", "downloads", "details")

    def __init__(self, ip: str):
        self.ip = ip
        self.tokens: Dict[Tuple[str, str], None] = {}
        self.first_seen: Optional[str] = None
        self.last_seen: Optional[str] = None
        self.protocols: Set[str] = set()
        self.sensors: Set[str] = set()
        self.events = 0
        self.commands: Dict[str, str] = {}
        self.raw_commands = 0
        self.users: Set[str] = set()
        self.uas: Set[str] = set()
        self.paths: Set[str] = set()
        self.urls: Set[str] = set()
        self.hosts: Set[str] = set()
        self.ips: Set[str] = set()
        self.logins = 0
        self.downloads = 0
        self.details: Dict[Tuple[str, str], str] = {}

    def add(self, kind: str, value: str) -> None:
        if value:
            self.tokens[(kind, value)] = None


def _valid_ip(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _sensor_hosts(db) -> Set[str]:
    try:
        return {str(h).strip().lower() for h in db["sensors"].distinct("host") if isinstance(h, str) and h.strip()}
    except PyMongoError:
        return set()


def collect_profiles(db, since_iso: str, ignored_hosts: Optional[Set[str]] = None) -> Dict[str, Profile]:
    ignored = ignored_hosts or set()
    profiles: Dict[str, Profile] = {}

    def profile(ip) -> Optional[Profile]:
        if not _valid_ip(ip):
            return None
        p = profiles.get(ip)
        if p is None:
            p = profiles[ip] = Profile(ip)
        return p

    window = {"timestamp": {"$gte": since_iso}}

    for row in db["logs"].aggregate([
        {"$match": window},
        {"$group": {"_id": {"ip": "$ip", "protocol": "$protocol"}, "count": {"$sum": 1},
                    "first": {"$min": "$timestamp"}, "last": {"$max": "$timestamp"},
                    "sensors": {"$addToSet": "$sensor_id"}}},
    ], allowDiskUse=True):
        key = row.get("_id") or {}
        p = profile(key.get("ip"))
        if p is None:
            continue
        proto = key.get("protocol")
        count = int(row.get("count") or 0)
        first, last = row.get("first"), row.get("last")
        p.events += count
        if isinstance(proto, str) and proto:
            p.protocols.add(proto)
        p.sensors.update(s for s in (row.get("sensors") or []) if isinstance(s, str) and s)
        if isinstance(first, str) and (p.first_seen is None or first < p.first_seen):
            p.first_seen = first
        if isinstance(last, str) and (p.last_seen is None or last > p.last_seen):
            p.last_seen = last
        start, end = _parse_iso(first), _parse_iso(last)
        if isinstance(proto, str) and proto and count >= 5 and start and end:
            gap = max(0.0, (end - start).total_seconds()) / (count - 1)
            p.add("tempo", f"{proto}:gap{round(math.log2(gap + 1))}:n{round(math.log2(count))}")

    shell_query = {**window, "$or": [
        {"kind": "command"},
        {"protocol": {"$in": list(SHELL_PROTOCOLS)}, "action": {"$not": _FAILED_AUTH_RE}},
    ]}
    by_ip_events: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
    for doc in db["logs"].find(shell_query, {"_id": 0, "ip": 1, "protocol": 1, "action": 1,
                                             "kind": 1, "timestamp": 1, "user": 1}):
        p = profile(doc.get("ip"))
        if p is None:
            continue
        action = str(doc.get("action") or "")
        if not _is_command(doc):
            if doc.get("protocol") in SHELL_PROTOCOLS and _SUCCESS_RE.search(action):
                p.logins += 1
            continue
        by_ip_events[p.ip].append((str(doc.get("timestamp") or ""), str(doc.get("protocol") or ""), action))

    for ip, events in by_ip_events.items():
        p = profiles[ip]
        events.sort()
        sessions: Dict[str, List[List[str]]] = defaultdict(list)
        last_ts: Dict[str, datetime] = {}
        for ts, proto, action in events:
            p.raw_commands += 1
            norm = normalize_command(action)
            dt = _parse_iso(ts)
            if dt is not None:
                prev = last_ts.get(proto)
                if prev is None or dt - prev > SESSION_GAP:
                    sessions[proto].append([])
                last_ts[proto] = dt
            elif not sessions[proto]:
                sessions[proto].append([])
            if norm:
                current = sessions[proto][-1]
                if not current or current[-1] != norm:
                    current.append(norm)
                if not is_trivial(norm) and norm not in p.commands and len(p.commands) < MAX_TOKENS_PER_KIND:
                    p.commands[norm] = _clip(action, 500)
            urls, hosts, ips = extract_iocs(action, ip)
            urls = {u for u in urls if _url_host(u) not in ignored}
            hosts -= ignored
            ips -= ignored
            if urls or hosts:
                p.downloads += 1
            p.urls.update(urls)
            p.hosts.update(hosts)
            p.ips.update(ips)
        for norm in p.commands:
            p.add("cmd", norm)
        for url in list(p.urls)[:MAX_TOKENS_PER_KIND]:
            p.add("dl_url", url.lower())
        for host in list(p.hosts)[:MAX_TOKENS_PER_KIND]:
            p.add("dl_host", host)
        for ref in list(p.ips)[:MAX_TOKENS_PER_KIND]:
            p.add("ref_ip", ref)
        for runs in sessions.values():
            for seq in runs:
                distinct = list(dict.fromkeys(seq))
                if len(distinct) >= MIN_SEQUENCE and sum(1 for c in distinct if not is_trivial(c)) >= 2:
                    digest = _digest(distinct)
                    p.add("cmdseq", digest)
                    more = f" (+{len(distinct) - 8} more)" if len(distinct) > 8 else ""
                    p.details[("cmdseq", digest)] = " ; ".join(distinct[:8]) + more

    for row in db["logs"].aggregate([
        {"$match": {**window, "protocol": {"$in": list(AUTH_PROTOCOLS)}, "kind": {"$ne": "command"},
                    "action": {"$regex": _LOGIN_ACTION_PATTERN, "$options": "i"},
                    "user": {"$type": "string", "$ne": ""}}},
        {"$group": {"_id": {"ip": "$ip", "user": "$user"}}},
    ], allowDiskUse=True):
        key = row.get("_id") or {}
        p = profile(key.get("ip"))
        user = key.get("user")
        if p is None or not isinstance(user, str):
            continue
        user = _clip(user.strip(), 64)
        if user and len(p.users) < MAX_TOKENS_PER_KIND:
            p.users.add(user)

    for row in db["logs"].aggregate([
        {"$match": {**window, "protocol": "http", "kind": {"$ne": "command"}}},
        {"$group": {"_id": {"ip": "$ip", "path": "$path", "ua": "$user-agent"}}},
    ], allowDiskUse=True):
        key = row.get("_id") or {}
        p = profile(key.get("ip"))
        if p is None:
            continue
        path, ua = key.get("path"), key.get("ua")
        if isinstance(path, str) and path.strip() and len(p.paths) < MAX_TOKENS_PER_KIND:
            p.paths.add(_clip(path.strip(), 300))
        if isinstance(ua, str) and ua.strip() not in ("", "-") and len(p.uas) < 20:
            p.uas.add(_clip(ua.strip(), 300))

    drops = {**window, "$or": [
        {"protocol": "mqtt", "action": {"$regex": '^(subscribe|publish) to "', "$options": "i"}},
        {"protocol": "ftp", "action": {"$regex": "^put ", "$options": "i"}},
    ]}
    for doc in db["logs"].find(drops, {"_id": 0, "ip": 1, "protocol": 1, "action": 1}):
        action = str(doc.get("action") or "")
        rx = _MQTT_TOPIC_RE if doc.get("protocol") == "mqtt" else _FTP_PUT_RE
        match = rx.match(action)
        if not match:
            continue
        p = profile(doc.get("ip"))
        if p is not None:
            p.add("mqtt_topic" if doc.get("protocol") == "mqtt" else "ftp_file", match.group(1).strip())

    for p in profiles.values():
        for user in p.users:
            p.add("user", user)
        if 3 <= len(p.users) < MAX_TOKENS_PER_KIND:
            users = sorted(p.users)
            digest = _digest(users)
            p.add("userset", digest)
            more = f" (+{len(users) - 10} more)" if len(users) > 10 else ""
            p.details[("userset", digest)] = ", ".join(users[:10]) + more
        for ua in p.uas:
            p.add("ua", ua.lower())
            p.details.setdefault(("ua", ua.lower()), ua)
        norm_paths = sorted({normalize_command(path) for path in p.paths} - {""})
        for path in norm_paths:
            p.add("path", path)
        if len(norm_paths) >= 3 and len(p.paths) < MAX_TOKENS_PER_KIND:
            digest = _digest(norm_paths)
            p.add("pathset", digest)
            more = f" (+{len(norm_paths) - 6} more)" if len(norm_paths) > 6 else ""
            p.details[("pathset", digest)] = ", ".join(norm_paths[:6]) + more
    return profiles


class UnionFind:
    def __init__(self):
        self.parent: Dict[str, str] = {}

    def find(self, x: str) -> str:
        root = x
        while self.parent.get(root, root) != root:
            root = self.parent[root]
        while x != root:
            nxt = self.parent.get(x, x)
            self.parent[x] = root
            x = nxt
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _strength(kind: str, value: str) -> str:
    if kind == "dl_host" and value in COMMON_HOSTS:
        return MEDIUM
    if kind == "dl_url" and _url_host(value) in COMMON_HOSTS:
        return MEDIUM
    return KIND_STRENGTH[kind]


def is_common(df: int, n: int) -> bool:
    return df > MAX_PAIR_DF or df > max(COMMON_MIN_DF, COMMON_DF_RATIO * n)


def effective_strength(kind: str, value: str, df: int, n: int) -> str:
    strength = _strength(kind, value)
    if strength == STRONG and n >= STRONG_GUARD_MIN_IPS and df > STRONG_DF_RATIO * n:
        return MEDIUM
    return strength


def idf(df: int, n: int) -> float:
    if n <= 1 or df <= 0:
        return 1.0
    return math.log(1 + n / df) / math.log(1 + n)


def token_weight(strength: str, df: int, n: int) -> float:
    if strength == STRONG:
        return 1.0
    return WEIGHTS[strength] * idf(df, n)


def cluster(profiles: Dict[str, Profile]) -> Tuple[List[List[str]], Dict[Tuple[str, str], List[str]]]:
    index: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for ip in sorted(profiles):
        for token in profiles[ip].tokens:
            index[token].append(ip)
    n = len(profiles)
    shared = {tok: ips for tok, ips in index.items() if len(ips) >= 2}

    uf = UnionFind()
    pairs: Dict[Tuple[str, str], List] = {}
    ranked = []
    for (kind, value), ips in shared.items():
        df = len(ips)
        strength = effective_strength(kind, value, df, n)
        if strength == STRONG:
            first = ips[0]
            for other in ips[1:]:
                uf.union(first, other)
            continue
        if is_common(df, n):
            continue
        ranked.append((-token_weight(strength, df, n), kind, value, strength, ips))
    ranked.sort(key=lambda r: r[:3])

    for neg_weight, _kind, _value, strength, ips in ranked:
        weight = -neg_weight
        room = len(pairs) < PAIR_BUDGET
        for i in range(len(ips)):
            for j in range(i + 1, len(ips)):
                key = (ips[i], ips[j])
                entry = pairs.get(key)
                if entry is None:
                    if not room:
                        continue
                    entry = pairs[key] = [0.0, False]
                entry[0] += weight
                if strength != WEAK:
                    entry[1] = True

    for (a, b), (total, anchored) in pairs.items():
        if anchored and total >= LINK_THRESHOLD - 1e-9:
            uf.union(a, b)

    groups: Dict[str, List[str]] = defaultdict(list)
    for ip in profiles:
        groups[uf.find(ip)].append(ip)
    clusters = [sorted(members) for members in groups.values() if len(members) >= 2]
    clusters.sort(key=lambda m: (-len(m), m[0]))
    return clusters, shared


def evidence_by_cluster(clusters: List[List[str]], shared: Dict[Tuple[str, str], List[str]],
                        n: int) -> List[List[Dict]]:
    owner: Dict[str, int] = {}
    for idx, members in enumerate(clusters):
        for ip in members:
            owner[ip] = idx
    rows: List[List[Dict]] = [[] for _ in clusters]
    for (kind, value), ips in shared.items():
        hits: Dict[int, int] = defaultdict(int)
        for ip in ips:
            idx = owner.get(ip)
            if idx is not None:
                hits[idx] += 1
        if not hits:
            continue
        df = len(ips)
        strength = effective_strength(kind, value, df, n)
        if strength != STRONG and is_common(df, n):
            continue
        weight = token_weight(strength, df, n)
        for idx, count in hits.items():
            if count < 2:
                continue
            rows[idx].append({
                "kind": kind,
                "label": KIND_LABELS.get(kind, kind),
                "strength": strength,
                "value": value,
                "members": count,
                "seen_outside": df - count,
                "weight": round(weight, 3),
            })
    for evidence in rows:
        evidence.sort(key=lambda r: (-(r["weight"] * r["members"]), r["kind"], r["value"]))
        del evidence[30:]
    return rows


def _top(counter: Dict[str, int], limit: int) -> List[Dict]:
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"value": k, "members": v} for k, v in items]


def _every(seconds: float) -> str:
    if seconds < 90:
        return f"{max(1, round(seconds))}s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    if seconds < 129600:
        return f"{round(seconds / 3600)} h"
    return f"{round(seconds / 86400)} d"


def _display_value(row: Dict, group: List[Profile]) -> str:
    kind, value = row["kind"], row["value"]
    detail = next((p.details[(kind, value)] for p in group if (kind, value) in p.details), "")
    if kind in ("cmdseq", "userset", "pathset"):
        lead = {"cmdseq": "Same command sequence", "userset": "Same usernames",
                "pathset": "Same HTTP paths"}[kind]
        return f"{lead}: {detail}" if detail else lead
    if kind == "tempo":
        parts = value.split(":")
        if len(parts) == 3 and parts[1].startswith("gap") and parts[2].startswith("n"):
            try:
                gap = 2 ** int(parts[1][3:]) - 1
                events = 2 ** int(parts[2][1:])
                return f"{parts[0].upper()}: ~{events} events, one every ~{_every(gap)}"
            except ValueError:
                pass
    return detail or value


TITLE_FOCUS_MAX = 42
_NOT_A_TOOL = {
    "cd", "echo", "printf", "export", "unset", "set", "history", "exit", "logout", "clear", "true", "false",
    "sleep", "source", ".", "[", "[[", "test", "if", "then", "else", "fi", "do", "done", "for", "while",
    "sudo", "nohup", "env", "exec", "time", "command", "busybox",
}
_SEGMENT_SPLIT_RE = re.compile(r"\s*(?:;|&&|\|\||\||&|\n)\s*")
_UA_TOOLS = (
    ("zgrab", "zgrab"), ("masscan", "masscan"), ("nmap", "Nmap"), ("nuclei", "Nuclei"), ("sqlmap", "sqlmap"),
    ("nikto", "Nikto"), ("gobuster", "gobuster"), ("dirbuster", "DirBuster"), ("ffuf", "ffuf"),
    ("wpscan", "WPScan"), ("censys", "Censys"), ("shodan", "Shodan"), ("expanse", "Expanse"),
    ("l9explore", "LeakIX"), ("l9tcpid", "LeakIX"), ("internet-measurement", "Internet measurement"),
    ("python-requests", None), ("python-urllib", None), ("aiohttp", None), ("httpx", None),
    ("go-http-client", None), ("curl/", None), ("wget/", None), ("libwww-perl", None),
    ("okhttp", None), ("java/", None), ("apache-httpclient", None), ("hello, world", "Mirai-style scanner"),
)
_UA_COMPATIBLE_RE = re.compile(r"\(compatible;\s*([A-Za-z][\w.\-]*)")
_UA_OS = (("windows", "Windows"), ("android", "Android"), ("iphone", "iPhone"), ("mac os", "macOS"),
          ("linux", "Linux"))


def _short(text: str, limit: int = TITLE_FOCUS_MAX) -> str:
    text = _SPACE_RE.sub(" ", str(text or "")).strip()
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    for sep in (" ", "/", ";", ",", "?"):
        pos = cut.rfind(sep)
        if pos >= limit // 2:
            cut = cut[:pos]
            break
    return cut.rstrip(" /;,?.-") + "…"


def _short_host(host: str, limit: int = TITLE_FOCUS_MAX) -> str:
    host = str(host or "").strip()
    if len(host) <= limit:
        return host
    tail = host[-(limit - 1):]
    dot = tail.find(".")
    return "…" + (tail[dot + 1:] if 0 <= dot < len(tail) - 4 else tail)


def _listing(values: List[str], shown: int = 3, limit: int = TITLE_FOCUS_MAX) -> str:
    values = [v for v in values if v]
    if not values:
        return ""
    head = values[:shown]
    while len(head) > 1 and len(", ".join(head)) > limit - 4:
        head = head[:-1]
    text = ", ".join(_short(v, limit) for v in head)
    rest = len(values) - len(head)
    return f"{text} +{rest}" if rest > 0 else text


def command_tools(commands: Iterable[str]) -> List[str]:
    tools: List[str] = []
    for command in commands:
        for segment in _SEGMENT_SPLIT_RE.split(str(command or "")):
            words = segment.strip().split()
            while words and ("=" in words[0] and not words[0].startswith(("/", "."))):
                words = words[1:]
            if not words:
                continue
            word = words[0].strip("'\"()`{}")
            if word in ("sudo", "nohup", "busybox", "exec", "env", "command") and len(words) > 1:
                word = words[1].strip("'\"()`{}")
            if not word or word.startswith(("<", "-", "$")):
                continue
            name = word if word.startswith("./") else (word.rsplit("/", 1)[-1] or word)
            if name.lower() in _NOT_A_TOOL or name == "./" or len(name) > 32:
                continue
            if name not in tools:
                tools.append(name)
    return tools


def ua_label(ua: str) -> str:
    text = str(ua or "").strip()
    low = text.lower()
    for needle, label in _UA_TOOLS:
        if needle in low:
            if label:
                return label
            token = next((t for t in text.split() if t.lower().startswith(needle.rstrip("/"))), text.split()[0])
            return _short(token.strip("();,"), 32)
    if low.startswith("mozilla/"):
        bot = _UA_COMPATIBLE_RE.search(text)
        if bot and bot.group(1).lower() != "msie":
            return _short(bot.group(1), 32)
        os_name = next((name for needle, name in _UA_OS if needle in low), "")
        return f"Browser UA ({os_name})" if os_name else "Browser UA"
    return _short(text.split(" ")[0] if text else "unknown", 32)


def campaign_title(evidence: List[Dict], profiles: List[Profile], users: List[Dict],
                   paths: List[Dict]) -> Dict[str, str]:
    def first(kind):
        return next((e for e in evidence if e["kind"] == kind), None)

    def detail(row):
        return next((p.details[(row["kind"], row["value"])] for p in profiles
                     if (row["kind"], row["value"]) in p.details), "")

    shell = any(p.raw_commands for p in profiles)
    row = first("dl_host")
    if row:
        return {"kind": "Shell dropper" if shell else "Downloader", "focus": _short_host(row["value"])}
    row = first("dl_url")
    if row:
        return {"kind": "Shell dropper" if shell else "Downloader", "focus": _short_host(_url_host(row["value"]))}
    row = first("cmdseq")
    if row:
        steps = [c for c in detail(row).split(" ; ") if c and not c.startswith("(+")]
        raw = [next((p.commands[c] for p in profiles if c in p.commands), c) for c in steps]
        return {"kind": "Shell script", "focus": _listing(command_tools(raw), 4)}
    row = first("ftp_file")
    if row:
        name = row["value"].rstrip("/").rsplit("/", 1)[-1] or row["value"]
        return {"kind": "FTP upload", "focus": _short(name)}
    row = first("mqtt_topic")
    if row:
        return {"kind": "MQTT", "focus": _short(row["value"])}
    row = first("cmd")
    if row:
        tools = command_tools([next((p.commands[row["value"]] for p in profiles if row["value"] in p.commands),
                                    row["value"])])
        return {"kind": "Shell commands", "focus": _listing(tools, 4) if tools else _short(row["value"])}
    row = first("ua")
    if row:
        return {"kind": "HTTP tool", "focus": ua_label(row["value"])}
    if first("userset"):
        return {"kind": "Credential spraying", "focus": _listing([u["value"] for u in users], 3)}
    row = first("pathset")
    if row:
        return {"kind": "HTTP probing", "focus": _listing([p["value"] for p in paths], 2)}
    row = first("path")
    if row:
        return {"kind": "HTTP probing", "focus": _short(row["value"])}
    protocols = sorted({proto for p in profiles for proto in p.protocols})
    return {"kind": "Linked activity", "focus": _listing([p.upper() for p in protocols], 4)}


def title_text(title: Dict[str, str]) -> str:
    return f"{title['kind']} · {title['focus']}" if title.get("focus") else title["kind"]


def _stage(profiles: List[Profile]) -> str:
    if any(p.downloads for p in profiles):
        return "payload"
    if any(p.raw_commands for p in profiles):
        return "execution"
    if any(p.logins for p in profiles):
        return "access"
    return "recon"


def describe(members: List[str], profiles: Dict[str, Profile], evidence: List[Dict]) -> Dict:
    member_set = set(members)
    group = [profiles[ip] for ip in members]

    command_members: Dict[str, int] = defaultdict(int)
    command_example: Dict[str, str] = {}
    user_members: Dict[str, int] = defaultdict(int)
    ua_members: Dict[str, int] = defaultdict(int)
    path_members: Dict[str, int] = defaultdict(int)
    url_members: Dict[str, int] = defaultdict(int)
    host_members: Dict[str, int] = defaultdict(int)
    ip_members: Dict[str, int] = defaultdict(int)
    protocols: Set[str] = set()
    sensors: Set[str] = set()
    first_seen, last_seen = None, None
    events = 0
    for p in group:
        events += p.events
        protocols |= p.protocols
        sensors |= p.sensors
        if p.first_seen and (first_seen is None or p.first_seen < first_seen):
            first_seen = p.first_seen
        if p.last_seen and (last_seen is None or p.last_seen > last_seen):
            last_seen = p.last_seen
        for norm, raw in p.commands.items():
            command_members[norm] += 1
            command_example.setdefault(norm, raw)
        for user in p.users:
            user_members[user] += 1
        for ua in p.uas:
            ua_members[ua] += 1
        for path in p.paths:
            path_members[path] += 1
        for url in p.urls:
            url_members[url] += 1
        for host in p.hosts:
            host_members[host] += 1
        for ip in p.ips:
            ip_members[ip] += 1

    sample_commands = [
        {"command": command_example[norm], "normalized": norm, "members": count}
        for norm, count in sorted(command_members.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
    ]
    users = _top(user_members, 20)
    paths = _top(path_members, 15)
    for row in evidence:
        row["display"] = _clip(_display_value(row, group), 400)
    title = campaign_title(evidence, group, users, paths)

    return {
        "name": title_text(title),
        "title": title,
        "members": members,
        "size": len(members),
        "events": events,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "protocols": sorted(protocols),
        "sensors": sorted(sensors),
        "stage": _stage(group),
        "activity": {
            "shell": sum(1 for p in group if p.raw_commands),
            "downloads": sum(1 for p in group if p.downloads),
            "logins": sum(1 for p in group if p.logins),
        },
        "evidence": evidence,
        "commands": sample_commands,
        "users": users,
        "user_agents": _top(ua_members, 10),
        "paths": paths,
        "iocs": {
            "urls": _top(url_members, 50),
            "domains": _top({h: c for h, c in host_members.items() if not _IPV4_RE.fullmatch(h)}, 50),
            "ips": _top({i: c for i, c in ip_members.items() if i not in member_set}, 50),
        },
    }


def assign_ids(clusters: List[List[str]], previous: List[Dict]) -> List[Tuple[Optional[int], List[str]]]:
    owner: Dict[str, int] = {}
    for doc in previous:
        cid = doc.get("_id")
        if isinstance(cid, int):
            for ip in doc.get("members") or []:
                owner.setdefault(ip, cid)
    taken: Set[int] = set()
    assigned = []
    for members in clusters:
        overlap: Dict[int, int] = defaultdict(int)
        for ip in members:
            cid = owner.get(ip)
            if cid is not None and cid not in taken:
                overlap[cid] += 1
        best = None
        if overlap:
            best = min(overlap, key=lambda cid: (-overlap[cid], cid))
            taken.add(best)
        assigned.append((best, members))
    return assigned


def _next_id(db) -> int:
    doc = db[META_COLLECTION].find_one_and_update(
        {"_id": META_ID}, {"$inc": {"next_id": 1}}, upsert=True, return_document=ReturnDocument.AFTER)
    return int(doc["next_id"])


def rebuild_campaigns(db, now: Optional[datetime] = None) -> Dict:
    now = now or datetime.now(timezone.utc)
    started = time.monotonic()
    since = _utc_iso(now - timedelta(days=lookback_days()))
    profiles = collect_profiles(db, since, _sensor_hosts(db))
    clusters, shared = cluster(profiles)
    n = len(profiles)

    previous = list(db[COLLECTION].find({}, {"members": 1, "created_at": 1}))
    created_at = {doc["_id"]: doc.get("created_at") for doc in previous}
    meta = db[META_COLLECTION].find_one({"_id": META_ID}) or {}
    floor = max([int(meta.get("next_id") or 0)] + [d["_id"] for d in previous if isinstance(d["_id"], int)])
    if floor > int(meta.get("next_id") or 0):
        db[META_COLLECTION].update_one({"_id": META_ID}, {"$max": {"next_id": floor}}, upsert=True)

    now_iso = _utc_iso(now)
    ops, kept = [], []
    evidence = evidence_by_cluster(clusters, shared, n)
    for idx, (cid, members) in enumerate(assign_ids(clusters, previous)):
        if cid is None:
            cid = _next_id(db)
        doc = describe(members, profiles, evidence[idx])
        doc["created_at"] = created_at.get(cid) or now_iso
        doc["updated_at"] = now_iso
        kept.append(cid)
        ops.append(UpdateOne({"_id": cid}, {"$set": doc}, upsert=True))

    if ops:
        db[COLLECTION].bulk_write(ops, ordered=False)
    db[COLLECTION].delete_many({"_id": {"$nin": kept}})
    db[COLLECTION].create_index("members")
    db[COLLECTION].create_index([("last_seen", -1)])

    summary = {
        "campaigns": len(kept),
        "clustered_ips": sum(len(m) for m in clusters),
        "profiled_ips": n,
        "duration_s": round(time.monotonic() - started, 2),
    }
    db[META_COLLECTION].update_one(
        {"_id": META_ID},
        {"$set": {"last_run_at": now_iso, "last_error": None, "lookback_days": lookback_days(), **summary}},
        upsert=True,
    )
    return summary


def main() -> int:
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        db = client[DB_NAME]
        db[META_COLLECTION].update_one({"_id": META_ID},
                                       {"$set": {"started_at": _utc_iso(datetime.now(timezone.utc))}},
                                       upsert=True)
    except PyMongoError as e:
        print(f"[campaigns] mongo connect failed: {e}")
        return 1
    try:
        summary = rebuild_campaigns(db)
    except Exception as e:
        print(f"[campaigns] rebuild failed: {e}")
        try:
            db[META_COLLECTION].update_one({"_id": META_ID}, {"$set": {"last_error": str(e)[:500]}}, upsert=True)
        except PyMongoError:
            pass
        return 1
    print(f"[campaigns] campaigns={summary['campaigns']} clustered_ips={summary['clustered_ips']} "
          f"profiled_ips={summary['profiled_ips']} duration={summary['duration_s']}s")
    return 0


if __name__ == "__main__":
    try:
        _lock = open(LOCK_PATH, "a")
    except OSError as e:
        print(f"[campaigns] cannot open lock file {LOCK_PATH}: {e}")
        raise SystemExit(1)
    try:
        fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("[campaigns] previous run still in progress, skipping")
        raise SystemExit(75)
    sys.exit(main())
