from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from pymongo import MongoClient, ReturnDocument, UpdateOne
from pymongo.errors import PyMongoError

import changes
import rule_engine
import trusted_ips
from melissae_config import mongo_uri, setting, single_run

MONGO_URI = mongo_uri()
DB_NAME = os.getenv("MONGO_DB", "melissae")

COLLECTION = "campaigns"
META_COLLECTION = "meta"
META_ID = "campaigns"

SHELL_PROTOCOLS = ("ssh", "telnet")
AUTH_PROTOCOLS = ("ssh", "ftp", "telnet", "http", "mysql", "redis")
DATABASE_PROTOCOLS = ("mysql", "redis")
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
MAX_LOGIN_EVIDENCE = 5
MIN_SEQUENCE = 4
BRIDGE_MIN_WEIGHT = 1.5
MAX_GAPS_PER_IP = 2000
MAX_HISTORY = 90
MAX_LINEAGE = 30
MAX_MOVED = 500
RECENT = timedelta(hours=24)
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
FRAMEWORK_TAGS = {"artex": "ARTEX"}
TRADECRAFT_TAG = "agentic-framework"

DEFAULT_MCP_CLIENTS = {"mcp 0.1.0"}
# Beyond, the account says nothing about who used it: anyone scans for /.env
MAX_BAIT_READERS = 5
# A smaller file is often a test, or an output that many would produce
MIN_LINKING_FILE = 64

KIND_LABELS = {
    "bait": "Bait account read, then used",
    "bait_shared": "Bait account used, one of its readers",
    "client": "MCP client",
    "dl_host": "Payload host",
    "dl_url": "Payload URL",
    "exfil_host": "Exfiltration endpoint",
    "exfil_url": "Exfiltration URL",
    "llm_host": "LLM API contacted",
    "cmdseq": "Identical shell script",
    "cmd": "Command",
    "ua": "User-agent",
    "userset": "Credential dictionary",
    "login": "Username and password pair",
    "pathset": "HTTP path set",
    "file_hash": "Same dropped file",
    "ftp_file": "FTP upload",
    "ftp_payload": "Uploaded file (name and size)",
    "mqtt_topic": "MQTT topic",
    "ref_ip": "Referenced IP",
    "user": "Username",
    "path": "HTTP path",
    "tempo": "Request rhythm",
    "netblock": "Network block",
}
KIND_STRENGTH = {
    "dl_host": STRONG, "dl_url": STRONG, "cmdseq": STRONG, "ftp_payload": STRONG, "file_hash": STRONG,
    "exfil_url": STRONG, "bait": STRONG, "bait_shared": MEDIUM, "client": MEDIUM,
    "cmd": MEDIUM, "ua": MEDIUM, "userset": MEDIUM, "pathset": MEDIUM, "login": MEDIUM,
    "ftp_file": MEDIUM, "mqtt_topic": MEDIUM, "ref_ip": MEDIUM, "exfil_host": MEDIUM,
    "llm_host": MEDIUM,
    "user": WEAK, "path": WEAK, "tempo": WEAK, "netblock": WEAK,
}

COMMON_HOSTS = {
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.githubusercontent.com",
    "gitlab.com", "bitbucket.org", "pastebin.com", "transfer.sh", "google.com", "www.google.com",
    "ifconfig.me", "ifconfig.co", "ipinfo.io", "api.ipify.org", "icanhazip.com", "ipecho.net",
    "checkip.amazonaws.com", "ident.me", "ip.sb", "myip.ipip.net", "api.ip.sb", "wtfismyip.com",
    "example.com", "localhost",
    "webhook.site", "requestbin.com", "pipedream.net", "interact.sh", "oast.pro", "oast.live", "oast.site",
    "oast.online", "oast.fun", "oast.me", "oastify.com", "burpcollaborator.net", "dnslog.cn", "ceye.io",
    "canarytokens.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "api.openai.com", "api.anthropic.com", "api.deepseek.com", "open.bigmodel.cn", "api.x.ai",
    "generativelanguage.googleapis.com", "openrouter.ai", "xcai.pro",
}
LLM_HOSTS = {
    "api.openai.com", "api.anthropic.com", "api.deepseek.com", "open.bigmodel.cn", "api.x.ai",
    "generativelanguage.googleapis.com", "openrouter.ai", "xcai.pro",
}
COMMON_PASSWORDS = {
    "", "0", "0000", "00000000", "1", "111111", "1111", "11111111", "112233", "123", "123123", "123321", "1234",
    "12345", "123456", "1234567", "12345678", "123456789", "1234567890", "123qwe", "1q2w3e", "1q2w3e4r",
    "1q2w3e4r5t", "1qaz2wsx", "666666", "888888", "54321", "654321", "7ujmko0admin", "7ujmko0vizxv", "abc123",
    "admin", "admin1", "admin123", "admin1234", "admin@123", "administrator", "anko", "anonymous", "backup",
    "centos", "changeme", "debian", "default", "demo", "dreambox", "fucker", "ftp", "git", "guest", "hi3518",
    "hunt5759", "ikwb", "juantech", "jvbzd", "klv123", "klv1234", "letmein", "login", "master", "meinsm", "mysql",
    "nagios", "oracle", "p@ssw0rd", "p@ssword", "pass", "pass123", "passw0rd", "password", "password1",
    "password123", "postgres", "qwe123", "qwerty", "qwerty123", "raspberry", "realtek", "root", "root123",
    "root@123", "secret", "service", "smcadmin", "supervisor", "support", "system", "tech", "test", "test123",
    "tomcat", "toor", "ubnt", "ubuntu", "user", "user123", "vagrant", "vizxv", "welcome", "www", "xc3511",
    "xmhdipc", "zlxx.", "zte521",
}
TRIVIAL_COMMANDS = {
    # Started by sshd for every sftp and scp client, never typed
    "/usr/lib/openssh/sftp-server",
    "uname -a", "uname -m", "uname -r", "uname -s", "uname -n", "uname -v", "uname -o", "uname -p",
    "cat /etc/passwd", "cat /etc/issue", "cat /etc/os-release", "cat /proc/cpuinfo", "cat /proc/meminfo",
    "cat /proc/version", "free -m", "free -h", "free -g", "df -h", "ps aux", "ps -ef", "ps -aux",
    "ls -la", "ls -al", "ls -l", "ls -a", "ls /tmp", "cd /tmp", "cd ~", "uptime", "nproc", "lscpu",
    "ifconfig", "ip a", "ip addr", "ip route", "netstat -an", "netstat -tulpn", "netstat -antp",
    "whoami", "hostname", "history", "logout", "exit", "clear", "echo $shell", "echo $path",
    "crontab -l", "last", "lspci", "top", "env", "export", "sudo -l", "id",
}
# Queries that say nothing about who sent them: drivers open every connection with
# the same ones, and two visitors of a sensor read or erase the same tables. Attackers
# write what is read here: there is only one way to match a comment, or a short query
# made of many of them would take hours
_DATABASE_NOISE_RE = re.compile(
    r"^(?:/\*[^*]*\*+(?:[^/*][^*]*\*+)*/ ?)*"
    r"(?:select|show|set (?!global)|use|desc|describe|explain|start transaction|begin|commit|rollback"
    r"|savepoint|lock tables|unlock tables|flush|kill|drop|truncate|delete from|ping|info|client|command|keys|scan"
    r"|dbsize|[a-z]?get|h(?:mget|getall|keys|vals|len|scan)|l(?:range|len)|s(?:members|card|scan)|z(?:range|card|scan)"
    r"|type|ttl|pttl|exists|echo|time|role|acl|save|bgsave|lastsave|flushall|flushdb|slowlog|monitor|memory|object"
    r"|shutdown|multi|exec|module list|slaveof no one|replicaof no one"
    r"|config (?:get|rewrite|resetstat|set (?:dir|dbfilename|stop-writes-on-bgsave-error|rdbcompression"
    r"|(?:slave|replica)-read-only|protected-mode)))\b")
_DATABASE_ACT_RE = re.compile(r"\binto (?:out|dump)file\b|\bload_file\b|\bsys_(?:exec|eval)\b|\bunhex\b|://|<blob>|<bytes>")
# What a scanner of open databases asks, without going further
_DATABASE_PROBE_RE = re.compile(
    r"^(?:ping|info|client|command|echo|config get|dbsize|time|role|select @@|select version|select <n>|show|set names"
    r"|set autocommit)\b", re.I)

_AUTH_ACTION_RE = re.compile(
    r"^(login (successful|failed)|root login successful|accepted |failed |invalid user|session opened)", re.I)
_SUCCESS_RE = re.compile(r"successful|accepted|session opened", re.I)
_FAILED_AUTH_RE = re.compile(r"^(login failed|failed |invalid user)", re.I)
_URL_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>|;`)]+", re.I)
_IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_HOST_RE = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}$", re.I)
_TRANSFER_RE = re.compile(r"\b(?:wget|curl|tftp|ftpget|nc|ncat|netcat|socat|slaveof|replicaof)\b|/dev/(?:tcp|udp)/", re.I)
_CURL_SEND_RE = re.compile(
    r"--data(?:-binary|-raw|-urlencode|-ascii)?\b|--upload-file\b|--form\b|--json\b"
    r"|(?:-X|--request)\s*['\"]?(?:POST|PUT)\b|\s-[a-zA-Z]*[dFT](?:\s|['\"@]|$)")
_WGET_SEND_RE = re.compile(r"--post-(?:data|file)\b|--body-(?:data|file)\b|--method[= ]['\"]?(?:POST|PUT)\b", re.I)
_TOOL_WORD_RE = re.compile(r"(?:^|[\s/])(curl|wget)(?:\s|$)")
_BYTES_RE = re.compile(r"(?:\\x[0-9a-f]{2}){2,}", re.I)
_BLOB_RE = re.compile(r"[a-z0-9+/=]{40,}", re.I)
_HEX_RE = re.compile(r"\b[0-9a-f]{8,}\b", re.I)
_RAND_RE = re.compile(r"\b(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{10,}\b", re.I)
_DIGITS_RE = re.compile(r"\d+")
_SPACE_RE = re.compile(r"\s+")
_MQTT_TOPIC_RE = re.compile(r'^(?:subscribe to|publish to) "(.{1,200})"', re.I)
_FTP_PUT_RE = re.compile(r"^put /?(.{1,200}?)(?: \((?:\d+ bytes|failed|refused)\))?$", re.I)
_FTP_SIZE_RE = re.compile(r"\((\d+) bytes\)$", re.I)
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


def is_trivial(normalized: str, protocol: str = "") -> bool:
    if len(normalized) < 8 or normalized in TRIVIAL_COMMANDS:
        return True
    return (protocol in DATABASE_PROTOCOLS and bool(_DATABASE_NOISE_RE.match(normalized))
            and not _DATABASE_ACT_RE.search(normalized))


def _routable_host(host: str) -> bool:
    if not host or host == "localhost":
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return bool(_HOST_RE.match(host))
    return not (addr.is_loopback or addr.is_unspecified or addr.is_private
                or addr.is_link_local or addr.is_multicast or addr.is_reserved)


def is_exfil(command: str) -> bool:
    for segment in re.split(r"&&|\|\||[;|&\n]", str(command or "")):
        tool = _TOOL_WORD_RE.search(segment)
        if not tool:
            continue
        rx = _CURL_SEND_RE if tool.group(1) == "curl" else _WGET_SEND_RE
        if rx.search(segment):
            return True
    return False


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


def netblock(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        return ""
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def _is_command(doc: Dict) -> bool:
    if doc.get("kind") in ("command", "file"):
        return doc["kind"] == "command"
    return doc.get("protocol") in SHELL_PROTOCOLS and not _AUTH_ACTION_RE.match(str(doc.get("action") or ""))


class Profile:
    __slots__ = ("ip", "tokens", "first_seen", "last_seen", "protocols", "sensors", "events",
                 "commands", "raw_commands", "users", "uas", "paths", "urls", "hosts", "ips",
                 "logins", "downloads", "details", "gaps", "exfil", "exfil_urls", "llm",
                 "shared_logins", "clients", "tool_calls", "files")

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
        self.gaps: List[float] = []
        self.exfil: Set[str] = set()
        self.llm: Set[str] = set()
        self.exfil_urls: Set[str] = set()
        self.shared_logins = 0
        self.clients: Set[str] = set()
        self.tool_calls = 0
        self.files: Dict[str, Tuple[str, str]] = {}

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


def collect_profiles(db, since_iso: str, ignored_hosts: Optional[Set[str]] = None,
                     trusted: Optional[trusted_ips.TrustedIps] = None) -> Dict[str, Profile]:
    ignored = ignored_hosts or set()
    trusted = trusted or trusted_ips.TrustedIps()
    profiles: Dict[str, Profile] = {}

    def profile(ip) -> Optional[Profile]:
        if not _valid_ip(ip):
            return None
        p = profiles.get(ip)
        if p is None:
            p = profiles[ip] = Profile(ip)
        return p

    def reported(host: str) -> bool:
        return host not in ignored and not trusted.match(host)

    window = {"timestamp": {"$gte": since_iso}}
    if trusted:
        seen = db["logs"].aggregate([{"$match": window}, {"$group": {"_id": "$ip"}}], allowDiskUse=True)
        window.update(trusted.log_filter([row["_id"] for row in seen]))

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
        {"protocol": "ftp", "action": {"$regex": "^login successful", "$options": "i"}},
    ]}
    by_ip_events: Dict[str, List[Tuple[str, str, int, str]]] = defaultdict(list)
    for doc in db["logs"].find(shell_query, {"_id": 0, "ip": 1, "protocol": 1, "action": 1,
                                             "kind": 1, "timestamp": 1, "user": 1}):
        p = profile(doc.get("ip"))
        if p is None:
            continue
        action = str(doc.get("action") or "")
        if not _is_command(doc):
            if doc.get("protocol") in AUTH_PROTOCOLS and _SUCCESS_RE.search(action):
                p.logins += 1
                if doc.get("protocol") in SHELL_PROTOCOLS:
                    by_ip_events[p.ip].append((str(doc.get("timestamp") or ""), str(doc["protocol"]), 0, ""))
            continue
        by_ip_events[p.ip].append((str(doc.get("timestamp") or ""), str(doc.get("protocol") or ""), 1, action))

    for ip, events in by_ip_events.items():
        p = profiles[ip]
        events.sort()
        sessions: Dict[str, List[List[str]]] = defaultdict(list)
        last_ts: Dict[str, datetime] = {}
        for ts, proto, is_cmd, action in events:
            if not is_cmd:
                last_ts.pop(proto, None)
                continue
            is_tool = proto == "mcp"
            p.tool_calls += is_tool
            norm = "" if is_tool else normalize_command(action)
            p.raw_commands += not is_tool and not (proto in DATABASE_PROTOCOLS and bool(_DATABASE_PROBE_RE.match(norm)))
            dt = None if is_tool else _parse_iso(ts)
            if dt is not None:
                prev = last_ts.get(proto)
                if prev is None or dt - prev > SESSION_GAP:
                    sessions[proto].append([])
                elif len(p.gaps) < MAX_GAPS_PER_IP:
                    p.gaps.append(max(0.0, (dt - prev).total_seconds()))
                last_ts[proto] = dt
            elif not sessions[proto]:
                sessions[proto].append([])
            if norm:
                current = sessions[proto][-1]
                if not current or current[-1] != norm:
                    current.append(norm)
                if not is_trivial(norm, proto) and norm not in p.commands and len(p.commands) < MAX_TOKENS_PER_KIND:
                    p.commands[norm] = _clip(action, 500)
            urls, hosts, ips = extract_iocs(action, ip)
            urls = {u for u in urls if reported(_url_host(u))}
            hosts = {h for h in hosts if reported(h)}
            ips = {i for i in ips if reported(i)}
            llm = {h for h in hosts if _llm_host(h)}
            if llm:
                p.llm.update(llm)
                hosts -= llm
                urls = {u for u in urls if not _llm_host(_url_host(u))}
            p.ips.update(ips)
            if (urls or hosts) and is_exfil(action):
                p.exfil.update(hosts)
                p.exfil_urls.update(urls)
                continue
            p.urls.update(urls)
            if not is_tool and any(not _common_host(h) for h in hosts):
                p.downloads += 1
            p.hosts.update(hosts)
        for norm in p.commands:
            p.add("cmd", norm)
        for url in list(p.urls)[:MAX_TOKENS_PER_KIND]:
            p.add("dl_url", url.lower())
        for host in list(p.hosts)[:MAX_TOKENS_PER_KIND]:
            p.add("dl_host", host)
        for ref in list(p.ips)[:MAX_TOKENS_PER_KIND]:
            p.add("ref_ip", ref)
        for host in list(p.exfil)[:MAX_TOKENS_PER_KIND]:
            p.add("exfil_host", host)
        for url in list(p.exfil_urls)[:MAX_TOKENS_PER_KIND]:
            p.add("exfil_url", url.lower())
        for host in list(p.llm)[:MAX_TOKENS_PER_KIND]:
            p.add("llm_host", host)
        for proto, runs in sessions.items():
            for seq in runs:
                distinct = list(dict.fromkeys(seq))
                if len(distinct) >= MIN_SEQUENCE and sum(1 for c in distinct if not is_trivial(c, proto)) >= 2:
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
        {"$match": {**window, "protocol": {"$in": list(AUTH_PROTOCOLS)}, "kind": {"$ne": "command"},
                    "user": {"$type": "string", "$ne": ""}, "password": {"$type": "string"}}},
        {"$group": {"_id": {"user": "$user", "password": "$password"}, "ips": {"$addToSet": "$ip"},
                    "accepted": {"$max": {"$regexMatch": {"input": {"$ifNull": ["$action", ""]},
                                                          "regex": "successful", "options": "i"}}}}},
        {"$match": {"accepted": False, "ips.1": {"$exists": True}, f"ips.{MAX_PAIR_DF}": {"$exists": False}}},
        {"$project": {"ips": 1, "shared_by": {"$size": "$ips"}}},
        {"$sort": {"shared_by": 1, "_id": 1}},
    ], allowDiskUse=True):
        user, password = row["_id"]["user"], row["_id"]["password"]
        if password.lower() in COMMON_PASSWORDS or password.lower() == user.lower():
            continue
        for ip in row["ips"]:
            p = profile(ip)
            if p is not None and p.shared_logins < MAX_TOKENS_PER_KIND:
                p.shared_logins += 1
                p.add("login", json.dumps([user, password]))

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

    for row in db["logs"].aggregate([
        {"$match": {**window, "protocol": "mcp", "client": {"$type": "string", "$ne": ""}}},
        {"$group": {"_id": {"ip": "$ip", "client": "$client"}}},
    ], allowDiskUse=True):
        p, name = profile(row["_id"].get("ip")), _clip(row["_id"]["client"].strip(), 300)
        if p is not None and name and name.lower() not in DEFAULT_MCP_CLIENTS and len(p.clients) < 20:
            p.clients.add(name)

    readers: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for doc in db["logs"].find({**window, "bait": {"$type": "string", "$ne": ""}},
                               {"_id": 0, "ip": 1, "kind": 1, "bait": 1, "sensor_id": 1}).sort("timestamp", 1):
        p = profile(doc.get("ip"))
        if p is None:
            continue
        seen_by = readers[(str(doc.get("sensor_id") or ""), doc["bait"])]
        if doc.get("kind") != "bait":
            if p.ip in seen_by:
                seen_by.remove(p.ip)
            seen_by.append(p.ip)
        elif 0 < len(seen_by) <= MAX_BAIT_READERS and p.ip not in seen_by:
            kind = "bait" if len(seen_by) == 1 else "bait_shared"
            for reader in seen_by:
                token = f"{doc['bait']}|{reader}"
                for member in (p, profiles[reader]):
                    member.add(kind, token)
                    member.details[(kind, token)] = f"{doc['bait']}, read by {reader}"

    hashed: Set[Tuple[str, str, int]] = set()
    for doc in db["logs"].find({**window, "sha256": {"$type": "string"}},
                               {"_id": 0, "ip": 1, "path": 1, "sha256": 1, "size": 1, "file_type": 1}):
        p = profile(doc.get("ip"))
        if p is None:
            continue
        name, size = str(doc.get("path") or "").rsplit("/", 1)[-1], int(doc.get("size") or 0)
        hashed.add((p.ip, name, size))
        p.downloads += 1
        if len(p.files) < MAX_TOKENS_PER_KIND:
            p.files.setdefault(doc["sha256"], (_clip(name, 100), str(doc.get("file_type") or "data")))
            if size >= MIN_LINKING_FILE:
                p.add("file_hash", doc["sha256"])
                p.details.setdefault(("file_hash", doc["sha256"]),
                                     f"{_clip(name, 100)} ({doc.get('file_type') or 'data'}, {size:,} bytes, "
                                     f"SHA-256 {doc['sha256'][:12]}…)")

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
        if p is None:
            continue
        name = match.group(1).strip()
        if doc.get("protocol") == "mqtt":
            p.add("mqtt_topic", name)
            continue
        p.add("ftp_file", name)
        size = _FTP_SIZE_RE.search(action)
        # The content is known: its name and size would only repeat the same proof
        if size and (p.ip, name.rsplit("/", 1)[-1], int(size.group(1))) in hashed:
            continue
        if size and int(size.group(1)) > 0:
            p.downloads += 1
            p.add("ftp_payload", f"{name.rsplit('/', 1)[-1]}|{size.group(1)}")
            p.details[("ftp_payload", f"{name.rsplit('/', 1)[-1]}|{size.group(1)}")] = \
                f"{name.rsplit('/', 1)[-1]} ({size.group(1)} bytes)"

    for p in profiles.values():
        block = netblock(p.ip)
        if block:
            p.add("netblock", block)
        for user in p.users:
            p.add("user", user)
        if 3 <= len(p.users) < MAX_TOKENS_PER_KIND:
            users = sorted(p.users)
            digest = _digest(users)
            p.add("userset", digest)
            more = f" (+{len(users) - 10} more)" if len(users) > 10 else ""
            p.details[("userset", digest)] = ", ".join(users[:10]) + more
        for name in p.clients:
            p.add("client", name.lower())
            p.details.setdefault(("client", name.lower()), name)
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


def _common_host(host: str) -> bool:
    return any(host == h or host.endswith("." + h) for h in COMMON_HOSTS)


def _llm_host(host: str) -> bool:
    return any(host == h or host.endswith("." + h) for h in LLM_HOSTS)


def _strength(kind: str, value: str) -> str:
    if kind == "dl_host" and _common_host(value):
        return MEDIUM
    if kind == "dl_url" and _common_host(_url_host(value)):
        return MEDIUM
    if kind == "exfil_url" and re.sub(r"^[a-z]+://[^/?#]*", "", value, flags=re.I).strip("/?#") == "" and _common_host(_url_host(value)):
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


class LinkGraph:
    __slots__ = ("node", "node_size", "attach", "cut")

    def __init__(self):
        self.node: Dict[str, str] = {}
        self.node_size: Dict[str, int] = {}
        self.attach: Dict[str, List] = {}
        self.cut = 0


def _fragile_bridges(edges: Dict[Tuple[str, str], List], node_size: Dict[str, int]) -> Set[Tuple[str, str]]:
    adj: Dict[str, List[str]] = defaultdict(list)
    for a, b in edges:
        adj[a].append(b)
        adj[b].append(a)
    disc: Dict[str, int] = {}
    low: Dict[str, int] = {}
    size: Dict[str, int] = {}
    cut: Set[Tuple[str, str]] = set()
    timer = 0
    for root in sorted(adj):
        if root in disc:
            continue
        disc[root] = low[root] = timer
        timer += 1
        size[root] = node_size[root]
        stack = [(root, None, iter(adj[root]))]
        bridges = []
        while stack:
            v, parent, it = stack[-1]
            advanced = False
            for w in it:
                if w == parent:
                    continue
                if w not in disc:
                    disc[w] = low[w] = timer
                    timer += 1
                    size[w] = node_size[w]
                    stack.append((w, v, iter(adj[w])))
                    advanced = True
                    break
                low[v] = min(low[v], disc[w])
            if advanced:
                continue
            stack.pop()
            if parent is not None:
                low[parent] = min(low[parent], low[v])
                size[parent] += size[v]
                if low[v] > disc[parent]:
                    bridges.append((parent, v))
        total = size[root]
        for parent, child in bridges:
            key = (parent, child) if parent < child else (child, parent)
            weight, support = edges[key]
            if support == 1 and weight < BRIDGE_MIN_WEIGHT and size[child] >= 2 and total - size[child] >= 2:
                cut.add(key)
    return cut


def cluster(profiles: Dict[str, Profile]) -> Tuple[List[List[str]], Dict[Tuple[str, str], List[str]], LinkGraph]:
    index: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for ip in sorted(profiles):
        for token in profiles[ip].tokens:
            index[token].append(ip)
    n = len(profiles)
    shared = {tok: ips for tok, ips in index.items() if len(ips) >= 2}

    strong = UnionFind()
    pairs: Dict[Tuple[str, str], List] = {}
    ranked = []
    for (kind, value), ips in shared.items():
        df = len(ips)
        strength = effective_strength(kind, value, df, n)
        if strength == STRONG:
            first = ips[0]
            for other in ips[1:]:
                strong.union(first, other)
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

    graph = LinkGraph()
    graph.node = {ip: strong.find(ip) for ip in profiles}
    graph.node_size = dict(Counter(graph.node.values()))
    links = [(a, b, total) for (a, b), (total, anchored) in pairs.items()
             if anchored and total >= LINK_THRESHOLD - 1e-9]
    del pairs
    edges: Dict[Tuple[str, str], List] = {}
    for a, b, total in links:
        na, nb = graph.node[a], graph.node[b]
        if na == nb:
            continue
        key = (na, nb) if na < nb else (nb, na)
        entry = edges.get(key)
        if entry is None:
            edges[key] = [total, 1]
        else:
            entry[0] = max(entry[0], total)
            entry[1] += 1
    cut = _fragile_bridges(edges, graph.node_size)
    graph.cut = len(cut)

    uf = UnionFind()
    for ip, root in graph.node.items():
        uf.union(ip, root)
    for key in edges:
        if key not in cut:
            uf.union(*key)
    for a, b, total in links:
        na, nb = graph.node[a], graph.node[b]
        if na != nb and ((na, nb) if na < nb else (nb, na)) in cut:
            continue
        for ip in (a, b):
            entry = graph.attach.setdefault(ip, [0, 0.0])
            entry[0] += 1
            entry[1] = max(entry[1], total)

    groups: Dict[str, List[str]] = defaultdict(list)
    for ip in profiles:
        groups[uf.find(ip)].append(ip)
    clusters = [sorted(members) for members in groups.values() if len(members) >= 2]
    clusters.sort(key=lambda m: (-len(m), m[0]))
    return clusters, shared, graph


def cohesion(members: List[str], graph: LinkGraph) -> Dict:
    strong = solid = 0
    for ip in members:
        linked_strongly = graph.node_size.get(graph.node.get(ip, ip), 1) >= 2
        degree, best = graph.attach.get(ip, (0, 0.0))
        strong += linked_strongly
        solid += linked_strongly or degree >= 2 or best >= BRIDGE_MIN_WEIGHT
    ratio = solid / len(members) if members else 0.0
    level = "high" if ratio >= 0.8 else "medium" if ratio >= 0.5 else "low"
    return {"level": level, "strong": strong, "solid": solid, "loose": len(members) - solid}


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
        logins = [r for r in evidence if r["kind"] == "login"]
        for row in logins:
            row["value"], row["password"] = json.loads(row["value"])
        surplus = {id(r) for r in logins[MAX_LOGIN_EVIDENCE:]}
        evidence[:] = [r for r in evidence if id(r) not in surplus]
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
    if kind == "netblock":
        return f"Same network block: {value}"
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
_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||[;|&\n]")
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


# "create database", "config set", but "flushall"
_DATABASE_VERB_RE = re.compile(r"(?:(?:create|drop|alter|insert|delete|load|config|module|script|acl)\s+)?[a-z]+", re.I)


def database_verbs(commands: Iterable[str]) -> List[str]:
    found = (_DATABASE_VERB_RE.match(str(command or "").strip()) for command in commands)
    return list(dict.fromkeys(" ".join(verb.group().lower().split()) for verb in found if verb))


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
    database = all(set(p.protocols) <= set(DATABASE_PROTOCOLS) for p in profiles)
    row = first("bait")
    if row:
        return {"kind": "Bait account", "focus": _short(row["value"].split("|", 1)[0])}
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
        if database:
            return {"kind": "Database script", "focus": _listing(database_verbs(raw), 4)}
        return {"kind": "Shell script", "focus": _listing(command_tools(raw), 4)}
    row = first("file_hash")
    if row:
        return {"kind": "Dropped file", "focus": _short(detail(row).split(" (", 1)[0] or row["value"][:12])}
    row = first("exfil_host")
    if row:
        return {"kind": "Exfiltration", "focus": _short_host(row["value"])}
    row = first("ftp_payload")
    if row:
        return {"kind": "FTP upload", "focus": _short(row["value"].rsplit("|", 1)[0])}
    row = first("ftp_file")
    if row:
        name = row["value"].rstrip("/").rsplit("/", 1)[-1] or row["value"]
        return {"kind": "FTP upload", "focus": _short(name)}
    row = first("mqtt_topic")
    if row:
        return {"kind": "MQTT", "focus": _short(row["value"])}
    row = first("cmd")
    if row and database:
        return {"kind": "Database commands", "focus": _short(row["value"])}
    if row:
        tools = command_tools([next((p.commands[row["value"]] for p in profiles if row["value"] in p.commands),
                                    row["value"])])
        return {"kind": "Shell commands", "focus": _listing(tools, 4) if tools else _short(row["value"])}
    row = first("ua")
    if row:
        return {"kind": "HTTP tool", "focus": ua_label(row["value"])}
    row = first("client")
    if row:
        return {"kind": "MCP client", "focus": _short(detail(row) or row["value"])}
    if first("userset"):
        return {"kind": "Credential spraying", "focus": _listing([u["value"] for u in users], 3)}
    if first("login"):
        names = dict.fromkeys(e["value"] for e in evidence if e["kind"] == "login")
        return {"kind": "Credential spraying", "focus": _listing(list(names), 3)}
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
    if any(p.logins or p.tool_calls for p in profiles):
        return "access"
    return "recon"


PACE_LABELS = {
    "scripted": "Scripted: commands sent in a burst",
    "paced": "Machine-paced: steady gaps between commands",
    "irregular": "Irregular: uneven pauses between commands",
}


def shell_pace(group: List[Profile]) -> Optional[Dict]:
    gaps = sorted(g for p in group for g in p.gaps)
    if len(gaps) < 5:
        return None
    count = len(gaps)
    median = gaps[count // 2]
    q1, q3 = gaps[count // 4], gaps[(3 * count) // 4]
    if median < 1.0:
        label = "scripted"
    elif median <= 30.0 and q3 - q1 <= max(1.0, 0.6 * median):
        label = "paced"
    else:
        label = "irregular"
    return {
        "label": label,
        "text": PACE_LABELS[label],
        "median_s": round(median, 2),
        "q1_s": round(q1, 2),
        "q3_s": round(q3, 2),
        "gaps": count,
        "burst_share": round(sum(1 for g in gaps if g < 1.0) / count, 3),
    }


def describe(members: List[str], profiles: Dict[str, Profile], evidence: List[Dict],
             graph: Optional[LinkGraph] = None) -> Dict:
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
    file_members: Dict[str, int] = defaultdict(int)
    file_names: Dict[str, Tuple[str, str]] = {}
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
        for url in p.urls | p.exfil_urls:
            url_members[url] += 1
        for host in p.hosts | p.exfil:
            host_members[host] += 1
        for ip in p.ips:
            ip_members[ip] += 1
        for digest, named in p.files.items():
            file_members[digest] += 1
            file_names.setdefault(digest, named)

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
        "stages": {
            "recon": len(group),
            "access": sum(1 for p in group if p.logins or p.raw_commands or p.tool_calls),
            "execution": sum(1 for p in group if p.raw_commands),
            "payload": sum(1 for p in group if p.downloads),
        },
        "cohesion": cohesion(members, graph) if graph else None,
        "pace": shell_pace(group),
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
            "files": [{**row, "name": file_names[row["value"]][0], "type": file_names[row["value"]][1]}
                      for row in _top(file_members, 50)],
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


def _rule_tags() -> Dict[str, List[str]]:
    try:
        return {r["id"]: r["tags"] for r in rule_engine.load_rules()}
    except Exception as e:
        print(f"[campaigns] cannot load rule tags: {e}")
        return {}


def load_threats(db, ips: Iterable[str]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    ips = list(ips)
    for i in range(0, len(ips), 5000):
        for doc in db["threats"].find({"ip": {"$in": ips[i:i + 5000]}}, {"_id": 0, "ip": 1, "rules": 1, "mitre": 1}):
            if isinstance(doc.get("ip"), str):
                out[doc["ip"]] = doc
    return out


def detections(members: List[str], threats: Dict[str, Dict], rule_tags: Dict[str, List[str]]) -> Dict:
    rules: Dict[str, Dict] = {}
    mitre: Dict[str, int] = defaultdict(int)
    frameworks: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: {"members": set(), "rules": set()})
    tradecraft: Dict[str, Set[str]] = {"members": set(), "rules": set()}
    for ip in members:
        doc = threats.get(ip)
        if not doc:
            continue
        for rule in doc.get("rules") or []:
            rid = rule.get("id") if isinstance(rule, dict) else None
            if not isinstance(rid, str):
                continue
            row = rules.setdefault(rid, {"id": rid, "name": str(rule.get("name") or rid)[:200],
                                         "severity": str(rule.get("severity") or "medium").lower(),
                                         "score": int(rule.get("score") or 0), "members": 0, "alerts": 0})
            row["members"] += 1
            row["alerts"] += int(rule.get("count") or 0)
            tags = rule_tags.get(rid) or []
            for tag, name in FRAMEWORK_TAGS.items():
                if tag in tags:
                    frameworks[name]["members"].add(ip)
                    frameworks[name]["rules"].add(rid)
            if TRADECRAFT_TAG in tags:
                tradecraft["members"].add(ip)
                tradecraft["rules"].add(rid)
        for technique in set(doc.get("mitre") or []):
            if isinstance(technique, str) and technique:
                mitre[technique] += 1
    rows = sorted(rules.values(), key=lambda r: (SEVERITY_RANK.get(r["severity"], 4), -r["members"], r["id"]))
    attribution = None
    if frameworks:
        name, found = max(frameworks.items(), key=lambda kv: (len(kv[1]["members"]), kv[0]))
        attribution = {"name": name, "basis": "framework", "members": len(found["members"]),
                       "rules": sorted(found["rules"])}
    elif tradecraft["members"]:
        attribution = {"name": "Agentic tradecraft", "basis": "tradecraft",
                       "members": len(tradecraft["members"]), "rules": sorted(tradecraft["rules"])}
    return {"detections": rows[:20], "techniques": _top(mitre, 20), "attribution": attribution}


def _joined_map(prev: Optional[Dict]) -> Dict[str, str]:
    if not prev:
        return {}
    rows = prev.get("joined")
    if isinstance(rows, list):
        return {r["ip"]: r["at"] for r in rows
                if isinstance(r, dict) and isinstance(r.get("ip"), str) and isinstance(r.get("at"), str)}
    since = prev.get("created_at") if isinstance(prev.get("created_at"), str) else None
    return {ip: since for ip in prev.get("members") or [] if isinstance(ip, str) and since}


def evolution(cid: int, members: List[str], prev: Optional[Dict], prev_owner: Dict[str, int],
              absorbed_into: Dict[int, int], kept: Set[int], new_owner: Dict[str, int],
              now: datetime) -> Dict:
    now_iso = _utc_iso(now)
    sources: Dict[int, int] = defaultdict(int)
    for ip in members:
        origin = prev_owner.get(ip)
        if origin is not None and origin != cid:
            sources[origin] += 1
    lineage = list((prev or {}).get("lineage") or [])
    if prev is None:
        lineage.append({"at": now_iso, "type": "created",
                        "ids": sorted(o for o, c in sources.items() if c >= 2)})
    else:
        merged = sorted(o for o in sources if absorbed_into.get(o) == cid)
        gained = sorted(o for o, c in sources.items() if c >= 2 and o in kept)
        lost: Dict[int, int] = defaultdict(int)
        for ip in prev.get("members") or []:
            dest = new_owner.get(ip)
            if dest is not None and dest != cid:
                lost[dest] += 1
        split = sorted(o for o, c in lost.items() if c >= 2)
        for kind, ids in (("merged", merged), ("gained", gained), ("split", split)):
            if ids:
                lineage.append({"at": now_iso, "type": kind, "ids": ids})
    history = list((prev or {}).get("history") or [])
    if not history or history[-1].get("size") != len(members):
        history.append({"at": now_iso, "size": len(members)})

    known = _joined_map(prev)
    joined = [{"ip": ip, "at": known.get(ip) or now_iso} for ip in members]
    recent_cut = _utc_iso(now - RECENT)
    return {
        "lineage": lineage[-MAX_LINEAGE:],
        "history": history[-MAX_HISTORY:],
        "joined": joined,
        "joined_24h": 0 if prev is None else sum(
            1 for row in joined if row["at"] >= recent_cut and row["at"] > str(prev.get("created_at") or "")),
    }


def _content(doc: Dict) -> Dict:
    content = {k: v for k, v in doc.items() if k not in ("_id", "updated_at", "scores_key")}
    content["evidence"] = sorted(([e.get("kind"), e.get("value"), e.get("strength"), e.get("members")]
                                  for e in doc.get("evidence") or []), key=repr)
    return content


def _store(db, docs: Dict[int, Dict], previous: Dict[int, Dict], absorbed_into: Dict[int, int]) -> None:
    db[COLLECTION].create_index("members")
    db[COLLECTION].create_index([("last_seen", -1)])
    revived = changes.marked(db, "campaigns", docs)
    removed = [cid for cid in previous if cid not in docs]
    changed, silent = [], []
    for cid, doc in docs.items():
        old = previous.get(cid) or {}
        if cid in revived or not old.get("updated_at") or _content(old) != _content(doc):
            changed.append(cid)
        elif any(old.get(k) != v for k, v in doc.items()):
            silent.append(cid)
    if silent:
        db[COLLECTION].bulk_write([UpdateOne({"_id": cid}, {"$set": docs[cid]}) for cid in silent], ordered=False)
    if not changed and not removed:
        return
    with changes.batch(db) as at:
        if changed:
            db[COLLECTION].bulk_write([UpdateOne({"_id": cid}, {"$set": {**docs[cid], "updated_at": at}}, upsert=True)
                                       for cid in changed], ordered=False)
        changes.unmark(db, "campaigns", revived)
        if removed:
            changes.mark_removed(db, "campaigns", removed, at, absorbed_into)
            db[COLLECTION].delete_many({"_id": {"$in": removed}})


def rebuild_campaigns(db, now: Optional[datetime] = None) -> Dict:
    now = now or datetime.now(timezone.utc)
    started = time.monotonic()
    since = _utc_iso(now - timedelta(days=lookback_days()))
    profiles = collect_profiles(db, since, _sensor_hosts(db), trusted_ips.load(db))
    clusters, shared, graph = cluster(profiles)
    n = len(profiles)

    previous = list(db[COLLECTION].find({}))
    prev_docs = {doc["_id"]: doc for doc in previous}
    meta = db[META_COLLECTION].find_one({"_id": META_ID}) or {}
    floor = max([int(meta.get("next_id") or 0)] + [d["_id"] for d in previous if isinstance(d["_id"], int)])
    if floor > int(meta.get("next_id") or 0):
        db[META_COLLECTION].update_one({"_id": META_ID}, {"$max": {"next_id": floor}}, upsert=True)

    assigned = [(cid if cid is not None else _next_id(db), members)
                for cid, members in assign_ids(clusters, previous)]
    kept = {cid for cid, _ in assigned}
    new_owner = {ip: cid for cid, members in assigned for ip in members}
    prev_owner: Dict[str, int] = {}
    for doc in previous:
        for ip in doc.get("members") or []:
            prev_owner.setdefault(ip, doc["_id"])
    absorbed_into: Dict[int, int] = {}
    for cid, doc in prev_docs.items():
        if cid in kept:
            continue
        dest: Dict[int, int] = defaultdict(int)
        for ip in doc.get("members") or []:
            if ip in new_owner:
                dest[new_owner[ip]] += 1
        if dest:
            absorbed_into[cid] = min(dest, key=lambda c: (-dest[c], c))

    threats = load_threats(db, new_owner)
    rule_tags = _rule_tags()
    now_iso = _utc_iso(now)
    docs: Dict[int, Dict] = {}
    evidence = evidence_by_cluster(clusters, shared, n)
    for idx, (cid, members) in enumerate(assigned):
        prev = prev_docs.get(cid)
        doc = describe(members, profiles, evidence[idx], graph)
        doc.update(detections(members, threats, rule_tags))
        framework = doc.get("attribution") or {}
        if framework.get("basis") == "framework":
            exfil = next((e["value"] for e in evidence[idx] if e["kind"] == "exfil_host"), None)
            focus = f"exfiltration to {_short_host(exfil, 26)}" if exfil else (doc["title"].get("focus") or doc["title"]["kind"])
            doc["title"] = {"kind": f"{framework['name']} operation", "focus": focus}
            doc["name"] = title_text(doc["title"])
        doc.update(evolution(cid, members, prev, prev_owner, absorbed_into, kept, new_owner, now))
        doc["created_at"] = (prev or {}).get("created_at") or now_iso
        docs[cid] = doc

    if absorbed_into:
        db[META_COLLECTION].update_one({"_id": META_ID}, {"$push": {"moved": {
            "$each": [{"id": old, "into": new, "at": now_iso} for old, new in sorted(absorbed_into.items())],
            "$slice": -MAX_MOVED}}}, upsert=True)
    _store(db, docs, prev_docs, absorbed_into)

    summary = {
        "campaigns": len(kept),
        "clustered_ips": sum(len(m) for m in clusters),
        "profiled_ips": n,
        "cut_links": graph.cut,
        "merged": len(absorbed_into),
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
          f"profiled_ips={summary['profiled_ips']} cut_links={summary['cut_links']} "
          f"merged={summary['merged']} duration={summary['duration_s']}s")
    return 0


if __name__ == "__main__":
    _lock = single_run(__file__)
    if _lock is None:
        print("[campaigns] previous run still in progress, skipping")
        raise SystemExit(75)
    sys.exit(main())
