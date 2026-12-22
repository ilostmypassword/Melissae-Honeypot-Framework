#!/usr/bin/env python3

from __future__ import annotations

import fcntl
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import quote, urlsplit

from pymongo import MongoClient, UpdateOne
from pymongo.errors import PyMongoError

import trusted_ips
from melissae_config import MANAGER_DIR, int_setting, mongo_uri, setting

COLLECTION = "webhook_state"
CURSOR_ID = "cursor"
STATUS_ID = "status"

FORMATS = ("discord", "slack", "json")
SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_SEVERITY = "high"
DEFAULT_REPEAT_MINUTES = 60
FQDN_FILE = os.path.join(MANAGER_DIR, "pki", "ca", "manager.fqdn")

TIMEOUT = 10
SEND_INTERVAL = 1.1
MAX_MESSAGES = 10
LATE_AFTER = timedelta(hours=1)
MAX_CATCH_UP = timedelta(hours=24)
KEEP_STATE = timedelta(hours=24)
MAX_TEXT = 200
MAX_LISTED = 3
CONTENT_REFUSED = (400, 413, 422)

COLORS = {"low": 0x3B82F6, "medium": 0xEAB308, "high": 0xF97316, "critical": 0xDC2626,
          "good": 0x22C55E, "info": 0x6B7280}

_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_DISCORD_MARKDOWN = re.compile(r"([\\`*_~|<>\[\]])")


class Config(NamedTuple):
    url: str
    format: str
    severity: str
    repeat: timedelta
    dashboard: str


class DeliveryError(Exception):
    def __init__(self, message: str, content_refused: bool = False):
        super().__init__(message)
        self.content_refused = content_refused


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse(value) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_url(value: str) -> str:
    url = (value or "").strip()
    if not url:
        raise ValueError("The webhook URL is empty")
    if len(url) > 2048 or not url.isascii() or not url.isprintable() or " " in url:
        raise ValueError("The webhook URL contains characters that are not allowed")
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise ValueError("The webhook URL is not valid") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError("The webhook URL must start with https:// or http://")
    if "@" in parts.netloc:
        raise ValueError("The webhook URL must not contain a username or a password")
    return url.replace("$", "%24").replace('"', "%22").replace("'", "%27")


def detect_format(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if host in ("discord.com", "discordapp.com") or host.endswith((".discord.com", ".discordapp.com")):
        return "discord"
    if host == "hooks.slack.com":
        return "slack"
    return "json"


def dashboard_url() -> str:
    base = setting("DASHBOARD_URL").strip().rstrip("/")
    if base:
        return base if base.startswith(("https://", "http://")) else ""
    try:
        with open(FQDN_FILE, "r", encoding="utf-8") as f:
            host = f.read().strip()
    except (OSError, UnicodeDecodeError):
        return ""
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"https://[{host}]"
    except ValueError:
        pass
    return f"https://{host}" if _HOST_RE.match(host) else ""


def load_config() -> Optional[Config]:
    if not setting("WEBHOOK_URL").strip():
        return None
    url = parse_url(setting("WEBHOOK_URL"))
    chosen = setting("WEBHOOK_FORMAT").strip().lower()
    severity = setting("WEBHOOK_SEVERITY").strip().lower()
    return Config(
        url=url,
        format=chosen if chosen in FORMATS else detect_format(url),
        severity=severity if severity in SEVERITIES else DEFAULT_SEVERITY,
        repeat=timedelta(minutes=int_setting("WEBHOOK_REPEAT_MINUTES", DEFAULT_REPEAT_MINUTES, 1, 10080)),
        dashboard=dashboard_url(),
    )


def _escape_char(char: str) -> str:
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


def clean(value, limit: int = MAX_TEXT) -> str:
    text = "" if value is None else str(value)
    out = "".join(c if c.isprintable() else _escape_char(c) for c in text[:limit + 1])
    return out if len(out) <= limit else out[:limit - 1] + "…"


def _count(number: int, word: str) -> str:
    plural = word + ("es" if word.endswith("s") else "s")
    return f"{number:,} {word if number == 1 else plural}"


def _when(value) -> str:
    dt = _parse(value)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if dt else "unknown"


def _duration(delta: timedelta) -> str:
    minutes = max(1, round(delta.total_seconds() / 60))
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes:02d} min" if minutes else f"{hours} h"
    return f"{hours // 24} days"


def _listed(values: List[str]) -> str:
    names = sorted(clean(v, 64) for v in values if v)
    extra = f" and {len(names) - MAX_LISTED} more" if len(names) > MAX_LISTED else ""
    return ", ".join(names[:MAX_LISTED]) + extra


def attacker_url(cfg: Config, ip) -> str:
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return ""
    return f"{cfg.dashboard}/attackers/{quote(str(address), safe='')}" if cfg.dashboard else ""


def alert_message(cfg: Config, doc: Dict, details: bool = True) -> Dict:
    severity = doc["severity"]
    name, ip, count = clean(doc["rule_name"], 100), clean(doc["ip"], 64), doc["count"]
    last = doc.get("last") or {}
    command = last.get("kind") == "command"
    fields = [
        ("Severity", severity.capitalize(), False),
        ("IP", ip, True),
        ("Events", f"{count:,}", False),
        ("Sensor", _listed(doc["sensors"]) or "unknown", True),
        ("Last event", _when(doc["last_at"]), False),
        ("Rule", clean(doc["rule_id"], 64), True),
    ]
    shown = {}
    if details:
        shown = {key: clean(last.get(key)) for key in ("action", "user", "path") if last.get(key)}
        labels = {"action": "Command" if command else "Action", "user": "User", "path": "Path"}
        fields += [(labels[key], value, True) for key, value in shown.items()]
    url = attacker_url(cfg, doc["ip"])
    text = f"{severity.capitalize()} alert: {name} from {ip} ({_count(count, 'event')})"
    return {
        "title": name, "text": text, "color": COLORS[severity], "fields": fields, "url": url,
        "link": "Open the attacker page",
        "data": {
            "type": "alert", "text": text, "severity": severity,
            "rule": {"id": clean(doc["rule_id"], 64), "name": name},
            "ip": ip, "sensors": sorted(clean(s, 64) for s in doc["sensors"] if s)[:20],
            "protocol": clean(last.get("protocol"), 32), "events": count,
            "first_event_at": doc["first_at"], "last_event_at": doc["last_at"],
            "last_event": {"command" if key == "action" and command else key: v for key, v in shown.items()},
            "url": url,
        },
    }


def summary_message(cfg: Config, docs: List[Dict], late: bool) -> Dict:
    events, addresses = sum(d["count"] for d in docs), len({d["ip"] for d in docs})
    severity = max((d["severity"] for d in docs), key=SEVERITIES.index)
    per_rule: Dict[str, int] = {}
    for doc in docs:
        name = clean(doc["rule_name"], 100)
        per_rule[name] = per_rule.get(name, 0) + doc["count"]
    top = sorted(per_rule.items(), key=lambda item: (-item[1], item[0]))
    title = "Older alerts, received late" if late else "More alerts at the same time"
    text = f"{title}: {_count(events, 'event')} from {_count(addresses, 'address')}"
    rules = "\n".join(f"{name}: {_count(n, 'event')}" for name, n in top[:MAX_LISTED])
    if len(top) > MAX_LISTED:
        rules += f"\nand {_count(len(top) - MAX_LISTED, 'other rule')}"
    first, last = min(d["first_at"] for d in docs), max(d["last_at"] for d in docs)
    url = f"{cfg.dashboard}/alerts" if cfg.dashboard else ""
    return {
        "title": title, "text": text, "color": COLORS[severity], "url": url, "link": "Open the alerts",
        "fields": [("Highest severity", severity.capitalize(), False), ("Events", f"{events:,}", False),
                   ("Addresses", f"{addresses:,}", False), ("First event", _when(first), False),
                   ("Last event", _when(last), False), ("Rules", rules, None)],
        "data": {"type": "summary", "text": text, "late": late, "severity": severity, "events": events,
                 "addresses": addresses, "first_event_at": first, "last_event_at": last,
                 "rules": [{"name": name, "events": n} for name, n in top[:20]], "url": url},
    }


def sensor_message(cfg: Config, sensor_id: str, down_since: str, back_at: Optional[str]) -> Dict:
    name, back = clean(sensor_id, 64), bool(back_at)
    title = f"Sensor {name} is back" if back else f"Sensor {name} is unreachable"
    fields = [("Sensor", name, True), ("Unreachable since", _when(down_since), False)]
    data = {"type": "sensor_back" if back else "sensor_unreachable", "text": title, "sensor": name,
            "unreachable_since": down_since}
    start, end = _parse(down_since), _parse(back_at) if back else None
    if start and end:
        fields.append(("Unreachable for", _duration(end - start), False))
        data["back_at"] = back_at
    url = f"{cfg.dashboard}/sensors" if cfg.dashboard else ""
    return {"title": title, "text": title, "color": COLORS["good" if back else "critical"], "fields": fields,
            "url": url, "link": "Open the sensors", "data": {**data, "url": url}}


def test_message(cfg: Config) -> Dict:
    text = "Melissae can send notifications here"
    return {
        "title": "Test message", "text": text, "color": COLORS["info"], "url": cfg.dashboard,
        "link": "Open the dashboard",
        "fields": [("Alerts", f"{cfg.severity.capitalize()} severity" +
                    (" and above" if cfg.severity != "critical" else ""), False),
                   ("Same rule and IP", f"One message, then a pause of {_duration(cfg.repeat)}", False)],
        "data": {"type": "test", "text": text, "url": cfg.dashboard},
    }


def _code(text: str) -> str:
    return "`" + text.replace("`", "ˋ") + "`" if text.strip() else "-"


def _discord(message: Dict) -> Dict:
    escape = lambda text: _DISCORD_MARKDOWN.sub(r"\\\1", text)
    embed = {
        "title": escape(message["title"])[:256],
        "color": message["color"],
        "fields": [{"name": label, "value": (_code(value) if raw else escape(value))[:1024],
                    "inline": raw is not None and len(value) <= 40}
                   for label, value, raw in message["fields"]],
        "footer": {"text": "Melissae"},
    }
    if message["url"]:
        embed["url"] = message["url"]
        embed["description"] = f"[{message['link']}]({message['url']})"
    return {"embeds": [embed], "allowed_mentions": {"parse": []}}


def _slack(message: Dict) -> Dict:
    escape = lambda text: text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    fields = [{"type": "mrkdwn", "text": f"*{label}*\n{escape(_code(value) if raw else value)}"[:2000],
               "verbatim": True} for label, value, raw in message["fields"]]
    blocks = [{"type": "section", "fields": fields[:10]}]
    if message["url"]:
        blocks.append({"type": "section", "text": {
            "type": "mrkdwn", "text": f"<{escape(message['url'])}|{message['link']}>", "verbatim": True}})
    return {"text": escape(message["text"]), "unfurl_links": False, "unfurl_media": False,
            "attachments": [{"color": f"#{message['color']:06x}", "blocks": blocks}]}


def _json(message: Dict) -> Dict:
    return {"source": "melissae", **message["data"]}


RENDERERS = {"discord": _discord, "slack": _slack, "json": _json}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _reason(error: BaseException) -> str:
    if isinstance(error, urllib.error.URLError) and isinstance(error.reason, BaseException):
        error = error.reason
    if isinstance(error, (socket.timeout, TimeoutError)):
        return f"no answer within {TIMEOUT} seconds"
    if isinstance(error, ssl.SSLCertVerificationError):
        return "its TLS certificate is not trusted"
    if isinstance(error, ssl.SSLError):
        return "the TLS connection failed"
    if isinstance(error, socket.gaierror):
        return "host not found"
    if isinstance(error, ConnectionRefusedError):
        return "connection refused"
    return f"connection failed ({type(error).__name__})"


def _give_up(*args) -> None:
    raise TimeoutError


def deliver(cfg: Config, message: Dict) -> None:
    previous = signal.signal(signal.SIGALRM, _give_up)
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT)
    try:
        _post(cfg, message)
    except TimeoutError as e:
        raise DeliveryError(_reason(e)) from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _post(cfg: Config, message: Dict) -> None:
    body = json.dumps(RENDERERS[cfg.format](message)).encode("ascii")
    try:
        request = urllib.request.Request(cfg.url, data=body, method="POST", headers={
            "Content-Type": "application/json", "User-Agent": "Melissae-Webhook"})
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT):
            return
    except urllib.error.HTTPError as e:
        code = e.code
        e.close()
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise DeliveryError(_reason(e)) from None
    hint = ""
    if code in (401, 403, 404, 410):
        hint = ": the URL is wrong or the webhook was deleted"
    elif 300 <= code < 400:
        hint = ": the URL redirects elsewhere, use the final one"
    elif code == 429:
        hint = ": too many messages, will retry"
    raise DeliveryError(f"HTTP {code}{hint}", content_refused=code in CONTENT_REFUSED)


def _collect(db, cfg: Config, until: datetime, now: datetime) -> None:
    state = db[COLLECTION]
    cursor = _parse((state.find_one({"_id": CURSOR_ID}) or {}).get("detected_at"))
    if cursor is None or cursor > until:
        cursor = until - timedelta(seconds=1)
    cursor = max(cursor, now - MAX_CATCH_UP)
    wanted = list(SEVERITIES[SEVERITIES.index(cfg.severity):])
    groups = list(db["alerts"].aggregate([
        {"$match": {"detected_at": {"$gt": _utc_iso(cursor), "$lte": _utc_iso(until)},
                    "severity": {"$in": wanted}}},
        {"$sort": {"created_at": 1}},
        {"$group": {
            "_id": {"rule": "$rule_id", "ip": "$ip"},
            "rule_name": {"$last": "$rule_name"}, "severity": {"$last": "$severity"},
            "count": {"$sum": 1}, "first_at": {"$first": "$created_at"}, "last_at": {"$last": "$created_at"},
            "sensors": {"$addToSet": "$sensor_id"},
            "last": {"$last": {"action": "$log.action", "user": "$log.user", "path": "$log.path",
                               "kind": "$log.kind", "protocol": "$log.protocol"}},
        }},
    ], allowDiskUse=True))

    key = lambda group: f"alert|{group['_id'].get('rule')}|{group['_id'].get('ip')}"
    known = {}
    for start in range(0, len(groups), 1000):
        ids = [key(g) for g in groups[start:start + 1000]]
        known.update((d["_id"], d) for d in state.find({"_id": {"$in": ids}}))

    expires_at = now + max(KEEP_STATE, cfg.repeat)
    ops = []
    for group in groups:
        old = known.get(key(group)) or {}
        pending = old if old.get("count") else {}
        sent_at = old.get("sent_at")
        ops.append(UpdateOne({"_id": key(group)}, {"$set": {
            "rule_id": group["_id"].get("rule"), "ip": group["_id"].get("ip") or "unknown",
            "rule_name": group["rule_name"], "severity": group["severity"],
            "count": pending.get("count", 0) + group["count"],
            "first_at": min(pending.get("first_at") or group["first_at"], group["first_at"]),
            "last_at": max(pending.get("last_at") or group["last_at"], group["last_at"]),
            "sensors": sorted({s for s in group["sensors"] + pending.get("sensors", []) if s}),
            "last": group["last"],
            "waiting": bool(old.get("waiting")) or not sent_at or sent_at <= _utc_iso(now - cfg.repeat),
            "expires_at": expires_at,
        }}, upsert=True))
    if ops:
        state.bulk_write(ops, ordered=False)
    state.update_one({"_id": CURSOR_ID}, {"$set": {"detected_at": _utc_iso(until)}}, upsert=True)


class _Sender:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.sent = 0

    def __call__(self, message: Dict, without_details: Optional[Dict] = None) -> None:
        if self.sent:
            time.sleep(SEND_INTERVAL)
        try:
            deliver(self.cfg, message)
        except DeliveryError as e:
            if not (e.content_refused and without_details):
                raise
            deliver(self.cfg, without_details)
        self.sent += 1


def _notify_sensors(db, cfg: Config, send: _Sender) -> None:
    state = db[COLLECTION]
    known = {d["sensor_id"]: d for d in state.find({"_id": {"$regex": "^sensor\\|"}})}
    sensors = {s["sensor_id"]: s for s in db["sensors"].find(
        {"host": {"$exists": True}, "sensor_id": {"$type": "string"}},
        {"sensor_id": 1, "status": 1, "last_check": 1})}
    gone = [known[name]["_id"] for name in known if name not in sensors]
    if gone:
        state.delete_many({"_id": {"$in": gone}})

    for name, sensor in sorted(sensors.items()):
        old, checked = known.get(name), str(sensor.get("last_check") or "")
        key = {"_id": f"sensor|{name}"}
        if sensor.get("status") == "unreachable":
            if not old:
                state.update_one(key, {"$set": {"sensor_id": name, "down_since": checked}}, upsert=True)
            elif not old.get("notified") and checked > old["down_since"]:
                send(sensor_message(cfg, name, old["down_since"], None))
                state.update_one(key, {"$set": {"notified": True}})
        elif old and sensor.get("status") in ("healthy", "degraded"):
            if old.get("notified"):
                send(sensor_message(cfg, name, old["down_since"], checked))
            state.delete_one(key)


def _notify_alerts(db, cfg: Config, send: _Sender, now: datetime) -> None:
    state = db[COLLECTION]
    trusted = trusted_ips.load(db)
    waiting, dropped = [], []
    for doc in state.find({"waiting": True}):
        (dropped if trusted.match(doc["ip"]) else waiting).append(doc)
    if dropped:
        state.delete_many({"_id": {"$in": [d["_id"] for d in dropped]}})

    def done(docs: List[Dict], notified: bool = True) -> None:
        fields = {"waiting": False, "count": 0}
        if notified:
            fields.update(sent_at=_utc_iso(now), expires_at=now + max(KEEP_STATE, cfg.repeat))
        state.update_many({"_id": {"$in": [d["_id"] for d in docs]}}, {"$set": fields})

    limit = _utc_iso(now - LATE_AFTER)
    late = [d for d in waiting if d["last_at"] < limit]
    recent = sorted((d for d in waiting if d["last_at"] >= limit),
                    key=lambda d: (SEVERITIES.index(d["severity"]), d["last_at"]), reverse=True)
    for doc in recent[:MAX_MESSAGES]:
        send(alert_message(cfg, doc), alert_message(cfg, doc, details=False))
        done([doc])
    if recent[MAX_MESSAGES:]:
        send(summary_message(cfg, recent[MAX_MESSAGES:], late=False))
        done(recent[MAX_MESSAGES:])
    if late:
        send(summary_message(cfg, late, late=True))
        done(late, notified=False)


def run(db, cfg: Config, until: Optional[datetime] = None, now: Optional[datetime] = None) -> Tuple[int, str]:
    now = now or datetime.now(timezone.utc)
    state = db[COLLECTION]
    state.create_index("expires_at", expireAfterSeconds=0)
    _collect(db, cfg, until or now, now)
    send, error = _Sender(cfg), ""
    for notify in (lambda: _notify_sensors(db, cfg, send), lambda: _notify_alerts(db, cfg, send, now)):
        try:
            notify()
        except DeliveryError as e:
            error = str(e)
            if not e.content_refused:
                break
    status = {}
    if send.sent:
        status.update(last_success_at=_utc_iso(now), last_error=None, last_error_at=None)
    if error:
        status.update(last_error=error, last_error_at=_utc_iso(now))
    if status:
        state.update_one({"_id": STATUS_ID}, {"$set": status}, upsert=True)
    return send.sent, error


def _connect():
    return MongoClient(mongo_uri(), serverSelectionTimeoutMS=3000, socketTimeoutMS=30000)[os.getenv("MONGO_DB", "melissae")]


def _run_once(until: Optional[datetime]) -> int:
    lock = open("/tmp/melissae-webhook.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0
    cfg = load_config()
    if cfg is None:
        return 0
    sent, error = run(_connect(), cfg, until)
    print(f"[webhook] sent={sent}" + (f" error={error}" if error else ""))
    return 1 if error else 0


def main(argv: List[str]) -> int:
    action, args = argv[0] if argv else "", argv[1:]
    try:
        if action == "run":
            return _run_once(_parse(args[0]) if args else None)
        if action == "reset":
            _connect()[COLLECTION].drop()
            return 0
        cfg = load_config()
        if cfg is None:
            raise ValueError("No webhook is configured")
        if action == "check":
            print(f"{cfg.url}\n{cfg.format}")
        elif action == "test":
            deliver(cfg, test_message(cfg))
        elif action == "show":
            print("|".join([cfg.format, urlsplit(cfg.url).hostname or "", cfg.severity, _duration(cfg.repeat),
                            cfg.dashboard]))
            status = _connect()[COLLECTION].find_one({"_id": STATUS_ID}) or {}
            print("|".join([_when(status["last_success_at"]) if status.get("last_success_at") else "",
                            status.get("last_error") or ""]))
    except (ValueError, DeliveryError) as e:
        print(e)
        return 2
    except PyMongoError:
        print("Cannot reach MongoDB. Is the manager started?")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
