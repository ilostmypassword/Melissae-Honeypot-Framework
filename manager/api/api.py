from flask import Blueprint, Flask, Response, jsonify, request
from flask_cors import CORS
from pymongo import MongoClient, UpdateOne
from pymongo.errors import PyMongoError
from werkzeug.exceptions import HTTPException
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import time
import threading
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta
from pathlib import Path

from mql import QueryError, query_notice, search_terms, to_mongo
import agent_clues
import api_tokens
import changes
import rule_engine
import skill_catalog
import trusted_ips

app = Flask(__name__)
_cors_origins = os.getenv("CORS_ORIGINS", "http://localhost:9999,http://127.0.0.1:9999,http://localhost:8080,http://127.0.0.1:8080")
CORS(app, resources={r"/api/*": {"origins": [o.strip() for o in _cors_origins.split(",") if o.strip()]}})

CSRF_HEADER = "X-Melissae-Request"
CSRF_EXEMPT_PATHS = {"/api/ingest", "/api/enroll"}
RESERVED_SENSOR_IDS = {"manager", "ca", "crl"}
V1_PREFIX = "/api/v1/"

v1 = Blueprint("v1", __name__, url_prefix="/api/v1")


def _is_v1():
    return request.blueprint == v1.name or request.path.startswith(V1_PREFIX)


def _unauthorized(message):
    return jsonify({"error": message}), 401, {"WWW-Authenticate": 'Bearer realm="Melissae"'}


@app.before_request
def _require_token():
    if not _is_v1():
        return None
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return _unauthorized("Missing token: send it as 'Authorization: Bearer <token>'")
    try:
        if not api_tokens.authenticate(get_db(), token.strip(), datetime.now(timezone.utc)):
            return _unauthorized("Invalid, expired or revoked token")
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500
    if request.method not in ("GET", "HEAD"):
        return jsonify({"error": "This API is read-only"}), 405, {"Allow": "GET, HEAD"}
    return None


# The answers hold captured passwords and tokens, and a browser that goes offline
# would show a stored copy as if it were current
@app.after_request
def _never_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.before_request
def _csrf_protect():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    if request.path in CSRF_EXEMPT_PATHS:
        return None
    if request.headers.get(CSRF_HEADER) != "1":
        return jsonify({"error": "Missing or invalid CSRF header"}), 403
    return None


@app.errorhandler(HTTPException)
def _http_error(e):
    return jsonify({"error": e.description if e.code == 413 else e.name}), e.code


@app.errorhandler(Exception)
def _unexpected_error(e):
    app.logger.exception("Unhandled error on %s %s", request.method, request.path)
    return jsonify({"error": "Internal error"}), 500


@app.errorhandler(QueryError)
def _query_error(e):
    return jsonify({"error": str(e)}), 400


MONGO_URI = os.getenv("MONGO_URI", "mongodb://melissae_mongo:27017")
DB_NAME = os.getenv("MONGO_DB", "melissae")
INSPEKTOR_URL = os.getenv("INSPEKTOR_URL", "http://melissae_inspektor:8088")
INSPEKTOR_DIR = Path(os.getenv("MELISSAE_INSPEKTOR_DIR", "/inspektor"))

MAX_BATCH_SIZE = 500
MAX_RESULTS_LOGS = 5000
MAX_RESULTS_THREATS = 2000

REQUIRED_LOG_FIELDS = {"protocol", "ip", "action"}

MAX_FIELD_LEN = 4096
MAX_PASSWORD_LEN = 512
MAX_CLOCK_AHEAD = timedelta(minutes=5)

_mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000, maxPoolSize=50)

def get_db():
    return _mongo_client[DB_NAME]

# Sanitize a string field: strip control chars, limit length, block $ operators
def _sanitize_str(val, max_len=MAX_FIELD_LEN):
    if not isinstance(val, str):
        return str(val)[:max_len] if val is not None else ""
    cleaned = "".join(c for c in val if c.isprintable())
    while cleaned.startswith("$"):
        cleaned = cleaned[1:]
    return cleaned[:max_len]


def _sanitize_text(val, max_len):
    if not isinstance(val, str):
        return ""
    return "".join(c for c in val if c.isprintable() or c in "\n\t")[:max_len]


def _canonical_ip(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if addr.version == 6:
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        if addr.scope_id:
            return str(ipaddress.IPv6Address(int(addr)))
    return str(addr)


def _page_args(args, default_limit, max_limit):
    limit = max(1, min(int(args.get("limit", default_limit)), max_limit))
    return limit, max(0, min(int(args.get("skip", 0)), MAX_SEARCH_SKIP))

MAX_LOG_KEYS = 32
_LOG_KEY_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SERVER_LOG_KEYS = {"_id", "hash", "sensor_id", "ingested_at"}
_CREDENTIAL_KEYS = {"user": MAX_FIELD_LEN, "password": MAX_PASSWORD_LEN}
_TEXT_LOG_KEYS = {"protocol", "action", "ip", "path", "user", "password", "user-agent", "cve", "kind", "client", "bait",
                  "body", "file_type",
                  "date", "hour", "timestamp", "time", "datetime"}


def _sanitize_log_entry(entry):
    if len(entry) > MAX_LOG_KEYS:
        return None
    sanitized = {}
    for k, v in entry.items():
        if not isinstance(k, str) or not _LOG_KEY_RE.fullmatch(k) or k in _SERVER_LOG_KEYS:
            continue
        if k in _TEXT_LOG_KEYS and not isinstance(v, str):
            continue
        if k == "sha256" and not (isinstance(v, str) and _SHA256_RE.fullmatch(v)):
            continue
        if k == "size" and (type(v) is not int or v < 0):
            continue
        if k in _CREDENTIAL_KEYS:
            sanitized[k] = "".join(c for c in v if c.isprintable())[:_CREDENTIAL_KEYS[k]]
        elif isinstance(v, str):
            sanitized[k] = _sanitize_str(v)
        elif isinstance(v, bool) or v is None:
            sanitized[k] = v
        elif isinstance(v, int):
            if -(2 ** 63) <= v < 2 ** 63:
                sanitized[k] = v
        elif isinstance(v, float):
            if v == v and v not in (float("inf"), float("-inf")):
                sanitized[k] = v
    for field in REQUIRED_LOG_FIELDS:
        if not isinstance(sanitized.get(field), str) or not sanitized[field]:
            return None
    sanitized["ip"] = _canonical_ip(sanitized["ip"])
    return sanitized if sanitized["ip"] else None


def _update_ip_stats(db, inserted_docs):
    per_ip = {}
    for doc in inserted_docs:
        ip = doc.get("ip")
        if not isinstance(ip, str) or not ip:
            continue
        s = per_ip.setdefault(ip, {"count": 0, "first": None, "last": None,
                                   "sensors": set(), "protocols": set()})
        s["count"] += 1
        ts = doc.get("timestamp")
        if isinstance(ts, str):
            s["first"] = ts if s["first"] is None or ts < s["first"] else s["first"]
            s["last"] = ts if s["last"] is None or ts > s["last"] else s["last"]
        if doc.get("sensor_id"):
            s["sensors"].add(doc["sensor_id"])
        if isinstance(doc.get("protocol"), str) and doc["protocol"]:
            s["protocols"].add(doc["protocol"])
    if not per_ip:
        return
    ops = []
    for ip, s in per_ip.items():
        update = {
            "$inc": {"count": s["count"]},
            "$addToSet": {"sensors": {"$each": sorted(s["sensors"])},
                          "protocols": {"$each": sorted(s["protocols"])}},
        }
        if s["first"] is not None:
            update["$min"] = {"first_seen": s["first"]}
            update["$max"] = {"last_seen": s["last"]}
        ops.append(UpdateOne({"_id": ip}, update, upsert=True))
    try:
        db["ip_stats"].bulk_write(ops, ordered=False)
    except PyMongoError:
        pass


def _compute_uid(log):
    key_fields = ['protocol', 'timestamp', 'date', 'hour', 'ip', 'port', 'action', 'path', 'user', 'user-agent']
    payload = {k: log.get(k) for k in key_fields if k in log}
    rank = log.get("occurrence")
    if isinstance(rank, int) and not isinstance(rank, bool) and rank > 1:
        payload["occurrence"] = rank
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()

def _format_utc_iso(dt):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")

def _utc_now_iso():
    return _format_utc_iso(datetime.now(timezone.utc))

def _parse_log_datetime(log):
    raw_ts = log.get("timestamp") or log.get("time") or log.get("datetime")
    if isinstance(raw_ts, str) and raw_ts.strip():
        raw = raw_ts.strip().replace("Z", "+00:00").replace(" ", "T", 1)
        try:
            dt = datetime.fromisoformat(raw)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass

    date = log.get("date")
    hour = log.get("hour") or "00:00:00"
    if isinstance(date, str) and date.strip():
        raw = f"{date.strip()}T{str(hour).strip()}".replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
        try:
            dt = datetime.strptime(f"{date.strip()} {str(hour).strip()[:8]}", "%Y-%m-%d %H:%M:%S")
            return dt.replace(tzinfo=timezone.utc)
        except (ValueError, OverflowError):
            try:
                dt = datetime.fromisoformat(date.strip().replace("Z", "+00:00"))
                return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
            except (ValueError, OverflowError):
                return None
    return None

def _normalize_log_timestamp(log):
    dt = _parse_log_datetime(log)
    if dt is None:
        return False
    log["timestamp"] = _format_utc_iso(dt)
    log["date"] = dt.strftime("%Y-%m-%d")
    log["hour"] = dt.strftime("%H:%M:%S")
    return True

# An event dated in the future would stay on top of every list and never be purged
def _limit_to_arrival(log, arrival):
    if log["timestamp"] > _format_utc_iso(arrival + MAX_CLOCK_AHEAD):
        log["timestamp"] = _format_utc_iso(arrival)
        log["date"] = arrival.strftime("%Y-%m-%d")
        log["hour"] = arrival.strftime("%H:%M:%S")


def _build_alert_query(args):
    query = {}

    status = args.get("status")
    if status:
        statuses = [s.strip() for s in status.split(",") if s.strip() in VALID_ALERT_STATUSES]
        if statuses:
            query["status"] = {"$in": statuses}

    severity = args.get("severity")
    if severity:
        sevs = [s.strip() for s in severity.split(",") if s.strip() in VALID_SEVERITIES]
        if sevs:
            query["severity"] = {"$in": sevs}

    rule_id = args.get("rule_id")
    if rule_id:
        query["rule_id"] = _sanitize_str(rule_id, 64)

    ip_filter = args.get("ip")
    if ip_filter:
        query["ip"] = _canonical_ip(ip_filter)
        if not query["ip"]:
            raise ValueError("Invalid IP")

    sensor_id = args.get("sensor_id")
    if sensor_id:
        query["sensor_id"] = _sanitize_str(sensor_id, 64)

    from_dt = _range_start(args)
    if from_dt:
        query["created_at"] = {"$gte": _format_utc_iso(from_dt)}

    return query

_LOGIN_ACTION_PATTERN = r"^(login (successful|failed)|root login successful)"

_RANGE_DELTAS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


def _range_start(args):
    date_range = args.get("range")
    now = datetime.now(timezone.utc)
    if date_range == "today":
        return datetime(now.year, now.month, now.day, tzinfo=timezone.utc)
    delta = _RANGE_DELTAS.get(date_range)
    return now - delta if delta else None


def _build_log_stats_query(args):
    query = {}
    sensor_id = args.get("sensor_id")
    if sensor_id:
        query["sensor_id"] = _sanitize_str(sensor_id, 64)
    from_dt = _range_start(args)
    if from_dt:
        query["timestamp"] = {"$gte": _format_utc_iso(from_dt)}
    return query

def _flag_trusted(rows, trusted, key="ip"):
    for row in rows:
        if trusted.match(row.get(key)):
            row["trusted"] = True
    return rows


@app.route("/api/logs", methods=["GET"])
def api_logs():
    try:
        db = get_db()
        query = {}
        sensor_id = request.args.get("sensor_id")
        if sensor_id:
            query["sensor_id"] = _sanitize_str(sensor_id, 64)
        log_id = request.args.get("log_id")
        if log_id:
            cleaned = _sanitize_str(log_id, 128)
            if not re.fullmatch(r"[A-Fa-f0-9]+", cleaned):
                return jsonify({"error": "Invalid log_id"}), 400
            query["_id"] = cleaned
        try:
            limit, skip = _page_args(request.args, MAX_RESULTS_LOGS, MAX_RESULTS_LOGS)
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid pagination parameters"}), 400
        data = list(
            db["logs"]
            .find(query, {"_id": 0})
            .sort("timestamp", -1)
            .skip(skip)
            .limit(limit)
        )
        return jsonify(_flag_trusted(data, trusted_ips.load(db)))
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

@app.route("/api/logs/stats", methods=["GET"])
def api_logs_stats():
    try:
        db = get_db()
        query = _build_log_stats_query(request.args)
        pipeline = [
            {"$match": query},
            {"$group": {
                "_id": None,
                "totalLogs": {"$sum": 1},
                "ssh": {"$sum": {"$cond": [{"$eq": ["$protocol", "ssh"]}, 1, 0]}},
                "ftp": {"$sum": {"$cond": [{"$eq": ["$protocol", "ftp"]}, 1, 0]}},
                "http": {"$sum": {"$cond": [{"$eq": ["$protocol", "http"]}, 1, 0]}},
                "modbus": {"$sum": {"$cond": [{"$eq": ["$protocol", "modbus"]}, 1, 0]}},
                "mqtt": {"$sum": {"$cond": [{"$eq": ["$protocol", "mqtt"]}, 1, 0]}},
                "telnet": {"$sum": {"$cond": [{"$eq": ["$protocol", "telnet"]}, 1, 0]}},
                "mcp": {"$sum": {"$cond": [{"$eq": ["$protocol", "mcp"]}, 1, 0]}},
                "mysql": {"$sum": {"$cond": [{"$eq": ["$protocol", "mysql"]}, 1, 0]}},
                "redis": {"$sum": {"$cond": [{"$eq": ["$protocol", "redis"]}, 1, 0]}},
                "cveLogs": {"$sum": {"$cond": [{"$ifNull": ["$cve", False]}, 1, 0]}},
                "successSSH": {"$sum": {"$cond": [{"$and": [
                    {"$eq": ["$protocol", "ssh"]},
                    {"$ne": [{"$ifNull": ["$kind", ""]}, "command"]},
                    {"$regexMatch": {"input": {"$toLower": {"$ifNull": ["$action", ""]}}, "regex": "accepted|successful"}},
                ]}, 1, 0]}},
                "successFTP": {"$sum": {"$cond": [{"$and": [
                    {"$eq": ["$protocol", "ftp"]},
                    {"$ne": [{"$ifNull": ["$kind", ""]}, "command"]},
                    {"$regexMatch": {"input": {"$toLower": {"$ifNull": ["$action", ""]}}, "regex": "successful"}},
                ]}, 1, 0]}},
                "successTelnet": {"$sum": {"$cond": [{"$and": [
                    {"$eq": ["$protocol", "telnet"]},
                    {"$ne": [{"$ifNull": ["$kind", ""]}, "command"]},
                    {"$regexMatch": {"input": {"$toLower": {"$ifNull": ["$action", ""]}}, "regex": "successful|session opened"}},
                ]}, 1, 0]}},
                "successMySQL": {"$sum": {"$cond": [{"$and": [
                    {"$eq": ["$protocol", "mysql"]},
                    {"$ne": [{"$ifNull": ["$kind", ""]}, "command"]},
                    {"$regexMatch": {"input": {"$toLower": {"$ifNull": ["$action", ""]}}, "regex": "successful"}},
                ]}, 1, 0]}},
                "modbusWrites": {"$sum": {"$cond": [{"$and": [
                    {"$eq": ["$protocol", "modbus"]},
                    {"$regexMatch": {"input": {"$toLower": {"$ifNull": ["$action", ""]}}, "regex": "write"}},
                ]}, 1, 0]}},
            }},
        ]
        rows = list(db["logs"].aggregate(pipeline, allowDiskUse=True))
        ip_rows = list(db["logs"].aggregate([
            {"$match": {**query, "ip": {"$type": "string", "$ne": ""}}},
            {"$group": {"_id": "$ip"}},
            {"$count": "n"},
        ], allowDiskUse=True))
        unique_ips = int(ip_rows[0]["n"]) if ip_rows else 0
        if not rows:
            return jsonify({
                "totalLogs": 0,
                "uniqueIPs": 0,
                "protocols": {"ssh": 0, "ftp": 0, "http": 0, "modbus": 0, "mqtt": 0, "telnet": 0, "mcp": 0,
                              "mysql": 0, "redis": 0},
                "cveLogs": 0,
                "successSSH": 0,
                "successFTP": 0,
                "successTelnet": 0,
                "successMySQL": 0,
                "modbusWrites": 0,
            })

        row = rows[0]
        return jsonify({
            "totalLogs": int(row.get("totalLogs", 0)),
            "uniqueIPs": unique_ips,
            "protocols": {
                "ssh": int(row.get("ssh", 0)),
                "ftp": int(row.get("ftp", 0)),
                "http": int(row.get("http", 0)),
                "modbus": int(row.get("modbus", 0)),
                "mqtt": int(row.get("mqtt", 0)),
                "telnet": int(row.get("telnet", 0)),
                "mcp": int(row.get("mcp", 0)),
                "mysql": int(row.get("mysql", 0)),
                "redis": int(row.get("redis", 0)),
            },
            "cveLogs": int(row.get("cveLogs", 0)),
            "successSSH": int(row.get("successSSH", 0)),
            "successFTP": int(row.get("successFTP", 0)),
            "successTelnet": int(row.get("successTelnet", 0)),
            "successMySQL": int(row.get("successMySQL", 0)),
            "modbusWrites": int(row.get("modbusWrites", 0)),
        })
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

@app.route("/api/logs/timeline", methods=["GET"])
# Buckets cover ALL logs so dashboard charts reflect the full history, not the newest 5000 events
def api_logs_timeline():
    try:
        db = get_db()
        query = _build_log_stats_query(request.args)
        pipeline = [
            {"$match": query},
            {"$group": {
                "_id": {
                    "date": "$date",
                    "hour": {"$substrBytes": [{"$ifNull": ["$hour", "00"]}, 0, 2]},
                    "protocol": {"$ifNull": ["$protocol", "other"]},
                    "sensor_id": {"$ifNull": ["$sensor_id", ""]},
                },
                "count": {"$sum": 1},
            }},
        ]
        buckets = []
        for row in db["logs"].aggregate(pipeline, allowDiskUse=True):
            key = row.get("_id") or {}
            date = key.get("date")
            if not isinstance(date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
                continue
            hour2 = str(key.get("hour") or "00")[:2]
            buckets.append({
                "date": date,
                "hour": f"{hour2}:00:00",
                "protocol": key.get("protocol") or "other",
                "sensor_id": key.get("sensor_id") or None,
                "count": int(row.get("count", 0)),
            })
        return jsonify({"buckets": buckets})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

MAX_SEARCH_PAGE = 500
MAX_SEARCH_SKIP = 100_000
MAX_EXPORT_LOGS = 200_000
MAX_QUERY_LEN = 2000
_LOG_PROJECTION = {"_id": 0, "hash": 0}


def _search_query(args):
    q = _sanitize_str(args.get("q", ""), MAX_QUERY_LEN)
    parts = [p for p in (_build_log_stats_query(args), to_mongo(q)) if p]
    if not parts:
        return q, {}
    return q, parts[0] if len(parts) == 1 else {"$and": parts}


@app.route("/api/logs/search", methods=["GET"])
def api_logs_search():
    try:
        limit, skip = _page_args(request.args, 100, MAX_SEARCH_PAGE)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid pagination parameters"}), 400
    order = 1 if request.args.get("order") == "asc" else -1
    q, query = _search_query(request.args)
    try:
        db = get_db()
        total = (db["logs"].estimated_document_count() if not query
                 else db["logs"].count_documents(query, maxTimeMS=20000))
        results = list(
            db["logs"].find(query, _LOG_PROJECTION)
            .sort("timestamp", order).skip(skip).limit(limit)
        )
        _flag_trusted(results, trusted_ips.load(db))
        return jsonify({"total": total, "results": results, "terms": search_terms(q),
                        "notice": query_notice(q)})
    except PyMongoError:
        return jsonify({"error": "Database error or query too slow"}), 500


@app.route("/api/logs/export", methods=["GET"])
def api_logs_export():
    _, query = _search_query(request.args)
    db = get_db()
    cursor = (db["logs"].find(query, _LOG_PROJECTION)
              .sort("timestamp", -1).limit(MAX_EXPORT_LOGS).batch_size(2000))
    try:
        trusted = trusted_ips.load(db)
        first = next(cursor, None)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

    def generate():
        yield "["
        if first is not None:
            _flag_trusted([first], trusted)
            yield json.dumps(first, ensure_ascii=False, default=str)
        for doc in cursor:
            _flag_trusted([doc], trusted)
            yield "," + json.dumps(doc, ensure_ascii=False, default=str)
        yield "]"

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(generate(), mimetype="application/json", headers={
        "Content-Disposition": f'attachment; filename="melissae-logs_{stamp}.json"',
    })


def _trend(curr, prev):
    if prev == 0:
        return 100 if curr > 0 else 0
    return int(round((curr - prev) * 100 / prev))


@app.route("/api/logs/trends", methods=["GET"])
def api_logs_trends():
    now = datetime.now(timezone.utc)
    h24 = _format_utc_iso(now - timedelta(hours=24))
    query = {"timestamp": {"$gte": _format_utc_iso(now - timedelta(hours=48))}}
    sensor_id = request.args.get("sensor_id")
    if sensor_id:
        query["sensor_id"] = _sanitize_str(sensor_id, 64)
    pipeline = [
        {"$match": query},
        {"$group": {
            "_id": {"$cond": [{"$gte": ["$timestamp", h24]}, "cur", "prev"]},
            "total": {"$sum": 1},
            "ips": {"$addToSet": "$ip"},
            "logins": {"$sum": {"$cond": [{"$and": [
                {"$ne": [{"$ifNull": ["$kind", ""]}, "command"]},
                {"$regexMatch": {
                    "input": {"$toLower": {"$ifNull": ["$action", ""]}},
                    "regex": "^(login successful|root login successful)$"}},
            ]}, 1, 0]}},
        }},
    ]
    try:
        rows = {r["_id"]: r for r in get_db()["logs"].aggregate(pipeline, allowDiskUse=True)}
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500
    cur, prev = rows.get("cur", {}), rows.get("prev", {})
    return jsonify({
        "events": _trend(cur.get("total", 0), prev.get("total", 0)),
        "attackers": _trend(len(cur.get("ips", [])), len(prev.get("ips", []))),
        "logins": _trend(cur.get("logins", 0), prev.get("logins", 0)),
    })


def _ranked(rows):
    return [{"value": r["_id"], "count": int(r["count"])} for r in rows
            if isinstance(r.get("_id"), (str, int)) and str(r["_id"]).strip()]


def _top(field, limit, match=None):
    stages = [{"$match": match}] if match else []
    return stages + [
        {"$group": {"_id": f"${field}", "count": {"$sum": 1}}},
        {"$sort": {"count": -1, "_id": 1}},
        {"$limit": limit},
    ]


def _threat_scope(args):
    scope = {}
    if args.get("sensor_id"):
        scope["sensors"] = _sanitize_str(args["sensor_id"], 64)
    from_dt = _range_start(args)
    if from_dt:
        scope["last_seen"] = {"$gte": _format_utc_iso(from_dt)}
    return scope


_AUTH_PROTOCOLS = ("ssh", "ftp", "telnet", "http", "mysql", "redis")
_WITH_PASSWORD = {"protocol": {"$in": list(_AUTH_PROTOCOLS)}, "kind": {"$ne": "command"},
                  "password": {"$type": "string"}}


@app.route("/api/insights", methods=["GET"])
def api_insights():
    http = {"protocol": "http"}
    pipeline = [
        {"$match": _build_log_stats_query(request.args)},
        {"$facet": {
            "ips": _top("ip", 10),
            "users": _top("user", 20, {"protocol": {"$in": list(_AUTH_PROTOCOLS)},
                                       "kind": {"$ne": "command"},
                                       "action": {"$regex": _LOGIN_ACTION_PATTERN, "$options": "i"},
                                       "user": {"$type": "string", "$ne": ""}}),
            "passwords": _top("password", 20, _WITH_PASSWORD),
            "logins": [
                {"$match": _WITH_PASSWORD},
                {"$group": {"_id": {"user": {"$ifNull": ["$user", ""]}, "password": "$password"},
                            "count": {"$sum": 1}}},
                {"$sort": {"count": -1, "_id": 1}},
                {"$limit": 20},
            ],
            "paths": _top("path", 10, {**http, "path": {"$type": "string", "$ne": ""}}),
            "user_agents": _top("user-agent", 10, {**http, "user-agent": {"$type": "string", "$ne": ""}}),
            "methods": _top("action", 8, {**http, "kind": {"$ne": "command"},
                                          "action": {"$not": re.compile(_LOGIN_ACTION_PATTERN, re.I)}}),
        }},
    ]
    try:
        db = get_db()
        facets = next(db["logs"].aggregate(pipeline, allowDiskUse=True), {})
        top_ips = _ranked(facets.get("ips", []))
        known = {t["ip"]: t for t in db["threats"].find(
            {"ip": {"$in": [r["value"] for r in top_ips]}},
            {"_id": 0, "ip": 1, "geo": 1, "verdict": 1})}
        for r in top_ips:
            t = known.get(r["value"]) or {}
            geo = t.get("geo") or {}
            r["country_code"] = geo.get("country_code") or ""
            r["country"] = geo.get("country") or ""
            r["verdict"] = t.get("verdict")
        _flag_trusted(top_ips, trusted_ips.load(db), "value")

        countries = []
        for row in db["threats"].aggregate([
            {"$match": {**_threat_scope(request.args), "geo.country": {"$type": "string", "$ne": ""}}},
            {"$group": {
                "_id": "$geo.country",
                "code": {"$first": "$geo.country_code"},
                "count": {"$sum": 1},
                "malicious": {"$sum": {"$cond": [{"$eq": ["$verdict", "malicious"]}, 1, 0]}},
                "suspicious": {"$sum": {"$cond": [{"$eq": ["$verdict", "suspicious"]}, 1, 0]}},
            }},
            {"$sort": {"count": -1, "_id": 1}},
            {"$limit": 15},
        ]):
            countries.append({"country": row["_id"], "country_code": row.get("code") or "",
                              "count": row["count"], "malicious": row["malicious"],
                              "suspicious": row["suspicious"]})
        return jsonify({
            "top_ips": top_ips,
            "top_users": _ranked(facets.get("users", [])),
            "top_passwords": [{"value": r["_id"], "count": r["count"]} for r in facets.get("passwords", [])],
            "top_logins": [{**r["_id"], "count": r["count"]} for r in facets.get("logins", [])],
            "http_paths": _ranked(facets.get("paths", [])),
            "http_user_agents": _ranked(facets.get("user_agents", [])),
            "http_methods": _ranked(facets.get("methods", [])),
            "countries": countries,
        })
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


PROFILE_EVENT_LIMIT = 5000
SESSION_GAP = timedelta(minutes=30)
_AUTH_ACTION_RE = re.compile(
    r"^(login (successful|failed)|root login successful|accepted |failed |invalid user|session opened)", re.I)
_SUCCESS_RE = re.compile(r"successful|accepted|session opened", re.I)
_SHELL_PROTOCOLS = {"ssh", "telnet"}
_COMMAND_TAGS = [
    ("download", re.compile(r"\b(wget|curl|tftp|ftpget|scp)\b|/dev/tcp/", re.I)),
    ("execution", re.compile(r"chmod\s+(\+x|[0-7]*7[0-7]*\b)|(^|[;&|]\s*)(\./|sh\s|bash\s|python\d?\s|perl\s)|base64\s+-d", re.I)),
    ("persistence", re.compile(r"crontab|authorized_keys|/etc/rc\.local|systemctl\s+enable|/etc/init\.d|\.bashrc|useradd|\bpasswd\s", re.I)),
    ("recon", re.compile(r"(^|[;&|]\s*)(uname|whoami|id|hostname|ifconfig|nproc|lscpu|free|w|uptime|ps|netstat|ss|lspci|df)\b|/proc/cpuinfo|/etc/passwd|/etc/shadow|\bip\s+a", re.I)),
    ("evasion", re.compile(r"history\s+-c|unset\s+HISTFILE|HISTFILE=|rm\s+-rf\s+/(tmp|var/log)|>\s*/var/log|pkill|kill\s+-9", re.I)),
]
_DATABASE_PROTOCOLS = {"mysql", "redis"}
_DATABASE_TAGS = [
    ("download", re.compile(r"\b(wget|curl|tftp|ftpget)\b|/dev/tcp/|^(slaveof|replicaof)\s+(?!no one)", re.I)),
    ("execution", re.compile(r"\binto\s+(out|dump)file\b|\bsoname\b|\bsys_(exec|eval)\b|general_log_file|^module\s+load|^system\.|package\.loadlib|io\.popen", re.I)),
    ("persistence", re.compile(r"/cron|authorized_keys|/root/\.ssh|\bcreate\s+user\b|\bgrant\s+all\b|^acl\s+setuser", re.I)),
    ("destruction", re.compile(r"\bdrop\s+(database|schema|table)\b|\btruncate\s+table\b|^delete\s+from\b|^flush(all|db)\b", re.I)),
    ("recon", re.compile(r"^(show|desc|describe|info|keys|scan|dbsize|client\s+list|config\s+get|role)\b|information_schema|mysql\.user|@@|\b(version|user|current_user|database)\(\)", re.I)),
]
_URL_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>|;`)]+", re.I)
_IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_HOST_RE = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}$", re.I)


def _is_command(event):
    if event.get("kind") in ("command", "file"):
        return event["kind"] == "command"
    return (event.get("protocol") in _SHELL_PROTOCOLS
            and not _AUTH_ACTION_RE.match(str(event.get("action") or "")))


def _command_tags(cmd, protocol=None):
    tags = _DATABASE_TAGS if protocol in _DATABASE_PROTOCOLS else _COMMAND_TAGS
    return [name for name, rx in tags if rx.search(cmd)]


def _ranked_counts(counts, limit=None):
    items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"value": k, "count": v} for k, v in (items[:limit] if limit else items)]


def _extract_iocs(commands, attacker_ip, trusted):
    urls, ips, domains = {}, {}, {}
    for cmd in commands:
        for url in _URL_RE.findall(cmd):
            authority = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].rsplit("@", 1)[-1]
            host = (authority[1:].split("]")[0] if authority.startswith("[") else authority.split(":")[0]).lower()
            if trusted.match(host):
                continue
            urls[url] = urls.get(url, 0) + 1
            if _IPV4_RE.fullmatch(host):
                continue
            if _HOST_RE.match(host):
                domains[host] = domains.get(host, 0) + 1
        for found in _IPV4_RE.findall(cmd):
            if found != attacker_ip and not trusted.match(found):
                ips[found] = ips.get(found, 0) + 1
    return {"urls": _ranked_counts(urls), "ips": _ranked_counts(ips), "domains": _ranked_counts(domains)}


def _build_sessions(events):
    sessions = {}
    for ev in events:
        proto = ev.get("protocol")
        if ev.get("kind") == "file" or (
                proto not in _SHELL_PROTOCOLS and ev.get("kind") != "command"
                and not (proto in _DATABASE_PROTOCOLS and _AUTH_ACTION_RE.match(str(ev.get("action") or "")))):
            continue
        dt = _parse_log_datetime(ev)
        if dt is None:
            continue
        s = sessions.get(proto)
        if s is None:
            s = {"protocol": proto, "start": dt, "end": dt, "visits": 1, "users": set(), "sensors": set(),
                 "cves": set(), "failed_logins": 0, "successful_logins": 0, "commands": []}
            sessions[proto] = s
        elif dt - s["end"] > SESSION_GAP:
            s["visits"] += 1
        s["end"] = max(s["end"], dt)
        if ev.get("user"):
            s["users"].add(ev["user"])
        if ev.get("sensor_id"):
            s["sensors"].add(ev["sensor_id"])
        if ev.get("cve"):
            s["cves"].add(ev["cve"])
        action = str(ev.get("action") or "")
        if _is_command(ev):
            s["commands"].append({"timestamp": _format_utc_iso(dt), "command": action, "user": ev.get("user"),
                                  "sensor_id": ev.get("sensor_id"), "visit": s["visits"],
                                  "tags": _command_tags(action, proto)})
        elif _SUCCESS_RE.search(action):
            s["successful_logins"] += 1
        else:
            s["failed_logins"] += 1
    ordered = sorted(sessions.values(), key=lambda s: s["end"], reverse=True)
    return [{**s, "start": _format_utc_iso(s["start"]), "end": _format_utc_iso(s["end"]),
             "users": sorted(s["users"]), "sensors": sorted(s["sensors"]), "cves": sorted(s["cves"])}
            for s in ordered]


def _shell_events(db, ip):
    query = {"ip": ip, "$or": [{"protocol": {"$in": sorted(_SHELL_PROTOCOLS | _DATABASE_PROTOCOLS)}},
                               {"kind": "command"}]}
    newest = list(db["logs"].find(query, {"_id": 0, "hash": 0, "ingested_at": 0})
                  .sort("timestamp", -1).limit(PROFILE_EVENT_LIMIT))
    return list(reversed(newest))


def _merge_events(events, shell_events):
    if not events or len(events) < PROFILE_EVENT_LIMIT:
        return events
    start = events[0].get("timestamp") or ""
    return [ev for ev in shell_events if (ev.get("timestamp") or "") < start] + events


_BAIT_FIELDS = {"_id": 0, "timestamp": 1, "protocol": 1, "kind": 1, "bait": 1}


def _bait_use(events):
    used = {}
    for ev in events:
        if not isinstance(ev.get("bait"), str) or not ev["bait"]:
            continue
        row = used.setdefault(ev["bait"], {"user": ev["bait"], "read_at": None, "read_on": None, "used_at": None,
                                           "protocols": set()})
        if ev.get("kind") == "bait":
            row["used_at"] = row["used_at"] or ev.get("timestamp")
            row["protocols"].add(ev.get("protocol"))
        else:
            row["read_on"] = row["read_on"] or ev.get("protocol")
            row["read_at"] = row["read_at"] or ev.get("timestamp")
    return [{**row, "protocols": sorted(row["protocols"])} for row in used.values()]


MAX_PROFILE_FILES = 100


def _dropped_files(db, ip):
    rows = list(db["logs"].aggregate([
        {"$match": {"ip": ip, "sha256": {"$type": "string"}}},
        {"$sort": {"timestamp": 1}},
        {"$group": {"_id": "$sha256", "size": {"$first": "$size"}, "type": {"$first": "$file_type"},
                    "paths": {"$addToSet": "$path"}, "protocols": {"$addToSet": "$protocol"},
                    "drops": {"$sum": 1}, "first_seen": {"$first": "$timestamp"},
                    "last_seen": {"$last": "$timestamp"}}},
        {"$sort": {"last_seen": -1, "_id": 1}},
        {"$limit": MAX_PROFILE_FILES},
    ]))
    others = {row["_id"]: row["ips"] for row in db["logs"].aggregate([
        {"$match": {"sha256": {"$in": [row["_id"] for row in rows]}, "ip": {"$ne": ip}}},
        {"$group": {"_id": {"sha256": "$sha256", "ip": "$ip"}}},
        {"$group": {"_id": "$_id.sha256", "ips": {"$sum": 1}}},
    ])} if rows else {}
    return [{"sha256": row["_id"], "size": row["size"], "type": row["type"],
             "paths": sorted(str(path) for path in row["paths"] if path)[:20], "protocols": sorted(row["protocols"]),
             "drops": row["drops"], "first_seen": row["first_seen"], "last_seen": row["last_seen"],
             "other_ips": others.get(row["_id"], 0)} for row in rows]


def _score_breakdown(threat):
    rows = []
    for r in threat.get("rules") or []:
        count = max(1, int(r.get("count") or 1))
        rows.append({**r, "contribution": round(rule_engine.contribution(
            int(r.get("score") or 0), count, r.get("severity") or "medium"), 1)})
    rows.sort(key=lambda r: (-r["contribution"], str(r.get("id"))))
    return rows


def _profile_alerts(db, ip):
    rows = db["alerts"].aggregate([
        {"$match": {"ip": ip}},
        {"$sort": {"created_at": -1}},
        {"$group": {
            "_id": "$rule_id",
            "rule_name": {"$first": "$rule_name"},
            "severity": {"$first": "$severity"},
            "score": {"$first": "$score"},
            "count": {"$sum": 1},
            "last_seen": {"$first": "$created_at"},
            "first_seen": {"$last": "$created_at"},
            "statuses": {"$push": {"id": "$_id", "status": "$status"}},
        }},
        {"$sort": {"last_seen": -1}},
    ])
    out = []
    for r in rows:
        statuses = r.get("statuses") or []
        out.append({
            "rule_id": r["_id"], "rule_name": r.get("rule_name") or r["_id"],
            "severity": r.get("severity"), "score": r.get("score"), "count": r["count"],
            "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
            "new_ids": [x["id"] for x in statuses if x.get("status") == "new"][:1000],
            "active_ids": [x["id"] for x in statuses if x.get("status") in ("new", "acknowledged")][:1000],
            "resolved_ids": [x["id"] for x in statuses if x.get("status") == "resolved"][:1000],
        })
    return out


def _profile_activity(events):
    credentials, http_paths, http_user_agents, files, mqtt = {}, {}, {}, {}, {}
    passwords, logins = {}, {}
    modbus_writes = 0
    for ev in events:
        proto = ev.get("protocol")
        action = str(ev.get("action") or "")
        is_login = proto in _AUTH_PROTOCOLS and ev.get("kind") != "command" \
            and _AUTH_ACTION_RE.match(action)
        if is_login and isinstance(ev.get("password"), str):
            user, password = str(ev.get("user") or ""), ev["password"]
            passwords[password] = passwords.get(password, 0) + 1
            pair = logins.setdefault((user, password), {"user": user, "password": password, "protocols": set(),
                                                        "attempts": 0, "success": False})
            pair["protocols"].add(proto)
            pair["attempts"] += 1
            pair["success"] = pair["success"] or bool(_SUCCESS_RE.search(action))
        if is_login and ev.get("user"):
            c = credentials.setdefault((proto, ev["user"]),
                                       {"protocol": proto, "user": ev["user"], "attempts": 0, "success": False})
            c["attempts"] += 1
            if _SUCCESS_RE.search(action):
                c["success"] = True
        if proto == "http":
            if ev.get("path"):
                http_paths[ev["path"]] = http_paths.get(ev["path"], 0) + 1
            if ev.get("user-agent"):
                http_user_agents[ev["user-agent"]] = http_user_agents.get(ev["user-agent"], 0) + 1
        elif proto == "ftp" and re.match(r"(PUT|GET|DELETE|MKDIR|RMDIR|RENAME (FROM|TO)|APPEND|SITE)\b", action):
            files[action] = files.get(action, 0) + 1
        elif proto == "modbus" and "write" in action.lower():
            modbus_writes += 1
        elif proto == "mqtt" and action.lower().startswith(("publish", "subscribe")):
            mqtt[action] = mqtt.get(action, 0) + 1
    creds = sorted(credentials.values(), key=lambda c: (not c["success"], -c["attempts"], c["user"]))
    return {
        "credentials": creds[:50],
        "passwords": _ranked_counts(passwords, 20),
        "logins": [{**pair, "protocols": sorted(pair["protocols"])} for pair in
                   sorted(logins.values(), key=lambda p: (not p["success"], -p["attempts"], p["user"],
                                                          p["password"]))[:50]],
        "http": {"paths": _ranked_counts(http_paths, 10), "user_agents": _ranked_counts(http_user_agents, 5)},
        "ftp_files": _ranked_counts(files, 20),
        "modbus_writes": modbus_writes,
        "mqtt": _ranked_counts(mqtt, 10),
    }


def _attacker_profile(db, ip, trusted):
    trust = trusted.match(ip)
    threat = {} if trust else db["threats"].find_one({"ip": ip}, {"_id": 0}) or {}
    stats = db["ip_stats"].find_one({"_id": ip}) or {}
    total_events = db["logs"].count_documents({"ip": ip})
    if not threat and not total_events:
        return None
    newest = list(db["logs"].find({"ip": ip}, {"_id": 0, "hash": 0, "ingested_at": 0})
                  .sort("timestamp", -1).limit(PROFILE_EVENT_LIMIT))
    events = list(reversed(newest))
    activity = _profile_activity(events)
    shell_events = _shell_events(db, ip)
    sessions = _build_sessions(shell_events)
    commands = [c["command"] for sess in sessions for c in sess["commands"]]

    geo = threat.get("geo") or {}
    if not geo:
        cached = db["geoip_cache"].find_one({"_id": ip}) or {}
        if cached:
            geo = {"country": cached.get("country_name") or "",
                   "country_code": cached.get("country") if cached.get("country") != "??" else "",
                   "city": cached.get("city") or ""}
    note = db["ip_notes"].find_one({"_id": ip}) or {}
    campaign = None if trust else db["campaigns"].find_one({"members": ip}, _CAMPAIGN_SUMMARY_FIELDS)
    return {
        "ip": ip,
        "trusted": trust,
        "threat": {k: v for k, v in threat.items() if k != "geo"},
        "campaign": _campaign_summary(campaign, (threat.get("campaign") or {}).get("boost", 0))
                    if campaign else None,
        "score_breakdown": _score_breakdown(threat),
        "geo": geo,
        "first_seen": stats.get("first_seen") or threat.get("first_seen")
                      or (events[0].get("timestamp") if events else None),
        "last_seen": stats.get("last_seen") or threat.get("last_seen")
                     or (events[-1].get("timestamp") if events else None),
        "total_events": total_events,
        "events": events,
        "events_truncated": total_events > len(events),
        "sensors": sorted(set(stats.get("sensors") or threat.get("sensors") or [])),
        "protocols": sorted(set(stats.get("protocols") or threat.get("protocols") or [])),
        "alerts": [] if trust else _profile_alerts(db, ip),
        "sessions": sessions,
        "iocs": _extract_iocs(commands, ip, trusted),
        "agent_clues": agent_clues.agent_clues(_merge_events(events, shell_events)),
        "bait": _bait_use(db["logs"].find({"ip": ip, "bait": {"$type": "string"}}, _BAIT_FIELDS)
                          .sort("timestamp", 1).limit(PROFILE_EVENT_LIMIT)),
        "files": _dropped_files(db, ip),
        "note": {"text": note.get("text", ""), "updated_at": note.get("updated_at")},
        **activity,
    }


@app.route("/api/attackers/<ip>", methods=["GET"])
def api_attacker_profile(ip):
    ip = _canonical_ip(ip)
    if not ip:
        return jsonify({"error": "Invalid IP address"}), 400
    try:
        db = get_db()
        profile = _attacker_profile(db, ip, trusted_ips.load(db))
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500
    return jsonify(profile) if profile else (jsonify({"error": "Unknown IP"}), 404)


MAX_CAMPAIGNS = 500
MAX_CAMPAIGN_MEMBERS = 2000
_CAMPAIGN_SUMMARY_FIELDS = {"name": 1, "title": 1, "size": 1, "stage": 1, "first_seen": 1, "last_seen": 1,
                            "protocols": 1, "sensors": 1, "events": 1, "activity": 1, "evidence": 1,
                            "updated_at": 1, "created_at": 1, "cohesion": 1, "attribution": 1,
                            "joined_24h": 1, "pace": 1, "detections.id": 1, "detections.name": 1,
                            "detections.severity": 1, "detections.members": 1}
CAMPAIGN_RECENT = timedelta(hours=24)
CAMPAIGN_DORMANT = timedelta(days=7)


def _iso_dt(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _campaign_status(doc, now=None):
    now = now or datetime.now(timezone.utc)
    created, last = _iso_dt(doc.get("created_at")), _iso_dt(doc.get("last_seen"))
    if created and now - created < CAMPAIGN_RECENT:
        return "new"
    if last and now - last < CAMPAIGN_RECENT:
        return "active"
    if last and now - last > CAMPAIGN_DORMANT:
        return "dormant"
    return "quiet"


def _campaign_title(doc):
    title = doc.get("title")
    if isinstance(title, dict) and isinstance(title.get("kind"), str) and title["kind"]:
        focus = title.get("focus")
        return {"kind": title["kind"], "focus": focus if isinstance(focus, str) else ""}
    kind, _, focus = str(doc.get("name") or "Linked activity").partition(" · ")
    return {"kind": kind.strip() or "Linked activity", "focus": focus.strip()}


def _campaign_summary(doc, boost=None):
    out = {
        "id": doc["_id"],
        "name": doc.get("name") or f"Campaign #{doc['_id']}",
        "title": _campaign_title(doc),
        "size": int(doc.get("size") or 0),
        "stage": doc.get("stage"),
        "events": int(doc.get("events") or 0),
        "first_seen": doc.get("first_seen"),
        "last_seen": doc.get("last_seen"),
        "protocols": doc.get("protocols") or [],
        "sensors": doc.get("sensors") or [],
        "activity": doc.get("activity") or {},
        "evidence": (doc.get("evidence") or [])[:3],
        "updated_at": doc.get("updated_at"),
        "created_at": doc.get("created_at"),
        "status": _campaign_status(doc),
        "confidence": (doc.get("cohesion") or {}).get("level"),
        "attribution": doc.get("attribution"),
        "joined_24h": int(doc.get("joined_24h") or 0),
        "pace": (doc.get("pace") or {}).get("label"),
        "top_detections": [{k: d.get(k) for k in ("id", "name", "severity", "members")}
                           for d in (doc.get("detections") or [])[:3] if isinstance(d, dict)],
        "rules": [d.get("id") for d in (doc.get("detections") or []) if isinstance(d, dict) and d.get("id")],
    }
    if boost is not None:
        out["boost"] = int(boost or 0)
    return out


def _campaign_meta(db):
    meta = db["meta"].find_one({"_id": "campaigns"}) or {}
    return {k: meta.get(k) for k in ("last_run_at", "started_at", "last_error", "lookback_days",
                                       "profiled_ips", "clustered_ips", "campaigns", "duration_s",
                                       "cut_links", "merged")}


def _campaign_moved_to(db, cid):
    meta = db["meta"].find_one({"_id": "campaigns"}, {"moved": 1}) or {}
    moves = {r.get("id"): r.get("into") for r in meta.get("moved") or [] if isinstance(r, dict)}
    target, seen = cid, set()
    while target in moves and target not in seen:
        seen.add(target)
        target = moves[target]
    if target == cid or not db["campaigns"].find_one({"_id": target}, {"_id": 1}):
        return None
    return target


def _campaign_threat_stats(db, ids):
    stats = {cid: {"verdicts": {"malicious": 0, "suspicious": 0, "benign": 0}, "max_score": 0,
                   "countries": {}} for cid in ids}
    if not ids:
        return stats
    rows = db["threats"].aggregate([
        {"$match": {"campaign.id": {"$in": list(ids)}}},
        {"$group": {"_id": {"cid": "$campaign.id", "verdict": "$verdict", "cc": "$geo.country_code",
                            "country": "$geo.country"},
                    "count": {"$sum": 1}, "max_score": {"$max": "$protocol-score"}}},
    ])
    for row in rows:
        key = row.get("_id") or {}
        entry = stats.get(key.get("cid"))
        if entry is None:
            continue
        count = int(row.get("count") or 0)
        verdict = key.get("verdict")
        if verdict in entry["verdicts"]:
            entry["verdicts"][verdict] += count
        entry["max_score"] = max(entry["max_score"], int(row.get("max_score") or 0))
        cc = key.get("cc") if isinstance(key.get("cc"), str) else ""
        if cc:
            country = entry["countries"].setdefault(cc, {"code": cc, "name": key.get("country") or cc, "count": 0})
            country["count"] += count
    for entry in stats.values():
        entry["countries"] = sorted(entry["countries"].values(), key=lambda c: (-c["count"], c["code"]))
    return stats


def _campaign_items(db, docs):
    stats = _campaign_threat_stats(db, [d["_id"] for d in docs])
    items = []
    for doc in docs:
        entry = stats.get(doc["_id"]) or {}
        items.append({**_campaign_summary(doc), "verdicts": entry.get("verdicts", {}),
                      "max_score": entry.get("max_score", 0),
                      "countries": (entry.get("countries") or [])[:8],
                      "country_count": len(entry.get("countries") or [])})
    return items


def _campaign_page(db, args):
    query = {}
    if args.get("sensor_id"):
        query["sensors"] = _sanitize_str(args["sensor_id"], 64)
    from_dt = _range_start(args)
    if from_dt:
        query["last_seen"] = {"$gte": _format_utc_iso(from_dt)}
    limit = _as_int(args.get("limit"), MAX_CAMPAIGNS, 1, MAX_CAMPAIGNS)
    docs = list(db["campaigns"].find(query, _CAMPAIGN_SUMMARY_FIELDS)
                .sort([("last_seen", -1), ("_id", 1)]).limit(limit))
    return {"campaigns": _campaign_items(db, docs), "total": db["campaigns"].count_documents(query),
            "meta": _campaign_meta(db)}


@app.route("/api/campaigns", methods=["GET"])
def api_campaigns():
    try:
        return jsonify(_campaign_page(get_db(), request.args))
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


def _find_campaign(db, cid):
    return db["campaigns"].find_one({"_id": cid}) if cid < 1 << 63 else None


def _unknown_campaign(db, cid):
    return jsonify({"error": "Unknown campaign", "merged_into": _campaign_moved_to(db, cid)}), 404


def _campaign_detail(db, doc):
    cid = doc["_id"]
    members = [ip for ip in (doc.get("members") or []) if isinstance(ip, str)]
    threats = {t["ip"]: t for t in db["threats"].find(
        {"ip": {"$in": members}},
        {"_id": 0, "ip": 1, "protocol-score": 1, "base-score": 1, "verdict": 1, "geo.country": 1,
         "geo.country_code": 1, "geo.isp": 1, "geo.asn": 1, "geo.as_name": 1, "first_seen": 1, "last_seen": 1,
         "protocols": 1, "sensors": 1, "alert_count": 1, "campaign.boost": 1})}
    joined = {r["ip"]: r.get("at") for r in doc.get("joined") or []
              if isinstance(r, dict) and isinstance(r.get("ip"), str)}
    rows = []
    for ip in members:
        t = threats.get(ip) or {}
        geo = t.get("geo") or {}
        rows.append({
            "ip": ip,
            "score": int(t.get("protocol-score") or 0),
            "base_score": int(t.get("base-score", t.get("protocol-score")) or 0),
            "boost": int((t.get("campaign") or {}).get("boost") or 0),
            "verdict": t.get("verdict") or "benign",
            "country": geo.get("country") or "",
            "country_code": geo.get("country_code") or "",
            "isp": geo.get("isp") or "",
            "asn": geo.get("asn"),
            "as_name": geo.get("as_name") or "",
            "first_seen": t.get("first_seen"),
            "last_seen": t.get("last_seen"),
            "protocols": t.get("protocols") or [],
            "sensors": t.get("sensors") or [],
            "alert_count": int(t.get("alert_count") or 0),
            "tracked": bool(t),
            "joined_at": joined.get(ip),
        })
    rows.sort(key=lambda r: (-r["score"], r["ip"]))

    timeline = []
    if members and doc.get("first_seen"):
        for row in db["logs"].aggregate([
            {"$match": {"ip": {"$in": members[:MAX_CAMPAIGN_MEMBERS * 5]},
                        "timestamp": {"$gte": doc["first_seen"]}}},
            {"$group": {"_id": {"day": {"$substrBytes": ["$timestamp", 0, 10]}, "protocol": "$protocol"},
                        "count": {"$sum": 1}, "ips": {"$addToSet": "$ip"}}},
            {"$project": {"count": 1, "ips": {"$size": "$ips"}}},
        ], allowDiskUse=True):
            key = row.get("_id") or {}
            timeline.append({"day": key.get("day"), "protocol": key.get("protocol") or "unknown",
                             "count": int(row.get("count") or 0), "ips": int(row.get("ips") or 0)})
        timeline.sort(key=lambda r: (r["day"] or "", r["protocol"]))

    stats = _campaign_threat_stats(db, [cid]).get(cid) or {}
    payload = {k: v for k, v in doc.items() if k not in ("_id", "members", "joined", "scores_key")}
    payload.update({
        "id": cid,
        "status": _campaign_status(doc),
        "name": doc.get("name") or f"Campaign #{cid}",
        "title": _campaign_title(doc),
        "members": rows[:MAX_CAMPAIGN_MEMBERS],
        "members_truncated": len(rows) > MAX_CAMPAIGN_MEMBERS,
        "verdicts": stats.get("verdicts", {}),
        "max_score": stats.get("max_score", 0),
        "countries": stats.get("countries", []),
        "timeline": timeline,
        "meta": _campaign_meta(db),
    })
    return payload


@app.route("/api/campaigns/<int:cid>", methods=["GET"])
def api_campaign(cid):
    try:
        db = get_db()
        doc = _find_campaign(db, cid)
        return jsonify(_campaign_detail(db, doc)) if doc else _unknown_campaign(db, cid)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


MAX_NOTE_LEN = 4000


@app.route("/api/notes", methods=["GET"])
def api_notes():
    try:
        rows = get_db()["ip_notes"].find({}, {"text": 1, "updated_at": 1}).limit(5000)
        return jsonify({r["_id"]: {"text": r.get("text", ""), "updated_at": r.get("updated_at")} for r in rows})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@app.route("/api/attackers/<ip>/note", methods=["POST"])
def api_attacker_note(ip):
    ip = _canonical_ip(ip)
    if not ip:
        return jsonify({"error": "Invalid IP address"}), 400
    data = request.get_json(silent=True)
    raw = data.get("text") if isinstance(data, dict) else None
    if not isinstance(raw, str):
        return jsonify({"error": "Expected {text}"}), 400
    text = _sanitize_text(raw, MAX_NOTE_LEN).strip()
    try:
        notes = get_db()["ip_notes"]
        if not text:
            notes.delete_one({"_id": ip})
            return jsonify({"text": "", "updated_at": None})
        now = _utc_now_iso()
        notes.update_one({"_id": ip}, {"$set": {"text": text, "updated_at": now}}, upsert=True)
        return jsonify({"text": text, "updated_at": now})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@app.route("/api/inspektor/report", methods=["GET"])
def api_inspektor_report():
    try:
        db = get_db()
        doc = db["inspektor_report"].find_one({"_id": "latest"}, {"_id": 0})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500
    if not doc:
        return jsonify({
            "markdown": "",
            "generated_at": None,
            "threats_analyzed": 0,
            "counts": {},
        })
    return jsonify(doc)

INSPEKTOR_DNS_TIMEOUT = 1.0
INSPEKTOR_HEALTH_TIMEOUT = 2.0
INSPEKTOR_STATUS_TTL_UP = 10.0
INSPEKTOR_STATUS_TTL_DOWN = 30.0
_INSPEKTOR_DOWN = {"enabled": False, "ready": False, "configured": False, "model": None, "model_issue": None}
INSPEKTOR_MODEL_ISSUES = {"retired", "access", "region", "key", "setting"}
INSPEKTOR_DNS_SLOTS = 4
_inspektor_dns_slots = threading.BoundedSemaphore(INSPEKTOR_DNS_SLOTS)
_inspektor_probe_lock = threading.Lock()
_inspektor_status_cache = {"value": None, "expires": 0.0}


def _resolve_bounded(host, port):
    if not _inspektor_dns_slots.acquire(blocking=False):
        return None
    result = {}
    done = threading.Event()

    def lookup():
        try:
            result["infos"] = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        except Exception:
            pass
        finally:
            done.set()
            _inspektor_dns_slots.release()

    threading.Thread(target=lookup, daemon=True, name="inspektor-dns").start()
    return result.get("infos") if done.wait(INSPEKTOR_DNS_TIMEOUT) else None


def _inspektor_endpoint():
    parsed = urllib.parse.urlsplit(INSPEKTOR_URL)
    host = parsed.hostname
    if not host:
        return None
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None
    infos = _resolve_bounded(host, port)
    addrs = list(dict.fromkeys(info[4][0] for info in infos or []))
    return (addrs, port) if addrs else None


def _probe_inspektor():
    endpoint = _inspektor_endpoint()
    if endpoint is None:
        return dict(_INSPEKTOR_DOWN)
    addrs, port = endpoint
    body = None
    for addr in addrs[:4]:
        host = f"[{addr}]" if ":" in addr else addr
        req = urllib.request.Request(f"http://{host}:{port}/health", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=INSPEKTOR_HEALTH_TIMEOUT) as resp:
                body = json.loads(resp.read(65536).decode("utf-8"))
            break
        except Exception:
            continue
    if not isinstance(body, dict):
        return dict(_INSPEKTOR_DOWN)
    issue = body.get("model_issue")
    return {
        "enabled": True,
        "ready": body.get("status") == "ok",
        "configured": bool(body.get("configured")),
        "model": _sanitize_str(body.get("model") or "", 256) or None,
        "model_issue": issue if isinstance(issue, str) and issue in INSPEKTOR_MODEL_ISSUES else None,
    }


def _store_inspektor_status(value):
    up = value["enabled"] and value["ready"] and value["configured"]
    ttl = INSPEKTOR_STATUS_TTL_UP if up else INSPEKTOR_STATUS_TTL_DOWN
    _inspektor_status_cache.update(value=value, expires=time.monotonic() + ttl)


def _refresh_inspektor_status():
    if not _inspektor_probe_lock.acquire(blocking=False):
        return
    try:
        _store_inspektor_status(_probe_inspektor())
    finally:
        _inspektor_probe_lock.release()


def _inspektor_status(refresh=False):
    cached = _inspektor_status_cache["value"]
    if cached is not None and not refresh:
        if time.monotonic() >= _inspektor_status_cache["expires"]:
            threading.Thread(target=_refresh_inspektor_status, daemon=True).start()
            return dict(cached, stale=True)
        return dict(cached)
    if not _inspektor_probe_lock.acquire(timeout=INSPEKTOR_DNS_TIMEOUT + INSPEKTOR_HEALTH_TIMEOUT + 0.5):
        cached = _inspektor_status_cache["value"]
        return dict(cached if cached is not None else _INSPEKTOR_DOWN, stale=True)
    try:
        cached = _inspektor_status_cache["value"]
        if cached is not None and not refresh:
            return dict(cached)
        value = _probe_inspektor()
        _store_inspektor_status(value)
        return dict(value)
    finally:
        _inspektor_probe_lock.release()


def _forget_inspektor_status():
    _inspektor_status_cache.update(value=None, expires=0.0)


threading.Thread(target=_refresh_inspektor_status, daemon=True).start()


def _proxy_inspektor(path, payload, timeout):
    if _inspektor_endpoint() is None:
        _store_inspektor_status(dict(_INSPEKTOR_DOWN))
        return jsonify({"error": "Inspektor is not enabled or unreachable"}), 503
    url = f"{INSPEKTOR_URL.rstrip('/')}{path}"
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            if (_inspektor_status_cache["value"] or {}).get("model_issue"):
                _forget_inspektor_status()
            return jsonify(json.loads(body)), resp.status
    except urllib.error.HTTPError as e:
        _forget_inspektor_status()
        try:
            return jsonify(json.loads(e.read().decode("utf-8"))), e.code
        except Exception:
            return jsonify({"error": f"Inspektor error {e.code}"}), e.code
    except urllib.error.URLError:
        _forget_inspektor_status()
        return jsonify({"error": "Inspektor is not enabled or unreachable"}), 503
    except Exception:
        return jsonify({"error": "Inspektor request failed"}), 502

@app.route("/api/inspektor/status", methods=["GET"])
def api_inspektor_status():
    refresh = request.args.get("refresh") in ("1", "true")
    return jsonify(_inspektor_status(refresh=refresh))

@app.route("/api/skills", methods=["GET"])
def api_skills():
    skills_dir = INSPEKTOR_DIR / "skills"
    if not skills_dir.is_dir():
        return jsonify({"error": "The Inspektor skills directory is not available"}), 503
    try:
        descriptions = skill_catalog.tool_descriptions_from_source(INSPEKTOR_DIR / "tools.py")
    except (OSError, SyntaxError, ValueError):
        descriptions = {}
    return jsonify({"skills": skill_catalog.list_skills(skills_dir, descriptions)})

@app.route("/api/inspektor/generate", methods=["POST"])
def api_inspektor_generate():
    return _proxy_inspektor("/report", {}, timeout=180)

@app.route("/api/inspektor/chat", methods=["POST"])
def api_inspektor_chat():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    message = _sanitize_text(payload.get("message", ""), 4000)
    if not message.strip():
        return jsonify({"error": "message is required"}), 400
    history = payload.get("history")
    if not isinstance(history, list):
        history = []
    # Keep only the last 20 turns and sanitize each entry
    safe_history = []
    for turn in history[-20:]:
        if not isinstance(turn, dict):
            continue
        role = _sanitize_str(turn.get("role", ""), 16)
        content = _sanitize_text(turn.get("content", ""), 8000)
        if role and content:
            safe_history.append({"role": role, "content": content})
    return _proxy_inspektor("/chat", {"message": message, "history": safe_history}, timeout=180)

@app.route("/api/threats", methods=["GET"])
def api_threats():
    try:
        db = get_db()
        query = _threat_scope(request.args)
        verdict = request.args.get("verdict")
        if verdict in ("malicious", "suspicious", "benign"):
            query["verdict"] = verdict
        if request.args.get("campaign"):
            query["campaign.id"] = _as_int(request.args["campaign"], 0, 0, (1 << 63) - 1)
        try:
            limit, skip = _page_args(request.args, MAX_RESULTS_THREATS, MAX_RESULTS_THREATS)
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid pagination parameters"}), 400
        data = list(db["threats"].find(query, {"_id": 0})
                    .sort([("protocol-score", -1), ("ip", 1)]).skip(skip).limit(limit))
        return jsonify(data)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    client_cn = request.headers.get("X-SSL-Client-CN", "")
    if not client_cn:
        return jsonify({"error": "Missing client certificate CN"}), 401

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    sensor_id = data.get("sensor_id", "")
    batch = data.get("batch", [])

    if sensor_id != client_cn:
        return jsonify({"error": "sensor_id does not match certificate CN"}), 403

    try:
        db = get_db()
        if not db["sensors"].find_one({"sensor_id": sensor_id}, {"_id": 1}):
            return jsonify({"error": "Sensor not registered"}), 403
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

    if not isinstance(batch, list):
        return jsonify({"error": "batch must be an array"}), 400

    if len(batch) > MAX_BATCH_SIZE:
        return jsonify({"error": f"Batch too large (max {MAX_BATCH_SIZE})"}), 413

    try:
        db = get_db()
        col = db["logs"]
        bulk_ops = []
        docs = []
        seen = set()
        duplicates = 0
        arrival = datetime.now(timezone.utc)
        ingested_at = _format_utc_iso(arrival)

        for entry in batch:
            if not isinstance(entry, dict):
                continue

            if not REQUIRED_LOG_FIELDS.issubset(entry.keys()):
                continue

            sanitized = _sanitize_log_entry(entry)
            if sanitized is None:
                continue

            if not _normalize_log_timestamp(sanitized):
                continue

            sanitized["sensor_id"] = _sanitize_str(sensor_id, 64)
            # Arrival time, distinct from the event timestamp: the rule engine
            # uses it to evaluate logs that reach the manager after a backlog
            sanitized["ingested_at"] = ingested_at

            uid = hashlib.sha256(
                f"{sanitized['sensor_id']}|{_compute_uid(sanitized)}".encode("utf-8")
            ).hexdigest()
            sanitized.pop("occurrence", None)
            if uid in seen:
                duplicates += 1
                continue
            seen.add(uid)

            _limit_to_arrival(sanitized, arrival)
            sanitized["_id"] = uid
            docs.append(sanitized)
            bulk_ops.append(UpdateOne(
                {"_id": uid},
                {"$setOnInsert": sanitized},
                upsert=True
            ))

        ingested = 0
        if bulk_ops:
            result = col.bulk_write(bulk_ops, ordered=False)
            ingested = result.upserted_count
            duplicates += (len(bulk_ops) - ingested)
            inserted = [docs[i] for i in sorted(result.upserted_ids or {})]
            _update_ip_stats(db, inserted)

        db["sensors"].update_one(
            {"sensor_id": sensor_id},
            {"$set": {"last_push": _utc_now_iso()}},
        )

        return jsonify({"status": "ok", "ingested": ingested, "duplicates": duplicates})

    except PyMongoError:
        return jsonify({"error": "Ingestion failed"}), 503

def _geo_text(value, max_len=128):
    return _sanitize_str(value, max_len) if isinstance(value, str) else ""


def _is_public(addr):
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_reserved or addr.is_unspecified)


# A failed lookup is only remembered for a day
def _geo_is_stale(doc):
    return (doc.get("country") or "??") == "??" and (doc.get("cached_at") or "") < _format_utc_iso(
        datetime.now(timezone.utc) - timedelta(days=1))


@app.route("/api/geoip", methods=["POST"])
def api_geoip():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("ips"), list):
        return jsonify({"error": "Expected {ips: [...]}"}), 400

    raw_ips = data["ips"][:100]
    ips = []
    for ip in raw_ips:
        if not isinstance(ip, str):
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if _is_public(addr):
            ips.append(str(addr))

    ips = list(set(ips))
    result = {}

    try:
        db = get_db()
        cache = db["geoip_cache"]

        cached = list(cache.find({"_id": {"$in": ips}}))
        for doc in cached:
            if not _geo_is_stale(doc):
                result[doc["_id"]] = doc.get("country", "??")

        uncached = [ip for ip in ips if ip not in result]

        for i in range(0, len(uncached), 100):
            batch = uncached[i:i + 100]
            try:
                payload = json.dumps(
                    [{"query": ip, "fields": "query,countryCode"} for ip in batch]
                ).encode()
                req = urllib.request.Request(
                    "http://ip-api.com/batch",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3) as resp:
                    api_result = json.loads(resp.read(1 << 20))
                    ops = []
                    for entry in api_result:
                        ip_addr = entry.get("query", "")
                        if ip_addr not in batch:
                            continue
                        cc = _geo_text(entry.get("countryCode"), 3) or "??"
                        result[ip_addr] = cc
                        ops.append(UpdateOne(
                            {"_id": ip_addr},
                            {"$set": {"country": cc, "cached_at": _utc_now_iso()}},
                            upsert=True,
                        ))
                    if ops:
                        cache.bulk_write(ops, ordered=False)
            except Exception:
                for ip in batch:
                    result.setdefault(ip, "??")

    except PyMongoError:
        pass

    return jsonify(result)

@app.route("/api/geoip/<ip>", methods=["GET"])
def api_geoip_details(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return jsonify({"error": "Invalid IP address"}), 400

    if not _is_public(addr):
        return jsonify({"public": False}), 200

    ip_str = str(addr)

    try:
        db = get_db()
        cache = db["geoip_cache"]
        doc = cache.find_one({"_id": ip_str}) or {}

        known = (doc.get("country") or "??") != "??"
        needs_refresh = not doc.get("country_name") if known else _geo_is_stale(doc)

        if needs_refresh:
            try:
                payload = json.dumps(
                    [{"query": ip_str, "fields": "query,countryCode,country,regionName,city"}]
                ).encode()
                req = urllib.request.Request(
                    "http://ip-api.com/batch",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3) as resp:
                    api_result = json.loads(resp.read(1 << 20))
                    if api_result and isinstance(api_result, list):
                        entry = api_result[0]
                        doc = {
                            "country": _geo_text(entry.get("countryCode"), 3) or "??",
                            "country_name": _geo_text(entry.get("country")),
                            "region_name": _geo_text(entry.get("regionName")),
                            "city": _geo_text(entry.get("city")),
                            "cached_at": _utc_now_iso(),
                        }
                        cache.update_one({"_id": ip_str}, {"$set": doc}, upsert=True)
            except Exception:
                pass

        return jsonify({
            "public": True,
            "ip": ip_str,
            "country": doc.get("country", "??"),
            "country_name": doc.get("country_name", ""),
            "region": doc.get("region_name", ""),
            "city": doc.get("city", ""),
        })

    except PyMongoError:
        return jsonify({"error": "Database error"}), 500

@app.route("/api/enroll", methods=["POST"])
def api_enroll():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    token = data.get("token", "")

    if not isinstance(token, str) or not token:
        return jsonify({"error": "Missing token"}), 400
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", token):
        return jsonify({"error": "Invalid or expired token"}), 403

    try:
        db = get_db()
        col = db["enrollment_tokens"]

        valid = {"token": token, "expires_at": {"$gt": _utc_now_iso()}}
        doc = col.find_one(valid)
        if not doc:
            return jsonify({"error": "Invalid or expired token"}), 403

        sensor_id = doc.get("sensor_id", "")
        if not isinstance(sensor_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", sensor_id):
            return jsonify({"error": "Invalid sensor id"}), 500
        if sensor_id.lower() in RESERVED_SENSOR_IDS:
            return jsonify({"error": "Invalid sensor id"}), 403

        cert_dir = doc.get("cert_dir", "")
        pki_base = os.path.abspath(os.getenv("MELISSAE_CERTS_DIR", "/certs"))
        cert_dir = os.path.abspath(cert_dir)
        if not cert_dir.startswith(pki_base + os.sep) and cert_dir != pki_base:
            return jsonify({"error": "Invalid certificate path"}), 403
        if not cert_dir or not os.path.isdir(cert_dir):
            return jsonify({"error": "Certificate bundle not found — re-run enroll on manager"}), 500

        cert_files = {
            "sensor_crt": os.path.join(cert_dir, f"{sensor_id}.crt"),
            "sensor_key": os.path.join(cert_dir, f"{sensor_id}.key"),
            "ca_crt": os.path.join(cert_dir, "ca.crt"),
        }
        bundle = {}
        for key, fpath in cert_files.items():
            if not os.path.isfile(fpath):
                return jsonify({"error": f"Missing {os.path.basename(fpath)}"}), 500
            with open(fpath, 'rb') as f:
                bundle[key] = base64.b64encode(f.read()).decode()

        if not col.find_one_and_delete(valid):
            return jsonify({"error": "Invalid or expired token"}), 403

        db["sensors"].update_one(
            {"sensor_id": sensor_id},
            {"$set": {
                "sensor_id": sensor_id,
                "registered_at": _utc_now_iso(),
                "status": "enrolled",
            }},
            upsert=True
        )

        response = {"status": "ok", "sensor_id": sensor_id, "sensor_crt": bundle["sensor_crt"],
                    "sensor_key": bundle["sensor_key"], "ca_crt": bundle["ca_crt"]}
        manager_cn = doc.get("manager_cn")
        if isinstance(manager_cn, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", manager_cn):
            response["manager_cn"] = manager_cn
        return jsonify(response)

    except PyMongoError:
        return jsonify({"error": "Enrollment failed"}), 500
    except OSError:
        return jsonify({"error": "The API cannot read the certificates: run 'restart' then 'enroll' on the manager"}), 500

@app.route("/api/sensors", methods=["GET"])
def api_sensors():
    try:
        db = get_db()
        data = list(db["sensors"].find({}, {"_id": 0}))
        return jsonify(data)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


MAX_RESULTS_ALERTS = 5000
_ALERT_ID_RE = re.compile(r"[a-f0-9]{32,128}")
VALID_ALERT_STATUSES = {"new", "acknowledged", "resolved"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
RULES_DIR = os.getenv("MELISSAE_RULES_DIR", "/rules")


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    try:
        db = get_db()
        try:
            query = _build_alert_query(request.args)
        except ValueError:
            return jsonify({"error": "Invalid query parameters"}), 400

        try:
            limit, skip = _page_args(request.args, 500, MAX_RESULTS_ALERTS)
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid pagination parameters"}), 400

        cursor = db["alerts"].find(query).sort("created_at", -1).skip(skip).limit(limit)
        return jsonify(list(cursor))
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@app.route("/api/alerts/count", methods=["GET"])
def api_alerts_count():
    try:
        db = get_db()
        try:
            query = _build_alert_query(request.args)
        except ValueError:
            return jsonify({"error": "Invalid alert filter parameters"}), 400

        out = {
            "new": 0,
            "acknowledged": 0,
            "resolved": 0,
            "total": 0,
            "groups": 0,
            "new_attackers": 0,
            "severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
        }

        status_pipeline = [{"$match": query}, {"$group": {"_id": "$status", "n": {"$sum": 1}}}]
        for row in db["alerts"].aggregate(status_pipeline):
            status = row.get("_id") or "new"
            if status in out:
                out[status] = int(row.get("n", 0))
            out["total"] += int(row.get("n", 0))

        severity_pipeline = [{"$match": query}, {"$group": {"_id": "$severity", "n": {"$sum": 1}}}]
        for row in db["alerts"].aggregate(severity_pipeline):
            severity = row.get("_id") or "medium"
            if severity in out["severity"]:
                out["severity"][severity] = int(row.get("n", 0))

        groups_pipeline = [
            {"$match": query},
            {"$group": {"_id": {"rule_id": "$rule_id", "ip": "$ip"}}},
            {"$count": "n"},
        ]
        rows = list(db["alerts"].aggregate(groups_pipeline))
        if rows:
            out["groups"] = int(rows[0].get("n", 0))

        rows = list(db["alerts"].aggregate([
            {"$match": {**query, "status": "new"}},
            {"$group": {"_id": "$ip"}},
            {"$count": "n"},
        ]))
        if rows:
            out["new_attackers"] = int(rows[0].get("n", 0))

        return jsonify(out)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


_SEVERITIES = ["low", "medium", "high", "critical"]


@app.route("/api/alerts/attackers", methods=["GET"])
def api_alert_attackers():
    """One row per attacker, the most severe alerts first."""
    try:
        db = get_db()
        try:
            query = _build_alert_query(request.args)
            limit = max(1, min(int(request.args.get("limit", 50)), MAX_RESULTS_ALERTS))
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid query parameters"}), 400

        facet = next(iter(db["alerts"].aggregate([
            {"$match": query},
            {"$group": {
                "_id": {"ip": "$ip", "rule_id": "$rule_id"},
                "rule_name": {"$first": "$rule_name"},
                "level": {"$max": {"$indexOfArray": [_SEVERITIES, "$severity"]}},
                "count": {"$sum": 1},
                "last_seen": {"$max": "$created_at"},
            }},
            # The first rule of each attacker is its most severe one
            {"$sort": {"level": -1, "last_seen": -1, "_id": 1}},
            {"$group": {
                "_id": "$_id.ip",
                "rule_id": {"$first": "$_id.rule_id"},
                "rule_name": {"$first": "$rule_name"},
                "level": {"$first": "$level"},
                "rules": {"$sum": 1},
                "count": {"$sum": "$count"},
                "last_seen": {"$max": "$last_seen"},
            }},
            {"$sort": {"level": -1, "last_seen": -1, "_id": 1}},
            {"$facet": {
                "total": [{"$count": "n"}],
                "rows": [{"$limit": limit}],
            }},
        ], allowDiskUse=True)), {})
        rows = facet.get("rows") or []
        threats = {t["ip"]: t for t in db["threats"].find(
            {"ip": {"$in": [r["_id"] for r in rows]}}, {"_id": 0, "ip": 1, "verdict": 1, "protocol-score": 1})}
        attackers = []
        for r in rows:
            threat = threats.get(r["_id"], {})
            attackers.append({
                "ip": r["_id"],
                "severity": _SEVERITIES[r["level"]] if r["level"] >= 0 else None,
                "rule_id": r.get("rule_id"),
                "rule_name": r.get("rule_name") or r.get("rule_id"),
                "rules": r["rules"],
                "count": r["count"],
                "last_seen": r.get("last_seen"),
                "score": threat.get("protocol-score"),
                "verdict": threat.get("verdict"),
            })
        total = (facet.get("total") or [{}])[0].get("n", 0)
        return jsonify({"total": total, "attackers": attackers})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@app.route("/api/alerts/<alert_id>/status", methods=["POST", "PATCH"])
def api_alerts_set_status(alert_id):
    if not _ALERT_ID_RE.fullmatch(alert_id):
        return jsonify({"error": "Invalid alert id"}), 400

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    new_status = str(data.get("status", "")).lower().strip()
    if new_status not in VALID_ALERT_STATUSES:
        return jsonify({"error": "Invalid status"}), 400

    try:
        db = get_db()
        result = db["alerts"].update_one(
            {"_id": alert_id},
            {"$set": {
                "status": new_status,
                "updated_at": _utc_now_iso(),
            }},
        )
        if result.matched_count == 0:
            return jsonify({"error": "Alert not found"}), 404
        return jsonify({"status": "ok", "alert_id": alert_id, "new_status": new_status})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@app.route("/api/alerts/bulk-status", methods=["POST"])
def api_alerts_bulk_status():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    ids = data.get("ids") or []
    new_status = str(data.get("status", "")).lower().strip()
    if not isinstance(ids, list) or not ids:
        return jsonify({"error": "Missing ids"}), 400
    if new_status not in VALID_ALERT_STATUSES:
        return jsonify({"error": "Invalid status"}), 400

    safe_ids = [i for i in ids if isinstance(i, str) and _ALERT_ID_RE.fullmatch(i)]
    if not safe_ids:
        return jsonify({"error": "No valid ids"}), 400
    if len(safe_ids) > 1000:
        return jsonify({"error": "Too many ids (max 1000)"}), 413

    try:
        db = get_db()
        result = db["alerts"].update_many(
            {"_id": {"$in": safe_ids}},
            {"$set": {
                "status": new_status,
                "updated_at": _utc_now_iso(),
            }},
        )
        return jsonify({"status": "ok", "updated": result.modified_count})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


def _as_int(value, default, lo, hi):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


@app.route("/api/rules", methods=["GET"])
def api_rules():
    try:
        rules = rule_engine.read_rules(RULES_DIR)
    except OSError:
        return jsonify({"error": "Rules directory unavailable"}), 500

    try:
        db = get_db()
        runs = {doc["_id"]: doc for doc in db["rule_runs"].find({})}
        for r in rules:
            run = runs.get(r["id"])
            if run:
                r["last_run_at"] = run.get("last_run_at")
                r["last_triggered_at"] = run.get("last_triggered_at")
                r["last_alerts_emitted"] = run.get("last_alerts_emitted", 0)
                r["last_groups_triggered"] = run.get("last_groups_triggered", 0)
    except PyMongoError:
        pass

    return jsonify(rules)


V1_RANGES = ("today", *_RANGE_DELTAS)
V1_VERDICTS = ("malicious", "suspicious", "benign")
_V1_THREAT_LISTS = ("reasons", "rules", "tags", "mitre", "protocols", "sensors")
_V1_ACTIVITY_FIELDS = ("total_events", "credentials", "http", "ftp_files", "modbus_writes", "mqtt", "iocs",
                       "agent_clues", "bait", "files")
_V1_ALERT_FIELDS = ("rule_id", "rule_name", "severity", "score", "count", "first_seen", "last_seen")
_V1_SESSION_FIELDS = ("protocol", "start", "end", "visits", "users", "sensors", "cves", "failed_logins",
                      "successful_logins")


def _v1_args(*allowed):
    args = request.args
    unknown = sorted(set(args) - set(allowed))
    if unknown:
        raise QueryError(f"Unknown parameter '{unknown[0][:40]}'. "
                         + (f"Use: {', '.join(allowed)}" if allowed else "This endpoint takes none"))
    for name, values in (("range", V1_RANGES), ("verdict", V1_VERDICTS)):
        if name in args and args[name] not in values:
            raise QueryError(f"Invalid {name}. Use: {', '.join(values)}")
    for name, top in (("limit", None), ("min_score", 100)):
        if name in args and (not re.fullmatch(r"[0-9]{1,9}", args[name]) or (top and int(args[name]) > top)):
            raise QueryError(f"Invalid {name}: use a whole number" + (f" between 0 and {top}" if top else ""))
    if "range" in args and "updated_since" in args:
        raise QueryError("Use either range or updated_since, not both")
    return args


def _v1_since(args, state):
    raw = args.get("updated_since")
    if raw is None:
        return None
    text = re.sub(r"(T[0-9:.]+) ([0-9:]{4,5})$", r"\1+\2", raw[:64])
    try:
        since = _format_utc_iso(datetime.fromisoformat(text))
    except (ValueError, OverflowError):
        raise QueryError("Invalid updated_since: use an ISO 8601 date such as 2030-12-31T08:00:00Z") from None
    known_from, _, last = state
    if since > max(_utc_now_iso(), last or ""):
        raise QueryError("Invalid updated_since: this date is in the future")
    if known_from is None or since < known_from:
        raise SyncExpired
    return since


class SyncExpired(Exception):
    pass


@app.errorhandler(SyncExpired)
def _sync_expired(_):
    return jsonify({"error": "Changes are not known that far back: read everything again without updated_since"}), 410


def _v1_filters_key(args):
    filters = sorted((k, v) for k, v in args.items() if k not in ("limit", "cursor"))
    return hashlib.sha256(json.dumps([request.path, filters]).encode()).hexdigest()[:16]


def _v1_cursor(args, key_type):
    raw = args.get("cursor")
    if raw is None:
        return None, None
    try:
        after, synced, filters = json.loads(base64.b64decode(raw[:512], altchars=b"-_", validate=True))
        if type(after) is not key_type or not (synced is None or re.fullmatch(r"[0-9T:.Z-]{27}", synced)):
            raise ValueError
        if key_type is int and not 0 <= after < 1 << 63:
            raise ValueError
        str(after).encode()
    except (ValueError, TypeError, RecursionError):
        raise QueryError("Invalid cursor: use the next_cursor of the previous page") from None
    if filters != _v1_filters_key(args):
        raise QueryError("This cursor belongs to another request: keep the same parameters on every page")
    return after, synced


def _v1_page(db, name, key, key_type, scope, args, max_limit, fields=None):
    limit = max(1, min(int(args.get("limit", max_limit)), max_limit))
    after, synced = _v1_cursor(args, key_type)
    state = changes.window(db)
    since = _v1_since(args, state)
    if after is None:
        synced = state[1]
    changed = {"updated_at": {"$gt": since}} if since else {}
    beyond = {} if after is None else {"$gt": after}
    page_query = {"$and": [{} if since else scope, changed, {key: beyond} if beyond else {}]}
    rows = {doc[key]: doc for doc in db[name].find(page_query, fields).sort(key, 1).limit(limit + 1)}
    removed = {}
    if since:
        removed = {doc["_id"]: doc for doc in db[changes.REMOVED[name]].find(
            {"at": {"$gt": since}, **({"_id": beyond} if beyond else {})}).sort("_id", 1).limit(limit + 1)}
    found = sorted({*rows, *removed})
    page = found[:limit]
    kept = set(page)
    if since:
        kept = {doc[key] for doc in db[name].find({"$and": [scope, {key: {"$in": [k for k in page if k in rows]}}]},
                                                  {key: 1})}
    gone = [{"key": k, "removed_at": rows[k]["updated_at"] if k in rows else removed[k]["at"],
             "merged_into": None if k in rows else removed[k].get("merged_into")} for k in page if k not in kept]
    more = len(found) > limit
    cursor = json.dumps([page[-1], synced, _v1_filters_key(args)]).encode() if more else b""
    return [rows[k] for k in page if k in kept], gone, {
        "total": db[name].count_documents({"$and": [scope, changed]}),
        "next_cursor": base64.urlsafe_b64encode(cursor).decode() or None,
        "next_updated_since": None if more else synced,
    }


def _names_trusted(text, trusted):
    return any(trusted.match(host) for token in re.split(r"[^0-9A-Fa-f:.]+", text)
               for host in {token, token.strip(":."), token.split(":")[0]} if len(host) > 1)


def _without_trusted(value, trusted):
    if not trusted.entries:
        return value
    if isinstance(value, str):
        return None if _names_trusted(value, trusted) else value
    if isinstance(value, list):
        kept = [(item, _without_trusted(item, trusted)) for item in value]
        return [clean for item, clean in kept if clean is not None or item is None]
    if isinstance(value, dict):
        cleaned = {key: _without_trusted(item, trusted) for key, item in value.items()}
        if any(isinstance(item, str) and cleaned[key] is None for key, item in value.items()):
            return None
        return cleaned
    return value


def _without_passwords(value):
    if isinstance(value, dict):
        return {key: _without_passwords(item) for key, item in value.items() if key != "password"}
    if isinstance(value, list):
        return [_without_passwords(item) for item in value]
    return value


def _v1_threat(doc, trusted):
    campaign = doc.get("campaign")
    if campaign:
        campaign = _without_trusted({key: campaign.get(key) for key in ("id", "name", "boost")}, trusted)
    return {
        "ip": doc.get("ip"),
        "score": doc.get("protocol-score"),
        "base_score": doc.get("base-score"),
        "verdict": doc.get("verdict"),
        "alert_count": doc.get("alert_count") or 0,
        "first_seen": doc.get("first_seen"),
        "last_seen": doc.get("last_seen"),
        "created_at": doc.get("created_at"),
        "updated_at": doc.get("updated_at"),
        "geo": {"asn": None, "as_name": "", **doc["geo"]} if doc.get("geo") else None,
        **{key: doc.get(key) or [] for key in _V1_THREAT_LISTS},
        "campaign": campaign or None,
    }


@v1.route("/threats", methods=["GET"])
def v1_threats():
    args = _v1_args("updated_since", "range", "sensor_id", "verdict", "min_score", "limit", "cursor")
    try:
        db = get_db()
        query = _threat_scope(args)
        if "verdict" in args:
            query["verdict"] = args["verdict"]
        if "min_score" in args:
            query["protocol-score"] = {"$gte": int(args["min_score"])}
        trusted = trusted_ips.load(db)
        if trusted.entries:
            query["ip"] = {"$nin": [ip for ip in db["threats"].distinct("ip") if trusted.match(ip)]}
        docs, removed, page = _v1_page(db, "threats", "ip", str, query, args, MAX_RESULTS_THREATS)
        return jsonify({"threats": [_v1_threat(doc, trusted) for doc in docs],
                        "removed": [{"ip": r["key"], "removed_at": r["removed_at"]} for r in removed], **page})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@v1.route("/attackers/<ip>", methods=["GET"])
def v1_attacker(ip):
    _v1_args()
    ip = _canonical_ip(ip)
    if not ip:
        return jsonify({"error": "Invalid IP address"}), 400
    try:
        db = get_db()
        trusted = trusted_ips.load(db)
        last_seen = (db["ip_stats"].find_one({"_id": ip}, {"last_seen": 1}) or {}).get("last_seen")
        profile = None if trusted.ignores(ip, last_seen) else _attacker_profile(db, ip, trusted)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500
    if not profile:
        return jsonify({"error": "Unknown IP"}), 404
    campaign = profile["campaign"]
    return jsonify(_without_trusted({
        **_v1_threat({**profile["threat"], **{key: profile[key] for key in
                                              ("ip", "geo", "first_seen", "last_seen", "protocols", "sensors")}},
                     trusted),
        "campaign": {key: campaign[key] for key in ("id", "name", "size", "boost")} if campaign else None,
        **{key: profile[key] for key in _V1_ACTIVITY_FIELDS},
        "alerts": [{key: alert[key] for key in _V1_ALERT_FIELDS} for alert in profile["alerts"]],
        "sessions": [{**{key: session[key] for key in _V1_SESSION_FIELDS}, "commands": len(session["commands"])}
                     for session in profile["sessions"]],
    }, trusted))


@v1.route("/campaigns", methods=["GET"])
def v1_campaigns():
    args = _v1_args("updated_since", "range", "sensor_id", "limit", "cursor")
    try:
        db = get_db()
        docs, removed, page = _v1_page(db, "campaigns", "_id", int, _threat_scope(args), args, MAX_CAMPAIGNS,
                                       _CAMPAIGN_SUMMARY_FIELDS)
        return jsonify({"campaigns": _without_trusted(_without_passwords(_campaign_items(db, docs)),
                                                      trusted_ips.load(db)),
                        "removed": [{"id": r["key"], "removed_at": r["removed_at"],
                                     "merged_into": r["merged_into"] and _campaign_moved_to(db, r["key"])}
                                    for r in removed], **page})
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500


@v1.route("/campaigns/<int:cid>", methods=["GET"])
def v1_campaign(cid):
    _v1_args()
    try:
        db = get_db()
        doc = _find_campaign(db, cid)
        detail = _without_trusted(_without_passwords(_campaign_detail(db, doc)),
                                  trusted_ips.load(db)) if doc else None
        if not detail:
            return _unknown_campaign(db, cid)
    except PyMongoError:
        return jsonify({"error": "Database error"}), 500
    detail.pop("meta", None)
    return jsonify(detail)


app.register_blueprint(v1)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

