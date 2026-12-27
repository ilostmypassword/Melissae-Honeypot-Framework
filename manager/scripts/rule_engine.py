from __future__ import annotations

import hashlib
import math
import os
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml
from pymongo import MongoClient, UpdateOne
from pymongo.errors import PyMongoError

import trusted_ips
from melissae_config import mongo_uri

from mql import MAX_DEPTH, QueryError, _eval as _eval_query, compile_query, is_complete, to_mongo

MONGO_URI = mongo_uri()
DB_NAME = os.getenv("MONGO_DB", "melissae")
RULES_DIR = os.getenv("MELISSAE_RULES_DIR",
                      str(Path(__file__).resolve().parent.parent.parent / "rules"))

VALID_SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_SCHEDULE = "*/1 * * * *"
DEFAULT_LOOKBACK = "5m"

ALERT_RETENTION_DAYS = 90

MAX_CATCH_UP = timedelta(hours=24)
ARRIVAL_MARGIN = timedelta(seconds=30)
MAX_LOGS_PER_RUN = 50000
MAX_LOOKBACK = timedelta(days=3650)

_LOOKBACK_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)
_RULE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{1,63}")
_LOOKBACK_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_FALSE_WORDS = {"false", "no", "off", "0", ""}


# Parse a lookback string like '5m', '2h', '1d'. Defaults to 5 minutes.
def parse_lookback(value: str) -> timedelta:
    if not isinstance(value, str):
        return timedelta(minutes=5)
    m = _LOOKBACK_RE.match(value)
    if not m:
        return timedelta(minutes=5)
    seconds = int(m.group(1)[:12]) * _LOOKBACK_UNITS[m.group(2).lower()]
    return min(timedelta(seconds=min(seconds, 10 ** 9)), MAX_LOOKBACK)


def parse_enabled(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in _FALSE_WORDS
    return bool(value)


def _expand_cron_field(field: str, lo: int, hi: int) -> set:
    result: set = set()
    for piece in field.split(","):
        piece = piece.strip()
        if not piece:
            continue
        step = 1
        if "/" in piece:
            base, step_str = piece.split("/", 1)
            try:
                step = max(1, int(step_str))
            except ValueError:
                step = 1
        else:
            base = piece
        if base == "*" or base == "":
            start, end = lo, hi
        elif base.isdigit() and "/" in piece:
            start, end = int(base), hi
        elif "-" in base:
            a, b = base.split("-", 1)
            try:
                start, end = int(a), int(b)
            except ValueError:
                continue
        else:
            try:
                v = int(base)
                start = end = v
            except ValueError:
                continue
        for v in range(start, min(end, hi) + 1):
            if v < lo:
                continue
            if (v - start) % step == 0:
                result.add(v)
    return result


@lru_cache(maxsize=256)
def _parse_cron(expr: str) -> Optional[Tuple[set, set, set, set, set]]:
    parts = expr.split()
    if len(parts) != 5:
        return None
    return (
        _expand_cron_field(parts[0], 0, 59),
        _expand_cron_field(parts[1], 0, 23),
        _expand_cron_field(parts[2], 1, 31),
        _expand_cron_field(parts[3], 1, 12),
        {d % 7 for d in _expand_cron_field(parts[4], 0, 7)},
    )


# Minimal 5-field cron matcher (minute hour dom month dow). dow: 0=Sunday
def cron_matches(expr: str, dt: datetime) -> bool:
    if not expr or not isinstance(expr, str):
        return False
    fields = _parse_cron(expr)
    if fields is None:
        return False
    minutes, hours, doms, months, dows = fields
    return (
        dt.minute in minutes
        and dt.hour in hours
        and dt.day in doms
        and dt.month in months
        and (dt.weekday() + 1) % 7 in dows  # Python: Mon=0 → cron Sun=0
    )


def cron_due(expr: str, last_run: Optional[datetime], now: datetime) -> bool:
    if last_run is None or last_run >= now:
        return cron_matches(expr, now)
    minute = now
    oldest = max(last_run, now - MAX_CATCH_UP)
    while minute > oldest:
        if cron_matches(expr, minute):
            return True
        minute -= timedelta(minutes=1)
    return False


def _number(value, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError, OverflowError):
        return default


def _labels(value, max_len: int) -> List[str]:
    values = value if isinstance(value, list) else [value]
    return [str(v)[:max_len] for v in values if isinstance(v, (str, int)) and str(v).strip()][:32]


# The decoys that a rule watches, named as in "melissae-sensor.sh list". Only shown: the query decides
def _categories(value) -> List[str]:
    return list(dict.fromkeys(label.strip().lower() for label in _labels(value, 32)))


def _rule_error(raw: Dict) -> Optional[str]:
    if not isinstance(raw.get("id"), str) or not _RULE_ID_RE.fullmatch(raw["id"]):
        return "missing or invalid id"
    query = raw.get("mql")
    if not isinstance(query, str) or not query.strip():
        return "missing mql"
    schedule = raw.get("schedule", DEFAULT_SCHEDULE)
    if not isinstance(schedule, str) or not all(_parse_cron(schedule) or [None]):
        return "invalid schedule"
    try:
        if not is_complete(query.strip()):
            return "incomplete mql: a term or a parenthesis is missing"
    except QueryError:
        return f"invalid mql: nested more than {MAX_DEPTH} levels"
    return None


# Normalize a parsed YAML rule. "error" tells why the engine cannot run it
def _normalize_rule(raw, source: str) -> Dict:
    error = None if isinstance(raw, dict) else "not a YAML mapping"
    if error:
        raw = {}
    error = error or _rule_error(raw)
    rid = str(raw.get("id") or source)[:64]
    lookback = str(raw.get("lookback", DEFAULT_LOOKBACK))
    if not _LOOKBACK_RE.match(lookback):
        print(f"[rule_engine] {rid}: invalid lookback '{lookback[:40]}', {DEFAULT_LOOKBACK} is used")
        lookback = DEFAULT_LOOKBACK
    severity = str(raw.get("severity", "medium")).lower()
    return {
        "id": rid,
        "name": str(raw.get("name") or rid)[:200],
        "description": str(raw.get("description") or "")[:2000],
        "category": _categories(raw.get("category")),
        "severity": severity if severity in VALID_SEVERITIES else "medium",
        "enabled": parse_enabled(raw.get("enabled", True)),
        "schedule": str(raw.get("schedule", DEFAULT_SCHEDULE))[:200],
        "lookback": lookback,
        "mql": str(raw.get("mql") or "").strip(),
        "group_by": str(raw.get("group_by") or "ip").strip() or "ip",
        "threshold": _number(raw.get("threshold", 1), 1, 1, 10 ** 9),
        "score": _number(raw.get("score", 10), 10, 0, 100),
        "tags": _labels(raw.get("tags"), 64),
        "mitre": _labels(raw.get("mitre"), 32),
        "source_file": source,
        "error": error,
    }


# The dashboard shows this text: the exception itself holds the path of the file
def _read_error(error: Exception) -> str:
    if isinstance(error, yaml.MarkedYAMLError) and error.problem_mark:
        return f"{str(error.problem or 'invalid YAML')[:160]}, line {error.problem_mark.line + 1}"
    if isinstance(error, OSError):
        return "it cannot be opened"
    if isinstance(error, (UnicodeDecodeError, yaml.reader.ReaderError)):
        return "it is not UTF-8 text"
    return "invalid content"


# Read every *.yml/*.yaml file of rules_dir, including the rules that cannot run
def read_rules(rules_dir: str = RULES_DIR) -> List[Dict]:
    base = Path(rules_dir)
    if not base.is_dir():
        print(f"[rule_engine] rules dir not found: {rules_dir}")
        return []
    out: List[Dict] = []
    seen_ids: set = set()
    for path in sorted(base.iterdir()):
        if not path.is_file() or path.suffix.lower() not in (".yml", ".yaml"):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                rule = _normalize_rule(yaml.safe_load(f), path.name)
        except (OSError, yaml.YAMLError, ValueError, RecursionError) as e:
            rule = {**_normalize_rule({}, path.name), "error": f"unreadable file: {_read_error(e)}"}
        if rule["error"] is None and rule["id"] in seen_ids:
            rule["error"] = "another rule already has this id"
        if rule["error"] is None:
            seen_ids.add(rule["id"])
        out.append(rule)
    return out


# The rules that the engine can run
def load_rules(rules_dir: str = RULES_DIR) -> List[Dict]:
    rules = read_rules(rules_dir)
    for rule in rules:
        if rule["error"]:
            print(f"[rule_engine] {rule['source_file']} skipped: {rule['error']}")
    return [rule for rule in rules if not rule["error"]]


# What a rule adds to the score of an address: its own score, then 5 points each time its
# number of alerts doubles. The low and medium rules mostly see scans: volume alone must not
# make them look like a break-in
MAX_VOLUME_BONUS = {"low": 15.0, "medium": 15.0}


def contribution(score: int, count: int, severity: str) -> float:
    bonus = 5.0 * math.log2(max(1, int(count)))
    return float(score) + min(bonus, MAX_VOLUME_BONUS.get(str(severity).lower(), math.inf))


def _alert_id(rule_id: str, log_id: str) -> str:
    return hashlib.sha256(f"{rule_id}|{log_id}".encode("utf-8")).hexdigest()


def _parse_log_datetime(log: Dict) -> Optional[datetime]:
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
            try:
                dt = datetime.strptime(f"{date.strip()} {str(hour).strip()[:8]}", "%Y-%m-%d %H:%M:%S")
                return dt.replace(tzinfo=timezone.utc)
            except (ValueError, OverflowError):
                return None
    return None


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _log_event_time(log: Dict) -> Optional[str]:
    dt = _parse_log_datetime(log)
    return _format_utc_iso(dt) if dt else None


# Stable id for a log: prefer stored hash/_id, fall back to digest of key fields
def _log_unique_id(log: Dict) -> str:
    for k in ("_id", "hash"):
        v = log.get(k)
        if isinstance(v, str) and v:
            return v
    payload = "|".join(str(log.get(k, "")) for k in
                       ("protocol", "timestamp", "date", "hour", "ip", "action", "path"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_iso(value) -> Optional[datetime]:
    return _parse_log_datetime({"timestamp": value})


def _rule_cutoff(rule: Dict, last_run: Optional[datetime], now: datetime) -> datetime:
    lookback = parse_lookback(rule.get("lookback", "5m"))
    cutoff = now - lookback
    if last_run is None or last_run >= now:
        return cutoff
    since = max(last_run, now - MAX_CATCH_UP) - ARRIVAL_MARGIN
    if rule["threshold"] > 1:
        since -= lookback
    return min(cutoff, since)


# Fetch the logs newer than the cutoff, by event time OR arrival time: a log
# that reaches the manager after a sensor backlog has an old event timestamp
# but must still get one evaluation pass (alert ids make re-evaluation
# idempotent). Returns (event time, arrival time, log) tuples.
def _fetch_logs(db, cutoff_dt: datetime, rule: Optional[Dict] = None) -> List[Tuple[Optional[datetime], str, Dict]]:
    cutoff_iso = _format_utc_iso(cutoff_dt)
    cutoff_date = cutoff_dt.strftime("%Y-%m-%d")
    query = {
        "$or": [
            {"timestamp": {"$gte": cutoff_iso}},
            {"ingested_at": {"$gte": cutoff_iso}},
            {"timestamp": {"$exists": False}, "date": {"$gte": cutoff_date}},
        ]
    }
    if rule:
        query = {"$and": [query, to_mongo(rule["mql"])]}
    # Sort newest-first before applying the cap: without it Mongo returns an
    # arbitrary (oldest-first) subset once the day exceeds the limit, and the
    # logs inside the actual lookback window never reach the rules
    logs = list(db["logs"].find(query).sort("timestamp", -1).limit(MAX_LOGS_PER_RUN))
    if len(logs) == MAX_LOGS_PER_RUN:
        # Not the query: it may hold a password
        print(f"[rule_engine] more than {MAX_LOGS_PER_RUN} events since {cutoff_iso}"
              + (f" for {rule['id']}: only the newest are evaluated" if rule else ": each rule reads its own events"))
    out = []
    for log in logs:
        ingested = log.get("ingested_at")
        out.append((_parse_log_datetime(log), ingested if isinstance(ingested, str) else "", log))
    return out


def _burst(entries: List[Tuple[Optional[datetime], Dict]], threshold: int,
           lookback: timedelta) -> List[Dict]:
    if len(entries) < threshold:
        return []
    if threshold <= 1:
        return [log for _, log in entries]
    undated = [log for dt, log in entries if dt is None]
    dated = sorted(((dt, log) for dt, log in entries if dt is not None), key=lambda e: e[0])
    kept: List[Dict] = list(undated) if len(undated) >= threshold else []
    left, taken = 0, 0
    for right in range(len(dated)):
        while dated[right][0] - dated[left][0] > lookback:
            left += 1
        if right - left + 1 >= threshold:
            start = max(left, taken)
            kept.extend(log for _, log in dated[start:right + 1])
            taken = right + 1
    return kept


# Run a single rule against the DB; returns (alerts_emitted, groups_triggered), None on failure
def execute_rule(rule: Dict, db, now: datetime, last_run: Optional[datetime] = None,
                 logs: Optional[List] = None,
                 trusted: Optional[trusted_ips.TrustedIps] = None) -> Optional[Tuple[int, int]]:
    if not rule.get("enabled", True):
        return (0, 0)

    cutoff = _rule_cutoff(rule, last_run, now)
    try:
        if trusted is None:
            trusted = trusted_ips.load(db)
        emitted, groups = _evaluate_rule(
            rule, db, now, cutoff, _fetch_logs(db, cutoff, rule) if logs is None else logs, trusted)
    except PyMongoError as e:
        print(f"[rule_engine] {rule['id']}: failed, will retry: {e}")
        return None

    now_iso = _format_utc_iso(now)
    fields = {"rule_id": rule["id"], "last_run_at": now_iso}
    if emitted:
        fields.update({
            "last_triggered_at": now_iso,
            "last_alerts_emitted": emitted,
            "last_groups_triggered": groups,
        })
    try:
        db["rule_runs"].update_one({"_id": rule["id"]}, {"$set": fields}, upsert=True)
    except PyMongoError:
        pass

    return (emitted, groups)


def _evaluate_rule(rule: Dict, db, now: datetime, cutoff: datetime,
                   logs: List[Tuple[Optional[datetime], str, Dict]],
                   trusted: trusted_ips.TrustedIps) -> Tuple[int, int]:

    cutoff_iso = _format_utc_iso(cutoff)
    tree = compile_query(rule["mql"])
    group_field = rule["group_by"]
    grouped: Dict[str, List[Tuple[Optional[datetime], Dict]]] = defaultdict(list)
    for dt, ingested, log in logs:
        if not ((dt and dt >= cutoff) or ingested >= cutoff_iso):
            continue
        if trusted and trusted.ignores(log.get("ip"), _format_utc_iso(dt) if dt else None):
            continue
        try:
            if _eval_query(tree, log):
                grouped[str(log.get(group_field) or "_unknown")].append((dt, log))
        except Exception as e:
            # Skip the offending log; aborting here would let a single
            # malformed document silence the whole rule
            print(f"[rule_engine] {rule['id']}: MQL eval error on log "
                  f"{log.get('_id', '?')}: {e}")

    lookback = parse_lookback(rule.get("lookback", "5m"))
    triggered_groups = {k: burst for k, v in grouped.items()
                        if (burst := _burst(v, rule["threshold"], lookback))}
    if not triggered_groups:
        return (0, 0)

    now_iso = _format_utc_iso(now)
    ops: List[UpdateOne] = []

    for group_value, group_logs in triggered_groups.items():
        for log in group_logs:
            log_uid = _log_unique_id(log)
            aid = _alert_id(rule["id"], log_uid)
            event_time = _log_event_time(log) or now_iso
            doc = {
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "rule_mql": rule["mql"],
                "severity": rule["severity"],
                "score": rule["score"],
                "tags": rule["tags"],
                "mitre": rule["mitre"],
                "group_by": group_field,
                "group_value": group_value,
                "ip": log.get("ip"),
                "sensor_id": log.get("sensor_id"),
                "protocol": log.get("protocol"),
                "log_id": log_uid,
                "log": {
                    "protocol":   log.get("protocol"),
                    "action":     log.get("action"),
                    "ip":         log.get("ip"),
                    "user":       log.get("user"),
                    "path":       log.get("path"),
                    "user-agent": log.get("user-agent"),
                    "cve":        log.get("cve"),
                    "status":     log.get("status"),
                    "kind":       log.get("kind"),
                    "client":     log.get("client"),
                    "bait":       log.get("bait"),
                    **{key: log[key] for key in ("sha256", "size", "file_type") if log.get(key) is not None},
                    "date":       log.get("date"),
                    "hour":       log.get("hour"),
                    "timestamp":  log.get("timestamp"),
                    "sensor_id":   log.get("sensor_id"),
                },
                "detected_at": now_iso,
                "updated_at":  now_iso,
            }
            ops.append(UpdateOne(
                {"_id": aid},
                {
                    "$setOnInsert": {
                        **doc,
                        "status": "new",
                        "created_at": event_time,
                        "expires_at": now + timedelta(days=ALERT_RETENTION_DAYS),
                    },
                },
                upsert=True,
            ))

    result = db["alerts"].bulk_write(ops, ordered=False)
    return (result.upserted_count, len(triggered_groups))


def _last_runs(db) -> Dict[str, datetime]:
    out = {}
    for doc in db["rule_runs"].find({}, {"last_run_at": 1}):
        dt = _parse_iso(doc.get("last_run_at"))
        if dt:
            out[doc["_id"]] = dt
    return out


# Entry point: run all rules due to fire at `now` (default: utcnow())
def run_due_rules(now: Optional[datetime] = None,
                  rules_dir: str = RULES_DIR,
                  mongo_uri: str = MONGO_URI,
                  db_name: str = DB_NAME) -> Dict:
    if now is None:
        now = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    rules = load_rules(rules_dir)
    if not rules:
        return {"due": 0, "executed": 0, "alerts": 0}

    try:
        client = MongoClient(mongo_uri)
        db = client[db_name]
    except PyMongoError as e:
        print(f"[rule_engine] mongo connect failed: {e}")
        return {"due": 0, "executed": 0, "alerts": 0}

    _ensure_indexes(db)

    try:
        last_runs = _last_runs(db)
        due = [r for r in rules if r["enabled"] and cron_due(r["schedule"], last_runs.get(r["id"]), now)]
        if not due:
            return {"due": 0, "executed": 0, "alerts": 0}
        trusted = trusted_ips.load(db)
        logs = _fetch_logs(db, min(_rule_cutoff(r, last_runs.get(r["id"]), now) for r in due))
        if len(logs) >= MAX_LOGS_PER_RUN:
            logs = None
    except PyMongoError as e:
        print(f"[rule_engine] cannot read logs: {e}")
        return {"due": 0, "executed": 0, "alerts": 0}

    results = [execute_rule(rule, db, now, last_runs.get(rule["id"]), logs, trusted) for rule in due]
    done = [r for r in results if r is not None]
    return {"due": len(due), "executed": len(done), "alerts": sum(emitted for emitted, _ in done)}


def _ensure_indexes(db) -> None:
    try:
        db["logs"].create_index([("timestamp", -1)])
        db["logs"].create_index([("ingested_at", -1)])
        db["logs"].create_index([("sensor_id", 1), ("timestamp", -1)])
        db["logs"].create_index("protocol")
        db["logs"].create_index("ip")
        db["logs"].create_index("bait", sparse=True)
        db["logs"].create_index("sha256", sparse=True)
        db["alerts"].create_index("ip")
        db["alerts"].create_index("rule_id")
        db["alerts"].create_index("status")
        db["alerts"].create_index("severity")
        db["alerts"].create_index([("created_at", -1)])
        db["alerts"].create_index("detected_at")
        db["alerts"].create_index("expires_at", expireAfterSeconds=0)
    except PyMongoError:
        pass


if __name__ == "__main__":
    summary = run_due_rules()
    print(f"[rule_engine] due={summary['due']} alerts={summary['alerts']}")
