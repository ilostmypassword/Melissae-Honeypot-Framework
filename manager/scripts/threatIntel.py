from __future__ import annotations

import fcntl
import ipaddress
import json
import math
import os
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from pymongo import MongoClient, UpdateOne
from pymongo.errors import PyMongoError

import campaigns
import ip_stats
import migrations
import trusted_ips
from melissae_config import int_setting, mongo_uri

from rule_engine import run_due_rules

MONGO_URI = mongo_uri()
DB_NAME = os.getenv("MONGO_DB", "melissae")

VERDICT_MALICIOUS = 70
VERDICT_SUSPICIOUS = 30
ALERTS_LOOKBACK_DAYS = 90


GEOIP_MAX_PER_RUN = 500
GEOIP_RETRY_AFTER = timedelta(hours=24)


def _campaign_boost() -> int:
    return int_setting("MELISSAE_CAMPAIGN_BOOST", 20, 0, 50)


def _benign_idle_hours() -> int:
    return int_setting("MELISSAE_BENIGN_IDLE_HOURS", 0, 0, 24 * 3650)


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00").replace(" ", "T", 1))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return True


def _sanitize_geo_string(value: str, max_len: int = 128) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(c for c in value if c.isprintable() and c not in "<>{}$")
    return cleaned[:max_len]


def _validate_coordinate(val, min_v: float, max_v: float) -> float:
    try:
        f = float(val)
        return f if min_v <= f <= max_v else 0.0
    except (TypeError, ValueError):
        return 0.0


def get_existing_geo(db, ips: List[str]) -> Dict[str, Dict]:
    if not ips:
        return {}
    try:
        docs = db["threats"].find(
            {"ip": {"$in": ips}, "geo": {"$exists": True}},
            {"ip": 1, "geo": 1, "_id": 0},
        )
        return {doc["ip"]: doc["geo"] for doc in docs}
    except PyMongoError:
        return {}


def _geo_failures(db) -> set:
    try:
        cutoff = datetime.now(timezone.utc) - GEOIP_RETRY_AFTER
        db["geoip_failures"].create_index("at", expireAfterSeconds=int(GEOIP_RETRY_AFTER.total_seconds()))
        return {d["_id"] for d in db["geoip_failures"].find({"at": {"$gte": cutoff}}, {"_id": 1})}
    except PyMongoError:
        return set()


def _remember_geo_failures(db, ips: List[str]) -> None:
    now = datetime.now(timezone.utc)
    try:
        if ips:
            db["geoip_failures"].bulk_write(
                [UpdateOne({"_id": ip}, {"$set": {"at": now}}, upsert=True) for ip in ips], ordered=False)
    except PyMongoError:
        pass


def _locate_new(db, ips: List[str], base_scores: Dict[str, int]) -> Dict[str, Dict]:
    if not ips:
        return {}
    failed = _geo_failures(db)
    wanted = sorted((ip for ip in ips if ip not in failed), key=lambda ip: -base_scores.get(ip, 0))
    found, unknown = batch_geolocate(wanted[:GEOIP_MAX_PER_RUN])
    _remember_geo_failures(db, unknown)
    return found


def batch_geolocate(ips: List[str]) -> Tuple[Dict[str, Dict], List[str]]:
    public_ips = [ip for ip in ips if not is_private_ip(ip)]
    if not public_ips:
        return {}, []
    results: Dict[str, Dict] = {}
    unknown: List[str] = []
    batch_size = 100
    for i in range(0, len(public_ips), batch_size):
        batch = public_ips[i:i + batch_size]
        payload = json.dumps([
            {"query": ip,
             "fields": "status,query,country,countryCode,city,lat,lon,isp,org"}
            for ip in batch
        ]).encode("utf-8")
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch", data=payload,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read(1 << 20))
            if not isinstance(data, list):
                continue
            for item in data:
                if not isinstance(item, dict):
                    continue
                q = item.get("query", "")
                if q not in batch:
                    continue
                if item.get("status") != "success":
                    unknown.append(q)
                    continue
                lat = _validate_coordinate(item.get("lat"), -90, 90)
                lon = _validate_coordinate(item.get("lon"), -180, 180)
                if lat == 0.0 and lon == 0.0:
                    unknown.append(q)
                    continue
                results[q] = {
                    "country": _sanitize_geo_string(item.get("country", "")),
                    "country_code": _sanitize_geo_string(item.get("countryCode", ""), 3),
                    "city": _sanitize_geo_string(item.get("city", "")),
                    "lat": lat,
                    "lon": lon,
                    "isp": _sanitize_geo_string(item.get("isp", "")),
                    "org": _sanitize_geo_string(item.get("org", "")),
                }
        except Exception as e:
            print(f"[threatIntel] GeoIP batch error: {e}")
        if i + batch_size < len(public_ips):
            time.sleep(4)
    return results, unknown


def _new_bucket() -> Dict:
    return {
        "rules": {},
        "sensors": set(),
        "tags": set(),
        "mitre": set(),
        "alert_count": 0,
        "first_seen": None,
        "last_seen": None,
    }


def _flatten(values) -> set:
    out = set()
    for v in values or []:
        if isinstance(v, list):
            out.update(x for x in v if x)
        elif v:
            out.add(v)
    return out


def _aggregate_alerts_by_ip(db) -> Dict[str, Dict]:
    cutoff = _format_utc_iso(datetime.now(timezone.utc) - timedelta(days=ALERTS_LOOKBACK_DAYS))
    pipeline = [
        {"$match": {"created_at": {"$gte": cutoff}, "ip": {"$ne": None}}},
        {"$group": {
            "_id": {"ip": "$ip", "rule_id": "$rule_id"},
            "name": {"$first": "$rule_name"},
            "score": {"$first": "$score"},
            "severity": {"$first": "$severity"},
            "count": {"$sum": 1},
            "first_seen": {"$min": "$created_at"},
            "last_seen": {"$max": "$created_at"},
            "sensors": {"$addToSet": "$sensor_id"},
            "tags": {"$addToSet": "$tags"},
            "mitre": {"$addToSet": "$mitre"},
        }},
    ]
    by_ip: Dict[str, Dict] = defaultdict(_new_bucket)
    for row in db["alerts"].aggregate(pipeline, allowDiskUse=True):
        key = row.get("_id") or {}
        ip = key.get("ip")
        if not ip or not isinstance(ip, str):
            continue
        rid = key.get("rule_id") or "unknown"
        bucket = by_ip[ip]
        count = int(row.get("count") or 0)
        bucket["alert_count"] += count
        bucket["sensors"].update(a for a in (row.get("sensors") or []) if a)
        bucket["tags"].update(_flatten(row.get("tags")))
        bucket["mitre"].update(_flatten(row.get("mitre")))
        first = _parse_iso(row.get("first_seen"))
        last = _parse_iso(row.get("last_seen"))
        if first and (bucket["first_seen"] is None or first < bucket["first_seen"]):
            bucket["first_seen"] = first
        if last and (bucket["last_seen"] is None or last > bucket["last_seen"]):
            bucket["last_seen"] = last
        bucket["rules"][rid] = {
            "name": row.get("name", rid) if row.get("name") is not None else rid,
            "score": int(row.get("score") or 0),
            "severity": row.get("severity", "medium") or "medium",
            "count": count,
            "last_seen": _format_utc_iso(last) if last else None,
        }
    return by_ip


def _load_ip_stats(db) -> Dict[str, Dict]:
    ip_stats.ensure(db)
    try:
        return {doc["_id"]: doc for doc in db[ip_stats.COLLECTION].find({})
                if isinstance(doc.get("_id"), str) and doc["_id"]}
    except PyMongoError as e:
        print(f"[threatIntel] ip_stats read error: {e}")
        return {}


def _passive_buckets(stats: Dict[str, Dict], alerted_ips: set, trusted: trusted_ips.TrustedIps) -> Dict[str, Dict]:
    by_ip: Dict[str, Dict] = {}
    for ip, doc in stats.items():
        if ip in alerted_ips or trusted.ignores(ip, doc.get("last_seen")):
            continue
        bucket = _new_bucket()
        bucket.update({
            "sensors": {a for a in (doc.get("sensors") or []) if a},
            "log_count": int(doc.get("count") or 0),
            "first_seen": _parse_iso(doc.get("first_seen")),
            "last_seen": _parse_iso(doc.get("last_seen")),
            "passive": True,
        })
        by_ip[ip] = bucket
    return by_ip


def _protocols_from_stats(stats: Dict[str, Dict]) -> Dict[str, List[str]]:
    return {ip: sorted(p for p in (doc.get("protocols") or []) if isinstance(p, str) and p)
            for ip, doc in stats.items()}


def _rule_contribution(score: int, count: int) -> float:
    count = max(1, int(count))
    return float(score) + 5.0 * math.log2(count)


def _base_score(bucket: Dict) -> int:
    raw_score = sum(_rule_contribution(r["score"], r["count"])
                    for r in bucket["rules"].values())
    return int(round(min(100.0, max(0.0, raw_score))))


def _load_campaigns(db) -> List[Dict]:
    try:
        return list(db[campaigns.COLLECTION].find({}, {"name": 1, "members": 1, "updated_at": 1, "cohesion": 1})
                    .sort([("updated_at", -1), ("_id", 1)]))
    except PyMongoError as e:
        print(f"[threatIntel] campaigns read error: {e}")
        return []


def _campaign_links(docs: List[Dict], base_scores: Dict[str, int], boost: int) -> Dict[str, Dict]:
    links: Dict[str, Dict] = {}
    for doc in docs:
        members = [ip for ip in (doc.get("members") or []) if isinstance(ip, str) and ip not in links]
        if not members:
            continue
        ranked = sorted(((base_scores.get(ip, 0), ip) for ip in members), reverse=True)
        top_score, top_ip = ranked[0]
        runner_up = ranked[1][0] if len(ranked) > 1 else 0
        size = len(doc.get("members") or [])
        loose = (doc.get("cohesion") or {}).get("level") == "low"
        for ip in members:
            peer_max = runner_up if ip == top_ip else top_score
            links[ip] = {
                "id": doc["_id"],
                "name": str(doc.get("name") or "")[:200],
                "size": size,
                "peer_max_score": peer_max,
                "boost": boost if peer_max >= VERDICT_MALICIOUS and not loose else 0,
            }
    return links


# Aggregate the alerts of an IP into a threat document with a 0-100 score
def _compute_threat(ip: str, bucket: Dict, campaign: Optional[Dict] = None) -> Dict:
    base_score = _base_score(bucket)
    boost = min(int(campaign.get("boost") or 0), 100 - base_score) if campaign else 0
    score = base_score + boost
    if score >= VERDICT_MALICIOUS:
        verdict = "malicious"
    elif score >= VERDICT_SUSPICIOUS:
        verdict = "suspicious"
    else:
        verdict = "benign"

    reasons = []
    for rid, r in sorted(bucket["rules"].items(),
                         key=lambda kv: (-kv[1]["score"], kv[0])):
        reasons.append(f"{r['name']} [{rid}]")
    if boost:
        reasons.append(f"Member of campaign #{campaign['id']} with a malicious peer (+{boost})")

    doc = {
        "type": "ip",
        "ip": ip,
        "protocol-score": score,
        "base-score": base_score,
        "verdict": verdict,
        "reasons": reasons,
        "rules": [
            {"id": rid, "name": r["name"], "severity": r["severity"],
             "score": r["score"], "count": r["count"],
             "last_seen": r["last_seen"]}
            for rid, r in bucket["rules"].items()
        ],
        "alert_count": bucket["alert_count"],
        "tags": sorted(bucket["tags"]),
        "mitre": sorted(bucket["mitre"]),
        "sensors": sorted(bucket["sensors"]),
        "passive": bool(bucket.get("passive")) and not bucket["rules"],
    }
    if campaign:
        doc["campaign"] = {**campaign, "boost": boost}
    if bucket.get("log_count"):
        doc["log_count"] = bucket["log_count"]
    if bucket["first_seen"]:
        doc["first_seen"] = _format_utc_iso(bucket["first_seen"])
    if bucket["last_seen"]:
        doc["last_seen"] = _format_utc_iso(bucket["last_seen"])
    return doc


def recompute_threats(db) -> int:
    trusted = trusted_ips.load(db)
    trusted_ips.enforce(db, trusted)
    by_ip = {ip: b for ip, b in _aggregate_alerts_by_ip(db).items() if not trusted.match(ip)}

    stats = _load_ip_stats(db)
    by_ip.update(_passive_buckets(stats, set(by_ip.keys()), trusted))

    base_scores = {ip: _base_score(b) for ip, b in by_ip.items()}
    links = _campaign_links(_load_campaigns(db), base_scores, _campaign_boost())

    idle_hours = _benign_idle_hours()
    if idle_hours > 0:
        idle_cutoff = datetime.now(timezone.utc) - timedelta(hours=idle_hours)
        for ip in [ip for ip, b in by_ip.items()
                   if _compute_threat(ip, b, links.get(ip))["verdict"] == "benign"
                   and (b["last_seen"] is None or b["last_seen"] < idle_cutoff)]:
            del by_ip[ip]

    if not by_ip:
        try:
            db["threats"].delete_many({})
        except PyMongoError:
            pass
        return 0

    all_ips = list(by_ip.keys())
    existing_geo = get_existing_geo(db, all_ips)
    new_ips = [ip for ip in all_ips
               if ip not in existing_geo and not is_private_ip(ip)]
    if new_ips:
        existing_geo.update(_locate_new(db, new_ips, base_scores))

    protocols_by_ip = _protocols_from_stats(stats)

    ops = []
    for ip, bucket in by_ip.items():
        threat = _compute_threat(ip, bucket, links.get(ip))
        threat["protocols"] = protocols_by_ip.get(ip, [])
        geo = existing_geo.get(ip)
        if geo:
            threat["geo"] = geo
        update = {"$set": threat}
        if "campaign" not in threat:
            update["$unset"] = {"campaign": ""}
        ops.append(UpdateOne({"ip": ip}, update, upsert=True))

    if ops:
        try:
            db["threats"].bulk_write(ops, ordered=False)
            db["threats"].create_index("ip", unique=True)
            db["threats"].create_index("campaign.id")
        except PyMongoError as e:
            print(f"[threatIntel] threats write error: {e}")

    try:
        db["threats"].delete_many({"ip": {"$nin": all_ips}})
    except PyMongoError:
        pass

    return len(ops)


def _maybe_start_campaigns(db) -> None:
    try:
        meta = db[campaigns.META_COLLECTION].find_one({"_id": campaigns.META_ID}, {"started_at": 1}) or {}
        trust_changed = _parse_iso(trusted_ips.load(db).changed_at)
    except PyMongoError:
        return
    last = _parse_iso(meta.get("started_at"))
    recent = last and datetime.now(timezone.utc) - last < timedelta(minutes=campaigns.interval_minutes())
    if recent and not (trust_changed and trust_changed > last):
        return
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "campaigns.py")
    try:
        subprocess.Popen([sys.executable, script], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    except OSError as e:
        print(f"[threatIntel] could not start campaign clustering: {e}")


def main() -> None:
    try:
        client = MongoClient(MONGO_URI)
        db = client[DB_NAME]
    except PyMongoError as e:
        print(f"[threatIntel] mongo connect failed: {e}")
        return
    migrations.run(db)
    summary = run_due_rules(mongo_uri=MONGO_URI, db_name=DB_NAME)
    _maybe_start_campaigns(db)
    try:
        touched = recompute_threats(db)
    except PyMongoError as e:
        print(f"[threatIntel] scores not updated, will retry: {e}")
        return
    print(f"[threatIntel] rules_due={summary['due']} "
          f"alerts={summary['alerts']} threats_updated={touched}")


if __name__ == "__main__":
    # Cron fires every minute; under heavy log volume a run can exceed 60s and
    # overlapping runs compound the Mongo load. Skip if one is still going.
    _lock = open("/tmp/melissae-threatintel.lock", "w")
    try:
        fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("[threatIntel] previous run still in progress, skipping")
        raise SystemExit(0)
    main()
