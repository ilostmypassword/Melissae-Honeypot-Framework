from datetime import datetime, timezone
from typing import Dict

from pymongo import UpdateOne
from pymongo.errors import PyMongoError

COLLECTION = "ip_stats"
META_COLLECTION = "meta"
META_ID = "ip_stats"


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _group_stage() -> Dict:
    return {"$group": {
        "_id": "$ip",
        "count": {"$sum": 1},
        "first_seen": {"$min": "$timestamp"},
        "last_seen": {"$max": "$timestamp"},
        "sensors": {"$addToSet": "$sensor_id"},
        "protocols": {"$addToSet": "$protocol"},
    }}


def is_initialized(db) -> bool:
    try:
        return db[META_COLLECTION].find_one({"_id": META_ID}) is not None
    except PyMongoError:
        return False


def rebuild(db) -> bool:
    started = _utc_iso(datetime.now(timezone.utc))
    try:
        db["logs"].aggregate([
            {"$match": {"ip": {"$type": "string", "$ne": ""}}},
            _group_stage(),
            {"$out": COLLECTION},
        ], allowDiskUse=True)

        recent = db["logs"].aggregate([
            {"$match": {"ingested_at": {"$gte": started}, "ip": {"$type": "string", "$ne": ""}}},
            _group_stage(),
        ], allowDiskUse=True)
        ops = []
        for row in recent:
            ops.append(UpdateOne(
                {"_id": row["_id"]},
                {
                    "$max": {"count": row["count"], "last_seen": row["last_seen"]},
                    "$min": {"first_seen": row["first_seen"]},
                    "$addToSet": {
                        "sensors": {"$each": [a for a in row.get("sensors") or [] if a]},
                        "protocols": {"$each": [p for p in row.get("protocols") or [] if p]},
                    },
                },
                upsert=True,
            ))
        if ops:
            db[COLLECTION].bulk_write(ops, ordered=False)

        db[META_COLLECTION].update_one(
            {"_id": META_ID},
            {"$set": {"rebuilt_at": _utc_iso(datetime.now(timezone.utc))}},
            upsert=True,
        )
        return True
    except PyMongoError as e:
        print(f"[ip_stats] rebuild failed: {e}")
        return False


def ensure(db) -> None:
    if not is_initialized(db):
        rebuild(db)
