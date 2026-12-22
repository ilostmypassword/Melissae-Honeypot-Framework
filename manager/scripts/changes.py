import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, Optional, Set, Tuple

from pymongo import UpdateOne
from pymongo.errors import DuplicateKeyError

META_COLLECTION = "meta"
META_ID = "changes"
REMOVED = {"threats": "removed_threats", "campaigns": "removed_campaigns"}
KEEP_REMOVED = timedelta(days=30)
ABANDONED = timedelta(hours=1)
STEP = timedelta(microseconds=1)
IN_CHUNK = 5000


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _shift(value: str, delta: timedelta) -> str:
    return _utc_iso(datetime.fromisoformat(value.replace("Z", "+00:00")) + delta)


def _begin(db, writer: str) -> str:
    meta = db[META_COLLECTION]
    while True:
        now = datetime.now(timezone.utc)
        state = meta.find_one({"_id": META_ID})
        if state is None:
            at = _utc_iso(now)
            try:
                meta.insert_one({"_id": META_ID, "since": at, "last": at, "writers": [{"id": writer, "at": at}]})
                return at
            except DuplicateKeyError:
                continue
        at = max(_utc_iso(now), _shift(state["last"], STEP))
        active = [w for w in state["writers"] if w["at"] > _utc_iso(now - ABANDONED)]
        done = meta.update_one({"_id": META_ID, "last": state["last"], "writers": state["writers"]},
                               {"$set": {"last": at, "writers": active + [{"id": writer, "at": at}]}})
        if done.matched_count:
            return at


@contextmanager
def batch(db):
    writer = uuid.uuid4().hex
    at = _begin(db, writer)
    try:
        yield at
    finally:
        db[META_COLLECTION].update_one({"_id": META_ID}, {"$pull": {"writers": {"id": writer}}})


def window(db) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    state = db[META_COLLECTION].find_one({"_id": META_ID})
    if not state:
        return None, None, None
    limit = _utc_iso(datetime.now(timezone.utc) - ABANDONED)
    active = [w["at"] for w in state["writers"] if w["at"] > limit]
    synced = _shift(min(active), -STEP) if active else state["last"]
    return state["since"], synced if synced >= state["since"] else None, state["last"]


def mark_removed(db, kind: str, keys: Iterable, at: str, merged_into: Optional[Dict] = None) -> None:
    ops = [UpdateOne({"_id": key}, {"$set": {"at": at, "merged_into": (merged_into or {}).get(key)}}, upsert=True)
           for key in keys]
    if ops:
        db[REMOVED[kind]].bulk_write(ops, ordered=False)


def marked(db, kind: str, keys: Iterable) -> Set:
    keys = list(keys)
    return {doc["_id"] for start in range(0, len(keys), IN_CHUNK)
            for doc in db[REMOVED[kind]].find({"_id": {"$in": keys[start:start + IN_CHUNK]}}, {"_id": 1})}


def unmark(db, kind: str, keys: Iterable) -> None:
    keys = list(keys)
    if keys:
        db[REMOVED[kind]].delete_many({"_id": {"$in": keys}})


def forget_removed(db, now: datetime) -> None:
    cutoff = _utc_iso(now - KEEP_REMOVED)
    for name in REMOVED.values():
        newest = db[name].find_one({"at": {"$lt": cutoff}}, sort=[("at", -1)])
        if newest:
            db[META_COLLECTION].update_one({"_id": META_ID}, {"$max": {"since": newest["at"]}})
            db[name].delete_many({"at": {"$lte": newest["at"]}})
