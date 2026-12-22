import os
from datetime import datetime, timedelta, timezone

from pymongo import MongoClient
from pymongo.errors import PyMongoError

import changes
import ip_stats
import trusted_ips
from melissae_config import int_setting, mongo_uri

MONGO_URI = mongo_uri()
DB_NAME = os.getenv("MONGO_DB", "melissae")

LOG_RETENTION_DAYS = int_setting("MELISSAE_LOG_RETENTION_DAYS", 30, 1, 3650)

def purge_old_logs():
    cutoff = datetime.now(timezone.utc) - timedelta(days=LOG_RETENTION_DAYS)
    cutoff_iso = cutoff.isoformat(timespec="microseconds").replace("+00:00", "Z")
    try:
        client = MongoClient(MONGO_URI)
        db = client[DB_NAME]
        result = db["logs"].delete_many({"timestamp": {"$lt": cutoff_iso}})
        trusted_ips.forget_removed(db, cutoff_iso)
        changes.forget_removed(db, datetime.now(timezone.utc))
        if result.deleted_count:
            print(f"[purge_iocs] Deleted {result.deleted_count} log(s) older than "
                  f"{LOG_RETENTION_DAYS}d (cutoff {cutoff_iso})")
    except PyMongoError as e:
        print(f"[purge_iocs] Log purge error: {e}")


def refresh_ip_stats() -> None:
    try:
        client = MongoClient(MONGO_URI)
        ip_stats.rebuild(client[DB_NAME])
    except PyMongoError as e:
        print(f"[purge_iocs] ip_stats refresh error: {e}")


if __name__ == "__main__":
    purge_old_logs()
    refresh_ip_stats()

