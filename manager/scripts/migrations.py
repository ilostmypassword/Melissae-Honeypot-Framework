from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Callable, Dict, List, Tuple

from pymongo.errors import PyMongoError

META_ID = "migrations"
CVE_TELNET = "CVE-2026-24061"
_BYPASS_ACTION = "Root login successful"


def cve_2026_24061_exploitation_only(db) -> Dict[str, int]:
    not_exploitation = {
        "cve": CVE_TELNET,
        "kind": {"$ne": "command"},
        "action": {"$not": re.compile(f"^{re.escape(_BYPASS_ACTION)}$")},
    }
    logs = db["logs"].update_many(not_exploitation, {"$unset": {"cve": ""}}).modified_count
    alerts = db["alerts"].delete_many({
        "rule_id": "MLS001",
        "log.kind": {"$ne": "command"},
        "log.action": {"$ne": _BYPASS_ACTION},
    }).deleted_count
    return {"logs": logs, "alerts": alerts}


MIGRATIONS: List[Tuple[str, Callable]] = [
    ("2.10-cve-2026-24061-exploitation-only", cve_2026_24061_exploitation_only),
]


def run(db) -> Dict[str, Dict[str, int]]:
    try:
        done = set((db["meta"].find_one({"_id": META_ID}) or {}).get("applied") or [])
    except PyMongoError as e:
        print(f"[migrations] cannot read state: {e}")
        return {}
    results = {}
    for name, fn in MIGRATIONS:
        if name in done:
            continue
        try:
            results[name] = fn(db)
            db["meta"].update_one(
                {"_id": META_ID},
                {"$addToSet": {"applied": name},
                 "$push": {"history": {"name": name, "at": datetime.now(timezone.utc).isoformat(),
                                       "result": results[name]}}},
                upsert=True,
            )
            print(f"[migrations] {name}: {results[name]}")
        except PyMongoError as e:
            print(f"[migrations] {name} failed, will retry: {e}")
            break
    return results
