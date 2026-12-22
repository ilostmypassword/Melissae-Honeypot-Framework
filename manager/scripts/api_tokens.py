import hashlib
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError, PyMongoError

COLLECTION = "api_tokens"
PREFIX = "mls_"
MAX_DAYS = 3650
LAST_USED_STEP = timedelta(minutes=1)

_TOKEN_RE = re.compile(re.escape(PREFIX) + r"[A-Za-z0-9_-]{43}")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def parse_name(value: str) -> str:
    if not _NAME_RE.fullmatch(value or ""):
        raise ValueError("Use a name of 1 to 64 letters, digits, '-' or '_', starting with a letter or a digit")
    return value


def parse_expiry(value: str, now: datetime) -> Optional[str]:
    if not value:
        return None
    days = re.fullmatch(r"([0-9]{1,6})d", value)
    try:
        if days:
            expires = now + timedelta(days=int(days[1]))
        elif re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            expires = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc) + timedelta(days=1)
        else:
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError(f"'{value[:40]}' is not a valid expiry: use a number of days such as 90d, "
                         "or a date such as 2030-12-31") from None
    if expires <= now:
        raise ValueError("The expiry must be in the future")
    if expires > now + timedelta(days=MAX_DAYS + 1):
        raise ValueError(f"The expiry must be within {MAX_DAYS} days. Leave it out for a token that never expires")
    return _utc_iso(expires)


def create(db, name: str, expires_at: Optional[str], now: datetime) -> str:
    db[COLLECTION].create_index("name", unique=True)
    token = PREFIX + secrets.token_urlsafe(32)
    try:
        db[COLLECTION].insert_one({"_id": _digest(token), "name": name, "created_at": _utc_iso(now),
                                   "expires_at": expires_at, "last_used_at": None})
    except DuplicateKeyError:
        raise ValueError(f"A token named '{name}' already exists: revoke it first or choose another name") from None
    return token


def revoke(db, name: str) -> bool:
    return db[COLLECTION].delete_one({"name": name}).deleted_count > 0


def expired(doc: Dict, now: datetime) -> bool:
    return bool(doc.get("expires_at")) and doc["expires_at"] <= _utc_iso(now)


def authenticate(db, token: str, now: datetime) -> Optional[Dict]:
    if not _TOKEN_RE.fullmatch(token or ""):
        return None
    doc = db[COLLECTION].find_one({"_id": _digest(token)})
    if not doc or expired(doc, now):
        return None
    last_used = doc.get("last_used_at")
    if not last_used or last_used <= _utc_iso(now - LAST_USED_STEP):
        db[COLLECTION].update_one({"_id": doc["_id"]}, {"$set": {"last_used_at": _utc_iso(now)}})
    return doc


def _day(value: Optional[str], missing: str) -> str:
    return value[:16].replace("T", " ") if value else missing


def main(argv: List[str]) -> int:
    from melissae_config import mongo_uri

    action, args = argv[0], argv[1:]
    now = datetime.now(timezone.utc)
    try:
        name = parse_name(args[0] if args else "") if action != "list" else ""
        expires_at = parse_expiry(args[1] if len(args) > 1 else "", now) if action == "create" else None
        db = MongoClient(mongo_uri(), serverSelectionTimeoutMS=3000)[os.getenv("MONGO_DB", "melissae")]
        if action == "list":
            for doc in db[COLLECTION].find().sort("created_at", 1):
                print("|".join([doc["name"], _day(doc["created_at"], ""), _day(doc.get("expires_at"), "never"),
                                _day(doc.get("last_used_at"), "never"), "expired" if expired(doc, now) else ""]))
        elif action == "check":
            if not db[COLLECTION].find_one({"name": name}):
                raise ValueError(f"No token is named '{name}'")
        elif action == "create":
            print(f"{create(db, name, expires_at, now)}|{_day(expires_at, 'never')}")
        elif action == "revoke":
            if not revoke(db, name):
                raise ValueError(f"No token is named '{name}'")
    except ValueError as e:
        print(e)
        return 2
    except PyMongoError:
        print("Cannot reach MongoDB. Is the manager started?")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
