import fcntl
import ipaddress
import os
import sys
import time
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from pymongo import MongoClient
from pymongo.errors import PyMongoError

import changes

COLLECTION = "trusted_ips"
MAX_COMMENT = 200
MAX_ENTRIES = 1000
LOCKS = tuple(os.path.join(os.path.dirname(os.path.abspath(__file__)), script)
              for script in ("threatIntel.py", "campaigns.py"))
LOCK_WAIT = 20

_WIDEST = {4: 16, 6: 32}
_WIDEST_PRIVATE = [ipaddress.ip_network(n) for n in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _address(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    return getattr(addr, "ipv4_mapped", None) or addr


def parse_entry(value: str):
    text = str(value or "").strip()
    if not text:
        raise ValueError("Give an IP address or a range, for example 192.0.2.10 or 192.0.2.0/24")
    try:
        net = ipaddress.ip_network(text, strict=False)
        interface = ipaddress.ip_interface(text)
    except ValueError:
        raise ValueError(f"'{text[:60]}' is not a valid IP address or range") from None
    if getattr(net, "scope_id", None) or "%" in text:
        raise ValueError(f"'{text[:60]}' contains an interface name: remove the part after '%'")
    if interface.ip != net.network_address:
        raise ValueError(f"'{text}' is an address inside a range: use {net} for the whole range, "
                         f"or {interface.ip} for this address only")
    mapped = getattr(net.network_address, "ipv4_mapped", None)
    if mapped is not None and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")
    widest = _WIDEST[net.version]
    if net.prefixlen < widest and not any(net.version == p.version and net.subnet_of(p) for p in _WIDEST_PRIVATE):
        raise ValueError(f"{net} is too wide: it would silence detection for a large part of the Internet. "
                         f"The widest public range allowed is /{widest}")
    return net


def label(net) -> str:
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def clean_comment(value) -> str:
    text = "".join(c if c.isprintable() else " " for c in str(value or ""))
    text = " ".join(text.split())
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    return text[:MAX_COMMENT]


class TrustedIps:
    def __init__(self, docs: Iterable[Dict] = ()):
        self.entries: List[Dict] = []
        self.changed_at: Optional[str] = None
        self._active: Dict[Tuple[int, int], Dict[int, Dict]] = defaultdict(dict)
        self._removed: Dict[Tuple[int, int], Dict[int, str]] = defaultdict(dict)
        for doc in docs:
            try:
                net = ipaddress.ip_network(doc.get("_id"))
            except ValueError:
                continue
            shift = net.max_prefixlen - net.prefixlen
            key, prefix = (net.version, shift), int(net.network_address) >> shift
            removed_at = doc.get("removed_at")
            changed = removed_at or doc.get("added_at")
            if isinstance(changed, str) and (self.changed_at is None or changed > self.changed_at):
                self.changed_at = changed
            if removed_at:
                self._removed[key][prefix] = str(removed_at)
                continue
            entry = {"entry": label(net), "comment": str(doc.get("comment") or ""), "added_at": doc.get("added_at")}
            self._active[key][prefix] = entry
            self.entries.append(entry)

    def __bool__(self) -> bool:
        return bool(self._active or self._removed)

    @staticmethod
    def _lookup(table, ip) -> List:
        addr = _address(ip) if table else None
        if addr is None:
            return []
        value = int(addr)
        return [found for (version, shift), prefixes in table.items()
                if version == addr.version and (found := prefixes.get(value >> shift)) is not None]

    def match(self, ip) -> Optional[Dict]:
        found = self._lookup(self._active, ip)
        return found[0] if found else None

    def removed_at(self, ip) -> Optional[str]:
        return max(self._lookup(self._removed, ip), default=None)

    def ignores(self, ip, timestamp: Optional[str]) -> bool:
        if self.match(ip):
            return True
        removed_at = self.removed_at(ip)
        return bool(removed_at and timestamp and timestamp <= removed_at)

    def log_filter(self, ips: Iterable[str]) -> Dict:
        trusted, removed = [], defaultdict(list)
        for ip in ips:
            if self.match(ip):
                trusted.append(ip)
            else:
                removed_at = self.removed_at(ip)
                if removed_at:
                    removed[removed_at].append(ip)
        ignored = [{"ip": {"$in": trusted}}] if trusted else []
        ignored += [{"ip": {"$in": group}, "timestamp": {"$lte": at}} for at, group in removed.items()]
        return {"$nor": ignored} if ignored else {}


def load(db) -> TrustedIps:
    return TrustedIps(db[COLLECTION].find({}))


def _tracked(db, trusted: TrustedIps) -> Dict[str, List]:
    ips = lambda name: [ip for ip in db[name].distinct("ip") if trusted.match(ip)]
    members = {}
    for doc in db["campaigns"].find({}, {"members": 1}):
        found = [ip for ip in doc.get("members") or [] if trusted.match(ip)]
        if found:
            members[doc["_id"]] = found
    return {"alerts": ips("alerts"), "threats": ips("threats"), "campaigns": members}


def impact(db, net) -> Dict[str, int]:
    tracked = _tracked(db, TrustedIps([{"_id": str(net)}]))
    return {
        "alerts": db["alerts"].count_documents({"ip": {"$in": tracked["alerts"]}}) if tracked["alerts"] else 0,
        "threats": len(tracked["threats"]),
        "campaigns": len(tracked["campaigns"]),
    }


def enforce(db, trusted: Optional[TrustedIps] = None) -> Dict[str, int]:
    trusted = load(db) if trusted is None else trusted
    done = {"alerts": 0, "threats": 0, "campaigns": 0}
    if not trusted.entries:
        return done
    tracked = _tracked(db, trusted)
    if tracked["alerts"]:
        done["alerts"] = db["alerts"].delete_many({"ip": {"$in": tracked["alerts"]}}).deleted_count
    if tracked["threats"] or tracked["campaigns"]:
        with changes.batch(db) as at:
            _untrack(db, tracked, at, done)
    return done


def _untrack(db, tracked: Dict, at: str, done: Dict[str, int]) -> None:
    if tracked["threats"]:
        changes.mark_removed(db, "threats", tracked["threats"], at)
        done["threats"] = db["threats"].delete_many({"ip": {"$in": tracked["threats"]}}).deleted_count
    for cid, ips in tracked["campaigns"].items():
        db["campaigns"].update_one({"_id": cid}, {"$pull": {"joined": {"ip": {"$in": ips}}}})
        db["campaigns"].update_one({"_id": cid}, [
            {"$set": {"members": {"$filter": {"input": "$members", "cond": {"$not": [{"$in": ["$$this", ips]}]}}}}},
            {"$set": {"size": {"$size": "$members"}, "updated_at": at}},
        ])
        done["campaigns"] += 1
    if tracked["campaigns"]:
        empty = [doc["_id"] for doc in db["campaigns"].find(
            {"_id": {"$in": list(tracked["campaigns"])}, "size": {"$lt": 2}}, {"_id": 1})]
        changes.mark_removed(db, "campaigns", empty, at)
        db["campaigns"].delete_many({"_id": {"$in": empty}})


def add(db, net, comment: str = "") -> bool:
    current = db[COLLECTION].find_one({"_id": str(net)})
    if current and not current.get("removed_at"):
        if comment:
            db[COLLECTION].update_one({"_id": str(net)}, {"$set": {"comment": comment}})
        return False
    if db[COLLECTION].count_documents({"removed_at": {"$exists": False}}) >= MAX_ENTRIES:
        raise ValueError(f"The list is full ({MAX_ENTRIES} entries): use ranges instead of single addresses")
    db[COLLECTION].replace_one({"_id": str(net)}, {"comment": comment, "added_at": _utc_iso(datetime.now(timezone.utc))},
                               upsert=True)
    return True


def remove(db, net) -> bool:
    result = db[COLLECTION].update_one(
        {"_id": str(net), "removed_at": {"$exists": False}},
        {"$set": {"removed_at": _utc_iso(datetime.now(timezone.utc))}, "$unset": {"comment": "", "added_at": ""}})
    return result.modified_count > 0


def forget_removed(db, before_iso: str) -> None:
    db[COLLECTION].delete_many({"removed_at": {"$lt": before_iso}})


@contextmanager
def _analysis_paused():
    held = []
    deadline = time.monotonic() + LOCK_WAIT
    try:
        for path in LOCKS:
            try:
                handle = os.open(path, os.O_RDONLY)
            except OSError:
                continue
            held.append(handle)
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.2)
        yield
    finally:
        for handle in held:
            os.close(handle)


def _covering(trusted: TrustedIps, net) -> List[str]:
    others = [ipaddress.ip_network(e["entry"]) for e in trusted.entries]
    return [label(o) for o in others if o != net and o.version == net.version and net.subnet_of(o)]


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def main(argv: List[str]) -> int:
    from melissae_config import mongo_uri

    action, args = argv[0], argv[1:]
    try:
        net = parse_entry(args[0] if args else "") if action != "list" else None
        db = MongoClient(mongo_uri(), serverSelectionTimeoutMS=3000)[os.getenv("MONGO_DB", "melissae")]
        if action == "list":
            for entry in sorted(load(db).entries, key=lambda e: str(e["added_at"])):
                print(f"{entry['entry']}|{str(entry['added_at'] or '')[:10]}|{entry['comment'].replace('|', '/')}")
        elif action == "impact":
            found = impact(db, net)
            print(", ".join(_count(found[key], word) for key, word in
                            (("alerts", "alert"), ("threats", "score"), ("campaigns", "campaign link")) if found[key]))
        elif action == "add":
            comment = clean_comment(" ".join(args[1:]))
            if add(db, net, comment):
                with _analysis_paused():
                    enforce(db)
                print(f"{label(net)} is now trusted")
            else:
                print(f"{label(net)} is already trusted" + (": comment updated" if comment else ""))
        elif action == "remove":
            covering = _covering(load(db), net)
            if remove(db, net):
                print(f"{label(net)} is no longer trusted: its new activity counts again" if not covering else
                      f"{label(net)} was removed, but it is still trusted through {', '.join(covering)}")
            elif covering:
                raise ValueError(f"{label(net)} is not in the list itself: it is trusted through {', '.join(covering)}")
            else:
                raise ValueError(f"{label(net)} is not in the list")
    except ValueError as e:
        print(e)
        return 2
    except PyMongoError:
        print("Cannot reach MongoDB. Is the manager started?")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
