from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from langchain_core.tools import tool
from pymongo.database import Database
from pymongo.errors import PyMongoError

import agent_clues
import skill_catalog
import trusted_ips

DB: Optional[Database] = None
KILLCHAIN_LIMIT: int = 200

_VALID_VERDICTS = {"malicious", "suspicious", "benign"}
_ALLOWED_LOG_FIELDS = {
    "ip", "protocol", "action", "path", "user", "user-agent", "sensor_id", "cve", "status", "kind",
    "client", "bait", "sha256", "file_type",
}
_MAX_LIST = 100
CLUE_EVENTS = 2000
_CLUE_FIELDS = {"_id": 0, "timestamp": 1, "protocol": 1, "action": 1, "path": 1, "user-agent": 1, "kind": 1,
                "client": 1, "sensor_id": 1}


def _as_json(value) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


_UNTRUSTED_OPEN = "<untrusted_honeypot_data>"
_UNTRUSTED_CLOSE = "</untrusted_honeypot_data>"
_UNTRUSTED_TAG_RE = re.compile(r"<\s*/?\s*untrusted_honeypot_data\s*>", re.IGNORECASE)


def _untrusted(text: str) -> str:
    cleaned = _UNTRUSTED_TAG_RE.sub("[tag removed]", text)
    return f"{_UNTRUSTED_OPEN}\n{cleaned}\n{_UNTRUSTED_CLOSE}"


def _trust_notice(ip: str) -> str:
    entry = trusted_ips.load(DB).match(ip)
    if not entry:
        return ""
    comment = f" (operator comment: {entry['comment']})" if entry["comment"] else ""
    return (f"{ip} is on the operator's trusted list through {entry['entry']}{comment}: it belongs to the operator, "
            "so it has no score, no alert and no campaign. Do not present it as an attacker.\n\n")


@tool
def get_global_stats() -> str:
    """Return an overview of the current threat landscape: total tracked IPs,
    counts per verdict (malicious/suspicious/benign), the top source countries,
    the most common MITRE ATT&CK techniques and the most frequently matched
    detection rules. Call this FIRST to understand the big picture."""
    if DB is None:
        return "Database unavailable."
    try:
        threats = list(
            DB["threats"].find(
                {},
                {"_id": 0, "verdict": 1, "geo": 1, "mitre": 1, "rules": 1,
                 "protocol-score": 1},
            )
        )
    except PyMongoError as e:
        return f"Database error: {e}"

    counts = {"malicious": 0, "suspicious": 0, "benign": 0}
    countries: Dict[str, int] = {}
    mitre: Dict[str, int] = {}
    rules: Dict[str, int] = {}
    for t in threats:
        counts[t.get("verdict", "benign")] = counts.get(t.get("verdict", "benign"), 0) + 1
        geo = t.get("geo") or {}
        if geo.get("country"):
            countries[geo["country"]] = countries.get(geo["country"], 0) + 1
        for m in t.get("mitre") or []:
            mitre[m] = mitre.get(m, 0) + 1
        for r in t.get("rules") or []:
            name = f"{r.get('name')} [{r.get('id')}]"
            rules[name] = rules.get(name, 0) + 1

    def top(d: Dict[str, int], n: int) -> Dict[str, int]:
        return dict(sorted(d.items(), key=lambda kv: -kv[1])[:n])

    return _untrusted(_as_json({
        "total_tracked_ips": len(threats),
        "verdict_counts": counts,
        "top_countries": top(countries, 8),
        "top_mitre": top(mitre, 10),
        "top_rules": top(rules, 10),
    }))


@tool
def list_threats(verdict: str = "", limit: int = 20) -> str:
    """List tracked attacker IPs sorted by score (highest first). Optionally
    filter by verdict ("malicious", "suspicious" or "benign"). Returns for each:
    ip, score, verdict, country, isp, asn, as_name, alert_count, mitre, first_seen, last_seen.
    Use this to find which attackers deserve a closer look."""
    if DB is None:
        return "Database unavailable."
    query: Dict = {}
    v = (verdict or "").strip().lower()
    if v in _VALID_VERDICTS:
        query["verdict"] = v
    try:
        lim = max(1, min(int(limit), _MAX_LIST))
    except (TypeError, ValueError):
        lim = 20
    try:
        docs = list(
            DB["threats"]
            .find(query, {"_id": 0})
            .sort("protocol-score", -1)
            .limit(lim)
        )
    except PyMongoError as e:
        return f"Database error: {e}"

    out = []
    for t in docs:
        geo = t.get("geo") or {}
        out.append({
            "ip": t.get("ip"),
            "score": t.get("protocol-score"),
            "verdict": t.get("verdict"),
            "country": geo.get("country"),
            "isp": geo.get("isp"),
            "asn": geo.get("asn"),
            "as_name": geo.get("as_name"),
            "alert_count": t.get("alert_count"),
            "mitre": t.get("mitre", []),
            "first_seen": t.get("first_seen"),
            "last_seen": t.get("last_seen"),
        })
    return _untrusted(_as_json(out))


@tool
def get_threat(ip: str) -> str:
    """Return the full threat record for a single attacker IP: score, verdict,
    geolocation, matched detection rules (id, name, severity, score, count),
    MITRE techniques, tags, sensors that saw it, first/last seen, the campaign
    it belongs to with any score boost, clues that the client is an AI agent,
    and the analyst's note on this IP when the operator wrote one. Use this for a deep
    dive on a specific IP."""
    if DB is None:
        return "Database unavailable."
    try:
        threat = DB["threats"].find_one({"ip": str(ip)}, {"_id": 0})
        note = DB["ip_notes"].find_one({"_id": str(ip)})
        trust = _trust_notice(str(ip))
        clues = agent_clues.agent_clues(list(
            DB["logs"].find({"ip": str(ip)}, _CLUE_FIELDS).sort("timestamp", -1).limit(CLUE_EVENTS))[::-1])
    except PyMongoError as e:
        return f"Database error: {e}"
    body = trust + _untrusted(_as_json(threat) if threat and not trust else f"No threat record found for {ip}.")
    if clues:
        body += "\n\nAI agent clues (declared or measured, no effect on the score):\n" + _untrusted(_as_json(clues))
    if note and note.get("text"):
        body += ("\n\nAnalyst note (written by the operator, trusted, "
                 f"updated {note.get('updated_at', 'unknown')}):\n{note['text']}")
    return body


@tool
def get_killchain(ip: str) -> str:
    """Return the chronological kill-chain of honeypot events observed for a
    specific attacker IP (timestamp, protocol, action, path, user, user-agent,
    kind, cve, sensor). Returns the most recent events when there are too many.
    Use this to understand exactly what an attacker did, step by step."""
    if DB is None:
        return "Database unavailable."
    try:
        logs = list(
            DB["logs"]
            .find(
                {"ip": str(ip)},
                {"_id": 0, "timestamp": 1, "date": 1, "hour": 1, "protocol": 1,
                 "action": 1, "path": 1, "user": 1, "user-agent": 1,
                 "kind": 1, "cve": 1, "client": 1, "bait": 1, "sensor_id": 1,
                 "sha256": 1, "size": 1, "file_type": 1},
            )
            .sort("timestamp", -1)
            .limit(KILLCHAIN_LIMIT)
        )
        logs.reverse()
        trust = _trust_notice(str(ip))
    except PyMongoError as e:
        return f"Database error while reading kill-chain: {e}"

    if not logs:
        return _untrusted(f"No raw events found for {ip}.")

    lines: List[str] = []
    for entry in logs:
        ts = entry.get("timestamp") or f"{entry.get('date', '')} {entry.get('hour', '')}".strip()
        parts = [str(ts), entry.get("protocol", "other"), entry.get("action", "")]
        if entry.get("kind"):
            parts.append(f"kind={entry['kind']}")
        if entry.get("cve"):
            parts.append(f"cve={entry['cve']}")
        if entry.get("client"):
            parts.append(f"client={entry['client']}")
        if entry.get("bait"):
            parts.append(f"bait={entry['bait']}")
        if entry.get("sha256"):
            parts.append(f"file={entry.get('file_type')}, {entry.get('size')} bytes, sha256={entry['sha256']}")
        if entry.get("sensor_id"):
            parts.append(f"sensor={entry['sensor_id']}")
        if entry.get("path"):
            parts.append(f"path={entry['path']}")
        if entry.get("user"):
            parts.append(f"user={entry['user']}")
        if entry.get("user-agent"):
            parts.append(f"ua={entry['user-agent']}")
        lines.append(" | ".join(str(p) for p in parts if p))
    return trust + _untrusted("\n".join(lines))


@tool
def get_recent_alerts(limit: int = 30) -> str:
    """Return the most recent detection alerts across the whole platform
    (rule id/name, severity, score, ip, sensor, MITRE, created_at). Use this to
    see what is firing right now."""
    if DB is None:
        return "Database unavailable."
    try:
        lim = max(1, min(int(limit), _MAX_LIST))
    except (TypeError, ValueError):
        lim = 30
    try:
        docs = list(
            DB["alerts"]
            .find(
                {},
                {"_id": 0, "rule_id": 1, "rule_name": 1, "severity": 1,
                 "score": 1, "ip": 1, "sensor_id": 1, "mitre": 1, "created_at": 1},
            )
            .sort("created_at", -1)
            .limit(lim)
        )
    except PyMongoError as e:
        return f"Database error: {e}"
    return _untrusted(_as_json(docs))


@tool
def search_logs(field: str, value: str, limit: int = 25) -> str:
    """Search raw honeypot logs by an exact field match and return matching
    events. Allowed fields: ip, protocol, action, path, user, user-agent,
    sensor_id, cve, status (HTTP code), kind ("command" for shell commands, "file" for a
    dropped file, "lure" for a lure file read on the web decoy, "bait" for a
    login with the bait account), sha256, file_type. Use this to investigate a specific indicator (e.g. a username, a
    URL path or a protocol)."""
    if DB is None:
        return "Database unavailable."
    f = (field or "").strip().lower()
    if f not in _ALLOWED_LOG_FIELDS:
        return f"Field '{field}' is not searchable. Allowed: {sorted(_ALLOWED_LOG_FIELDS)}"
    try:
        lim = max(1, min(int(limit), _MAX_LIST))
    except (TypeError, ValueError):
        lim = 25
    try:
        query_value = str(value).strip()
        if f == "status" and query_value.isdigit():
            criteria = {f: {"$in": [int(query_value), query_value]}}
        else:
            criteria = {f: query_value}
        docs = list(
            DB["logs"]
            .find(
                criteria,
                {"_id": 0, "timestamp": 1, "ip": 1, "protocol": 1, "action": 1,
                 "path": 1, "user": 1, "user-agent": 1, "sensor_id": 1, "cve": 1, "status": 1, "kind": 1,
                 "client": 1, "bait": 1, "sha256": 1, "size": 1, "file_type": 1},
            )
            .sort("timestamp", -1)
            .limit(lim)
        )
        trusted = trusted_ips.load(DB)
    except PyMongoError as e:
        return f"Database error: {e}"
    if not docs:
        return _untrusted(f"No logs found for {f}={value}.")
    for doc in docs:
        if trusted.match(doc.get("ip")):
            doc["trusted_by_operator"] = True
    return _untrusted(_as_json(docs))


@tool
def get_sensors() -> str:
    """Return the list of registered honeypot sensors and their health status
    (sensor_id, status, last_seen = last log push, last health check, running
    modules, log buffer, egress firewall). Use this to know where the activity
    is coming from across the deployment."""
    if DB is None:
        return "Database unavailable."
    try:
        docs = list(
            DB["sensors"].find(
                {},
                {"_id": 0, "sensor_id": 1, "status": 1, "host": 1, "last_push": 1,
                 "last_check": 1, "registered_at": 1, "last_health": 1, "error": 1},
            )
        )
    except PyMongoError as e:
        return f"Database error: {e}"
    out = []
    for d in docs:
        health = d.get("last_health") or {}
        out.append({
            "sensor_id": d.get("sensor_id"),
            "status": d.get("status"),
            "host": d.get("host"),
            "last_seen": d.get("last_push"),
            "last_check": d.get("last_check"),
            "registered_at": d.get("registered_at"),
            "version": health.get("version"),
            "modules": [
                {"name": m.get("name"), "status": m.get("status")}
                for m in (health.get("modules") or []) if isinstance(m, dict)
            ],
            "buffer": health.get("buffer"),
            "egress_firewall": (health.get("egress_firewall") or {}).get("state"),
            "disk": health.get("disk"),
            "storage_guard": health.get("storage_guard"),
            "error": d.get("error"),
        })
    return _untrusted(_as_json(out))


@tool
def get_log_overview(top_ips: int = 15) -> str:
    """Summarize the RAW `logs` collection — the ground-truth SUPERSET of every
    event the sensors captured, including sources not (yet) scored into `threats`.
    Returns total events, the number of DISTINCT source IPs actually seen, a
    per-protocol breakdown, a per-sensor breakdown, and the busiest source IPs
    (each flagged `tracked_in_threats` true/false, and `trusted_by_operator` for
    the operator's own addresses, which are never scored). Use this in briefings and
    whenever you need to know what the sensors have truly seen — never rely on
    `threats` or `total_tracked_ips` alone to judge how much activity exists or
    whether a sensor is silent."""
    if DB is None:
        return "Database unavailable."
    try:
        n = max(1, min(int(top_ips), 50))
    except (TypeError, ValueError):
        n = 15
    try:
        logs = DB["logs"]
        total = logs.estimated_document_count()
        by_protocol = list(logs.aggregate([
            {"$group": {"_id": "$protocol", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
        ]))
        by_sensor = list(logs.aggregate([
            {"$group": {"_id": "$sensor_id", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
        ]))
        top = list(logs.aggregate([
            {"$group": {
                "_id": "$ip",
                "events": {"$sum": 1},
                "protocols": {"$addToSet": "$protocol"},
                "sensors": {"$addToSet": "$sensor_id"},
            }},
            {"$sort": {"events": -1}},
            {"$limit": n},
        ]))
        trusted = trusted_ips.load(DB)
        distinct_ips = trusted_seen = 0
        for row in logs.aggregate([{"$group": {"_id": "$ip"}}]):
            distinct_ips += 1
            trusted_seen += bool(trusted.match(row["_id"]))
    except PyMongoError as e:
        return f"Database error: {e}"

    try:
        tracked = set(DB["threats"].distinct("ip"))
    except PyMongoError:
        tracked = set()

    return _untrusted(_as_json({
        "total_events": total,
        "distinct_source_ips": distinct_ips,
        "tracked_in_threats": len(tracked),
        "untracked_source_ips": max(distinct_ips - trusted_seen - len(tracked), 0),
        "trusted_source_ips": trusted_seen,
        "by_protocol": {(d.get("_id") or "unknown"): d["count"] for d in by_protocol},
        "by_sensor": {(d.get("_id") or "unknown"): d["count"] for d in by_sensor},
        "top_source_ips": [
            {
                "ip": d.get("_id"),
                "events": d["events"],
                "protocols": [p for p in (d.get("protocols") or []) if p],
                "sensors": [a for a in (d.get("sensors") or []) if a],
                "tracked_in_threats": d.get("_id") in tracked,
                "trusted_by_operator": bool(trusted.match(d.get("_id"))),
            }
            for d in top
        ],
    }))


_CAMPAIGN_REF_RE = re.compile(r"^#?\s*(\d{1,9})$")


def _campaign_verdicts(ids: List[int]) -> Dict[int, Dict]:
    out: Dict[int, Dict] = {cid: {"malicious": 0, "suspicious": 0, "benign": 0, "max_score": 0} for cid in ids}
    if not ids or DB is None:
        return out
    for row in DB["threats"].aggregate([
        {"$match": {"campaign.id": {"$in": ids}}},
        {"$group": {"_id": {"cid": "$campaign.id", "verdict": "$verdict"},
                    "count": {"$sum": 1}, "max_score": {"$max": "$protocol-score"}}},
    ]):
        key = row.get("_id") or {}
        entry = out.get(key.get("cid"))
        if entry is None:
            continue
        if key.get("verdict") in ("malicious", "suspicious", "benign"):
            entry[key["verdict"]] += int(row.get("count") or 0)
        entry["max_score"] = max(entry["max_score"], int(row.get("max_score") or 0))
    return out


def _campaign_status(doc: Dict) -> str:
    def parse(value):
        if not isinstance(value, str) or not value:
            return None
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    now = datetime.now(timezone.utc)
    created, last = parse(doc.get("created_at")), parse(doc.get("last_seen"))
    if created and now - created < timedelta(hours=24):
        return "new"
    if last and now - last < timedelta(hours=24):
        return "active"
    if last and now - last > timedelta(days=7):
        return "dormant"
    return "quiet"


@tool
def list_campaigns(limit: int = 20) -> str:
    """List attacker campaigns: groups of IPs that Melissae linked automatically
    because they shared strong behaviour (same payload host or URL, identical
    shell script, same credential dictionary, same tooling). Returns, newest
    activity first: campaign id, name, member count, kill-chain stage, status
    (new, active, quiet, dormant), link confidence, framework attribution,
    members that joined in the last 24 hours, verdict counts and top score of
    the members, first/last seen, protocols and the main evidence. Use this for
    "is there a botnet / a coordinated campaign"."""
    if DB is None:
        return "Database unavailable."
    try:
        n = max(1, min(int(limit), _MAX_LIST))
    except (TypeError, ValueError):
        n = 20
    try:
        docs = list(DB["campaigns"].find(
            {}, {"name": 1, "size": 1, "stage": 1, "first_seen": 1, "last_seen": 1, "created_at": 1,
                 "protocols": 1, "sensors": 1, "evidence": {"$slice": 3}, "cohesion": 1,
                 "attribution": 1, "joined_24h": 1},
        ).sort([("last_seen", -1), ("_id", 1)]).limit(n))
        total = DB["campaigns"].count_documents({})
        meta = DB["meta"].find_one({"_id": "campaigns"}) or {}
        verdicts = _campaign_verdicts([d["_id"] for d in docs])
    except PyMongoError as e:
        return f"Database error: {e}"
    if not docs:
        return _untrusted(_as_json({
            "campaigns": [], "total": 0, "last_clustering": meta.get("last_run_at"),
            "note": "No campaign: no group of attackers shares enough distinctive behaviour yet.",
        }))
    return _untrusted(_as_json({
        "total": total,
        "shown": len(docs),
        "last_clustering": meta.get("last_run_at"),
        "window_days": meta.get("lookback_days"),
        "campaigns": [{
            "id": d["_id"],
            "name": d.get("name"),
            "members": d.get("size"),
            "stage": d.get("stage"),
            "status": _campaign_status(d),
            "link_confidence": (d.get("cohesion") or {}).get("level"),
            "attribution": d.get("attribution"),
            "joined_last_24h": d.get("joined_24h") or 0,
            "first_seen": d.get("first_seen"),
            "last_seen": d.get("last_seen"),
            "protocols": d.get("protocols") or [],
            "sensors": d.get("sensors") or [],
            "verdicts": verdicts.get(d["_id"]),
            "evidence": [f"{e.get('label')}: {e.get('display') or e.get('value')} "
                         f"({e.get('members')} members, {e.get('strength')})" for e in (d.get("evidence") or [])],
        } for d in docs],
    }))


def _campaign_moved_to(cid: int) -> Optional[int]:
    meta = DB["meta"].find_one({"_id": "campaigns"}, {"moved": 1}) or {}
    moves = {r.get("id"): r.get("into") for r in meta.get("moved") or [] if isinstance(r, dict)}
    target, seen = cid, set()
    while target in moves and target not in seen:
        seen.add(target)
        target = moves[target]
    if target == cid or not DB["campaigns"].find_one({"_id": target}, {"_id": 1}):
        return None
    return target


@tool
def get_campaign(campaign: str) -> str:
    """Return the full record of one attacker campaign, given its id (e.g. "12"
    or "#12") or the IP of any member. Includes why the members are linked
    (each shared trait with its strength and how many members share it), the
    typical commands, payload URLs/domains/IPs, usernames tried, HTTP
    user-agents and paths, timeline bounds, the detection rules and MITRE
    techniques the members triggered, the framework attribution (e.g. ARTEX),
    the link confidence, the shell command pace, how the campaign evolved
    (merges, splits, size history, members joined recently), and the members
    with their verdict, score (and campaign score boost) and country. Use this
    to explain a campaign or to check whether an IP belongs to one."""
    if DB is None:
        return "Database unavailable."
    ref = str(campaign or "").strip()
    match = _CAMPAIGN_REF_RE.match(ref)
    query = {"_id": int(match.group(1))} if match else {"members": ref}
    try:
        doc = DB["campaigns"].find_one(query)
        if not doc and match:
            target = _campaign_moved_to(int(match.group(1)))
            if target is not None:
                return _untrusted(f"Campaign #{match.group(1)} no longer exists: its members were merged into "
                                  f"campaign #{target}. Call get_campaign(\"{target}\") for its record.")
        if not doc:
            return _untrusted(f"No campaign found for {ref!r}." if ref else "Provide a campaign id or member IP.")
        members = [ip for ip in (doc.get("members") or []) if isinstance(ip, str)]
        threats = list(DB["threats"].find(
            {"ip": {"$in": members}},
            {"_id": 0, "ip": 1, "protocol-score": 1, "base-score": 1, "verdict": 1,
             "geo.country": 1, "campaign.boost": 1, "last_seen": 1},
        ).sort([("protocol-score", -1), ("ip", 1)]).limit(50))
        verdicts = _campaign_verdicts([doc["_id"]]).get(doc["_id"])
    except PyMongoError as e:
        return f"Database error: {e}"
    return _untrusted(_as_json({
        "id": doc["_id"],
        "name": doc.get("name"),
        "members": len(members),
        "stage": doc.get("stage"),
        "members_per_stage": doc.get("stages") or {},
        "status": _campaign_status(doc),
        "created_at": doc.get("created_at"),
        "link_confidence": doc.get("cohesion"),
        "attribution": doc.get("attribution"),
        "detections": [{"rule": d.get("id"), "name": d.get("name"), "severity": d.get("severity"),
                        "members": d.get("members")} for d in (doc.get("detections") or [])[:12]],
        "mitre_techniques": [{"technique": t.get("value"), "members": t.get("members")}
                             for t in (doc.get("techniques") or [])[:15]],
        "shell_pace": doc.get("pace"),
        "lineage": (doc.get("lineage") or [])[-10:],
        "size_history": (doc.get("history") or [])[-15:],
        "joined_last_24h": doc.get("joined_24h") or 0,
        "first_seen": doc.get("first_seen"),
        "last_seen": doc.get("last_seen"),
        "events": doc.get("events"),
        "protocols": doc.get("protocols") or [],
        "sensors": doc.get("sensors") or [],
        "activity": doc.get("activity") or {},
        "verdicts": verdicts,
        "evidence": [{"trait": e.get("label"), "value": e.get("display") or e.get("value"),
                      "strength": e.get("strength"), "members_sharing": e.get("members"),
                      "seen_outside_campaign": e.get("seen_outside")}
                     for e in (doc.get("evidence") or [])[:15]],
        "typical_commands": [{"command": c.get("command"), "members": c.get("members")}
                             for c in (doc.get("commands") or [])[:10]],
        "iocs": {k: [i.get("value") for i in ((doc.get("iocs") or {}).get(k) or [])[:20]]
                 for k in ("urls", "domains", "ips")}
        | {"files": [{"sha256": f.get("value"), "name": f.get("name"), "type": f.get("type"),
                      "members": f.get("members")} for f in ((doc.get("iocs") or {}).get("files") or [])[:20]]},
        "usernames": [u.get("value") for u in (doc.get("users") or [])[:15]],
        "user_agents": [u.get("value") for u in (doc.get("user_agents") or [])[:5]],
        "http_paths": [p.get("value") for p in (doc.get("paths") or [])[:10]],
        "top_members": [{
            "ip": t.get("ip"),
            "verdict": t.get("verdict"),
            "score": t.get("protocol-score"),
            "base_score": t.get("base-score", t.get("protocol-score")),
            "campaign_boost": (t.get("campaign") or {}).get("boost", 0),
            "country": (t.get("geo") or {}).get("country"),
            "last_seen": t.get("last_seen"),
        } for t in threats],
        "members_listed": f"{len(threats)} of {len(members)} (highest scores first)",
    }))


# Skills are loaded on demand so the system prompt only carries a short index
SKILLS_DIR = Path(__file__).resolve().parent / "skills"


def _tool_descriptions() -> Dict[str, str]:
    return {name: t.description or "" for name, t in TOOLS_BY_NAME.items()}


def skill_names() -> List[str]:
    return [p.stem for p in skill_catalog.skill_paths(SKILLS_DIR)]


def skills_index() -> str:
    lines = []
    for path in skill_catalog.skill_paths(SKILLS_DIR):
        try:
            meta = skill_catalog.skill_meta(path.stem, path.read_text(encoding="utf-8"))
        except OSError:
            continue
        lines.append(f"- `{meta['name']}` — {meta['summary'] or '(no description)'}")
    return "\n".join(lines) if lines else "(no skills available)"


@tool
def get_skill(name: str) -> str:
    """Load the full step-by-step procedure for one of Inspektor's named skills,
    then follow it. Call this before acting on any task that matches a skill in
    the system-prompt skill index; its available names are listed there."""
    key = (name or "").strip().lower().replace(" ", "-")
    if not key:
        return f"Provide a skill name. Available: {', '.join(skill_names())}"
    if not skill_catalog.SKILL_NAME_RE.match(key) or key not in skill_names():
        return f"Unknown skill '{name}'. Available: {', '.join(skill_names())}"
    try:
        text = skill_catalog.read_skill(SKILLS_DIR, key)
        return skill_catalog.expand_tool_refs(text, _tool_descriptions()).strip()
    except OSError as e:
        return f"Could not load skill '{name}': {e}"


TOOLS = [
    get_global_stats,
    list_threats,
    get_threat,
    get_killchain,
    get_recent_alerts,
    search_logs,
    get_sensors,
    get_log_overview,
    list_campaigns,
    get_campaign,
    get_skill,
]

TOOLS_BY_NAME = {t.name: t for t in TOOLS}
