#!/usr/bin/env python3

import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from pymongo import MongoClient
from pymongo.errors import PyMongoError

from melissae_config import mongo_uri


def _utc_iso(dt: datetime) -> str:
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _utc_now_iso() -> str:
    return _utc_iso(datetime.now(timezone.utc))


MONGO_URI = mongo_uri()
DB_NAME = os.getenv("MONGO_DB", "melissae")

CERTS_DIR = os.getenv("MELISSAE_CERTS_DIR",
                       os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pki", "ca"))

MANAGER_CERT = os.path.join(CERTS_DIR, "certs", "manager", "manager.crt")
MANAGER_KEY = os.path.join(CERTS_DIR, "certs", "manager", "manager.key")
CA_CERT = os.path.join(CERTS_DIR, "ca.crt")

TIMEOUT = 10
MAX_HEALTH_BYTES = 256 * 1024
MAX_PARALLEL = 16
SENSOR_STATUSES = ("healthy", "degraded")
INSTALL_GRACE = timedelta(minutes=15)


def _text(value, max_len: int = 64):
    if not isinstance(value, str):
        return None
    return "".join(c for c in value if c.isprintable())[:max_len] or None


def _count(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value < 2 ** 53:
        return None
    return int(value)


def _section(data: dict, key: str) -> dict:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def clean_health(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("health report is not a JSON object")
    modules = []
    for m in data.get("modules") if isinstance(data.get("modules"), list) else []:
        if isinstance(m, dict) and _text(m.get("name")):
            modules.append({
                "name": _text(m["name"]),
                "container": _text(m.get("container"), 128),
                "status": "running" if m.get("status") == "running" else "stopped",
            })
    buffer = _section(data, "buffer")
    firewall = _section(data, "egress_firewall")
    state = firewall.get("state")
    disk = _section(data, "disk")
    guard = data.get("storage_guard")
    return {
        "sensor_id": _text(data.get("sensor_id")),
        "status": data.get("status") if data.get("status") in SENSOR_STATUSES else "degraded",
        "uptime_seconds": _count(data.get("uptime_seconds")),
        "version": _text(data.get("version"), 32),
        "modules": modules[:64],
        "buffer": {"pending_logs": _count(buffer.get("pending_logs")),
                   "oldest_pending": _text(buffer.get("oldest_pending"))},
        "egress_firewall": {"state": state if state in ("active", "inactive") else "unknown",
                            "since": _text(firewall.get("since"))},
        "disk": {"free_bytes": _count(disk.get("free_bytes")), "total_bytes": _count(disk.get("total_bytes"))},
        "storage_guard": guard if guard in ("active", "inactive", "unknown") else None,
        "last_push": _text(data.get("last_push")),
        "last_push_status": _text(data.get("last_push_status")),
    }


# Build mTLS SSL context for sensor health checks
def create_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_cert_chain(MANAGER_CERT, MANAGER_KEY)
    ctx.load_verify_locations(CA_CERT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx

def _being_installed(sensor: dict) -> bool:
    status = sensor.get("status")
    if status == "pending":
        return True
    return status == "enrolled" and str(sensor.get("registered_at")) > _utc_iso(
        datetime.now(timezone.utc) - INSTALL_GRACE)


def _abort(sock: ssl.SSLSocket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except (OSError, ValueError):
        pass


# The sensor may be compromised: redirects are not followed, and the timer ends
# a connection that is kept open by sending the answer byte by byte
def _fetch_health(host: str, port: int, ssl_ctx: ssl.SSLContext) -> bytes:
    deadline = time.monotonic() + TIMEOUT
    with socket.create_connection((host, port), timeout=TIMEOUT) as plain, \
            ssl_ctx.wrap_socket(plain, server_hostname=host, do_handshake_on_connect=False) as sock:
        timer = threading.Timer(TIMEOUT, _abort, (sock,))
        timer.daemon = True
        timer.start()
        try:
            sock.do_handshake()
            conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT)
            conn.sock = sock
            conn.request("GET", "/health")
            resp = conn.getresponse()
            if resp.status != 200:
                raise ValueError(f"HTTP {resp.status}")
            raw = resp.read(MAX_HEALTH_BYTES + 1)
        except Exception:
            if time.monotonic() >= deadline:
                raise TimeoutError("health report too slow") from None
            raise
        finally:
            timer.cancel()
    if time.monotonic() >= deadline:
        raise TimeoutError("health report too slow")
    if len(raw) > MAX_HEALTH_BYTES:
        raise ValueError("health report too large")
    return raw


def poll_sensor(sensor: dict, ssl_ctx: ssl.SSLContext) -> dict:
    host = sensor.get("host", "")
    port = sensor.get("health_port", 8444)
    sensor_id = sensor.get("sensor_id", "unknown")

    try:
        data = clean_health(json.loads(_fetch_health(host, int(port), ssl_ctx)))
        # A machine enrolled again under another name still answers for the old one
        if data["sensor_id"] and data["sensor_id"] != _text(sensor_id):
            raise ValueError(f"this address belongs to another sensor: {data['sensor_id']}")
        return {
            "status": data["status"],
            "last_health": data,
            "last_check": _utc_now_iso(),
            "error": None,
        }
    except Exception as e:
        if _being_installed(sensor):
            return {"last_check": _utc_now_iso()}
        print(f"[health_poller] Sensor {sensor_id} ({host}:{port}) unreachable: {e}")
        return {
            "status": "unreachable",
            "last_check": _utc_now_iso(),
            "error": str(e)[:300],
        }

_SENSOR_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def purge_delivered_sensor_keys(db) -> None:
    now_iso = _utc_now_iso()
    try:
        db["enrollment_tokens"].delete_many({"expires_at": {"$lte": now_iso}})
        waiting = {d.get("sensor_id") for d in db["enrollment_tokens"].find({}, {"sensor_id": 1})}
        expired = _utc_iso(datetime.now(timezone.utc) - INSTALL_GRACE)
        useless = db["sensors"].find({"$or": [
            {"status": {"$nin": ["pending", None]}},
            {"status": "pending", "registered_at": {"$lt": expired}},
        ]}, {"sensor_id": 1})
        sensor_ids = [d.get("sensor_id") for d in useless]
    except PyMongoError as e:
        print(f"[health_poller] key cleanup skipped: {e}")
        return

    certs_root = os.path.realpath(os.path.join(CERTS_DIR, "certs"))
    for sensor_id in sensor_ids:
        if not isinstance(sensor_id, str) or not _SENSOR_ID_RE.fullmatch(sensor_id):
            continue
        if sensor_id in waiting or sensor_id == "manager":
            continue
        key_path = os.path.realpath(os.path.join(certs_root, sensor_id, f"{sensor_id}.key"))
        if not key_path.startswith(certs_root + os.sep) or not os.path.isfile(key_path):
            continue
        try:
            os.remove(key_path)
            print(f"[health_poller] removed the private key of sensor {sensor_id}")
        except OSError as e:
            print(f"[health_poller] cannot remove {key_path}: {e}")


def main():
    try:
        client = MongoClient(MONGO_URI)
        db = client[DB_NAME]
        purge_delivered_sensor_keys(db)
        sensors = list(db["sensors"].find({"host": {"$exists": True}}))
    except PyMongoError as e:
        print(f"[health_poller] MongoDB error: {e}")
        return

    if not sensors:
        return

    for path in [MANAGER_CERT, MANAGER_KEY, CA_CERT]:
        if not os.path.isfile(path):
            print(f"[health_poller] Missing cert file: {path}")
            return

    ssl_ctx = create_ssl_context()

    def poll_and_store(sensor: dict) -> None:
        sensor_id = sensor.get("sensor_id", "")
        if not sensor_id:
            return
        try:
            result = poll_sensor(sensor, ssl_ctx)
            db["sensors"].update_one({"sensor_id": sensor_id}, {"$set": result})
        except Exception as e:
            print(f"[health_poller] Update error for {sensor_id}: {e}")

    with ThreadPoolExecutor(max_workers=min(MAX_PARALLEL, len(sensors))) as pool:
        list(pool.map(poll_and_store, sensors))

if __name__ == "__main__":
    main()

