#!/usr/bin/env python3
"""Connection from the manager to the control port of a sensor."""

import argparse
import hashlib
import http.client
import json
import socket
import ssl
import sys
import threading
import time
from typing import Optional, Tuple

ANSWER_MAX_BYTES = 256 * 1024


# The sensor shows its certificate only to who asks for this name: it holds the name
# of the sensor and of the authority, that any scan of the internet would collect
def control_name(ca_cert: str, sensor_id: str) -> str:
    with open(ca_cert, encoding="ascii") as f:
        authority = ssl.PEM_cert_to_DER_cert(f.read().strip())
    digest = hashlib.sha256(b"control|" + authority + b"|" + sensor_id.encode()).hexdigest()
    return f"{digest[:32]}.internal"


# The certificate is checked against the name of the sensor, not against its address
def create_ssl_context(cert: str, key: str, ca_cert: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca_cert)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _peer_name(sock: ssl.SSLSocket) -> str:
    for rdn in (sock.getpeercert() or {}).get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return ""


def _abort(sock: ssl.SSLSocket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except (OSError, ValueError):
        pass


# The sensor may be compromised: redirects are not followed, and the timer ends
# a connection that is kept open by sending the answer byte by byte
def ask(host: str, port: int, sensor_id: str, ca_cert: str, ssl_ctx: ssl.SSLContext, method: str, path: str,
        body: Optional[bytes] = None, timeout: float = 10, connect_timeout: float = 10) -> Tuple[int, bytes]:
    name = control_name(ca_cert, sensor_id)
    deadline = time.monotonic() + timeout
    with socket.create_connection((host, port), timeout=min(timeout, connect_timeout)) as plain:
        plain.settimeout(timeout)
        with ssl_ctx.wrap_socket(plain, server_hostname=name, do_handshake_on_connect=False) as sock:
            timer = threading.Timer(timeout, _abort, (sock,))
            timer.daemon = True
            timer.start()
            try:
                sock.do_handshake()
                # A machine enrolled again under another name still answers for the old one
                if _peer_name(sock) != sensor_id:
                    raise ValueError(f"this address belongs to another sensor: {_peer_name(sock)[:64]!r}")
                conn = http.client.HTTPSConnection(host, port, timeout=timeout)
                conn.sock = sock
                conn.request(method, path, body, {"Content-Type": "application/json"} if body else {})
                resp = conn.getresponse()
                raw = resp.read(ANSWER_MAX_BYTES + 1)
            except Exception:
                if time.monotonic() >= deadline:
                    raise TimeoutError("the sensor answers too slowly") from None
                raise
            finally:
                timer.cancel()
    if time.monotonic() >= deadline:
        raise TimeoutError("the sensor answers too slowly")
    if len(raw) > ANSWER_MAX_BYTES:
        raise ValueError("the answer of the sensor is too large")
    return resp.status, raw


# Prints the answer, then the HTTP status on a line of its own: 000 without an answer
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Sends a command to a sensor")
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--sensor", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--cacert", required=True)
    ap.add_argument("action")
    ap.add_argument("module")
    args = ap.parse_args(argv)
    body = json.dumps({"action": args.action, "module": args.module, "sensor_id": args.sensor}).encode()
    try:
        status, raw = ask(args.host, args.port, args.sensor, args.cacert,
                          create_ssl_context(args.cert, args.key, args.cacert), "POST", "/command", body, timeout=100)
    except (OSError, ValueError, http.client.HTTPException) as e:
        print(f"{e}\n000")
        return 1
    print(f"{raw.decode('utf-8', 'replace')}\n{status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
