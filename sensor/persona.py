#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from lures import DATABASE_LURES, LURES, SITE_LURES, STACKS, Application, build, random_application, read_application
from pages import SIGN_IN_SITES, WEB_SITES, Form, read_form, render_site

PERSONA_KEYS = (
    "SHELL_HOSTNAME", "SHELL_USER", "SHELL_PASSWORD", "BAIT_USER", "BAIT_PASSWORD",
    "FTP_USER", "FTP_PASSWORD", "FTP_PASV_MIN", "FTP_PASV_MAX", "FTP_PASV_ADDRESS",
    "MYSQL_USER", "MYSQL_PASSWORD", "REDIS_PASSWORD",
    "WEB_SITE", "WEB_BRAND", "WEB_LURE", "APP_STACK", "APP_DATABASE", "APP_USER", "APP_PASSWORD",
    "PERSONA_SEED", "LOGS_ROOT", "SHELL_SUBNET", "SHELL_SPOOL",
)
APP_KEYS = ("APP_STACK", "APP_DATABASE", "APP_USER", "APP_PASSWORD")

STABLE_KEYS = {"LOGS_ROOT", "BAIT_USER", "BAIT_PASSWORD"}

SHELL_ACCOUNTS: Tuple[Tuple[str, str], ...] = (
    ("admin", "admin123"), ("admin", "password"), ("admin", "Admin@123"), ("user", "user123"),
    ("user", "password1"), ("test", "test123"), ("test", "123456"), ("guest", "guest"),
    ("support", "support123"), ("oracle", "oracle"), ("postgres", "postgres"), ("deploy", "deploy"),
    ("git", "git123"), ("dev", "dev123"), ("operator", "operator"), ("server", "server123"),
    ("www", "www123"), ("backup", "backup123"), ("monitor", "monitor"), ("ubnt", "ubnt"),
    ("pi", "raspberry"), ("jenkins", "jenkins"), ("ansible", "ansible"), ("devops", "devops123"),
    ("admin", "123456"), ("admin", "1234"), ("admin", "admin1"), ("admin", "qwerty123"), ("admin", "P@ssw0rd"),
    ("user", "user"), ("user", "123456"), ("user", "1234"), ("test", "test"), ("test", "test1"),
    ("test", "password"), ("guest", "guest123"), ("guest", "123456"), ("support", "support"),
    ("oracle", "oracle123"), ("postgres", "postgres123"), ("postgres", "123456"), ("deploy", "deploy123"),
    ("git", "git"), ("dev", "123456"), ("developer", "developer"), ("hadoop", "hadoop"), ("tomcat", "tomcat"),
    ("nagios", "nagios"), ("zabbix", "zabbix"), ("minecraft", "minecraft"), ("steam", "steam123"),
    ("student", "student"), ("vagrant", "vagrant"), ("centos", "centos123"), ("elastic", "elastic"),
    ("docker", "docker"), ("webadmin", "webadmin"), ("sysadmin", "sysadmin"), ("teamspeak", "teamspeak"),
)
FTP_ACCOUNTS: Tuple[Tuple[str, str], ...] = (
    ("ftp", "ftp123"), ("ftpuser", "123456"), ("ftpuser", "ftpuser"), ("upload", "upload"),
    ("backup", "backup"), ("www", "www"), ("web", "web123"), ("files", "files123"),
    ("ftpadmin", "ftpadmin"), ("data", "data123"), ("share", "share123"), ("transfer", "transfer"),
    ("ftp", "ftp"), ("ftpuser", "password"), ("ftpuser", "ftpuser123"), ("ftpadmin", "admin123"),
    ("upload", "upload123"), ("uploader", "uploader"), ("webmaster", "webmaster"), ("web", "web"),
    ("site", "site123"), ("public", "public"), ("scanner", "scanner"), ("camera", "camera"), ("print", "print123"),
    ("export", "export"), ("reports", "reports"), ("media", "media123"), ("wordpress", "wordpress"),
)
MYSQL_ACCOUNTS: Tuple[Tuple[str, str], ...] = (
    ("root", "root"), ("root", "123456"), ("root", "password"), ("root", "root123"), ("root", "mysql"),
    ("root", "toor"), ("root", "12345678"), ("root", "admin"), ("root", "qwerty"), ("root", "1234"),
    ("root", "Root@123"), ("root", "abc123"), ("root", "P@ssw0rd"), ("root", "admin123"), ("admin", "admin"),
    ("admin", "admin123"), ("admin", "password"), ("mysql", "mysql"), ("dba", "dba123"), ("db", "db123"),
    ("root", "12345"), ("root", "123456789"), ("root", "111111"), ("root", "123123"), ("root", "root1234"),
    ("root", "rootroot"), ("root", "Password1"), ("root", "Passw0rd"), ("root", "mysql123"), ("root", "pass"),
    ("root", "test"), ("root", "master"), ("root", "letmein"), ("root", "1qaz2wsx"), ("root", "Admin@123"),
    ("root", "changeme"), ("admin", "123456"), ("admin", "1234"), ("mysql", "123456"), ("dbadmin", "dbadmin"),
    ("dbuser", "dbuser"), ("test", "test"), ("user", "user"), ("backup", "backup"),
)
RETIRED = {("user", "admin"), ("admin", "telnet"), ("ftpuser", "ftppass")}
RESERVED_USERS = {"root", "ubuntu", "syslog", "daemon", "nobody", "sshd", "www-data", "ftp-data",
                  "adm", "tty", "utmp", "shadow"}

_ROLES = ("web", "app", "api", "db", "backup", "files", "mail", "git", "ci", "mon", "proxy", "dev",
          "prod", "stage", "vpn", "nas", "cloud", "node", "www", "sql", "cache", "ftp", "build", "log", "auth",
          "gw", "edge", "worker", "core", "media", "shop", "crm", "erp", "docs", "intra", "test", "data", "lb")
_NAMES = ("atlas", "orion", "hermes", "phoenix", "nova", "vega", "titan", "apollo", "lynx", "falcon",
          "cobalt", "onyx", "zephyr", "kestrel", "juniper", "sierra", "delta", "aurora", "ares", "athena",
          "calypso", "castor", "pollux", "draco", "gemini", "helios", "icarus", "janus", "kronos", "luna",
          "mercury", "neptune", "pandora", "rigel", "saturn", "selene", "sirius", "triton", "vulcan", "zeus")
_REGIONS = ("fra1", "ams3", "lon1", "nyc1", "nyc3", "sfo3", "sgp1", "tor1", "blr1", "ams2", "nyc2", "syd1", "atl1",
            "sfo2")
_HETZNER = ("fsn1", "nbg1", "hel1", "ash", "hil", "sin")
_SITES = ("par", "fra", "ams", "lon", "mad", "mil", "waw", "ber", "zrh", "dub", "nyc", "iad", "sfo", "sin", "tyo")
_MOODS = ("vibrant", "eager", "quirky", "elastic", "stoic", "festive", "jolly", "pensive", "brave", "cool",
          "recursing", "happy", "silly", "busy", "gallant", "sharp")

_BRAND_A = ("North", "Blue", "Silver", "Red", "Green", "Bright", "Clear", "Iron", "Stone", "Oak",
            "Summit", "Harbor", "Pine", "River", "Cedar", "Granite", "Maple", "Coastal", "Amber", "Birch",
            "Copper", "Crystal", "Eagle", "East", "Elm", "Ever", "Falcon", "Forest", "Golden", "Grand", "High",
            "Lake", "Linden", "Moor", "Ocean", "Quartz", "Sand", "South", "Spring", "Swift", "West", "Winter")
_BRAND_B = ("wind", "peak", "field", "bridge", "gate", "line", "point", "brook", "ridge", "vale",
            "stone", "crest", "mark", "haven", "port", "light", "bay", "bank", "bourne", "cliff", "dale", "ford",
            "forge", "glen", "grove", "hill", "holm", "land", "mere", "mill", "shore", "side", "ward", "way", "well",
            "wood", "worth")
_BRAND_C = ("Logistics", "Consulting", "Systems", "Partners", "Solutions", "Group", "Engineering",
            "Services", "Labs", "Industries", "Networks", "Holdings", "Advisory", "Analytics", "Automation",
            "Capital", "Components", "Digital", "Distribution", "Energy", "Freight", "Instruments", "Insurance",
            "Interiors", "Manufacturing", "Medical", "Packaging", "Software", "Supply", "Technologies")
_BRAND_X = ("Al", "Bel", "Cal", "Cor", "Dor", "El", "Fen", "Gal", "Hel", "Jor", "Kel", "Lum", "Mar", "Nor", "Or",
            "Pel", "Quin", "Ral", "Sel", "Tor", "Ul", "Ver", "Wex", "Yor", "Zan")
_BRAND_Y = ("anta", "aro", "avis", "axo", "ella", "endis", "entia", "eron", "exis", "ico", "idian", "imus", "inta",
            "isca", "ito", "ivo", "olis", "onix", "ora", "osta", "ovia", "udia", "una", "urion", "yra")
BAIT_ROLES = ("ansible", "automation", "deploy", "maint", "ops", "provision", "runner", "sync", "backup", "builder",
              "cicd", "gitops", "infra", "jobs", "orchestr", "patching", "puppet", "release", "rollout", "salt",
              "scheduler", "transfer")
BAIT_FORMS = ("svc-{role}{n}", "svc_{role}{n}", "{role}-{n}", "{role}_{n}", "s-{role}{n}", "{role}-{site}{n}",
              "{role}_{site}_{n}", "app-{role}-{n}", "{site}-{role}{n}", "sa-{role}-{n}", "{role}{site}{n}",
              "tech_{role}{n}", "{role}-{letters}{n}", "x-{role}{n}")
BAIT_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

LOGS_ROOTS = ("/srv/docker/log", "/srv/data/logs", "/srv/app/log", "/opt/stack/log",
              "/var/lib/stack/log", "/data/log", "/srv/compose/logs", "/opt/docker/logs", "/opt/data/log",
              "/opt/apps/logs", "/srv/stacks/log", "/srv/containers/log", "/data/docker/logs", "/data/apps/log",
              "/var/lib/apps/logs", "/opt/services/log", "/mnt/data/logs", "/srv/prod/log")

PASV_SPANS = (8, 10, 12, 15, 16, 20)
PASV_LOW, PASV_HIGH = 30000, 60000
# The networks that Docker itself hands out, in its order: any other one, or the same
# on every sensor, is what a visitor of a shell would notice first
SHELL_BRIDGE = "melissae-sh0"
ROUTES = Path("/proc/net/route")
SUBNETS = tuple([f"172.{n}.0.0/16" for n in range(18, 32)] + [f"192.168.{n}.0/20" for n in range(0, 256, 16)])
# The folder of the records inside the shells: its name shows in the list of the mounts
SPOOLS = tuple(f"{a}{b}" for a in ("queue", "archive", "relay", "work", "out", "store", "batch", "hold", "main", "remote",
                                   "local", "fwd", "ship", "keep", "disk", "tmpq")
               for b in ("", "s", "-1", "01", "-a", "-old", "d"))


def _pick(seq):
    return seq[secrets.randbelow(len(seq))]


def _text(size: int, alphabet: str) -> str:
    return "".join(_pick(alphabet) for _ in range(size))


def random_hostname() -> str:
    n, m = secrets.randbelow(20) + 1, secrets.randbelow(4) + 1
    role, name, hexa = _pick(_ROLES), _pick(_NAMES), "0123456789abcdef"
    year, month, day = secrets.randbelow(3) + 2023, secrets.randbelow(12) + 1, secrets.randbelow(28) + 1
    return _pick((
        lambda: f"srv-{role}-{n:02d}",
        lambda: f"{role}{n:02d}",
        lambda: f"ip-10-{secrets.randbelow(256)}-{secrets.randbelow(256)}-{secrets.randbelow(254) + 1}",
        lambda: f"ip-172-31-{secrets.randbelow(96)}-{secrets.randbelow(250) + 4}",
        lambda: f"vmi{secrets.randbelow(9_000_000) + 1_000_000}",
        lambda: f"{name}-{n:02d}",
        lambda: name,
        lambda: f"ubuntu-s-{_pick(('1vcpu-1gb', '1vcpu-2gb', '2vcpu-2gb', '2vcpu-4gb'))}-{_pick(_REGIONS)}-{m:02d}",
        lambda: f"ubuntu-{_pick((2, 4, 8))}gb-{_pick(_HETZNER)}-{m}",
        lambda: f"vps-{_text(8, hexa)}",
        lambda: f"ns{secrets.randbelow(900_000) + 3_000_000}",
        lambda: f"{role}-{_pick(_SITES)}-{n:02d}",
        lambda: f"{_pick(_SITES)}-{role}{m}",
        lambda: f"{_pick(('prod', 'stg', 'dev', 'int'))}-{role}-{m}",
        lambda: f"instance-{year}{month:02d}{day:02d}-{secrets.randbelow(24):02d}{secrets.randbelow(60):02d}",
        lambda: f"VM-{secrets.randbelow(32)}-{secrets.randbelow(250) + 2}-ubuntu",
        lambda: f"scw-{_pick(_MOODS)}-{name}",
        lambda: f"ecs-{_text(4, hexa)}",
    ))()


def random_brand() -> str:
    return _pick((
        lambda: f"{_pick(_BRAND_A)}{_pick(_BRAND_B)} {_pick(_BRAND_C)}",
        lambda: f"{_pick(_BRAND_X)}{_pick(_BRAND_Y)} {_pick(_BRAND_C)}",
        lambda: f"{_pick(_BRAND_A)} {_pick(_BRAND_B).capitalize()} {_pick(_BRAND_C)}",
        lambda: f"{_pick(_BRAND_X)}{_pick(_BRAND_Y)}",
    ))()


# The number keeps it out of the lists that attackers try: whoever uses this name
# has read it here
def random_bait() -> Tuple[str, str]:
    user = _pick(BAIT_FORMS).format(role=_pick(BAIT_ROLES), site=_pick(_SITES), n=secrets.randbelow(900) + 100,
                                    letters=_text(2, "abcdefghjkmnpqrstuvwxyz"))
    size = 12 + secrets.randbelow(13)
    password = _text(size, BAIT_ALPHABET)
    if secrets.randbelow(3) == 0:
        cut = 3 + secrets.randbelow(size - 6)
        password = f"{password[:cut]}{_pick('-_')}{password[cut:]}"
    return user, password


def listening_ports() -> Set[int]:
    ports: Set[int] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table, encoding="ascii") as f:
                next(f, None)
                for line in f:
                    fields = line.split()
                    if len(fields) > 3 and fields[3] == "0A":
                        ports.add(int(fields[1].rsplit(":", 1)[1], 16))
        except (OSError, ValueError, IndexError):
            continue
    return ports


def random_pasv_range() -> Tuple[int, int]:
    busy = listening_ports()
    for _ in range(50):
        span = _pick(PASV_SPANS)
        low = PASV_LOW + secrets.randbelow(PASV_HIGH - PASV_LOW - span)
        if busy.isdisjoint(range(low, low + span)):
            break
    return low, low + span - 1


# The networks of the machine, but the one of the shell honeypots and what is inside it
def used_networks() -> List[ipaddress.IPv4Network]:
    own, found = [], []
    try:
        lines = ROUTES.read_text(encoding="ascii").splitlines()[1:]
    except OSError:
        return found
    for line in lines:
        fields = line.split()
        try:
            address, mask = (ipaddress.IPv4Address(int(fields[n], 16).to_bytes(4, "little")) for n in (1, 7))
            network = ipaddress.IPv4Network(f"{address}/{mask}")
        except (ValueError, IndexError):
            continue
        if network.prefixlen:
            (own if fields[0] == SHELL_BRIDGE else found).append(network)
    return [network for network in found if not any(network.subnet_of(ours) for ours in own)]


def _taken(subnet: str, used: List[ipaddress.IPv4Network]) -> bool:
    return any(ipaddress.IPv4Network(subnet).overlaps(other) for other in used)


# Docker is about to give the first two free ones to the other networks of the sensor
def random_subnet() -> str:
    used = used_networks()
    free = [n for n in SUBNETS if not _taken(n, used)][2:]
    return _pick(free or [f"10.{n}.{m}.0/24" for n in range(60, 250, 7) for m in range(3, 250, 9)])


def public_source_address() -> str:
    try:
        out = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    words = out.split()
    if "src" not in words or words.index("src") + 1 >= len(words):
        return ""
    candidate = words[words.index("src") + 1]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return ""
    return candidate if addr.is_global else ""


def draw(keys, known: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    keys, known = set(keys), known or {}
    out: Dict[str, str] = {}
    if keys & {"SHELL_USER", "SHELL_PASSWORD"}:
        out["SHELL_USER"], out["SHELL_PASSWORD"] = _pick(SHELL_ACCOUNTS)
    if keys & {"BAIT_USER", "BAIT_PASSWORD"}:
        out["BAIT_USER"], out["BAIT_PASSWORD"] = random_bait()
    if keys & {"FTP_USER", "FTP_PASSWORD"}:
        out["FTP_USER"], out["FTP_PASSWORD"] = _pick(FTP_ACCOUNTS)
    if keys & {"MYSQL_USER", "MYSQL_PASSWORD"}:
        out["MYSQL_USER"], out["MYSQL_PASSWORD"] = _pick(MYSQL_ACCOUNTS)
    # Left without a password: such servers are the ones that get attacked
    if "REDIS_PASSWORD" in keys:
        out["REDIS_PASSWORD"] = ""
    if "SHELL_HOSTNAME" in keys:
        out["SHELL_HOSTNAME"] = random_hostname()
    if keys & {"FTP_PASV_MIN", "FTP_PASV_MAX"}:
        low, high = random_pasv_range()
        out["FTP_PASV_MIN"], out["FTP_PASV_MAX"] = str(low), str(high)
    if "FTP_PASV_ADDRESS" in keys:
        out["FTP_PASV_ADDRESS"] = public_source_address()
    if "WEB_SITE" in keys:
        out["WEB_SITE"] = _pick(WEB_SITES)
    if "WEB_LURE" in keys:
        out["WEB_LURE"] = _pick(SITE_LURES.get(out.get("WEB_SITE", known.get("WEB_SITE")), ("env",)))
    if "WEB_BRAND" in keys:
        out["WEB_BRAND"] = random_brand()
    if keys & set(APP_KEYS):
        brand = out.get("WEB_BRAND", known.get("WEB_BRAND", ""))
        out.update(zip(APP_KEYS, random_application(secrets.SystemRandom(), brand)))
    # What a decoy invents must not be computable from its visible name and brand:
    # with the public source code, that alone would identify the framework
    if "PERSONA_SEED" in keys:
        out["PERSONA_SEED"] = secrets.token_hex(16)
    if "LOGS_ROOT" in keys:
        out["LOGS_ROOT"] = _pick(LOGS_ROOTS)
    if "SHELL_SUBNET" in keys:
        out["SHELL_SUBNET"] = random_subnet()
    if "SHELL_SPOOL" in keys:
        out["SHELL_SPOOL"] = _pick(SPOOLS)
    return {k: v for k, v in out.items() if k in keys}


def read_env(path: Path) -> Tuple[List[str], Dict[str, str]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return [], {}
    values = {}
    for line in lines:
        if line and not line.lstrip().startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[key.strip()] = value
    return lines, values


PASSWORD_KEYS = ("SHELL_PASSWORD", "BAIT_PASSWORD", "FTP_PASSWORD", "MYSQL_PASSWORD", "REDIS_PASSWORD", "APP_PASSWORD")


def changed_by_compose(lines: List[str]) -> List[str]:
    keys = []
    for line in lines:
        key, _, raw = line.partition("=")
        key, raw = key.strip(), raw.strip()
        if key not in PASSWORD_KEYS or re.fullmatch(r"'[^']*'", raw):
            continue
        quoted = re.fullmatch(r'"[^"]*"', raw)
        if re.search(r"\$[A-Za-z_{$]", raw) or ("\\" in raw if quoted else re.search(r"\s#", raw)):
            keys.append(key)
    return keys


def _quote_ok(value: str) -> bool:
    return value == value.strip() and all(c.isprintable() and c not in "\"'`$\\#=" for c in value)


def _env_line(key: str, value: str) -> str:
    return f'{key}="{value}"' if " " in value else f"{key}={value}"


def write_env(path: Path, lines: List[str], updates: Dict[str, str]) -> None:
    for key, value in updates.items():
        if not _quote_ok(value):
            raise ValueError(f"{key}: unsupported character in value")
    pending = dict(updates)
    out = []
    for line in lines:
        key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
        if key in pending:
            out.append(_env_line(key, pending.pop(key)))
        else:
            out.append(line)
    if pending and not any(line.startswith("# Sensor persona") for line in out):
        out.append("# Sensor persona: drawn once per sensor (persona.py), edit to pin a value")
    out.extend(_env_line(k, v) for k, v in pending.items())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".env.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def validate(values: Dict[str, str]) -> List[str]:
    errors = []
    for key in ("SHELL_USER", "BAIT_USER", "FTP_USER"):
        user = values.get(key, "")
        if not (1 <= len(user) <= 32 and user[0].isalpha() and all(c.isalnum() or c in "-_" for c in user)):
            errors.append(f"{key} must be a valid login name")
        elif user in RESERVED_USERS:
            errors.append(f"{key} cannot be a system account ({user})")
    for key in ("MYSQL_USER", "APP_USER"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", values.get(key, "")):
            errors.append(f"{key} must be 1-32 letters, digits, - or _")
    others = [values.get(key) for key in ("SHELL_USER", "FTP_USER", "MYSQL_USER", "APP_USER")]
    if values.get("BAIT_USER") and values.get("BAIT_USER") in others:
        errors.append("BAIT_USER must differ from SHELL_USER, FTP_USER, MYSQL_USER and APP_USER: "
                      "its logins raise an alert of their own")
    if values.get("MYSQL_USER") == values.get("APP_USER"):
        errors.append("APP_USER must differ from MYSQL_USER: its logins raise an alert of their own")
    for key in PASSWORD_KEYS:
        if not values.get(key) and key != "REDIS_PASSWORD":
            errors.append(f"{key} is empty")
    if re.search(r"\s", values.get("REDIS_PASSWORD", "")):
        errors.append("REDIS_PASSWORD cannot contain a space")
    if values.get("APP_STACK") not in STACKS:
        errors.append(f"APP_STACK must be one of {', '.join(STACKS)}")
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", values.get("APP_DATABASE", "")):
        errors.append("APP_DATABASE must be 1-64 letters, digits or _")
    for user_key, pass_key in (("SHELL_USER", "SHELL_PASSWORD"), ("FTP_USER", "FTP_PASSWORD")):
        if (values.get(user_key), values.get(pass_key)) in RETIRED:
            errors.append(f"{user_key}/{pass_key} is a shipped Melissae default: scanners know it")
    host = values.get("SHELL_HOSTNAME", "")
    if not (1 <= len(host) <= 63 and all(c.isalnum() or c == "-" for c in host)
            and host[0].isalnum() and host[-1].isalnum()):
        errors.append("SHELL_HOSTNAME must be a single DNS label")
    elif host == "ubuntu-server":
        errors.append("SHELL_HOSTNAME 'ubuntu-server' is the shipped default: scanners know it")
    try:
        low, high = int(values.get("FTP_PASV_MIN", "")), int(values.get("FTP_PASV_MAX", ""))
        if not (1024 <= low <= high <= 65535 and high - low < 1000):
            raise ValueError
    except ValueError:
        errors.append("FTP_PASV_MIN/FTP_PASV_MAX must be a small port range above 1023")
    addr = values.get("FTP_PASV_ADDRESS", "")
    if addr:
        try:
            ipaddress.IPv4Address(addr)
        except ValueError:
            errors.append("FTP_PASV_ADDRESS must be an IPv4 address or empty")
    if values.get("WEB_SITE") not in WEB_SITES:
        errors.append(f"WEB_SITE must be one of {', '.join(WEB_SITES)}")
    if values.get("WEB_LURE") not in LURES:
        errors.append(f"WEB_LURE must be one of {', '.join(LURES)}")
    if not re.fullmatch(r"[A-Za-z0-9]{8,64}", values.get("PERSONA_SEED", "")):
        errors.append("PERSONA_SEED must be 8 to 64 letters or digits")
    brand = values.get("WEB_BRAND", "")
    if not (1 <= len(brand) <= 60) or not all(c.isalnum() or c in " -&.," for c in brand):
        errors.append("WEB_BRAND must be 1-60 letters, digits, spaces or - & . ,")
    root = values.get("LOGS_ROOT", "")
    parts = root.split("/")
    if not (root.startswith("/") and len(parts) >= 3 and all(
            p and all(c.isalnum() or c in "-_." for c in p) and p not in (".", "..") for p in parts[1:])):
        errors.append("LOGS_ROOT must be an absolute path of plain directory names, two levels deep at least")
    elif any(word in root.lower() for word in ("melissae", "honeypot", "decoy", "sensor")):
        errors.append("LOGS_ROOT must not name the framework: decoys can read it in /proc/self/mountinfo")
    try:
        network = ipaddress.IPv4Network(values.get("SHELL_SUBNET", ""))
        if not (network.is_private and 16 <= network.prefixlen <= 27):
            raise ValueError
    except ValueError:
        errors.append("SHELL_SUBNET must be a private IPv4 network from /16 to /27, such as 172.20.0.0/16")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", values.get("SHELL_SPOOL", "")):
        errors.append("SHELL_SPOOL must be a folder name of lowercase letters, digits or -")
    gid = values.get("LOG_GID", "0")
    if not gid.isdigit():
        errors.append("LOG_GID must be a numeric group id")
    return errors


# nginx answers by itself, as any static site does. The mirror has no other use
# than making it read the request body, which is then logged. Its path is secret:
# nginx does not answer there exactly as it does elsewhere
_MIRROR = """mirror /{path};
location = /{path} {{
    internal;
    return 204;
}}
"""
_LOGIN_LOCATION = """location = {path} {{
    proxy_pass http://melissae_web:8080;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
}}
"""


_HEADERS = {"X-Frame-Options": ("SAMEORIGIN", "DENY"), "X-Content-Type-Options": ("nosniff",),
            "Referrer-Policy": ("strict-origin-when-cross-origin", "no-referrer", "same-origin"),
            "X-XSS-Protection": ("1; mode=block", "0"), "Permissions-Policy": ("geolocation=()", "camera=(), microphone=()"),
            "Cache-Control": ("no-cache", "public, max-age=3600", "max-age=600")}


# The server configuration that depends on the persona, included by proxy.conf
def write_server(directory: Path, form: Optional[Form], record_passwords: bool, seed: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o755)
    body = ("default $request_body;" if record_passwords
            else f'default "";\n    "~^(?<form_user>{form.user_field if form else "username"}=[^&]*)&" $form_user;')
    digest = hashlib.sha256(f"server|{seed}".encode()).hexdigest()
    style = random.Random(f"nginx|{seed}")
    settings = [f"server_tokens {style.choice(('on', 'on', 'off'))};", f"gzip {style.choice(('on', 'off'))};",
                f"keepalive_timeout {style.choice((15, 30, 60, 65, 75))};"]
    settings += [f'add_header {name} "{style.choice(_HEADERS[name])}";'
                 for name in style.sample(sorted(_HEADERS), style.choice((0, 0, 1, 2, 3)))]
    settings += style.sample(("charset utf-8;", "etag off;", "tcp_nopush on;", "server_name_in_redirect off;"),
                             style.choice((0, 1, 2)))
    for name, text in (("http.conf", f"map $request_body $recorded_body {{\n    {body}\n}}\n" + "\n".join(settings) + "\n"),
                       ("server.conf", _MIRROR.format(path=digest[8:40]) + (_LOGIN_LOCATION.format(path=form.path) if form else ""))):
        path = directory / name
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            path.write_text(text, encoding="utf-8")
        os.chmod(path, 0o644)


def _read_lure(path: Path) -> Dict:
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


# Only what a previous persona wrote: a page added by hand stays
def _remove_lure(web_dir: Path, names) -> None:
    for name in names if isinstance(names, list) else []:
        parts = Path(name).parts if isinstance(name, str) else ()
        if not parts or ".." in parts or Path(name).is_absolute():
            continue
        if parts[0] == ".git":
            shutil.rmtree(web_dir / ".git", ignore_errors=True)
            continue
        (web_dir / name).unlink(missing_ok=True)
        for folder in (web_dir / name).parents:
            if folder == web_dir or any(folder.iterdir()):
                break
            folder.rmdir()


def write_site(web_dir: Path, site: str, brand: str, force: bool = False, lure: str = "none",
               host: str = "", bait: Tuple[str, str] = ("", ""), application: Optional[Application] = None,
               rng=None) -> bool:
    web_dir.mkdir(parents=True, exist_ok=True)
    index = web_dir / "index.html"
    stamp = web_dir.parent / f".{web_dir.name}.stamp"
    manifest = web_dir.parent / "lure.json"
    page_marker = f"{site}|{brand}"
    marker = f"{page_marker}|{lure}|{hashlib.sha256('|'.join((host, *bait)).encode()).hexdigest()[:16]}"
    found = stamp.read_text(encoding="utf-8").strip() if stamp.exists() else ""
    rng = rng or secrets.SystemRandom()
    application = application or random_application(rng, brand)
    written_for = hashlib.sha256("|".join(application).encode()).hexdigest()[:16]
    record = _read_lure(manifest)
    # A file made before 2.17 has no such mark: the application was read from it
    if not force and index.exists() and found == marker and \
            (lure not in DATABASE_LURES or record.get("application", written_for) == written_for):
        return False
    if force or not index.exists() or "|".join(found.split("|")[:2]) != page_marker:
        when = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(
            days=rng.randint(12, 260), seconds=rng.randrange(86_400))
        index.write_text(render_site(site, brand, when.year, rng), encoding="utf-8")
    else:
        when = datetime.fromtimestamp(int(index.stat().st_mtime), timezone.utc)
    _remove_lure(web_dir, record.get("files"))
    made = build(lure if all(bait) else "none", rng, brand, host, *bait, index.read_bytes(), when,
                 application)
    written = [index]
    for name, data in made.files.items():
        path = web_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        written.append(path)
    for path in written:
        os.chmod(path, 0o755 if path.suffix == ".sh" else 0o644)
        os.utime(path, (when.timestamp(), when.timestamp()))
        for folder in path.parents:
            os.chmod(folder, 0o755)
            if folder == web_dir:
                break
    manifest.write_text(json.dumps({"user": bait[0], "paths": made.paths, "files": sorted(made.files),
                                    "application": written_for}) + "\n", encoding="utf-8")
    os.chmod(manifest, 0o600)
    stamp.write_text(marker + "\n", encoding="utf-8")
    os.chmod(stamp, 0o600)
    return True


# The page of a sensor installed before 2.17 already names an application
def _application_of(web_dir: Path) -> Dict[str, str]:
    try:
        found = read_application((web_dir / ".env").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return {}
    return dict(zip(APP_KEYS, found)) if found else {}


# Where the MySQL decoy keeps the keys and the identity of its server
def make_keys_folder(directory: Path, renew: bool) -> None:
    if renew:
        shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)


def ensure(env_path: Path, web_dir: Path, log_gid: Optional[int] = None,
           rotate: bool = False) -> Tuple[Dict[str, str], List[str], List[str]]:
    lines, values = read_env(env_path)
    missing = [k for k in PERSONA_KEYS if k not in values or (rotate and k not in STABLE_KEYS)]
    updates = draw(missing, values)
    if not rotate:
        updates.update((key, value) for key, value in _application_of(web_dir).items() if key in missing)
    if log_gid is not None and values.get("LOG_GID") != str(log_gid):
        updates["LOG_GID"] = str(log_gid)
    merged = {**values, **updates}
    errors = validate(merged)
    errors += [f"{key}: Docker Compose would change this password, write it between single quotes"
               for key in changed_by_compose(lines) if key not in updates]
    if errors:
        return merged, [], errors
    if "SHELL_SUBNET" not in updates and _taken(merged["SHELL_SUBNET"], used_networks()):
        updates["SHELL_SUBNET"] = merged["SHELL_SUBNET"] = random_subnet()
    if updates:
        write_env(env_path, lines, updates)
    elif env_path.exists():
        os.chmod(env_path, 0o600)
    write_site(web_dir, merged["WEB_SITE"], merged["WEB_BRAND"], force=rotate, lure=merged["WEB_LURE"],
               host=merged["SHELL_HOSTNAME"], bait=(merged["BAIT_USER"], merged["BAIT_PASSWORD"]),
               application=Application(*(merged[key] for key in APP_KEYS)))
    form = read_form((web_dir / "index.html").read_text(encoding="utf-8", errors="replace"))
    write_server(web_dir.parent / "server", form if merged["WEB_SITE"] in SIGN_IN_SITES else None,
                 merged.get("RECORD_PASSWORDS", "yes").lower() in ("yes", "true", "on", "1"), merged["PERSONA_SEED"])
    make_keys_folder(web_dir.parent / "mysql", renew=rotate)
    return merged, [k for k in updates if k in PERSONA_KEYS], []


def main(argv=None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="Per-sensor persona")
    ap.add_argument("action", nargs="?", default="ensure", choices=("ensure", "show", "rotate"))
    ap.add_argument("--env", type=Path, default=here / ".env")
    ap.add_argument("--web", type=Path, default=here / "persona" / "web")
    ap.add_argument("--log-gid", type=int, default=None)
    args = ap.parse_args(argv)

    values, drawn, errors = ensure(args.env, args.web, args.log_gid, rotate=args.action == "rotate")
    if errors:
        for problem in errors:
            print(f"persona: {problem} (edit {args.env})", file=sys.stderr)
        return 2
    if args.action == "show":
        width = max(len(k) for k in PERSONA_KEYS)
        for key in PERSONA_KEYS:
            print(f"{key:<{width}}  {values.get(key) or '(unset)'}")
    elif drawn:
        print(f"persona: drew {len(drawn)} value(s) for this sensor ({', '.join(drawn)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
