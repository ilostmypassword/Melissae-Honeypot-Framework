#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from lures import LURES, SITE_LURES, build

PERSONA_KEYS = (
    "SHELL_HOSTNAME", "SHELL_USER", "SHELL_PASSWORD", "BAIT_USER", "BAIT_PASSWORD",
    "FTP_USER", "FTP_PASSWORD", "FTP_PASV_MIN", "FTP_PASV_MAX", "FTP_PASV_ADDRESS",
    "WEB_SITE", "WEB_BRAND", "WEB_LURE", "PERSONA_SEED", "LOGS_ROOT",
)

STABLE_KEYS = {"LOGS_ROOT", "BAIT_USER", "BAIT_PASSWORD"}

SHELL_ACCOUNTS: Tuple[Tuple[str, str], ...] = (
    ("admin", "admin123"), ("admin", "password"), ("admin", "Admin@123"), ("user", "user123"),
    ("user", "password1"), ("test", "test123"), ("test", "123456"), ("guest", "guest"),
    ("support", "support123"), ("oracle", "oracle"), ("postgres", "postgres"), ("deploy", "deploy"),
    ("git", "git123"), ("dev", "dev123"), ("operator", "operator"), ("server", "server123"),
    ("www", "www123"), ("backup", "backup123"), ("monitor", "monitor"), ("ubnt", "ubnt"),
    ("pi", "raspberry"), ("jenkins", "jenkins"), ("ansible", "ansible"), ("devops", "devops123"),
)
FTP_ACCOUNTS: Tuple[Tuple[str, str], ...] = (
    ("ftp", "ftp123"), ("ftpuser", "123456"), ("ftpuser", "ftpuser"), ("upload", "upload"),
    ("backup", "backup"), ("www", "www"), ("web", "web123"), ("files", "files123"),
    ("ftpadmin", "ftpadmin"), ("data", "data123"), ("share", "share123"), ("transfer", "transfer"),
)
RETIRED = {("user", "admin"), ("admin", "telnet"), ("ftpuser", "ftppass")}
RESERVED_USERS = {"root", "ubuntu", "syslog", "daemon", "nobody", "sshd", "www-data", "ftp-data",
                  "adm", "tty", "utmp", "shadow"}

_ROLES = ("web", "app", "api", "db", "backup", "files", "mail", "git", "ci", "mon", "proxy", "dev",
          "prod", "stage", "vpn", "nas", "cloud", "node")
_NAMES = ("atlas", "orion", "hermes", "phoenix", "nova", "vega", "titan", "apollo", "lynx", "falcon",
          "cobalt", "onyx", "zephyr", "kestrel", "juniper", "sierra", "delta", "aurora")
_DO_REGIONS = ("fra1", "ams3", "lon1", "nyc1", "nyc3", "sfo3", "sgp1", "tor1", "blr1")

_BRAND_A = ("North", "Blue", "Silver", "Red", "Green", "Bright", "Clear", "Iron", "Stone", "Oak",
            "Summit", "Harbor", "Pine", "River", "Cedar", "Granite", "Maple", "Coastal")
_BRAND_B = ("wind", "peak", "field", "bridge", "gate", "line", "point", "brook", "ridge", "vale",
            "stone", "crest", "mark", "haven", "port", "light")
_BRAND_C = ("Logistics", "Consulting", "Systems", "Partners", "Solutions", "Group", "Engineering",
            "Services", "Labs", "Industries", "Networks", "Holdings")
BAIT_ROLES = ("ansible", "automation", "deploy", "maint", "ops", "provision", "runner", "sync")
BAIT_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
WEB_SITES = ("nginx-welcome", "maintenance", "coming-soon", "portal")

LOGS_ROOTS = ("/srv/docker/log", "/srv/data/logs", "/srv/app/log", "/opt/stack/log",
              "/var/lib/stack/log", "/data/log", "/srv/compose/logs")

PASV_SPAN = 10
PASV_LOW, PASV_HIGH = 30000, 60000


def _pick(seq):
    return seq[secrets.randbelow(len(seq))]


def random_hostname() -> str:
    style = secrets.randbelow(6)
    n = secrets.randbelow(20) + 1
    if style == 0:
        return f"srv-{_pick(_ROLES)}-{n:02d}"
    if style == 1:
        return f"{_pick(_ROLES)}{n:02d}"
    if style == 2:
        return f"ip-10-{secrets.randbelow(256)}-{secrets.randbelow(256)}-{secrets.randbelow(254) + 1}"
    if style == 3:
        return f"vmi{secrets.randbelow(9_000_000) + 1_000_000}"
    if style == 4:
        return f"{_pick(_NAMES)}-{n:02d}"
    return f"ubuntu-s-1vcpu-{_pick(('1', '2'))}gb-{_pick(_DO_REGIONS)}-01"


def random_brand() -> str:
    return f"{_pick(_BRAND_A)}{_pick(_BRAND_B)} {_pick(_BRAND_C)}"


def random_bait() -> Tuple[str, str]:
    user = f"svc-{_pick(BAIT_ROLES)}{secrets.randbelow(900) + 100}"
    return user, "".join(_pick(BAIT_ALPHABET) for _ in range(16))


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
        low = PASV_LOW + secrets.randbelow((PASV_HIGH - PASV_LOW) // PASV_SPAN) * PASV_SPAN
        if busy.isdisjoint(range(low, low + PASV_SPAN)):
            return low, low + PASV_SPAN - 1
    low = PASV_LOW + secrets.randbelow((PASV_HIGH - PASV_LOW) // PASV_SPAN) * PASV_SPAN
    return low, low + PASV_SPAN - 1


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


def draw(keys, site: str = "") -> Dict[str, str]:
    keys = set(keys)
    out: Dict[str, str] = {}
    if keys & {"SHELL_USER", "SHELL_PASSWORD"}:
        out["SHELL_USER"], out["SHELL_PASSWORD"] = _pick(SHELL_ACCOUNTS)
    if keys & {"BAIT_USER", "BAIT_PASSWORD"}:
        out["BAIT_USER"], out["BAIT_PASSWORD"] = random_bait()
    if keys & {"FTP_USER", "FTP_PASSWORD"}:
        out["FTP_USER"], out["FTP_PASSWORD"] = _pick(FTP_ACCOUNTS)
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
        out["WEB_LURE"] = _pick(SITE_LURES.get(out.get("WEB_SITE", site), ("env",)))
    if "WEB_BRAND" in keys:
        out["WEB_BRAND"] = random_brand()
    # What a decoy invents must not be computable from its visible name and brand:
    # with the public source code, that alone would identify the framework
    if "PERSONA_SEED" in keys:
        out["PERSONA_SEED"] = secrets.token_hex(16)
    if "LOGS_ROOT" in keys:
        out["LOGS_ROOT"] = _pick(LOGS_ROOTS)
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


def changed_by_compose(lines: List[str]) -> List[str]:
    keys = []
    for line in lines:
        key, _, raw = line.partition("=")
        key, raw = key.strip(), raw.strip()
        if key not in ("SHELL_PASSWORD", "BAIT_PASSWORD", "FTP_PASSWORD") or re.fullmatch(r"'[^']*'", raw):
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
    if values.get("BAIT_USER") and values.get("BAIT_USER") in (values.get("SHELL_USER"), values.get("FTP_USER")):
        errors.append("BAIT_USER must differ from SHELL_USER and FTP_USER: its logins raise an alert of their own")
    for key in ("SHELL_PASSWORD", "BAIT_PASSWORD", "FTP_PASSWORD"):
        if not values.get(key):
            errors.append(f"{key} is empty")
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
    gid = values.get("LOG_GID", "0")
    if not gid.isdigit():
        errors.append("LOG_GID must be a numeric group id")
    return errors


_NGINX_WELCOME = """<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
"""

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{ margin: 0; font-family: {font}; background: {bg}; color: {fg}; }}
main {{ max-width: 36rem; margin: 12vh auto; padding: 0 1.5rem; }}
h1 {{ font-size: 1.6rem; font-weight: 600; margin: 0 0 .75rem; }}
p {{ line-height: 1.6; color: {muted}; }}
{extra_css}
footer {{ margin-top: 3rem; font-size: .8rem; color: {muted}; }}
</style>
</head>
<body>
<main>
{body}
<footer>&copy; {year} {brand}</footer>
</main>
</body>
</html>
"""

_THEMES = (
    ("#f7f7f5", "#222", "#666", "-apple-system, 'Segoe UI', Roboto, sans-serif"),
    ("#ffffff", "#1d2733", "#5b6776", "Helvetica, Arial, sans-serif"),
    ("#10151c", "#e6e9ee", "#9aa4b2", "system-ui, sans-serif"),
    ("#fbfaf7", "#2b2b2b", "#707070", "Georgia, 'Times New Roman', serif"),
)


def render_site(site: str, brand: str, year: Optional[int] = None) -> str:
    if site == "nginx-welcome":
        return _NGINX_WELCOME
    year = year or datetime.now(timezone.utc).year
    bg, fg, muted, font = _pick(_THEMES)
    name = html.escape(brand)
    extra_css = ""
    if site == "maintenance":
        title = f"{name} - Scheduled maintenance"
        body = (f"<h1>We'll be back shortly</h1>\n<p>The {name} website is undergoing scheduled "
                f"maintenance. Thank you for your patience.</p>")
    elif site == "coming-soon":
        title = name
        body = f"<h1>{name}</h1>\n<p>Our new website is coming soon.</p>"
    else:
        title = f"{name} - Sign in"
        extra_css = ("form { margin-top: 1.5rem; display: grid; gap: .75rem; }\n"
                     "input { padding: .6rem .7rem; border: 1px solid #bbb; border-radius: 4px; font: inherit; }\n"
                     "button { padding: .6rem; border: 0; border-radius: 4px; background: #2f5d8a; color: #fff; font: inherit; }")
        body = (f"<h1>{name} intranet</h1>\n<p>Authorized personnel only. Sign in with your corporate "
                f"account.</p>\n<form method=\"post\" action=\"/login\">\n"
                f"<input name=\"username\" placeholder=\"Username\" autocomplete=\"username\">\n"
                f"<input name=\"password\" type=\"password\" placeholder=\"Password\" "
                f"autocomplete=\"current-password\">\n<button type=\"submit\">Sign in</button>\n</form>")
    return _PAGE.format(title=title, font=font, bg=bg, fg=fg, muted=muted, extra_css=extra_css,
                        body=body, year=year, brand=name)


# nginx answers by itself, as any static site does. The mirror has no other use
# than making it read the request body, which is then logged. Its path is secret:
# nginx does not answer there exactly as it does elsewhere
_MIRROR = """mirror /{path};
location = /{path} {{
    internal;
    return 204;
}}
"""
_LOGIN_LOCATION = """location = /login {
    proxy_pass http://melissae_web:8080;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
}
"""


# The server configuration that depends on the persona, included by proxy.conf
def write_server(directory: Path, portal: bool, record_passwords: bool, seed: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o755)
    body = ("default $request_body;" if record_passwords
            else 'default "";\n    "~^(?<form_user>username=[^&]*)&" $form_user;')
    digest = hashlib.sha256(f"server|{seed}".encode()).hexdigest()
    tokens = "on" if int(digest[:8], 16) % 3 else "off"
    for name, text in (("http.conf", f"map $request_body $recorded_body {{\n    {body}\n}}\nserver_tokens {tokens};\n"),
                       ("server.conf", _MIRROR.format(path=digest[8:40]) + (_LOGIN_LOCATION if portal else ""))):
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
               host: str = "", bait: Tuple[str, str] = ("", ""), rng=None) -> bool:
    web_dir.mkdir(parents=True, exist_ok=True)
    index = web_dir / "index.html"
    stamp = web_dir.parent / f".{web_dir.name}.stamp"
    manifest = web_dir.parent / "lure.json"
    page_marker = f"{site}|{brand}"
    marker = f"{page_marker}|{lure}|{hashlib.sha256('|'.join((host, *bait)).encode()).hexdigest()[:16]}"
    found = stamp.read_text(encoding="utf-8").strip() if stamp.exists() else ""
    if not force and index.exists() and found == marker:
        return False
    rng = rng or secrets.SystemRandom()
    if force or not index.exists() or "|".join(found.split("|")[:2]) != page_marker:
        when = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(
            days=rng.randint(12, 260), seconds=rng.randrange(86_400))
        index.write_text(render_site(site, brand, when.year), encoding="utf-8")
    else:
        when = datetime.fromtimestamp(int(index.stat().st_mtime), timezone.utc)
    _remove_lure(web_dir, _read_lure(manifest).get("files"))
    made = build(lure if all(bait) else "none", rng, brand, host, *bait, index.read_bytes(), when)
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
    manifest.write_text(json.dumps({"user": bait[0], "paths": made.paths, "files": sorted(made.files)}) + "\n",
                        encoding="utf-8")
    os.chmod(manifest, 0o600)
    stamp.write_text(marker + "\n", encoding="utf-8")
    os.chmod(stamp, 0o600)
    return True


def ensure(env_path: Path, web_dir: Path, log_gid: Optional[int] = None,
           rotate: bool = False) -> Tuple[Dict[str, str], List[str], List[str]]:
    lines, values = read_env(env_path)
    missing = [k for k in PERSONA_KEYS if k not in values or (rotate and k not in STABLE_KEYS)]
    updates = draw(missing, values.get("WEB_SITE", ""))
    if log_gid is not None and values.get("LOG_GID") != str(log_gid):
        updates["LOG_GID"] = str(log_gid)
    merged = {**values, **updates}
    errors = validate(merged)
    errors += [f"{key}: Docker Compose would change this password, write it between single quotes"
               for key in changed_by_compose(lines) if key not in updates]
    if errors:
        return merged, [], errors
    if updates:
        write_env(env_path, lines, updates)
    elif env_path.exists():
        os.chmod(env_path, 0o600)
    write_site(web_dir, merged["WEB_SITE"], merged["WEB_BRAND"], force=rotate, lure=merged["WEB_LURE"],
               host=merged["SHELL_HOSTNAME"], bait=(merged["BAIT_USER"], merged["BAIT_PASSWORD"]))
    write_server(web_dir.parent / "server", merged["WEB_SITE"] == "portal",
                 merged.get("RECORD_PASSWORDS", "yes").lower() in ("yes", "true", "on", "1"), merged["PERSONA_SEED"])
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
