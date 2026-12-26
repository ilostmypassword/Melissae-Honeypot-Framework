from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import zlib
from datetime import datetime, timedelta
from typing import Dict, List, NamedTuple, Tuple

LURES = ("env", "git", "mcp", "none")
# One family at a time, and only where such a file is believable: a server that
# gives away every known secret file is recognised as a trap
SITE_LURES = {
    "nginx-welcome": ("git",),
    "maintenance": ("env", "git"),
    "coming-soon": ("env", "git", "mcp"),
    "portal": ("env",),
}

_AUTHORS = ("alex", "sam", "nico", "tom", "julia", "marc", "lena", "david", "anna", "paul", "sarah", "max")
_WORDS = ("core", "site", "front", "portal", "web", "app", "public", "main")


class Lure(NamedTuple):
    files: Dict[str, bytes]
    paths: List[str]


NO_LURE = Lure({}, [])


def slug(brand: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", brand.lower()).strip("-") or "app"


def _token(rng, size: int, alphabet: str = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") -> str:
    return "".join(rng.choice(alphabet) for _ in range(size))


def _quoted(value: str) -> str:
    return f'"{value}"' if re.search(r"[^\w./:@-]", value) else value


def make_env(rng, brand: str, host: str, user: str, password: str) -> Lure:
    name, short = slug(brand), slug(brand).split("-")[0]
    database = f"{short}_{rng.choice(('prod', 'app', 'web', 'db'))}"
    db_user, db_password = rng.choice((short, f"{short}_app", "app")), _token(rng, rng.choice((14, 16, 20)))
    stack = rng.choice(("laravel", "django", "node"))
    if stack == "laravel":
        base = [f"APP_NAME={_quoted(brand)}", "APP_ENV=production",
                f"APP_KEY=base64:{base64.b64encode(rng.getrandbits(256).to_bytes(32, 'big')).decode()}", "APP_DEBUG=false"]
        data = ["DB_CONNECTION=mysql", "DB_HOST=127.0.0.1", "DB_PORT=3306", f"DB_DATABASE={database}",
                f"DB_USERNAME={db_user}", f"DB_PASSWORD={db_password}"]
        extras = [["LOG_CHANNEL=stack", "LOG_LEVEL=error"],
                  ["CACHE_DRIVER=file", "SESSION_DRIVER=file", f"SESSION_LIFETIME={rng.choice((60, 120, 240))}"],
                  ["REDIS_HOST=127.0.0.1", "REDIS_PASSWORD=null", "REDIS_PORT=6379"],
                  ["MAIL_MAILER=sendmail", f"MAIL_FROM_NAME={_quoted(brand)}"]]
    elif stack == "django":
        base = [f"SECRET_KEY={_token(rng, 50)}", "DEBUG=False",
                f"DJANGO_SETTINGS_MODULE={short}.settings.production"]
        data = [f"DATABASE_URL=postgres://{db_user}:{db_password}@localhost:5432/{database}"]
        extras = [["CELERY_BROKER_URL=redis://localhost:6379/0"], [f"TIME_ZONE={rng.choice(('UTC', 'Europe/Berlin'))}"],
                  ["STATIC_ROOT=/var/www/static", "MEDIA_ROOT=/var/www/media"],
                  [f"GUNICORN_WORKERS={rng.choice((2, 3, 4))}"]]
    else:
        base = ["NODE_ENV=production", f"PORT={rng.choice((3000, 3001, 4000, 8081))}",
                f"JWT_SECRET={_token(rng, rng.choice((32, 48)))}"]
        data = ["DB_HOST=localhost", f"DB_USER={db_user}", f"DB_PASS={db_password}", f"DB_NAME={database}"]
        extras = [[f"SESSION_SECRET={_token(rng, 32)}"], ["REDIS_URL=redis://localhost:6379"],
                  [f"LOG_LEVEL={rng.choice(('info', 'warn'))}"], [f"UPLOAD_DIR=/var/lib/{name}/uploads"]]
    label, prefix, user_key, pass_key = rng.choice((
        ("deploy", "DEPLOY", "USER", "PASSWORD"), ("Deployment (ssh)", "SSH", "USER", "PASSWORD"),
        ("remote access", "SSH", "USERNAME", "PASS"), ("release server", "RELEASE", "USER", "PASS"),
        ("File sync", "SFTP", "USERNAME", "PASSWORD"), ("backups over ssh", "BACKUP_SSH", "USER", "PASSWORD")))
    access = [f"{prefix}_HOST={host}", f"{prefix}_PORT=22", f"{prefix}_{user_key}={user}",
              f"{prefix}_{pass_key}={password}"]
    if rng.random() < 0.6:
        access.insert(0, f"# {label}")
    blocks = rng.sample(extras, rng.randint(1, 3)) + [access]
    rng.shuffle(blocks)
    text = "\n\n".join("\n".join(block) for block in [base, data, *blocks]) + "\n"
    return Lure({".env": text.encode()}, ["/.env"])


def make_mcp(rng, brand: str, host: str, user: str, password: str) -> Lure:
    short = slug(brand).split("-")[0]
    args = ["-y", "ssh-mcp", "--", f"--host={host}", "--port=22", f"--user={user}", f"--password={password}"]
    if rng.random() < 0.5:
        args.append(f"--timeout={rng.choice((15000, 30000, 60000))}")
    servers = {rng.choice((host, "server", "ssh", f"{short}-server", "production")): {"command": "npx", "args": args}}
    extras = [("filesystem", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem",
                                                         f"/var/www/{slug(brand)}"]}),
              ("postgres", {"command": "npx", "args": [
                  "-y", "@modelcontextprotocol/server-postgres",
                  f"postgresql://{short}:{_token(rng, 14)}@localhost/{short}"]}),
              ("fetch", {"command": "uvx", "args": ["mcp-server-fetch"]}),
              ("memory", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]})]
    for name, value in rng.sample(extras, rng.randint(1, 2)):
        servers[name] = value
    names = list(servers)
    rng.shuffle(names)
    path = rng.choice((".cursor/mcp.json", ".mcp.json", "mcp.json"))
    text = json.dumps({"mcpServers": {name: servers[name] for name in names}}, indent=rng.choice((2, 4))) + "\n"
    return Lure({path: text.encode()}, [f"/{path}"])


def _tree_entry(mode: bytes, name: str, digest: str) -> bytes:
    return mode + b" " + name.encode() + b"\0" + bytes.fromhex(digest)


def _index(files: Dict[str, bytes], blobs: Dict[str, str], when: int, rng) -> bytes:
    out = struct.pack(">4sII", b"DIRC", 2, len(files))
    inode = rng.randint(260_000, 1_900_000)
    for name in sorted(files, key=str.encode):
        inode += rng.randint(1, 9)
        raw = name.encode()
        entry = struct.pack(">10I", when, rng.randrange(10 ** 9), when, rng.randrange(10 ** 9), 64513, inode,
                            0o100755 if name.endswith(".sh") else 0o100644, 1000, 1000, len(files[name]))
        entry += bytes.fromhex(blobs[name]) + struct.pack(">H", len(raw)) + raw
        out += entry + b"\0" * (8 - len(entry) % 8)
    return out + hashlib.sha1(out).digest()


# A real repository, with every object: tools that rebuild the sources from an
# exposed .git folder notice at once a few hand-made files
def make_git(rng, brand: str, host: str, user: str, password: str, page: bytes, when: datetime) -> Lure:
    name, short = slug(brand), slug(brand).split("-")[0]
    project = rng.choice((name, f"{short}-{rng.choice(_WORDS)}", f"www-{short}"))
    branch = rng.choice(("main", "master"))
    author = rng.choice(_AUTHORS)
    ident = f"{author} <{author}@{host}>"
    title = f"# {project}\n\n{rng.choice(('Static site of', 'Public website of', 'Landing page for'))} {brand}.\n"
    usage = rng.choice(("\nPushes to the default branch are deployed by hand.\n",
                        "\n## Deploy\n\nRun `./deploy.sh` on the server.\n",
                        "\nTo publish: pull the default branch, then reload nginx.\n"))
    root = rng.choice((f"/var/www/{project}", f"/srv/www/{project}", "/var/www/html"))
    deploy = rng.choice((f"#!/bin/sh\nset -e\ncd {root}\ngit pull --ff-only origin {branch}\n",
                         f"#!/bin/bash\ncd {root} || exit 1\ngit fetch origin\ngit reset --hard origin/{branch}\n"
                         "systemctl reload nginx\n"))
    ignore = rng.choice((".DS_Store\nnode_modules/\n", "*.log\n.idea/\n.vscode/\n", ".env\n*.swp\n*.bak\n"))
    steps: List[Tuple[Dict[str, bytes], str]] = [
        ({"README.md": title.encode(), ".gitignore": ignore.encode()},
         rng.choice(("Initial commit", "first commit", "init"))),
        ({"index.html": page}, rng.choice(("Add landing page", "add index page", "new home page"))),
        ({"deploy.sh": deploy.encode()}, rng.choice(("Add deploy script", "deploy script", "script to update the server"))),
        ({"README.md": (title + usage).encode()}, rng.choice(("Update README", "readme", "docs"))),
    ]
    steps = steps[:1] + rng.sample(steps[1:], rng.randint(2, 3))
    if not any("index.html" in change for change, _ in steps):
        steps.append(({"index.html": page}, "Update index.html"))

    out: Dict[str, bytes] = {}

    def store(kind: str, data: bytes) -> str:
        raw = f"{kind} {len(data)}\0".encode() + data
        digest = hashlib.sha1(raw).hexdigest()
        out[f".git/objects/{digest[:2]}/{digest[2:]}"] = zlib.compress(raw, 1)
        return digest

    stamps = [when]
    for _ in steps[1:]:
        stamps.append(stamps[-1] - timedelta(days=rng.randint(0, 24), seconds=rng.randint(400, 30_000)))
    stamps.reverse()
    zone = rng.choice(("+0000", "+0100", "+0200"))
    files: Dict[str, bytes] = {}
    blobs: Dict[str, str] = {}
    parent, reflog, message = "0" * 40, [], ""
    for (change, message), at in zip(steps, stamps):
        files.update(change)
        blobs.update({path: store("blob", data) for path, data in change.items()})
        tree = store("tree", b"".join(_tree_entry(b"100755" if path.endswith(".sh") else b"100644", path, blobs[path])
                                      for path in sorted(files, key=str.encode)))
        moment = f"{int(at.timestamp())} {zone}"
        lines = [f"tree {tree}"] + ([f"parent {parent}"] if reflog else []) + [
            f"author {ident} {moment}", f"committer {ident} {moment}", "", message, ""]
        commit = store("commit", "\n".join(lines).encode())
        reflog.append(f"{parent} {commit} {ident} {moment}\tcommit{'' if reflog else ' (initial)'}: {message}\n")
        parent = commit

    server = rng.choice((f"git.{short}.lan", f"gitlab.{short}.local", f"git.{short}.internal"))
    remote = f"https://{user}:{password}@{server}/{rng.choice(('web', 'infra', short))}/{project}.git"
    out.update({
        ".git/HEAD": f"ref: refs/heads/{branch}\n".encode(),
        ".git/config": (
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
            f'[remote "origin"]\n\turl = {remote}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
            f'[branch "{branch}"]\n\tremote = origin\n\tmerge = refs/heads/{branch}\n').encode(),
        ".git/description": b"Unnamed repository; edit this file 'description' to name the repository.\n",
        ".git/info/exclude": b"# git ls-files --others --exclude-from=.git/info/exclude\n"
                             b"# Lines that start with '#' are comments.\n"
                             b"# For a project mostly in C, the following would be a good set of\n"
                             b"# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n",
        ".git/COMMIT_EDITMSG": f"{message}\n".encode(),
        ".git/index": _index(files, blobs, int(when.timestamp()), rng),
        ".git/logs/HEAD": "".join(reflog).encode(),
        f".git/logs/refs/heads/{branch}": "".join(reflog).encode(),
        f".git/logs/refs/remotes/origin/{branch}":
            f"{'0' * 40} {parent} {ident} {int(when.timestamp()) + rng.randint(4, 90)} {zone}\tupdate by push\n".encode(),
        f".git/refs/heads/{branch}": f"{parent}\n".encode(),
        f".git/refs/remotes/origin/{branch}": f"{parent}\n".encode(),
    })
    out.update({path: data for path, data in files.items() if path != "index.html"})
    return Lure(out, ["/.git/config"])


def build(kind: str, rng, brand: str, host: str, user: str, password: str, page: bytes, when: datetime) -> Lure:
    if kind == "env":
        return make_env(rng, brand, host, user, password)
    if kind == "mcp":
        return make_mcp(rng, brand, host, user, password)
    if kind == "git":
        return make_git(rng, brand, host, user, password, page, when)
    return NO_LURE
