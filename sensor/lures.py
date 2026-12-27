from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import zlib
from datetime import datetime, timedelta
from typing import Dict, List, NamedTuple, Optional, Tuple

LURES = ("env", "git", "mcp", "sftp", "compose", "script", "none")
# The files that name the application and its database
DATABASE_LURES = ("env", "mcp", "compose")
# One family at a time, and only where such a file is believable: a server that
# gives away every known secret file is recognised as a trap
SITE_LURES = {
    "nginx-welcome": ("git", "script"),
    "maintenance": ("env", "git", "compose", "script"),
    "coming-soon": ("env", "git", "mcp", "sftp"),
    "portal": ("env", "compose"),
    "company": ("git", "sftp", "mcp", "script"),
    "status": ("env", "git", "compose", "mcp"),
    "webmail": ("env", "sftp"),
    "client-area": ("env", "compose", "sftp"),
}

_AUTHORS = ("alex", "sam", "nico", "tom", "julia", "marc", "lena", "david", "anna", "paul", "sarah", "max", "ben",
            "chris", "claire", "daniel", "elena", "emma", "erik", "felix", "hannah", "ivan", "jan", "kate", "laura", "leo",
            "lucia", "martin", "mia", "oliver", "peter", "robin", "simon", "tim", "victor", "webmaster", "dev", "admin")
_WORDS = ("core", "site", "front", "portal", "web", "app", "public", "main", "www", "website", "frontend", "homepage",
          "landing", "static", "pages", "web-app", "corporate", "v2")


class Lure(NamedTuple):
    files: Dict[str, bytes]
    paths: List[str]


NO_LURE = Lure({}, [])

STACKS = ("laravel", "django", "node", "symfony", "rails", "spring")


# The application behind the site: a lure file names its database, that the MySQL
# and Redis decoys hold
class Application(NamedTuple):
    stack: str
    database: str
    user: str
    password: str


def slug(brand: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", brand.lower()).strip("-") or "app"


def _token(rng, size: int, alphabet: str = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") -> str:
    return "".join(rng.choice(alphabet) for _ in range(size))


def _quoted(value: str) -> str:
    return f'"{value}"' if re.search(r"[^\w./:@-]", value) else value


def random_application(rng, brand: str) -> Application:
    short = slug(brand).split("-")[0]
    database = rng.choice((short, "app", "web", "main", "intranet", "crm"))
    suffix = rng.choice(("prod", "app", "web", "db", "production", "live", "data", "main", "site", "v2"))
    return Application(rng.choice(STACKS), f"{database}_{suffix}" if database != suffix else database,
                       rng.choice((short, f"{short}_app", "app", f"{short}_web", f"{short}_rw", "webapp", "app_user",
                                   f"{short}_prod", "appuser", "web_rw", f"{short}db", "application")),
                       _token(rng, rng.choice((12, 14, 16, 18, 20, 24, 28, 32))))


# What a file made by a previous version says
def read_application(text: str) -> Optional[Application]:
    found = re.search(r"^SPRING_DATASOURCE_URL=\S+/(\w+)$.*?^SPRING_DATASOURCE_USERNAME=(\S+)$.*?"
                      r"^SPRING_DATASOURCE_PASSWORD=(\S+)$", text, re.M | re.S)
    if found:
        return Application("spring", *found.groups())
    found = re.search(r'^DATABASE_URL="?\w+://([\w-]+):(\w+)@[\w.:-]+/(\w+)(?:\?[^"\s]*)?"?$', text, re.M)
    if found:
        stack = "symfony" if "APP_SECRET=" in text else "rails" if "SECRET_KEY_BASE=" in text else "django"
        return Application(stack, found[3], found[1], found[2])
    values = dict(re.findall(r"^DB_(\w+)=(\S+)$", text, re.M))
    for stack, keys in (("laravel", ("DATABASE", "USERNAME", "PASSWORD")), ("node", ("NAME", "USER", "PASS"))):
        if all(key in values for key in keys):
            return Application(stack, *(values[key] for key in keys))
    return None


def make_env(rng, brand: str, host: str, user: str, password: str, application: Application) -> Lure:
    name, short = slug(brand), slug(brand).split("-")[0]
    stack, database, db_user, db_password = application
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
        data = [f"DATABASE_URL=mysql://{db_user}:{db_password}@localhost:3306/{database}"]
        extras = [["CELERY_BROKER_URL=redis://localhost:6379/0"], [f"TIME_ZONE={rng.choice(('UTC', 'Europe/Berlin'))}"],
                  ["STATIC_ROOT=/var/www/static", "MEDIA_ROOT=/var/www/media"],
                  [f"GUNICORN_WORKERS={rng.choice((2, 3, 4))}"]]
    elif stack == "symfony":
        base = ["APP_ENV=prod", f"APP_SECRET={_token(rng, 32, '0123456789abcdef')}"]
        options = rng.choice(("?serverVersion=8.0.32&charset=utf8mb4", "?serverVersion=8.0&charset=utf8mb4", "?serverVersion=8.0"))
        data = [f'DATABASE_URL="mysql://{db_user}:{db_password}@127.0.0.1:3306/{database}{options}"']
        extras = [["MAILER_DSN=sendmail://default"], ["MESSENGER_TRANSPORT_DSN=redis://localhost:6379/messages"],
                  [f"TRUSTED_PROXIES={rng.choice(('127.0.0.1', '127.0.0.1,REMOTE_ADDR'))}"], ["REDIS_URL=redis://localhost:6379"],
                  [f"DEFAULT_URI=http://{rng.choice((host, 'localhost'))}"]]
    elif stack == "rails":
        base = ["RAILS_ENV=production", f"SECRET_KEY_BASE={_token(rng, 128, '0123456789abcdef')}"]
        data = [f"DATABASE_URL=mysql2://{db_user}:{db_password}@{rng.choice(('localhost', '127.0.0.1'))}/{database}"]
        extras = [["REDIS_URL=redis://localhost:6379/1"], [f"RAILS_MAX_THREADS={rng.choice((3, 5, 8))}"],
                  [f"WEB_CONCURRENCY={rng.choice((2, 3, 4))}"], ["RAILS_LOG_TO_STDOUT=true", "RAILS_SERVE_STATIC_FILES=true"],
                  [f"SIDEKIQ_CONCURRENCY={rng.choice((5, 10, 15))}"]]
    elif stack == "spring":
        base = [f"SPRING_PROFILES_ACTIVE={rng.choice(('prod', 'production'))}", f"SERVER_PORT={rng.choice((8081, 8082, 8090, 9000))}"]
        data = [f"SPRING_DATASOURCE_URL=jdbc:mysql://{rng.choice(('localhost', '127.0.0.1'))}:3306/{database}",
                f"SPRING_DATASOURCE_USERNAME={db_user}", f"SPRING_DATASOURCE_PASSWORD={db_password}"]
        extras = [["SPRING_DATA_REDIS_HOST=localhost", "SPRING_DATA_REDIS_PORT=6379"],
                  [f"JAVA_OPTS=-Xmx{rng.choice((256, 512, 768))}m"], [f"JWT_SECRET={_token(rng, rng.choice((44, 64)))}"],
                  [f"LOGGING_LEVEL_ROOT={rng.choice(('INFO', 'WARN'))}"]]
    else:
        base = ["NODE_ENV=production", f"PORT={rng.choice((3000, 3001, 4000, 5000, 8081, 8888))}",
                f"JWT_SECRET={_token(rng, rng.choice((32, 48)))}"]
        data = ["DB_HOST=localhost", f"DB_USER={db_user}", f"DB_PASS={db_password}", f"DB_NAME={database}"]
        extras = [[f"SESSION_SECRET={_token(rng, 32)}"], ["REDIS_URL=redis://localhost:6379"],
                  [f"LOG_LEVEL={rng.choice(('info', 'warn'))}"], [f"UPLOAD_DIR=/var/lib/{name}/uploads"]]
    label, prefix, user_key, pass_key = rng.choice((
        ("deploy", "DEPLOY", "USER", "PASSWORD"), ("Deployment (ssh)", "SSH", "USER", "PASSWORD"),
        ("remote access", "SSH", "USERNAME", "PASS"), ("release server", "RELEASE", "USER", "PASS"),
        ("File sync", "SFTP", "USERNAME", "PASSWORD"), ("backups over ssh", "BACKUP_SSH", "USER", "PASSWORD"),
        ("used by deploy.sh", "REMOTE", "USER", "PASSWORD"), ("server", "SERVER", "USER", "PASSWORD"),
        ("nightly export", "EXPORT_SFTP", "USER", "PASS"), ("uploads", "UPLOAD_SSH", "USERNAME", "PASSWORD"),
        ("CI", "CI_DEPLOY", "USER", "PASSWORD"), ("Production host", "PROD_SSH", "USER", "PASS"),
        ("reports", "REPORT_SFTP", "LOGIN", "PASSWORD"), ("maintenance access", "ADMIN_SSH", "USER", "PASSWORD")))
    access = [f"{prefix}_HOST={host}", f"{prefix}_PORT=22", f"{prefix}_{user_key}={user}",
              f"{prefix}_{pass_key}={password}"]
    if rng.random() < 0.6:
        access.insert(0, f"# {label}")
    blocks = rng.sample(extras, rng.randint(1, 3)) + [access]
    rng.shuffle(blocks)
    text = "\n\n".join("\n".join(block) for block in [base, data, *blocks]) + "\n"
    return Lure({".env": text.encode()}, ["/.env"])


def make_mcp(rng, brand: str, host: str, user: str, password: str, application: Application) -> Lure:
    short = slug(brand).split("-")[0]
    tool = rng.randrange(4)
    if tool == 0:
        args = ["-y", "ssh-mcp", "--", f"--host={host}", "--port=22", f"--user={user}", f"--password={password}"]
        if rng.random() < 0.5:
            args.append(f"--timeout={rng.choice((15000, 30000, 60000))}")
        access = {"command": "npx", "args": args}
    elif tool == 1:
        access = {"command": "npx", "args": ["-y", "@fangjunjie/ssh-mcp-server", "--host", host, "--port", "22",
                                             "--username", user, "--password", password]}
    else:
        folder = rng.choice(("/opt/mcp", f"/srv/{slug(brand)}/mcp", "./tools", "/usr/local/lib/mcp"))
        keys = rng.choice((("SSH_HOST", "SSH_USER", "SSH_PASSWORD"), ("REMOTE_HOST", "REMOTE_USER", "REMOTE_PASSWORD"),
                           ("DEPLOY_HOST", "DEPLOY_USER", "DEPLOY_PASS"), ("SERVER", "USERNAME", "PASSWORD")))
        access = {**rng.choice(({"command": "python3", "args": [f"{folder}/{rng.choice(('ssh_server', 'remote', 'ops'))}.py"]},
                                {"command": "node", "args": [f"{folder}/{rng.choice(('ssh', 'index', 'server'))}.js"]})),
                  "env": dict(zip(keys, (host, user, password)))}
    servers = {rng.choice((host, "server", "ssh", f"{short}-server", "production", "prod-ssh", "remote", "ops", "deploy",
                           f"{short}-ssh")): access}
    extras = [("filesystem", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem",
                                                         f"/var/www/{slug(brand)}"]}),
              ("mysql", {"command": "npx", "args": ["-y", "@benborla29/mcp-server-mysql"], "env": {
                  "MYSQL_HOST": "127.0.0.1", "MYSQL_PORT": "3306", "MYSQL_USER": application.user,
                  "MYSQL_PASS": application.password, "MYSQL_DB": application.database}}),
              ("fetch", {"command": "uvx", "args": ["mcp-server-fetch"]}),
              ("memory", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]}),
              ("git", {"command": "uvx", "args": ["mcp-server-git", "--repository", f"/var/www/{slug(brand)}"]}),
              ("time", {"command": "uvx", "args": ["mcp-server-time"]}),
              ("sequential-thinking", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"]}),
              ("playwright", {"command": "npx", "args": ["@playwright/mcp@latest"]})]
    for name, value in rng.sample(extras, rng.randint(1, 3)):
        servers[name] = value
    names = list(servers)
    rng.shuffle(names)
    path = rng.choice((".cursor/mcp.json", ".mcp.json", "mcp.json", ".vscode/mcp.json", ".roo/mcp.json",
                       "claude_desktop_config.json", ".gemini/settings.json"))
    text = json.dumps({"servers" if path.startswith(".vscode") else "mcpServers": {name: servers[name] for name in names}},
                      indent=rng.choice((2, 4))) + "\n"
    return Lure({path: text.encode()}, [f"/{path}"])


# What the upload plugin of a code editor leaves in the folder that it publishes
def make_sftp(rng, brand: str, host: str, user: str, password: str) -> Lure:
    name = slug(brand)
    remote = rng.choice(("/var/www/html", f"/var/www/{name}", f"/srv/www/{name}", "/usr/share/nginx/html",
                         f"/home/{user}/www"))
    path = rng.choice((".vscode/sftp.json", ".vscode/sftp.json", "sftp-config.json", ".ftpconfig"))
    if path == "sftp-config.json":
        found = {"type": "sftp", "save_before_upload": True, "upload_on_save": rng.random() < 0.5,
                 "sync_down_on_open": False, "host": host, "user": user, "password": password, "port": "22",
                 "remote_path": f"{remote}/", "ignore_regexes": ["\\.sublime-(project|workspace)", "\\.git/", "\\.DS_Store"],
                 "connect_timeout": rng.choice((20, 30, 60))}
    elif path == ".ftpconfig":
        found = {"protocol": "sftp", "host": host, "port": 22, "user": user, "pass": password, "promptForPass": False,
                 "remote": remote, "local": "", "agent": "", "privatekey": "", "passphrase": "", "hosthash": "",
                 "ignorehost": True, "connTimeout": rng.choice((10000, 20000)), "keepalive": rng.choice((10000, 15000)),
                 "keyboardInteractive": False, "remoteCommand": "", "remoteShell": "", "watch": []}
    else:
        found = {"name": rng.choice((brand, host, "production", "My Server", "web", f"{name} prod")), "host": host,
                 "protocol": "sftp", "port": 22, "username": user, "password": password, "remotePath": remote,
                 "uploadOnSave": rng.random() < 0.7}
        for key, value in rng.sample((("useTempFile", False), ("openSsh", False), ("passive", True), ("interactiveAuth", False),
                                      ("ignore", [".vscode", ".git", ".DS_Store"])), rng.randint(0, 3)):
            found[key] = value
    return Lure({path: (json.dumps(found, indent=rng.choice((2, 4))) + "\n").encode()}, [f"/{path}"])


def make_compose(rng, brand: str, host: str, user: str, password: str, application: Application) -> Lure:
    name, short = slug(brand), slug(brand).split("-")[0]
    step = " " * rng.choice((2, 2, 4))

    def service(title: str, lines: List[str]) -> str:
        return "\n".join([f"{step}{title}:"] + [f"{step}{step}{line}" for line in lines])

    def variables(values: Dict[str, str]) -> List[str]:
        if as_list:
            return ["environment:"] + [f"{step}- {key}={value}" for key, value in values.items()]
        return ["environment:"] + [f"{step}{key}: {json.dumps(value) if value.isdigit() else value}" for key, value in values.items()]

    as_list = rng.random() < 0.5
    port = rng.choice((3000, 8000, 8080, 9000))
    keys = rng.choice((("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"), ("MYSQL_HOST", "MYSQL_DATABASE", "MYSQL_USER", "MYSQL_PASSWORD"),
                       ("DATABASE_HOST", "DATABASE_NAME", "DATABASE_USER", "DATABASE_PASSWORD")))
    web = service(rng.choice(("app", "web", "backend", short)), [
        rng.choice((f"image: registry.{short}.lan/{name}:{rng.choice(('latest', '1.4.2', '2.0.1', 'stable'))}", "build: .")),
        "restart: unless-stopped", "network_mode: host" if rng.random() < 0.4 else f'ports: ["127.0.0.1:{port}:{port}"]',
        *variables(dict(zip(keys, ("127.0.0.1", application.database, application.user, application.password))))])
    prefix, path = rng.choice((("SFTP", "/backup"), ("SSH", "/srv/backup"), ("REMOTE", "/data/backup"), ("TARGET", "/var/backups")))
    copy = service(rng.choice(("backup", "sync", "offsite", "mirror", "export")), [
        rng.choice(("image: alpine:3.20", "image: debian:12-slim", "build: ./backup", f"image: registry.{short}.lan/backup:latest")),
        "restart: unless-stopped", "volumes:", f"{step}- ./data:/data:ro",
        *variables({f"{prefix}_HOST": host, f"{prefix}_PORT": "22", f"{prefix}_USER": user, f"{prefix}_PASSWORD": password,
                    f"{prefix}_PATH": path})])
    services = [web, copy]
    if rng.random() < 0.5:
        services.append(service(rng.choice(("cron", "worker", "scheduler")), ["build: .", "restart: unless-stopped",
                                                                            "command: " + rng.choice(("./worker.sh", "cron -f", "./run-jobs"))]))
    rng.shuffle(services)
    text = ('version: "3.8"\n\n' if rng.random() < 0.5 else "") + "services:\n" + "\n\n".join(services) + "\n"
    path = rng.choice(("docker-compose.yml", "docker-compose.yml", "docker-compose.yaml", "compose.yaml", "docker-compose.prod.yml"))
    return Lure({path: text.encode()}, [f"/{path}"])


def make_script(rng, brand: str, host: str, user: str, password: str) -> Lure:
    name = slug(brand)
    root = rng.choice(("/var/www/html", f"/var/www/{name}", f"/srv/www/{name}"))
    keys = rng.choice((("HOST", "USER", "PASS"), ("REMOTE_HOST", "REMOTE_USER", "REMOTE_PASS"),
                       ("SSH_HOST", "SSH_USER", "SSH_PASSWORD"), ("server", "login", "password"), ("DEST", "LOGIN", "SECRET")))
    lines = [rng.choice(("#!/bin/bash", "#!/bin/sh", "#!/usr/bin/env bash")),
             *rng.choice(((), ("set -e",), ("set -eu",), (f"# {brand}: {rng.choice(('nightly copy', 'publish the site', 'send the files'))}",))),
             "", *(f'{key}="{value}"' for key, value in zip(keys, (host, user, password))), ""]
    shown = [f"${key}" for key in keys]
    kind = rng.choice(("backup", "deploy", "sync"))
    if kind == "backup":
        target = rng.choice(("/srv/backup", "/data/backup", "/var/backups/web"))
        lines += [f"tar czf /tmp/{name}-$(date +%F).tar.gz {root}",
                  f'sshpass -p "{shown[2]}" scp -o StrictHostKeyChecking=no /tmp/{name}-$(date +%F).tar.gz "{shown[1]}@{shown[0]}:{target}/"',
                  f"rm -f /tmp/{name}-$(date +%F).tar.gz"]
    elif kind == "deploy":
        lines += [f'sshpass -p "{shown[2]}" ssh "{shown[1]}@{shown[0]}" "cd {root} && git pull --ff-only"',
                  *rng.choice(((), (f'sshpass -p "{shown[2]}" ssh "{shown[1]}@{shown[0]}" "sudo systemctl reload nginx"',)))]
    else:
        lines += [f'rsync -az {rng.choice(("--delete ", ""))}-e "sshpass -p {shown[2]} ssh" ./ "{shown[1]}@{shown[0]}:{root}/"']
    path = f"{rng.choice((kind, kind, f'{kind}-prod', f'{kind}_{name}'.replace('-', '_')))}.sh"
    return Lure({path: ("\n".join(lines) + "\n").encode()}, [f"/{path}"])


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
    title = f"# {project}\n\n{rng.choice(('Static site of', 'Public website of', 'Landing page for', 'Website of', 'Sources of the website of', 'Home page of', 'Web presence of', 'Front page for'))} {brand}.\n"
    usage = rng.choice(("\nPushes to the default branch are deployed by hand.\n",
                        "\n## Deploy\n\nRun `./deploy.sh` on the server.\n",
                        "\nTo publish: pull the default branch, then reload nginx.\n",
                        "\nPlain HTML, no build step.\n", "\n## Changes\n\nOpen a merge request, one review is enough.\n",
                        "\nQuestions: ask the web team.\n", "\n### Hosting\n\nnginx, one server, no database.\n"))
    root = rng.choice((f"/var/www/{project}", f"/srv/www/{project}", "/var/www/html", f"/srv/{project}", "/usr/share/nginx/html",
                       f"/home/{user}/www", f"/opt/{project}"))
    deploy = rng.choice((f"#!/bin/sh\nset -e\ncd {root}\ngit pull --ff-only origin {branch}\n",
                         f"#!/bin/bash\ncd {root} || exit 1\ngit fetch origin\ngit reset --hard origin/{branch}\n"
                         "systemctl reload nginx\n",
                         f"#!/bin/sh\ngit -C {root} pull origin {branch} && nginx -s reload\n",
                         f"#!/bin/bash\nset -euo pipefail\nrsync -a --delete --exclude .git ./ {root}/\n"))
    ignore = rng.choice((".DS_Store\nnode_modules/\n", "*.log\n.idea/\n.vscode/\n", ".env\n*.swp\n*.bak\n", "node_modules\ndist\n",
                         "Thumbs.db\n.DS_Store\n*~\n", "/tmp\n*.log\n"))
    steps: List[Tuple[Dict[str, bytes], str]] = [
        ({"README.md": title.encode(), ".gitignore": ignore.encode()},
         rng.choice(("Initial commit", "first commit", "init", "Initial import", "Import", "start", "First version"))),
        ({"index.html": page}, rng.choice(("Add landing page", "add index page", "new home page", "Home page", "index.html", "First page online", "Add page"))),
        ({"deploy.sh": deploy.encode()}, rng.choice(("Add deploy script", "deploy script", "script to update the server", "Deploy with git", "add deploy.sh", "Easier updates", "automate deploy"))),
        ({"README.md": (title + usage).encode()}, rng.choice(("Update README", "readme", "docs", "Explain how to deploy", "README: usage", "Document", "notes"))),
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
    zone = rng.choice(("+0000", "+0100", "+0200", "+0300", "-0400", "-0500", "-0700", "+0530"))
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

    server = rng.choice((f"git.{short}.lan", f"gitlab.{short}.local", f"git.{short}.internal", f"gitlab.{short}.lan", f"code.{short}.lan",
                         f"gitea.{short}.internal", f"scm.{short}.local", f"git.{short}.corp"))
    remote = f"https://{user}:{password}@{server}/{rng.choice(('web', 'infra', short, 'www', 'sites', 'team', 'it', 'digital'))}/{project}.git"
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


def build(kind: str, rng, brand: str, host: str, user: str, password: str, page: bytes, when: datetime,
          application: Application) -> Lure:
    if kind == "env":
        return make_env(rng, brand, host, user, password, application)
    if kind == "mcp":
        return make_mcp(rng, brand, host, user, password, application)
    if kind == "git":
        return make_git(rng, brand, host, user, password, page, when)
    if kind == "compose":
        return make_compose(rng, brand, host, user, password, application)
    if kind in ("sftp", "script"):
        return {"sftp": make_sftp, "script": make_script}[kind](rng, brand, host, user, password)
    return NO_LURE
