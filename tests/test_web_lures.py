import asyncio
import importlib.util
import json
import random
import re
import subprocess
from datetime import datetime, timezone

import pytest
import yaml

import log_parser
import lures
import persona
from conftest import REPO

BAIT = ("svc-report", "Tidal2Copper3Moon")
WORDS = re.compile(rb"melissae|honeypot|honey|decoy|bait|trap|lure|fake|sensor", re.I)
WHEN = datetime(2026, 5, 4, 10, 30, tzinfo=timezone.utc)


def lure(kind, seed, brand="Northwind Labs"):
    return lures.build(kind, random.Random(seed), brand, "srv-web-01", *BAIT, b"<html>page</html>\n", WHEN)


def drawn(tmp_path, text=""):
    env, web = tmp_path / ".env", tmp_path / "persona" / "web"
    env.write_text(text)
    values, _, errors = persona.ensure(env, web)
    assert not errors, errors
    return values, web


@pytest.mark.parametrize("kind, variants", [("env", 200), ("git", 60), ("mcp", 150)])
def test_lure_gives_the_bait_in_many_forms(kind, variants):
    seen = set()
    for seed in range(200):
        made = lure(kind, seed)
        path, = made.paths
        text = made.files[path.lstrip("/")]
        assert all(value.encode() in text for value in BAIT)
        assert not any(WORDS.search(data) for data in made.files.values())
        seen.add(text)
    assert len(seen) >= variants


def test_no_verifiable_key_is_invented():
    # A false key that anyone can test against its provider gives the trap away
    for seed in range(200):
        for kind in ("env", "mcp"):
            for data in lure(kind, seed).files.values():
                assert not re.search(rb"AKIA|sk-|sk_live|ghp_|xox[bp]-|AIza|SG\.", data)


def test_only_believable_lures_are_drawn(tmp_path):
    assert set(persona.SITE_LURES) == set(persona.WEB_SITES)
    for site in persona.WEB_SITES:
        assert {persona.draw({"WEB_LURE"}, site)["WEB_LURE"] for _ in range(60)} == set(persona.SITE_LURES[site])
    for n in range(40):
        folder = tmp_path / str(n)
        folder.mkdir()
        values, web = drawn(folder)
        given = [p for p in (".env", ".git", ".mcp.json", "mcp.json", ".cursor") if (web / p).exists()]
        assert len(given) == 1 and values["WEB_LURE"] in persona.SITE_LURES[values["WEB_SITE"]]


def test_repository_is_complete(tmp_path):
    for seed in range(20):
        root = tmp_path / str(seed)
        for name, data in {**lure("git", seed).files, "index.html": b"<html>page</html>\n"}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(data)
        (root / "deploy.sh").exists() and (root / "deploy.sh").chmod(0o755)
        for args in (["fsck", "--full", "--strict"], ["status", "--porcelain"]):
            done = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(root), *args], capture_output=True, text=True)
            assert (done.returncode, done.stdout, done.stderr) == (0, "", "")


def test_dates_are_those_of_an_old_site(tmp_path):
    _, web = drawn(tmp_path, "WEB_SITE=nginx-welcome\nWEB_LURE=git\n")
    dates = {path.stat().st_mtime for path in web.rglob("*") if path.is_file()}
    assert len(dates) == 1 and datetime.now().timestamp() - dates.pop() > 10 * 86400


def test_update_from_2_15_keeps_the_page(tmp_path):
    web = tmp_path / "persona" / "web"
    web.mkdir(parents=True)
    (web / "index.html").write_text("page of 2.15")
    (web / "mine.txt").write_text("added by hand")
    (tmp_path / "persona" / ".web.stamp").write_text("portal|Acme Labs\n")
    values, web = drawn(tmp_path, "WEB_SITE=portal\nWEB_BRAND=Acme Labs\nSHELL_USER=admin\nSHELL_PASSWORD=admin123\n")
    assert (web / "index.html").read_text() == "page of 2.15"
    assert values["WEB_LURE"] == "env" and (web / ".env").exists()
    before = {p: p.read_bytes() for p in web.rglob("*") if p.is_file()}
    assert drawn_again(tmp_path) == before


def drawn_again(tmp_path):
    web = tmp_path / "persona" / "web"
    assert persona.ensure(tmp_path / ".env", web)[1:] == ([], [])
    return {p: p.read_bytes() for p in web.rglob("*") if p.is_file()}


def test_another_lure_replaces_the_first(tmp_path):
    _, web = drawn(tmp_path, "WEB_SITE=coming-soon\nWEB_LURE=git\n")
    (web / "mine.txt").write_text("added by hand")
    for kind, name in (("mcp", None), ("env", ".env"), ("none", None)):
        env = (tmp_path / ".env").read_text()
        (tmp_path / ".env").write_text(re.sub("WEB_LURE=.*", f"WEB_LURE={kind}", env))
        drawn_again(tmp_path)
        files = {str(p.relative_to(web)) for p in web.rglob("*") if p.is_file()} - {"index.html", "mine.txt"}
        assert (files == {name}) if name else (len(files) == (kind == "mcp"))
    assert (web / "mine.txt").exists() and not [p for p in web.iterdir() if p.is_dir()]
    assert json.loads((web.parent / "lure.json").read_text())["paths"] == []


def test_manifest_cannot_remove_anything_else(tmp_path):
    web = tmp_path / "web"
    web.mkdir()
    (tmp_path / "keep").write_text("x")
    persona._remove_lure(web, ["../keep", str(tmp_path / "keep"), "", "a/../../keep", None])
    persona._remove_lure(web, "keep")
    assert (tmp_path / "keep").exists()


def test_server_configuration(tmp_path):
    seed, server = "0123456789abcdef", tmp_path / "server"
    persona.write_server(server, True, True, seed)
    text = (server / "server.conf").read_text()
    assert "location = /login" in text and "$request_body;" in (server / "http.conf").read_text()
    hidden = re.search(r"mirror /(\w{32});", text)[1]
    persona.write_server(server, False, False, seed + "0")
    assert "login" not in (server / "server.conf").read_text() and hidden not in (server / "server.conf").read_text()
    assert "default $request_body" not in (server / "http.conf").read_text()


def parse_web(tmp_path, *lines, **options):
    log = tmp_path / "web" / "access.log"
    log.parent.mkdir(exist_ok=True)
    log.write_text("".join(f'203.0.113.5 - - [01/Jun/2026:10:00:00 +0000] {line}\n' for line in lines))
    return log_parser.parse_all_modules(str(tmp_path), {"http": 1}, {}, **options)


@pytest.mark.parametrize("body, user, password", [
    ("username=admin&password=P%40ss+word", "admin", "P@ss word"),
    (r"username=a\x22b&password=", 'a"b', ""),
    ("username=admin", "admin", None),
    ("username=%00%1b&password=x&password=y", r"\x00\x1b", "x"),
])
def test_sign_in_attempts(tmp_path, body, user, password):
    event, = parse_web(tmp_path, f'"POST /login HTTP/1.1" 401 900 "-" "curl/8" "{body}"')
    assert (event["action"], event["path"], event["user"], event.get("password")) == (
        "Login failed", "/login", user, password)
    assert "body" not in event


def test_other_requests_keep_their_body(tmp_path):
    events = parse_web(tmp_path, '"POST /login HTTP/1.1" 404 146 "-" "x" "username=a&password=b"',
                       r'"POST /cgi HTTP/1.1" 404 146 "-" "x" "a=1;\x0A$(id)"', '"POST /cgi HTTP/1.1" 413 1 "-" "x" ""',
                       '"GET / HTTP/1.1" 200 146 "-" "x"')
    assert [(e["action"], e.get("body")) for e in events] == [
        ("POST", "username=a&password=b"), ("POST", r"a=1;\x0a$(id)"), ("POST", None), ("GET", None)]


def test_bait_tried_on_the_sign_in_page(tmp_path):
    event, = parse_web(tmp_path, '"POST /login HTTP/1.1" 401 9 "-" "x" "username=svc-report&password=b"',
                       bait_user="svc-report")
    assert (event["kind"], event["bait"]) == ("bait", "svc-report")


@pytest.mark.parametrize("request_line, status, given", [
    ("GET /.env HTTP/1.1", 200, True), ("GET //%2eenv?x=1 HTTP/1.1", 200, True), ("GET /.env HTTP/1.1", 206, True),
    ("GET /.env HTTP/1.1", 304, False), ("HEAD /.env HTTP/1.1", 200, False), ("GET /.env HTTP/1.1", 404, False),
    ("GET /.env.bak HTTP/1.1", 200, False), ("GET / HTTP/1.1", 200, False)])
def test_reading_the_lure(tmp_path, request_line, status, given):
    event, = parse_web(tmp_path, f'"{request_line}" {status} 9 "-" "x" ""', bait_user="svc-report", lure_paths={"/.env"})
    assert (event.get("kind"), event.get("bait")) == (("lure", "svc-report") if given else (None, None))


@pytest.fixture
def sign_in(tmp_path, monkeypatch):
    page = tmp_path / "index.html"
    page.write_text(persona.render_site("portal", "Acme Labs"))
    monkeypatch.setenv("SIGN_IN_PAGE", str(page))

    def load(seed):
        monkeypatch.setenv("SITE_SEED", seed)
        spec = importlib.util.spec_from_file_location("sign_in", REPO / "modules" / "web" / "server" / "server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.CHECK_SECONDS = 0
        return module
    return load


def test_sign_in_page_refuses_everyone(sign_in):
    server = sign_in("one")
    status, body, headers = asyncio.run(server.answer("POST", ""))
    assert status == server.STATUS and server.REFUSAL.encode() in body and b"<form" in body
    assert any(h.startswith(f"Set-Cookie: {server.COOKIE}=") for h in headers)
    assert not any(h.startswith("Set-Cookie") for h in asyncio.run(server.answer("GET", f"{server.COOKIE}=ab12"))[2])
    assert asyncio.run(server.answer("GET", ""))[1] == server.PAGE.read_bytes()
    assert asyncio.run(server.answer("DELETE", ""))[0].startswith("405")


def test_sign_in_page_differs_between_sensors(sign_in):
    styles = {(s.REFUSAL, s.COOKIE, s.COOKIE_BYTES, s.STATUS, s.COLOR) for s in (sign_in(str(n)) for n in range(60))}
    assert len(styles) > 50


def test_nothing_visible_can_be_computed_from_the_brand():
    # The code is public: what a decoy invents must depend on a secret
    for path in ("modules/mcp/server/server.py", "modules/cve/CVE-2025-55182/server/server.py"):
        assert 'os.environ.pop("DECOY_SEED", "")' in (REPO / path).read_text()
    compose = (REPO / "sensor" / "docker-compose.yml").read_text()
    assert compose.count("DECOY_SEED=${PERSONA_SEED:-}") == 2 and "SITE_SEED=${PERSONA_SEED:-}" in compose


def test_files_of_the_shell_decoys_say_nothing():
    # One of these decoys gives a root shell: comments and variable names are read too
    folders = [REPO / "modules" / name for name in ("shell", "ssh", "telnet", "cve/CVE-2026-24061")]
    files = [path for folder in folders for path in folder.iterdir() if path.suffix in (".sh", ".conf")]
    assert len(files) >= 6
    for path in files:
        assert not WORDS.search(re.sub(rb"\btrap '|\btrap ", b"", path.read_bytes())), path


def test_shell_decoys_show_nothing_of_the_file_watch():
    compose = (REPO / "sensor" / "docker-compose.yml").read_text()
    for name in ("melissae_ssh", "melissae_telnet"):
        block = re.search(rf"^  {name}:\n(.*?)(?=^  \w)", compose, re.S | re.M)[1]
        assert "files" not in block and "drops" not in block and "pid:" not in block
        assert re.findall(r"target: (\S+),", block) == ["/home", "/tmp", "/var/tmp", "/dev/shm"]


def test_update_run_by_the_2_15_script_finds_its_services():
    # That script is already in memory when it pulls this version, and names them itself
    services = yaml.safe_load((REPO / "sensor" / "docker-compose.yml").read_text())["services"]
    for name in ("melissae_apache1", "melissae_apache2"):
        assert services[name] == {"image": services["melissae_proxy"]["image"], "deploy": {"replicas": 0}}
