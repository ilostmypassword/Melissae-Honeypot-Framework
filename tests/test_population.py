import collections
import importlib.util
import json
import random
import re
import sys

import pytest

import persona
from conftest import REPO
from test_web_lures import WORDS

SENSORS = 120
MODULES = REPO / "modules"
FOLDERS = ("shared", "mysql/relay", "redis/relay", "cve/CVE-2025-55182/server")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, MODULES / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# What a visitor reads on each decoy of a sensor, from its persona alone
def visit(values, web, monkeypatch, tools):
    for key, value in {"DECOY_BRAND": values["WEB_BRAND"], "DECOY_SEED": values["PERSONA_SEED"], "BAIT_NAME": values["BAIT_USER"],
                       "BAIT_SECRET": values["BAIT_PASSWORD"], "MCP_LOG_FILE": "/tmp/unused"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr("socket.gethostname", lambda: values["SHELL_HOSTNAME"])
    mcp = load("mcp_server", "mcp/server/server.py")
    company = tools.company.Company(values["PERSONA_SEED"], values["SHELL_HOSTNAME"], values["WEB_BRAND"], values["BAIT_USER"])
    stack, database = values["APP_STACK"], values["APP_DATABASE"]
    site = tools.nextsite.Site(values["PERSONA_SEED"], values["WEB_BRAND"], str(MODULES / "cve/CVE-2025-55182/pages"))
    meter = tools.modbus.ModbusHoneypot(seed=values["PERSONA_SEED"])
    files = {str(path.relative_to(web)): path.read_bytes().decode("utf-8", "replace") for path in sorted(web.rglob("*")) if path.is_file()}
    return {
        "page": files.pop("index.html"),
        "lure": json.dumps({name: text for name, text in files.items() if not name.startswith(".git/objects")}),
        "nginx": (web.parent / "server" / "http.conf").read_text(),
        "tools": json.dumps([mcp.SERVER_NAME, [mcp.describe(name) for name in mcp.TOOLS]]),
        "files": json.dumps({name: str(data) for name, data in mcp.FILES.items()}),
        "servers": mcp.list_servers(),
        "sql": tools.site_data.make_database(company, stack, database, {values["MYSQL_USER"]: values["MYSQL_PASSWORD"]},
                                             (values["APP_USER"], values["APP_PASSWORD"]), random.Random(values["PERSONA_SEED"])),
        "settings": tools.site_data.make_settings(random.Random(values["PERSONA_SEED"])),
        "keys": json.dumps(tools.redis.make_keys(company, stack, database, random.Random(values["PERSONA_SEED"]))),
        "application": site.answer("GET", "/", "", {})[3].decode() + str(site.package),
        "meter": str(sorted((name, str(value)) for name, value in vars(meter).items() if isinstance(value, (str, dict, tuple)))),
    }


@pytest.fixture(scope="module")
def population(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        for folder in FOLDERS:
            patch.syspath_prepend(MODULES / folder)
        patch.setenv("MODBUS_LOG_FILE", str(tmp_path_factory.mktemp("log") / "modbus.log"))
        import company
        import nextsite
        import site_data
        tools = collections.namedtuple("Tools", "company nextsite site_data redis modbus")(
            company, nextsite, site_data, load("redis_relay", "redis/relay/server.py"), load("modbus_server", "modbus/server/server.py"))
        sensors = []
        for _ in range(SENSORS):
            folder = tmp_path_factory.mktemp("sensor")
            env, web = folder / ".env", folder / "persona" / "web"
            values, _, errors = persona.ensure(env, web)
            assert not errors, errors
            seen = visit(values, web, patch, tools)
            # A restart changes nothing
            assert persona.ensure(env, web)[1:] == ([], []) and visit(values, web, patch, tools) == seen
            sensors.append((values, seen, folder))
        yield sensors
    for name in ("company", "nextsite", "site_data", "relay", "decoy_http"):
        sys.modules.pop(name, None)


def test_no_two_sensors_are_alike(population):
    for part in population[0][1]:
        texts = [seen[part] for _, seen, _ in population]
        if part == "page":
            texts = [seen[part] for values, seen, _ in population if values["WEB_SITE"] != "nginx-welcome"]
        assert len(set(texts)) >= len(texts) * {"nginx": 0.8, "meter": 0.3}.get(part, 1), part
    for key in ("SHELL_HOSTNAME", "BAIT_USER", "BAIT_PASSWORD", "WEB_BRAND", "PERSONA_SEED", "APP_PASSWORD", "FTP_PASV_MIN"):
        assert len({values[key] for values, _, _ in population}) >= SENSORS * 0.95, key
    for key, least in {"SHELL_USER": 15, "SHELL_PASSWORD": 25, "FTP_USER": 12, "MYSQL_PASSWORD": 20, "APP_DATABASE": 30, "APP_USER": 40,
                       "LOGS_ROOT": 14, "SHELL_SUBNET": 15, "SHELL_SPOOL": 50, "WEB_SITE": 8, "WEB_LURE": 6, "APP_STACK": 6}.items():
        assert len({values[key] for values, _, _ in population}) >= least, key


# A word that software writes everywhere is no sign; one that this project invented and
# that every sensor shows would be
STOCK = {
    "lure": set(), "files": {"hosts", "localhost"},
    "servers": {"address", "group", "localhost", "ssh_user"},
    "tools": {"array", "database", "default", "description", "inputSchema", "integer", "items", "object", "outputSchema", "properties",
              "required", "result", "Result", "string", "title"},
    "nginx": {"default", "recorded_body", "request_body", "keepalive_timeout", "server_tokens"},
    "sql": {"AUTO_INCREMENT", "CREATE", "DATABASE", "DEFAULT", "ENGINE", "GRANT", "IDENTIFIED", "INSERT", "InnoDB", "OPTION", "PRIMARY",
            "PRIVILEGES", "TABLE", "UNIQUE", "VALUES", "bigint", "datetime", "decimal", "varchar", "email", "password", "version",
            "username", "created_at"},
    "keys": set(),
}


@pytest.mark.parametrize("part", STOCK)
def test_nothing_invented_is_on_every_sensor(population, part):
    count = collections.Counter(word for _, seen, _ in population for word in set(re.findall(r"[A-Za-z][\w.@/-]{4,}", seen[part])))
    assert {word for word, n in count.items() if n == SENSORS} <= STOCK[part]


def slug(text):
    return re.sub(r"[^a-z0-9]+", "", text.replace("&amp;", "").replace("&", "").lower())


def test_a_sensor_tells_one_story(population):
    for values, seen, _ in population:
        host, brand, bait = values["SHELL_HOSTNAME"], values["WEB_BRAND"], values["BAIT_USER"]
        assert f'"{host}"' in seen["servers"] and bait in seen["servers"]
        assert values["BAIT_PASSWORD"] in seen["files"] and values["BAIT_PASSWORD"] in seen["lure"].replace("\\", "") or values["WEB_LURE"] == "git"
        assert brand in seen["sql"]
        assert f"CREATE DATABASE `{values['APP_DATABASE']}`" in seen["sql"] and f"'{values['APP_USER']}'@" in seen["sql"]
        if values["WEB_LURE"] in ("env", "compose") or "MYSQL_USER" in seen["lure"]:
            assert values["APP_USER"] in seen["lure"] and values["APP_PASSWORD"] in seen["lure"]
        if values["WEB_SITE"] != "nginx-welcome":
            assert brand in seen["page"].replace("&amp;", "&")
    # Some real applications keep their name to themselves, so do some of these
    named = sum(slug(values["WEB_BRAND"]) in slug(seen["application"]) for values, seen, _ in population)
    assert named > SENSORS * 0.6


# Any four letters can come up in a hash or a key
def readable(text):
    drawn = re.compile(r"(?=.*[a-z])(?=.*[A-Z]).*\d|(?:.*\d){3}")
    return re.sub(r"[\w+/$.=-]{12,}", lambda run: "" if drawn.search(run[0]) else run[0], text)


def test_no_sensor_names_the_project(population):
    for values, seen, _ in population:
        for part, text in seen.items():
            found = WORDS.search(readable(text).encode())
            assert not found, (part, found, readable(text)[max(0, found.start() - 60):found.end() + 60])
        shown = readable(" ".join(value for key, value in values.items() if key != "PERSONA_SEED"))
        assert not WORDS.search(shown.encode()), shown


def test_rotation_keeps_only_the_bait_and_the_logs(population):
    kept = collections.Counter()
    for values, _, folder in population[:40]:
        after = persona.ensure(folder / ".env", folder / "persona" / "web", rotate=True)[0]
        assert {key: after[key] for key in persona.STABLE_KEYS} == {key: values[key] for key in persona.STABLE_KEYS}
        kept.update(key for key in persona.PERSONA_KEYS if after[key] == values[key] and key not in persona.STABLE_KEYS)
    kept.pop("REDIS_PASSWORD"), kept.pop("FTP_PASV_ADDRESS")
    assert not any(kept[key] for key in ("SHELL_HOSTNAME", "PERSONA_SEED", "WEB_BRAND", "APP_PASSWORD", "FTP_PASV_MIN"))
    assert all(n < 30 for key, n in kept.items() if key != "MYSQL_USER"), kept
