import pytest
import yaml

import log_parser
from conftest import REPO

SAMPLES = REPO / "tests" / "samples"
EXPECTED = yaml.safe_load((REPO / "tests" / "expected_events.yml").read_text(encoding="utf-8"))


def parse(module, logs_dir=SAMPLES, state=None):
    return log_parser.parse_all_modules(str(logs_dir), {module: "enabled"}, {} if state is None else state)


def test_every_module_has_a_sample():
    assert set(EXPECTED) == set(log_parser.MODULE_PARSERS), \
        "tests/expected_events.yml must list every module of MODULE_PARSERS"


@pytest.mark.parametrize("module", sorted(EXPECTED))
def test_sample(module):
    events = parse(module)
    assert all(len(event["hash"]) == 64 for event in events)
    assert all(f"{event['date']}T{event['hour']}" == event["timestamp"][:19] for event in events)
    derived = ("hash", "date", "hour")
    assert [{k: v for k, v in event.items() if k not in derived} for event in events] == EXPECTED[module]


def test_lines_are_read_once(tmp_path):
    log = tmp_path / "modbus" / "modbus.log"
    log.parent.mkdir()
    state = {}
    log.write_text("2026-06-01 10:00:00 | 203.0.113.40 | first\n2026-06-01 10:00:01 | 203.0.113.40 | sec")
    assert [e["action"] for e in parse("modbus", tmp_path, state)] == ["first"]
    assert parse("modbus", tmp_path, state) == []
    with log.open("a") as f:
        f.write("ond\n")
    assert [e["action"] for e in parse("modbus", tmp_path, state)] == ["second"]
    log.write_text("2026-06-01 10:00:02 | 203.0.113.40 | new\n")
    assert [e["action"] for e in parse("modbus", tmp_path, state)] == ["new"]


@pytest.mark.parametrize("module", sorted(EXPECTED))
def test_garbage_is_ignored(tmp_path, module):
    for sample in SAMPLES.rglob("*.log"):
        target = tmp_path / sample.relative_to(SAMPLES)
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(b"\n\xff\xfe\x00garbage | | |\n" + b"9" * 5000 + b"\n")
    assert parse(module, tmp_path) == []
