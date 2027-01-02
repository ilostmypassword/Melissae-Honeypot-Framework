import importlib.util
import os
import shutil
import subprocess

import pytest
import yaml

from conftest import REPO
from log_parser import MODULE_PARSERS

# Notes what it is asked. Only the builds can fail
DOCKER = """#!/bin/sh
echo "$*" >> "$DOCKER_CALLS"
case " $* " in *" build "*) exit "$BUILD_RESULT" ;; esac
"""


@pytest.fixture
def sensor(tmp_path):
    origin, installed, tools = tmp_path / "origin", tmp_path / "installed", tmp_path / "bin"
    for folder in ("sensor", "modules/shared"):
        shutil.copytree(REPO / folder, origin / folder, ignore=shutil.ignore_patterns(
            ".env*", "persona", "logs", "data", "config", "certs", ".venv", "__pycache__"))
    env = {"PATH": f"{tools}:{os.environ['PATH']}", "HOME": str(tmp_path), "DOCKER_CALLS": str(tmp_path / "calls"),
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}

    def git(*args, folder=origin):
        subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True, env=env)

    git("init", "-b", "main")
    git("add", "-A")
    git("commit", "-m", "installed")
    git("clone", str(origin), str(installed))
    (origin / "new").write_text("a new version\n")
    git("add", "-A")
    git("commit", "-m", "new")
    tools.mkdir()
    (tools / "docker").write_text(DOCKER)
    (tools / "docker").chmod(0o755)

    def run(command, build_result, answer=""):
        done = subprocess.run(["bash", str(installed / "sensor" / "melissae-sensor.sh"), command], input=answer, text=True,
                              capture_output=True, timeout=60, env={**env, "BUILD_RESULT": str(build_result)})
        calls = [word for line in (tmp_path / "calls").read_text().splitlines() for word in line.split()
                 if word in ("build", "stop", "up")]
        return done.returncode, calls, done.stdout

    run.pulled = lambda: (installed / "new").exists()
    return run


def test_update_that_cannot_build_leaves_the_modules_running(sensor):
    code, calls, shown = sensor("update", build_result=1)
    assert sensor.pulled()
    assert (code, calls) == (1, ["build"])
    assert "still run the previous version" in shown


def test_update_stops_the_modules_once_the_images_are_ready(sensor):
    _, calls, _ = sensor("update", build_result=0, answer="y\n")
    assert calls[:2] == ["build", "stop"]


def test_update_without_restart_leaves_the_modules_running(sensor):
    code, calls, shown = sensor("update", build_result=0, answer="n\n")
    assert (code, calls) == (0, ["build"])
    assert "Run 'restart' when ready" in shown


def test_restart_that_cannot_build_leaves_the_modules_running(sensor):
    code, calls, _ = sensor("restart", build_result=1)
    assert (code, calls) == (1, ["build"])


def test_every_decoy_is_visited_in_ci():
    spec = importlib.util.spec_from_file_location("check_decoys", REPO / "tests" / "decoys" / "check_decoys.py")
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    assert set(checks.VISITS) == set(MODULE_PARSERS)
    jobs = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())["jobs"]
    visited = " ".join(jobs["decoys"]["strategy"]["matrix"]["modules"]).split()
    assert sorted(visited) == sorted(MODULE_PARSERS)
