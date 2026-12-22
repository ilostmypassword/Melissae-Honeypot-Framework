import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

os.environ["MONGO_DB"] = "melissae_tests"
os.environ["MELISSAE_RULES_DIR"] = str(REPO / "rules")
os.environ.setdefault("MONGO_URI", "mongodb://127.0.0.1:27017")
sys.dont_write_bytecode = True

import pytest
from pymongo import MongoClient

import melissae_config


@pytest.fixture(scope="session")
def mongo():
    client = MongoClient(os.environ["MONGO_URI"], serverSelectionTimeoutMS=5000)
    client.admin.command("ping")
    yield client
    client.drop_database("melissae_tests")


@pytest.fixture
def db(mongo):
    database = mongo["melissae_tests"]
    for name in database.list_collection_names():
        database.drop_collection(name)
    return database


@pytest.fixture
def client(db):
    import api
    return api.app.test_client()


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not call external services")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(melissae_config, "load_env", lambda *args: {})


@pytest.fixture
def now():
    return datetime.now(timezone.utc).replace(second=0, microsecond=0)
