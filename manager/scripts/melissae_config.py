import fcntl
import os
from typing import Dict

MANAGER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_FILE = os.path.join(MANAGER_DIR, ".env")
MONGO_APP_USER = "melissae"


def load_env(path: str = ENV_FILE) -> Dict[str, str]:
    values: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.rstrip("\r\n")
                if not line or line.lstrip().startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value
    except OSError:
        pass
    return values


def setting(name: str, default: str = "") -> str:
    value = os.getenv(name)
    if value is not None and value != "":
        return value
    return load_env().get(name, default)


# Only one run of a script at a time. The lock is taken on the script itself:
# a file in /tmp could be created first by another account
def single_run(script: str):
    handle = open(script, "rb")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def int_setting(name: str, default: int, lo: int, hi: int) -> int:
    raw = setting(name, str(default))
    try:
        value = int(raw.strip())
    except ValueError:
        value = None
    if value is None or not lo <= value <= hi:
        print(f"[config] {name}={raw!r} is not a number between {lo} and {hi}, using {default}")
        return default
    return value


def mongo_uri() -> str:
    explicit = os.getenv("MONGO_URI")
    if explicit:
        return explicit
    env = load_env()
    password = env.get("MONGO_APP_PASSWORD", "")
    if env.get("MONGO_AUTH") == "--auth" and password:
        return (f"mongodb://{MONGO_APP_USER}:{password}@127.0.0.1:27017/"
                f"melissae?authSource=admin")
    return "mongodb://localhost:27017"
