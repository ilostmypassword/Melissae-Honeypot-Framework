"""Makes the Compose file of the checks from the one of the sensor.

The decoys keep their settings, rights and limits. Only what ties them to the host
changes: no published port, no fixed name, and networks that do not reach the internet.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sensor" / "daemon"))

from log_parser import MODULE_PARSERS
from sensor_daemon import HealthHandler


def with_dependencies(services, names):
    wanted = set()
    waiting = list(names)
    while waiting:
        name = waiting.pop()
        if name not in wanted:
            wanted.add(name)
            waiting += services[name].get("depends_on", {})
    return wanted


def prepare(config, modules, work, image):
    unknown = [name for name in modules if name not in MODULE_PARSERS]
    if unknown:
        sys.exit(f"Unknown module: {', '.join(unknown)}. Modules: {', '.join(MODULE_PARSERS)}")
    wanted = with_dependencies(config["services"],
                               {name for module in modules for name in HealthHandler._module_containers(module)})
    services = {name: service for name, service in config["services"].items() if name in wanted}
    networks = set()
    for service in services.values():
        service.pop("container_name", None)
        service.pop("ports", None)
        networks.update(service.get("networks") or {})
    services["visitor"] = {
        "image": image,
        "profiles": ["visitor"],
        "networks": sorted(networks),
        "environment": {"DECOYS": " ".join(modules)},
        "volumes": [{"type": "bind", "source": str(work), "target": "/repo", "read_only": True}],
        "working_dir": "/repo/tests/decoys",
        "command": ["python", "-m", "pytest", "--confcutdir=.", "check_decoys.py"],
    }
    return {
        "services": services,
        "networks": {name: {"internal": True} for name in sorted(networks)},
        "volumes": {name: {key: value for key, value in (volume or {}).items() if key != "name"}
                    for name, volume in config["volumes"].items()},
    }


if __name__ == "__main__":
    work, image, modules = Path(sys.argv[1]), sys.argv[2], sys.argv[3:] or list(MODULE_PARSERS)
    config = json.loads((work / "sensor.json").read_text())
    for folder in ("ssh", "ftp", "web", "modbus", "mqtt", "telnet", "telnetd", "httpd", "nextjs", "mcp", "mysql",
                   "redis", "files"):
        (work / "sensor" / "logs" / folder).mkdir(parents=True, exist_ok=True)
    (work / "decoys.json").write_text(json.dumps(prepare(config, modules, work, image)))
