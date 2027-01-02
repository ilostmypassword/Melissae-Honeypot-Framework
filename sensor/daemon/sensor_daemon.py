#!/usr/bin/env python3

import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import threading
import time
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Collection, Dict, Optional, Sequence, Set, Tuple

import requests
import yaml

from log_parser import has_backlog, parse_all_modules, load_file_states, save_file_states

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
log = logging.getLogger('melissae-sensor')

# Max batches drained per push cycle: 20 × 500 logs / 10s interval ≈ 1000 logs/s
# sustained, while still yielding regularly to parsing and health reporting.
MAX_BATCHES_PER_CYCLE = 20
SENSOR_ENV = Path(__file__).resolve().parent.parent / '.env'
SENSOR_LURE = SENSOR_ENV.parent / 'persona' / 'lure.json'
MAX_BATCH_BYTES = 3 * 1024 * 1024

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')

def load_config(path: str) -> dict:
    with open(path, 'r') as f:
        return yaml.safe_load(f)

def enabled_modules_from(config: dict) -> dict:
    return {name: (cfg or {}).get('log_path')
            for name, cfg in (config.get('modules') or {}).items()
            if (cfg or {}).get('enabled', False)}

def read_bait_user(env_path: Path) -> Optional[str]:
    try:
        found = re.findall(r"^BAIT_USER=[\"']?([\w-]{1,32})[\"']?\s*$", env_path.read_text(encoding='utf-8'), re.M)
    except (OSError, UnicodeDecodeError):
        return None
    return found[-1] if found else None

# Paths of the web decoy that give the bait account away
def read_lure_paths(manifest: Path) -> Collection[str]:
    try:
        paths = json.loads(manifest.read_text(encoding='utf-8'))['paths']
        return frozenset(p for p in paths if isinstance(p, str))
    except (OSError, ValueError, KeyError, TypeError):
        return frozenset()


# Hashes of the programs shipped with a decoy, read once per image. A visitor who
# copies one of them has brought nothing
class ShippedFiles:
    SHELL_FOLDERS = ('/usr/bin', '/usr/sbin', '/etc/skel')
    FOLDERS = {'ssh': SHELL_FOLDERS, 'telnet': SHELL_FOLDERS, 'mysql': ('/var/cache/private/plugin',)}
    RETRY_SECONDS = 300

    def __init__(self):
        self.by_image: Dict[str, Set[str]] = {}
        self.images: Dict[str, tuple] = {}

    def __call__(self, module: str) -> Collection[str]:
        if module not in self.FOLDERS:
            return ()
        image, checked = self.images.get(module, ('', -self.RETRY_SECONDS))
        if time.monotonic() - checked >= self.RETRY_SECONDS:
            image = self._image(f'melissae_{module}')
            self.images[module] = (image, time.monotonic())
        if image and image not in self.by_image:
            self.by_image[image] = self._hashes(f'melissae_{module}', self.FOLDERS[module])
        return self.by_image.get(image, ())

    @staticmethod
    def _image(container: str) -> str:
        try:
            return subprocess.run(['docker', 'inspect', '-f', '{{.Image}}', container], capture_output=True,
                                  text=True, timeout=10, check=True).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ''

    @staticmethod
    def _hashes(container: str, folders: Sequence[str]) -> Set[str]:
        found = set()
        for folder in folders:
            try:
                with subprocess.Popen(['docker', 'cp', f'{container}:{folder}', '-'], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL) as proc:
                    with tarfile.open(fileobj=proc.stdout, mode='r|') as archive:
                        for member in archive:
                            if member.isreg() and member.size:
                                digest, part = hashlib.sha256(), archive.extractfile(member)
                                for chunk in iter(lambda: part.read(1 << 20), b''):
                                    digest.update(chunk)
                                found.add(digest.hexdigest())
            except (OSError, tarfile.TarError) as e:
                log.warning(f"Files of {container}:{folder} not listed: {e}")
        return found


def config_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0

def resolve_path(path_value: str, base_dir: Path) -> str:
    path = Path(path_value).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return str(path.resolve())

def writable_file_path(path_value: str, fallback_path: str, base_dir: Path) -> str:
    resolved = resolve_path(path_value, base_dir)
    try:
        os.makedirs(os.path.dirname(resolved) or '.', exist_ok=True)
        return resolved
    except PermissionError:
        fallback = resolve_path(fallback_path, base_dir)
        os.makedirs(os.path.dirname(fallback) or '.', exist_ok=True)
        log.warning(f"Cannot write to '{resolved}', falling back to '{fallback}'")
        return fallback

class LogBuffer:
    def __init__(self, db_path: str, max_size_mb: int = 512):
        self.db_path = db_path
        self.max_size_mb = max_size_mb
        os.makedirs(os.path.dirname(db_path) or '.', exist_ok=True)
        self.lock = threading.Lock()
        try:
            self._open()
        except sqlite3.DatabaseError as e:
            if not self.replace_if_damaged(e):
                raise

    def _open(self):
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_db()

    # A power cut can damage the file: keep it aside and start a new one,
    # otherwise no event would ever be sent again
    def replace_if_damaged(self, error: Exception) -> bool:
        if type(error) is not sqlite3.DatabaseError:
            return False
        aside = f"{self.db_path}.damaged-{int(time.time())}"
        log.error(f"Buffer damaged ({error}): moved to '{aside}', starting with an empty one")
        with self.lock:
            self.conn.close()
            os.replace(self.db_path, aside)
            self._open()
        return True

    def _init_db(self):
        with self.conn:
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS pending_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    json_payload TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                )
            ''')
        # Without auto_vacuum the file never shrinks after deletes, so a single
        # backlog spike would keep the size-based pruning below firing forever
        # and silently destroy fresh logs. One-time VACUUM applies the pragma
        # to pre-existing databases.
        try:
            if self.conn.execute('PRAGMA auto_vacuum').fetchone()[0] != 1:
                self.conn.execute('PRAGMA auto_vacuum = FULL')
                self.conn.execute('VACUUM')
        except sqlite3.Error as e:
            print(f"[buffer] auto_vacuum setup failed: {e}")

    def insert(self, logs: list):
        if not logs:
            return
        with self.lock:
            with self.conn:
                self.conn.executemany(
                    'INSERT INTO pending_logs (json_payload, created_at) VALUES (?, ?)',
                    [(json.dumps(l), utc_now_iso()) for l in logs]
                )

    def fetch_batch(self, batch_size: int, max_bytes: int = MAX_BATCH_BYTES) -> list:
        batch, size = [], 0
        with self.lock:
            cursor = self.conn.execute(
                'SELECT id, json_payload FROM pending_logs ORDER BY id LIMIT ?',
                (batch_size,)
            )
            for row in cursor:
                size += len(row[1])
                if batch and size > max_bytes:
                    break
                batch.append(row)
        return batch

    def delete_ids(self, ids: list):
        if not ids:
            return
        with self.lock:
            placeholders = ','.join('?' * len(ids))
            with self.conn:
                self.conn.execute(f'DELETE FROM pending_logs WHERE id IN ({placeholders})', ids)

    def pending_count(self) -> int:
        with self.lock:
            row = self.conn.execute('SELECT COUNT(*) FROM pending_logs').fetchone()
            return row[0] if row else 0

    def oldest_pending(self) -> str:
        with self.lock:
            row = self.conn.execute(
                'SELECT created_at FROM pending_logs ORDER BY id LIMIT 1'
            ).fetchone()
            return row[0] if row else None

    def check_size(self):
        try:
            for _ in range(50):
                size_mb = os.path.getsize(self.db_path) / (1024 * 1024)
                if size_mb <= self.max_size_mb or not self.pending_count():
                    break
                log.warning(f"Buffer size {size_mb:.1f}MB exceeds limit {self.max_size_mb}MB — pruning oldest 10%")
                with self.lock:
                    with self.conn:
                        self.conn.execute(
                            'DELETE FROM pending_logs WHERE id IN '
                            '(SELECT id FROM pending_logs ORDER BY id '
                            ' LIMIT (SELECT COUNT(*) / 10 + 1 FROM pending_logs))'
                        )
        except (OSError, sqlite3.OperationalError):
            pass

class PushClient:
    def __init__(self, config: dict):
        mgr = config['manager']
        sensor = config['sensor']
        self.url = mgr['url'].rstrip('/') + '/api/ingest'
        self.sensor_id = config['sensor_id']
        self.session = requests.Session()
        self.session.cert = (sensor['cert'], sensor['key'])
        self.session.verify = mgr['ca_cert']
        self.batch_size = config['push']['batch_size']
        self.timeout = 30

    def push_batch(self, batch: list) -> dict:
        payload = {
            'sensor_id': self.sensor_id,
            'batch': [json.loads(row[1]) for row in batch]
        }
        resp = self.session.post(self.url, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

def drain_buffer(buffer: LogBuffer, client: PushClient, batch_size: int):
    limit = batch_size
    for _ in range(MAX_BATCHES_PER_CYCLE):
        batch = buffer.fetch_batch(limit)
        if not batch:
            return
        try:
            client.push_batch(batch)
        except requests.HTTPError as e:
            status = e.response.status_code if e.response is not None else None
            if status == 400 and 'json' not in e.response.headers.get('Content-Type', ''):
                raise requests.HTTPError(
                    "certificate refused by the manager (expired or revoked), logs are kept",
                    response=e.response) from e
            if status not in (400, 413):
                raise
            if len(batch) > 1:
                limit = max(1, len(batch) // 2)
                continue
            log.error(f"Log refused by the manager (HTTP {status}), dropped: {batch[0][1][:200]}")
            buffer.delete_ids([batch[0][0]])
            continue
        buffer.delete_ids([row[0] for row in batch])
        limit = min(batch_size, limit * 2)
        yield len(batch)


HEALTH_SOCKET_TIMEOUT = 10
HEALTH_MAX_CONNECTIONS = 256
HEALTH_MAX_CONNECTIONS_PER_IP = 4


MANAGER_ADDRESS_SECONDS = 300


# The name that the manager asks for (manager/scripts/sensor_link.py)
def control_name(ca_cert: str, sensor_id: str) -> str:
    authority = ssl.PEM_cert_to_DER_cert(Path(ca_cert).read_text(encoding='ascii').strip())
    digest = hashlib.sha256(b'control|' + authority + b'|' + sensor_id.encode()).hexdigest()
    return f"{digest[:32]}.internal"


# The certificate names the sensor and its authority. It is shown to the manager, which
# asks for the right name or, before 2.17, comes from its own address. The others get
# an alert, as from any server that does not know the name they ask for
class ManagerOnly:
    def __init__(self, name: str, manager_host: str):
        self.name = name
        self.manager_host = manager_host
        self._addresses: Collection[str] = ()
        self._resolved = float('-inf')
        self._lock = threading.Lock()

    def _manager_addresses(self) -> Collection[str]:
        with self._lock:
            if time.monotonic() - self._resolved >= MANAGER_ADDRESS_SECONDS:
                self._resolved = time.monotonic()
                try:
                    self._addresses = {info[4][0] for info in socket.getaddrinfo(self.manager_host, None)}
                except (OSError, UnicodeError):
                    pass
            return self._addresses

    def __call__(self, sock: ssl.SSLSocket, server_name: Optional[str], _context: ssl.SSLContext) -> Optional[int]:
        if server_name == self.name:
            return None
        try:
            address = sock.getpeername()[0]
            if ipaddress.ip_address(address).is_loopback or address in self._manager_addresses():
                return None
        except (OSError, ValueError):
            pass
        return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME


class MTLSHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler_cls, ssl_context: ssl.SSLContext,
                 max_connections: int = HEALTH_MAX_CONNECTIONS,
                 max_per_ip: int = HEALTH_MAX_CONNECTIONS_PER_IP,
                 socket_timeout: float = HEALTH_SOCKET_TIMEOUT):
        self.ssl_context = ssl_context
        self.socket_timeout = socket_timeout
        self.max_connections = max_connections
        self.max_per_ip = max_per_ip
        self._conn_lock = threading.Lock()
        self._active_total = 0
        self._active_by_ip: dict = {}
        super().__init__(server_address, handler_cls)

    def _acquire_slot(self, ip: str) -> bool:
        with self._conn_lock:
            if (self._active_total >= self.max_connections
                    or self._active_by_ip.get(ip, 0) >= self.max_per_ip):
                return False
            self._active_total += 1
            self._active_by_ip[ip] = self._active_by_ip.get(ip, 0) + 1
            return True

    def _release_slot(self, ip: str) -> None:
        with self._conn_lock:
            self._active_total -= 1
            remaining = self._active_by_ip.get(ip, 1) - 1
            if remaining > 0:
                self._active_by_ip[ip] = remaining
            else:
                self._active_by_ip.pop(ip, None)

    def process_request(self, request, client_address):
        ip = client_address[0] if client_address else ''
        if not self._acquire_slot(ip):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release_slot(ip)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        conn = request
        try:
            request.settimeout(self.socket_timeout)
            conn = self.ssl_context.wrap_socket(request, server_side=True)
            self.finish_request(conn, client_address)
        except (ssl.SSLError, OSError):
            pass
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.shutdown_request(conn)
            self._release_slot(client_address[0] if client_address else '')


class HealthHandler(BaseHTTPRequestHandler):
    sensor_state = {}
    compose_cmd = None
    expected_manager_cn = None
    timeout = HEALTH_SOCKET_TIMEOUT
    manager_cn_guessed = False
    config = None
    enabled_modules = {}
    last_cn_discovery = 0.0
    discovery_lock = threading.Lock()

    def _is_manager(self) -> bool:
        expected_cn = self.__class__.expected_manager_cn
        peer_cn = self._peer_cn()
        if not peer_cn:
            return False
        if expected_cn and peer_cn == expected_cn:
            return True
        cls = self.__class__
        if not cls.manager_cn_guessed:
            return False
        if '.' in peer_cn or ':' in peer_cn:
            return True
        with cls.discovery_lock:
            if time.monotonic() - cls.last_cn_discovery < MANAGER_CN_RETRY_SECONDS:
                return False
            cls.last_cn_discovery = time.monotonic()
            cn = discover_manager_cn(cls.config) if cls.config else None
            if not cn:
                return False
            log.info(f"Manager certificate CN discovered: '{cn}'")
            cls.expected_manager_cn = cn
            cls.manager_cn_guessed = False
        return peer_cn == cn

    def _peer_cn(self) -> str:
        try:
            cert = self.connection.getpeercert()
        except Exception:
            return ""
        if not cert:
            return ""
        for rdn in cert.get('subject', ()):
            for k, v in rdn:
                if k == 'commonName':
                    return v
        return ""

    def do_GET(self):
        if self.path != '/health':
            self.send_error(404)
            return
        if not self._is_manager():
            self._json_response(403, {'error': 'Caller is not the manager'})
            return
        state = self.__class__.sensor_state
        body = json.dumps(state, default=str).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != '/command':
            self.send_error(404)
            return

        if not self._is_manager():
            log.warning(f"/command rejected: peer CN '{self._peer_cn()}' "
                        f"!= expected '{self.__class__.expected_manager_cn}'")
            self._json_response(403, {'error': 'Caller is not the manager'})
            return

        try:
            content_length = int(self.headers.get('Content-Length', 0))
        except ValueError:
            content_length = -1
        if content_length < 0:
            self._json_response(400, {'error': 'Invalid Content-Length'})
            return
        if content_length > 4096:
            self._json_response(413, {'error': 'Payload too large'})
            return

        try:
            raw = self.rfile.read(content_length)
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            self._json_response(400, {'error': 'Invalid JSON'})
            return
        if not isinstance(data, dict):
            self._json_response(400, {'error': 'Invalid JSON'})
            return

        own_id = self.__class__.sensor_state.get('sensor_id')
        if data.get('sensor_id', own_id) != own_id:
            self._json_response(409, {'error': f"This sensor is '{own_id}'"})
            return

        action = data.get('action', '')
        module = data.get('module', 'all')

        allowed_actions = ('start', 'stop', 'restart', 'status')
        if action not in allowed_actions:
            self._json_response(400, {'error': f'Invalid action. Allowed: {allowed_actions}'})
            return

        if not isinstance(action, str) or not isinstance(module, str) or not module or len(module) > 64:
            self._json_response(400, {'error': 'Invalid request'})
            return

        if module != 'all' and not all(c.isalnum() or c in '-_' for c in module):
            self._json_response(400, {'error': 'Invalid module name'})
            return

        compose = self.__class__.compose_cmd
        if not compose:
            self._json_response(500, {'error': 'Compose command not configured'})
            return

        try:
            result = self._exec_compose(compose, action, module)
            self._json_response(200, result)
        except Exception as e:
            log.error(f"Command execution error: {e}")
            self._json_response(500, {'error': 'Command execution failed'})

    MODULE_CONTAINERS = {
        'http': ('melissae_web', 'melissae_proxy'),
        'mysql': ('melissae_mysql', 'melissae_mysql_relay'),
        'redis': ('melissae_redis', 'melissae_redis_relay'),
    }

    @classmethod
    def _module_containers(cls, module: str) -> set:
        return set(cls.MODULE_CONTAINERS.get(module, (f"melissae_{module.replace('-', '_')}",)))

    def _exec_compose(self, compose: list, action: str, module: str) -> dict:
        if action == 'status':
            cmd = ['docker', 'ps', '-a', '--filter', 'name=melissae_',
                   '--format', '{{.Names}}|{{.Status}}']
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            services = []
            for line in proc.stdout.strip().split('\n'):
                if not line:
                    continue
                parts = line.split('|', 1)
                name = parts[0]
                status = parts[1] if len(parts) > 1 else 'unknown'
                if name in NOT_DECOYS:
                    continue
                if module != 'all' and name not in self._module_containers(module):
                    continue
                services.append({'service': name, 'state': status})
            return {'action': 'status', 'services': services}


        ls = subprocess.run(
            ['docker', 'ps', '-a', '--filter', 'name=melissae_',
             '--format', '{{.Names}}'],
            capture_output=True, text=True, timeout=10
        )
        present = set(ls.stdout.split())
        known = present - NOT_DECOYS

        if module == 'all':
            wanted = set()
            for name in self.__class__.enabled_modules:
                wanted |= self._module_containers(name)
            targets = sorted(known if action == 'stop' else known & wanted)
        else:
            wanted = self._module_containers(module)
            targets = sorted(n for n in known if n in wanted)
            if not targets:
                return {'action': action, 'module': module, 'success': False,
                        'error': 'Unknown module'}

        if not targets:
            return {'action': action, 'module': module, 'success': True,
                    'output': 'No matching containers'}

        warning = None
        if action != 'stop' and module != 'all' and module not in self.__class__.enabled_modules:
            warning = f"Module '{module}' is disabled on this sensor: its events are not collected"

        if action in ('start', 'restart') and GUARD_CONTAINER in present:
            subprocess.run(['docker', 'start', GUARD_CONTAINER], capture_output=True, text=True, timeout=30)

        if action == 'start':
            cmd = ['docker', 'start'] + targets
        elif action == 'stop':
            cmd = ['docker', 'stop', '-t', '5'] + targets
        elif action == 'restart':
            cmd = ['docker', 'restart', '-t', '5'] + targets
        else:
            return {'error': 'Unknown action'}

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        return {
            'action': action,
            'module': module,
            'success': proc.returncode == 0,
            'output': (proc.stdout + proc.stderr).strip()[-500:],
            **({'warning': warning} if warning else {}),
        }

    def _json_response(self, code: int, data: dict):
        body = json.dumps(data, default=str).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass

MANAGER_CN_RETRY_SECONDS = 300


def manager_address(config: dict) -> Tuple[str, str]:
    hostport = config['manager'].get('url', '').split('://', 1)[-1].split('/', 1)[0]
    if hostport.startswith('['):
        host, _, rest = hostport[1:].partition(']')
        return host, rest.lstrip(':') or '443'
    host, _, port = hostport.partition(':')
    return host, port or '443'


def discover_manager_cn(config: dict):
    mgr_cfg = config['manager']
    host, port = manager_address(config)
    if not host:
        return None
    try:
        ctx = ssl.create_default_context(cafile=mgr_cfg['ca_cert'])
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(config['sensor']['cert'], config['sensor']['key'])
        with socket.create_connection((host, int(port)), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except (OSError, ValueError, ssl.SSLError) as e:
        log.debug(f"Manager CN discovery failed: {e}")
        return None
    for rdn in cert.get('subject', ()):
        for key, value in rdn:
            if key == 'commonName' and value:
                return value
    return None


def start_health_server(config: dict, sensor_state: dict):
    sensor_cfg = config['sensor']
    mgr_cfg = config['manager']
    port = sensor_cfg.get('health_port', 8444)

    HealthHandler.sensor_state = sensor_state

    HealthHandler.config = config
    expected_cn = mgr_cfg.get('expected_cn')
    if not expected_cn:
        expected_cn = discover_manager_cn(config)
        if expected_cn:
            log.info(f"Manager certificate CN discovered: '{expected_cn}'")
    HealthHandler.manager_cn_guessed = not expected_cn
    HealthHandler.last_cn_discovery = time.monotonic()
    if not expected_cn:
        url = mgr_cfg.get('url', '')
        host = url.split('://', 1)[-1].split('/', 1)[0].split(':', 1)[0]
        expected_cn = host or None
    HealthHandler.expected_manager_cn = expected_cn
    if expected_cn:
        log.info(f"/command endpoint will only accept manager CN '{expected_cn}'")
    else:
        log.warning("No manager CN configured — /command endpoint disabled for safety")

    try:
        subprocess.run(['docker', 'version'], capture_output=True, check=True, timeout=5)
        HealthHandler.compose_cmd = ['docker']
    except Exception:
        log.warning("Docker CLI not found — /command endpoint disabled")
        HealthHandler.compose_cmd = None

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sensor_cfg['cert'], sensor_cfg['key'])
    ctx.load_verify_locations(mgr_cfg['ca_cert'])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.sni_callback = ManagerOnly(control_name(mgr_cfg['ca_cert'], config['sensor_id']), manager_address(config)[0])

    server = MTLSHTTPServer(('0.0.0.0', port), HealthHandler, ctx)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    log.info(f"Health endpoint listening on :{port} (mTLS)")
    return server

EGRESS_STATUS_FILE = '/run/melissae/egress.status'


def egress_firewall_status() -> dict:
    try:
        with open(EGRESS_STATUS_FILE, encoding='utf-8') as f:
            parts = f.read(200).split()
    except OSError:
        return {'state': 'unknown', 'since': None}
    state = parts[0] if parts and parts[0] in ('active', 'inactive') else 'unknown'
    return {'state': state, 'since': parts[1] if len(parts) > 1 else None}


GUARD_CONTAINER = 'melissae_guard'
NOT_DECOYS = {'melissae_sensor', GUARD_CONTAINER, 'melissae_mongo', 'melissae_api', 'melissae_dashboard', 'melissae_inspektor'}


def disk_status(*paths: str) -> dict:
    lowest = None
    for path in paths:
        try:
            fs = os.statvfs(path)
        except OSError:
            continue
        if fs.f_blocks and (lowest is None or fs.f_bavail * fs.f_frsize < lowest['free_bytes']):
            lowest = {'free_bytes': fs.f_bavail * fs.f_frsize, 'total_bytes': fs.f_blocks * fs.f_frsize}
    return lowest or {'free_bytes': None, 'total_bytes': None}


def storage_guard_status() -> str:
    try:
        out = subprocess.check_output(
            ['docker', 'ps', '--format', '{{.Names}}|{{.Status}}', '--filter', f'name=^{GUARD_CONTAINER}$'],
            text=True, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return 'unknown'
    return 'active' if '|Up' in out else 'inactive'


def get_container_statuses() -> list:
    try:
        out = subprocess.check_output(
            ['docker', 'ps', '--all', '--format', '{{.Names}}|{{.Status}}', '--filter', 'name=melissae_'],
            text=True, timeout=5
        )
        modules = []
        for line in out.strip().split('\n'):
            if not line:
                continue
            name, status = line.split('|', 1)
            if name in NOT_DECOYS:
                continue
            running = 'Up' in status
            modules.append({
                'name': name.replace('melissae_', ''),
                'container': name,
                'status': 'running' if running else 'stopped'
            })
        return modules
    except Exception:
        return []


# Docker gives up on a relay that starts before its server, for example after a reboot.
# "stop" stops the relay first: it is started again only if it is missing twice in a row
def start_lost_relays(containers: list, missing: set) -> set:
    states = {c['container']: c['status'] for c in containers}
    lost = {name for name, state in states.items() if name.endswith('_relay') and state == 'stopped'
            and states.get(name[:-len('_relay')]) == 'running'}
    for name in sorted(lost & missing):
        log.warning(f"{name} is stopped while its server runs: starting it")
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(['docker', 'start', name], capture_output=True, timeout=30)
    return lost - missing


def main():
    if len(sys.argv) < 3 or sys.argv[1] != '--config':
        print(f"Usage: {sys.argv[0]} --config <config.yml>")
        sys.exit(1)

    config_path = Path(sys.argv[2]).expanduser().resolve()
    config = load_config(str(config_path))
    base_dir = config_path.parent
    sensor_id = config['sensor_id']
    logs_dir = resolve_path(config.get('logs_dir', '../logs'), base_dir)
    push_interval = config['push']['interval_seconds']
    batch_size = config['push']['batch_size']
    retry_max = config['push']['retry_max_seconds']
    buffer_db = writable_file_path(config['buffer']['db_path'], '../data/buffer.db', base_dir)
    max_buffer = config['buffer']['max_size_mb']
    state_path = writable_file_path(config.get('state_path', '../data/parser_state.json'), '../data/parser_state.json', base_dir)

    # Resolve TLS material paths so they work regardless of cwd
    config['sensor']['cert'] = resolve_path(config['sensor']['cert'], base_dir)
    config['sensor']['key'] = resolve_path(config['sensor']['key'], base_dir)
    config['manager']['ca_cert'] = resolve_path(config['manager']['ca_cert'], base_dir)
    for tls_path in (config['sensor']['cert'], config['sensor']['key'], config['manager']['ca_cert']):
        if not os.path.isfile(tls_path):
            log.error(f"TLS material missing: {tls_path}")
            sys.exit(1)

    enabled_modules = enabled_modules_from(config)
    config_seen_mtime = config_mtime(config_path)

    log.info(f"Sensor '{sensor_id}' starting — {len(enabled_modules)} modules enabled")

    buffer = LogBuffer(buffer_db, max_buffer)
    push_client = PushClient(config)
    os.makedirs(os.path.dirname(state_path) or '.', exist_ok=True)
    parser_state = load_file_states(state_path)

    start_time = datetime.now(timezone.utc)
    last_push_time = None
    last_push_status = None
    retry_delay = push_interval
    next_push = 0.0
    lost_relays = set()

    sensor_state = {
        'sensor_id': sensor_id,
        'status': 'healthy',
        'uptime_seconds': 0,
        'version': '2.18',
        'modules': [],
        'buffer': {'pending_logs': 0, 'oldest_pending': None},
        'last_push': None,
        'last_push_status': None,
    }

    shipped_files = ShippedFiles()
    HealthHandler.enabled_modules = enabled_modules
    health_server = start_health_server(config, sensor_state)

    running = True

    def handle_signal(signum, frame):
        nonlocal running
        log.info(f"Received signal {signum}, shutting down...")
        running = False

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    while running:
        loop_start = time.time()

        mtime = config_mtime(config_path)
        if mtime != config_seen_mtime:
            config_seen_mtime = mtime
            try:
                reloaded = enabled_modules_from(load_config(str(config_path)) or {})
                if reloaded != enabled_modules:
                    log.info(f"Config changed — enabled modules: {', '.join(sorted(reloaded)) or 'none'}")
                    enabled_modules = HealthHandler.enabled_modules = reloaded
            except (OSError, yaml.YAMLError, AttributeError) as e:
                log.warning(f"Config reload failed, keeping current modules: {e}")

        backlog = False
        try:
            new_logs = parse_all_modules(logs_dir, enabled_modules, parser_state, read_bait_user(SENSOR_ENV),
                                         read_lure_paths(SENSOR_LURE), shipped_files)
            if new_logs:
                try:
                    buffer.insert(new_logs)
                except Exception:
                    parser_state = load_file_states(state_path)
                    raise
                save_file_states(state_path, parser_state)
                log.info(f"Parsed {len(new_logs)} new log entries")
            backlog = has_backlog(parser_state)
        except Exception as e:
            log.error(f"Parse error: {e}")
            buffer.replace_if_damaged(e)

        # A failed push is retried later and later, but the logs are still read
        # at every cycle: the storage guard deletes the oldest lines of a full log
        if time.monotonic() >= next_push:
            try:
                # Drain the buffer instead of sending a single batch per cycle:
                # one batch per interval caps throughput at batch_size/interval
                # logs/s and lets the backlog grow without bound under load.
                pushed_logs = 0
                for sent in drain_buffer(buffer, push_client, batch_size):
                    pushed_logs += sent
                    last_push_time = utc_now_iso()
                    last_push_status = 'success'
                    retry_delay = push_interval
                if pushed_logs:
                    log.info(f"Pushed {pushed_logs} logs "
                             f"(buffer backlog: {buffer.pending_count()})")
            except requests.RequestException as e:
                last_push_status = 'failed'
                retry_delay = min(retry_delay * 2, retry_max)
                next_push = time.monotonic() + retry_delay
                log.warning(f"Push failed (retry in {retry_delay}s): {e}")
            except Exception as e:
                last_push_status = 'failed'
                log.error(f"Push error: {e}")
                buffer.replace_if_damaged(e)

        try:
            buffer.check_size()
            pending, oldest_pending = buffer.pending_count(), buffer.oldest_pending()
        except sqlite3.Error as e:
            log.error(f"Buffer error: {e}")
            buffer.replace_if_damaged(e)
            pending, oldest_pending = 0, None
        containers = get_container_statuses()
        lost_relays = start_lost_relays(containers, lost_relays)
        sensor_state.update({
            'uptime_seconds': int((datetime.now(timezone.utc) - start_time).total_seconds()),
            'modules': containers,
            'egress_firewall': egress_firewall_status(),
            'disk': disk_status(logs_dir, os.path.dirname(buffer_db)),
            'storage_guard': storage_guard_status(),
            'buffer': {
                'pending_logs': pending,
                'oldest_pending': oldest_pending,
            },
            'last_push': last_push_time,
            'last_push_status': last_push_status,
            'status': 'healthy' if last_push_status != 'failed' or pending < 1000 else 'degraded',
        })

        elapsed = time.time() - loop_start
        sleep_time = 0 if backlog and last_push_status != 'failed' else max(0, push_interval - elapsed)
        if running and sleep_time > 0:
            time.sleep(min(sleep_time, 1.0))
            remaining = sleep_time - 1.0
            while running and remaining > 0:
                time.sleep(min(remaining, 1.0))
                remaining -= 1.0

    log.info("Sensor daemon stopped")
    health_server.shutdown()

if __name__ == '__main__':
    main()
