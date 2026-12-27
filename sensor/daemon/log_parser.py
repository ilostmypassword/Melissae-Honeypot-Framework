#!/usr/bin/env python3

import codecs
import errno
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Collection, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote

_IPV4 = r'\d{1,3}(?:\.\d{1,3}){3}'

SYSLOG_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})'
    r'|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+\S+\s+(?P<proc>[^\s\[\]:]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$'
)

SYSLOG_REPEATED_RE = re.compile(r'^message repeated (?P<times>\d+) times: \[ ?(?P<inner>.*)\]$')
REPEATED_COMMAND_RE = re.compile(r'^(?P<ts>\S+ \| )message repeated (?P<times>\d+) times: \[ ?(?P<inner>.*)\]$')

ATTEMPT = (rf'attempt from=(?P<ip>{_IPV4})(?: port=(?P<port>\d{{1,5}}))?'
           r' user=(?P<user>(?:[0-9a-f]{2}){0,256})(?: secret=(?P<secret>(?:[0-9a-f]{2}){0,128}))?')
SSH_ATTEMPT_RE = re.compile(ATTEMPT)
FTP_ATTEMPT_RE = re.compile(
    rf'(?P<ts>\w{{3}} \w{{3}} [\d ]?\d \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] {ATTEMPT}')
TELNET_ATTEMPT_RE = re.compile(rf'(?P<ts>\S+) \S+ login\[(?P<pid>\d+)\]: pam_[a-z]+\(login:auth\): {ATTEMPT}')

SSH_MESSAGE_PATTERNS = [
    re.compile(
        r'(?P<action>Failed password|Accepted password|Accepted publickey'
        r'|Accepted keyboard-interactive(?:/pam)?) for (?:invalid user )?(?P<user>.*)'
        rf' from (?P<ip>{_IPV4}) port (?P<port>\d+)(?: ssh2(?:: .*)?)?'
    ),
    re.compile(
        rf'(?P<action>Invalid user) (?P<user>.*) from (?P<ip>{_IPV4}) port (?P<port>\d+)'
    ),
]

PATTERNS = {
    'ssh_auth': {
        'source': 'ssh/sshd.log',
    },
    'ssh_commands': {
        'source': 'ssh/commands.log',
        'pattern': re.compile(r'(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| (?P<ip>\d+\.\d+\.\d+\.\d+) \| (?P<command>.+)')
    },
    'ftp': {
        'source': 'ftp/vsftpd.log',
        'patterns': {
            'connect': re.compile(rf'(\w{{3}} \w{{3}} \s?\d{{1,2}} \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] CONNECT: Client "(?P<ip>{_IPV4})"$'),
            'login': re.compile(rf'(\w{{3}} \w{{3}} \s?\d{{1,2}} \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] \[(?P<user>.*)\] (?P<status>OK|FAIL) LOGIN: Client "(?P<ip>{_IPV4})"(?:, .*)?$'),
            'transfer': re.compile(rf'(\w{{3}} \w{{3}} \s?\d{{1,2}} \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] \[(?P<user>[^\]]+)\] OK (?P<type>UPLOAD|DOWNLOAD): Client "(?P<ip>{_IPV4})", "(?P<file>.+?)", (?P<size>\d+) bytes'),
            'transfer_fail': re.compile(rf'(\w{{3}} \w{{3}} \s?\d{{1,2}} \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] \[(?P<user>[^\]]+)\] FAIL (?P<type>UPLOAD|DOWNLOAD): Client "(?P<ip>{_IPV4})", "(?P<file>.+?)",'),
            'command': re.compile(rf'(\w{{3}} \w{{3}} \s?\d{{1,2}} \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] \[(?P<user>[^\]]*)\] FTP command: Client "(?P<ip>{_IPV4})", "(?P<cmd>DELE|MKD|RMD|CWD|RNFR|RNTO|APPE|SITE|RETR|STOR|STOU|LIST|NLST|MLSD|MLST|SIZE|MDTM)(?: (?P<arg>[^"]+))?"'),
            'any': re.compile(rf'(\w{{3}} \w{{3}} \s?\d{{1,2}} \d{{2}}:\d{{2}}:\d{{2}} \d{{4}}) \[pid (?P<pid>\d+)\] (?:\[[^\]]*\] )?[A-Z][A-Za-z ]*: Client "(?P<ip>{_IPV4})"'),
        }
    },
    'http': {
        'source': 'web/access.log',
        'pattern': re.compile(
            r'^(?P<ip>\S+) - - \[(?P<ts>[^\]"]*)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d+) \d+'
            r' "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)"(?: "(?P<body>(?:[^"\\]|\\.)*)")?$'
        )
    },
    'modbus': {
        'source': 'modbus/modbus.log',
        'pattern': re.compile(r'(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| (?P<ip>\d+\.\d+\.\d+\.\d+) \| (?P<action>.+?)(?:\s\|\s(?P<details>\{.*\}))?$')
    },
    'mqtt': {
        'source': 'mqtt/mosquitto.log',
        'patterns': {
            'connect': re.compile(rf'^(?P<date>\d+): New client connected from (?P<ip>{_IPV4}):\d+'
                                  r'(?: as (?P<client>.+?)(?: \(p\d+, c\d+, k\d+.*\))?\.?)?$'),
            'disconnect': re.compile(rf'^(?P<date>\d+): Client (?:(?P<peer>.+) \[(?P<ip>{_IPV4}):\d+\]|(?P<user>.+?)) disconnected\b'),
            'subscribe': re.compile(r'^(?P<date>\d+): Received SUBSCRIBE from (?P<user>.+)$'),
            'subscribe_topic': re.compile(r'^(?:\d+: \t|\s+)(?P<path>.+?)(?: \(QoS \d\))?$'),
            'publish': re.compile(r"^(?P<date>\d+): Received PUBLISH from (?P<user>.+?) \(d\d, q\d, r\d, m\d+, '(?P<path>.*)', \.\.\. \((?P<size>\d+) bytes\)\)?$")
        }
    },
    'telnet': {
        'source': 'telnet/auth.log',
        'patterns': {
            'failed_login': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+FAILED LOGIN.*?from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\'(?:\s+FOR\s+\'(?P<user>.*)\'(?:, .*)?$)?'
            ),
            'pam_failure': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+pam_unix\(login:auth\):\s+authentication failure.*?rhost=(?P<ip>\d+\.\d+\.\d+\.\d+)(?:\s+user=(?P<user>\S+))?'
            ),
            'logged_in': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+\'(?P<user>[^\']+)\' logged in\s+on\s+\'[^\']*\'\s+from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\''
            ),
            'root_login': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+ROOT LOGIN.*?from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\''
            ),
            'session_opened': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+'
                r'pam_warn\(login:session\):\s+function=\[pam_sm_open_session\].*?\buser=\[(?P<user>[^\]]+)\]'
                r'.*?\brhost=\[(?P<ip>\d+\.\d+\.\d+\.\d+)\]'
            ),
        }
    },
    'telnet_commands': {
        'source': 'telnet/commands.log',
        'pattern': re.compile(r'(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| (?P<ip>\d+\.\d+\.\d+\.\d+) \| (?P<user>\S+) \| (?P<command>.+)')
    },
    'telnet_cve_2026_24061': {
        'source': 'telnetd/auth.log',
        'patterns': {
            'failed_login': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+FAILED LOGIN.*?from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\'(?:\s+FOR\s+\'(?P<user>.*)\'(?:, .*)?$)?'
            ),
            'root_login': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+ROOT LOGIN.*?from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\''
            ),
            'pam_failure': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+pam_unix\(login:auth\):\s+authentication failure.*?rhost=(?P<ip>\d+\.\d+\.\d+\.\d+)(?:\s+user=(?P<user>\S+))?'
            ),
        }
    },
    'http_cve_2021_41773': {
        'source': 'httpd/access.log',
        'pattern': re.compile(
            r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+[+-]\d{4}) (?P<ip>\S+) (?P<status>\d{3}) \S+'
            r' "(?P<request>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)" "(?P<body>(?:[^"\\]|\\.)*)"$'
        )
    },
    'http_cve_2025_55182': {
        'source': 'nextjs/access.log',
    },
    'mcp': {
        'source': 'mcp/access.log',
    },
    'mysql': {
        'source': 'mysql/access.log',
    },
    'redis': {
        'source': 'redis/access.log',
    },
    'telnet_cve_2026_24061_commands': {
        'source': 'telnetd/commands.log',
        'pattern': re.compile(r'(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| (?P<ip>\d+\.\d+\.\d+\.\d+) \| (?P<user>\S+) \| (?P<command>.+)')
    }
}

SHELL_AUDIT_RE = re.compile(
    rf'^(?P<ts>\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}:\d{{2}}:\d{{2}}(?:\.\d+)?(?:Z|[+-]\d{{2}}:\d{{2}})) \| ?'
    rf'(?P<ip>{_IPV4}) \| (?P<user>[^|\s]+) \| (?P<command>.+)$'
)

TELNET_PID_RE = re.compile(r'^\S+\s+\S+\s+login\[(?P<pid>\d+)\]:')
TELNET_RHOST_RE = re.compile(
    rf'^\S+\s+\S+\s+login\[\d+\]:\s+pam_unix\(login:\w+\):[^=]*?(?:\s\w+=\S*)*?\s+rhost=(?P<ip>{_IPV4})(?:\s|$)'
)

MAX_STATE_MAP_ENTRIES = 5000
MAX_FIELD_LEN = 4096
MAX_READ_BYTES = 16 * 1024 * 1024
MAX_REPEATED = 100
SHELL_LOGIN_WINDOW = timedelta(hours=24)
SHELL_LOGIN_SLACK = timedelta(minutes=5)


def remember(mapping: Dict[str, str], key: str, value: str,
             max_entries: int = MAX_STATE_MAP_ENTRIES) -> None:
    mapping.pop(key, None)
    mapping[key] = value
    while len(mapping) > max_entries:
        mapping.pop(next(iter(mapping)))

def note_shell_login(logins: Optional[Dict[str, str]], module: str, ip: str, dt: datetime) -> None:
    if logins is None or not ip:
        return
    when = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    remember(logins, f"{module}|{ip}", when.astimezone(timezone.utc).isoformat())


def shell_login_trusted(logins: Optional[Dict[str, str]], module: str, ip: str, dt: datetime) -> bool:
    if logins is None:
        return True
    seen = logins.get(f"{module}|{ip}")
    if not seen:
        return False
    try:
        login_at = datetime.fromisoformat(seen)
    except ValueError:
        return False
    when = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return login_at - SHELL_LOGIN_SLACK <= when <= login_at + SHELL_LOGIN_WINDOW


def _session_time(dt: datetime) -> str:
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


# All the visitors of a decoy share its account: nothing in a file says who
# dropped it. This keeps, from the logs, what is needed to tell
def note_session(sessions: Optional[Dict[str, Dict]], module: str, pid: Optional[str], ip: Optional[str],
                 dt: datetime) -> None:
    if sessions is not None and pid and ip:
        remember(sessions, f'{module}|{pid}', {'ip': ip, 'start': _session_time(dt), 'end': None})


def end_session(sessions: Optional[Dict[str, Dict]], module: str, pid: Optional[str], dt: datetime) -> None:
    session = (sessions or {}).get(f'{module}|{pid}')
    if session and not session['end']:
        session['end'] = _session_time(dt)


def end_all_sessions(sessions: Optional[Dict[str, Dict]], module: str, dt: datetime) -> None:
    for key, session in (sessions or {}).items():
        if key.startswith(f'{module}|') and not session['end']:
            session['end'] = _session_time(dt)


def compute_uid(log: Dict) -> str:
    key_fields = ['protocol', 'timestamp', 'date', 'hour', 'ip', 'port', 'action', 'path', 'user', 'user-agent',
                  'status', 'kind']
    payload = {k: log.get(k) for k in key_fields if k in log}
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()

def printable(raw: bytes, limit: Optional[int] = None) -> str:
    decoder = codecs.getincrementaldecoder('utf-8')('backslashreplace')
    text = decoder.decode(raw, final=limit is None or len(raw) < limit)
    return escape_unprintable(text)


def escape_unprintable(text: str) -> str:
    def escaped(char: str) -> str:
        code = ord(char)
        return f'\\x{code:02x}' if code < 0x80 else f'\\u{code:04x}' if code < 0x10000 else f'\\U{code:08x}'
    return ''.join(c if c.isprintable() else escaped(c) for c in text)


_VIS_RE = re.compile(rb'\\(\\|[0-3][0-7]{2})')


def _ssh_username(logged: str) -> str:
    raw = _VIS_RE.sub(lambda m: b'\\' if m.group(1) == b'\\' else bytes([int(m.group(1), 8)]),
                      logged.encode('utf-8', errors='replace'))
    return printable(raw)


def create_entry(protocol: str, dt: datetime, ip: str, action: str,
                 path: str = None, user_agent: str = None,
                 user: Optional[str] = None, cve: Optional[str] = None,
                 port: Optional[int] = None, kind: Optional[str] = None,
                 status: Optional[int] = None,
                 password: Optional[str] = None, client: Optional[str] = None,
                 bait: Optional[str] = None, body: Optional[str] = None,
                 sha256: Optional[str] = None, size: Optional[int] = None,
                 file_type: Optional[str] = None) -> Dict:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    else:
        dt = dt.replace(tzinfo=timezone.utc)
    timestamp = dt.isoformat(timespec='microseconds').replace('+00:00', 'Z')
    action, path, user_agent, user, client, body = (
        escape_unprintable(v)[:MAX_FIELD_LEN] if isinstance(v, str) else v
        for v in (action, path, user_agent, user, client, body))
    entry = {
        "protocol": protocol,
        "date": dt.strftime('%Y-%m-%d'),
        "hour": dt.strftime('%H:%M:%S'),
        "timestamp": timestamp,
        "ip": ip,
        "action": action,
    }
    if path:
        entry["path"] = path
    if user_agent:
        entry["user-agent"] = user_agent
    if user:
        entry["user"] = user
    if password is not None:
        entry["password"] = password
    if cve:
        entry["cve"] = cve
    if port is not None:
        entry["port"] = port
    if kind:
        entry["kind"] = kind
    if status is not None:
        entry["status"] = status
    if client:
        entry["client"] = client
    if bait:
        entry["bait"] = bait
    if body:
        entry["body"] = body
    if sha256:
        entry.update({"sha256": sha256, "size": size, "file_type": file_type})
    entry["hash"] = compute_uid(entry)
    return entry

_PENDING_TTL = timedelta(seconds=60)
_HELD_AT = '_held_at'
_ATTEMPT = '_attempt'


def _hold(pending: Dict[str, Dict], logs: List[Dict], key: str, entry: Dict) -> None:
    _flush_pending(pending, logs, key)
    while len(pending) >= MAX_STATE_MAP_ENTRIES:
        _flush_pending(pending, logs, next(iter(pending)))
    pending[key] = {**entry, _HELD_AT: datetime.now(timezone.utc).isoformat()}


def _flush_pending(pending: Dict[str, Dict], logs: List[Dict], key: Optional[str] = None) -> None:
    if key is not None:
        entry = pending.pop(key, None)
        if entry:
            entry.pop(_HELD_AT, None)
            entry.pop(_ATTEMPT, None)
            logs.append(entry)
        return
    cutoff = datetime.now(timezone.utc) - _PENDING_TTL
    for k in [k for k, e in pending.items()
              if parse_iso8601_ts(e.get(_HELD_AT) or e['timestamp']) < cutoff]:
        _flush_pending(pending, logs, k)


def _hold_attempt(pending: Dict[str, Dict], logs: List[Dict], key: str, protocol: str,
                  dt: datetime, attempt: "re.Match") -> None:
    port, secret = attempt.group('port'), attempt.group('secret')
    _hold(pending, logs, key, {_ATTEMPT: True, **create_entry(
        protocol, dt, attempt.group('ip'), 'Login failed',
        user=printable(bytes.fromhex(attempt.group('user')), 256),
        password=None if secret is None else printable(bytes.fromhex(secret), 128),
        port=int(port) if port else None)})


def _has_attempt(pending: Dict[str, Dict], key: Optional[str]) -> bool:
    return _ATTEMPT in pending.get(key, {})


def _take_attempt(pending: Dict[str, Dict], key: Optional[str], user: Optional[str]) -> Dict:
    if not _has_attempt(pending, key):
        return {'user': user}
    held = pending.pop(key)
    return {'user': held.get('user'), 'password': held.get('password')}


def parse_iso8601_ts(datetime_str: str) -> datetime:
    cleaned = datetime_str.replace('Z', '+00:00')
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)

def load_file_states(state_path: str) -> Dict:
    if os.path.exists(state_path):
        try:
            with open(state_path, 'r') as f:
                state = json.load(f)
            if isinstance(state, dict):
                return state
            raise ValueError("not a JSON object")
        except ValueError as e:
            print(f"[log_parser] {state_path} is unreadable, reading the logs from the start: {e}")
    return {"files": {}, "telnet_pid_to_ip": {}}

def save_file_states(state_path: str, state: Dict) -> None:
    tmp = state_path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f)
    os.replace(tmp, state_path)

def _next_data(f, offset: int, size: int) -> int:
    seek_data = getattr(os, 'SEEK_DATA', None)
    if seek_data is None or offset >= size:
        return offset
    try:
        return f.seek(offset, seek_data)
    except OSError as e:
        return size if e.errno == errno.ENXIO else offset


def has_backlog(state: Dict) -> bool:
    return any(isinstance(s, dict) and s.get('backlog') for s in state.get('files', {}).values())


def read_new_lines(source: str, file_states: Dict) -> List[str]:
    if not os.path.exists(source):
        return []
    try:
        stats = os.stat(source)
        size = stats.st_size
        inode = stats.st_ino
        state = file_states.get(source, {})
        offset = state.get('offset', 0)
        prev_inode = state.get('inode', 0)

        # Reset on rotation: inode changed or file shrunk. The mtime says nothing:
        # it also goes backward when the clock of the host is corrected
        if inode != prev_inode or size < offset:
            offset = 0
            state = {}

        with open(source, 'rb', buffering=0) as f:
            start = _next_data(f, offset, size)
            f.seek(start)
            data = f.read(MAX_READ_BYTES)

        gap = bool(state.get('gap'))
        kept = data.lstrip(b'\0') if data.startswith(b'\0') else data
        start += len(data) - len(kept)
        if start > offset:
            gap = True
            print(f"[log_parser] {source}: {start - offset} bytes were dropped before being read "
                  f"(log size limit reached)")
        offset, data = start, kept
        if gap and data:
            first_nl = data.find(b'\n')
            skipped = len(data) if first_nl == -1 else first_nl + 1
            gap = first_nl == -1
            offset, data = offset + skipped, data[skipped:]

        # Only consume complete lines: a line still being written (no trailing
        # newline yet) stays unread until the next pass, otherwise it would be
        # consumed half-parsed and lost for good
        if data and not data.endswith(b'\n'):
            last_nl = data.rfind(b'\n')
            if last_nl == -1 and len(data) == MAX_READ_BYTES:
                offset += len(data)
            data = data[:last_nl + 1] if last_nl != -1 else b''
        new_offset = offset + len(data)
        # Split strictly on \n (splitlines would also break on \v, \f, \x85…
        # which can appear inside attacker-controlled log content)
        lines = [chunk.decode('utf-8', errors='replace') + '\n'
                 for chunk in data.split(b'\n')[:-1]]

        file_states[source] = {
            'offset': new_offset,
            'size': size,
            'inode': inode,
        }
        if gap:
            file_states[source]['gap'] = True
        if size - new_offset >= MAX_READ_BYTES:
            file_states[source]['backlog'] = True
        return lines
    except OSError as e:
        print(f"[log_parser] Unable to read {source}: {e}")
        return []

def parse_ssh_auth(logs_dir: str, file_states: Dict,
                   logins: Optional[Dict[str, str]] = None,
                   pending: Optional[Dict[str, Dict]] = None,
                   sessions: Optional[Dict[str, Dict]] = None) -> List[Dict]:
    logs = []
    if pending is None:
        pending = {}
    source = os.path.join(logs_dir, PATTERNS['ssh_auth']['source'])
    for line in read_new_lines(source, file_states):
        header = SYSLOG_LINE_RE.match(line.rstrip('\r\n'))
        if not header or not header.group('proc').startswith('sshd'):
            continue
        msg = header.group('msg').rstrip()
        repeated = SYSLOG_REPEATED_RE.match(msg)
        times = 1
        if repeated:
            msg = repeated.group('inner').rstrip()
            times = _repetitions(repeated)

        attempt = SSH_ATTEMPT_RE.fullmatch(msg)
        if attempt:
            dt = _parse_syslog_ts(header.group('ts'))
            connection = f"{attempt.group('ip')}|{attempt.group('port')}"
            if dt and not _has_attempt(pending, connection):
                pending.pop(connection, None)
            for _ in range(times if dt else 0):
                _hold_attempt(pending, logs, connection, 'ssh', dt, attempt)
            continue

        if msg.startswith(('pam_unix(sshd:session): session closed', 'Server listening on ')):
            dt = _parse_syslog_ts(header.group('ts'))
            if dt and msg.startswith('Server'):
                end_all_sessions(sessions, 'ssh', dt)
            elif dt:
                end_session(sessions, 'ssh', header.group('pid'), dt)
            continue

        match = None
        for pattern in SSH_MESSAGE_PATTERNS:
            match = pattern.fullmatch(msg)
            if match:
                break
        if not match:
            continue

        dt = _parse_syslog_ts(header.group('ts'))
        if not dt:
            continue

        action = match.group('action')
        if action.startswith('Accepted'):
            action_desc = 'Login successful'
            note_shell_login(logins, 'ssh', match.group('ip'), dt)
            note_session(sessions, 'ssh', header.group('pid'), match.group('ip'), dt)
        else:
            action_desc = 'Login failed'

        connection = f"{match.group('ip')}|{match.group('port')}"
        credentials = {'user': _ssh_username(match.group('user'))}
        if action.endswith('password'):
            credentials = _take_attempt(pending, connection, credentials['user'])
        elif _has_attempt(pending, connection):
            _flush_pending(pending, logs, connection)
        entry = create_entry('ssh', dt, match.group('ip'), action_desc,
                             port=int(match.group('port')), **credentials)
        if action == 'Invalid user':
            _hold(pending, logs, connection, entry)
            continue
        pending.pop(connection, None)
        logs.extend(dict(entry) for _ in range(times))
    _flush_pending(pending, logs)
    return logs


def _repetitions(match: "re.Match") -> int:
    return max(1, min(int(match.group('times')[:6]), MAX_REPEATED))


def _parse_syslog_ts(raw: str) -> Optional[datetime]:
    try:
        if raw[:4].isdigit():
            return parse_iso8601_ts(raw)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        dt = datetime.strptime(f"{now.year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
        if dt - now > timedelta(days=1):
            dt = dt.replace(year=now.year - 1)
        return dt
    except (ValueError, OverflowError):
        return None

SFTP_SERVER = "/usr/lib/openssh/sftp-server"
SFTP_OPTIONS = " -f AUTHPRIV -l INFO"


def _shell_command(line: str, legacy: "re.Pattern") -> Optional[tuple]:
    line = line.strip()
    match = SHELL_AUDIT_RE.match(line)
    if match:
        try:
            dt = parse_iso8601_ts(match.group('ts'))
        except (ValueError, OverflowError):
            return None
        user = match.group('user')
        return dt, match.group('ip'), None if user == 'unknown' else user, match.group('command').strip()
    match = legacy.match(line)
    if not match:
        return None
    try:
        dt = datetime.strptime(match.group('date'), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    user = match.group('user') if 'user' in match.groupdict() else None
    if user == 'unknown':
        user = None
    return dt, match.group('ip'), user, re.sub(r'^\d+\s+', '', match.group('command').strip())


def _parse_shell_commands(logs_dir: str, file_states: Dict, logins: Optional[Dict[str, str]],
                          source: str, protocol: str, module: str, **fields) -> List[Dict]:
    logs = []
    for line in read_new_lines(os.path.join(logs_dir, PATTERNS[source]['source']), file_states):
        # rsyslog may group the same command sent several times in a row
        repeated = REPEATED_COMMAND_RE.match(line.strip())
        times = 1
        if repeated:
            line = repeated.group('ts') + repeated.group('inner')
            times = _repetitions(repeated)
        parsed = _shell_command(line, PATTERNS[source]['pattern'])
        if not parsed:
            continue
        dt, ip, user, command = parsed
        if not command or not shell_login_trusted(logins, module, ip, dt):
            continue
        # Started by sshd, not typed: its options are ours, not the visitor's
        if command == SFTP_SERVER + SFTP_OPTIONS:
            command = SFTP_SERVER
        entry = create_entry(protocol, dt, ip, command, user=user, kind='command', **fields)
        logs.extend(dict(entry) for _ in range(times))
    return logs


def parse_ssh_commands(logs_dir: str, file_states: Dict,
                       logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    return _parse_shell_commands(logs_dir, file_states, logins, 'ssh_commands', 'ssh', 'ssh')

_FTP_CMD_LABELS = {
    'DELE': 'DELETE',
    'MKD':  'MKDIR',
    'RMD':  'RMDIR',
    'CWD':  'CD',
    'RNFR': 'RENAME FROM',
    'RNTO': 'RENAME TO',
    'APPE': 'APPEND',
    'SITE': 'SITE',
    'RETR': 'GET',
    'STOR': 'PUT',
    'STOU': 'PUT',
    'LIST': 'LIST',
    'NLST': 'NLST',
    'MLSD': 'MLSD',
    'MLST': 'MLST',
    'SIZE': 'SIZE',
    'MDTM': 'MDTM',
}

_FTP_TRANSFER_VERBS = {'RETR': 'GET', 'STOR': 'PUT', 'STOU': 'PUT', 'APPE': 'PUT'}
_FTP_CLIENT_MARKER = 'Client "'
_FTP_PID_RE = re.compile(r'\w{3} \w{3} \s?\d{1,2} \d{2}:\d{2}:\d{2} \d{4} \[pid (?P<pid>\d+)\] ')
_FTP_CLIENT_IP_RE = re.compile(rf'Client "({_IPV4})"')


def _resolve_ambiguous_ftp_ip(line: str, pid_to_ip: Dict[str, str]) -> Optional[str]:
    pid_match = _FTP_PID_RE.match(line)
    if pid_match and pid_match.group('pid') in pid_to_ip:
        return pid_to_ip[pid_match.group('pid')]
    connected = set(pid_to_ip.values())
    known = {ip for ip in _FTP_CLIENT_IP_RE.findall(line) if ip in connected}
    return known.pop() if len(known) == 1 else None


def parse_ftp(logs_dir: str, file_states: Dict,
              pid_to_ip: Optional[Dict[str, str]] = None,
              pending: Optional[Dict[str, Dict]] = None) -> List[Dict]:
    logs = []
    if pid_to_ip is None:
        pid_to_ip = {}
    if pending is None:
        pending = {}
    p = PATTERNS['ftp']['patterns']
    source = os.path.join(logs_dir, PATTERNS['ftp']['source'])
    for line in read_new_lines(source, file_states):
        line = line.rstrip('\r\n')
        attempt = FTP_ATTEMPT_RE.fullmatch(line)
        if attempt:
            try:
                dt = datetime.strptime(attempt.group('ts'), '%a %b %d %H:%M:%S %Y')
            except ValueError:
                continue
            _hold_attempt(pending, logs, attempt.group('pid'), 'ftp', dt, attempt)
            continue
        markers = line.count(_FTP_CLIENT_MARKER)
        if markers == 0:
            continue
        resolved_ip = None
        if markers == 1:
            trusted = p['connect'].match(line) or p['login'].match(line) or p['any'].match(line)
            if trusted is not None:
                remember(pid_to_ip, trusted.group('pid'), trusted.group('ip'))
        else:
            resolved_ip = _resolve_ambiguous_ftp_ip(line, pid_to_ip)
            if resolved_ip is None:
                continue

        for pattern_name in ['command', 'transfer', 'transfer_fail', 'connect', 'login']:
            match = p[pattern_name].match(line)
            if not match:
                continue
            ip = resolved_ip or match.group('ip')
            try:
                dt = datetime.strptime(match.group(1), '%a %b %d %H:%M:%S %Y')
            except ValueError:
                break
            pid = match.group('pid')
            if pattern_name == 'command':
                _flush_pending(pending, logs, pid)
                cmd = match.group('cmd')
                arg = (match.group('arg') or '').strip()
                user = match.group('user') or None
                if cmd in _FTP_TRANSFER_VERBS:
                    action = f"{_FTP_TRANSFER_VERBS[cmd]} {arg or '-'} (refused)"
                    _hold(pending, logs, pid, create_entry('ftp', dt, ip, action, user=user))
                    break
                label = _FTP_CMD_LABELS.get(cmd, cmd)
                action = f"{label} {arg}" if arg else label
                logs.append(create_entry('ftp', dt, ip, action, user=user))
            elif pattern_name in ('transfer', 'transfer_fail'):
                pending.pop(pid, None)
            if pattern_name == 'transfer':
                verb = 'PUT' if match.group('type') == 'UPLOAD' else 'GET'
                logs.append(create_entry('ftp', dt, ip,
                                         f"{verb} {match.group('file')} ({match.group('size')} bytes)",
                                         user=match.group('user')))
            elif pattern_name == 'transfer_fail':
                verb = 'PUT' if match.group('type') == 'UPLOAD' else 'GET'
                logs.append(create_entry('ftp', dt, ip,
                                         f"{verb} {match.group('file')} (failed)",
                                         user=match.group('user')))
            elif pattern_name == 'connect':
                _flush_pending(pending, logs, pid)
                logs.append(create_entry('ftp', dt, ip, 'Connection established'))
            elif pattern_name == 'login':
                status = 'Login successful' if match.group('status') == 'OK' else 'Login failed'
                logs.append(create_entry('ftp', dt, ip, status,
                                         **_take_attempt(pending, pid, match.group('user'))))
            break
    _flush_pending(pending, logs)
    return logs

# What the sign-in pages of the web decoy may use (pages.py)
FORM_PATHS = ('/login', '/signin', '/sign-in', '/auth', '/auth/login', '/account/login', '/session', '/user/login')
USER_FIELDS = ('username', 'user', 'login', 'email', 'userid', 'account')
PASSWORD_FIELDS = ('password', 'passwd', 'pass', 'pwd')
FORM_STATUSES = (200, 401, 403, 422)


# The sign-in form of the web decoy, which refuses every account
def _form_login(method: str, target: str, status: int, body: str) -> Optional[Dict]:
    if method != 'POST' or target.split('?', 1)[0] not in FORM_PATHS or status not in FORM_STATUSES:
        return None
    try:
        form = parse_qs(body, keep_blank_values=True, max_num_fields=50)
    except ValueError:
        return None
    user = next((form[field] for field in USER_FIELDS if field in form), None)
    if user is None:
        return None
    password = next((form[field] for field in PASSWORD_FIELDS if field in form), None)
    return {'user': escape_unprintable(user[0])[:256],
            'password': escape_unprintable(password[0])[:128] if password else None}


def _same_file(target: str) -> str:
    return re.sub(r'/{2,}', '/', unquote(target.split('?', 1)[0].split('#', 1)[0]))


def parse_http(logs_dir: str, file_states: Dict, bait_user: Optional[str] = None,
               lure_paths: Collection[str] = ()) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['http']['source'])
    for line in read_new_lines(source, file_states):
        match = PATTERNS['http']['pattern'].match(line.strip())
        if not match:
            continue
        try:
            dt = datetime.strptime(match.group('ts'), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        method, target = _http_request(_unescape(match.group('request')))
        user_agent = _unescape(match.group('ua'))
        status, body = int(match.group('status')), _unescape(match.group('body') or '')
        login = _form_login(method, target, status, body)
        lure = bool(bait_user) and method == 'GET' and status in (200, 206) and _same_file(target) in lure_paths
        logs.append(create_entry('http', dt, match.group('ip'), 'Login failed' if login else method, path=target,
                                 user_agent=None if user_agent == '-' else user_agent, status=status,
                                 kind='lure' if lure else None, bait=bait_user if lure else None,
                                 **(login or {'body': None if body == '-' else body})))
    return logs

def parse_modbus(logs_dir: str, file_states: Dict) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['modbus']['source'])
    for line in read_new_lines(source, file_states):
        match = PATTERNS['modbus']['pattern'].match(line.strip())
        if not match:
            continue
        try:
            dt = datetime.strptime(match.group('date'), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        action = match.group('action')
        details = match.group('details')
        if details:
            try:
                dj = json.loads(details)
                if isinstance(dj, dict) and 'function' in dj:
                    action = f"{action} - {dj['function']}"
            except json.JSONDecodeError:
                pass
        logs.append(create_entry('modbus', dt, match.group('ip'), action))
    return logs

def _mqtt_time(raw: str) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(int(raw), timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def parse_mqtt(logs_dir: str, file_states: Dict, client_ip_map: Dict[str, str],
               open_subscribe: Optional[Dict] = None) -> List[Dict]:
    logs: List[Dict] = []
    source = os.path.join(logs_dir, PATTERNS['mqtt']['source'])
    p = PATTERNS['mqtt']['patterns']
    sub = open_subscribe if open_subscribe is not None else {}

    def subscribed(topic: Optional[str]) -> None:
        user = sub['user']
        logs.append(create_entry('mqtt', _mqtt_time(sub['date']), client_ip_map.get(user, 'unknown'),
                                 f'Subscribe to "{topic}"' if topic else 'Subscribe', user=user))

    for raw in read_new_lines(source, file_states):
        line = raw.rstrip('\n')

        if sub:
            topic = p['subscribe_topic'].match(line)
            if topic:
                subscribed(topic.group('path'))
                sub['topics'] = True
                continue
            if sub.get('topics') and line.partition(': ')[2].startswith(f"{sub['user']} "):
                continue
            if not sub.get('topics'):
                subscribed(None)
            sub.clear()

        kind, m = next(((k, m) for k in ('connect', 'disconnect', 'subscribe', 'publish')
                        if (m := p[k].search(line))), (None, None))
        dt = _mqtt_time(m.group('date')) if m else None
        if dt is None:
            continue
        if kind == 'connect':
            if m.group('client'):
                remember(client_ip_map, m.group('client'), m.group('ip'))
            logs.append(create_entry('mqtt', dt, m.group('ip'), 'Client connected'))
        elif kind == 'disconnect':
            user = m.group('peer') or m.group('user')
            ip = m.group('ip') or client_ip_map.get(user, 'unknown')
            logs.append(create_entry('mqtt', dt, ip, 'Client disconnected', user=user))
        elif kind == 'subscribe':
            sub.update(date=m.group('date'), user=m.group('user'))
        else:
            user = m.group('user')
            logs.append(create_entry('mqtt', dt, client_ip_map.get(user, 'unknown'),
                                     f'Publish to "{m.group("path")}" ({m.group("size")} bytes)',
                                     user=user))
    return logs

def _parse_telnet_lines(lines: List[str], pid_to_ip: Dict[str, str],
                        patterns_key: str = 'telnet',
                        cve: Optional[str] = None,
                        logins: Optional[Dict[str, str]] = None,
                        module: str = 'telnet',
                        pending: Optional[Dict[str, Dict]] = None,
                        sessions: Optional[Dict[str, Dict]] = None) -> List[Dict]:
    logs = []
    if pending is None:
        pending = {}
    p = PATTERNS[patterns_key]['patterns']
    last_ip = None

    for line in lines:
        line = line.rstrip('\n')
        dt = _parse_syslog_ts(line.split(' ', 1)[0])
        if dt is None:
            continue
        pid_match = TELNET_PID_RE.match(line)
        pid = pid_match.group('pid') if pid_match else None

        attempt = TELNET_ATTEMPT_RE.fullmatch(line)
        if attempt:
            _hold_attempt(pending, logs, pid, 'telnet', dt, attempt)
            continue

        rhost_match = TELNET_RHOST_RE.match(line)
        if rhost_match:
            last_ip = rhost_match.group('ip')
            if pid:
                remember(pid_to_ip, pid, last_ip)

        if 'pam_unix(login:session): session closed' in line:
            end_session(sessions, module, pid, dt)
            continue

        if 'root_login' in p:
            m = p['root_login'].match(line)
            if m:
                ip = m.group('ip') if 'ip' in m.groupdict() else pid_to_ip.get(pid, last_ip)
                note_shell_login(logins, module, ip, dt)
                note_session(sessions, module, pid, ip, dt)
                logs.append(create_entry('telnet', dt, ip, 'Root login successful', cve=cve,
                                         **_take_attempt(pending, pid, 'root')))
                continue

        if 'session_opened' in p:
            m = p['session_opened'].match(line)
            if m:
                if m.group('user') != 'root':
                    note_shell_login(logins, module, m.group('ip'), dt)
                    note_session(sessions, module, pid, m.group('ip'), dt)
                    logs.append(create_entry('telnet', dt, m.group('ip'), 'Login successful', cve=cve,
                                             **_take_attempt(pending, pid, m.group('user'))))
                continue

        if 'logged_in' in p:
            m = p['logged_in'].match(line)
            if m:
                note_shell_login(logins, module, m.group('ip'), dt)
                note_session(sessions, module, pid, m.group('ip'), dt)
                logs.append(create_entry('telnet', dt, m.group('ip'), 'Login successful', cve=cve,
                                         **_take_attempt(pending, pid, m.group('user'))))
                continue

        m = p['failed_login'].match(line)
        if m:
            user = m.group('user') if m.group('user') != 'UNKNOWN' else None
            logs.append(create_entry('telnet', dt, m.group('ip'), 'Login failed',
                                     **_take_attempt(pending, pid, user)))
            continue

        if 'pam_failure' in p:
            m = p['pam_failure'].match(line)
            if m and pid:
                remember(pid_to_ip, pid, m.group('ip'))

    _flush_pending(pending, logs)
    return logs

def parse_telnet(logs_dir: str, file_states: Dict, pid_to_ip: Dict[str, str],
                 logins: Optional[Dict[str, str]] = None,
                 pending: Optional[Dict[str, Dict]] = None,
                 sessions: Optional[Dict[str, Dict]] = None) -> List[Dict]:
    source = os.path.join(logs_dir, PATTERNS['telnet']['source'])
    lines = list(read_new_lines(source, file_states))
    return _parse_telnet_lines(lines, pid_to_ip, 'telnet', logins=logins, module='telnet', pending=pending,
                               sessions=sessions)

def parse_telnet_commands(logs_dir: str, file_states: Dict,
                          logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    return _parse_shell_commands(logs_dir, file_states, logins, 'telnet_commands', 'telnet', 'telnet')

def parse_telnet_cve(logs_dir: str, file_states: Dict, pid_to_ip: Dict[str, str],
                     logins: Optional[Dict[str, str]] = None,
                     pending: Optional[Dict[str, Dict]] = None) -> List[Dict]:
    source = os.path.join(logs_dir, PATTERNS['telnet_cve_2026_24061']['source'])
    lines = list(read_new_lines(source, file_states))
    return _parse_telnet_lines(lines, pid_to_ip, 'telnet_cve_2026_24061', cve='CVE-2026-24061',
                               logins=logins, module='cve-2026-24061', pending=pending)

def parse_telnet_cve_commands(logs_dir: str, file_states: Dict,
                              logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    return _parse_shell_commands(logs_dir, file_states, logins, 'telnet_cve_2026_24061_commands',
                                 'telnet', 'cve-2026-24061', cve='CVE-2026-24061')

_LOG_ESCAPES = {b'"': b'"', b'\\': b'\\', b'n': b'\n', b'r': b'\r', b't': b'\t', b'b': b'\b', b'v': b'\v'}
_LOG_ESCAPE_RE = re.compile(rb'\\(x[0-9a-fA-F]{2}|.)', re.DOTALL)
_REQUEST_LINE_RE = re.compile(r'^(?P<method>[A-Z]{3,10}) (?P<target>\S+)(?: HTTP/\d(?:\.\d)?)?$')
_TRAVERSAL_42013_RE = re.compile(r'%%32%65|%%32%45|%252e', re.I)
_TRAVERSAL_41773_RE = re.compile(r'(?:\.|%2e)%2e|%2e\.', re.I)
_CGI_HEADER_RE = re.compile(r'^\s*(?:echo(?:\s+-[en]+)?(?:\s+["\']?Content-?Type:[^;\n]*)?\s*[;\n]\s*)+', re.I)


def _unescape(value: str) -> str:
    def repl(m):
        tok = m.group(1)
        if len(tok) == 3:
            return bytes([int(tok[1:], 16)])
        return _LOG_ESCAPES.get(tok, b'\\' + tok)
    return _LOG_ESCAPE_RE.sub(repl, value.encode('utf-8', 'replace')).decode('utf-8', 'backslashreplace')


def _http_request(request: str) -> Tuple[str, str]:
    req = _REQUEST_LINE_RE.match(request)
    if req:
        return req.group('method'), req.group('target')
    return 'INVALID', request or '-'


def traversal_cve(target: str) -> Optional[str]:
    path = target.split('?', 1)[0]
    if _TRAVERSAL_42013_RE.search(path):
        return 'CVE-2021-42013'
    if _TRAVERSAL_41773_RE.search(path):
        return 'CVE-2021-41773'
    return None


def injected_command(body: str) -> str:
    body = _CGI_HEADER_RE.sub('', body)
    lines = [ln.strip() for ln in body.replace('\r', '\n').split('\n')]
    return ' ; '.join(ln for ln in lines if ln)[:4096]


def parse_http_cve_2021_41773(logs_dir: str, file_states: Dict) -> List[Dict]:
    logs = []
    spec = PATTERNS['http_cve_2021_41773']
    source = os.path.join(logs_dir, spec['source'])
    for line in read_new_lines(source, file_states):
        match = spec['pattern'].match(line.rstrip('\r\n'))
        if not match:
            continue
        try:
            dt = datetime.strptime(match.group('ts'), '%Y-%m-%dT%H:%M:%S.%f%z')
        except ValueError:
            continue
        ip = match.group('ip')
        status = int(match.group('status'))
        user_agent = _unescape(match.group('ua'))
        user_agent = None if user_agent == '-' else user_agent
        body = match.group('body')
        body = '' if body == '-' else _unescape(body)

        method, target = _http_request(_unescape(match.group('request')))
        cve = traversal_cve(target)
        logs.append(create_entry('http', dt, ip, method, path=target, user_agent=user_agent,
                                 cve=cve, status=status))
        if cve and body:
            command = injected_command(body)
            if command:
                logs.append(create_entry('http', dt, ip, command, user='daemon', cve=cve,
                                         kind='command', status=status))
    return logs


def parse_http_cve_2025_55182(logs_dir: str, file_states: Dict) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['http_cve_2025_55182']['source'])
    for line in read_new_lines(source, file_states):
        try:
            event = json.loads(line)
            dt = datetime.fromisoformat(event['ts'])
            ip, status = str(event['ip']), int(event['status'])
            method, path = str(event['method']), str(event['path'])
            user_agent = str(event.get('ua') or '')
            command = '\n'.join(ln.strip() for ln in str(event.get('command') or '').splitlines() if ln.strip())
        except (ValueError, TypeError, KeyError, RecursionError):
            continue
        cve = 'CVE-2025-55182' if event.get('exploit') is True else None
        logs.append(create_entry('http', dt, ip, method, path=path, user_agent=user_agent or None,
                                 cve=cve, status=status))
        if cve and command:
            logs.append(create_entry('http', dt, ip, command.replace('\n', ' ; '), user='nextjs', cve=cve,
                                     kind='command', status=status))
    return logs


def parse_mcp(logs_dir: str, file_states: Dict) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['mcp']['source'])
    for line in read_new_lines(source, file_states):
        try:
            event = json.loads(line)
            dt = datetime.fromisoformat(event['ts'])
            ip, status = str(event['ip']), int(event['status'])
            method, path = str(event['method']), str(event['path'])
            user_agent = str(event.get('ua') or '') or None
            rpc, tool = str(event.get('rpc') or ''), str(event.get('tool') or '')
            arguments = str(event.get('arguments') or '{}')
            client, bait = str(event.get('client') or '') or None, str(event.get('bait') or '') or None
        except (ValueError, TypeError, KeyError, RecursionError):
            continue
        if tool:
            logs.append(create_entry('mcp', dt, ip, tool if arguments == '{}' else f'{tool} {arguments}', path=path,
                                     user_agent=user_agent, kind='command', status=status, client=client, bait=bait))
        elif rpc or event.get('stream') is True:
            logs.append(create_entry('mcp', dt, ip, rpc or 'Stream opened', path=path, user_agent=user_agent,
                                     status=status, client=client))
        else:
            logs.append(create_entry('http', dt, ip, method, path=path, user_agent=user_agent, status=status))
    return logs


def _parse_database(logs_dir: str, file_states: Dict, module: str) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS[module]['source'])
    for line in read_new_lines(source, file_states):
        try:
            event = json.loads(line)
            dt = datetime.fromisoformat(event['ts'])
            ip, port = str(event['ip']), int(event['port'])
            user, bait = str(event.get('user') or '') or None, str(event.get('bait') or '') or None
            if 'login' in event:
                password = event.get('password')
                logs.append(create_entry(module, dt, ip, f"Login {'successful' if event['login'] else 'failed'}", port=port,
                                         user=user, password=None if password is None else escape_unprintable(str(password)),
                                         kind='bait' if bait else None, bait=bait))
            elif 'command' in event:
                command = ' '.join(str(event['command']).split())
                logs.append(create_entry(module, dt, ip, command, port=port, user=user, kind='command'))
            elif 'refused' in event:
                logs.append(create_entry(module, dt, ip, f"Command refused: {event['refused']}", port=port))
            elif 'web' in event:
                logs.append(create_entry(module, dt, ip, f"HTTP request: {event['web']}", port=port))
            elif 'more' in event:
                logs.append(create_entry(module, dt, ip, f"{int(event['more'])} more commands not recorded", port=port))
            else:
                logs.append(create_entry(module, dt, ip, 'Client connected', port=port))
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            continue
    return logs


def parse_mysql(logs_dir: str, file_states: Dict) -> List[Dict]:
    return _parse_database(logs_dir, file_states, 'mysql')


def parse_redis(logs_dir: str, file_states: Dict) -> List[Dict]:
    return _parse_database(logs_dir, file_states, 'redis')


_LOGIN_PROTOCOLS = ('ssh', 'telnet', 'ftp', 'http', 'mysql', 'redis')


def tag_bait_logins(logs: List[Dict], bait_user: Optional[str]) -> List[Dict]:
    for entry in logs:
        if (bait_user and entry.get('user') == bait_user and entry['protocol'] in _LOGIN_PROTOCOLS
                and entry['action'].startswith('Login ')):
            entry['kind'] = 'bait'
            entry['bait'] = bait_user
            entry['hash'] = compute_uid(entry)
    return logs


MODULE_PARSERS = {
    'ssh':             [parse_ssh_auth, parse_ssh_commands],
    'ftp':             [parse_ftp],
    'http':            [parse_http],
    'modbus':          [parse_modbus],
    'mqtt':            [parse_mqtt],
    'telnet':          [parse_telnet, parse_telnet_commands],
    'cve-2026-24061':  [parse_telnet_cve, parse_telnet_cve_commands],
    'cve-2021-41773':  [parse_http_cve_2021_41773],
    'cve-2025-55182':  [parse_http_cve_2025_55182],
    'mcp':             [parse_mcp],
    'mysql':           [parse_mysql],
    'redis':           [parse_redis],
}

_IDENTITY_FIELDS = ('protocol', 'timestamp', 'ip', 'port', 'action', 'path', 'user', 'user-agent')


def number_identical_events(logs: List[Dict], seen: Dict[str, int]) -> List[Dict]:
    for entry in logs:
        identity = json.dumps([entry.get(k) for k in _IDENTITY_FIELDS])
        key = hashlib.sha256(identity.encode('utf-8')).hexdigest()[:32]
        rank = int(seen.get(key, 0)) + 1
        remember(seen, key, rank)
        if rank > 1:
            entry['occurrence'] = rank
    return logs


def parse_all_modules(logs_dir: str, enabled_modules: Dict[str, str],
                      state: Dict, bait_user: Optional[str] = None, lure_paths: Collection[str] = (),
                      known_files: Callable[[str], Collection[str]] = lambda module: ()) -> List[Dict]:
    from file_drops import parse_drops
    file_states = state.setdefault('files', {})
    for entry in file_states.values():
        if isinstance(entry, dict):
            entry.pop('backlog', None)
    pid_to_ip = state.setdefault('telnet_pid_to_ip', {})
    mqtt_client_ip_map = state.setdefault('mqtt_client_ip_map', {})
    ftp_pid_to_ip = state.setdefault('ftp_pid_to_ip', {})
    ftp_pending = state.setdefault('ftp_pending_transfers', {})
    logins = state.setdefault('shell_logins', {})
    ssh_pending = state.setdefault('ssh_pending_users', {})
    sessions = state.setdefault('shell_sessions', {})
    extra_args = {
        parse_ssh_auth: (logins, ssh_pending, sessions),
        parse_ssh_commands: (logins,),
        parse_telnet: (pid_to_ip, logins, state.setdefault('telnet_pending_logins', {}), sessions),
        parse_telnet_commands: (logins,),
        parse_telnet_cve: (pid_to_ip, logins, state.setdefault('telnetd_pending_logins', {})),
        parse_telnet_cve_commands: (logins,),
        parse_mqtt: (mqtt_client_ip_map, state.setdefault('mqtt_open_subscribe', {})),
        parse_ftp: (ftp_pid_to_ip, ftp_pending),
        parse_http: (bait_user, lure_paths),
    }
    all_logs: List[Dict] = []
    for module_name in enabled_modules:
        for parser_fn in MODULE_PARSERS.get(module_name, []):
            try:
                all_logs.extend(parser_fn(logs_dir, file_states, *extra_args.get(parser_fn, ())))
            except Exception as e:
                print(f"[log_parser] {parser_fn.__name__} failed: {e!r}")
    try:
        all_logs.extend(parse_drops(logs_dir, file_states, state, enabled_modules, all_logs,
                                    lambda ip, dt: shell_login_trusted(logins, 'ssh', ip, dt), known_files))
    except Exception as e:
        print(f"[log_parser] parse_drops failed: {e!r}")
    tag_bait_logins(all_logs, bait_user)
    return number_identical_events(all_logs, state.setdefault('identical_events', {}))
