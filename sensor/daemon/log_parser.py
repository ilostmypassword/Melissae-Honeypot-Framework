#!/usr/bin/env python3

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

_IPV4 = r'\d{1,3}(?:\.\d{1,3}){3}'

SYSLOG_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})'
    r'|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+\S+\s+(?P<proc>[^\s\[\]:]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$'
)

SYSLOG_REPEATED_RE = re.compile(r'^message repeated \d+ times: \[ ?(?P<inner>.*)\]$')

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
        'pattern': re.compile(r'^(\S+) - - \[(.*?)\] "(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|PROPFIND|TRACE|CONNECT|SEARCH) (\S+) HTTP/\d\.\d" (\d+) \d+ ".*?" "(.*?)"$')
    },
    'modbus': {
        'source': 'modbus/modbus.log',
        'pattern': re.compile(r'(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| (?P<ip>\d+\.\d+\.\d+\.\d+) \| (?P<action>.+?)(?:\s\|\s(?P<details>\{.*\}))?$')
    },
    'mqtt': {
        'source': 'mqtt/mosquitto.log',
        'patterns': {
            'connect': re.compile(rf'^(?P<date>\d+): New client connected from (?P<ip>{_IPV4}):\d+(?: as (?P<client>\S+))?'),
            'disconnect': re.compile(r'^(?P<date>\d+): Client (?P<user>\S+) disconnected\.'),
            'subscribe': re.compile(r'^(?P<date>\d+): Received SUBSCRIBE from (?P<user>\S+)'),
            'subscribe_topic': re.compile(r'^\s+(?P<path>\S+)'),
            'publish': re.compile(r"^(?P<date>\d+): Received PUBLISH from (?P<user>\S+) \(.*?'(?P<path>.*)', \.\.\. \((?P<size>\d+) bytes\)\)?$")
        }
    },
    'telnet': {
        'source': 'telnet/auth.log',
        'patterns': {
            'failed_login': re.compile(
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+FAILED LOGIN.*?from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\'(?:\s+FOR\s+\'(?P<user>[^\']+)\')?'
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
                r'^(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{2}:\d{2})\s+\S+\s+login\[\d+\]:\s+FAILED LOGIN.*?from\s+\'(?P<ip>\d+\.\d+\.\d+\.\d+)\'(?:\s+FOR\s+\'(?P<user>[^\']+)\')?'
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


def compute_uid(log: Dict) -> str:
    key_fields = ['protocol', 'timestamp', 'date', 'hour', 'ip', 'port', 'action', 'path', 'user', 'user-agent',
                  'status', 'kind']
    payload = {k: log.get(k) for k in key_fields if k in log}
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()

def create_entry(protocol: str, dt: datetime, ip: str, action: str,
                 path: str = None, user_agent: str = None,
                 user: Optional[str] = None, cve: Optional[str] = None,
                 port: Optional[int] = None, kind: Optional[str] = None,
                 status: Optional[int] = None) -> Dict:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    else:
        dt = dt.replace(tzinfo=timezone.utc)
    timestamp = dt.isoformat(timespec='microseconds').replace('+00:00', 'Z')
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
    if user and user.lower() != 'unknown':
        entry["user"] = user
    if cve:
        entry["cve"] = cve
    if port is not None:
        entry["port"] = port
    if kind:
        entry["kind"] = kind
    if status is not None:
        entry["status"] = status
    entry["hash"] = compute_uid(entry)
    return entry

def parse_iso8601_ts(datetime_str: str) -> datetime:
    cleaned = datetime_str.replace('Z', '+00:00')
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)

def load_file_states(state_path: str) -> Dict:
    if os.path.exists(state_path):
        with open(state_path, 'r') as f:
            return json.load(f)
    return {"files": {}, "telnet_pid_to_ip": {}}

def save_file_states(state_path: str, state: Dict) -> None:
    tmp = state_path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f)
    os.replace(tmp, state_path)

def read_new_lines(source: str, file_states: Dict) -> List[str]:
    if not os.path.exists(source):
        return []
    try:
        stats = os.stat(source)
        size = stats.st_size
        mtime = stats.st_mtime
        inode = stats.st_ino
        state = file_states.get(source, {})
        offset = state.get('offset', 0)
        prev_mtime = state.get('mtime', 0)
        prev_inode = state.get('inode', 0)

        # Reset on rotation: inode changed, file shrunk, or mtime went backward
        if inode != prev_inode or size < offset or mtime < prev_mtime:
            offset = 0

        with open(source, 'rb') as f:
            f.seek(offset)
            data = f.read()

        # Only consume complete lines: a line still being written (no trailing
        # newline yet) stays unread until the next pass, otherwise it would be
        # consumed half-parsed and lost for good
        if data and not data.endswith(b'\n'):
            last_nl = data.rfind(b'\n')
            data = data[:last_nl + 1] if last_nl != -1 else b''
        new_offset = offset + len(data)
        # Split strictly on \n (splitlines would also break on \v, \f, \x85…
        # which can appear inside attacker-controlled log content)
        lines = [chunk.decode('utf-8', errors='replace') + '\n'
                 for chunk in data.split(b'\n')[:-1]]

        file_states[source] = {
            'offset': new_offset,
            'mtime': mtime,
            'size': size,
            'inode': inode,
        }
        return lines
    except OSError as e:
        print(f"[log_parser] Unable to read {source}: {e}")
        return []

def parse_ssh_auth(logs_dir: str, file_states: Dict,
                   logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['ssh_auth']['source'])
    for line in read_new_lines(source, file_states):
        header = SYSLOG_LINE_RE.match(line.rstrip('\r\n'))
        if not header or not header.group('proc').startswith('sshd'):
            continue
        msg = header.group('msg').rstrip()
        repeated = SYSLOG_REPEATED_RE.match(msg)
        if repeated:
            msg = repeated.group('inner').rstrip()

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
        else:
            action_desc = 'Login failed'

        logs.append(create_entry('ssh', dt, match.group('ip'), action_desc,
                                 user=match.group('user') or None,
                                 port=int(match.group('port'))))
    return logs


def _parse_syslog_ts(raw: str) -> Optional[datetime]:
    try:
        if raw[:4].isdigit():
            return parse_iso8601_ts(raw)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        dt = datetime.strptime(f"{now.year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
        if dt - now > timedelta(days=1):
            dt = dt.replace(year=now.year - 1)
        return dt
    except ValueError:
        return None

def _shell_command(line: str, legacy: "re.Pattern") -> Optional[tuple]:
    line = line.strip()
    match = SHELL_AUDIT_RE.match(line)
    if match:
        try:
            dt = parse_iso8601_ts(match.group('ts'))
        except ValueError:
            return None
        return dt, match.group('ip'), match.group('user'), match.group('command').strip()
    match = legacy.match(line)
    if not match:
        return None
    try:
        dt = datetime.strptime(match.group('date'), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    user = match.group('user') if 'user' in match.groupdict() else None
    return dt, match.group('ip'), user, re.sub(r'^\d+\s+', '', match.group('command').strip())


def parse_ssh_commands(logs_dir: str, file_states: Dict,
                       logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['ssh_commands']['source'])
    for line in read_new_lines(source, file_states):
        parsed = _shell_command(line, PATTERNS['ssh_commands']['pattern'])
        if not parsed:
            continue
        dt, ip, user, command = parsed
        if not command or not shell_login_trusted(logins, 'ssh', ip, dt):
            continue
        logs.append(create_entry('ssh', dt, ip, command, user=user, kind='command'))
    return logs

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
_FTP_PENDING_TTL = timedelta(seconds=60)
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


def _flush_ftp_pending(pending: Dict[str, Dict], logs: List[Dict], pid: Optional[str] = None) -> None:
    if pid is not None:
        entry = pending.pop(pid, None)
        if entry:
            logs.append(entry)
        return
    cutoff = datetime.now(timezone.utc) - _FTP_PENDING_TTL
    for key in [k for k, e in pending.items()
                if datetime.fromisoformat(e['timestamp'].replace('Z', '+00:00')) < cutoff]:
        logs.append(pending.pop(key))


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
            dt = datetime.strptime(match.group(1), '%a %b %d %H:%M:%S %Y')
            pid = match.group('pid')
            if pattern_name == 'command':
                _flush_ftp_pending(pending, logs, pid)
                cmd = match.group('cmd')
                arg = (match.group('arg') or '').strip()
                user = match.group('user') or None
                if cmd in _FTP_TRANSFER_VERBS:
                    action = f"{_FTP_TRANSFER_VERBS[cmd]} {arg or '-'} (refused)"
                    remember(pending, pid, create_entry('ftp', dt, ip, action, user=user))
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
                _flush_ftp_pending(pending, logs, pid)
                logs.append(create_entry('ftp', dt, ip, 'Connection established'))
            elif pattern_name == 'login':
                status = 'Login successful' if match.group('status') == 'OK' else 'Login failed'
                logs.append(create_entry('ftp', dt, ip, status, user=match.group('user')))
            break
    _flush_ftp_pending(pending, logs)
    return logs

def parse_http(logs_dir: str, file_states: Dict) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['http']['source'])
    for line in read_new_lines(source, file_states):
        match = PATTERNS['http']['pattern'].match(line.strip())
        if match:
            ip = match.group(1)
            dt = datetime.strptime(match.group(2), "%d/%b/%Y:%H:%M:%S %z")
            logs.append(create_entry('http', dt, ip, match.group(3),
                                     path=match.group(4), user_agent=match.group(6),
                                     status=int(match.group(5))))
    return logs

def parse_modbus(logs_dir: str, file_states: Dict) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['modbus']['source'])
    for line in read_new_lines(source, file_states):
        match = PATTERNS['modbus']['pattern'].match(line.strip())
        if not match:
            continue
        dt = datetime.strptime(match.group('date'), "%Y-%m-%d %H:%M:%S")
        action = match.group('action')
        details = match.group('details')
        if details:
            try:
                dj = json.loads(details)
                if 'function' in dj:
                    action = f"{action} - {dj['function']}"
            except json.JSONDecodeError:
                pass
        logs.append(create_entry('modbus', dt, match.group('ip'), action))
    return logs

def parse_mqtt(logs_dir: str, file_states: Dict, client_ip_map: Dict[str, str]) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['mqtt']['source'])
    lines = read_new_lines(source, file_states)
    if not lines:
        return logs

    p = PATTERNS['mqtt']['patterns']
    i = 0
    while i < len(lines):
        line = lines[i].rstrip('\n')
        next_line = lines[i + 1].rstrip('\n') if i + 1 < len(lines) else None

        m = p['connect'].search(line)
        if m:
            dt = datetime.fromtimestamp(int(m.group('date')), timezone.utc)
            ip = m.group('ip')
            if m.group('client'):
                remember(client_ip_map, m.group('client'), ip)
            logs.append(create_entry('mqtt', dt, ip, 'Client connected'))
            i += 1
            continue

        m = p['disconnect'].search(line)
        if m:
            dt = datetime.fromtimestamp(int(m.group('date')), timezone.utc)
            user = m.group('user')
            ip = client_ip_map.get(user, 'unknown')
            logs.append(create_entry('mqtt', dt, ip, 'Client disconnected', user=user))
            i += 1
            continue

        m = p['subscribe'].search(line)
        if m:
            dt = datetime.fromtimestamp(int(m.group('date')), timezone.utc)
            user = m.group('user')
            ip = client_ip_map.get(user, 'unknown')
            topic = None
            if next_line:
                mt = p['subscribe_topic'].match(next_line)
                if mt:
                    topic = mt.group('path')
            action = f'Subscribe to "{topic}"' if topic else 'Subscribe'
            logs.append(create_entry('mqtt', dt, ip, action, user=user))
            if next_line and p['subscribe_topic'].match(next_line):
                i += 2
                continue
            i += 1
            continue

        m = p['publish'].search(line)
        if m:
            dt = datetime.fromtimestamp(int(m.group('date')), timezone.utc)
            user = m.group('user')
            ip = client_ip_map.get(user, 'unknown')
            logs.append(create_entry('mqtt', dt, ip,
                                     f'Publish to "{m.group("path")}" ({m.group("size")} bytes)',
                                     user=user))
        i += 1
    return logs

def _parse_telnet_lines(lines: List[str], pid_to_ip: Dict[str, str],
                        patterns_key: str = 'telnet',
                        cve: Optional[str] = None,
                        logins: Optional[Dict[str, str]] = None,
                        module: str = 'telnet') -> List[Dict]:
    logs = []
    p = PATTERNS[patterns_key]['patterns']
    last_ip = None

    for line in lines:
        line = line.rstrip('\n')
        pid_match = TELNET_PID_RE.match(line)
        pid = pid_match.group('pid') if pid_match else None

        rhost_match = TELNET_RHOST_RE.match(line)
        if rhost_match:
            last_ip = rhost_match.group('ip')
            if pid:
                remember(pid_to_ip, pid, last_ip)

        if 'root_login' in p:
            m = p['root_login'].match(line)
            if m:
                dt = parse_iso8601_ts(m.group('datetime'))
                ip = m.group('ip') if 'ip' in m.groupdict() else pid_to_ip.get(pid, last_ip)
                note_shell_login(logins, module, ip, dt)
                logs.append(create_entry('telnet', dt, ip, 'Root login successful', user='root', cve=cve))
                continue

        if 'session_opened' in p:
            m = p['session_opened'].match(line)
            if m:
                if m.group('user') != 'root':
                    dt = parse_iso8601_ts(m.group('datetime'))
                    note_shell_login(logins, module, m.group('ip'), dt)
                    logs.append(create_entry('telnet', dt, m.group('ip'), 'Login successful',
                                             user=m.group('user'), cve=cve))
                continue

        if 'logged_in' in p:
            m = p['logged_in'].match(line)
            if m:
                dt = parse_iso8601_ts(m.group('datetime'))
                note_shell_login(logins, module, m.group('ip'), dt)
                logs.append(create_entry('telnet', dt, m.group('ip'), 'Login successful',
                                         user=m.group('user'), cve=cve))
                continue

        m = p['failed_login'].match(line)
        if m:
            dt = parse_iso8601_ts(m.group('datetime'))
            user = m.group('user') if 'user' in m.groupdict() and m.group('user') else None
            logs.append(create_entry('telnet', dt, m.group('ip'), 'Login failed', user=user))
            continue

        if 'pam_failure' in p:
            m = p['pam_failure'].match(line)
            if m and pid:
                remember(pid_to_ip, pid, m.group('ip'))

    return logs

def parse_telnet(logs_dir: str, file_states: Dict, pid_to_ip: Dict[str, str],
                 logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    source = os.path.join(logs_dir, PATTERNS['telnet']['source'])
    lines = list(read_new_lines(source, file_states))
    return _parse_telnet_lines(lines, pid_to_ip, 'telnet', logins=logins, module='telnet')

def parse_telnet_commands(logs_dir: str, file_states: Dict,
                          logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['telnet_commands']['source'])
    for line in read_new_lines(source, file_states):
        parsed = _shell_command(line, PATTERNS['telnet_commands']['pattern'])
        if not parsed:
            continue
        dt, ip, user, command = parsed
        if not command or not shell_login_trusted(logins, 'telnet', ip, dt):
            continue
        logs.append(create_entry('telnet', dt, ip, command, user=user, kind='command'))
    return logs

def parse_telnet_cve(logs_dir: str, file_states: Dict, pid_to_ip: Dict[str, str],
                     logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    source = os.path.join(logs_dir, PATTERNS['telnet_cve_2026_24061']['source'])
    lines = list(read_new_lines(source, file_states))
    return _parse_telnet_lines(lines, pid_to_ip, 'telnet_cve_2026_24061', cve='CVE-2026-24061',
                               logins=logins, module='cve-2026-24061')

def parse_telnet_cve_commands(logs_dir: str, file_states: Dict,
                              logins: Optional[Dict[str, str]] = None) -> List[Dict]:
    logs = []
    source = os.path.join(logs_dir, PATTERNS['telnet_cve_2026_24061_commands']['source'])
    for line in read_new_lines(source, file_states):
        parsed = _shell_command(line, PATTERNS['telnet_cve_2026_24061_commands']['pattern'])
        if not parsed:
            continue
        dt, ip, user, command = parsed
        if not command or not shell_login_trusted(logins, 'cve-2026-24061', ip, dt):
            continue
        logs.append(create_entry('telnet', dt, ip, command, user=user,
                                 kind='command', cve='CVE-2026-24061'))
    return logs

_APACHE_ESCAPES = {'"': '"', '\\': '\\', 'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'v': '\v'}
_APACHE_ESCAPE_RE = re.compile(r'\\(x[0-9a-fA-F]{2}|.)')
_REQUEST_LINE_RE = re.compile(r'^(?P<method>[A-Z]{3,10}) (?P<target>\S+)(?: HTTP/\d(?:\.\d)?)?$')
_TRAVERSAL_42013_RE = re.compile(r'%%32%65|%%32%45|%252e', re.I)
_TRAVERSAL_41773_RE = re.compile(r'(?:\.|%2e)%2e|%2e\.', re.I)
_CGI_HEADER_RE = re.compile(r'^\s*(?:echo(?:\s+-[en]+)?(?:\s+["\']?Content-?Type:[^;\n]*)?\s*[;\n]\s*)+', re.I)


def _apache_unescape(value: str) -> str:
    def repl(m):
        tok = m.group(1)
        if tok[0] == 'x' and len(tok) == 3:
            return chr(int(tok[1:], 16))
        return _APACHE_ESCAPES.get(tok, '\\' + tok)
    return _APACHE_ESCAPE_RE.sub(repl, value)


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
        request = _apache_unescape(match.group('request'))
        user_agent = _apache_unescape(match.group('ua'))
        user_agent = None if user_agent == '-' else user_agent
        body = match.group('body')
        body = '' if body == '-' else _apache_unescape(body)

        req = _REQUEST_LINE_RE.match(request)
        method, target = (req.group('method'), req.group('target')) if req else ('INVALID', request or '-')
        cve = traversal_cve(target)
        logs.append(create_entry('http', dt, ip, method, path=target, user_agent=user_agent,
                                 cve=cve, status=status))
        if cve and body:
            command = injected_command(body)
            if command:
                logs.append(create_entry('http', dt, ip, command, user='daemon', cve=cve,
                                         kind='command', status=status))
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
}

def parse_all_modules(logs_dir: str, enabled_modules: Dict[str, str],
                      state: Dict) -> List[Dict]:
    file_states = state.setdefault('files', {})
    pid_to_ip = state.setdefault('telnet_pid_to_ip', {})
    mqtt_client_ip_map = state.setdefault('mqtt_client_ip_map', {})
    ftp_pid_to_ip = state.setdefault('ftp_pid_to_ip', {})
    ftp_pending = state.setdefault('ftp_pending_transfers', {})
    logins = state.setdefault('shell_logins', {})
    extra_args = {
        parse_ssh_auth: (logins,),
        parse_ssh_commands: (logins,),
        parse_telnet: (pid_to_ip, logins),
        parse_telnet_commands: (logins,),
        parse_telnet_cve: (pid_to_ip, logins),
        parse_telnet_cve_commands: (logins,),
        parse_mqtt: (mqtt_client_ip_map,),
        parse_ftp: (ftp_pid_to_ip, ftp_pending),
    }
    all_logs: List[Dict] = []
    for module_name in enabled_modules:
        for parser_fn in MODULE_PARSERS.get(module_name, []):
            all_logs.extend(parser_fn(logs_dir, file_states, *extra_args.get(parser_fn, ())))
    return all_logs
