from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Collection, Dict, List, Optional

from log_parser import create_entry, parse_iso8601_ts, read_new_lines, remember

FILES_LOG = 'files/files.log'
SFTP_LOG = 'ssh/transfers.log'
SHELLS = ('ssh', 'telnet')
DATABASE = 'mysql'

SESSION_MAX = timedelta(hours=12)
SESSION_SLACK = timedelta(seconds=3)
COMMAND_AGE = timedelta(minutes=10)
UPLOAD_WINDOW = timedelta(seconds=30)
RIVAL_WINDOW = timedelta(seconds=10)
WAIT = timedelta(seconds=30)
MAX_KEPT = 1000

_IPV4 = r'\d{1,3}(?:\.\d{1,3}){3}'
_UPLOAD_RE = re.compile(r'PUT (?P<path>.+) \((?P<size>\d+) bytes\)')
_SFTP_LINE_RE = re.compile(r'(?P<ts>\S+) \S+ sftp-server\[(?P<pid>\d+)\]: (?P<msg>.*)')
_SFTP_OPEN_RE = re.compile(rf'session opened for local user (?P<user>\S+) from \[(?P<ip>{_IPV4})\]')
_SFTP_CLOSE_RE = re.compile(r'close "(?P<path>.+)" bytes read \d+ written (?P<size>[1-9]\d*)')
_SFTP_NAME_RE = re.compile(r'(?:posix-)?rename old "(?P<old>.+)" new "(?P<path>.+)"')


def _time(text: str) -> datetime:
    return parse_iso8601_ts(text)


def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat()


def _connected(sessions: Dict[str, Dict], module: str, when: datetime) -> List[str]:
    found = []
    for key, session in sessions.items():
        start = _time(session['start'])
        end = _time(session['end']) if session['end'] else start + SESSION_MAX
        if key.startswith(f'{module}|') and start - SESSION_SLACK <= when <= end + SESSION_SLACK:
            found.append(session['ip'])
    return sorted(set(found))


def _read_sftp(logs_dir: str, file_states: Dict, clients: Dict[str, Dict],
               trusted: Callable[[str, datetime], bool]) -> List[Dict]:
    uploads = []
    for line in read_new_lines(os.path.join(logs_dir, SFTP_LOG), file_states):
        match = _SFTP_LINE_RE.match(line.rstrip('\n'))
        if not match:
            continue
        try:
            when = _time(match.group('ts'))
        except (ValueError, OverflowError):
            continue
        pid, message = match.group('pid'), match.group('msg')
        opened = _SFTP_OPEN_RE.fullmatch(message)
        if opened:
            # Written by a process of the visitor: only believed for an address that logged in
            clients.pop(pid, None)
            if trusted(opened.group('ip'), when):
                remember(clients, pid, {'ip': opened.group('ip'), 'user': opened.group('user'), 'sent': {}})
            continue
        client = clients.get(pid)
        if not client:
            continue
        closed, renamed = _SFTP_CLOSE_RE.fullmatch(message), _SFTP_NAME_RE.fullmatch(message)
        if closed:
            size, path = int(closed.group('size')), closed.group('path')
            remember(client['sent'], path, size, 50)
        elif renamed and renamed.group('old') in client['sent']:
            path = renamed.group('path')
            size = client['sent'].pop(renamed.group('old'))
        else:
            continue
        uploads.append({'module': 'ssh', 'ip': client['ip'], 'user': client['user'], 'ts': _iso(when),
                        'path': path, 'size': size})
    return uploads


def _names(command: str, name: str) -> bool:
    return re.search(rf'(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)', command) is not None


def _owner(drop: Dict, notes: Dict, sessions: Dict[str, Dict]) -> Optional[Dict]:
    when, module, path = _time(drop['ts']), drop['module'], drop['path']
    if module == 'ftp':
        # Seen from the visitor, the root is the folder of the account
        path = '/' + path.lstrip('/').partition('/')[2]
    uploads = [u for u in notes['uploads'] if u['module'] == module and u['size'] == drop['size']
               and (u['path'] == path or (not u['path'].startswith('/') and path.endswith(f"/{u['path']}")))
               and abs(_time(u['ts']) - when) <= UPLOAD_WINDOW]
    if uploads:
        nearest = min(uploads, key=lambda u: abs(_time(u['ts']) - when))
        same_time = {u['ip'] for u in uploads if u['ts'] == nearest['ts']}
        return {'ip': nearest['ip'], 'user': nearest['user']} if len(same_time) == 1 else None
    if module == 'ftp':
        return None
    connected = _connected(sessions, module, when)
    name = path.rsplit('/', 1)[-1]
    # The server of a database also writes files of its own: only a query that names one counts
    commands = [c for c in notes['commands'] if c['module'] == module and (c['ip'] in connected or module == DATABASE)
                and -COMMAND_AGE <= _time(c['ts']) - when <= SESSION_SLACK]
    naming = [c for c in commands if _names(c['text'], name)]
    if naming:
        nearest = max(naming, key=lambda c: c['ts'])
        rivals = {c['ip'] for c in naming if _time(nearest['ts']) - _time(c['ts']) <= RIVAL_WINDOW}
        return {'ip': nearest['ip'], 'user': nearest['user']} if len(rivals) == 1 else None
    if len(connected) == 1 and module != DATABASE:
        last = max((c for c in commands), key=lambda c: c['ts'], default=None)
        return {'ip': connected[0], 'user': last['user'] if last else None}
    return None


def _read_drops(logs_dir: str, file_states: Dict, enabled: Collection[str]) -> List[Dict]:
    drops = []
    for line in read_new_lines(os.path.join(logs_dir, FILES_LOG), file_states):
        try:
            raw = json.loads(line)
            drop = {'ts': _iso(_time(raw['ts'])), 'module': str(raw['module']), 'path': str(raw['path']),
                    'size': int(raw['size']), 'sha256': str(raw['sha256']), 'type': str(raw['type'])}
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
            continue
        if drop['module'] in enabled:
            drops.append(drop)
    return drops


# known_files(module) gives the hashes of the files shipped with the decoy: a
# visitor who copies /bin/sh brings nothing, and would be linked to all the others
def parse_drops(logs_dir: str, file_states: Dict, state: Dict, enabled: Collection[str], logs: List[Dict],
                trusted: Callable[[str, datetime], bool],
                known_files: Callable[[str], Collection[str]] = lambda module: (),
                now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    notes = state.setdefault('drop_notes', {})
    for key in ('uploads', 'commands', 'waiting'):
        notes.setdefault(key, [])
    sessions = state.setdefault('shell_sessions', {})
    for entry in logs:
        module, user = entry['protocol'], entry.get('user')
        note = {'module': module, 'ip': entry['ip'], 'user': user, 'ts': entry['timestamp']}
        upload = _UPLOAD_RE.fullmatch(entry['action']) if module == 'ftp' else None
        if upload:
            notes['uploads'].append({**note, 'path': upload.group('path'), 'size': int(upload.group('size'))})
        elif module in SHELLS and entry.get('kind') == 'command' and not entry.get('cve'):
            notes['commands'].append({**note, 'text': entry['action'][:1024]})
        elif module == DATABASE and entry.get('kind') == 'command':
            # The path comes last: SELECT ... INTO DUMPFILE '/tmp/x'
            notes['commands'].append({**note, 'text': entry['action'][-1024:]})
    if 'ssh' in enabled:
        notes['uploads'] += _read_sftp(logs_dir, file_states, state.setdefault('sftp_clients', {}), trusted)

    out, waiting, orphans = [], [], 0
    for drop in notes['waiting'] + _read_drops(logs_dir, file_states, enabled):
        if drop['sha256'] in known_files(drop['module']):
            continue
        owner = _owner(drop, notes, sessions)
        if owner:
            out.append(create_entry(drop['module'], _time(drop['ts']), owner['ip'], 'File dropped', path=drop['path'],
                                    user=owner['user'], kind='file', sha256=drop['sha256'], size=drop['size'],
                                    file_type=drop['type']))
        elif now - _time(drop['ts']) < WAIT:
            waiting.append(drop)
        else:
            orphans += 1
    if orphans:
        print(f"[file_drops] {orphans} file(s) with no certain author: kept in {FILES_LOG} only")
    limit = _iso(now - COMMAND_AGE - WAIT)
    notes['waiting'] = waiting[-MAX_KEPT:]
    for key in ('uploads', 'commands'):
        notes[key] = [note for note in notes[key] if note['ts'] >= limit][-MAX_KEPT:]
    return out
