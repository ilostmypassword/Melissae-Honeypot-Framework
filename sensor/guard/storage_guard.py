from __future__ import annotations

import ctypes
import errno
import os
import signal
import stat
import subprocess
import sys
import time
from typing import Dict, Optional, Tuple

MIB = 1024 * 1024
INTERVAL_SECONDS = 2
ALIGN = 4096
PUNCH_HOLE_KEEP_SIZE = 0x03
UNSUPPORTED = (errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL)

LOGS_DIR = os.getenv("GUARD_LOGS_DIR", "/logs")
RELAY_DIR = os.getenv("GUARD_RELAY_DIR", "/relay")
RELAYED_FILES = ("auth.log", "commands.log")
RELAY_CHUNK = 8 * MIB
RELAY_OTHER_MAX = 2 * MIB

_libc = ctypes.CDLL(None, use_errno=True)


def int_env(name: str, default: int, low: int, high: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    if raw.isdigit() and low <= int(raw) <= high:
        return int(raw)
    print(f"[storage_guard] {name}={raw!r} is not a number between {low} and {high}, using {default}")
    return default


def free_range(fd: int, end: int) -> None:
    if end <= 0:
        return
    fallocate = getattr(_libc, "fallocate64", None) or _libc.fallocate
    fallocate.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64)
    if fallocate(fd, PUNCH_HOLE_KEEP_SIZE, 0, end) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def open_regular(name: str, flags: int, dir_fd: int, mode: int = 0o640) -> int:
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode, dir_fd=dir_fd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a regular file", name)
    return fd


def trim(name: str, dir_fd: int, limit: int) -> int:
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_blocks * 512 <= limit:
        return 0
    fd = open_regular(name, os.O_RDWR, dir_fd)
    try:
        info = os.fstat(fd)
        used = info.st_blocks * 512
        if used <= limit:
            return 0
        end = (info.st_size - limit // 2) // ALIGN * ALIGN
        try:
            free_range(fd, end)
        except OSError as e:
            if e.errno not in UNSUPPORTED:
                raise
            os.ftruncate(fd, 0)
        return used - os.fstat(fd).st_blocks * 512
    finally:
        os.close(fd)


def trim_tree(root: str, limit: int, skip: Tuple[str, ...] = ()) -> int:
    freed = 0
    for path, _, names, dir_fd in os.fwalk(root, follow_symlinks=False):
        for name in names:
            if path == root and name in skip:
                continue
            try:
                got = trim(name, dir_fd, limit)
            except FileNotFoundError:
                continue
            except OSError as e:
                print(f"[storage_guard] cannot trim {os.path.join(path, name)!r}: {e}")
                continue
            if got > 0:
                freed += got
                print(f"[storage_guard] {os.path.join(path, name)!r}: {got // MIB} MB of old entries freed")
    return freed


def write_all(fd: int, data: bytes) -> int:
    view, done = memoryview(data), 0
    while done < len(data):
        try:
            done += os.write(fd, view[done:])
        except OSError as e:
            print(f"[storage_guard] relay write failed: {e}")
            break
    return done


def relay_file(name: str, src_dir: int, dst_dir: int, positions: Dict[str, Tuple[int, int]]) -> int:
    try:
        src = open_regular(name, os.O_RDWR, src_dir)
    except FileNotFoundError:
        return 0
    try:
        info = os.fstat(src)
        inode, position = positions.get(name, (0, 0))
        if inode != info.st_ino or info.st_size < position:
            position = 0
        if position >= info.st_size:
            positions[name] = (info.st_ino, position)
            return 0
        try:
            position = os.lseek(src, position, os.SEEK_DATA)
        except OSError as e:
            if e.errno != errno.ENXIO:
                raise
            positions[name] = (info.st_ino, info.st_size)
            return 0
        raw = os.pread(src, RELAY_CHUNK, position)
        data = raw.lstrip(b"\0")
        position += len(raw) - len(data)
        dst = open_regular(name, os.O_WRONLY | os.O_CREAT | os.O_APPEND, dst_dir)
        try:
            written = write_all(dst, data)
        finally:
            os.close(dst)
        position += written
        positions[name] = (info.st_ino, position)
        free_range(src, position)
        return written
    finally:
        os.close(src)


def relay_module(module: str, positions: Dict[str, Dict[str, Tuple[int, int]]]) -> None:
    source = os.path.join(RELAY_DIR, module)
    target = os.path.join(LOGS_DIR, module)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    src_dir = os.open(source, flags)
    try:
        os.makedirs(target, mode=0o755, exist_ok=True)
        dst_dir = os.open(target, flags)
        try:
            for name in RELAYED_FILES:
                try:
                    relay_file(name, src_dir, dst_dir, positions.setdefault(module, {}))
                except OSError as e:
                    print(f"[storage_guard] cannot relay {module}/{name}: {e}")
        finally:
            os.close(dst_dir)
    finally:
        os.close(src_dir)
    trim_tree(source, RELAY_OTHER_MAX, skip=RELAYED_FILES)


def run_once(limit: int, positions: Dict[str, Dict[str, Tuple[int, int]]]) -> None:
    if os.path.isdir(RELAY_DIR):
        for module in sorted(os.listdir(RELAY_DIR)):
            try:
                relay_module(module, positions)
            except OSError as e:
                print(f"[storage_guard] relay {module}: {e}")
    trim_tree(LOGS_DIR, limit)


# In a process of its own: hashing a large file must not delay the log limits
def keep_watching(watcher: Optional[subprocess.Popen]) -> subprocess.Popen:
    if watcher is not None:
        if watcher.poll() is None:
            return watcher
        print(f"[storage_guard] file watch stopped (exit code {watcher.returncode}), starting it again")
    return subprocess.Popen([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "file_watch.py")])


def main() -> int:
    limit = int_env("LOG_FILE_MAX_MB", 64, 8, 10240) * MIB
    os.umask(0o027)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"[storage_guard] each log file is kept under {limit // MIB} MB")
    positions: Dict[str, Dict[str, Tuple[int, int]]] = {}
    watcher = None
    while True:
        try:
            watcher = keep_watching(watcher)
            run_once(limit, positions)
        except Exception as e:
            print(f"[storage_guard] {e!r}")
        time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
