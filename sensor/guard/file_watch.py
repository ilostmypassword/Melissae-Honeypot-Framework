from __future__ import annotations

import ctypes
import hashlib
import json
import os
import select
import signal
import stat
import struct
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, List, NamedTuple, Optional, Tuple

DROPS_DIR = os.getenv("GUARD_DROPS_DIR", "/drops")
FILES_LOG = os.getenv("GUARD_FILES_LOG", "/logs/files/files.log")
# Folder of the module -> path that the visitor sees
SHELL_ROOTS = {"home": "/home", "tmp": "/tmp", "var_tmp": "/var/tmp", "shm": "/dev/shm"}
ROOTS = {"ssh": SHELL_ROOTS, "telnet": SHELL_ROOTS, "ftp": {"files": ""},
         "mysql": {"tmp": "/tmp", "plugin": "/usr/lib/mysql/plugin", "web": "/var/www/html"}}
IGNORED = {".bash_history"}

CLOSE_WRITE, MOVED_FROM, MOVED_TO, CREATE, DELETE = 0x8, 0x40, 0x80, 0x100, 0x200
DELETE_SELF, OVERFLOW, IGNORED_WATCH, IS_DIR = 0x400, 0x4000, 0x8000, 0x40000000
ONLYDIR = 0x01000000
MASK = CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE | DELETE_SELF | ONLYDIR

QUIET_SECONDS = 1.5
LONGEST_WAIT = 20.0
MAX_WATCHES = 2000
MAX_HELD = 256
MAX_FILES_PER_MINUTE = 240
MAX_BYTES_PER_MINUTE = 1024 * 1024 * 1024
MAX_PATH = 1024
MAX_DEPTH = 64
MAX_KNOWN = 4096
CHUNK = 1024 * 1024
HEAD_SIZE = 512

FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOATIME
DIR_FLAGS = FILE_FLAGS | os.O_DIRECTORY

_libc = ctypes.CDLL(None, use_errno=True)

MACHINES = {2: "sparc", 3: "i386", 4: "m68k", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390x", 40: "arm", 42: "sh4",
            62: "x86_64", 93: "arc", 183: "aarch64", 243: "riscv", 258: "loongarch"}
SIGNATURES = ((b"MZ", "pe"), (b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
              (b"\xfd7zXZ\0", "xz"), (b"BZh", "bzip2"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
              (b"\x28\xb5\x2f\xfd", "zstd"), (b"%PDF-", "pdf"), (b"\xca\xfe\xba\xbe", "java-class"),
              (b"\xcf\xfa\xed\xfe", "macho"), (b"\xce\xfa\xed\xfe", "macho"), (b"\0asm", "wasm"))


def kind_of(head: bytes) -> str:
    if head.startswith(b"\x7fELF") and len(head) >= 20:
        order = "big" if head[5] == 2 else "little"
        machine = MACHINES.get(int.from_bytes(head[18:20], order), "unknown")
        return f"elf-{machine}{'el' if machine == 'mips' and order == 'little' else ''}"
    if head.startswith(b"#!"):
        return "script"
    for magic, name in SIGNATURES:
        if head.startswith(magic):
            return name
    if head[257:262] == b"ustar":
        return "tar"
    if b"<?php" in head.lower():
        return "php"
    text = head.removeprefix(b"\xef\xbb\xbf")
    if any(byte < 32 and byte not in b"\t\n\r\f\x1b" for byte in text) or b"\x7f" in text:
        return "data"
    return "text"


class Held:
    __slots__ = ("fd", "module", "path", "dirty_since", "closed_at")

    def __init__(self, fd: int, module: str, path: str):
        self.fd, self.module, self.path = fd, module, path
        self.dirty_since: Optional[float] = None
        self.closed_at: Optional[float] = None


class Folder(NamedTuple):
    fd: int
    module: str
    path: str


# The dropped files are read from here, in another container than the decoy, so
# that a visitor sees neither a process nor a trace. A file is opened as soon as
# it is created: it can still be read once deleted
class Watcher:
    def __init__(self, drops: str = DROPS_DIR, log: str = FILES_LOG, clock=time.monotonic):
        self.log, self.clock = log, clock
        self.fd = _libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.folders: Dict[int, Folder] = {}
        self.children: Dict[Tuple[int, str], int] = {}
        self.held: "OrderedDict[Tuple[int, str], Held]" = OrderedDict()
        self.moved: Dict[int, Tuple[float, Held]] = {}
        self.known: "OrderedDict[Tuple[str, str, str], None]" = OrderedDict()
        self.budget: Dict[str, List[float]] = {}
        self.warned: Dict[str, float] = {}
        for module, roots in ROOTS.items():
            for name, shown in roots.items():
                try:
                    root = os.open(os.path.join(drops, module, name), DIR_FLAGS)
                except OSError:
                    continue
                self.watch(root, module, shown, fresh=False)

    def warn(self, text: str) -> None:
        now = self.clock()
        if now - self.warned.get(text, -3600) >= 60:
            self.warned[text] = now
            print(f"[file_watch] {text}")

    # Takes over the descriptor of the folder
    def watch(self, fd: int, module: str, path: str, fresh: bool = True,
              parent: Optional[Tuple[int, str]] = None) -> None:
        if len(self.folders) >= MAX_WATCHES or len(path) > MAX_PATH or path.count("/") > MAX_DEPTH:
            os.close(fd)
            self.warn(f"{module}: too many folders, the new ones are not watched")
            return
        wd = _libc.inotify_add_watch(self.fd, f"/proc/self/fd/{fd}".encode(), MASK)
        if wd < 0 or wd in self.folders:
            os.close(fd)
            return
        self.folders[wd] = Folder(fd, module, path)
        if parent:
            self.children[parent] = wd
        try:
            entries = sorted(os.listdir(fd))
        except OSError:
            return
        for name in entries:
            self.appeared(wd, name, fresh)

    # The kernel says nothing of a deleted folder while it is open here: its
    # parent tells
    def forget(self, wd: int) -> None:
        folder = self.folders.pop(wd, None)
        if folder is None:
            return
        for key in [key for key in self.held if key[0] == wd]:
            self.report(self.held.pop(key))
        for key in [key for key in self.children if key[0] == wd]:
            self.forget(self.children.pop(key))
        _libc.inotify_rm_watch(self.fd, wd)
        os.close(folder.fd)

    # A new entry, or one already there when its folder began to be watched
    def appeared(self, wd: int, name: str, fresh: bool, written: bool = True) -> None:
        folder = self.folders.get(wd)
        if folder is None:
            return
        path = f"{folder.path}/{name}"
        try:
            info = os.stat(name, dir_fd=folder.fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                self.watch(os.open(name, DIR_FLAGS, dir_fd=folder.fd), folder.module, path, fresh,
                           (wd, name))
            elif stat.S_ISREG(info.st_mode) and fresh and name not in IGNORED:
                held = self.held.get((wd, name)) or self.hold(wd, name, folder, path)
                if held and written:
                    self.touched(held)
        except OSError:
            pass

    def hold(self, wd: int, name: str, folder: Folder, path: str) -> Optional[Held]:
        fd = os.open(name, FILE_FLAGS, dir_fd=folder.fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode) or len(path) > MAX_PATH:
            os.close(fd)
            return None
        while len(self.held) >= MAX_HELD:
            self.report(self.held.popitem(last=False)[1])
        held = self.held[(wd, name)] = Held(fd, folder.module, path)
        return held

    def touched(self, held: Held) -> None:
        held.closed_at = self.clock()
        held.dirty_since = held.dirty_since or held.closed_at

    def event(self, wd: int, mask: int, cookie: int, name: str) -> None:
        if mask & OVERFLOW:
            self.warn("too many events at once, some files were missed")
            return
        if mask & (DELETE_SELF | IGNORED_WATCH):
            self.forget(wd)
            return
        if mask & IS_DIR:
            if mask & (DELETE | MOVED_FROM | MOVED_TO) and (wd, name) in self.children:
                self.forget(self.children.pop((wd, name)))
            if mask & (CREATE | MOVED_TO):
                self.appeared(wd, name, fresh=bool(mask & CREATE))
            return
        key = (wd, name)
        if mask & MOVED_FROM and key in self.held:
            self.moved[cookie] = (self.clock(), self.held.pop(key))
        elif mask & MOVED_TO:
            source = self.moved.pop(cookie, None)
            replaced = self.held.pop(key, None)
            if replaced:
                self.report(replaced)
            folder = self.folders.get(wd)
            if source and folder:
                source[1].path = f"{folder.path}/{name}"
                self.held[key] = source[1]
            else:
                self.appeared(wd, name, fresh=True)
        elif mask & DELETE and key in self.held:
            self.report(self.held.pop(key))
        elif mask & CREATE:
            if key in self.held:
                self.report(self.held.pop(key))
            self.appeared(wd, name, fresh=True, written=False)
        elif mask & CLOSE_WRITE:
            self.appeared(wd, name, fresh=True)

    def allowed(self, module: str, size: int) -> bool:
        now, spent = self.clock(), self.budget.get(module)
        if spent is None or now - spent[0] >= 60:
            spent = self.budget[module] = [now, 0, 0]
        if spent[1] >= MAX_FILES_PER_MINUTE or (spent[2] and spent[2] + size > MAX_BYTES_PER_MINUTE):
            self.warn(f"{module}: too many files in a minute, some are not recorded")
            return False
        spent[1] += 1
        spent[2] += size
        return True

    def report(self, held: Held) -> None:
        try:
            if held.dirty_since is None:
                # Never closed: only what was already written counts
                if not os.fstat(held.fd).st_size:
                    return
            size = os.fstat(held.fd).st_size
            if not size or not self.allowed(held.module, size):
                return
            digest, head, done = hashlib.sha256(), b"", 0
            while done < size:
                part = os.pread(held.fd, min(CHUNK, size - done), done)
                if not part:
                    break
                head = head or part[:HEAD_SIZE]
                digest.update(part)
                done += len(part)
            key = (held.module, held.path, digest.hexdigest())
            if key in self.known:
                return
            self.known[key] = None
            while len(self.known) > MAX_KNOWN:
                self.known.popitem(last=False)
            self.write({"module": held.module, "path": held.path, "size": done, "sha256": digest.hexdigest(),
                        "type": kind_of(head)}, self.clock() - (held.closed_at or self.clock()))
        except OSError as e:
            self.warn(f"{held.module}: a file could not be read: {e.strerror}")
        finally:
            os.close(held.fd)

    def write(self, event: Dict, age: float) -> None:
        at = datetime.fromtimestamp(time.time() - age, timezone.utc)
        line = json.dumps({"ts": at.isoformat(timespec="microseconds"), **event}, separators=(",", ":")) + "\n"
        os.makedirs(os.path.dirname(self.log), mode=0o755, exist_ok=True)
        fd = os.open(self.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            os.write(fd, line.encode("ascii"))
        finally:
            os.close(fd)

    # A script often writes a file in several steps: wait until it stops
    def settle(self) -> None:
        now = self.clock()
        for key, held in list(self.held.items()):
            if held.dirty_since is not None and (now - held.closed_at >= QUIET_SECONDS
                                                 or now - held.dirty_since >= LONGEST_WAIT):
                self.report(self.held.pop(key))
        for cookie, (at, held) in list(self.moved.items()):
            if now - at >= QUIET_SECONDS:
                self.report(self.moved.pop(cookie)[1])

    def step(self, timeout: float = 0.5) -> None:
        if select.select([self.fd], [], [], timeout)[0]:
            data, at = os.read(self.fd, 1 << 18), 0
            while at < len(data):
                wd, mask, cookie, size = struct.unpack_from("iIII", data, at)
                name = os.fsdecode(data[at + 16:at + 16 + size].split(b"\0", 1)[0])
                at += 16 + size
                self.event(wd, mask, cookie, name)
        self.settle()


def main() -> int:
    os.umask(0o027)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    watcher = Watcher()
    print(f"[file_watch] {len(watcher.folders)} folders watched")
    while True:
        watcher.step()


if __name__ == "__main__":
    sys.exit(main())
