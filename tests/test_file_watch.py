import hashlib
import json
import os
import struct

import pytest

import file_watch

ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, 62) + b"\0" * 40


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def box(tmp_path):
    drops, log = tmp_path / "drops", tmp_path / "logs" / "files" / "files.log"
    for module, name in (("ssh", "tmp"), ("ssh", "home"), ("ftp", "files")):
        (drops / module / name).mkdir(parents=True)
    (drops / "ssh" / "home" / "already-there").write_text("old")

    class Box:
        clock = Clock()
        tmp, home, ftp = drops / "ssh" / "tmp", drops / "ssh" / "home", drops / "ftp" / "files"

        def settle(self, seconds=file_watch.QUIET_SECONDS):
            self.watcher.step(0)
            self.clock.now += seconds
            self.watcher.step(0)
            return self.events()

        def events(self):
            return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

        def paths(self):
            return [event["path"] for event in self.settle()]

    box = Box()
    box.watcher = file_watch.Watcher(str(drops), str(log), box.clock)
    yield box
    os.close(box.watcher.fd)


def test_dropped_file_is_recorded_once(box):
    (box.tmp / "x").write_bytes(ELF)
    event, = box.settle()
    assert {k: event[k] for k in ("module", "path", "size", "sha256", "type")} == {
        "module": "ssh", "path": "/tmp/x", "size": len(ELF), "sha256": hashlib.sha256(ELF).hexdigest(),
        "type": "elf-x86_64"}
    (box.tmp / "x").write_bytes(ELF)
    assert len(box.settle()) == 1


def test_file_deleted_at_once_is_still_read(box):
    path = box.tmp / "gone"
    path.write_text("payload")
    box.watcher.step(0)
    path.write_text("payload, changed")
    path.unlink()
    event, = box.settle()
    assert event["sha256"] == hashlib.sha256(b"payload, changed").hexdigest()


def test_file_written_in_several_steps_gives_one_event(box):
    for part in (b"one", b"two", b"three"):
        with open(box.tmp / "steps", "ab") as f:
            f.write(part)
        box.watcher.step(0)
        box.clock.now += 0.5
    event, = box.settle()
    assert event["sha256"] == hashlib.sha256(b"onetwothree").hexdigest()


def test_reading_leaves_the_access_time_alone(box):
    path = box.tmp / "a"
    path.write_text("hello")
    os.utime(path, (1, path.stat().st_mtime))
    folder = box.tmp / "d"
    folder.mkdir()
    os.utime(folder, (1, folder.stat().st_mtime))
    assert box.paths() == ["/tmp/a"]
    assert (path.stat().st_atime, folder.stat().st_atime) == (1, 1)


def test_new_folders_and_renames_are_followed(box):
    deep = box.home / "u" / ".cache" / "x"
    deep.mkdir(parents=True)
    (deep / "run").write_text("#!/bin/sh\n")
    assert box.paths() == ["/home/u/.cache/x/run"]
    (deep / "part").write_text("data")
    (deep / "part").rename(box.tmp / "final")
    assert box.paths()[1:] == ["/tmp/final"]
    (box.ftp / "account").mkdir()
    (box.ftp / "account" / "f").write_text("z")
    assert box.paths()[2:] == ["/account/f"]


def test_renamed_folder_keeps_being_watched(box):
    (box.tmp / "a" / "b").mkdir(parents=True)
    (box.tmp / "a" / "b" / "f").write_text("1")
    assert box.paths() == ["/tmp/a/b/f"]
    (box.tmp / "a").rename(box.home / "z")
    box.settle()
    (box.home / "z" / "b" / "g").write_text("2")
    assert box.paths()[1:] == ["/home/z/b/g"]


def test_very_deep_folders_are_bounded(box):
    (box.tmp / "/".join("d" * 400)).mkdir(parents=True)
    box.settle()
    assert len(box.watcher.folders) < file_watch.MAX_DEPTH + 5
    (box.tmp / "still").write_text("1")
    assert box.paths() == ["/tmp/still"]


def test_links_pipes_and_empty_files_are_ignored(box, tmp_path):
    (tmp_path / "secret").write_text("secret")
    (box.tmp / "link").symlink_to(tmp_path / "secret")
    (box.tmp / "folder").symlink_to(tmp_path)
    os.mkfifo(box.tmp / "pipe")
    (box.tmp / "empty").touch()
    (box.home / ".bash_history").write_text("id")
    assert box.paths() == []


def test_a_flood_is_bounded(box, monkeypatch):
    monkeypatch.setattr(file_watch, "MAX_HELD", 8)
    monkeypatch.setattr(file_watch, "MAX_WATCHES", 10)
    monkeypatch.setattr(file_watch, "MAX_FILES_PER_MINUTE", 20)
    for n in range(100):
        (box.tmp / f"f{n}").write_text(str(n))
        (box.tmp / f"d{n}").mkdir()
    assert len(box.settle()) == 20
    assert not box.watcher.held and len(box.watcher.folders) <= 10
    before = len(os.listdir("/proc/self/fd"))
    for n in range(100):
        (box.tmp / f"d{n}").rmdir()
    box.settle()
    assert len(os.listdir("/proc/self/fd")) < before
    assert len(box.watcher.folders) == 3 and not box.watcher.children
    box.clock.now += 60
    (box.tmp / "later").write_text("later")
    assert box.paths()[-1] == "/tmp/later"


@pytest.mark.parametrize("head, kind", [
    (b"\x7fELF\x01\x01" + b"\0" * 12 + b"\x08\0", "elf-mipsel"), (b"\x7fELF\x01\x02" + b"\0" * 12 + b"\0\x08", "elf-mips"),
    (b"\x7fELF\x01\x01" + b"\0" * 12 + b"\x28\0", "elf-arm"), (b"#!/bin/sh\n", "script"), (b"MZ\x90", "pe"),
    (b"\n<?PHP eval", "php"), ("déjà vu\n".encode(), "text"), (b"\0\x01", "data"), (b"\x7fELF", "data"),
    (b"a" * 257 + b"ustar\0", "tar"),
])
def test_file_types(head, kind):
    assert file_watch.kind_of(head) == kind
