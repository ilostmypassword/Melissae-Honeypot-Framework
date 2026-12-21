import json
import os
import shutil

import log_parser
import rekey_state


def _read_all(path_key, state):
    return log_parser.read_new_lines(path_key, state.setdefault("files", {}))


def test_renamed_directory_is_not_read_again(tmp_path):
    logs = tmp_path / "logs"
    old = logs / "cve" / "CVE-2026-24061"
    old.mkdir(parents=True)
    (old / "auth.log").write_text("line 1\nline 2\n")
    state = {"files": {}}
    assert len(_read_all(str(old / "auth.log"), state)) == 2

    new = logs / "telnetd"
    os.rename(old, new)
    assert rekey_state.rekey(state, [(str(old), str(new))]) == 1
    assert str(old / "auth.log") not in state["files"]
    with open(new / "auth.log", "a") as f:
        f.write("line 3\n")
    assert _read_all(str(new / "auth.log"), state) == ["line 3\n"]


def test_copy_across_filesystems_keeps_offset(tmp_path):
    src = tmp_path / "repo-logs"
    src.mkdir()
    (src / "sshd.log").write_text("a\nb\n")
    state = {"files": {}}
    key = str(tmp_path / "logs" / "sshd.log")
    os.symlink(src, tmp_path / "logs")
    _read_all(key, state)

    dst = tmp_path / "srv"
    shutil.copytree(src, dst, copy_function=shutil.copy2)
    shutil.rmtree(src)
    os.unlink(tmp_path / "logs")
    os.symlink(dst, tmp_path / "logs")
    assert _read_all(key, json.loads(json.dumps(state))) == ["a\n", "b\n"]

    rekey_state.rekey(state, [])
    assert _read_all(key, state) == []


def test_unrelated_or_shorter_file_keeps_its_state(tmp_path):
    f = tmp_path / "x.log"
    f.write_text("short\n")
    state = {"files": {str(f): {"offset": 999, "inode": 1, "mtime": 0, "size": 999},
                       str(tmp_path / "gone.log"): {"offset": 5, "inode": 2, "mtime": 0, "size": 5}}}
    before = json.loads(json.dumps(state))
    assert rekey_state.rekey(state, []) == 0
    assert state == before


def test_cli_preserves_mode_and_ignores_missing_state(tmp_path):
    assert rekey_state.main([str(tmp_path / "none.json")]) == 0
    log = tmp_path / "a.log"
    log.write_text("x\n")
    st = tmp_path / "parser_state.json"
    st.write_text(json.dumps({"files": {str(log): {"offset": 2, "inode": 0, "mtime": 0, "size": 2}}}))
    os.chmod(st, 0o600)
    assert rekey_state.main([str(st)]) == 0
    assert oct(os.stat(st).st_mode & 0o777) == "0o600"
    assert json.loads(st.read_text())["files"][str(log)]["inode"] == os.stat(log).st_ino
    assert rekey_state.main([str(st), "--move", "nocolon"]) == 2
