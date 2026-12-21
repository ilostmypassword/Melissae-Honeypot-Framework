from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List, Tuple


def _moved_path(key: str, moves: List[Tuple[str, str]]) -> str:
    for old, new in moves:
        old = old.rstrip("/")
        if key.startswith(old + "/"):
            return new.rstrip("/") + key[len(old):]
    return key


def rekey(state: Dict, moves: List[Tuple[str, str]]) -> int:
    files = state.get("files")
    if not isinstance(files, dict):
        return 0
    updated = {}
    changed = 0
    for key, entry in files.items():
        target = _moved_path(key, moves)
        if not isinstance(entry, dict):
            updated[key] = entry
            continue
        try:
            st = os.stat(target)
        except OSError:
            updated.setdefault(key, entry)
            continue
        offset = entry.get("offset", 0)
        if not isinstance(offset, int) or st.st_size < offset:
            updated.setdefault(key, entry)
            continue
        fixed = dict(entry, inode=st.st_ino, mtime=min(entry.get("mtime") or st.st_mtime, st.st_mtime))
        if target != key or fixed != entry:
            changed += 1
        updated[target] = fixed
    state["files"] = updated
    return changed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Carry parser offsets over moved log files")
    ap.add_argument("state", help="parser_state.json")
    ap.add_argument("--move", action="append", default=[], metavar="OLD:NEW",
                    help="a directory that moved (absolute paths), repeatable")
    args = ap.parse_args(argv)
    moves = []
    for spec in args.move:
        old, sep, new = spec.partition(":")
        if not sep or not old or not new:
            print(f"bad --move {spec!r}", file=sys.stderr)
            return 2
        moves.append((old, new))
    try:
        with open(args.state) as f:
            state = json.load(f)
    except FileNotFoundError:
        return 0
    except (OSError, ValueError) as e:
        print(f"cannot read {args.state}: {e}", file=sys.stderr)
        return 1
    changed = rekey(state, moves)
    if changed:
        tmp = args.state + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.chmod(tmp, os.stat(args.state).st_mode & 0o777)
        os.replace(tmp, args.state)
    print(changed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
