#!/usr/bin/env python3
"""Read-only verification of the exact prepared Git object rewrite."""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OLD = "91f57ba4a501b04f416056b9e59d9ebcae25346b"
NEW = "92f704ef1c610609f736c1d235a31d1fa3c311c8"
BUNDLE_SHA256 = "989ce84c9ba8ac22805e8a8579ac66011becb013a9d8a40fe4526080abf64dae"
TRAILER = re.compile(rb"^Co-Authored-By:[ \t]*Claude Opus 4\.8[ \t]*<noreply@anthropic\.com>[ \t]*\r?\n?", re.I | re.M)

def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)

def main():
    require(len(sys.argv) == 2, "usage: python verify.py PATH_TO_BARE_CLONE")
    repo = str(Path(sys.argv[1]).resolve())
    def git(*args):
        return subprocess.check_output(["git", "--git-dir=" + repo, *args])
    require(hashlib.sha256((ROOT / "rewritten-commits.bundle").read_bytes()).hexdigest() == BUNDLE_SHA256, "bundle checksum")
    mapping = json.loads((ROOT / "mapping.json").read_text(encoding="utf-8"))
    require(len(mapping) == 39 and len(set(mapping.values())) == 39 and mapping.get(OLD) == NEW, "mapping")
    originals = git("rev-list", OLD).decode().splitlines()
    rewritten = git("rev-list", NEW).decode().splitlines()
    require(len(originals) == len(rewritten) == 541, "commit count")
    require(set(mapping) <= set(originals), "unknown source commit")
    require({mapping.get(o, o) for o in originals} == set(rewritten), "commit graph membership")
    removed = 0
    for old in originals:
        new = mapping.get(old, old)
        raw = git("cat-file", "commit", old)
        header, msg = raw.split(b"\n\n", 1)
        expected_msg, count = TRAILER.subn(b"", msg)
        removed += count
        expected_header = b"\n".join(
            b"parent " + mapping.get(line[7:].decode(), line[7:].decode()).encode()
            if line.startswith(b"parent ") else line
            for line in header.split(b"\n")
        )
        require(git("cat-file", "commit", new) == expected_header + b"\n\n" + expected_msg,
                f"unexpected metadata, tree, parent or message change at {old}")
    require(removed == 39, "trailer count")
    require(not re.search(rb"(?im)^Co-Authored-By:.*(?:claude|anthropic)", git("log", "--format=%B", NEW)), "remaining trailer")
    require(git("rev-parse", OLD + "^{tree}") == git("rev-parse", NEW + "^{tree}"), "head snapshot")
    print("PASS: 541 commits; all snapshots, headers, authors, dates, other messages and parent edges preserved; 39 trailers removed; no signatures changed.")

if __name__ == "__main__":
    main()
