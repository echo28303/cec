#!/usr/bin/env python3
"""Fetch only the pinned official TLC tool, verifying both recorded digests."""
from __future__ import annotations
import hashlib, json, os, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main() -> int:
    lock=json.loads((ROOT/'model/tool-lock.json').read_text())
    target=ROOT/lock['tool_jar_path']
    if target.is_file():
        data=target.read_bytes()
        if hashlib.sha256(data).hexdigest()!=lock['sha256']:
            raise SystemExit('Existing TLC file mismatches the pin; preserving it and stopping.')
        print('PASS: existing TLC jar matches pinned SHA-256.')
        return 0
    data=urllib.request.urlopen(lock['download_url'],timeout=60).read()
    if hashlib.sha256(data).hexdigest()!=lock['sha256'] or hashlib.sha1(data).hexdigest()!=lock['official_release_sha1']:
        raise SystemExit('Official TLC download does not match the pinned digests; not installed.')
    target.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    print('PASS: installed official TLC jar with verified pinned SHA-256 and release SHA-1.')
    return 0
if __name__=='__main__':raise SystemExit(main())
