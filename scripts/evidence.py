#!/usr/bin/env python3
"""Run one bounded command with a complete exit-status/command evidence record.

Use only for commands whose stdout/stderr and arguments contain no secrets.
Output is retained in cec-support, not the repository. No shell interpolation.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
_PROJECT_PARENTS = [parent for parent in (ROOT.parent, ROOT.parents[1])
                    if (parent / 'CEC-v0-Specification-Pack').is_dir()
                    and (parent / 'cec-support').is_dir()
                    and (parent / 'IMPLEMENTATION_PROMPT.md').is_file()]
if len(_PROJECT_PARENTS) != 1:
    raise ValueError('CEC_PROJECT_PARENT')
SUPPORT = _PROJECT_PARENTS[0] / 'cec-support' / 'evidence'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or not 0 < args.timeout <= 7200:
        parser.error("command and finite timeout (1..7200 seconds) required")
    target = (SUPPORT / args.label).resolve()
    if not target.is_relative_to(SUPPORT.resolve()) or target == SUPPORT.resolve():
        parser.error("label must stay within evidence directory")
    target.parent.mkdir(parents=True, exist_ok=True)
    log = Path(str(target) + ".log")
    record_path = Path(str(target) + ".json")
    if log.exists() or record_path.exists():
        parser.error("evidence label exists; preserve prior attempts and choose a new label")
    start = time.monotonic()
    record = {
        "command": command, "cwd": str(ROOT),
        "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "timeout_seconds": args.timeout,
        "resource_settings": {key: os.environ.get(key) for key in
            ("CARGO_BUILD_JOBS", "RAYON_NUM_THREADS", "PROPTEST_RNG_SEED", "GOMAXPROCS", "CEC_LEDGER_VECTOR_DIR")},
    }
    with log.open("xb") as output:
        process = subprocess.Popen(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        record["pid"] = process.pid
        record["state"] = "RUNNING"
        record_path.write_text(json.dumps(record, indent=2) + "\n")
        try:
            record["exit_code"] = process.wait(timeout=args.timeout)
            record["timed_out"] = False
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            record["exit_code"] = process.returncode
            record["timed_out"] = True
    record["state"] = "TERMINAL"
    record["duration_seconds"] = time.monotonic() - start
    record["log_sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
    record_path.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))
    return 124 if record["timed_out"] else record["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
