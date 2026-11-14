#!/usr/bin/env python3
"""Run the ignored DIAG6 component with explicit local test executables.

No build, service adoption or retained-run permission is performed here. The
caller supplies ordinary compatible build outputs, including the independently
pinned normal observer and two distinct archive-reader executables.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--tools", required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--late-schedule-only", action="store_true")
    modes.add_argument("--observation-only", action="store_true",
                       help="OBS1 genuine funded/claimed read-only native observation")
    parser.add_argument("--mask-repository", required=True, action="append", type=Path,
                        help="support repository; repeat for any other retained repository")
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1]
    binary = args.binary.resolve(strict=True)
    tools = args.tools.resolve(strict=True)
    names = {"SIGNED_DRIVER": "signed-fixture", "OBSERVER": "observer",
             "PROVIDER": "provider", "ARCHIVE_VERIFIER": "archive-verifier",
             "SUPPLEMENTAL_VERIFIER": "supplemental-verifier",
             "BITCOIND": "bitcoind", "BITCOIN_CLI": "bitcoin-cli"}
    executables = [binary] + [tools / name for name in names.values()]
    for path in executables:
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"missing executable: {path}")
    if (tools / "archive-verifier").read_bytes() == (tools / "supplemental-verifier").read_bytes():
        parser.error("the normal independent-reader gate requires distinct executables")
    masks = set()
    for repository in [source] + args.mask_repository:
        inventory = subprocess.check_output(
            ["git", "worktree", "list", "--porcelain"], cwd=repository, text=True)
        for line in inventory.splitlines():
            if line.startswith("worktree "):
                local = Path(line[9:]) / ".local"
                if local.exists():
                    masks.add(str(local))
    for private in [Path.home() / ".config", Path.home() / ".codex", Path("/run")]:
        if private.exists():
            masks.add(str(private))
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix="cec-diag6-host-"))
    command = ["bwrap", "--die-with-parent", "--unshare-user", "--unshare-pid",
               "--unshare-net", "--uid", "0", "--gid", "0", "--cap-add", "CAP_NET_ADMIN",
               "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for path in sorted(masks):
        command += ["--tmpfs", path]
    command += ["--bind", str(root), "/tmp/cec-diag6-component",
                "--ro-bind", str(tools), "/tmp/cec-diag6-tools", "--", "/bin/bash", "-c",
                '/usr/sbin/ip link set lo up && exec "$@"', "diag6", str(binary),
                "wallet_store::swap_owner_store::tests::freshness_component::genuine_protected_abort_freshness",
                "--exact", "--ignored", "--nocapture", "--test-threads=1"]
    if args.late_schedule_only or args.observation_only:
        # Keep the exact masking/tool setup; replace only the inner test driver
        # with the production Python executor and its nonfinancial socket lane.
        position=command.index("diag6")+1
        command[position:]=[sys.executable,"-B",str(source/"scripts/swaps_s08_late_schedule_component.py"),str(binary)]
    environment = {"PATH": "/usr/bin:/bin", "RAYON_NUM_THREADS": "2",
                   "CEC_PNDR_ARCHIVE_TIMINGS": "1",
                   "CEC_DIAG6_COMPONENT_ROOT": "/tmp/cec-diag6-component/case"}
    environment.update({"CEC_DIAG6_" + key: "/tmp/cec-diag6-tools/" + name
                        for key, name in names.items()})
    if args.observation_only:
        environment["CEC_OBS1_COMPONENT"] = "1"
    receipt = {"budget_seconds": 900, "observation_only": args.observation_only, "masked": sorted(masks),
               "executables": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                               for path in executables}}
    started = time.monotonic()
    with (root / "stdout").open("xb") as stdout, (root / "stderr").open("xb") as stderr:
        process = subprocess.Popen(command, cwd=source, env=environment,
                                   stdout=stdout, stderr=stderr, start_new_session=True)
        receipt["pid"] = process.pid
        (root / "process.json").write_text(json.dumps(receipt, indent=2) + "\n")
        try:
            code = process.wait(timeout=900)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
    receipt.update(exit=code, seconds=time.monotonic() - started)
    (root / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"exit": code, "seconds": receipt["seconds"], "private_evidence": str(root)}))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
