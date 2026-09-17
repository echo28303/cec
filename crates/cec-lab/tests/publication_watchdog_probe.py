#!/usr/bin/env python3
"""Public read-only probe inside a separately named short-lived user service."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def main():
    unit = sys.argv[1]
    wanted = ["Id", "MainPID", "ControlGroup", "RuntimeMaxUSec", "TimeoutStopUSec",
              "KillMode", "SendSIGKILL", "MemoryMax", "TasksMax", "ActiveState", "CPUQuotaPerSecUSec", "CPUAffinity"]
    result = subprocess.run(["systemctl", "--user", "show", unit,
        "--property=" + ",".join(wanted)], capture_output=True, text=True, timeout=5, check=True)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines())
    group = Path("/sys/fs/cgroup") / values["ControlGroup"].lstrip("/")
    child = None
    if sys.argv[2:] == ["--linger"]:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        child = subprocess.Popen([sys.executable, "-c",
            "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
            stdin=subprocess.DEVNULL, start_new_session=True)
    identities = [{"pid": pid, "start_ticks": Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]}
                  for pid in [os.getpid()] + ([child.pid] if child else [])]
    print(json.dumps({"properties": values, "self_pid": os.getpid(),
        "process_identities": identities,
        "self_cgroup": Path("/proc/self/cgroup").read_text().strip(),
        "memory_max": (group / "memory.max").read_text().strip(),
        "pids_max": (group / "pids.max").read_text().strip(),
        "cpu_max": (group / "cpu.max").read_text().strip(),
        "cpuset_effective": (group / "cpuset.cpus.effective").read_text().strip()
            if (group / "cpuset.cpus.effective").exists() else None,
        "affinity": sorted(os.sched_getaffinity(0))}, sort_keys=True), flush=True)
    if child:
        time.sleep(60)
        raise SystemExit("WATCHDOG_DID_NOT_TERMINATE_PUBLIC_PROBE")


if __name__ == "__main__":
    main()
