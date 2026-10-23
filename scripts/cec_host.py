"""Default-off local role hosting, using Bubblewrap and transient user services.

The controller is trusted. Role children receive positive-list mounts, cleared
environments and no caller descriptors. Private configuration and receipts never
enter the public status projection. This is not a hostile-host security boundary.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import time
import tempfile
import uuid

from cec_host_validator import Validator, Refused as ValidatorRefused

S23_NODE_TRACE_RUN = Path(__file__).resolve().parents[1] / ".local/CEC-PNDR/S23/attempt-01/rescue-01/n"
S23_NODE_TRACER = Path("/usr/bin/strace")
S23_NODE_TRACE_MAX_BYTES = 16 * 1024 * 1024


class Refused(Exception):
    pass


def need(ok, code="HOST_REFUSED"):
    if not ok:
        raise Refused(code)


def path_value(value):
    need(type(value) is str and value.startswith("/") and "\0" not in value)
    p = Path(value)
    need(str(p) == value and ".." not in p.parts)
    return p


def canonical(value):
    p = path_value(str(value))
    for part in (p, *p.parents):
        need(not part.is_symlink(), "HOST_SYMLINK")
    need(p.resolve(strict=True) == p, "HOST_CANONICAL_PATH")
    return p


def private_file(path, maximum=1024 * 1024):
    p = canonical(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        m = os.fstat(stream.fileno())
        need(stat.S_ISREG(m.st_mode) and m.st_uid == os.geteuid()
             and stat.S_IMODE(m.st_mode) in (0o400, 0o600) and m.st_nlink == 1
             and m.st_size <= maximum, "HOST_PRIVATE_FILE")
        raw = stream.read(maximum + 1)
        need(len(raw) <= maximum)
        return raw


def directory(path):
    p = canonical(path)
    m = p.stat()
    need(p.is_dir() and m.st_uid == os.geteuid() and stat.S_IMODE(m.st_mode) == 0o700,
         "HOST_PRIVATE_DIRECTORY")
    return p


def write_json(path, value):
    directory(path.parent)
    temporary = path.with_name(".write-" + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write((json.dumps(value, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def digest(path):
    with canonical(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def executable(row):
    need(type(row) is dict and set(row) == {"path", "sha256"})
    p = canonical(row["path"])
    m = p.stat()
    need(stat.S_ISREG(m.st_mode) and m.st_mode & 0o111 and not m.st_mode & 0o222
         and re.fullmatch("[0-9a-f]{64}", row["sha256"]) is not None
         and digest(p) == row["sha256"], "HOST_EXECUTABLE_PIN")
    return p


def inspect_private_tree(root, seen):
    """Inspect only selected live role state; never enumerate an enclosing tree."""
    root = directory(root)
    count = 0
    def unreadable(_error):
        raise Refused("HOST_STATE_UNREADABLE")
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        for name in dirs + files:
            count += 1
            need(count <= 100000, "HOST_STATE_ENTRY_BOUND")
            p = Path(parent) / name
            m = p.lstat()
            need(m.st_uid == os.geteuid() and not stat.S_ISLNK(m.st_mode), "HOST_STATE_OWNER")
            need(not m.st_mode & 0o077, "HOST_STATE_PERMISSION")
            if stat.S_ISREG(m.st_mode):
                identity = (m.st_dev, m.st_ino)
                need(m.st_nlink == 1 and identity not in seen, "HOST_PRIVATE_ALIAS")
                seen.add(identity)
            else:
                need(stat.S_ISDIR(m.st_mode) or stat.S_ISSOCK(m.st_mode), "HOST_STATE_TYPE")


def disjoint(paths):
    for i, a in enumerate(paths):
        for b in paths[i + 1:]:
            need(not a.is_relative_to(b) and not b.is_relative_to(a), "HOST_ROLE_PATH_OVERLAP")


def budget(value):
    need(type(value) is dict and set(value) == {"cpus", "memory_bytes", "tasks", "file_descriptors"})
    cpus = value["cpus"]
    need(type(cpus) is list and cpus and all(type(x) is int and x >= 0 for x in cpus)
         and len(cpus) == len(set(cpus)) and max(cpus) < os.cpu_count(), "HOST_CPU_BUDGET")
    for key, low, high in (("memory_bytes", 64 * 1024**2, 64 * 1024**3),
                           ("tasks", 8, 4096), ("file_descriptors", 64, 65536)):
        need(type(value[key]) is int and low <= value[key] <= high, "HOST_RESOURCE_BUDGET")
    return value


def roles(mode):
    need(mode in ("validator-only", "mailbox-only", "combined"), "HOST_MODE")
    return {"validator", "mailbox"} if mode == "combined" else {mode.removesuffix("-only")}


class Manifest:
    def __init__(self, path, *, runtime_selection=None, runtime_selection_sha256=None, node_trace=None,
                 retained_runtime=None):
        self.node_trace = None
        self.retained_runtime = None
        self.runtime_selection = None
        if runtime_selection is not None or runtime_selection_sha256 is not None:
            need(runtime_selection is not None and isinstance(runtime_selection_sha256, str)
                 and re.fullmatch(r"[0-9a-f]{64}", runtime_selection_sha256), "HOST_RUNTIME_SELECTION")
            selected = canonical(runtime_selection)
            need(hashlib.sha256(private_file(selected, 32768)).hexdigest() == runtime_selection_sha256,
                 "HOST_RUNTIME_SELECTION_PIN")
            self.runtime_selection = {"path": str(selected), "sha256": runtime_selection_sha256}
        self.path = canonical(path)
        raw = private_file(self.path)
        self.pin = hashlib.sha256(raw).hexdigest()
        self.value = v = json.loads(raw)
        need(type(v) is dict and set(v) == {"schema", "enabled", "state_directory", "roles",
                                           "disk_floor_bytes", "bounded_new_bytes"})
        need(v["schema"] == "cec-host-v1" and type(v["enabled"]) is bool)
        self.state = directory(v["state_directory"])
        need(self.path.parent == self.state, "HOST_MANIFEST_LOCATION")
        need(type(v["roles"]) is dict and set(v["roles"]) <= {"validator", "mailbox"} and v["roles"])
        for key in ("disk_floor_bytes", "bounded_new_bytes"):
            need(type(v[key]) is int and 0 < v[key] <= 1024**4)
        need(v["disk_floor_bytes"] >= 1024**3, "HOST_VALIDATOR_DISK_FLOOR")
        for role, row in v["roles"].items():
            wanted = {"budget", "run", "operator_index", "manifest_sha256"} if role == "validator" else {
                "budget", "root", "executable", "control", "clock_file"}
            need(type(row) is dict and set(row) == wanted, "HOST_ROLE_SCHEMA")
            budget(row["budget"])
            # Absent roles are syntax-checked only. Their keys are not required.
            path_value(row["run"] if role == "validator" else row["root"])
            disjoint([self.state, path_value(row["run"] if role == "validator" else row["root"])])
            if role == "mailbox":
                path_value(row["control"])
                if row["clock_file"] is not None:
                    path_value(row["clock_file"])
        if len(v["roles"]) == 2:
            a, b = (v["roles"][r]["budget"]["cpus"] for r in ("validator", "mailbox"))
            need(set(a).isdisjoint(b), "HOST_CPU_OVERLAP")
            disjoint([self.state, path_value(v["roles"]["validator"]["run"]),
                      path_value(v["roles"]["mailbox"]["root"])])
        if node_trace is not None:
            self.node_trace = checked_s23_node_trace(v, self.runtime_selection, node_trace)
        if retained_runtime is not None:
            self.retained_runtime = checked_s23_retained_runtime(v, self.runtime_selection, retained_runtime)

    def validator_adapter(self, row, *, selection=None):
        if selection is None:
            return Validator(row["run"], row["operator_index"], row["manifest_sha256"])
        return Validator(row["run"], row["operator_index"], row["manifest_sha256"],
                         runtime_selection=Path(selection["path"]),
                         runtime_selection_sha256=selection["sha256"])

    def preflight(self, mode, *, already_running=frozenset()):
        selected = roles(mode)
        need(selected <= self.value["roles"].keys(), "HOST_ROLE_MISSING")
        need(all(set(self.value["roles"][r]["budget"]["cpus"]) <= os.sched_getaffinity(0)
                 for r in selected), "HOST_CPU_UNAVAILABLE")
        mem = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        total = sum(self.value["roles"][r]["budget"]["memory_bytes"] for r in selected)
        need(total + 16 * 1024**3 <= int(mem["MemAvailable"].split()[0]) * 1024,
             "HOST_MEMORY_HEADROOM")
        seen = set()
        mounts = {}
        identities = set()
        for role in sorted(selected):
            row = self.value["roles"][role]
            if role == "validator":
                adapter = self.validator_adapter(row, selection=self.runtime_selection)
                if role not in already_running:
                    adapter.prepare_directories()
                mounts[role] = adapter.mounts()
                # Run checks profile and signing history without opening a signer/listener.
                adapter.run.require_reference_signing()
                if role not in already_running:
                    adapter.run.native_preflight(adapter.operator)
                    for port in adapter.ports():
                        check_loopback_port_available(port)
                role_ids = set(adapter.private_identity_fingerprints().values())
            else:
                root = directory(row["root"])
                exe = executable(row["executable"])
                control = path_value(row["control"])
                need(control.parent == root and control.name != "m.sock" and len(str(control).encode()) <= 100,
                     "HOST_MAILBOX_CONTROL")
                readonly = [str(exe)]
                if row["clock_file"] is not None:
                    clock = canonical(row["clock_file"])
                    need(len(private_file(clock, 8)) == 8 and not clock.is_relative_to(root))
                    readonly.append(str(clock))
                mounts[role] = {"readonly_files": readonly, "writable_directories": [str(root)],
                                "network": "isolated", "inherited_fds": []}
                seed = private_file(root / "seed", 32)
                need(len(seed) == 32, "HOST_MAILBOX_IDENTITY")
                role_ids = {hashlib.sha256(seed).hexdigest()}
                del seed
            need(identities.isdisjoint(role_ids), "HOST_DUPLICATE_ROLE_IDENTITY")
            identities.update(role_ids)
            for path in mounts[role]["writable_directories"]:
                if role not in already_running and role != "validator":
                    inspect_private_tree(path, seen)
                st = os.statvfs(path)
                need(st.f_bavail * st.f_frsize >= self.value["disk_floor_bytes"] + self.value["bounded_new_bytes"],
                     "HOST_DISK_HEADROOM")
        return mounts


def check_loopback_port_available(port):
    with socket.socket() as probe:
        # Match ordinary listener restart semantics. TIME_WAIT belongs to closed
        # connections; an active listener still conflicts without SO_REUSEPORT.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))


def checked_s23_node_trace(manifest, selection, value):
    """One explicitly selected S23 API node, with fresh private output only."""
    row = manifest["roles"].get("validator", {})
    need(set(manifest["roles"]) == {"validator"} and selection is not None
         and row.get("run") == str(S23_NODE_TRACE_RUN)
         and type(row.get("operator_index")) is int and row["operator_index"] == 0,
         "HOST_NODE_TRACE_SCOPE")
    need(type(value) is dict and set(value) == {"directory", "strace"}
         and type(value["strace"]) is dict and set(value["strace"]) == {"path", "sha256"}
         and value["strace"]["path"] == str(S23_NODE_TRACER)
         and isinstance(value["strace"]["sha256"], str)
         and re.fullmatch(r"[0-9a-f]{64}", value["strace"]["sha256"]), "HOST_NODE_TRACE_SCHEMA")
    output = directory(value["directory"])
    need(output.name == "node-network-trace" and output.parent.name == "captures"
         and output.parent.parent.parent == S23_NODE_TRACE_RUN.parent
         and (re.fullmatch(r"scenario-completion-(submit|tail)-[0-9]{2,}", output.parent.parent.name)
              or output.parent.parent.name in ("scenario-gated-completion-19",
                  "scenario-gated-receive-accounting-20", "scenario-gated-cold-21")
              or (re.fullmatch(r"scenario-gated-(completion|receive-accounting|cold)-recovery-[0-9]{4,}",
                               output.parent.parent.name)
                  and int(output.parent.parent.name.rsplit('-', 1)[1]) > 0
                  and output.parent.parent.name.rsplit('-', 1)[1]
                      == f"{int(output.parent.parent.name.rsplit('-', 1)[1]):04}"))
         and next(output.iterdir(), None) is None, "HOST_NODE_TRACE_FRESH_DIRECTORY")
    tracer = canonical(S23_NODE_TRACER)
    metadata = tracer.stat()
    need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
         and metadata.st_mode & 0o111 and not metadata.st_mode & 0o022
         and digest(tracer) == value["strace"]["sha256"], "HOST_NODE_TRACER_PIN")
    return {"directory": str(output), "strace": {"path": str(tracer), "sha256": value["strace"]["sha256"]}}


def node_trace_command(value, application_argv):
    """Trace as the node's parent; do not attach or change application argv."""
    tracer = canonical(value["strace"]["path"])
    need(tracer == S23_NODE_TRACER and digest(tracer) == value["strace"]["sha256"], "HOST_NODE_TRACER_PIN")
    output = directory(value["directory"]) / "node-network.trace"
    need(not output.exists() and not output.is_symlink(), "HOST_NODE_TRACE_ALREADY_EXISTS")
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.close(descriptor)
    # Socket addresses are retained privately. Datagram arguments stay raw, so
    # observing sendto/sendmsg does not claim those destinations were classified.
    return [str(tracer), "-qq", "-f", "-o", str(output),
            "-e", "trace=socket,socketpair,bind,listen,clone,clone3,connect,accept,accept4,getsockname,getpeername,shutdown,sendto,sendmsg,execve",
            "-e", "raw=sendto,sendmsg,execve", *application_argv]


@contextlib.contextmanager
def sandbox(mounts, argv, cpus, environment=None, *, peer_process=None):
    """Pin source descriptors and close them in Bubblewrap before child exec."""
    need(mounts["inherited_fds"] == [] and mounts["network"] in ("isolated", "existing_loopback", "unix_only"))
    command = ["/usr/bin/bwrap", "--die-with-parent",
               "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--new-session", "--cap-drop", "ALL",
               "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/nonexistent",
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    if mounts["network"] in ("isolated", "unix_only"):
        command += ["--unshare-net"]
    for key, value in (environment or {}).items():
        need(key in ("GOMAXPROCS", "RAYON_NUM_THREADS") and type(value) is int and 1 <= value <= 256,
             "HOST_ROLE_ENVIRONMENT")
        command += ["--setenv", key, str(value)]
    if Path("/etc/ld.so.cache").is_file():
        command += ["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"]
    fds = []
    try:
        # The user hierarchy may not delegate cpuset. Lock inherited affinity
        # with an inherited seccomp filter instead of claiming AllowedCPUs works.
        filter_file = tempfile.TemporaryFile()
        fds.append(filter_file.fileno())
        library = ctypes.CDLL("libseccomp.so.2", use_errno=True)
        library.seccomp_init.argtypes = [ctypes.c_uint32]
        library.seccomp_init.restype = ctypes.c_void_p
        library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
        library.seccomp_syscall_resolve_name.restype = ctypes.c_int
        library.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
        library.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
        library.seccomp_release.argtypes = [ctypes.c_void_p]
        context = library.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
        need(context, "HOST_SECCOMP_INIT")
        try:
            syscall = library.seccomp_syscall_resolve_name(b"sched_setaffinity")
            need(syscall >= 0 and library.seccomp_rule_add(context, 0x00050000 | errno.EPERM, syscall, 0) == 0,
                 "HOST_SECCOMP_AFFINITY")
            if mounts["network"] == "unix_only":
                # The wallet and every inherited helper may create only Unix
                # sockets. Tor itself uses its separate isolated topology.
                class Argument(ctypes.Structure):
                    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                                ("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]
                library.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                    ctypes.c_int, ctypes.c_uint, ctypes.POINTER(Argument)]
                comparison = Argument(0, 1, socket.AF_UNIX, 0)  # SCMP_CMP_NE
                for operation in (b"socket", b"socketpair"):
                    syscall = library.seccomp_syscall_resolve_name(operation)
                    need(syscall >= 0 and library.seccomp_rule_add_array(context,
                         0x00050000 | errno.EAFNOSUPPORT, syscall, 1,
                         ctypes.byref(comparison)) == 0, "HOST_SECCOMP_UNIX_ONLY")
            need(library.seccomp_export_bpf(context, filter_file.fileno()) == 0, "HOST_SECCOMP_EXPORT")
        finally:
            library.seccomp_release(context)
        filter_file.seek(0)
        command += ["--seccomp", str(filter_file.fileno())]
        if peer_process is None:
            command += ["--unshare-user", "--unshare-pid"]
        else:
            # Native guard authentication requires its node to have a visible
            # peer PID. Join only that authenticated same-role process's user
            # and PID namespaces; mounts remain separately positive-listed.
            from cec_host_validator import process_alive
            need(process_alive(peer_process) and peer_process["pid"] in
                 set(map(int, (own_cgroup() / "cgroup.procs").read_text().split())), "HOST_NAMESPACE_PEER")
            namespaces = {}
            for namespace in ("user", "pid"):
                fd = os.open(Path("/proc") / str(peer_process["pid"]) / "ns" / namespace, os.O_RDONLY | os.O_CLOEXEC)
                fds.append(fd)
                need(os.fstat(fd).st_ino != os.stat("/proc/self/ns/" + namespace).st_ino, "HOST_NAMESPACE_HOST_REFUSED")
                namespaces[namespace] = fd
            # Bubblewrap may nest the final user namespace. The PID namespace
            # must be entered through its owning user namespace, then switch to
            # the node's final user namespace for identical credential mapping.
            owner = fcntl.ioctl(namespaces["pid"], 0xB701)  # NS_GET_USERNS
            fds.append(owner)
            need(os.fstat(owner).st_ino != os.stat("/proc/self/ns/user").st_ino, "HOST_NAMESPACE_HOST_REFUSED")
            command += ["--userns", str(owner), "--pidns", str(namespaces["pid"])]
            if os.fstat(owner).st_ino != os.fstat(namespaces["user"]).st_ino:
                command += ["--userns2", str(namespaces["user"])]
            need(process_alive(peer_process), "HOST_NAMESPACE_PEER_CHANGED")
        for entries, option in ((mounts["readonly_files"], "--ro-bind-fd"),
                                (mounts["writable_directories"], "--bind-fd")):
            for entry in entries:
                path = canonical(entry)
                fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                fds.append(fd)
                command += ["--perms", "0700", "--dir", str(path.parent), option, str(fd), str(path)]
        # The probe runs under the same restrictions immediately before exec.
        # Both broadening and a no-op affinity change must be denied.
        probe = ("import os,sys; expected=set(map(int,sys.argv[1].split(','))); "
                 "assert os.sched_getaffinity(0)==expected;\n"
                 "try: os.sched_setaffinity(0,expected)\n"
                 "except PermissionError: pass\n"
                 "else: raise SystemExit(71)\n"
                 "for value in os.listdir('/proc/self/fd'):\n"
                 " fd=int(value)\n"
                 " if fd>=3:\n"
                 "  try: os.close(fd)\n"
                 "  except OSError as error: assert error.errno==9\n"
                 "os.execv(sys.argv[2],sys.argv[2:])")
        command += ["--chdir", mounts["writable_directories"][0], "--", "/usr/bin/python3", "-c", probe,
                    ",".join(map(str, cpus)), *map(str, argv)]
        if os.sched_getaffinity(0) != set(cpus):
            command = ["/usr/bin/taskset", "--cpu-list", ",".join(map(str, cpus)), *command]
        yield command, tuple(fds)
    finally:
        for fd in fds[1:]:
            os.close(fd)
        if fds:
            filter_file.close()


def systemctl(*args):
    result = subprocess.run(["/usr/bin/systemctl", "--user", *args], capture_output=True,
                            close_fds=True, timeout=45, env=systemd_environment())
    need(result.returncode == 0, "HOST_RESOURCE_CONTROL")
    return result.stdout


def systemd_environment():
    runtime = Path("/run/user") / str(os.geteuid())
    need(runtime.is_dir() and runtime.stat().st_uid == os.geteuid(), "HOST_USER_MANAGER")
    return {"PATH": "/usr/bin", "XDG_RUNTIME_DIR": str(runtime),
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(runtime / "bus")}


def properties(unit):
    need(re.fullmatch(r"cec-host-[a-f0-9]{32}-(validator|mailbox)\.service", unit), "HOST_UNIT")
    result = subprocess.run(["/usr/bin/systemctl", "--user", "show", unit,
                             "--property=LoadState,ActiveState,SubState,ControlGroup,MainPID,Result,SystemCallFilter"],
                            capture_output=True, close_fds=True, timeout=20, env=systemd_environment())
    value = dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
    need(result.returncode == 0 or value.get("LoadState") == "not-found", "HOST_RESOURCE_QUERY")
    return value


def cgroup_readback(unit, selected):
    value = properties(unit)
    need(value["ActiveState"] == "active" and value["ControlGroup"].startswith("/"), "HOST_ROLE_INACTIVE")
    group = Path("/sys/fs/cgroup") / value["ControlGroup"].lstrip("/")
    need(group.resolve().is_relative_to(Path("/sys/fs/cgroup")))
    need(int((group / "memory.max").read_text()) == selected["memory_bytes"], "HOST_MEMORY_CONTROL")
    need(int((group / "pids.max").read_text()) == selected["tasks"], "HOST_TASK_CONTROL")
    pids = list(map(int, (group / "cgroup.procs").read_text().split()))
    need(pids and "sched_setaffinity" in value.get("SystemCallFilter", ""), "HOST_CPU_FILTER")
    for pid in pids:
        try:
            for task in (Path("/proc") / str(pid) / "task").iterdir():
                try:
                    need(os.sched_getaffinity(int(task.name)) <= set(selected["cpus"]), "HOST_CPU_CONTROL")
                except ProcessLookupError:
                    pass  # This specific short-lived thread has exited.
        except FileNotFoundError:
            pass  # This specific observed child exited; active native IDs are checked separately.
    return {"effective_cpu_count": len(selected["cpus"]), "memory_max_bytes": selected["memory_bytes"],
            "tasks_max": selected["tasks"], "cpu_control": "AFFINITY_AND_INHERITED_SECCOMP", "verified": True}


def checked_s23_retained_runtime(manifest, selection, value):
    """Exact historical/renewed opt-ins; immutable host/run manifests stay intact."""
    need(type(value) is dict and set(value) == {"path", "sha256"}
         and type(value["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]),
         "HOST_RETAINED_RUNTIME")
    root = S23_NODE_TRACE_RUN.parent
    bindings = {
        str(root / "control/runtime-rescue-completion-09.json"):
            (root / "control/native-runtime-rescue-completion-09.json", "runtime-selection-review-09.json"),
        str(root / "control/runtime-rescue-renewed-01.json"):
            (root / "control/native-runtime-rescue-renewed-01.json", "runtime-selection-review-renewed-01.json"),
        str(root / "control/runtime-rescue-renewed-02.json"):
            (root / "control/native-runtime-rescue-renewed-02.json", "runtime-selection-review-renewed-02.json"),
        str(root / "control/runtime-rescue-renewed-03.json"):
            (root / "control/native-runtime-rescue-renewed-03.json", "runtime-selection-review-renewed-03.json"),
        str(root / "control/runtime-rescue-renewed-04.json"):
            (root / "control/native-runtime-rescue-renewed-04.json", "runtime-selection-review-renewed-04.json"),
        str(root / "control/runtime-rescue-renewed-05.json"):
            (root / "control/native-runtime-rescue-renewed-05.json", "runtime-selection-review-renewed-05.json"),
        str(root / "control/runtime-gated-completion-01.json"):
            (root / "control/native-runtime-gated-completion-01.json", "runtime-selection-review-gated-completion-01.json"),
        str(root / "control/runtime-gated-storage-recovery-01.json"):
            (root / "control/native-runtime-gated-storage-recovery-01.json", "runtime-selection-review-gated-storage-recovery-01.json"),
        str(root / "control/runtime-gated-storage-recovery-03.json"):
            (root / "control/native-runtime-gated-storage-recovery-03.json", "runtime-selection-review-gated-storage-recovery-03.json"),
        str(root / "control/runtime-gated-storage-recovery-04.json"):
            (root / "control/native-runtime-gated-storage-recovery-04.json", "runtime-selection-review-gated-storage-recovery-04.json"),
        str(root / "control/runtime-gated-storage-recovery-05.json"):
            (root / "control/native-runtime-gated-storage-recovery-05.json", "runtime-selection-review-gated-storage-recovery-05.json"),
        str(root / "control/runtime-gated-storage-recovery-06.json"):
            (root / "control/native-runtime-gated-storage-recovery-06.json", "runtime-selection-review-gated-storage-recovery-06.json"),
        str(root / "control/runtime-gated-storage-recovery-07.json"):
            (root / "control/native-runtime-gated-storage-recovery-07.json", "runtime-selection-review-gated-storage-recovery-07.json"),
        str(root / "control/runtime-gated-storage-recovery-08.json"):
            (root / "control/native-runtime-gated-storage-recovery-08.json", "runtime-selection-review-gated-storage-recovery-08.json"),
        str(root / "control/runtime-gated-storage-recovery-09.json"):
            (root / "control/native-runtime-gated-storage-recovery-09.json", "runtime-selection-review-gated-storage-recovery-09.json"),
        str(root / "control/runtime-gated-storage-recovery-10.json"):
            (root / "control/native-runtime-gated-storage-recovery-10.json", "runtime-selection-review-gated-storage-recovery-10.json"),
    }
    need(value["path"] in bindings, "HOST_RETAINED_RUNTIME_SCOPE")
    config_path = Path(value["path"])
    selected_path, reviewed_selection = bindings[value["path"]]
    need(set(manifest["roles"]) == {"validator"}
         and selection is not None and selection["path"] == str(selected_path),
         "HOST_RETAINED_RUNTIME_SCOPE")
    row = manifest["roles"]["validator"]
    need(row["run"] == str(S23_NODE_TRACE_RUN) and type(row["operator_index"]) is int
         and 0 <= row["operator_index"] < 4, "HOST_RETAINED_RUNTIME_SCOPE")
    raw = private_file(config_path, 32768)
    need(hashlib.sha256(raw).hexdigest() == value["sha256"], "HOST_RETAINED_RUNTIME_PIN")
    config = json.loads(raw)
    selected = json.loads(private_file(selected_path, 32768))
    need(type(config) is dict and config.get("schema") == "cec-pndr-s23-rescue-runtime-v1"
         and config.get("root") == str(root) and config.get("run") == str(S23_NODE_TRACE_RUN)
         and config.get("private_api_root") == str(root / "a")
         and config.get("runtime_selection") == str(selected_path)
         and config.get("runtime_selection_sha256") == selection["sha256"]
         and type(selected) is dict and selected.get("schema") == "cec-pndr-s23-executable-selection-v1"
         and selected.get("run") == row["run"]
         and selected.get("original_manifest_sha256") == row["manifest_sha256"]
         and selected.get("reviewed_selection_file") == reviewed_selection,
         "HOST_RETAINED_RUNTIME_BINDING")
    # Existing Validator/Run preflight still verifies artifacts, source, review,
    # owner authority and original signing guards before this scope can start.
    return dict(value)


def start_scope(manifest, role, unit):
    need(re.fullmatch(r"cec-host-[a-f0-9]{32}-(validator|mailbox)\.service", unit), "HOST_UNIT")
    row = manifest.value["roles"][role]
    b = row["budget"]
    log = manifest.state / (unit + ".log")
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    props = {"MemoryMax": str(b["memory_bytes"]), "TasksMax": str(b["tasks"]),
             "AllowedCPUs": ",".join(map(str, b["cpus"])), "CPUAffinity": " ".join(map(str, b["cpus"])),
             "LimitNOFILE": str(b["file_descriptors"]), "LimitCORE": "0", "UMask": "0077",
             "KillMode": "mixed", "TimeoutStopSec": "45s",
             "RuntimeMaxSec": "25200s" if manifest.retained_runtime is not None else "3600s",
             "SystemCallFilter": "~sched_setaffinity", "SystemCallErrorNumber": "EPERM",
             "StandardOutput": "append:" + str(log), "StandardError": "append:" + str(log)}
    command = ["/usr/bin/systemd-run", "--user", "--quiet", "--unit=" + unit, "--service-type=exec"]
    for key, value in props.items():
        command += ["--property=" + key + "=" + value]
    command += ["/usr/bin/python3", "-B", str(Path(__file__).resolve()), "_serve", str(manifest.path), role, "--unit", unit]
    if role == "validator" and manifest.runtime_selection is not None:
        command += ["--runtime-selection", manifest.runtime_selection["path"],
                    "--runtime-selection-sha256", manifest.runtime_selection["sha256"]]
    if role == "validator" and manifest.node_trace is not None:
        command += ["--node-trace-directory", manifest.node_trace["directory"],
                    "--node-trace-strace-sha256", manifest.node_trace["strace"]["sha256"]]
    if manifest.retained_runtime is not None:
        command += ["--retained-runtime-config", manifest.retained_runtime["path"],
                    "--retained-runtime-sha256", manifest.retained_runtime["sha256"]]
    result = subprocess.run(command, capture_output=True, close_fds=True, timeout=30, env=systemd_environment())
    need(result.returncode == 0, "HOST_START_SCOPE")


def mailbox_control(path, disable=False):
    p = canonical(path)
    m = p.stat()
    need(stat.S_ISSOCK(m.st_mode) and m.st_uid == os.geteuid() and stat.S_IMODE(m.st_mode) == 0o600)
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(p))
        import struct
        _, uid, _ = struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        need(uid == os.geteuid())
        stream.sendall(b"DISABLE\n" if disable else b"STATUS1\n")
        stream.shutdown(socket.SHUT_WR)
        raw = bytearray()
        while True:
            part = stream.recv(2049 - len(raw))
            if not part:
                break
            raw.extend(part)
            need(len(raw) <= 2048)
    return decode_mailbox_status(raw)


def decode_mailbox_status(raw):
    need(len(raw) == 72 and raw[:8] == b"CECMBOX1" and all(v in (0, 1) for v in raw[8:11])
         and raw[11:16] == bytes(5) and (raw[9] == 0 or raw[8] == 1), "HOST_MAILBOX_STATUS")
    counters = [int.from_bytes(raw[16 + 8*i:24 + 8*i], "big") for i in range(6)]
    need(counters[0] <= 2 and counters[1] <= 2, "HOST_MAILBOX_STATUS")
    return {"state": "DRAINING" if raw[9] else "RUNNING", "funded": bool(raw[8]),
            "retained_obligations": bool(raw[10]), "disable_complete": False,
            "admission_free_bytes": int.from_bytes(raw[64:72], "big"),
            **dict(zip(("active_workers", "worker_peak", "body_live_bytes", "body_peak_bytes",
                        "refused_slots", "completed_workers"), counters))}


def own_cgroup():
    rows = Path("/proc/self/cgroup").read_text().splitlines()
    need(len(rows) == 1 and rows[0].startswith("0::/"), "HOST_CGROUP_VERSION")
    group = Path("/sys/fs/cgroup") / rows[0][3:].lstrip("/")
    need(group.resolve().is_relative_to(Path("/sys/fs/cgroup")))
    return group


def scope_children_gone():
    return set(map(int, (own_cgroup() / "cgroup.procs").read_text().split())) <= {os.getpid()}


def recorded_scope_empty(value):
    group = path_value(value)
    need(group.is_relative_to(Path("/sys/fs/cgroup")) and group != Path("/sys/fs/cgroup"))
    if not group.exists():
        return True
    events = dict(line.split() for line in (group / "cgroup.events").read_text().splitlines())
    return events["populated"] == "0"


def child_records(adapter):
    from cec_host_validator import process_identity
    expected = {adapter.run.binary(r) for r in ("node", "engine_guard")}
    records = []
    for pid in map(int, (own_cgroup() / "cgroup.procs").read_text().split()):
        try:
            exe = str((Path("/proc") / str(pid) / "exe").resolve(strict=True))
        except FileNotFoundError:
            continue
        if exe in expected:
            records.append(process_identity(pid, exe))
    need({r["executable"] for r in records} == expected, "HOST_NATIVE_CHILD_CENSUS")
    return records


def exact_child(executable):
    from cec_host_validator import process_identity
    expected = canonical(executable)
    found = []
    for pid in map(int, (own_cgroup() / "cgroup.procs").read_text().split()):
        try:
            if (Path("/proc") / str(pid) / "exe").resolve(strict=True) == expected:
                found.append(process_identity(pid, expected))
        except FileNotFoundError:
            continue
    need(len(found) == 1, "HOST_CHILD_CENSUS")
    return found[0]


def terminate_application(record):
    from cec_host_validator import process_alive
    if not process_alive(record):
        return
    try:
        fd = os.pidfd_open(record["pid"])
    except ProcessLookupError:
        return
    try:
        need(process_alive(record), "HOST_CHILD_IDENTITY_CHANGED")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    finally:
        os.close(fd)


def retire_children(children, records):
    failed = False
    for index, child in reversed(list(enumerate(children))):
        if child.poll() is not None:
            continue
        try:
            if index < len(records):
                terminate_application(records[index])
            else:
                child.terminate()
                failed = True
        except (OSError, Refused, ValidatorRefused):
            failed = True
        try:
            child.wait(timeout=15)
        except subprocess.TimeoutExpired:
            failed = True
            try:
                child.kill()
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass  # Empty-scope verification and systemd remain mandatory.
    return failed


@contextlib.contextmanager
def validator_operation_lock(run, seconds=45):
    """Wait finitely for the existing run lock during concurrent peer startup."""
    deadline = time.monotonic() + seconds
    while True:
        selected = run.lock()
        try:
            selected.__enter__()
            break
        except BlockingIOError:
            need(time.monotonic() < deadline, "HOST_VALIDATOR_LOCK_DEADLINE")
            time.sleep(.05)
    try:
        yield
    finally:
        selected.__exit__(*sys.exc_info())


def role_worker(manifest, role, unit):
    """One small trusted supervisor per resource group; no alternate protocol."""
    need(role in manifest.value["roles"] and manifest.value["enabled"], "HOST_DISABLED")
    mode = role + "-only"
    mounts = manifest.preflight(mode)[role]
    row = manifest.value["roles"][role]
    stopped = False
    children = []
    records = []
    adapter = None
    receipt = manifest.state / (role + ".runtime.json")
    selected_record = ({"runtime_selection": manifest.runtime_selection}
                       if role == "validator" and manifest.runtime_selection is not None else {})
    if role == "validator" and manifest.node_trace is not None:
        selected_record["node_trace"] = manifest.node_trace
    def stop(_signal, _frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    scope = str(own_cgroup())
    write_json(receipt, {"state": "STARTING", "manifest": manifest.pin, "unit": unit, "scope": scope,
                         **selected_record})

    def spawn(argv, *, trace_node=False):
        need(not stopped, "HOST_START_CANCELLED")
        application_argv = list(argv)
        command_argv, selected_mounts = application_argv, mounts
        if trace_node and manifest.node_trace is not None:
            command_argv = node_trace_command(manifest.node_trace, application_argv)
            selected_mounts = dict(mounts, writable_directories=[
                *mounts["writable_directories"], manifest.node_trace["directory"]])
        environment = {} if adapter is None else {
            "GOMAXPROCS": adapter.run.manifest["resources"]["engine_workers"],
            "RAYON_NUM_THREADS": adapter.run.manifest["resources"]["node_proof_threads"]}
        peer = records[0] if role == "validator" and records else None
        with sandbox(selected_mounts, command_argv, row["budget"]["cpus"], environment,
                     peer_process=peer) as (command, descriptors):
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, close_fds=True,
                                     pass_fds=descriptors, env={"PATH": "/usr/bin"})
        children.append(child)
        deadline = time.monotonic() + 10
        while True:
            need(child.poll() is None, "HOST_EXEC_FAILED")
            try:
                records.append(exact_child(application_argv[0]))
                break
            except Refused:
                need(time.monotonic() < deadline, "HOST_EXEC_CENSUS_DEADLINE")
                time.sleep(.05)
        return child

    failed = True
    try:
        # Controls must already be effective on this real process before any signer.
        cg = own_cgroup()
        need(int((cg / "memory.max").read_text()) == row["budget"]["memory_bytes"]
             and int((cg / "pids.max").read_text()) == row["budget"]["tasks"]
             and os.sched_getaffinity(0) == set(row["budget"]["cpus"]), "HOST_WORKER_BUDGET")
        if role == "validator":
            adapter = manifest.validator_adapter(row, selection=manifest.runtime_selection)
            env = {"GOMAXPROCS": adapter.run.manifest["resources"]["engine_workers"],
                   "RAYON_NUM_THREADS": adapter.run.manifest["resources"]["node_proof_threads"]}
            with sandbox(mounts, adapter.preflight_arguments(), row["budget"]["cpus"], env) as (command, descriptors):
                check = subprocess.run(command, pass_fds=descriptors, close_fds=True, stdin=subprocess.DEVNULL, timeout=60)
            need(check.returncode == 0, "HOST_NATIVE_PREFLIGHT_FAILED")
            with validator_operation_lock(adapter.run):
                need(not stopped, "HOST_START_CANCELLED")
                # Existing durable guard chooses first start versus retained reopen.
                previous = json.loads(private_file(manifest.state / "host-state.json"))
                if previous["retained_starts"]:
                    adapter.before_rejoin(scope_empty=scope_children_gone)
                else:
                    adapter.before_start(scope_empty=scope_children_gone)
                node = spawn(adapter.launch_arguments("node"), trace_node=True)
            deadline = time.monotonic() + 75
            host, port = adapter.config["abci_address"].rsplit(":", 1)
            while time.monotonic() < deadline:
                need(node.poll() is None and not stopped, "HOST_NODE_START")
                try:
                    with socket.create_connection((host, int(port)), timeout=.2):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise Refused("HOST_ABCI_DEADLINE")
            spawn(adapter.launch_arguments("engine"))
            deadline = time.monotonic() + 15
            while True:
                need(all(c.poll() is None for c in children) and not stopped, "HOST_NATIVE_START")
                try:
                    observed_records = child_records(adapter)
                    need({r["pid"] for r in observed_records} == {r["pid"] for r in records}, "HOST_NATIVE_CHILD_CENSUS")
                    for namespace in ("user", "pid"):
                        need(len({os.stat(Path("/proc") / str(r["pid"]) / "ns" / namespace).st_ino
                                  for r in records}) == 1, "HOST_NATIVE_NAMESPACE_MISMATCH")
                    break
                except Refused:
                    need(time.monotonic() < deadline, "HOST_NATIVE_CENSUS_DEADLINE")
                    time.sleep(.1)
        else:
            argv = [row["executable"]["path"], "serve", "--root", row["root"], "--control", row["control"],
                    "--admission-free-bytes", str(manifest.value["disk_floor_bytes"] + manifest.value["bounded_new_bytes"])]
            if row["clock_file"] is not None:
                argv += ["--clock-file", row["clock_file"]]
            child = spawn(argv)
            deadline = time.monotonic() + 30
            while True:
                need(child.poll() is None and not stopped, "HOST_MAILBOX_START")
                try:
                    mailbox_control(row["control"])
                    break
                except (OSError, Refused):
                    need(time.monotonic() < deadline, "HOST_MAILBOX_DEADLINE")
                    time.sleep(.1)
        write_json(receipt, {"state": "RUNNING", "manifest": manifest.pin, "unit": unit,
                             "scope": scope, "process_records": records, **selected_record})
        while not stopped:
            need(all(child.poll() is None for child in children), "HOST_ROLE_CHILD_EXIT")
            if role == "validator" and manifest.node_trace is not None:
                trace = Path(manifest.node_trace["directory"]) / "node-network.trace"
                need(trace.stat().st_size <= S23_NODE_TRACE_MAX_BYTES, "HOST_NODE_TRACE_BYTE_LIMIT")
            time.sleep(.1)
        failed = False
    finally:
        # Engine/guard first, then node. The service's KillMode=mixed is fallback.
        failed = retire_children(children, records) or failed
        deadline = time.monotonic() + 5
        while not scope_children_gone() and time.monotonic() < deadline:
            time.sleep(.05)
        failed = failed or not scope_children_gone()
        if adapter is not None and records and scope_children_gone():
            try:
                with validator_operation_lock(adapter.run):
                    adapter.after_stopped(records, scope_empty=scope_children_gone)
            except (OSError, Refused, ValidatorRefused, ValueError):
                failed = True
        if role == "validator" and manifest.node_trace is not None:
            selected_record["node_trace_wrapper_exit"] = children[0].poll() if children else None
            try:
                trace = Path(manifest.node_trace["directory"]) / "node-network.trace"
                metadata = trace.lstat()
                failed = failed or not (stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                    and stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_nlink == 1
                    and 0 < metadata.st_size <= S23_NODE_TRACE_MAX_BYTES)
            except OSError:
                failed = True
        write_json(receipt, {"state": "REFUSED" if failed else "STOPPED", "manifest": manifest.pin, "unit": unit,
                             "scope": scope, "scope_children_gone": scope_children_gone(), "process_records": records,
                             **selected_record})


class Host:
    def __init__(self, manifest, *, retained_limit=1):
        need(type(retained_limit) is int and retained_limit >= 1, "HOST_RETAINED_LIMIT")
        self.retained_limit = retained_limit
        self.manifest = manifest
        self.path = manifest.state / "host-state.json"
        if self.path.exists():
            self.state = json.loads(private_file(self.path))
            need(self.state["manifest"] == manifest.pin, "HOST_STATE_PIN")
        else:
            self.state = {"schema": "cec-host-state-v1", "manifest": manifest.pin,
                          "desired_mode": None, "roles": {}, "retained_starts": 0}

    def save(self):
        write_json(self.path, self.state)

    def acknowledge_stopped_validator_failure(self):
        """Explicit trusted-controller repair after diagnosis; never erase failure.

        This only acknowledges physically stopped work with the original durable
        guard verified. It neither starts a process nor renews any run allowance.
        """
        from cec_host_validator import process_alive
        previous = self.state["roles"]["validator"]
        path = self.manifest.state / "validator.runtime.json"
        raw = private_file(path)
        record = json.loads(raw)
        need(record["state"] == "REFUSED" and record["unit"] == previous["unit"]
             and record["manifest"] == self.manifest.pin and record.get("scope_children_gone") is True
             and recorded_scope_empty(record["scope"])
             and len(record["process_records"]) >= 2
             and all(not process_alive(row) for row in record["process_records"]), "HOST_FAILURE_NOT_STOPPED")
        need(properties(previous["unit"]).get("ActiveState") not in ("active", "activating", "deactivating"),
             "HOST_FAILURE_NOT_STOPPED")
        row = self.manifest.value["roles"]["validator"]
        adapter = self.manifest.validator_adapter(row, selection=previous.get("runtime_selection"))
        with adapter.run.lock():
            guard = adapter.lab.read_json(adapter.run.guard_path(adapter.operator))
            need(guard.get("engine_may_have_signed") is False and guard.get("event") == "observed_owned_host_stop",
                 "HOST_FAILURE_GUARD_UNCONFIRMED")
            adapter.run.native_preflight(adapter.operator)
        retained = self.manifest.state / (previous["unit"] + ".failed-runtime.json")
        fd = os.open(retained, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        self.state["acknowledged_failure"] = {"unit": previous["unit"], "receipt_sha256": hashlib.sha256(raw).hexdigest()}
        self.save()

    def observed_stopped(self, record, role):
        if record.get("state") == "STOPPED":
            return True
        acknowledgment = self.state.get("acknowledged_failure", {})
        return (role == "validator" and record.get("state") == "REFUSED"
                and acknowledgment.get("unit") == record.get("unit")
                and acknowledgment.get("receipt_sha256") == digest(self.manifest.state / "validator.runtime.json"))

    def role_status(self, role):
        previous = self.state["roles"].get(role)
        if previous is None:
            return {"state": "STOPPED"}
        props = properties(previous["unit"])
        runtime = self.manifest.state / (role + ".runtime.json")
        if props.get("LoadState") == "not-found":
            need(runtime.exists(), "HOST_STOP_UNOBSERVED")
            record = json.loads(private_file(runtime))
            need(record.get("manifest") == self.manifest.pin and record.get("unit") == previous["unit"]
                 and self.observed_stopped(record, role) and record.get("scope_children_gone") is True
                 and recorded_scope_empty(record["scope"]), "HOST_STOP_UNOBSERVED")
            return {"state": "STOPPED"}
        if props["ActiveState"] not in ("active", "activating"):
            if props.get("Result") != "success" and self.state.get("acknowledged_failure", {}).get("unit") != previous["unit"]:
                return {"state": "REFUSED"}
            need(runtime.exists(), "HOST_STOP_UNOBSERVED")
            record = json.loads(private_file(runtime))
            need(record.get("manifest") == self.manifest.pin and record.get("unit") == previous["unit"]
                 and self.observed_stopped(record, role) and record.get("scope_children_gone") is True
                 and recorded_scope_empty(record["scope"]), "HOST_STOP_UNOBSERVED")
            return {"state": "STOPPED"}
        if not runtime.exists():
            return {"state": "STARTING"}
        observed = json.loads(private_file(runtime))
        need(observed["manifest"] == self.manifest.pin, "HOST_RUNTIME_PIN")
        if observed.get("unit") != previous["unit"]:
            return {"state": "STARTING"}
        if observed["state"] != "RUNNING":
            return {"state": observed["state"]}
        controls = cgroup_readback(previous["unit"], self.manifest.value["roles"][role]["budget"])
        if role == "mailbox":
            value = mailbox_control(self.manifest.value["roles"][role]["control"])
            need(value["admission_free_bytes"] == self.manifest.value["disk_floor_bytes"]
                 + self.manifest.value["bounded_new_bytes"], "HOST_MAILBOX_DISK_CONTROL")
        else:
            row = self.manifest.value["roles"][role]
            need(observed.get("runtime_selection") == previous.get("runtime_selection"),
                 "HOST_RUNTIME_SELECTION_RECORD")
            need(observed.get("node_trace") == previous.get("node_trace"), "HOST_NODE_TRACE_RECORD")
            adapter = self.manifest.validator_adapter(row, selection=previous.get("runtime_selection"))
            from cec_host_validator import process_alive
            need(len(observed["process_records"]) >= 2 and all(process_alive(r) for r in observed["process_records"]),
                 "HOST_VALIDATOR_CHILD_EXIT")
            response = adapter.run.public_request(adapter.config["api_address"], {"operation": "get_health"})
            need(type(response) is dict and type(response.get("height")) is int and response["height"] >= 0
                 and type(response.get("ready")) is bool and response.get("signing_halted") is False
                 and response.get("config_hash_hex") == adapter.run.manifest["config_hash_hex"]
                 and response.get("profile_id_hex") == adapter.run.manifest["profile_id_hex"], "HOST_VALIDATOR_HEALTH")
            group = Path("/sys/fs/cgroup") / props["ControlGroup"].lstrip("/")
            pids = set(map(int, (group / "cgroup.procs").read_text().split()))
            need(all(r["pid"] in pids for r in observed["process_records"]), "HOST_VALIDATOR_CHILD_SCOPE")
            value = {"state": "RUNNING", "ready": response["ready"]}
        return {**value, "controls": controls}

    def status(self):
        return {"schema": "cec-host-status-v1", "desired_mode": self.state["desired_mode"],
                "roles": {r: self.role_status(r) for r in ("validator", "mailbox")},
                "public_network_admission": False, "failure_domains": 1}

    def change(self, mode):
        previous_units = {row["unit"] for row in self.state["roles"].values()}
        try:
            return self._change(mode)
        except BaseException:
            clean = True
            for row in self.state["roles"].values():
                if row["unit"] not in previous_units:
                    try:
                        current = properties(row["unit"])
                        if current.get("LoadState") != "not-found":
                            systemctl("stop", row["unit"])
                            if current.get("ControlGroup"):
                                clean = clean and recorded_scope_empty(str(Path("/sys/fs/cgroup") / current["ControlGroup"].lstrip("/")))
                    except (OSError, Refused):
                        clean = False
            self.state["transition_cleanup_complete"] = clean
            self.save()
            need(clean, "HOST_TRANSITION_CLEANUP_FAILED")
            raise

    def _change(self, mode):
        selected = roles(mode)
        need(self.manifest.value["enabled"], "HOST_DISABLED")
        active = {r for r in selected if self.role_status(r)["state"] in ("RUNNING", "DRAINING")}
        if "validator" in active:
            need(self.state["roles"]["validator"].get("runtime_selection") == self.manifest.runtime_selection,
                 "HOST_RUNNING_RUNTIME_SELECTION_CHANGED")
            need(self.state["roles"]["validator"].get("node_trace") == self.manifest.node_trace,
                 "HOST_RUNNING_NODE_TRACE_CHANGED")
        self.manifest.preflight(mode, already_running=active)
        self.state["desired_mode"] = mode
        self.save()
        for role in ("mailbox", "validator"):
            if role in selected or role not in self.state["roles"]:
                continue
            current = self.role_status(role)
            if current["state"] in ("RUNNING", "DRAINING"):
                if role == "mailbox":
                    mailbox_control(self.manifest.value["roles"][role]["control"], disable=True)
                else:
                    systemctl("stop", self.state["roles"][role]["unit"])
                    need(self.role_status(role)["state"] == "STOPPED", "HOST_VALIDATOR_STOP")
        for role in sorted(selected):
            current = self.role_status(role)
            if current["state"] in ("RUNNING", "DRAINING"):
                continue
            need(current["state"] == "STOPPED", "HOST_FAILED_ROLE_REQUIRES_DIAGNOSIS")
            previous = self.state["roles"].get(role)
            if role == "validator" and previous is not None:
                # The trusted caller selects its authorized finite limit; debit before launch.
                need(self.state["retained_starts"] < self.retained_limit, "HOST_RETAINED_ALLOWANCE")
                self.state["retained_starts"] += 1
            unit = "cec-host-" + uuid.uuid4().hex + "-" + role + ".service"
            self.state["roles"][role] = {"unit": unit}
            if role == "validator" and self.manifest.runtime_selection is not None:
                self.state["roles"][role]["runtime_selection"] = self.manifest.runtime_selection
            if role == "validator" and self.manifest.node_trace is not None:
                self.state["roles"][role]["node_trace"] = self.manifest.node_trace
            self.save()
            try:
                start_scope(self.manifest, role, unit)
                deadline = time.monotonic() + 120
                while True:
                    try:
                        health = self.role_status(role)
                        state = health["state"]
                        # A newly started peer may need the remaining roster to
                        # become ready. Expose readiness separately so sequential
                        # operator startup cannot wait for peers not yet launched.
                        if state in ("RUNNING", "DRAINING"):
                            break
                        need(state in ("STARTING", "RUNNING"), "HOST_ROLE_START_FAILED")
                    except (OSError, Refused):
                        if properties(unit)["ActiveState"] not in ("active", "activating"):
                            raise
                    need(time.monotonic() < deadline, "HOST_ROLE_READINESS_DEADLINE")
                    time.sleep(.2)
            except BaseException:
                systemctl("stop", unit)
                raise
        return self.status()

    def stop(self):
        # Explicit laboratory teardown: retain all duties, journals and state.
        for role in ("validator", "mailbox"):
            if role in self.state["roles"]:
                unit = self.state["roles"][role]["unit"]
                if properties(unit).get("LoadState") != "not-found":
                    systemctl("stop", unit)
        return {**self.status(), "teardown": "STOPPED_RETAINED_FIXTURES", "obligations_discharged": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "start", "change", "status", "stop", "_serve"))
    parser.add_argument("manifest")
    parser.add_argument("mode", nargs="?")
    parser.add_argument("--unit")
    parser.add_argument("--runtime-selection", type=Path)
    parser.add_argument("--runtime-selection-sha256")
    parser.add_argument("--node-trace-directory")
    parser.add_argument("--node-trace-strace-sha256")
    parser.add_argument("--retained-runtime-config")
    parser.add_argument("--retained-runtime-sha256")
    args = parser.parse_args()
    node_trace = None
    if args.node_trace_directory is not None or args.node_trace_strace_sha256 is not None:
        node_trace = {"directory": args.node_trace_directory,
                      "strace": {"path": str(S23_NODE_TRACER), "sha256": args.node_trace_strace_sha256}}
    retained_runtime = None
    if args.retained_runtime_config is not None or args.retained_runtime_sha256 is not None:
        retained_runtime = {"path": args.retained_runtime_config, "sha256": args.retained_runtime_sha256}
    manifest = Manifest(args.manifest, runtime_selection=args.runtime_selection,
                        runtime_selection_sha256=args.runtime_selection_sha256, node_trace=node_trace,
                        retained_runtime=retained_runtime)
    if args.action == "_serve":
        need(args.unit is not None, "HOST_UNIT_REQUIRED")
        role_worker(manifest, args.mode, args.unit)
        return
    if args.action == "preflight":
        manifest.preflight(args.mode)
        print(json.dumps({"schema": "cec-host-status-v1", "preflight": "PASS", "desired_mode": args.mode}))
    else:
        lock = os.open(manifest.state / "host.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            host = Host(manifest)
            result = host.status() if args.action == "status" else host.stop() if args.action == "stop" else host.change(args.mode)
            print(json.dumps(result, sort_keys=True))
        finally:
            os.close(lock)


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        from cec_host_validator import Refused as ValidatorRefused
        code = str(error) if isinstance(error, (Refused, ValidatorRefused)) else "HOST_INTERNAL_REFUSAL"
        if re.fullmatch(r"(?:HOST|VALIDATOR)_[A-Z_]{1,80}", code) is None:
            code = "HOST_INTERNAL_REFUSAL"
        print(json.dumps({"schema": "cec-host-status-v1", "state": "REFUSED", "code": code}))
        sys.exit(1)
