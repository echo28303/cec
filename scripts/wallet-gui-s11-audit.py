#!/usr/bin/env python3
"""Run the frozen test-only owning audit in the selected live setup namespace."""
import argparse
from contextlib import ExitStack
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess


spec = importlib.util.spec_from_file_location(
    "s11_fixture", Path(__file__).resolve().with_name("wallet-gui-s11-fixture.py")
)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
root = fixture.ROOT
selector = "protected_master_recovery::wallet_gui_s11_audit::audit_installed_custody"
NS_GET_USERNS = 0xB701


def checked_process(receipt, namespaces):
    proc = Path("/proc") / str(receipt["pid"])
    start_ticks = int((proc / "stat").read_text().rsplit(") ", 1)[1].split()[19])
    if (Path("/proc/sys/kernel/random/boot_id").read_text().strip() != receipt["boot_id"]
        or start_ticks != receipt["start_ticks"]
        or any(os.readlink(proc / "ns" / kind) != receipt[f"{label}_namespace"]
               for kind, label in namespaces)):
        raise ValueError("selected setup process is gone or its namespaces changed")
    return proc


def selected_storage(args):
    if args.storage_namespace is None:
        return root, None
    if fixture.base.sha(args.storage_namespace) != args.storage_sha256:
        raise ValueError("storage namespace receipt changed")
    receipt = json.loads(args.storage_namespace.read_bytes())
    if receipt["schema"] != "cec-wallet-gui-s11-storage-namespace-v1":
        raise ValueError("unexpected storage namespace receipt")
    proc = checked_process(receipt, (("user", "user"), ("mnt", "mount")))
    view = proc / "root" / root.relative_to("/")
    for name, label in (("a", "source"), ("c", "destination"), ("p", "provider")):
        if (view / name).stat().st_dev != receipt[f"{label}_device"]:
            raise ValueError("selected source, destination, or provider mount changed")
    return view, proc


def enter_namespace(stack, proc, kind, option):
    namespace = os.open(proc / "ns" / kind, os.O_RDONLY | os.O_CLOEXEC)
    stack.callback(os.close, namespace)
    # Bubblewrap can create the mount/network namespace before entering the
    # selected process's final user namespace. Join its kernel owner first.
    owner = fcntl.ioctl(namespace, NS_GET_USERNS)
    stack.callback(os.close, owner)
    user = os.open(proc / "ns/user", os.O_RDONLY | os.O_CLOEXEC)
    stack.callback(os.close, user)
    command = ["/usr/bin/nsenter", f"--user=/proc/self/fd/{owner}",
               f"--{option}=/proc/self/fd/{namespace}", "--preserve-credentials", "--"]
    if os.fstat(user).st_ino == os.fstat(owner).st_ino:
        return command, (namespace, owner)
    # Restore the supervisor's final uid mapping for nested native workers.
    command.extend(("/usr/bin/nsenter", f"--user=/proc/self/fd/{user}",
                    "--preserve-credentials", "--"))
    return command, (namespace, owner, user)


def command(args, ready, view):
    if "roles_path" in ready:
        roles_path = Path(ready["roles_path"])
        if roles_path.parent != root / "trust" or not roles_path.name.startswith("roles"):
            raise ValueError("setup role selection is outside its installed trust directory")
        roles_digest = ready["roles_sha256"]
    else:
        roles_path = root / "trust/roles.json"
        roles_digest = json.loads((root / "witness/launch.json").read_bytes())["selection_sha256"]
    if fixture.base.sha(roles_path) != roles_digest:
        raise ValueError("fixture executable role selection changed")
    roles = json.loads(roles_path.read_bytes())["roles"]
    if args.binary.name != args.sha256 or fixture.base.sha(args.binary) != args.sha256:
        raise ValueError("audit executable pin did not match frozen file")
    files = fixture.binaries({**roles, "audit": {"path": str(args.binary)}})
    proc = checked_process(ready, (("user", "user"), ("net", "net")))
    live = (proc / "exe").stat()
    setup = Path(roles["wallet_test"]["path"]).stat()
    if (live.st_dev, live.st_ino) != (setup.st_dev, setup.st_ino):
        raise ValueError("selected setup executable differs from the live process")
    if {line.split(":")[0].strip() for line in (proc / "net/dev").read_text().splitlines()[2:]} != {"lo"}:
        raise ValueError("selected fixture network must have only loopback")
    mounted = {
        str(roles_path.relative_to(root)): False,
        "trust/expectations": False,
        "native/pndr-local-authorization.json": False,
        "native/profile": False,
        "native/public/engine-genesis.json": False,
        "native/public/blocks": False,
        "p/sa/m.sock": False,
        "p/sb/m.sock": False,
        "witness": True,
    }
    if args.phase == "source-before-denial":
        if (view / "c/recovered").exists() or (view / "witness/recover-provider-receipt.json").exists():
            raise ValueError("source baseline precedes both consequential operations")
        mounted.update({"a/vault": True, "inputs/a": False, "p/enrollment": False, "p/writer-context": False})
    else:
        if (view / "r").exists():
            raise ValueError("the recovered runtime must have joined")
        mounted.update({
            "trust/desktop-operational-cold.json": False,
            "c": True,
            "inputs/c": False,
            "p/c.sock": False,
        })
    targets = [*map(Path, files), *(root / name for name in mounted)]
    parents = set().union(*(set(target.parents) for target in targets))
    excluded_parents = {Path(name) for name in ("/", "/dev", "/dev/shm", "/proc", "/tmp")}
    directories = {root / name for name in mounted if (view / name).is_dir()}
    # Audit reads signed bytes and pathname Unix sockets. It needs no fixture
    # loopback TCP calls, so keep its own network namespace.
    cmd = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
           "--cap-drop", "ALL", "--clearenv", "--tmpfs", "/", "--proc", "/proc",
           "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/dev/shm"]
    for path in sorted(parents - excluded_parents - directories, key=lambda path: (len(path.parts), path)):
        cmd.extend(("--perms", "0700", "--dir", path))
    for target, source in files.items():
        cmd.extend(("--ro-bind", source, target))
    for name, writable in mounted.items():
        path = root / name
        cmd.extend(("--bind" if writable else "--ro-bind", path, path))
    for name, value in {
        "TMPDIR": "/tmp", "LANG": "C", "LC_ALL": "C", "RAYON_NUM_THREADS": "4",
        "CEC_S01B_ROLES": roles_path, "CEC_WALLET_GUI_S11_FIXTURE": "1",
        "CEC_WALLET_GUI_S11_AUDIT_PHASE": args.phase,
        "CEC_WALLET_GUI_S11_EXPECTATIONS_SHA256": ready["expectations_sha256"],
        "CEC_WALLET_GUI_S11_PACKAGE_SHA256": ready["saved_package_sha256"],
    }.items():
        cmd.extend(("--setenv", name, value))
    cmd.extend(("--remount-ro", "/", "--chdir", root, "--", args.binary,
                "--exact", selector, "--ignored", "--nocapture", "--test-threads=1"))
    return cmd


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("source-before-denial", "catalog-only", "after-first-close", "after-cold-close"))
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--ready-sha256", required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--storage-namespace", type=Path)
    parser.add_argument("--storage-sha256")
    args = parser.parse_args()
    if (args.storage_namespace is None) != (args.storage_sha256 is None):
        parser.error("storage namespace receipt and digest must be supplied together")
    args.binary = args.binary.resolve(strict=True)
    view, storage = selected_storage(args)
    ready_path = root / "witness/launch-ready.json"
    if fixture.base.sha(ready_path) != args.ready_sha256:
        raise ValueError("setup readiness pin changed")
    ready = json.loads(ready_path.read_bytes())
    with ExitStack() as stack, args.log.open("xb") as log:
        os.fchmod(log.fileno(), 0o600)
        sandbox = command(args, ready, view)
        outer, fds = enter_namespace(stack, storage, "mnt", "mount") if storage else ([], ())
        if fds:
            close_then_exec = "exec " + " ".join(f"{fd}<&-" for fd in fds) + '; exec "$@"'
            outer.extend(("/bin/bash", "-c", close_then_exec, "cec-audit-namespace"))
        result = subprocess.run([*outer, *sandbox], env={}, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT, pass_fds=fds)
    output = root / "witness" / f"audit-{args.phase}.json"
    if result.returncode != 0 or not output.is_file() or b"1 passed; 0 failed" not in args.log.read_bytes():
        raise SystemExit(1)
    print(f"{args.phase} PASS {fixture.base.sha(output)}")


if __name__ == "__main__":
    main()
