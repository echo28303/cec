#!/usr/bin/env python3
"""Provision a fresh local S13 network and serve one independently admitted original.

The operator supplies frozen build and worker selections. The controller owns
only infrastructure and the public owner grant. The desktop owns wallet state.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import importlib.util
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

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("protected_fixture", Path(__file__).with_name("wallet-w04-w05-s01b.py"))
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
ROOT = Path("/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10a")
SELECTOR = "installed_setup_fixture::prepare_empty_installation_network"
TAG = b"CEC-ISOLATED-SETUP-ADMISSION\x01"
ROLES = BASE.ROLES - {"wallet_test"}
SERVICE_FILES = {
    "provider-setup-plan-p": 16384,
    "provider-setup-inputs-p": 32,
    "p/enrollment": 16384,
    "p/own-receive-enrollment": 16384,
    "p/writer-context": 40,
    "p/own-receive-original": 16384,
    "p/sender-original": 16384,
    "p/original-recovery-kit": 16384,
    "p/sa/config": 16384,
    "p/sb/config": 16384,
}
SERVICE_SOCKETS = ["p/c.sock", *(f"p/{role}/m.sock" for role in ("sa", "sb", "ra", "rb"))]
STAGED_FILES = {"original": 160, "recovery-backend": 234, "receive-key.cipher": 65536,
                "change-key.cipher": 65536, "setup-admission": 96}
WALLET_CURRENT = Path("source/vault-v1/CURRENT")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def publish(path, raw, mode=0o600):
    if isinstance(raw, dict):
        raw = canonical_json(raw)
    temporary = path.with_name(f".{path.name}.pending")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    if rename(-100, os.fsencode(temporary), -100, os.fsencode(path), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(path))
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def owner_file(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and info.st_size <= maximum and not info.st_mode & 0o077,
                "expected bounded owner-private role file")
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "file grew beyond selected reader bound")
    return raw


def executable(path, digest):
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(info.st_mode) and info.st_mode & 0o100 and not info.st_mode & 0o222
            and path.name == digest and BASE.sha(path) == digest, "immutable named artifact does not match pin")
    return path


def selected(args):
    require(args.roles.resolve(strict=True) == args.roles and BASE.sha(args.roles) == args.roles_sha256,
            "select the exact previously reviewed worker-role file")
    original = json.loads(owner_file(args.roles, 262144))
    require(original["schema"] == "cec-wallet-w06-w10-s10-artifacts-v1"
            and set(original["roles"]) == BASE.ROLES, "wrong worker protocol closure")
    roles = {key: row for key, row in original["roles"].items() if key in ROLES}
    roles["wallet_test"] = {"path": str(args.fixture), "sha256_hex": args.fixture_sha256}
    roles["signed_fixture"] = {"path": str(args.signed_fixture), "sha256_hex": args.signed_fixture_sha256}
    verified = set()
    for row in roles.values():
        require(set(row) == {"path", "sha256_hex"}, "unexpected role fields")
        identity = (Path(row["path"]), row["sha256_hex"])
        if identity not in verified:
            executable(*identity)
            verified.add(identity)
    return roles


def runtime_files(programs):
    trusted = {"/usr/bin/bwrap": Path("/usr/bin/bwrap"),
               "/usr/bin/ldd": Path("/usr/bin/ldd"), "/bin/bash": Path("/bin/bash")}
    files = {target: path.resolve(strict=True) for target, path in trusted.items()}
    files.update({str(path): path for path in programs})
    for path in list(files.values()):
        if path == files["/usr/bin/ldd"]:
            continue
        result = subprocess.run(["/usr/bin/ldd", str(path)], env={"LANG": "C", "LC_ALL": "C"},
                                capture_output=True, timeout=30, check=False)
        if result.returncode == 0:
            files.update(BASE.libraries(path))
        else:
            require(b"not a dynamic executable" in result.stderr or b"statically linked" in result.stdout,
                    "unresolved executable dependency")
    return files


def sandbox(files, runtime, program, arguments, *, kind, selection=None, signer=None):
    command = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
               "--cap-drop", "ALL", "--clearenv", "--tmpfs", "/", "--proc", "/proc",
               "--dev", "/dev", "--tmpfs", "/tmp"]
    destinations = [*files, str(ROOT)]
    if selection is not None:
        destinations.append("/inputs/roles.json")
    parents = {parent for destination in destinations for parent in Path(destination).parents
               if str(parent) not in ("/", "/proc", "/dev", "/tmp")}
    for parent in sorted(parents, key=lambda p: (len(p.parts), str(p))):
        command += ["--perms", "0700", "--dir", str(parent)]
    for target, source in sorted(files.items()):
        command += ["--ro-bind", str(source), target]
    if kind == "history":
        command += ["--ro-bind", str(runtime / "public-retained"), str(ROOT / "public-retained")]
    else:
        command += ["--bind", str(runtime), str(ROOT)]
    if kind == "coordinator":
        for path in ("admission", "desktop", "native", "public-retained"):
            command += ["--tmpfs", str(ROOT / path), "--remount-ro", str(ROOT / path)]
    command += ["--tmpfs", "/dev/shm"]
    env = {"LANG": "C", "LC_ALL": "C", "HOME": "/tmp", "TMPDIR": "/tmp", "RAYON_NUM_THREADS": "4"}
    if selection is not None:
        command += ["--ro-bind", str(selection), "/inputs/roles.json"]
        env["CEC_S01B_ROLES"] = "/inputs/roles.json"
        env["CEC_S13_ADMISSION_PUBLIC_KEY"] = signer.hex()
    for key, value in env.items():
        command += ["--setenv", key, value]
    return command + ["--remount-ro", "/", "--chdir", str(ROOT), "--", str(program), *map(str, arguments)]


def process(command, runtime, kind):
    with (runtime / f"{kind}.stdout").open("xb") as output, (runtime / f"{kind}.stderr").open("xb") as error:
        return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=error,
                                env={}, close_fds=True, start_new_session=True)


def proc_identity(pid):
    proc = Path(f"/proc/{pid}")
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return {"pid": pid, "start_ticks": int(fields[19]),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "net_namespace": (proc / "ns/net").stat().st_ino,
            "user_namespace": (proc / "ns/user").stat().st_ino}


def find_child(pid, executable_path):
    pending = [pid]
    while pending:
        candidate = pending.pop()
        proc = Path(f"/proc/{candidate}")
        try:
            if Path(os.readlink(proc / "exe")) == executable_path:
                return candidate
            pending.extend(int(pid) for pid in (proc / "task" / str(candidate) / "children").read_text().split())
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return None


def wait_for(check, child, label, deadline=None):
    while True:
        if child is not None and child.poll() is not None:
            raise RuntimeError(f"{label} process exited; retained diagnostics")
        value = check()
        if value:
            return value
        if deadline is not None and time.monotonic() >= deadline:
            raise RuntimeError(f"{label} readiness expired; retained diagnostics")
        time.sleep(0.1)


def shut_down(child, worker):
    if child is None:
        return None
    if child.poll() is None:
        pid = find_child(child.pid, worker)
        if pid is None:
            child.terminate()
        else:
            os.kill(pid, signal.SIGTERM)
        try:
            child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            # Bubblewrap's parent-death containment stops its whole private PID tree.
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    return child.returncode


def project_services(runtime, wallet):
    for name, limit in SERVICE_FILES.items():
        dst = wallet / name
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        publish(dst, owner_file(runtime / name, limit))
    for name in SERVICE_SOCKETS:
        src, dst = runtime / name, wallet / name
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = src.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "wrong owned service socket type")
        os.link(src, dst, follow_symlinks=False)


def admission_plan(runtime, request, selection):
    require(len(request) == 96 and request[:32].hex() == selection, "wrong installed provider scope")
    owner, original_digest = request[32:64], request[64:]
    raw = owner_file(runtime / "w/p/original", 160)
    require(len(raw) == 160 and hashlib.sha256(raw).digest() == original_digest,
            "wrong original retained enrollment")
    history = json.loads(owner_file(runtime / "native/history-trust", 262144))
    permit = json.loads(base64.b64decode(history["history"]["local_authorization_b64"], validate=True))
    expected = b"".join(bytes.fromhex(permit[field]) for field in
                        ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex"))
    require(raw[:128] == expected and owner != bytes(32)
            and owner.hex() != permit["pndr_binding"]["owners"][0]["owner_key_hex"],
            "owner admission must match the installed chain and a distinct protected original")
    permit["pndr_binding"]["owners"][0]["owner_key_hex"] = owner.hex()
    history["binding"] = permit["pndr_binding"]
    history["history"]["local_authorization_b64"] = base64.b64encode(canonical_json(permit)).decode()
    return canonical_json(history)


def publish_admission(runtime, wallet, key, request, selection, result, provisioner):
    owner, original_digest = request[32:64], request[64:]
    message = TAG + request + hashlib.sha256(result).digest()
    with (key.parent / "admission-input").open("xb") as output:
        output.write(message)
    signature = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                                "-in", str(key.parent / "admission-input")],
                               check=True, capture_output=True, timeout=20).stdout
    require(len(signature) == 64, "wrong exact Ed25519 admission signature")
    publish(runtime / "admission/signature", signature)
    publish(runtime / "admission/history-trust", result)
    publish(key.parent.parent / "provider-ready.json", {
        "schema": "cec-wallet-gui-s13-provider-ready-v1", "wallet": str(wallet),
        "selection_sha256": selection, "owner_public_key": owner.hex(), "original_sha256": original_digest.hex(),
        "signed_history_trust_sha256": BASE.sha(runtime / "admission/history-trust"),
        "request_sha256": hashlib.sha256(request).hexdigest(),
        "isolated_provisioner": provisioner,
    })


def handoff_pins(staging):
    pinned = {}
    for name, limit in STAGED_FILES.items():
        path = staging / name
        info = path.lstat()
        raw = owner_file(path, limit)
        require(len(raw) > 0, "required original admission input was absent")
        pinned[name] = (info.st_dev, info.st_ino, hashlib.sha256(raw).digest())
    return pinned


def remove_handoff(staging, wallet, pins):
    # The native encrypted original remains under the separately owned wallet
    # path. Only the corresponding, joined service's private handoff copies may
    # be removed, and only with exact inode/content continuity.
    if not pins or not (wallet / WALLET_CURRENT).is_file():
        return False
    require(handoff_pins(staging) == pins, "staged owner handoff changed before cleanup")
    for name in STAGED_FILES:
        (staging / name).unlink()
    directory = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return True


def create_backing(root, runtime, wallet, signer, roles):
    BASE.private_dir(root, create=True)
    runtime, wallet, signer = (root / name for name in ("run", "wallet", "provider-authority"))
    for path in [runtime, wallet, wallet / "desktop", signer, runtime / "desktop", runtime / "public-retained",
                 runtime / "admission", runtime / "w", runtime / "w/p"]:
        BASE.private_dir(path, create=True)
    key = signer / "signing-key.pem"
    subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                   check=True, stdout=subprocess.DEVNULL, timeout=20)
    source_files = {str(path.relative_to(Path(__file__).resolve().parents[1])): BASE.sha(path) for path in [
        Path(__file__).resolve(), Path(__file__).resolve().parents[1] / "crates/cec-wallet/src/installed_setup.rs",
        Path(__file__).resolve().parents[1] / "crates/cec-wallet/src/installed_setup_fixture.rs",
        Path(__file__).resolve().parents[1] / "crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs",
    ]}
    publish(root / "roles.json", {"schema": "cec-wallet-gui-s13-artifacts-v1", "roles": roles,
                                  "source_files_sha256": source_files})
    publish(root / "empty-install.json", {"schema": "cec-wallet-gui-s13-empty-install-v1",
            "app_backing": str(wallet), "initial_entries": [p.name for p in wallet.iterdir()],
            "initial_desktop_entries": [p.name for p in (wallet / "desktop").iterdir()],
            "owner_root_exists": (wallet / "source").exists()})


def resume_backing(args, root, runtime, wallet, roles, suffix):
    previous = f"-{args.resume_from}" if args.resume_from else ""
    ready_path = root / f"network-ready{previous}.json"
    stop_path = root / f"process-stop{previous}.json"
    require(BASE.sha(ready_path) == args.resume_network_ready_sha256
            and BASE.sha(stop_path) == args.resume_stop_sha256,
            "exact original ready and stopped process receipts required")
    ready = json.loads(owner_file(ready_path, 262144))
    stopped = json.loads(owner_file(stop_path, 4096))
    require(ready["schema"] == "cec-wallet-gui-s13-network-ready-v1"
            and ready["wallet"] == str(wallet) and ready["service_run"] == str(runtime)
            and ready["logical_root"] == str(ROOT) and ready["worker_roles"] == roles
            and ready["roles_sha256"] == BASE.sha(root / "roles.json")
            and ready["installation_sha256"] == BASE.sha(runtime / "public-retained/installation.json")
            and stopped["history_exit"] == 0
            and not stopped["retained_provider_socket_paths"],
            "the original network and worker selection must be unchanged and stopped")
    try:
        prior = proc_identity(ready["pid"])
    except FileNotFoundError:
        prior = None
    require(prior is None or (prior["boot_id"], prior["start_ticks"]) != (ready["boot_id"], ready["start_ticks"]),
            "the original historical worker is still running")
    for path in [runtime, wallet, wallet / "desktop", runtime / "admission", runtime / "w/p"]:
        BASE.private_dir(path)
    require((wallet / WALLET_CURRENT).is_file() and not any((runtime / "admission").iterdir()),
            "resume requires the same retained original before admitting an owner")
    failed_before_domains = stopped["coordinator_exit"] == 1 and stopped["provider_handoff_observed"]
    if failed_before_domains:
        diagnostics = root / f"coordinator{previous}.stderr"
        if not diagnostics.exists() and args.resume_from == "resume-01":
            diagnostics = root / "coordinator.stderr"
        require(args.provisioner is not None
                and {path.name for path in (runtime / "p").iterdir()} == {"archive-worker-pin"}
                and len(owner_file(runtime / "provider-setup-inputs-p", 32)) == 32
                and b"CURRENT_LOCAL_STARTUP_FAIL stage=ASSEMBLE_P class=2"
                in owner_file(diagnostics, 16384),
                "changed provisioner requires diagnosed pre-domain refusal and exact retained inputs")
    else:
        require(stopped["coordinator_exit"] is None and stopped["provider_handoff_observed"] is False
                and not any((runtime / "w/p").iterdir()) and not (runtime / "p").exists(),
                "resume requires no uncertain provider initialization")
    receipt = {
        "schema": "cec-wallet-gui-s13-pre-admission-controller-continuation-v1",
        "prior_ready_sha256": args.resume_network_ready_sha256, "prior_stop_sha256": args.resume_stop_sha256,
        "original_wallet_current_sha256": BASE.sha(wallet / WALLET_CURRENT),
        "installation_sha256": ready["installation_sha256"], "roles_sha256": ready["roles_sha256"],
        "controller_source_sha256": BASE.sha(Path(__file__)),
        "retained_provider_inputs_sha256": BASE.sha(runtime / "provider-setup-inputs-p")
        if failed_before_domains else "",
    }
    publish(root / f"controller{suffix}.json", receipt)
    return receipt


def run(args):
    os.umask(0o077)
    roles = selected(args)
    root = args.backing
    resume = args.resume_network_ready_sha256 is not None and args.resume_stop_sha256 is not None
    require((args.resume_network_ready_sha256 is None) == (args.resume_stop_sha256 is None)
            and root.parent == Path("/dev/shm") and root.name.startswith("cec-tauri-s13-")
            and os.path.lexists(root) == resume, "select a fresh backing or a stopped authenticated continuation")
    require((args.provisioner is None) == (args.provisioner_sha256 is None)
            and all(re.fullmatch(r"[a-z][a-z0-9-]{0,39}", name)
                    for name in (args.resume_label, args.resume_from) if name),
            "exact selected continuation and provisioner required")
    suffix = f"-{args.resume_label}" if resume else ""
    runtime, wallet, signer = (root / name for name in ("run", "wallet", "provider-authority"))
    if resume:
        BASE.private_dir(root)
        continuation = resume_backing(args, root, runtime, wallet, roles, suffix)
    else:
        create_backing(root, runtime, wallet, signer, roles)
        continuation = None
    key = signer / "signing-key.pem"
    public = subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                            check=True, capture_output=True, timeout=20).stdout
    require(public.startswith(bytes.fromhex("302a300506032b6570032100")) and len(public) == 44,
            "wrong Ed25519 public key encoding")
    public = public[-32:]
    selection_file = root / "roles.json"
    resolve = lambda name: Path(roles[name]["path"])
    coordinator, history, pins = None, None, None
    coordinator_role, history_role = resolve("coordinator"), resolve("history")
    if args.provisioner is not None:
        coordinator_role = executable(args.provisioner, args.provisioner_sha256)
    provisioner = {"path": str(coordinator_role), "sha256_hex": coordinator_role.name}
    try:
        if not resume:
            programs = [resolve(role) for role in roles]
            boot = sandbox(runtime_files(programs), runtime, args.fixture,
                           ["--exact", SELECTOR, "--ignored", "--nocapture", "--test-threads=1"],
                           kind="bootstrap", selection=selection_file, signer=public)
            result = process(boot, root, "bootstrap").wait()
            require(result == 0 and b"1 passed; 0 failed" in (root / "bootstrap.stdout").read_bytes(),
                    "signed S13 empty network bootstrap failed; retained diagnostics")
            require(not (wallet / "source").exists() and not list((wallet / "desktop").iterdir()),
                    "provisioning must leave the desktop wallet installation empty")
        public_directory = runtime / "public-retained"
        installation_bytes = owner_file(public_directory / "installation.json", 262144)
        installation = json.loads(installation_bytes)
        selection = hashlib.sha256(installation_bytes).hexdigest()
        require(installation["admission_public_key"] == public.hex(),
                "selected original admission key changed")
        manifest = public_directory / "history/manifest.json"
        manifest_digest = BASE.sha(manifest)
        require(manifest_digest == installation["history_manifest_sha256"], "selected signed history changed")
        history_program = sandbox(runtime_files([history_role]), runtime, history_role,
                                  ["--manifest", ROOT / "public-retained/history/manifest.json", "--manifest-sha256",
                                   manifest_digest, "--address", "127.0.0.1:29201", "--lifetime-seconds", "21600"],
                                  kind="history")
        history = process(history_program, root, f"history{suffix}")
        def history_listener():
            ready = b"CEC_RETAINED_HISTORY_READY historical_only=true archived_height=10"
            if ready in (root / f"history{suffix}.stdout").read_bytes():
                return find_child(history.pid, history_role)

        listen = wait_for(history_listener, history, "isolated history", time.monotonic() + 30)
        identity = proc_identity(listen)
        require(identity["net_namespace"] != (Path("/proc/self/ns/net").stat().st_ino),
                "history service must be in a distinct network namespace")
        publish(root / f"network-ready{suffix}.json", identity | {
            "schema": "cec-wallet-gui-s13-network-ready-v1", "installation_sha256": selection,
            "logical_root": str(ROOT), "wallet": str(wallet), "service_run": str(runtime),
            "roles_sha256": BASE.sha(selection_file), "worker_roles": roles,
            "continuation_sha256": None if continuation is None else BASE.sha(root / f"controller{suffix}.json"),
            "isolated_provisioner": provisioner,
        })
        print("S13 isolated signed history ready; waiting for the desktop's exact original enrollment", flush=True)
        admission_path = runtime / "w/p/setup-admission"
        request = wait_for(lambda: owner_file(admission_path, 96) if admission_path.exists() else None,
                           history, "native setup admission")
        require((wallet / WALLET_CURRENT).is_file(), "independent desktop wallet custody was not published")
        signed_plan = admission_plan(runtime, request, selection)
        pins = handoff_pins(runtime / "w/p")
        if continuation and continuation["retained_provider_inputs_sha256"]:
            setup_plan = owner_file(runtime / "provider-setup-plan-p", 16384)
            retained_inputs = owner_file(runtime / "provider-setup-inputs-p", 32)
            require(hashlib.sha256(retained_inputs).hexdigest() == continuation["retained_provider_inputs_sha256"],
                    "the original provider setup inputs commitment changed")
            setup_inputs = hashlib.sha256(setup_plan)
            for name in ("original", "recovery-backend", "receive-key.cipher", "change-key.cipher"):
                selected_bytes = owner_file(runtime / "w/p" / name, STAGED_FILES[name])
                setup_inputs.update(len(selected_bytes).to_bytes(4, "big"))
                setup_inputs.update(selected_bytes)
            require(setup_inputs.digest() == retained_inputs,
                    "the desktop did not re-stage the byte-identical provider setup inputs")
            publish(root / f"reconciled-provider-inputs{suffix}.json", {
                "retained_provider_inputs_sha256": hashlib.sha256(retained_inputs).hexdigest(),
                "request_sha256": hashlib.sha256(request).hexdigest(),
                "same_inputs": True,
            })
        coordinator_program = sandbox(runtime_files([coordinator_role, resolve("archive")]), runtime,
                                      coordinator_role, ["--local-current", ROOT / "services.plan"], kind="coordinator")
        coordinator = process(coordinator_program, root, f"coordinator{suffix}")
        wait_for(lambda: all((runtime / filename).exists() for filename in SERVICE_SOCKETS),
                 coordinator, "provider enrollment", time.monotonic() + 180)
        project_services(runtime, wallet)
        publish_admission(runtime, wallet, key, request, selection, signed_plan, provisioner)
        print("S13 independent provider admission ready for the original", flush=True)
        wait_for(lambda: (root / "stop-requested").is_file(), coordinator, "joined application Close")
    finally:
        coordinator_code = shut_down(coordinator, coordinator_role)
        history_code = shut_down(history, history_role)
        removed = bool((root / "stop-requested").is_file() and coordinator_code == 0
                       and remove_handoff(runtime / "w/p", wallet, pins))
        sockets = []
        for name in SERVICE_SOCKETS:
            source, projected = runtime / name, wallet / name
            if os.path.lexists(projected):
                info = projected.lstat()
                require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "refuse changed projected socket")
                try:
                    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    with probe:
                        # Unix paths refer to the same inode through the logical binding.
                        probe.settimeout(0.2)
                        probe.connect(str(projected))
                except OSError as error:
                    if error.errno not in (2, 111):
                        raise
                else:
                    raise RuntimeError("joined provider path still accepts connections")
                projected.unlink()
            if os.path.lexists(source):
                sockets.append(name)
        publish(root / f"process-stop{suffix}.json", {"coordinator_exit": coordinator_code, "history_exit": history_code,
                "retained_provider_socket_paths": sockets, "local_password_inputs": 0,
                "provider_handoff_observed": pins is not None, "provider_handoff_copies_removed": removed,
                "financial_workers_started": 0})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backing", type=Path, required=True)
    parser.add_argument("--roles", type=Path, required=True)
    parser.add_argument("--roles-sha256", required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--fixture-sha256", required=True)
    parser.add_argument("--signed-fixture", type=Path, required=True)
    parser.add_argument("--signed-fixture-sha256", required=True)
    parser.add_argument("--resume-network-ready-sha256")
    parser.add_argument("--resume-stop-sha256")
    parser.add_argument("--resume-from", default="")
    parser.add_argument("--resume-label", default="resume-01")
    parser.add_argument("--provisioner", type=Path)
    parser.add_argument("--provisioner-sha256")
    args = parser.parse_args()

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    run(args)


if __name__ == "__main__":
    main()
