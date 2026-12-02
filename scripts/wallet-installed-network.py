#!/usr/bin/env python3
"""Own the loopback-only network of one installed CEC wallet.

The launcher selects the instance independently. This command owns validator
startup, public observation and guarded join. Issuance, provider custody and
the independent synthetic payer stay in separately invoked owning roles.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import getpass
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from cec_artifacts import Store, encoded, fsync_dir, lease, need, write_json

sys.dont_write_bytecode = True
s18 = __import__("wallet-gui-s18-live")
existing = __import__("wallet-gui-s13-network")

SOURCE = Path(__file__).resolve().parents[1]
ROOT = Path("/run/cec-wallet-installed")
NATIVE = ROOT / "native"
HISTORY = ROOT / "history"
ISSUER = SOURCE / "scripts/wallet-installed-services.py"
SELECTION = "cec-wallet-installed-local-selection-v1"
DESCRIPTOR = "cec-isolated-linux-operational-installation-v1"
BINDING = "cec-wallet-installed-configuration-v1"
AUTHORIZATION = "cec-wallet-installed-local-network-authorization-v1"
ROLES = {"p": "ordinary", "q": "ordinary", "r": "receive_only"}
WORKERS = {"archive", "coordinator", "provider", "verifier", "envelope", "seal", "contact"}
LAB_ROLES = {"engine", "engine_guard", "helper", "node", "wallet", "generator", "driver", "artifact_helper"}
SOCKETS = ("c.sock", "sa/m.sock", "sb/m.sock", "ra/m.sock", "rb/m.sock")
SHA = re.compile(r"[0-9a-f]{64}")
ORIGINAL = re.compile(r"[0-9a-f]{32}")
GENERATION = re.compile(r"[0-9a-f]{32}")
AMOUNTS = {"funding_atoms": 50, "funding_fee_atoms": 1, "onward_atoms": 10,
           "onward_fee_atoms": 1, "onward_change_atoms": 39}
HELD_BOUNDARY = "Tauri IPC response after native handling, before renderer callback"
FUNDING_STAGE = "s22-initial-funding-mandate.json"
FUNDING_BODY = "s22-initial-funding-mandate.body"
FUNDING_SIGNATURE = "s22-initial-funding-mandate.signature"
FUNDING_READY = "funding-mandate-signed.json"
FUNDING_APPROVAL_TAG = b"CEC-WALLET-INSTALLED-PEER-APPROVAL\x01"
PEER_PHASES = {
    "gui-s18-protect-peer": (),
    "installed-stage-fund": (SHA,),
    "installed-fund": (SHA,),
    "gui-s18-read-peer-original": (ORIGINAL, SHA),
    "gui-s18-intake": (SHA, re.compile(r"[1-9][0-9]{0,3}")),
    "gui-s18-audit": (SHA, SHA),
    "installed-accounting": (ORIGINAL, SHA),
    "installed-final-peer-accounting": (ORIGINAL, SHA),
    "installed-audit-empty": (),
    "installed-audit-empty-owner": (),
}
PUBLIC_PEER_PHASES = {"gui-s18-audit", "installed-audit-empty"}
MOUNTED_SOURCE = (
    "scripts", "artifacts/abci-engine-lock.json",
    "artifacts/abci-observer-s06-subset-lock.json",
    "crates/cec-lab/examples/local-plan.json", "Cargo.lock",
)


def read(path, maximum=1 << 20):
    return json.loads(existing.owner_file(path, maximum))


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def private_dir(path):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and stat.S_IMODE(info.st_mode) == 0o700, "INSTALLED_PRIVATE_DIRECTORY")
    return path


def pinned_file(path, expected, maximum=1 << 20):
    need(path.is_absolute() and path.resolve(strict=True) == path and SHA.fullmatch(expected),
         "INSTALLED_PIN_PATH")
    raw = existing.owner_file(path, maximum)
    need(hashlib.sha256(raw).hexdigest() == expected, "INSTALLED_PIN_CHANGED")
    return raw


def verified_executable(store, row):
    need(set(row) == {"path", "sha256_hex"}, "INSTALLED_EXECUTABLE_PIN")
    need(store.verify(row["sha256_hex"]) == Path(row["path"]), "INSTALLED_EXECUTABLE_PATH")
    return Path(row["path"])


def checked_selection(raw, instance):
    selected = json.loads(raw)
    need(selected["schema"] == SELECTION and selected["fixture"] == str(ROOT)
         and selected["instance_id_hex"] == instance and selected["funded_seconds"] == 3600
         and selected["initial_action_seconds"] == 1800 and selected["amounts"] == AMOUNTS
         and type(selected["funding_authorized"]) is bool
         and type(selected["successor_seconds"]) is int
         and 0 < selected["successor_seconds"] < 3600 - 1800
         and set(selected["workers"]) == WORKERS, "INSTALLED_SELECTED_PROFILE")
    need(selected["workers"]["provider"] == selected["workers"]["coordinator"]
         and selected["initial_receiver_worker"]["sha256_hex"] != selected["workers"]["provider"]["sha256_hex"],
         "INSTALLED_CURRENT_PROVIDER_IDENTITY")
    git = lambda *args: subprocess.check_output(["git", "-C", SOURCE, *args], text=True).strip()
    need(selected["source"] == {"head": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}")}
         and not git("status", "--porcelain", "--untracked-files=no"), "INSTALLED_CLEAN_SELECTED_SOURCE")
    store = Store(Path(selected["artifact_export"]), create=False)
    build_id, build = store.select(selected["artifact_build"])
    need(build_id == selected["artifact_build"] and LAB_ROLES <= build["roles"].keys(), "INSTALLED_LAB_ARTIFACTS")
    need(build["provenance"].get("source") == {**selected["source"], "dirty_tree": []},
         "INSTALLED_FROZEN_LAB_SOURCE")
    for pin in (*selected["workers"].values(), selected["history_helper"], selected["executable"],
                selected["wallet"], selected["initial_receiver_worker"]):
        verified_executable(store, pin)
    for key, pin in (("wallet", selected["wallet"]), ("helper", selected["history_helper"])):
        need(build["roles"][key]["sha256"] == pin["sha256_hex"], "INSTALLED_LAB_ROLE_MISMATCH")
    for key, path in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(build["roles"][key]["sha256"] == digest(SOURCE / path), "INSTALLED_DRIVER_BYTES")
    resource = selected["resource_policy"]
    policy = Path(resource["path"])
    # Source-controlled support material is public. The pinned bytes and the
    # independently authenticated support source remain the selected inputs.
    need(policy.is_absolute() and policy.resolve(strict=True) == policy
         and digest(policy) == resource["sha256_hex"], "INSTALLED_RESOURCE_SELECTION")
    guard = Path(selected["guard_candidate"])
    lab = s18.s13.load("installed_host_lab", SOURCE / "scripts/cec-lab")
    lab.reviewed_guard_candidate(guard, store.object(build["roles"]["engine_guard"]["sha256"]),
                                 SOURCE / "artifacts/abci-engine-lock.json", dpos_s06=True)
    return selected, store, build


def layout(base, instance, generation, *, hosted=True):
    need(SHA.fullmatch(instance) and GENERATION.fullmatch(generation), "INSTALLED_INSTANCE_OR_GENERATION")
    if hosted:
        directory = private_dir(base) / instance
        state = directory / "services" / generation
        memory = Path("/dev/shm") / f"cec-wallet-installed-{os.getuid()}-{instance}-{generation}"
    else:
        directory = ROOT
        state = directory / "services" / generation
        memory = Path("/tmp/installed-generation")
    return directory, state, memory


def stage_artifacts(directory, selected, store, build):
    destination = Store(directory / "artifact-store")
    for value in build["roles"].values():
        original = store.object(value["sha256"])
        target = destination.object(value["sha256"])
        if original.stat().st_dev == target.parent.stat().st_dev:
            os.link(original, target, follow_symlinks=False)
        else:
            destination.import_file(original, value["sha256"])
    fsync_dir(destination.root / "objects/sha256")
    write_json(destination.root / "builds" / (selected["artifact_build"] + ".json"), build)


def create_runtime(directory, state, memory, instance, generation):
    need(not os.path.lexists(state) and not os.path.lexists(memory), "INSTALLED_FRESH_GENERATION")
    state.mkdir(mode=0o700)
    memory.mkdir(mode=0o700)
    for name in ("runtime/account", "runtime/relay", "runtime/work", "w/p", "w/q", "w/r",
                 "public-view/w/p", "public-view/w/r", "peer-work", "owner-work"):
        (memory / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    existing.publish(memory / "clock", bytes(8), mode=0o600)
    inode = private_dir(memory).stat()
    write_json(state / "runtime.json", {
        "schema": "cec-wallet-installed-runtime-v1", "instance_id_hex": instance,
        "generation": generation, "root": str(memory), "device": inode.st_dev, "inode": inode.st_ino,
    })
    (state / "requests").mkdir(mode=0o700)


def namespace_command(directory, state, memory, selected, args, info_fd):
    command = ["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid",
               "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--clearenv",
               "--new-session", "--info-fd", str(info_fd), "--tmpfs", "/", "--proc", "/proc", "--dev", "/dev",
               "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr", "--ro-bind", "/sys", "/sys",
               "--tmpfs", "/sys/firmware", "--tmpfs", "/sys/kernel", "--tmpfs", "/dev/shm"]
    for name in ("/bin", "/sbin", "/lib", "/lib64"):
        command += ["--symlink", os.readlink(name), name]
    for name in ("/etc/ld.so.cache", "/etc/passwd", "/etc/group", "/etc/localtime"):
        command += ["--ro-bind", name, name]
    for name in MOUNTED_SOURCE:
        source = SOURCE / name
        command += ["--ro-bind", str(source), str(source)]
    exact = {pin["path"] for pin in (*selected["workers"].values(), selected["executable"],
                                   selected["wallet"], selected["history_helper"], selected["initial_receiver_worker"])}
    exact.update((selected["guard_candidate"], selected["resource_policy"]["path"]))
    for path in sorted(exact):
        command += ["--ro-bind", path, path]
    command += ["--bind", str(directory), str(ROOT), "--bind", str(memory), "/tmp/installed-generation"]
    for path in ("runtime", "w", "clock", "public-view"):
        command += ["--bind", str(memory / path), str(ROOT / path)]
    for name, value in {
        "PATH": "/usr/sbin:/usr/bin", "HOME": "/tmp", "PYTHONNOUSERSITE": "1", "RAYON_NUM_THREADS": "4",
        "CEC_LAB_REPOSITORY": str(SOURCE), "CEC_LAB_WALLET_INSTALLED_NATIVE": str(NATIVE),
        "CEC_RESOURCE_CONFIG": selected["resource_policy"]["path"],
    }.items():
        command += ["--setenv", name, value]
    command += ["--remount-ro", "/", "--chdir", str(SOURCE), "--", "/usr/bin/python3", "-B",
                str(SOURCE / "scripts" / Path(__file__).name), "_serve", args.instance,
                state.name, args.selection_sha256, "resume" if args.resume else "new"]
    return command


def run_namespace(directory, state, memory, selected, args, factor):
    incoming, outgoing = os.pipe()
    argv = namespace_command(directory, state, memory, selected, args, outgoing)
    with (state / "service.log").open("xb") as log:
        process = subprocess.Popen(argv, pass_fds=(outgoing,), stdin=subprocess.PIPE,
                                   stdout=log, stderr=subprocess.STDOUT)
        os.close(outgoing)
        with os.fdopen(incoming) as channel:
            info = json.load(channel)
        try:
            send_input(process, factor)
            factor.clear()
            pid = info["child-pid"]
            before = existing.proc_identity(pid)
            existing.wait_for((state / "namespace-ready.json").is_file, process, "installed isolated namespace")
            identity = existing.proc_identity(pid)
            proc = Path(f"/proc/{pid}")
            need(all(identity[key] == before[key] for key in ("pid", "start_ticks", "boot_id", "net_namespace"))
                 and identity["net_namespace"] != Path("/proc/self/ns/net").stat().st_ino
                 and identity["user_namespace"] != Path("/proc/self/ns/user").stat().st_ino
                 and devices(proc) == ["lo"], "INSTALLED_OWNED_LOOPBACK_ONLY")
            runtime = read(state / "runtime.json")
            write_json(state / "namespace.json", {
                **identity, "schema": "cec-wallet-installed-namespace-v1",
                "instance_id_hex": args.instance, "generation": args.generation,
                "runtime_device": runtime["device"], "runtime_inode": runtime["inode"],
            })
            def stop_owned(_number, _frame):
                if not (state / "requests/stop.json").exists():
                    write_json(state / "requests/stop.json", {"requested_by": "namespace_owner"})
            for signum in (signal.SIGTERM, signal.SIGINT):
                signal.signal(signum, stop_owned)
            return process.wait()
        finally:
            if process.poll() is None:
                if not (state / "requests/stop.json").exists():
                    write_json(state / "requests/stop.json", {"requested_by": "namespace_owner"})
                process.wait()


def start(args):
    directory, state, memory = layout(args.base, args.instance, args.generation)
    raw = pinned_file(args.selection, args.selection_sha256)
    selected, store, build = checked_selection(raw, args.instance)
    factor = private_factor("Independent peer password: ")
    if args.resume:
        private_dir(directory)
        need(pinned_file(directory / "selection.json", args.selection_sha256) == raw,
             "INSTALLED_RESUME_SELECTION")
    else:
        directory.mkdir(mode=0o700)
    with lease(directory / "services.lock"):
        if args.resume:
            need((directory / "native/manifest.json").is_file()
                 and (directory / "admission/signature").is_file(), "INSTALLED_DURABLE_ORIGINAL_REQUIRED")
            generations = list(private_dir(directory / "services").iterdir())
            need(generations and all((entry / "retired.json").is_file() for entry in generations),
                 "INSTALLED_PRIOR_GENERATIONS_MUST_BE_RETIRED")
        else:
            for name in ("desktop", "public-retained", "admission", "history", "issuer", "exchange",
                         "services", "provider-view/q", "p", "q", "r"):
                (directory / name).mkdir(mode=0o700, parents=True, exist_ok=True)
            existing.publish(directory / "selection.json", raw, mode=0o400)
            stage_artifacts(directory, selected, store, build)
        create_runtime(directory, state, memory, args.instance, args.generation)
        try:
            return run_namespace(directory, state, memory, selected, args, factor)
        finally:
            factor.clear()


def devices(proc):
    return [line.split(":", 1)[0].strip() for line in (proc / "net/dev").read_text().splitlines() if ":" in line]


def logical_layout():
    s18.ROOT, s18.HISTORY, s18.NATIVE = ROOT, HISTORY, NATIVE


def install_descriptor(history, selected, issuer, origin):
    public = ROOT / "public-retained"
    for name in ("pndr-local-authorization.json", "engine-genesis.json"):
        existing.publish(public / name, existing.owner_file(NATIVE / name, 1 << 25), mode=0o400)
    shutil.copytree(NATIVE / "profile", public / "profile")
    manifest = s18.append_history(history, public / "history", 10)
    path = public / "installation.json"
    write_json(path, {
        "schema": DESCRIPTOR, "instance_id_hex": selected["instance_id_hex"],
        "bootstrap_permit_sha256": digest(public / "pndr-local-authorization.json"),
        "history_manifest_sha256": digest(manifest), "history_tip_hash": history.checkpoint_hash(10),
        "history_helper": selected["history_helper"], "admission_public_key": issuer,
        "clock_seconds": origin, "initial_action_seconds": selected["initial_action_seconds"],
        "funded_until": origin + selected["initial_action_seconds"],
    })
    return path


def private_factor(prompt):
    if sys.stdin.isatty():
        raw = getpass.getpass(prompt).encode() + b"\n"
    else:
        info = os.fstat(sys.stdin.fileno())
        need(stat.S_ISFIFO(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and info.st_nlink == 1 and not info.st_mode & 0o077), "INSTALLED_PASSWORD_REQUIRES_PRIVATE_STDIN")
        raw = sys.stdin.buffer.readline(1026)
    need(raw.endswith(b"\n") and 2 <= len(raw) <= 1025, "INSTALLED_PASSWORD_INPUT_BOUND")
    return bytearray(raw)


def send_input(process, raw, *, close=True):
    process.stdin.write(raw)
    process.stdin.flush()
    if close:
        process.stdin.close()
        process.stdin = None


def closed_child(command, state, label, *, scope=None, stdin=subprocess.DEVNULL):
    argv = [str(argument) for argument in command]
    if scope is not None:
        hide = {
            "peer": ("issuer", "desktop", "runtime/account", "runtime/relay"),
            "provider": ("issuer", "desktop", "custody", "native", "runtime"),
            "issuer": ("desktop", "custody", "runtime"),
            "audit": ("issuer", "desktop", "custody", "runtime"),
            "installed-owner": ("issuer", "custody"),
        }[scope]
        bubble = ["/usr/bin/bwrap", "--die-with-parent", "--ro-bind", "/", "/",
                  "--bind", str(ROOT), str(ROOT), "--proc", "/proc", "--dev", "/dev"]
        for name in hide:
            bubble += ["--perms", "0700", "--tmpfs", str(ROOT / name), "--remount-ro", str(ROOT / name)]
        if scope in ("peer", "installed-owner"):
            scratch = "peer-work" if scope == "peer" else "owner-work"
            bubble += ["--bind", f"/tmp/installed-generation/{scratch}", str(ROOT / "runtime/work")]
        argv = [*bubble, "--", *argv]
    with (state / f"{label}.log").open("xb") as output:
        return subprocess.Popen(argv, stdin=stdin, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)


def provider_identity(process):
    # Bubblewrap can leave an exec monitor. Signal the exact Python owner,
    # which joins its durable provider children and unlinks its aliases.
    python = Path("/usr/bin/python3").resolve(strict=True)
    expected = [bytes(python), b"-B", bytes(ISSUER), b"provider"]
    alias = [b"/usr/bin/python3", *expected[1:]]
    pending = [process.pid]
    for _ in range(32):
        if not pending:
            break
        pid = pending.pop()
        proc = Path(f"/proc/{pid}")
        try:
            argv = (proc / "cmdline").read_bytes().split(b"\0")
            if argv[:4] in (expected, alias) and Path(os.readlink(proc / "exe")) == python:
                return existing.proc_identity(pid)
            pending.extend(int(child) for child in (proc / "task" / str(pid) / "children").read_text().split())
        except (FileNotFoundError, ProcessLookupError):
            continue
    raise RuntimeError("INSTALLED_EXACT_PROVIDER_SUPERVISOR_REQUIRED")


class Network:
    def __init__(self, state, selected, expected, resume):
        self.state, self.selected, self.expected, self.resume = state, selected, expected, resume
        self.requests = state / "requests"
        self.peer = Path(selected["executable"]["path"])
        self.provider_process = None
        self.provider_identity = None
        self.native_run = None
        self.authority = None
        self.consensus_active = False
        self.peer_process = None
        self.pin_process = None
        self.pin_height = 0
        self.peer_height = 0
        self.onward_checked_height = 0
        self.prepared = False
        self.factor_reads = {}

    def run_issuer(self, name, *args, label=None, scope="issuer", wait=True):
        if wait and self.pin_process is not None:
            self.wait(self.pin_process, "INSTALLED_INDEPENDENT_PIN_ISSUANCE", observe=False)
            self.pin_process = None
        process = closed_child(["/usr/bin/python3", "-B", ISSUER, name, *args],
                               self.state, label or f"issuer-{name}", scope=scope)
        if wait:
            self.wait(process, f"INSTALLED_{name.upper()}", update_pin=False)
        return process

    def peer_job(self, phase, *args, label=None, scope="peer", stdin=subprocess.DEVNULL):
        return closed_child([self.peer, ROOT / "selection.json", "--phase", phase, *args],
                            self.state, label or f"peer-{phase}", scope=scope, stdin=stdin)

    def wait(self, process, label, *, observe=True, update_pin=True):
        while process.poll() is None:
            if observe and self.consensus_active:
                self.tick(pin=update_pin)
            time.sleep(0.2)
        need(process.returncode == 0, label)

    def owner_peer(self, phase, factor, *args, label=None):
        process = self.peer_job(phase, *args, label=label, stdin=subprocess.PIPE)
        send_input(process, factor)
        self.wait(process, f"INSTALLED_{phase.upper().replace('-', '_')}")

    def initialize_lab(self, ctl, lab, factor):
        if not self.resume:
            # The native peer owns creation of the fresh custody directory.
            # Its actual directory must exist before issuer isolation masks it.
            self.owner_peer("identity", factor)
        self.run_issuer("issuer-init", label="issuer-identity")
        self.issuer = (self.state / "issuer-identity.log").read_text().strip()
        need(SHA.fullmatch(self.issuer), "INSTALLED_ISSUER_IDENTITY")
        if not self.resume:
            base_plan = ctl.make_plan(lab, self.selected, wallet=Path(self.selected["wallet"]["path"]),
                                     binding_schema=BINDING, runtime_roles=ROLES)
            plan = read(base_plan)
            binding = plan["dpos_s06_binding"]
            del binding["restored_owner_root"]
            binding["workers"]["current_discovery"] = {
                **self.selected["initial_receiver_worker"], "abi": "pndr-current-discovery-request-file-v1",
            }
            binding["owners"][1].update(owner_root=str(ROOT / "desktop/source/account"), owner_key_hex=self.issuer)
            installed_plan = ROOT / "installed-plan.json"
            write_json(installed_plan, plan)
            ctl.invoke(lab, ["/usr/bin/python3", "-B", SOURCE / "scripts/cec-lab", "init", "--run", NATIVE,
                             "--input", installed_plan, "--artifact-store", ROOT / "artifact-store",
                             "--artifact-build", self.selected["artifact_build"], "--engine-guard-candidate",
                             self.selected["guard_candidate"]], "native-init", 2400)
        self.plan = read(ROOT / "installed-plan.json")
        self.runner = NATIVE / "bin/cec-lab-driver.py"
        self.lab = ctl.load("installed_frozen_lab", self.runner)
        self.native_run = self.lab.Run(NATIVE)
        self.history = ctl.History(self.lab, self.native_run)
        permit = self.history.manifest
        need(permit["schema_version"] == AUTHORIZATION and permit["pndr_binding"] == self.plan["dpos_s06_binding"]
             and permit["local_profile_hex"] == ctl.LOCAL_PROFILE
             and self.native_run.manifest["resources"]["checkpoint_interval_ms"] == 12_000,
             "INSTALLED_AUTHENTICATED_NATIVE_PROFILE")
        self.authority = ctl.FinancialAuthority(self.lab, self.native_run, permit)
        self.ready = s18.s13.LiveReadiness("Installed")
        self.ctl = ctl

    def start_consensus(self, label):
        process = closed_child(["/usr/bin/python3", "-B", self.runner, "start", "--run", NATIVE],
                               self.state, label)
        deadline = time.monotonic() + 600
        while process.poll() is None:
            self.authority.tick()
            need(time.monotonic() < deadline, "INSTALLED_GUARDED_START_TIMEOUT")
            time.sleep(0.25)
        need(process.returncode == 0, "INSTALLED_GUARDED_NATIVE_START")
        self.consensus_active = True

    def observe_height(self, target):
        deadline = time.monotonic() + 180
        while self.history.last < target:
            self.tick(pin=False)
            need(time.monotonic() < deadline, "INSTALLED_FRESH_SIGNED_HISTORY")
            if self.history.last < target:
                time.sleep(0.25)

    def observe_signed(self, height, label):
        path = self.ctl.invoke(self.lab, [self.native_run.binary("generator"), "__replay",
                                       NATIVE, HISTORY, height], label, 180)
        result = read(path)
        need(result["height"] == height and result["native_tip_hex"] == self.history.checkpoint_hash(height)
             and result["state_hash_hex"] == self.history.checkpoint_state(height)
             and result["monetary_records_complete"], "INSTALLED_REPLAY_AND_CUT")
        return path, result

    def start_or_reopen(self, factor):
        self.start_consensus("native-start")
        if self.resume:
            self.origin = int.from_bytes(existing.owner_file(ROOT / "funding-origin", 8), "big")
            self.descriptor = ROOT / "public-retained/installation.json"
            selected = read(self.descriptor)
            need(selected["instance_id_hex"] == self.selected["instance_id_hex"]
                 and selected["admission_public_key"] == self.issuer
                 and selected["clock_seconds"] == self.origin, "INSTALLED_ORIGINAL_LAUNCH_CONTEXT")
            prior = self.history.retained
            self.observe_height(prior + 2)
            self.observe_signed(prior + 1, "authenticate-recreated-consensus")
        else:
            self.history.progress(self.authority, readiness=self.ready)
            initial_counters = self.history.monetary_counts()
            need(initial_counters == s18.s07.expected_counters(0), "INSTALLED_ZERO_ADMISSIONS_BEFORE_SETUP")
            self.origin = int(time.time())
            existing.publish(ROOT / "funding-origin", self.origin.to_bytes(8, "big"), mode=0o600)
            self.write_clock()
            self.descriptor = install_descriptor(self.history, self.selected, self.issuer, self.origin)
            self.owner_peer("gui-s18-stage", factor)
            existing.publish(ROOT / "provider-setup-plan", s18.provider_plan(self.selected["workers"]["archive"]))
        self.write_clock()
        self.descriptor_sha = digest(self.descriptor)
        self.issuer_trust = ("--selection-sha256", self.descriptor_sha, "--issuer-public-key", self.issuer,
                             "--instance-id", self.selected["instance_id_hex"], "--workers", ROOT / "selection.json",
                             "--workers-sha256", self.expected)
        write_json(self.state / "bringup.json", {
            "schema": "cec-wallet-installed-bringup-v1", "source": self.selected["source"],
            "instance_id_hex": self.selected["instance_id_hex"], "generation": self.state.name,
            "installation_sha256": self.descriptor_sha, "issuer_public_key": self.issuer,
            "wallet_term_start": self.origin,
            "wallet_term_end": self.origin + self.selected["initial_action_seconds"],
            "signed_height": self.history.last, "signed_hash": self.history.checkpoint_hash(self.history.last),
            "native_run_id": self.native_run.manifest["run_id"], "recreated": self.resume,
        })
        if self.resume:
            self.owner_peer("installed-stage-retained", factor)
            write_json(self.state / "peer-restaged.json", {
                "selection_sha256": self.expected, "generation": self.state.name,
                "log_sha256": digest(self.state / "peer-installed-stage-retained.log"),
            })
        self.prepared = True

    def write_clock(self):
        if not hasattr(self, "origin"):
            return
        now = int(time.time())
        need(now >= self.origin, "INSTALLED_CLOCK_ROLLBACK")
        fd = os.open(ROOT / "clock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            need(os.pwrite(fd, now.to_bytes(8, "big"), 0) == 8, "INSTALLED_CLOCK_WRITE")
        finally:
            os.close(fd)

    def tick(self, *, pin=True):
        self.write_clock()
        if not self.consensus_active:
            return
        self.authority.tick()
        height = self.ready(self.history)
        if height is not None:
            self.history.advance(height - 1)
        if self.prepared:
            self.publish_peer_anchor()
            if pin and (self.state / "admitted.json").exists():
                self.refresh_pin()

    def publish_peer_anchor(self):
        height = self.history.last
        if height > self.peer_height and height >= 11 and self.history.fresh_successor(height):
            self.history.save_pin(height)
            write_json(ROOT / "peer-anchor.json", height, replace=True)
            self.peer_height = height

    def refresh_pin(self):
        if self.pin_process is not None:
            if self.pin_process.poll() is None:
                return
            need(self.pin_process.returncode == 0, "INSTALLED_INDEPENDENT_PIN_ISSUANCE")
            self.pin_process = None
        height = self.history.last
        if height < 11 or height <= self.pin_height:
            return
        if not self.history.fresh_successor(height):
            return
        successor = ROOT / "admission/managed-successor-01.json"
        expires = (read(successor)["valid_until"] if successor.exists()
                   else self.origin + self.selected["initial_action_seconds"])
        if int(time.time()) >= expires:
            return
        self.history.save_pin(height)
        pin = NATIVE / f"independent-pin-{height}.json"
        self.pin_process = self.run_issuer(
            "pin", *self.issuer_trust, "--pin-file", pin, "--pin-sha256", digest(pin),
            label=f"issuer-pin-{height}", wait=False)
        self.pin_height = height

    def start_provider(self):
        setup = ROOT / "w/q/setup-admission"
        if self.provider_process is None and setup.is_file():
            driver = self.selected["workers"]["coordinator"]
            self.provider_process = self.run_issuer(
                "provider", "--plan-sha256", digest(ROOT / "provider-setup-plan"),
                "--coordinator", driver["path"], "--coordinator-sha256", driver["sha256_hex"],
                label="provider", scope="provider", wait=False)
        if self.provider_process is None:
            return
        need(self.provider_process.poll() is None, "INSTALLED_PROVIDER_EXITED")
        if (self.state / "admitted.json").exists():
            return
        if not all((ROOT / name / "c.sock").is_socket() for name in ROLES):
            return
        if not all((ROOT / "provider-view/q" / name).is_socket() for name in SOCKETS):
            return
        self.provider_identity = provider_identity(self.provider_process)
        route = "reproject" if self.resume else "admit"
        self.run_issuer(route, *self.issuer_trust)
        identity = (self.state / f"issuer-{route}.log").read_text().strip()
        need(SHA.fullmatch(identity), "INSTALLED_ADMISSION_IDENTITY")
        self.proposal = identity
        signature = ROOT / "admission/signature"
        write_json(self.state / "admitted.json", {"installation_sha256": self.descriptor_sha,
                   "admission_signature_sha256": digest(signature), "admission_sha256": identity, "recreated": self.resume})

    def initial_review(self):
        if self.resume or (ROOT / "exchange/initial-review.json").exists():
            return
        if not (self.state / "admitted.json").exists() or not (ROOT / "admission/current-pin.json").exists():
            return
        process = self.peer_job("installed-provider-horizon", label="provider-horizon")
        self.wait(process, "INSTALLED_AUTHENTICATED_PROVIDER_HORIZON")
        proof = read(self.state / "provider-horizon.log")
        provider = proof["q"]
        need(proof["origin"] == self.origin and len(provider["prepaid"]) == 2
             and proof["capacity_id_hex"] == self.history.manifest["pndr_binding"]["capacity_id_hex"]
             and self.origin + self.selected["funded_seconds"] < proof["min_max_funded_until"],
             "INSTALLED_PROVIDER_HEADROOM")
        write_json(ROOT / "exchange/initial-review.json", {
            "not_before": self.origin, "valid_until": self.origin + self.selected["initial_action_seconds"],
            "provider_funded_until": provider["max_funded_until"], "provider_prepaid_units": provider["prepaid"],
            "proposal_sha256": self.proposal,
        })

    def repeat_enrollment(self):
        recorded = self.state / "repeated-enrollment.json"
        request = self.requests / "replay-enrollment.json"
        if not request.exists() or recorded.exists():
            return
        crossed = read(request)["crossed_instance"]
        need(SHA.fullmatch(crossed) and crossed != self.selected["instance_id_hex"]
             and not self.resume and (self.state / "admitted.json").exists(), "INSTALLED_CROSSED_REQUEST_CONTEXT")
        self.run_issuer("admit", *self.issuer_trust, label="issuer-repeat-admit")
        identity = (self.state / "issuer-repeat-admit.log").read_text().strip()
        need(identity == self.proposal, "INSTALLED_REPEATED_ADMISSION_CHANGED")
        args = list(self.issuer_trust)
        args[args.index("--instance-id") + 1] = crossed
        process = self.run_issuer("admit", *args, label="issuer-refused-crossing", wait=False)
        while process.poll() is None:
            self.tick(pin=False)
            time.sleep(0.05)
        need(process.returncode != 0 and "INDEPENDENT_ISSUER_OR_INSTANCE_MISMATCH" in (
            self.state / "issuer-refused-crossing.log").read_text(), "INSTALLED_CROSSED_ENROLLMENT_REFUSAL")
        write_json(recorded, {"admission_sha256": identity, "committed_records": 1, "crossed_refused": True,
                              "separate_issuer_process": True})

    def advance_renewal(self):
        request = self.requests / "renew.json"
        published = ROOT / "exchange/renewal.json"
        if not request.exists() or published.exists():
            return
        due = self.origin + self.selected["initial_action_seconds"]
        until = due + self.selected["successor_seconds"]
        need(not self.resume and self.consensus_active and due <= int(time.time()) < until,
             "INSTALLED_RENEWAL_REQUIRES_EXPIRED_ORIGINAL_AND_LIVE_SUCCESSOR")
        if not (self.state / "resumed-consensus.json").exists():
            return
        successor = ROOT / "admission/managed-successor-01.json"
        signed = read(ROOT / "peer-incoming-settlement.json")
        proof_path = self.state / "provider-horizon.log"
        if not successor.exists():
            fences = self.owner_fences()
            if fences is None:
                return
            fences.close()
            observation_path = ROOT / "peer-incoming-stopped-observation.json"
            observation = read(observation_path)
            height = signed["height"]
            need(type(height) is int and height + 1 < self.history.last
                 and observation["candidate"] == signed["candidate"] and observation["height"] == height
                 and (signed["principal"], signed["fee"]) == (AMOUNTS["funding_atoms"], AMOUNTS["funding_fee_atoms"]),
                 "INSTALLED_EXACT_ORIGINAL_FUNDING_SETTLEMENT")
            audit_path, replay = self.observe_signed(height, "independent-funding-replay")
            effects = replay["monetary_records"]
            need(len(effects) == replay["operation_count"] == 1 and effects[0]["transaction"] == signed["candidate"]
                 and effects[0]["height"] == height and effects[0]["fee"] == 1
                 and replay["collected_fees_atomic"] == "0",
                 "INSTALLED_ONE_INDEPENDENT_SIGNED_FUNDING_EFFECT")
            setup = existing.owner_file(ROOT / "w/q/setup-admission", 160)
            publication = self.state / "renewal-proposal.json"
            policy = {
                "schema": "cec-isolated-linux-managed-term-successor-v1", "version": 1,
                "installation_sha256": self.descriptor_sha, "predecessor_admission_sha256": self.proposal,
                "owner_q": setup[32:64].hex(), "original_q_sha256": setup[64:96].hex(),
                "owner_p": self.history.manifest["pndr_binding"]["owners"][0]["owner_key_hex"],
                "original_p_sha256": digest(ROOT / "w/p/original"),
                "funding_original_id": observation["original"], "funding_request_sha256": observation["request_sha256"],
                "funding_recipient_package_sha256": observation["recipient_package_sha256"],
                "funding_observation_sha256": digest(observation_path), "funding_audit_sha256": digest(audit_path),
                "settled_candidate": signed["candidate"], "settled_height": height,
                "settled_index": effects[0]["index"], "settled_fee": signed["fee"],
                "successor_hash": self.history.checkpoint_hash(height + 1), "not_before": due, "valid_until": until,
            }
            need(signed["signed_successor_hash"] == policy["successor_hash"], "INSTALLED_FUNDING_SUCCESSOR")
            write_json(publication, policy)
            self.run_issuer("renew", *self.issuer_trust, "--proposal", publication,
                            "--proposal-sha256", digest(publication), "--funding-observation", observation_path,
                            "--funding-audit", audit_path, "--provider-proof", proof_path,
                            "--provider-proof-sha256", digest(proof_path))
            self.pin_height = 0
        pin = ROOT / "admission/successor-01-current-pin.json"
        if not pin.is_file():
            return
        policy = read(successor)
        initial = read(ROOT / "exchange/initial-review.json")
        funded = read(ROOT / "exchange/funded.json")
        peer_path = ROOT / "peer-receiving.json"
        peer = read(peer_path)
        need(peer["valid_until"] > policy["valid_until"] and peer["destination"] == policy["owner_p"],
             "INSTALLED_RETAINED_PEER_CONTACT_IS_NOT_CURRENT")
        write_json(published, {
            "schema": "cec-wallet-installed-renewal-review-v1",
            "authorization": {field: policy[field] for field in ("not_before", "valid_until", "settled_height")}
            | {"proposal_sha256": digest(successor), "provider_funded_until": initial["provider_funded_until"],
               "provider_prepaid_units": initial["provider_prepaid_units"]},
            "peer_origin": {field: peer[field] for field in ("contact_root", "destination", "bundle_id",
                                                          "delivery_generation", "policy_commitment")}
            | {"package_sha256": digest(peer_path)},
            "funding": {**funded, "audit_sha256": policy["funding_audit_sha256"]}, "peer_receiving": peer,
            "admission_sha256": self.proposal, "successor_pin_sha256": digest(pin),
        })

    def advance_onward_observation(self):
        request = self.requests / "observe-onward.json"
        published = ROOT / "exchange/onward-observed.json"
        if not request.is_file() or published.exists():
            return
        held = read(request)
        discovery = self.state / "onward-cut.json"
        if not discovery.exists():
            if self.history.last < 2 or self.history.last - 1 <= self.onward_checked_height:
                return
            funding = read(ROOT / "peer-incoming-settlement.json")
            for height in range(max(funding["height"] + 1, self.onward_checked_height + 1), self.history.last):
                self.onward_checked_height = height
                block = read(HISTORY / f"block-{height}.json", 1 << 22)
                if not block.get("result", block)["block"]["data"].get("txs"):
                    continue
                audit, replay = self.observe_signed(height, f"independent-onward-replay-{height}")
                effects = replay["monetary_records"]
                if len(effects) == replay["operation_count"] == 1:
                    continue
                need(len(effects) == replay["operation_count"] == 2 and effects[0]["transaction"] == funding["candidate"]
                     and effects[0]["height"] == funding["height"] and effects[1]["height"] == height
                     and all(row["fee"] == 1 and len(row["outputs"]) == 2 and len(row["nullifiers"]) == 1 for row in effects)
                     and replay["collected_fees_atomic"] == "0", "INSTALLED_EXACT_SIGNED_ONWARD_OPERATION")
                write_json(discovery, {"transaction_id": effects[1]["transaction"], "height": height,
                                       "successor_height": height + 1, "successor_hash": self.history.checkpoint_hash(height + 1),
                                       "audit_sha256": digest(audit)})
                break
        intake = ROOT / "peer-onward-intake.json"
        if discovery.exists() and intake.exists() and (self.state / "gui-s18-intake-result.json").exists():
            cut = read(discovery)
            incoming = read(intake)["incoming"]
            result = read(self.state / "gui-s18-intake-result.json")
            peer = read(ROOT / "peer-receiving.json")
            need(result["status"] == "PASS" and incoming["transaction_id_hex"] == cut["transaction_id"]
                 and incoming["availability_cut"] is not None
                 and len(incoming["outputs"]) == 1 and incoming["outputs"][0]["received_height"] == cut["height"]
                 and held["recipient_bundle_id"] == peer["bundle_id"], "INSTALLED_EXACT_PEER_INTAKE")
            write_json(published, {"schema": "cec-wallet-installed-onward-observed-v1", **cut,
                                  "original_id": held["original_id"], "request_sha256": held["request_digest"],
                                  "recipient_bundle_id": peer["bundle_id"], "received_atoms": "10",
                                  "initial_protection": "established", "intake_sha256": digest(intake),
                                  "held_reply_sha256": held["held_reply_sha256"]})

    def projected_factor(self, phase):
        pipe = Path("/tmp/installed-generation") / (phase + ".fifo")
        if phase not in self.factor_reads:
            metadata = pipe.lstat()
            need(stat.S_ISFIFO(metadata.st_mode) and metadata.st_uid == os.getuid()
                 and stat.S_IMODE(metadata.st_mode) == 0o600, "INSTALLED_PRIVATE_FACTOR_PIPE")
            self.factor_reads[phase] = os.open(pipe, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        fd = self.factor_reads[phase]
        try:
            factor = os.read(fd, 1026)
        except BlockingIOError:
            return None
        if not factor:
            return None
        os.close(self.factor_reads.pop(phase))
        pipe.unlink()
        need(factor.endswith(b"\n") and 2 <= len(factor) <= 1025, "INSTALLED_OWNER_FACTOR")
        return bytearray(factor)

    def sign_funding_mandate(self, request, result):
        data = read(request)
        share, = data["arguments"]
        proof = self.state / "provider-horizon.log"
        staged = ROOT / FUNDING_STAGE
        body = ROOT / FUNDING_BODY
        self.authority.tick()
        need(self.history.monetary_counts() == s18.s07.expected_counters(0), "INSTALLED_PREMANDATE_ZERO_ADMISSIONS")
        with lease(ROOT / "custody/p/account/keyring/writer.lock"):
            need(not (ROOT / "custody/p/account/actor.sock").is_socket(),
                 "INSTALLED_STAGED_PAYER_NOT_JOINED")
            self.run_issuer("authorize-initial-funding", *self.issuer_trust,
                            "--generation", self.state.name, "--share-sha256", share,
                            "--request-sha256", digest(request), "--result-sha256", digest(result),
                            "--stage-sha256", digest(staged), "--body-sha256", digest(body),
                            "--provider-proof-sha256", digest(proof))
        signature_sha = (self.state / "issuer-authorize-initial-funding.log").read_text().strip()
        mandate = read(staged)["mandate"]
        need(SHA.fullmatch(signature_sha) and signature_sha == digest(ROOT / FUNDING_SIGNATURE),
             "INSTALLED_SIGNED_MANDATE_SIGNATURE")
        write_json(self.state / FUNDING_READY, {
            "schema": "cec-wallet-installed-signed-funding-v1",
            "selection_sha256": self.expected, "generation": self.state.name,
            "installation_sha256": self.descriptor_sha, "recipient_package_sha256": share,
            "mandate_sha256": digest(body), "mandate_signature_sha256": signature_sha,
            "original": bytes(mandate["original"]).hex(), "workflow_valid_until": mandate["required_until"],
        })

    def dispatch_peer(self, *, allow_new=True):
        if self.peer_process is not None:
            request, process = self.peer_process
            if process.poll() is None:
                permit = self.requests / "approve-funding.json"
                if not allow_new and process.stdin is not None:
                    process.stdin.close()
                    process.stdin = None
                if request.stem == "installed-fund" and permit.is_file() and process.stdin is not None:
                    approval = read(permit)
                    mandate = funding_approval(ROOT, self.state, self.expected)
                    need(approval == {"selection_sha256": self.expected, "generation": self.state.name,
                                      **mandate}, "INSTALLED_EXACT_PEER_REVIEW_APPROVAL")
                    send_input(process, (approval["approval_sha256"] + "\n").encode())
                return
            result = self.state / f"{request.stem}-result.json"
            write_json(result, {
                "selection_sha256": self.expected, "request_sha256": digest(request),
                "status": "PASS" if process.returncode == 0 else "FAIL", "exit": process.returncode,
            })
            self.peer_process = None
            if allow_new and request.stem == "installed-stage-fund" and process.returncode == 0:
                self.sign_funding_mandate(request, result)
        if not allow_new:
            return
        for request in self.requests.glob("*.json"):
            phase = request.stem
            if phase not in PEER_PHASES and phase != "installed-reproject-owner":
                continue
            if (self.state / f"{phase}-result.json").exists():
                continue
            value = read(request)
            need(value["selection_sha256"] == self.expected, "INSTALLED_PEER_SELECTION")
            arguments = value.get("arguments", [])
            need(value["generation"] == self.state.name, "INSTALLED_PEER_GENERATION")
            if phase == "installed-reproject-owner":
                need(self.resume and (self.state / "peer-restaged.json").is_file(),
                     "INSTALLED_REPROJECTION_REQUIRES_RESTAGED_PEERS")
            else:
                need(valid_phase(phase, arguments) and (self.state / "admitted.json").is_file(),
                     "INSTALLED_PEER_ADMITTED_PHASE")
                if phase in ("installed-stage-fund", "installed-fund"):
                    check_funding_phase(ROOT, self.state, self.selected, self.expected, phase, arguments[0])
            owned_q = phase in ("installed-reproject-owner", "installed-accounting", "installed-audit-empty-owner")
            if owned_q:
                arguments = [self.descriptor_sha, self.issuer, self.selected["instance_id_hex"], *arguments]
            if phase in PUBLIC_PEER_PHASES:
                process = self.peer_job(phase, *arguments, scope="audit")
            else:
                factor = self.projected_factor(phase)
                if factor is None:
                    continue
                try:
                    process = self.peer_job(phase, *arguments, scope="installed-owner" if owned_q else "peer",
                                            stdin=subprocess.PIPE)
                    send_input(process, factor, close=phase != "installed-fund")
                finally:
                    factor.clear()
            self.peer_process = request, process
            return

    def owner_fences(self):
        if self.peer_process is not None:
            return None
        fences = ExitStack()
        try:
            fences.enter_context(lease(ROOT / "desktop-launch.lock"))
            for account in ("desktop/source/account", "custody/p/account", "custody/r/account"):
                lock = ROOT / account / "keyring/writer.lock"
                if lock.exists():
                    fences.enter_context(lease(lock))
            if any((ROOT / path).is_socket() for path in (
                    "runtime/account/actor.sock", "desktop/source/account/actor.sock",
                    "custody/p/account/actor.sock", "custody/r/account/actor.sock")):
                fences.close()
                return None
        except BlockingIOError:
            fences.close()
            return None
        except BaseException:
            fences.close()
            raise
        return fences

    def pending_join(self, name):
        path = self.state / f"{name}-waiting-for-owners.json"
        if not path.exists():
            write_json(path, {"status": "WAITING_FOR_NORMAL_OWNER_JOIN"})

    def ship_stop(self, label):
        need(self.native_run is not None, "INSTALLED_NATIVE_OWNER_REQUIRED")
        if self.consensus_active:
            self.tick(pin=False)
        proof = self.native_run.stop()
        need(proof["status"] == "STOPPED" and proof["history_preserved"] and all(
             not self.native_run.check_process(row) for row in self.native_run.processes()),
             "INSTALLED_NATIVE_JOIN")
        self.consensus_active = False
        write_json(self.state / f"{label}.json", proof)
        return proof

    def run(self):
        while True:
            stop = (self.requests / "stop.json").is_file()
            pause = (self.requests / "pause.json").is_file() and not (self.state / "paused.json").is_file()
            self.tick()
            self.dispatch_peer(allow_new=not (stop or pause))
            if stop or pause:
                fences = self.owner_fences()
                if fences is None:
                    self.pending_join("stop" if stop else "pause")
                else:
                    if stop:
                        # Keep the launcher and account locks until guarded
                        # joins are recorded. No inert reopen can race a Stop.
                        return fences
                    with fences:
                        self.ship_stop("paused")
                time.sleep(0.15)
                continue
            self.start_provider()
            self.initial_review()
            self.repeat_enrollment()
            self.advance_renewal()
            self.advance_onward_observation()
            if (self.requests / "resume-consensus.json").is_file() and not (self.state / "resumed-consensus.json").exists():
                need(not self.consensus_active and (self.state / "paused.json").is_file(), "INSTALLED_PAUSED_OWNER_REQUIRED")
                previous = self.history.last
                self.start_consensus("native-resume")
                self.observe_height(previous + 2)
                path, _ = self.observe_signed(previous + 1, "authenticate-resumed-consensus")
                write_json(self.state / "resumed-consensus.json", {
                    "height": self.history.last, "replay_sha256": digest(path),
                })
            time.sleep(0.15)

    def close(self, fences):
        issuer_exit = self.pin_process.wait() if self.pin_process is not None else 0
        if self.peer_process is not None:
            _, process = self.peer_process
            # Close the approval channel to refuse any still-unreviewed
            # operation. A dispatched original gets its native join.
            if process.stdin is not None:
                process.stdin.close()
                process.stdin = None
            process.wait()
            write_json(self.state / "peer-shutdown-join.json", {"exit": process.returncode, "guarded_stop": True})
            self.peer_process = None
        for descriptor in self.factor_reads.values():
            os.close(descriptor)
        if self.native_run is None:
            return
        while fences is None:
            fences = self.owner_fences()
            if fences is None:
                self.pending_join("stop")
                time.sleep(0.15)
        with fences:
            write_json(self.state / "retiring.json", {"status": "GUARDED_ROLE_JOIN"})
            self.join_services(issuer_exit)

    def join_services(self, issuer_exit):
        stopped = self.ship_stop("native-stopped")
        if self.provider_process is not None:
            if self.provider_process.poll() is None:
                identity = self.provider_identity or provider_identity(self.provider_process)
                need(existing.proc_identity(identity["pid"]) == identity, "INSTALLED_PROVIDER_PROCESS_CHANGED")
                os.kill(identity["pid"], signal.SIGTERM)
            need(self.provider_process.wait(timeout=60) == 0, "INSTALLED_PROVIDER_JOIN_FAILED")
        need(not any((ROOT / endpoint / name).is_socket() for endpoint in (*ROLES, "provider-view/q")
                     for name in SOCKETS), "INSTALLED_PROVIDER_SOCKETS_STILL_PRESENT")
        last = self.history.last
        accounting = None
        if last > 1:
            path, replay = self.observe_signed(last - 1, "independent-final-stopped-replay")
            accounting = {"replay_sha256": digest(path), "through": replay["height"],
                          "operation_count": replay["operation_count"]}
        write_json(self.state / "stopped.json", {
            "schema": "cec-wallet-installed-stop-v1", "native": stopped, "issuer_joined": True,
            "issuer_last_exit": issuer_exit,
            "provider_joined": self.provider_process is not None, "owner_writers_joined": True,
            "signed_accounting": accounting, "selection_sha256": self.expected,
        })


def serve(instance, generation, expected, mode):
    _, state, _ = layout(None, instance, generation, hosted=False)
    need(os.getpid() <= 3 and devices(Path("/proc/self")) == ["lo"] and not Path("/home").exists(),
         "INSTALLED_SERVICE_ISOLATION")
    resource = s18.s13.load("installed_service_resource", SOURCE / "scripts/cec_resource_policy.py")
    policy = resource.load_policy()
    selected = json.loads(pinned_file(ROOT / "selection.json", expected))
    need(selected["schema"] == SELECTION and selected["instance_id_hex"] == instance
         and selected["resource_policy"]["sha256_hex"] == policy["config_sha256"],
         "INSTALLED_SERVICE_SOURCE_SELECTION")
    envelope = resource.cpu_envelope(policy)
    resource.apply_cpu_envelope(envelope, policy)
    write_json(state / "namespace-ready.json", {"resource_config": policy["config_sha256"],
                                               "cpu_count": envelope["effective_cpu_threads"]})
    logical_layout()
    ctl = s18.s07.load_controller()
    ctl.ROOT, ctl.NATIVE, ctl.HISTORY, ctl.RECORD, ctl.PRIOR_REPLAY = ROOT, NATIVE, HISTORY, state, None
    ctl.FUNDED_SECONDS = selected["funded_seconds"]
    lab = s18.s13.load("installed_service_lab", SOURCE / "scripts/cec-lab")
    network = Network(state, selected, expected, mode == "resume")
    fences = None
    try:
        factor = bytearray(sys.stdin.buffer.readline(1026))
        need(factor.endswith(b"\n") and 2 <= len(factor) <= 1025, "INSTALLED_PEER_FACTOR_BOUND")
        try:
            network.initialize_lab(ctl, lab, factor)
            network.start_or_reopen(factor)
        finally:
            factor.clear()
        fences = network.run()
    finally:
        try:
            network.close(fences)
        finally:
            if network.authority is not None:
                network.authority.stop()


def valid_phase(phase, values):
    return phase in PEER_PHASES and len(values) == len(PEER_PHASES[phase]) and all(
        grammar.fullmatch(value) for grammar, value in zip(PEER_PHASES[phase], values, strict=True))


def check_funding_phase(directory, state, selected, expected, phase, share):
    bringup = read(state / "bringup.json")
    need(selected["funding_authorized"] is True and not bringup["recreated"]
         and bringup["wallet_term_start"] <= int(time.time()) < bringup["wallet_term_end"]
         and not (directory / "peer-incoming-original.json").exists(),
         "INSTALLED_INITIAL_FUNDING_SCOPE")
    pinned_file(directory / "exchange/receiving-share.bin", share, 32768)
    if phase == "installed-stage-fund":
        need((state / "gui-s18-protect-peer-result.json").is_file()
             and read(state / "gui-s18-protect-peer-result.json")["status"] == "PASS"
             and (state / "provider-horizon.log").is_file(), "INSTALLED_INITIAL_PAYER_NOT_PROTECTED")
    else:
        ready = signed_funding(directory, state, expected)
        need(ready["recipient_package_sha256"] == share, "INSTALLED_FUNDING_SHARE_CHANGED")


def signed_funding(directory, state, expected):
    need((state / FUNDING_READY).is_file(), "INSTALLED_SIGNED_MANDATE_REQUIRED")
    ready = read(state / FUNDING_READY)
    need(ready["schema"] == "cec-wallet-installed-signed-funding-v1"
         and ready["selection_sha256"] == expected and ready["generation"] == state.name
         and ready["installation_sha256"] == read(state / "bringup.json")["installation_sha256"]
         and ready["workflow_valid_until"] == read(state / "bringup.json")["wallet_term_end"]
         and SHA.fullmatch(ready["mandate_sha256"]) and SHA.fullmatch(ready["mandate_signature_sha256"])
         and ORIGINAL.fullmatch(ready["original"])
         and ready["mandate_sha256"] == digest(directory / FUNDING_BODY)
         and ready["mandate_signature_sha256"] == digest(directory / FUNDING_SIGNATURE),
         "INSTALLED_SIGNED_MANDATE_CHANGED")
    return ready


def funding_approval(directory, state, expected):
    mandate = read(directory / "installed-peer-approval-request.json")
    ready = signed_funding(directory, state, expected)
    fields = ("installation_sha256", "mandate_sha256", "mandate_signature_sha256",
              "recipient_package_sha256", "original", "workflow_valid_until")
    review = digest(directory / "peer-incoming-review.json")
    approval = hashlib.sha256(
        FUNDING_APPROVAL_TAG + bytes.fromhex(review) + bytes.fromhex(ready["mandate_sha256"])
        + bytes.fromhex(ready["mandate_signature_sha256"]) + ready["workflow_valid_until"].to_bytes(8, "big")
    ).hexdigest()
    need(mandate["schema"] == "cec-wallet-installed-peer-approval-request-v1"
         and mandate["selection_sha256"] == expected
         and all(mandate[field] == ready[field] for field in fields)
         and mandate["native_review_sha256"] == review and mandate["approval_sha256"] == approval
         and (mandate["principal"], mandate["fee"]) == (50, 1)
         and int(time.time()) < mandate["expires"] <= ready["workflow_valid_until"],
         "INSTALLED_EXACT_PEER_REVIEW_APPROVAL")
    return {"approval_sha256": approval, "native_review_sha256": review,
            **{field: ready[field] for field in fields}}


def request(args):
    directory, state, memory = layout(args.base, args.instance, args.generation)
    private_dir(state)
    live = read(state / "namespace.json")
    need(not (state / "retiring.json").exists()
         and all(live[name] == value for name, value in existing.proc_identity(live["pid"]).items())
         and live["instance_id_hex"] == args.instance and live["generation"] == args.generation,
         "INSTALLED_EXACT_LIVE_GENERATION")
    expected = digest(directory / "selection.json")
    data = {"selection_sha256": expected, "generation": args.generation}
    phase = args.command
    if phase == "resume-consensus":
        need((state / "paused.json").is_file(), "INSTALLED_PAUSED_OWNER_REQUIRED")
    if phase == "renew":
        need((state / "resumed-consensus.json").is_file()
             and int(time.time()) >= read(state / "bringup.json")["wallet_term_end"],
             "INSTALLED_RENEWAL_REQUIRES_EXPIRED_ORIGINAL_AND_FRESH_CONSENSUS")
    factor = None
    if phase == "peer":
        phase = args.phase
        need(valid_phase(phase, args.arguments), "INSTALLED_PEER_PHASE_ARGUMENTS")
        need((state / "admitted.json").is_file(), "INSTALLED_PEER_ADMITTED_PHASE")
        if phase in ("installed-stage-fund", "installed-fund"):
            selected = json.loads(pinned_file(directory / "selection.json", expected))
            check_funding_phase(directory, state, selected, expected, phase, args.arguments[0])
        data["arguments"] = args.arguments
        if phase not in PUBLIC_PEER_PHASES:
            factor = private_factor("Protected owner password: ")
    elif phase == "approve-funding":
        mandate = funding_approval(directory, state, expected)
        need(SHA.fullmatch(args.approval_sha256) and args.approval_sha256 == mandate["approval_sha256"]
             and (state / "requests/installed-fund.json").is_file()
             and not (state / "installed-fund-result.json").exists(), "INSTALLED_PEER_APPROVAL_DIGEST")
        data.update(mandate)
    elif phase == "reproject-owner":
        need(read(state / "bringup.json")["recreated"] and (state / "peer-restaged.json").is_file(),
             "INSTALLED_REPROJECTION_REQUIRES_RESTAGED_PEERS")
        restaged = read(state / "peer-restaged.json")
        need(restaged["selection_sha256"] == expected and restaged["generation"] == args.generation,
             "INSTALLED_RESTAGED_PEER_GENERATION")
        phase = "installed-reproject-owner"
        factor = private_factor("Installed wallet password: ")
    elif phase == "observe-onward":
        raw = pinned_file(args.held, args.held_sha256, maximum=65536)
        held = json.loads(raw)
        need(held["state"] == "accepted" and held["boundary"] == HELD_BOUNDARY
             and ORIGINAL.fullmatch(held["original_id"]) and SHA.fullmatch(held["recipient_bundle_id"])
             and SHA.fullmatch(held["request_digest"]) and SHA.fullmatch(held["review_sha256"]),
             "INSTALLED_GENUINE_HELD_REPLY")
        data.update({name: held[name] for name in ("original_id", "request_digest", "recipient_bundle_id",
                                                  "review_sha256", "boundary")})
        data["held_reply_sha256"] = args.held_sha256
    elif phase == "replay-enrollment":
        need(SHA.fullmatch(args.crossed_instance) and args.crossed_instance != args.instance,
             "INSTALLED_CROSSED_INSTANCE_ID")
        data["crossed_instance"] = args.crossed_instance
    try:
        if factor is not None:
            private_dir(memory)
            pipe = memory / (phase + ".fifo")
            os.mkfifo(pipe, 0o600)
        write_json(state / "requests" / (phase + ".json"), data)
        if factor is not None:
            # The service holds its read descriptor after seeing the exact
            # request; the password exists only in the one-way private pipe.
            deadline = time.monotonic() + 30
            while True:
                try:
                    fd = os.open(pipe, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                except OSError as error:
                    need(error.errno in (errno.ENXIO, errno.ENOENT)
                         and time.monotonic() < deadline, "INSTALLED_PASSWORD_HANDOFF_TIMEOUT")
                    time.sleep(0.05)
                    continue
                try:
                    need(os.write(fd, factor) == len(factor), "INSTALLED_PASSWORD_HANDOFF")
                    break
                finally:
                    os.close(fd)
    finally:
        if factor is not None:
            factor.clear()


def retire(args):
    directory, state, memory = layout(args.base, args.instance, args.generation)
    private_dir(state)
    # The issuer publisher uses a unique private staging file and an atomic
    # no-replace rename. An interrupted publish cannot leave a second link.
    publish = __import__("wallet-installed-services").publish
    with lease(directory / "services.lock"):
        stopped_bytes = existing.owner_file(state / "stopped.json", 1 << 20)
        stopped = json.loads(stopped_bytes)
        need(stopped["schema"] == "cec-wallet-installed-stop-v1" and stopped["owner_writers_joined"]
             and stopped["native"]["status"] == "STOPPED" and stopped["native"]["history_preserved"],
             "INSTALLED_GUARDED_RETIREMENT")
        namespace = read(state / "namespace.json")
        try:
            observed = existing.proc_identity(namespace["pid"])
        except (FileNotFoundError, ProcessLookupError):
            observed = None
        need(observed is None or observed["start_ticks"] != namespace["start_ticks"]
             or observed["boot_id"] != namespace["boot_id"], "INSTALLED_NAMESPACE_STILL_LIVE")
        runtime_bytes = existing.owner_file(state / "runtime.json", 1 << 20)
        receipt = json.loads(runtime_bytes)
        need(receipt["schema"] == "cec-wallet-installed-runtime-v1" and receipt["root"] == str(memory)
             and receipt["instance_id_hex"] == args.instance and receipt["generation"] == args.generation,
             "INSTALLED_EXACT_EPHEMERAL_BACKING")
        hashes = {"runtime_sha256": hashlib.sha256(runtime_bytes).hexdigest(),
                  "stopped_sha256": hashlib.sha256(stopped_bytes).hexdigest()}
        intent_path = state / "retirement-intent.json"
        intent = {"schema": "cec-wallet-installed-retirement-intent-v1", **hashes}
        retired_path = state / "retired.json"
        retired = {"schema": "cec-wallet-installed-retired-runtime-v1", **hashes}

        intent_exists = os.path.lexists(intent_path)
        if intent_exists:
            need(existing.owner_file(intent_path, 1024) == encoded(intent), "INSTALLED_RETIREMENT_INTENT_CHANGED")
        try:
            backing = memory.lstat()
        except FileNotFoundError:
            backing = None
        if backing is None:
            need(intent_exists, "INSTALLED_RETIREMENT_INTENT_REQUIRED")
            # Removal may have completed before the final receipt was written.
            # The durable intent permits only this original retirement.
            if os.path.lexists(retired_path):
                need(existing.owner_file(retired_path, 1024) == encoded(retired),
                     "INSTALLED_RETIREMENT_RECEIPT_CHANGED")
                fsync_dir(state)
                return
        else:
            need(not os.path.lexists(retired_path), "INSTALLED_RETIRED_BACKING_REAPPEARED")
            private_dir(memory)
            identity = (receipt["device"], receipt["inode"])
            need((backing.st_dev, backing.st_ino) == identity, "INSTALLED_EXACT_EPHEMERAL_BACKING")
            need(not any(path.is_socket() for path in memory.rglob("*")), "INSTALLED_EPHEMERAL_SOCKET_REMAINS")
            need(shutil.rmtree.avoids_symlink_attacks, "INSTALLED_SAFE_PRIVATE_RETIREMENT")
            if intent_exists:
                fsync_dir(state)
            else:
                publish(intent_path, encoded(intent))
            current = private_dir(memory).lstat()
            need((current.st_dev, current.st_ino) == identity, "INSTALLED_EXACT_EPHEMERAL_BACKING")
            shutil.rmtree(memory)
        publish(retired_path, encoded(retired))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("start", "stop", "retire", "pause", "resume-consensus", "peer", "approve-funding",
                    "reproject-owner", "renew", "observe-onward", "replay-enrollment"):
        child = commands.add_parser(command)
        child.add_argument("--base", type=Path, required=True)
        child.add_argument("--instance", required=True)
        child.add_argument("--generation", required=True)
        if command == "start":
            child.add_argument("--selection", type=Path, required=True)
            child.add_argument("--selection-sha256", required=True)
            child.add_argument("--resume", action="store_true")
        if command == "peer":
            child.add_argument("--phase", choices=PEER_PHASES, required=True)
            child.add_argument("arguments", nargs="*")
        if command == "approve-funding":
            child.add_argument("--approval-sha256", required=True)
        if command == "observe-onward":
            child.add_argument("--held", type=Path, required=True)
            child.add_argument("--held-sha256", required=True)
        if command == "replay-enrollment":
            child.add_argument("--crossed-instance", required=True)
    inside = commands.add_parser("_serve")
    inside.add_argument("instance")
    inside.add_argument("generation")
    inside.add_argument("selection")
    inside.add_argument("mode", choices=("new", "resume"))
    args = parser.parse_args()
    if args.command == "start":
        return start(args)
    if args.command == "_serve":
        return serve(args.instance, args.generation, args.selection, args.mode)
    if args.command == "retire":
        return retire(args)
    return request(args)


if __name__ == "__main__":
    raise SystemExit(main())
