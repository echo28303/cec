#!/usr/bin/env python3
"""Prepare an inactive S02-profile loopback run and exercise S02 or S03."""

import argparse
from datetime import datetime
import errno
from functools import partial
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import platform
import socket
import struct
import subprocess
import tempfile
import time

from dpos_resource_sample import process_group, storage

CHECKOUT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, CHECKOUT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s01 = load_module("s01", "scripts/dpos-s01.py")
build = load_module("s02_build", "scripts/dpos-s02-build.py")
a8, a7 = s01.a8, s01.a7
artifacts, need, read, save, digest = s01.artifacts, s01.need, s01.read, s01.save, s01.digest
ROOTS = CHECKOUT / ".local/dpos-s02"
SELECTION = "cec-dpos-s02-selection-v1"
NETWORK = "cec-dpos-s02-native-loopback-v1"
FEE_FIXTURE = "dpos_s02_fee_fixture::live_fee_phase"
PROTECTED_FIXTURE = "dpos_s02_fee_fixture::protected::phase"


def root_path(name):
    need(artifacts.NAME.fullmatch(name), "S02_SELECTION_NAME")
    return artifacts.canonical(ROOTS / name)


def load_build(selection, retained_controller=None, coordinator_recovery=False):
    need(artifacts.HEX.fullmatch(selection), "S02_EXACT_BUILD_ID")
    store = artifacts.Store(create=False)
    build_id, selected = store.select(selection)
    roles = selected["roles"]
    provenance = selected["provenance"]
    need(set(roles) == {"engine", "guard", "helper", "node", "fixture", "owner", "archive"},
         "S02_BUILD_ROLE_SET")
    boundary = build.RECOVERY_BOUNDARY if coordinator_recovery else "DPOS-S02"
    need(provenance["boundary"] == boundary and provenance["profile"] == build.PROFILE,
         "S02_BUILD_PROFILE")
    if coordinator_recovery:
        need(provenance["rust"]["source"] == build.build.rust_inputs(), "S03_NATIVE_BUILD_SOURCE")
    engine = read(CHECKOUT / "artifacts/abci-engine-lock.json")["engine"]["binary_sha256"]
    observer = read(CHECKOUT / build.OBSERVER_LOCK)
    need(roles["engine"]["sha256"] == engine and roles["helper"]["sha256"] == observer["binary_sha256"]
         and observer["capability"] == build.CAPABILITY, "S02_NATIVE_ROLE_PIN")
    runner = build.RUNNER + ("scripts/dpos-s01.py", "scripts/dpos-b10-a8.py", "scripts/dpos-b10-a7.py",
                             "scripts/cec_artifacts.py")
    if coordinator_recovery:
        runner += build.RECOVERY_RUNNER
    for name in runner:
        expected = provenance["selected_source_sha256"][name]
        if retained_controller is not None and name == "scripts/dpos-s02.py":
            need(expected == retained_controller, "S02_RETAINED_CONTROLLER_PIN")
        elif retained_controller is None or name not in {"scripts/cec_artifacts.py", "scripts/dpos-s02-build.py"}:
            need(digest(CHECKOUT / name) == expected, "S02_CONTROLLER_CHANGED_" + name)
    return store, build_id, selected


def protected_view(root, coordinator_recovery=False):
    record = read(root / "protected-view.json")
    view = Path(record["path"])
    info = view.lstat()
    prefix = "cec-s03-protected-" if coordinator_recovery else "cec-s02-protected-"
    need(record["filesystem"] == "tmpfs" and view == view.resolve(strict=True)
         and view.parent == Path("/dev/shm") and view.name.startswith(prefix)
         and view.is_dir() and info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o700,
         "S02_RETAINED_PROTECTED_VIEW")
    if coordinator_recovery:
        need((record["device"], record["inode"]) == (info.st_dev, info.st_ino)
             and info.st_dev == view.parent.stat().st_dev, "S03_RETAINED_PROTECTED_VIEW")
    return view


def protected_replay_scratch(root):
    # This leaf stores independently reconstructed public history. The
    # permit's free-space floor applies here as it does to native replay.
    path = root / "owner-replay-scratch"
    if not path.exists():
        a8.b07.private_directory(path)
    info = path.lstat()
    need(path == path.resolve(strict=True) and path.is_dir() and info.st_uid == os.getuid()
         and info.st_mode & 0o777 == 0o700 and info.st_dev == root.stat().st_dev,
         "S02_PRIVATE_PUBLIC_REPLAY_SCRATCH")
    return path


def stopped_protected_view(root):
    view = protected_view(root, coordinator_recovery=True)
    for relative in ("p/c.sock", "p/sa/m.sock", "p/sb/m.sock"):
        with socket.socket(socket.AF_UNIX) as listener:
            listener.settimeout(2)
            result = listener.connect_ex(str(view / relative))
            need(result in {errno.ENOENT, errno.ECONNREFUSED}, "S03_PROVIDER_LISTENER_STILL_ACTIVE")
    return read(root / "protected-view.json")


def protected_command(root, request, command, environment, retained_view, coordinator_recovery):
    """Give the selected protected caller custody and public history only."""
    shared = load_module("protected_launcher", "scripts/wallet-w04-w05-s01b.py")
    public_output = root / "fee-protected"
    if retained_view is None:
        prefix = "cec-s03-protected-" if coordinator_recovery else "cec-s02-protected-"
        if coordinator_recovery:
            filesystem = subprocess.check_output(["stat", "-f", "-c", "%T", "/dev/shm"], text=True, timeout=5)
            need(filesystem.strip() == "tmpfs", "S03_PROTECTED_TMPFS_REQUIRED")
        view = Path(tempfile.mkdtemp(prefix=prefix, dir="/dev/shm"))
        info = view.stat()
        record = {"path": str(view), "filesystem": "tmpfs"}
        if coordinator_recovery:
            record.update(device=info.st_dev, inode=info.st_ino)
        save(root / "protected-view.json", record)
        for relative in ("w", "w/p", "p", "a", "b", "c", "runtime-captures", "fee-custody", "recovered"):
            a8.b07.private_directory(view / relative)
        a8.b07.private_directory(public_output)
    else:
        view = protected_view(root, coordinator_recovery)
        info = public_output.lstat()
        need(view == retained_view and public_output == public_output.resolve(strict=True)
             and public_output.is_dir() and info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o700,
             "S02_RETAINED_PROTECTED_MOUNTS")
    public_files = (
        "authorization.json", "owner-identity.json", "owner-genesis-membership.json",
        "owner-password.bin", "fee-custody/target.candidate", "fee-custody/target.reserve",
        "v0/engine/config/genesis.json", "v0/engine/config/config.toml",
    )
    readonly = {root / path: root / path for path in (*public_files, "profile", "history", "bin")}
    readonly[request] = request
    history_pin = Path(read(request)["history_pin"]["path"])
    need(history_pin.is_relative_to(root), "S02_PROTECTED_HISTORY_PIN_PATH")
    readonly[history_pin] = history_pin
    bwrap = Path("/usr/bin/bwrap")
    loaders = {"/usr/bin/bwrap": bwrap, "/usr/bin/ldd": Path("/usr/bin/ldd"),
               "/bin/bash": Path("/bin/bash").resolve(strict=True)}
    bindings = read(root / "pndr-binding.json")["workers"]
    executables = {*loaders.values(), Path(command[0]), root / "bin/helper",
                   *(Path(row["path"]) for row in bindings.values())}
    for path in sorted(executables):
        if path != Path("/usr/bin/ldd"):
            loaders.update(shared.libraries(path))
    sandbox = [bwrap, "--unshare-all", "--share-net", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
               "--clearenv", "--tmpfs", "/", "--proc", "/proc", "--dev", "/dev",
               "--tmpfs", "/dev/shm", "--tmpfs", "/tmp",
               "--bind", view, root, "--bind", root / "owner", root / "owner",
               "--bind", public_output, public_output,
               "--bind", protected_replay_scratch(root), root / "v0/public/staking/native-current-reader-v2"]
    for destination, source in {**loaders, **readonly}.items():
        sandbox += ["--ro-bind", source, destination]
    for key, value in {"PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": "/tmp", "LANG": "C",
                       "RAYON_NUM_THREADS": "2", **environment}.items():
        sandbox += ["--setenv", key, value]
    return [*sandbox, "--chdir", root, "--", *command]


def fee_phase(owned, root, name, *, label=None, seconds=210, while_running=None, protected=False,
              executable=None, retained_view=None, **fields):
    label = ("protected-" if protected else "fee-") + (label or name)
    request = owned.root / f"{label}.request.json"
    save(request, {"phase": name, "root": str(root), "timeout_seconds": seconds - 20, **fields})
    fixture = PROTECTED_FIXTURE if protected else FEE_FIXTURE
    command = [executable or root / "bin/owner", "--exact", fixture, "--ignored", "--nocapture", "--test-threads=1"]
    environment = {"CEC_DPOS_S02_PROTECTED_REQUEST" if protected else "CEC_DPOS_S02_FEE_REQUEST": str(request)}
    if protected:
        command = protected_command(root, request, command, environment, retained_view,
                                    fields.get("coordinator_recovery", False))
    if while_running is None:
        owned.finite(label, command, seconds, environment)
    else:
        started = time.monotonic()
        process = owned.spawn(label, command, environment)
        try:
            while process.poll() is None and time.monotonic() < started + seconds - 15:
                while_running()
                if process.poll() is None:
                    time.sleep(.5)
            need(process.poll() == 0, "S02_EXACT_PHASE_CHILD_FAILED_" + label)
        finally:
            row = a8.b01.reaper.reap_owned_group(label, process, started + seconds)
            row.update(elapsed_seconds=time.monotonic() - started, budget_seconds=seconds)
            save(owned.root / f"{label}-finite.json", row)
        need(row["group_empty"] and not row["forced"] and row["elapsed_seconds"] <= seconds,
             "S02_EXACT_CHILD_CLEANUP")
    lines = (owned.root / f"{label}.stdout").read_text().splitlines()
    results = [json.loads(line.split("S02_FEE_RESULT ", 1)[1]) for line in lines
               if "S02_FEE_RESULT " in line]
    need(len(results) == 1 and results[0]["phase"] == name
         and any("1 passed; 0 failed; 0 ignored" in line for line in lines), "S02_EXACT_FEE_PHASE")
    return results[0], read(owned.root / f"{label}-finite.json")["elapsed_seconds"]


def protected_binding(root, selected):
    workers = {role: {"path": str(root / "bin" / ("pndr-" + role.replace("_", "-"))),
                      "sha256_hex": row["sha256"], "abi": build.WORKER_ABIS[role]}
               for role, row in selected["roles"].items()}
    owner = read(root / "owner-identity.json")
    return {
        "schema_version": "cec-dpos-s02-protected-owner-binding-v1",
        "capacity_id_hex": build.PROTECTED_CAPACITY,
        "restored_owner_root": str(root / "recovered/account"),
        "owners": [{"owner": "payer", "owner_key_hex": owner["owner_key_hex"],
                    "owner_root": str(root / "owner/account"), "endpoint_root": str(root / "p")}],
        "workers": workers,
    }


def load_protected_roles(root):
    store = artifacts.Store(create=False)
    native = read(root / "artifact-build.json")["build"]
    selected_id, selected = build.load_workers(store, native["provenance"]["protected_worker_build"])
    need(native["roles"]["archive"] == selected["roles"]["archive"], "S02_PROTECTED_BUILD_BINDING")
    return store, selected_id, selected


def provision_protected_roles(root):
    store, selected_id, selected = load_protected_roles(root)
    binding = protected_binding(root, selected)
    for role, row in selected["roles"].items():
        store.materialize(row["sha256"], Path(binding["workers"][role]["path"]), row["bytes"])
    save(root / "pndr-binding.json", binding)
    save(root / "artifact-protected-build.json", {"build_id": selected_id, "build": selected})


def prepare(args):
    root = root_path(args.name)
    if args.coordinator_recovery:
        need(not args.engine_only, "S03_PROTECTED_WORKERS_REQUIRED")
        need(len(os.fsencode(root / "p/sa/m.sock")) <= 107, "S03_PROVIDER_SOCKET_PATH_LENGTH")

    def execution():
        space = os.statvfs(root)
        need(space.f_bavail * space.f_frsize >= args.min_free_bytes and space.f_favail >= args.min_free_inodes,
             "S02_STORAGE_BEFORE_FEE_CUSTODY")
        output = root / "fee-genesis"
        a8.b07.private_directory(output)
        owned = a8.b01.Owned(output, {**os.environ, "RAYON_NUM_THREADS": "2"})
        try:
            keys, _ = fee_phase(owned, root, "keys", seconds=45)
            save(root / "fee-owner-keys.json", {key: keys[key] for key in
                                              ("fee_payer_owner_key_hex", "fee_target_owner_key_hex")})
        finally:
            save(output / "cleanup.json", a8.b01.cleanup(owned))
        if not args.engine_only:
            provision_protected_roles(root)
        return {"min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}

    need(args.min_free_bytes > 0 and args.min_free_inodes > 0, "S02_RESOURCE_FLOORS")
    loader = partial(load_build, coordinator_recovery=args.coordinator_recovery)
    a8.prepare_loopback(root, args.build, args.support_commit, loader, execution,
                        selection_schema=SELECTION, network_schema=NETWORK, controller=Path(__file__))


class Live(a8.Live):
    build_loader = staticmethod(load_build)

    def __init__(self, root, output, retained_controller=None, coordinator_recovery=False):
        self.coordinator_recovery = coordinator_recovery
        self.build_loader = partial(load_build, retained_controller=retained_controller,
                                    coordinator_recovery=coordinator_recovery)
        super().__init__(root, output)
        need(self.selection["schema"] == SELECTION and self.network["schema"] == NETWORK
             and self.public["profile"] == build.PROFILE and self.network["block_interval_ms"] == 12000
             and self.network["epoch_blocks"] == 5
             and self.prepared["controller_sha256"] == (retained_controller or digest(Path(__file__))),
             "S02_PREPARED_PROFILE")
        self.observed_processes = {}
        self.phase_peak = {}
        if coordinator_recovery:
            _, worker_id, workers = load_protected_roles(root)
            binding = protected_binding(root, workers)
            need(read(root / "artifact-protected-build.json") == {"build_id": worker_id, "build": workers}
                 and read(root / "pndr-binding.json") == binding, "S03_RETAINED_WORKER_BINDING")
            for row in binding["workers"].values():
                artifacts.observe(Path(row["path"]), row["sha256_hex"], readonly=True)

    def run_deadline(self):
        return float("inf")

    def pin_profile(self):
        return build.PROFILE

    def performance_counters(self):
        connection = http.client.HTTPConnection(*a8.b07.address(self.nodes[0]["api"]), timeout=5)
        try:
            connection.request("POST", "/v0", b'{"operation":"get_metrics"}',
                               {"Content-Type": "application/json", "Authorization": "Bearer " + self.tokens[0]})
            response = connection.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
            need(response.status == 200 and len(raw) <= 2 * 1024 * 1024, "S02_METRICS_RESPONSE")
            value = json.loads(raw)
            need(value["ok"], "S02_METRICS_AUTHORIZED")
            return {field: value["data"][field] for field in (
                "abci", "verification", "writer", "verification_work_pool", "transport", "network_admission")}
        finally:
            connection.close()

    def resources(self, label, *, ready_metrics=True, **facts):
        live = process_group(os.getpid(), self.observed_processes)
        self.observed_processes.update(live)
        counters = ("cpu_ticks", "read_bytes", "write_bytes", "logical_read_bytes", "logical_write_bytes")
        volume = os.statvfs(self.root)
        if self.engines:
            path = self.output / f"metrics-{label}.json"
            try:
                save(path, self.performance_counters())
                facts["node_metrics"] = path.name
            except (OSError, TimeoutError) as error:
                if ready_metrics:
                    raise
                facts["node_metrics_waiting_for_listener"] = type(error).__name__
        stats = Path("/sys/class/net/lo/statistics")
        network = {field: int((stats / field).read_text()) for field in ("rx_bytes", "tx_bytes")}
        protected_view = self.root / "protected-view.json"
        if protected_view.is_file():
            facts["provider_tmpfs"] = storage([Path(read(protected_view)["path"])])
        self.mark("t01_resources", label=label, disk=storage([self.root], excluded=(self.root / "bin",)),
                  shared_artifacts_excluded=True, processes=len(live),
                  rss_bytes=sum(row["rss_bytes"] for row in live.values()),
                  fds=sum(row["fds"] for row in live.values()),
                  counters={key: sum(row[key] for row in self.observed_processes.values()) for key in counters},
                  cpu_ticks_per_second=os.sysconf("SC_CLK_TCK"), loadavg=os.getloadavg(),
                  system_loopback_cumulative_bytes=network,
                  free_bytes=volume.f_bavail * volume.f_frsize, free_inodes=volume.f_favail, **facts)

    def sample_phase(self):
        live = process_group(os.getpid(), self.observed_processes)
        self.observed_processes.update(live)
        for key in ("rss_bytes", "fds"):
            self.phase_peak[key] = max(self.phase_peak.get(key, 0), sum(row[key] for row in live.values()))
        self.phase_peak["samples"] = self.phase_peak.get("samples", 0) + 1

    def idle(self):
        heights = (1, 5, 10)
        for height in heights:
            if height <= self.captured:
                continue
            self.observe_height(height, a8.ORIGINALS)
            self.resources(f"launch-H{height}", ready_metrics=False, height=height)
        self.readiness()
        self.checkpoint_probe()
        self.capture(heights[-1], 0)
        block_times, tx_count = [], 0
        for height in range(1, heights[-1] + 1):
            block = read(self.root / f"history/block-{height}.json")["result"]["block"]
            block_times.append(datetime.fromisoformat(block["header"]["time"]))
            tx_count += len(block["data"]["txs"] or [])
        _, peers = self.rpc(0, "/net_info")
        self.mark("t01_idle", first_height=1, last_height=heights[-1], block_interval_ms=12000, epoch_blocks=5,
                  seconds_between_headers=[(b-a).total_seconds() for a, b in zip(block_times, block_times[1:])],
                  block_entries=tx_count, loopback_peers=int(peers["n_peers"]))

    def checkpoint_probe(self):
        media = "application/vnd.cec.checkpoints.v1+octet-stream"

        def observed():
            connection = http.client.HTTPConnection(*a8.b07.address(self.nodes[0]["api"]), timeout=5)
            try:
                connection.request("POST", "/v0", b'{"operation":"stream_checkpoints","from_height":1,"limit":1}',
                                   {"Content-Type": "application/json", "Accept": media})
                response = connection.getresponse()
                raw = response.read(2 * 1024 * 1024 + 1)
                need(response.status == 200 and len(raw) <= 2 * 1024 * 1024, "S02_CHECKPOINT_RESPONSE")
                if response.getheader("Content-Type") != media or len(raw) <= 32:
                    return None
                need(raw[:12] == b"CECCHK1\x00\x02\x00\x00\x01" and struct.unpack_from(">Q", raw, 32)[0] == 1,
                     "S02_BOUND_NATIVE_CHECKPOINT")
                return len(raw)
            finally:
                connection.close()

        size = self.wait(observed, "S02_WALLET_HISTORY_BOOTSTRAP_H1", 40)
        self.mark("t01_wallet_history_source", authenticated_by_wallet_later=True, height=1, response_bytes=size)

    def history_inputs(self):
        signed_height = self.tip(a8.ORIGINALS)
        self.capture(signed_height, 0)
        pin = self.independent_pin(signed_height, 1)
        return {"history_height": signed_height - 1,
                "engine_genesis": str(self.root / "v0/engine/config/genesis.json"),
                "engine_genesis_sha256_hex": self.prepared["genesis_sha256"],
                "config_hash_hex": self.public["config_hash_hex"], "profile_directory": str(self.root / "profile"),
                "history_helper": str(self.root / "bin/helper"),
                "authorization": {"path": str(self.root / "authorization.json"),
                                  "sha256_hex": self.prepared["permit_sha256"]},
                "history_pin": {"path": str(pin), "sha256_hex": digest(pin)}}

    def fee(self, phase, **fields):
        self.phase_peak = {}
        if phase in {"prepare", "additions", "audit"}:
            fields["while_running"] = self.sample_phase
        result, elapsed = fee_phase(self.owned, self.root, phase, executable=self.owner,
                                    api_address=self.nodes[0]["api"], **fields)
        self.mark("t01_fee_phase", phase=phase, worker_process_seconds=elapsed,
                  sampled_process_peak=self.phase_peak, result=result)
        return result

    def native_fee_attempt(self, phase):
        attempt = 0
        previous_height = 0

        def observe():
            nonlocal attempt, previous_height
            if self.tip((0,)) <= previous_height:
                return None
            cuts = self.common_financial_cut(a8.ORIGINALS, 0)
            if not cuts or cuts[0]["height"] <= previous_height:
                return None
            previous_height = cuts[0]["height"]
            attempt += 1
            result = self.fee(phase, label=f"{phase}-{attempt:02}", seconds=75)
            if result["ok"]:
                return result
            need(result["code"] in {"NOT_READY", "BUSY", "UNAVAILABLE"}
                 or result["observation"] == "TRANSPORT_UNKNOWN", f"S02_{phase}_REFUSED")
            return None

        return self.wait(observe, "S02_EXACT_ORIGINAL_" + phase, 200)

    def terminal_fee_status(self):
        attempt = 0

        def observe():
            nonlocal attempt
            if not self.common_financial_cut(a8.ORIGINALS, 0):
                return None
            attempt += 1
            result = self.fee("terminal", label=f"terminal-{attempt:02}", seconds=75)
            rows = (result["winner"], result["omitted"])
            if all(row["ok"] for row in rows):
                return result
            need(all(row["ok"] or row["code"] in {"NOT_READY", "BUSY", "UNAVAILABLE"}
                     or row["observation"] == "TRANSPORT_UNKNOWN" for row in rows),
                 "S02_TERMINAL_RECONCILIATION_REFUSED")
            return None

        return self.wait(observe, "S02_BOTH_EXACT_TERMINAL_ORIGINALS", 200)

    def measure_fee_group(self):
        self.wait(lambda: self.common_financial_cut(a8.ORIGINALS, 0), "S02_FIRST_FINANCIAL_CUT", 180)
        target = self.fee("prepare", **self.history_inputs())
        self.native_fee_attempt("reserve")
        end = self.tip(a8.ORIGINALS) + 12
        self.fee("additions", admit_through=end, **self.history_inputs())
        self.wait(lambda: self.common_financial_cut(a8.ORIGINALS, 0), "S02_PRESSURE_COMMON_CUT", 180)
        pressure = self.fee("pressure", seconds=100)
        self.resources("concurrent-conditional-admission", height=self.tip(a8.ORIGINALS),
                       submitted_requests=pressure["workers"], busy_replies=pressure["native_busy_replies"])
        return self.finish_fee_group(target["target_id"])

    def finish_fee_group(self, target_id):
        self.native_fee_attempt("certify-winner")
        self.native_fee_attempt("certify-omitted")
        self.resources("conditional-offers-certified", height=self.tip(a8.ORIGINALS))
        height = self.observe_fee_settlement(target_id, "submit")
        self.terminal_fee_status()
        audit = self.fee("audit", **self.history_inputs())
        self.resources("conditional-group-audited", height=height)
        return audit

    def measure_protected_fee(self, retained=None):
        self.wait(lambda: self.common_financial_cut(a8.ORIGINALS, 0), "S02_PROTECTED_INITIAL_CUT", 180)
        resume_fields = {}
        retained_view = None
        if retained is None:
            target_id = self.fee("prepare", **self.history_inputs())["target_id"]
            self.native_fee_attempt("reserve")
        else:
            target_id, setup_height, retained_view, stage = retained
            flag = "resume_enrolled_before_protection" if stage == "enrolled" else "resume_saved_before_contribution"
            resume_fields = {flag: True, "setup_history_height": setup_height}
            if stage in {"guarded", "preview", "no-policy", "certified"}:
                resume_fields["open_retained_chain_guard"] = True
            if stage == "preview":
                resume_fields["resume_retained_preview"] = True
            if stage == "no-policy":
                resume_fields["resume_unknown_no_policy"] = True
            if stage == "certified":
                resume_fields["resume_certified_original"] = True
        with (self.root / "fee-custody/target.reserve").open("rb") as certificate:
            tag = certificate.read(41)
        need(len(tag) == 41 and tag[0] & 0x80, "S02_TAGGED_TARGET_RESERVE")
        # This height only schedules the independent signed capture. The
        # protected actor still checks the complete historical certificate.
        reserve_height = struct.unpack_from("<Q", tag, 1)[0]
        need(reserve_height > 0, "S02_TARGET_RESERVE_HEIGHT")
        self.wait(lambda: self.tip(a8.ORIGINALS) > reserve_height, "S02_SIGNED_RESERVE_AUTHORITY", 70)
        provider = read(self.root / "pndr-binding.json")["workers"]["provider"]
        self.phase_peak = {}
        submission = None
        original = None
        terminal_history = None
        stage = self.root / "fee-protected"
        history_labels = ("winner", "restored") if self.coordinator_recovery else ("winner", "restored", "omitted")

        def publish_history(label, history, **facts):
            pin = stage / f"{label}-pin.json"
            a8.put(pin, Path(history["history_pin"]["path"]).read_bytes())
            need(digest(pin) == history["history_pin"]["sha256_hex"], "S02_EXACT_PROTECTED_PIN_BYTES")
            artifacts.write_json(stage / f"{label}-history.json", {
                **facts, "history_height": history["history_height"],
                "history_pin": {"path": str(pin), "sha256_hex": history["history_pin"]["sha256_hex"]},
            })

        def keep_current():
            nonlocal submission, original, terminal_history
            self.sample_phase()
            self.join_financial_cut(a8.ORIGINALS, 0)
            for label in history_labels:
                marker = stage / f"await-{label}-history.json"
                if not marker.is_file() or (stage / f"{label}-history.json").exists():
                    continue
                floor = read(marker)["restored_floor"]
                need(type(floor) is int and floor > 0, "S02_PROTECTED_RESTORED_FLOOR")
                if self.tip(a8.ORIGINALS) > floor:
                    history = self.history_inputs()
                    need(history["history_height"] >= floor, "S02_RESTORED_SIGNED_FLOOR")
                    publish_history(label, history)
                    self.mark(f"t01_{label}_history", restored_floor=floor,
                              history_height=history["history_height"])
            marker = stage / "await-settlement.json"
            if submission is not None or not marker.is_file():
                return
            original = read(marker)
            identities = ("target_id", "winning_id")
            if self.coordinator_recovery:
                need(set(original) == {*identities, "group_sha256", "group_bytes"},
                     "S03_ONE_EXACT_SETTLEMENT_MARKER")
            else:
                identities += ("omitted_id",)
            need(original["target_id"] == target_id
                 and all(artifacts.HEX.fullmatch(original[key]) for key in (*identities, "group_sha256"))
                 and len({original[key] for key in identities}) == len(identities)
                 and original["group_sha256"] == digest(stage / "protected.group")
                 and original["group_bytes"] == (stage / "protected.group").stat().st_size,
                 "S02_PROTECTED_EXACT_SETTLEMENT_MARKER")
            protected_peak = self.phase_peak
            try:
                submission = self.observe_fee_settlement(original["target_id"], "submit-protected")
            finally:
                self.phase_peak = protected_peak
            terminal_history = self.history_inputs()
            publish_history("terminal", terminal_history, group_height=submission)

        mode = {"coordinator_recovery": True} if self.coordinator_recovery else {}
        result, elapsed = fee_phase(self.owned, self.root, "protected", seconds=1080, executable=self.owner,
                                    while_running=keep_current, protected=True, retained_view=retained_view,
                                    coordinator={key: provider[key] for key in ("path", "sha256_hex")},
                                    api_address=self.nodes[0]["api"], **mode, **resume_fields,
                                    **self.history_inputs())
        need(result["ok"] and result["target_id"] == target_id
             and submission == result["group_height"] and result["winner_verified_final"],
             "S02_PROTECTED_ORIGINAL_FINAL")
        if not self.coordinator_recovery:
            need(result["no_policy_refused"] and result["no_approval_refused"]
                 and result["changed_fee_grant_refused"] and result["second_client_limit_refused"]
                 and result["reopened_actor_limit_refused"] and result["same_original_retained"]
                 and result["original_reply_suppressed_after_accepted_workflow"] and result["unknown_receipt_unchanged"]
                 and result["omitted_retired_uncollected"] and result["restored_generation"]["exact_original_restored"]
                 and result["restored_generation"]["independently_funded_new_offer_refused"],
                 "S02_PROTECTED_CONSENT_AND_REOPEN")
        self.mark("t01_protected_approval", process_seconds=elapsed, sampled_process_peak=self.phase_peak, result=result)
        if self.coordinator_recovery:
            need(terminal_history is not None and original is not None, "S03_TERMINAL_CUT_REQUIRED")
            view = protected_view(self.root, coordinator_recovery=True)
            audit = self.fee("audit-protected", **mode, **terminal_history,
                             unspent_probe=str(view / "fee-custody/s03-excess-nullifier"))
            need(audit["ok"] and audit["height"] == terminal_history["history_height"]
                 and audit["signed_height"] == audit["height"] + 1
                 and audit["group_inclusion_height"] == submission and audit["exact_group_count"] == 1
                 and audit["target_id"] == original["target_id"] and audit["winning_id"] == original["winning_id"]
                 and audit["excess_funding_unspent"],
                 "S03_INDEPENDENT_ORIGINAL_AUDIT")
        else:
            audit = self.fee("audit-protected", **self.history_inputs())
        self.resources("protected-fee-settlement", height=submission)
        return audit

    def observe_fee_settlement(self, target_id, submit_phase):
        submit_started = time.monotonic()
        submitted = self.native_fee_attempt(submit_phase)

        def included():
            reply = self.api(0, "get_payment_status", tx_id_hex=target_id)
            status = reply.get("data") or {}
            if status.get("status") == "CHECKPOINTED":
                return status["checkpoint_height"]
            self.join_financial_cut(a8.ORIGINALS, 0)
            return None

        height = self.wait(included, "S02_GROUP_NATIVE_INCLUSION", 180)
        observed_seconds = time.monotonic() - submit_started
        self.wait(lambda: self.tip(a8.ORIGINALS) >= height + 1, "S02_GROUP_SIGNED_SUCCESSOR", 60)
        self.mark("t01_fee_native_confirmation", height=height, submit_to_observed_seconds=observed_seconds,
                  submit_to_signed_successor_seconds=time.monotonic() - submit_started, result=submitted)
        return height


def basic_continuation(live, previous):
    rows = read(previous / "cleanup.json")
    need(len(rows) == 8 and all(row["group_empty"] and not row["forced"] for row in rows),
         "S02_PREVIOUS_BASIC_GROUPS_STOPPED")
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    need([row["event"] for row in events[-3:]] == [
        "committed", "failure_history_retained", "ordered_stop"], "S02_PREVIOUS_BASIC_FAILURE")
    need(events[-3]["height"] == 1 and events[-2]["height"] == 2
         and not list(previous.glob("fee-*.request.json"))
         and not list(live.root.glob("owner-deposit-*.json")), "S02_NO_FEE_OR_DEPOSIT_ATTEMPT")
    floors = {i: a8.b01.cut(live.root, str(i)) for i in a8.ORIGINALS}
    need(all(row["floor_height"] == 2 and row["floor_sha256"] == floors[0]["floor_sha256"]
             for row in floors.values()), "S02_RETAINED_AGREED_NATIVE_FLOOR")
    live.captured = 2
    save(live.output / "continuation.json", {
        "reason": "Metrics listener refused during H1 bring-up",
        "prior_cleanup_sha256": digest(previous / "cleanup.json"),
        "original_controller_sha256": live.prepared["controller_sha256"],
        "controller_sha256": digest(Path(__file__)),
        "artifact_helper_sha256": digest(CHECKOUT / "scripts/cec_artifacts.py"),
        "build_id": live.prepared["build_id"],
        "stopped_native_floors": floors,
    })


def select_role_revision(live, revision, role):
    store = artifacts.Store(create=False)
    need(artifacts.HEX.fullmatch(revision), "S02_EXACT_ROLE_REVISION")
    revision_id, selected = store.select(revision)
    original = read(live.root / "artifact-build.json")
    provenance = selected["provenance"]
    before = original["build"]["roles"]
    after = selected["roles"]
    need(provenance["boundary"] == f"DPOS-S02-{role.upper()}-REVISION"
         and provenance["profile"] == build.PROFILE
         and provenance["original_build_id"] == original["build_id"] == live.prepared["build_id"]
         and after.keys() == before.keys() and after[role] != before[role]
         and all(after[name] == value for name, value in before.items() if name != role),
         "S02_ONLY_" + role.upper() + "_REVISION")
    build.build.verify_hashes(provenance["controllers"])
    role_path = store.materialize(after[role]["sha256"],
                                  live.root / "bin" / (f"{role}-s02-" + after[role]["sha256"]),
                                  after[role]["bytes"])
    return revision_id, provenance, before[role], after[role], role_path


def conditional_continuation(live, previous, revision):
    rows = read(previous / "cleanup.json")
    need(all(row["group_empty"] and not row["forced"] for row in rows)
         and all(any(row["label"] == f"engine-create-{i}-1" for row in rows) for i in a8.ORIGINALS),
         "S02_PREVIOUS_CONDITIONAL_GROUPS_STOPPED")
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    need([row["event"] for row in events[-2:]] == ["failure_history_retained", "ordered_stop"]
         and not any(row.get("phase") == "submit" for row in events)
         and not (live.root / "fee-custody/winner.group").exists()
         and not (live.root / "artifact-protected-build.json").exists(),
         "S02_PREVIOUS_CONDITIONAL_BEFORE_SUBMIT")
    target = [row["result"]["target_id"] for row in events if row.get("phase") == "prepare"]
    need(len(target) == 1 and artifacts.HEX.fullmatch(target[0]), "S02_RETAINED_TARGET")
    selected_files = ("target.candidate", "target.reserve", "winner.candidate", "omitted.candidate")
    custody = {name: digest(live.root / "fee-custody" / name) for name in selected_files}
    floor = events[-2]["height"]
    need(floor >= 10, "S02_EXACT_CONDITIONAL_STOP_FLOOR")
    floors = {i: a8.b01.cut(live.root, str(i)) for i in a8.ORIGINALS}
    need(all(row["floor_height"] == floor and row["floor_sha256"] == floors[0]["floor_sha256"]
             for row in floors.values()), "S02_CONDITIONAL_AGREED_NATIVE_FLOOR")
    live.captured = floor
    revision_id, provenance, before, after, live.node = select_role_revision(live, revision, "node")
    record = {
        "schema_version": "cec-dpos-s02-node-role-revision-v1",
        "run_root": str(live.root),
        "original_authorization_sha256_hex": live.prepared["permit_sha256"],
        "original_node_sha256_hex": before["sha256"],
        "node_sha256_hex": after["sha256"],
        "source_commit": provenance["source_commit"],
        "build_id": revision_id,
        "source_delta_sha256_hex": provenance["source"]["delta_sha256"],
    }
    raw = a8.b07.encoded(record).removesuffix(b"\n")
    checksum = hashlib.sha256(raw).hexdigest()
    directory = live.root / "role-revisions"
    if not directory.exists():
        a8.b07.private_directory(directory)
    a8.put(directory / (checksum + ".json"), raw)
    live.owned.env["CEC_S02_NODE_REVISION_SHA256"] = checksum
    save(live.output / "continuation.json", {
        "previous": previous.name, "prior_cleanup_sha256": digest(previous / "cleanup.json"),
        "floor": floor, "stopped_native_floors": floors, "custody_sha256": custody,
        "original_target": target[0], "node_revision": record, "node_revision_sha256": checksum,
    })
    return target[0]


def protected_continuation(live, revision, *, initial, previous, stage):
    rows = read(previous / "cleanup.json")
    need(all(row["group_empty"] and not row["forced"] for row in rows)
         and sum(row["label"] == "protected-protected" for row in rows) == 1,
         "S02_PREVIOUS_PROTECTED_GROUPS_STOPPED")
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    output = live.root / "fee-protected"
    view = protected_view(live.root)
    need([row["event"] for row in events[-2:]] == ["failure_history_retained", "ordered_stop"]
         and not any(row["event"] == "t01_protected_approval" for row in events)
         and output.is_dir() and not any(output.iterdir()), "S02_PREVIOUS_PROTECTED_BEFORE_SUBMIT")
    initial_events = events if initial == previous else [read(path) for path in sorted(initial.glob("event-*.json"))]
    targets = [row["result"] for row in initial_events if row.get("phase") == "prepare"]
    reserves = [row["result"] for row in initial_events if row.get("phase") == "reserve" and row["result"]["ok"]]
    need(len(targets) == len(reserves) == 1, "S02_RETAINED_PROTECTED_TARGET")
    target = targets[0]["target_id"]
    need(artifacts.HEX.fullmatch(target) and reserves[0]["tx_id_hex"] == target
         and reserves[0]["observation"] == "NATIVE_REPLY"
         and reserves[0]["status"] == "RESERVED_NOT_PUBLISHED", "S02_RETAINED_PROTECTED_RESERVE")
    request = read(initial / "protected-protected.request.json")
    need(request["phase"] == "protected" and request["root"] == str(live.root)
         and request["authorization"]["sha256_hex"] == live.prepared["permit_sha256"],
         "S02_RETAINED_PROTECTED_REQUEST")
    if stage != "enrolled":
        account = live.root / "owner/account"
        saved_markers = ("protection-ready", "saved-recovery-selection", "saved-kit-exported",
                         "saved-kit-checked", "saved/original-kit.cec", "saved/original-card.cec")
        need(all((account / name).is_file() for name in saved_markers)
             and not (view / "recovered/account").exists(), "S02_RETAINED_BEFORE_FIRST_CONTRIBUTION")
        guard = view / "owner-chain-guard"
        binding = live.root / "owner/chain-trust-binding"
        if stage in {"guarded", "preview", "no-policy", "certified"}:
            need(guard.is_dir() and binding.is_file(), "S02_EXACT_RETAINED_PAYER_GUARD")
            if stage in {"guarded", "no-policy", "certified"}:
                prior = read(previous / "continuation.json")
                need(prior["original_target"] == target and prior["original_setup_height"] == request["history_height"]
                     and prior["saved_protection"], "S02_EXACT_PRIOR_PAYER_CHECKPOINT")
        else:
            need(not guard.exists() and not binding.exists(), "S02_BEFORE_FIRST_PAYER_GUARD")
    floor = events[-2]["height"]
    setup_height = request["history_height"]
    need(10 <= setup_height <= floor and digest(Path(request["history_pin"]["path"])) ==
         request["history_pin"]["sha256_hex"], "S02_RETAINED_PROTECTED_SETUP_CUT")
    floors = {i: a8.b01.cut(live.root, str(i)) for i in a8.ORIGINALS}
    need(all(row["floor_height"] == floor and row["floor_sha256"] == floors[0]["floor_sha256"]
             for row in floors.values()), "S02_PROTECTED_AGREED_NATIVE_FLOOR")
    live.captured = floor
    custody = {name: digest(live.root / "fee-custody" / name) for name in ("target.candidate", "target.reserve")}
    need(custody["target.candidate"] == targets[0]["target"]["sha256"], "S02_RETAINED_PROTECTED_CANDIDATE")
    revision_id, provenance, before, after, live.owner = select_role_revision(live, revision, "owner")
    view_info = view.stat()
    save(live.output / "continuation.json", {
        "previous": previous.name, "prior_cleanup_sha256": digest(previous / "cleanup.json"),
        "floor": floor, "stopped_native_floors": floors, "custody_sha256": custody,
        "original_target": target, "original_setup_height": setup_height,
        "saved_protection": stage != "enrolled",
        "open_retained_chain_guard": stage in {"guarded", "preview", "no-policy", "certified"},
        "protected_view": {"device": view_info.st_dev, "inode": view_info.st_ino},
        "owner_revision": {"build_id": revision_id, "source_commit": provenance["source_commit"],
                           "original_sha256": before["sha256"], "sha256": after["sha256"]},
    })
    return target, setup_height, view, stage


def run(args):
    root = root_path(args.name)
    previous = root / "ordinary-live"
    protected_revision = (args.resume_protected or args.resume_protected_saved
                          or args.resume_protected_guarded or args.resume_protected_preview
                          or args.resume_protected_no_policy or args.resume_protected_certified)
    retained = args.resume_basic or args.resume_fee or protected_revision
    if args.resume_basic:
        output = root / "ordinary-live-reopened"
    elif args.resume_fee:
        output = root / "ordinary-live-fee-reopened"
    elif args.resume_protected_guarded:
        output = root / "ordinary-live-protected-guarded"
    elif args.resume_protected_preview:
        output = root / "ordinary-live-protected-preview-reopened"
    elif args.resume_protected_no_policy:
        output = root / "ordinary-live-protected-no-policy-reopened"
    elif args.resume_protected_certified:
        output = root / "ordinary-live-protected-certified-reopened"
    elif protected_revision:
        output = root / "ordinary-live-protected-reopened"
    else:
        output = previous
    if args.attempt_label is not None:
        need((args.resume_protected_guarded or args.resume_protected_no_policy)
             and artifacts.NAME.fullmatch(args.attempt_label), "S02_PROTECTED_ATTEMPT_LABEL")
        output = output.with_name(output.name + "-" + args.attempt_label)
    if args.prior_no_policy is not None:
        need(args.resume_protected_no_policy and args.attempt_label
             and (args.prior_no_policy == "default" or artifacts.NAME.fullmatch(args.prior_no_policy))
             and args.prior_no_policy != args.attempt_label, "S02_PRIOR_NO_POLICY_ATTEMPT")
    if args.prior_certified is not None or args.resume_protected_certified:
        need(args.resume_protected_certified and args.prior_certified
             and artifacts.NAME.fullmatch(args.prior_certified), "S02_PRIOR_CERTIFIED_ATTEMPT")
    with s01.controller_lock(root):
        native = read(root / "artifact-build.json")["build"]
        coordinator_recovery = native["provenance"]["boundary"] == build.RECOVERY_BOUNDARY
        need(not coordinator_recovery or not retained, "S03_FRESH_SELECTION_REQUIRED")
        a8.b07.private_directory(output)
        prior_controller = read(root / "prepared.json")["controller_sha256"] if retained else None
        live = Live(root, output, retained_controller=prior_controller, coordinator_recovery=coordinator_recovery)
        exact_target = None
        protected = None
        if args.resume_basic:
            basic_continuation(live, previous)
        elif args.resume_fee:
            exact_target = conditional_continuation(live, root / "ordinary-live-reopened", args.resume_fee)
        elif protected_revision:
            if args.resume_protected_guarded:
                checkpoint, stage = root / "ordinary-live-protected-reopened", "guarded"
            elif args.resume_protected_certified:
                checkpoint = root / ("ordinary-live-protected-no-policy-reopened-" + args.prior_certified)
                stage = "certified"
            elif args.resume_protected_no_policy:
                checkpoint, stage = root / "ordinary-live-protected-preview-reopened", "no-policy"
                if args.prior_no_policy is not None:
                    name = "ordinary-live-protected-no-policy-reopened"
                    if args.prior_no_policy != "default":
                        name += "-" + args.prior_no_policy
                    checkpoint = root / name
            else:
                checkpoint = previous
                stage = "preview" if args.resume_protected_preview else "saved" if args.resume_protected_saved else "enrolled"
            protected = protected_continuation(live, protected_revision, initial=previous,
                                                previous=checkpoint, stage=stage)
        try:
            if coordinator_recovery:
                live.mark("s03_selection", build_id=live.prepared["build_id"],
                          protected_worker_build=native["provenance"]["protected_worker_build"],
                          source_commit=native["provenance"]["source_commit"],
                          support_commit=live.selection["support_commit"])
            live.mark("t01_environment", qualification="DEV_HOST", machine=platform.machine(),
                      kernel=platform.release(), cpu_affinity=len(os.sched_getaffinity(0)),
                      memory_bytes=os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"),
                      network="isolated IPv4 loopback", clock="SystemClock with native signed header cadence",
                      writer_copies=len(a8.ORIGINALS))
            live.resources("before_launch")
            live.launch(a8.ORIGINALS)
            if exact_target is not None or protected is not None:
                live.wait(lambda: live.tip(a8.ORIGINALS) > live.captured, "S02_SAME_ORIGINAL_SIGNED_SUCCESSOR", 70)
                live.readiness()
                if protected is not None:
                    live.resources("protected-original-reopened", height=live.tip(a8.ORIGINALS))
                    live.measure_protected_fee(protected)
                else:
                    live.resources("conditional-original-reopened", height=live.tip(a8.ORIGINALS))
                    live.finish_fee_group(exact_target)
                    live.deposit()
            elif (root / "artifact-protected-build.json").is_file():
                live.idle()
                live.measure_protected_fee()
            else:
                live.idle()
                live.measure_fee_group()
                live.deposit()
                live.resources("protected-deposit-confirmed", height=live.tip(a8.ORIGINALS))
            if not coordinator_recovery:
                before = time.monotonic()
                live.restart(1)
                live.resources("same-custody-process-restart", height=live.tip(a8.ORIGINALS),
                               reopen_and_successor_seconds=time.monotonic() - before,
                               cache="ordinary OS cache")
                live.capture(live.tip(a8.ORIGINALS), 0)
            live.stop(a8.ORIGINALS)
        finally:
            try:
                if live.apps or live.engines:
                    live.stop(tuple(dict.fromkeys([*live.apps, *live.engines])), audit=False)
            finally:
                cleanup = a8.b01.cleanup(live.owned)
                save(output / "cleanup.json", cleanup)
                need(all(row["group_empty"] and not row["forced"] for row in cleanup), "S02_OWNED_GROUP_CLEANUP")
        if coordinator_recovery:
            live.mark("s03_retained_custody", protected_view=stopped_protected_view(root))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("prepare")
    setup.add_argument("name")
    setup.add_argument("--build", required=True)
    setup.add_argument("--engine-only", action="store_true",
                       help="exercise native admission and accounting with disposable fixture inputs")
    setup.add_argument("--coordinator-recovery", action="store_true",
                       help="select the fresh S03 protected coordinator restart journey")
    setup.add_argument("--support-commit", required=True)
    setup.add_argument("--min-free-bytes", type=int, required=True)
    setup.add_argument("--min-free-inodes", type=int, required=True)
    setup.set_defaults(action=prepare)
    measure = commands.add_parser("run")
    measure.add_argument("name")
    continuation = measure.add_mutually_exclusive_group()
    continuation.add_argument("--resume-basic", action="store_true")
    continuation.add_argument("--resume-fee", metavar="NODE_REVISION_BUILD")
    continuation.add_argument("--resume-protected", metavar="OWNER_REVISION_BUILD")
    continuation.add_argument("--resume-protected-saved", metavar="OWNER_REVISION_BUILD")
    continuation.add_argument("--resume-protected-guarded", metavar="OWNER_REVISION_BUILD")
    continuation.add_argument("--resume-protected-preview", metavar="OWNER_REVISION_BUILD")
    continuation.add_argument("--resume-protected-no-policy", metavar="OWNER_REVISION_BUILD")
    continuation.add_argument("--resume-protected-certified", metavar="OWNER_REVISION_BUILD")
    measure.add_argument("--prior-certified")
    measure.add_argument("--attempt-label")
    measure.add_argument("--prior-no-policy")
    measure.set_defaults(action=run)
    args = parser.parse_args()
    args.action(args)


if __name__ == "__main__":
    main()
