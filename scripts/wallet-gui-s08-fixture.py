#!/usr/bin/env python3
"""Own a fresh, isolated S01 staking fixture for the ordinary S08 Linux app."""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid

from cec_artifacts import HEX, NAME, Store, canonical, need, observe, read_json, write_json

SOURCE = Path(__file__).resolve().parents[1]
GUI = SOURCE.parent / "cec-tauri"
CONTROLLER = Path(__file__).resolve()
SUPPORT = "8a080d4bbe7d2ce7080755e22eb3ae95c93ebcf4"
BOUNDARY = "CEC-WALLET-GUI-S08"
PREFIX = "wallet-gui-s08-"
SCHEMA = "cec-wallet-gui-s08-staking-fixture-v1"
INHERITED_BUILD = "23d19f08f559eccc62dce77b6b8fc567d480d7b1f73be8c1893abba84f3428f1"
MANAGED_ROLES = {"node", "fixture", "owner"}
INHERITED_ROLES = {"engine", "helper", "archive"}
PHASE = "s08-gui-fixture-"


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pin(path):
    return {"path": str(path), "sha256_hex": sha(path)}


def git(directory, *args):
    return subprocess.check_output(["git", "-C", directory, *args], text=True).strip()


def load(directory, name):
    path = directory / "scripts" / name
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def managed_checkout(path):
    path = canonical(path)
    common = ("rev-parse", "--path-format=absolute", "--git-common-dir")
    need(path.is_dir() and git(path, *common) == git(SOURCE, *common), "S08_MANAGED_REPOSITORY")
    return path


def root_path(name):
    need(NAME.fullmatch(name) and name.startswith(PREFIX) and len(name) > len(PREFIX), "S08_FRESH_ROOT_NAME")
    return canonical(SOURCE / ".local/dpos-s01" / name)


def build_roles(args):
    managed = managed_checkout(args.managed_source)
    loader = load(managed, "dpos-s01-build.py")
    loader.rust_build(canonical(args.output), canonical(args.target), boundary=BOUNDARY)


def seal(args):
    managed = managed_checkout(args.managed_source)
    build = load(managed, "dpos-s01-build.py")
    out = canonical(args.output)
    receipt_path = out / "rust-receipt.json"
    receipt = read_json(receipt_path)
    need(receipt["source"] == build.rust_inputs() and set(receipt["roles"]) == MANAGED_ROLES,
         "S08_EXACT_MANAGED_BUILD")
    store = Store(create=False)
    inherited_id, inherited = store.select(INHERITED_BUILD)
    prior = inherited["provenance"]
    need(prior["boundary"] == "W21-W27-S06-WALLET-ACTIONS" and prior["profile"] == build.PROFILE,
         "S08_SELECTED_S06_MANAGED_PREDECESSOR")
    archived = prior["inherited_roles"]
    _, inherited_abi = store.select(archived["build_id"])
    need(set(archived["roles"]) == INHERITED_ROLES | {"guard"} and all(
        inherited["roles"][role] == inherited_abi["roles"][role] for role in INHERITED_ROLES), "S08_ROLE_ABI_PIN")
    inherited_provenance = inherited_abi["provenance"]
    engine_lock = managed / "artifacts/abci-engine-lock.json"
    observer_lock = managed / "artifacts/abci-observer-dpos-s01-lock.json"
    lock = read_json(engine_lock)
    engine = lock["engine"]
    observer = read_json(observer_lock)
    need(inherited["roles"]["engine"]["sha256"] == engine["binary_sha256"]
         and inherited["roles"]["helper"]["sha256"] == observer["binary_sha256"]
         and observer == inherited_provenance["observer"], "S08_VERIFIED_ENGINE_AND_OBSERVER")
    s05 = load(managed, "dpos-s05-staking-read-build.py")
    s05.checked_source(inherited_provenance["observer_source_commit"], observer["sources_sha256"])
    archive = inherited_provenance["archive"]
    s05.checked_source(archive["source_commit"], {
        **archive["checked_source_sha256"],
        "experiments/pndr-private/Cargo.lock": archive["private_cargo_lock_sha256"],
    })
    candidate = canonical(args.guard_candidate)
    guard = read_json(candidate)
    commands = {"module-verify", "build", "vet", "compile-tests", "guard-tests",
                "upstream-native-semantics", "native-source-unchanged"}
    s05.successful_build_commands(candidate.parent, commands)
    need(guard["status"] == "COMPONENT_TESTS_PASS" and guard["upstream_commit"] == engine["commit"]
         and guard["original_engine_lock_sha256"] == sha(engine_lock) and guard["go_mod_sha256"] == engine["go_mod_sha256"]
         and guard["go_sum_sha256"] == engine["go_sum_sha256"] and guard["go_toolchain"] == lock["go_toolchain"],
         "S08_COMPATIBLE_GUARD_DEPENDENCIES")
    compile_argv = next(row["argv"] for row in read_json(candidate.parent / "commands.json") if row["name"] == "build")
    compiled = [Path(path) for path in compile_argv if path.endswith(".go")]
    guard_binary = canonical(guard["binary"])
    need({"sync_control.go", "sync_protocol.go", "journal.go", "operational_entry.go"} <= {p.name for p in compiled}
         and all(p.is_absolute() and sha(p) == guard["source_sha256"][p.name] for p in compiled)
         and Path(compile_argv[compile_argv.index("-o") + 1]) == guard_binary, "S08_ACTUAL_COMPILED_GUARD")
    build.verify_hashes({f"tools/engine-guard/{name}": checksum
                         for name, checksum in guard["source_sha256"].items()})
    build.verify_hashes(guard["test_dependency_sha256"])
    observe(guard_binary, guard["binary_sha256"], readonly=True)
    roles = {role: store.verify(inherited["roles"][role]["sha256"], inherited["roles"][role]["bytes"])
             for role in INHERITED_ROLES}
    roles["guard"] = guard_binary
    for role, row in receipt["roles"].items():
        features = set(row["artifact"]["features"])
        need("pndr-local-network-candidate" in features and "local-fault-tests" not in features
             and (role != "owner" or "wallet-accounts-candidate" in features), "S08_MANAGED_ROLE_FEATURES")
        roles[role] = store.verify(row["binary_sha256"])
    s06 = load(managed, "dpos-s06-wallet-actions-build.py")
    sources = {key: sha(managed / key) for key in s06.ROLE_SOURCES}
    sources.update({key: value for key, value in receipt["source"]["files"].items() if not Path(key).is_absolute()})
    selected = store.publish_build(roles, {
        "boundary": BOUNDARY, "profile": build.PROFILE, "source_commit": receipt["source"]["head"],
        "controller_sha256": sha(CONTROLLER), "selected_source_sha256": sources,
        "inherited_build": inherited_id, "inherited_roles": sorted(INHERITED_ROLES),
        "guard_candidate_sha256": sha(candidate), "guard_commands_sha256": sha(candidate.parent / "commands.json"),
        "rust": receipt, "rust_receipt_sha256": sha(receipt_path),
    })
    need(NAME.fullmatch(args.selection_name) and args.selection_name.endswith(".json"), "S08_BUILD_SELECTION_RECORD")
    write_json(out / args.selection_name, {"build_id": selected})
    print(selected, flush=True)


def build_loader(s01, managed, selection):
    need(HEX.fullmatch(selection), "S08_EXACT_ROLE_BUILD_ID")
    store = Store(create=False)
    identifier, build = store.select(selection)
    provenance = build["provenance"]
    need(set(build["roles"]) == MANAGED_ROLES | INHERITED_ROLES | {"guard"}
         and provenance["boundary"] == BOUNDARY and provenance["profile"] == s01.PROFILE
         and provenance["controller_sha256"] == sha(CONTROLLER)
         and provenance["source_commit"] == git(managed, "rev-parse", "HEAD"), "S08_ROLE_SELECTION")
    for path, checksum in provenance["selected_source_sha256"].items():
        need(sha(managed / path) == checksum, "S08_MANAGED_SOURCE_CHANGED " + path)
    return store, identifier, build


def prepare(args, root):
    managed = managed_checkout(args.managed_source)
    need(not os.path.lexists(root), "S08_ABSENT_ROOT_REQUIRED")
    s01 = load(managed, "dpos-s01.py")
    floors = {"min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}
    need(all(value > 0 for value in floors.values()), "S08_NATIVE_STORAGE_FLOORS")
    s01.a8.prepare_loopback(root, args.build, SUPPORT,
                           lambda selected: build_loader(s01, managed, selected), lambda: floors,
                           selection_schema=s01.SELECTION_SCHEMA, network_schema=s01.NETWORK_SCHEMA,
                           controller=CONTROLLER)
    write_json(root / "s08-managed-source.json", {"path": str(managed), "head": git(managed, "rev-parse", "HEAD")})


def launcher_identity(pid):
    try:
        fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] != "Z":
            return {"pid": pid, "start_ticks": int(fields[19]),
                    "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def launch(root, stage, desktop_x11):
    need(read_json(root / "prepared.json")["controller_sha256"] == sha(CONTROLLER), "S08_PREPARED_CONTROLLER")
    stage.mkdir(mode=0o700)
    (stage / "supervisor").mkdir(mode=0o700)
    write_json(stage / "launcher.json", launcher_identity(os.getpid()))
    sdk = GUI / ".local/s00-sdk/usr"
    library = sdk / "lib/x86_64-linux-gnu"
    store = Store(create=False)
    argv = [
        "/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent",
        "--ro-bind", "/", "/", "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--tmpfs", "/dev/shm", "--perms", "0700", "--dir", "/tmp/cec-s08-home", "--bind", root, root,
        "--setenv", "HOME", "/tmp/cec-s08-home", "--setenv", "PATH", f"{sdk}/bin:/usr/sbin:/usr/bin",
        "--setenv", "LD_LIBRARY_PATH", library, "--setenv", "PYTHONNOUSERSITE", "1",
        "--setenv", "CEC_ARTIFACT_STORE", store.root,
    ]
    if desktop_x11:
        display = os.environ.get("DISPLAY", "")
        need(re.fullmatch(r":[0-9]+(?:\.[0-9]+)?", display), "S08_LOCAL_X11_DISPLAY")
        authority = canonical(os.environ["XAUTHORITY"])
        screen = display[1:].split(".")[0]
        display_socket = Path(f"/tmp/.X11-unix/X{screen}")
        need(display_socket.is_socket() and authority.is_file() and authority.stat().st_uid == os.getuid()
             and not authority.stat().st_mode & 0o077, "S08_PRIVATE_X11_AUTHORITY")
        argv.extend(["--ro-bind", display_socket, display_socket, "--ro-bind", authority, "/tmp/cec-s08-xauthority",
                     "--setenv", "DISPLAY", display, "--setenv", "XAUTHORITY", "/tmp/cec-s08-xauthority"])
    argv.extend(["--chdir", GUI, "--", "/usr/bin/python3", "-B", CONTROLLER, "inside", root.name])
    subprocess.run(argv, check=True)


def open_live(root, stage, managed):
    s06 = load(managed, "dpos-s06-wallet-actions-fixture.py")
    s01 = s06.s01

    class Live(s06.Live):
        def __init__(self):
            s01.a8.Live.__init__(self, root, stage)
            need(self.selection["schema"] == s01.SELECTION_SCHEMA and self.network["schema"] == s01.NETWORK_SCHEMA
                 and self.public["profile"] == s01.PROFILE
                 and self.network["block_interval_ms"] == self.public["block_interval_ms"] == 12_000
                 and self.network["epoch_blocks"] == self.public["epoch_blocks"] == 5
                 and self.prepared["controller_sha256"] == sha(CONTROLLER), "S08_EXACT_S01_PROFILE")
            self.engine_genesis = pin(root / "v0/engine/config/genesis.json")
            self.authorization = pin(root / "authorization.json")
            self.archive = pin(root / "bin/archive")
            self.helper = pin(root / "bin/helper")

        def build_loader(self, selected):
            return build_loader(s01, managed, selected)

        def maintain(self):
            try:
                status = self.financial_status(0)
            except ConnectionRefusedError:
                # Consensus can sign its first successor before the node
                # finishes starting its separate financial HTTP endpoint.
                return
            if status and status["consensus_ready"] and not status["financial_ready"]:
                self.handovers(s01.ORIGINALS)

        def owner_phase(self, phase, cut):
            result = s01.a7.owner_phase(self.owned, root, {**self.replay_input(cut), "phase": PHASE + phase},
                                       self.maintain, executable=self.owner)
            need(result["phase"] == PHASE + phase, "S08_EXACT_ENROLLMENT_OR_ACCOUNTING_PHASE")
            return result

        def cut_at_successor(self, height):
            self.capture(height, 0)
            selected = self.independent_pin(height, 1)
            block = read_json(root / f"history/block-{height}.json")["result"]
            commit = read_json(root / f"history/commit-{height}.json")["result"]["signed_header"]
            need(block["block_id"]["hash"].lower() == read_json(selected)["header_hash"]
                 and commit["header"] == block["block"]["header"]
                 and commit["commit"]["block_id"] == block["block_id"], "S08_INDEPENDENT_SIGNED_SUCCESSOR")
            return {"height": height - 1, "successor": pin(selected)}

    return s01, Live()


def progressive(live):
    for finalized in (1, 5, 10):
        if finalized == 10:
            # Service the native authority's current eligible handover while
            # H10 is committed, before an H11 successor advances the duty.
            live.observe_height(finalized, (0, 1))
            live.maintain()
        successor = finalized + 1
        live.observe_height(successor, (0, 1))
        cut = live.cut_at_successor(successor)
        label = f"signed-readiness-{finalized}"
        live.owned.finite(label, [live.root / "bin/helper", "--cec-dpos-s01-candidate", "--verify-evidence",
                                 "--genesis", live.root / "engine-genesis.json", "--genesis-sha256",
                                 live.prepared["genesis_sha256"], "--height", str(successor), "--blocks",
                                 live.root / "history"], 45)
        live.mark("progressive_signed", state_height=finalized, successor_height=successor,
                  successor=cut["successor"]["sha256_hex"], observer_sha256=sha(live.output / (label + ".stdout")))
        live.maintain()
    return cut


def publish_selection(live, stage, cut, s01):
    root = live.root
    write_json(stage / "selection.json", {
        "schema": SCHEMA, "root": str(root), "profile": {
            "id_hex": s01.PROFILE, "directory": str(root / "profile"),
            "block_interval_ms": 12_000, "epoch_blocks": 5,
        },
        "history_blocks": str(root / "history"), "archive_worker": live.archive,
        "history_helper": live.helper, "authorization": live.authorization, "engine_genesis": live.engine_genesis,
        "api_address": live.nodes[0]["api"], "cut": cut,
        "owner": {"vault": str(root / "owner"), "directory": str(root / "owner/account"),
                  "identity": pin(root / "owner-identity.json"), "chain_guard": str(root / "owner-chain-guard"),
                  "original_height": read_json(root / "owner-setup.json")["height"]},
    })
    write_json(stage / "signed-cut.json", cut)
    write_json(stage / "supervisor/ready.json", {"selection": pin(stage / "selection.json")})


def desktop_command(stage, argv):
    need(isinstance(argv, list) and 0 < len(argv) < 80 and all(type(value) is str for value in argv),
         "S08_DESKTOP_JOB_ARGUMENTS")
    app = read_json(stage / "desktop-artifacts.json")["app"]
    need(HEX.fullmatch(app["sha256_hex"]), "S08_APP_DIGEST")
    app_path = stage / "desktop-builds" / app["sha256_hex"] / "app"
    need(app["path"] == str(app_path), "S08_DESKTOP_SELECTED_EXECUTABLE")
    observe(app_path, app["sha256_hex"], readonly=True)
    program = Path(shutil.which(argv[0]) or argv[0]).resolve()
    verifier = GUI / "scripts/s08_visible_staking.py"
    if program == app_path:
        need(argv[1:] in ([], ["--verify-denied-window"]), "S08_ORDINARY_APP_ARGUMENTS")
    else:
        need(program == Path("/usr/bin/python3").resolve() and len(argv) >= 3 and argv[1] == "-B"
             and Path(argv[2]).resolve() == verifier, "S08_SELECTED_DESKTOP_VERIFIER")
    return [str(program), *argv[1:]]


def join_job(live, active, *, completed):
    ident, label, proc = active
    row = live.reaper.reap_owned_group(label, proc, time.monotonic() + 45)
    write_json(live.output / "supervisor" / f"{ident}.result.json", {
        "returncode": row["exit_code"], "completed": completed, "cleanup": row,
    })
    need(row["group_empty"] and not row["forced"], "S08_OWNED_DESKTOP_JOIN")


def supervise(live, stage, s01, cut):
    queue = stage / "supervisor"
    active = None
    seen = set()
    audit = queue / "audit.json"
    finish = queue / "finish.json"
    next_observation = 0
    selection = read_json(queue / "ready.json")["selection"]
    live.reaper = s01.a8.b01.reaper
    try:
        while True:
            need(all(proc.poll() is None for proc in (*live.apps.values(), *live.engines.values())),
                 "S08_SELECTED_NATIVE_SERVICE_EXITED")
            if active is not None and active[2].poll() is not None:
                join_job(live, active, completed=True)
                active = None
            if active is None and audit.is_file() and not (queue / "audit-result.json").is_file():
                cut = live.signed_cut(cut["height"] - 1)
                accounting = live.owner_phase("accounting-after", cut)["accounting"]
                need(accounting["height"] == cut["height"], "S08_FINAL_SIGNED_ACCOUNTING_CUT")
                write_json(stage / "accounting-after.json", {"cut": cut, "accounting": accounting})
                write_json(queue / "audit-result.json", pin(stage / "accounting-after.json"))
            if active is None and finish.is_file():
                return
            if active is None:
                for path in sorted(queue.glob("*.request.json"), key=lambda item: item.stat().st_mtime_ns):
                    ident = path.name.removesuffix(".request.json")
                    if not re.fullmatch(r"[0-9a-f]{32}", ident) or ident in seen:
                        continue
                    args = desktop_command(stage, read_json(path))
                    label = "desktop-" + ident
                    proc = live.owned.spawn(label, args, {
                        "CEC_S08_FIXTURE_SELECTION": selection["path"],
                        "CEC_S08_FIXTURE_SELECTION_SHA256": selection["sha256_hex"],
                        "RAYON_NUM_THREADS": "4",
                    })
                    seen.add(ident)
                    active = (ident, label, proc)
                    break
            if time.monotonic() >= next_observation:
                live.maintain()
                height = live.tip((0, 1))
                if height > cut["height"] + 1:
                    cut = live.cut_at_successor(height)
                    write_json(stage / "signed-cut.json", cut, replace=True)
                next_observation = time.monotonic() + 2
            time.sleep(0.25)
    finally:
        if active is not None:
            join_job(live, active, completed=False)


def inside(root, stage):
    need(os.getpid() <= 3 and root.resolve(strict=True) == root
         and [name for _, name in socket.if_nameindex()] == ["lo"], "S08_OWNED_LOOPBACK_NAMESPACE")
    chosen = read_json(root / "s08-managed-source.json")
    managed = managed_checkout(chosen["path"])
    need(chosen["head"] == git(managed, "rev-parse", "HEAD"), "S08_PREPARED_MANAGED_HEAD")
    s01 = load(managed, "dpos-s01.py")
    members = s01.ORIGINALS
    with s01.controller_lock(root):
        s01, live = open_live(root, stage, managed)
        stopped = False
        try:
            live.launch(members)
            before = progressive(live)
            accounting = live.owner_phase("accounting-before", before)["accounting"]
            need(accounting["height"] == before["height"] and accounting["originals"] == {}
                 and accounting["total_fee_atoms"] == "0", "S08_FRESH_SIGNED_BASELINE")
            write_json(stage / "accounting-before.json", {"cut": before, "accounting": accounting})
            live.readiness()
            live.wait(live.financial_window, "S08_COMMON_FINANCIAL_CUT", 120)
            cut = live.signed_cut(before["height"])
            enrolled = live.owner_phase("enroll", cut)
            need(enrolled == {"phase": PHASE + "enroll", "height": cut["height"]}, "S08_EXACT_PROTECTED_ENROLLMENT")
            publish_selection(live, stage, cut, s01)
            print(stage, flush=True)
            supervise(live, stage, s01, cut)
            floor = live.stop(members)
            stopped = True
            need(set(floor) == set(members) and min(int(row["floor_height"]) for row in floor.values()) >= live.captured,
                 "S08_STOPPED_AUTHENTICATED_SIGNER_FLOORS")
            write_json(stage / "stopped-signers.json", floor)
        finally:
            try:
                if not stopped and (live.engines or live.apps):
                    live.stop(members, audit=False)
            finally:
                cleanup = s01.a8.b01.cleanup(live.owned)
                write_json(stage / "cleanup.json", cleanup)
        need(cleanup and all(row["group_empty"] and not row["forced"] for row in cleanup), "S08_OWNED_SERVICE_CLEANUP")


def request(args, stage):
    queue = stage / "supervisor"
    selected = read_json(stage / "launcher.json")
    need(launcher_identity(selected["pid"]) == selected and not (queue / "finish.json").exists(),
         "S08_SELECTED_CONTROLLER_NOT_LIVE")
    if args.phase == "attach-desktop":
        need(not (stage / "desktop.sock").exists() and all(
            (queue / (path.name.removesuffix(".request.json") + ".result.json")).is_file()
            for path in queue.glob("*.request.json")), "S08_DESKTOP_JOB_ACTIVE")
        app = canonical(args.app)
        need(HEX.fullmatch(args.app_sha256), "S08_APP_DIGEST")
        observe(app, args.app_sha256, readonly=True)
        build = stage / "desktop-builds" / args.app_sha256
        build.mkdir(mode=0o700, parents=True)
        target = build / "app"
        os.link(app, target, follow_symlinks=False)
        observe(target, args.app_sha256, readonly=True)
        record = {"app": {"path": str(target), "sha256_hex": args.app_sha256}}
        write_json(build / "attachment.json", record)
        write_json(stage / "desktop-artifacts.json", record, replace=True)
    elif args.phase in {"audit", "finish"}:
        need(args.phase == "finish" or (queue / "ready.json").is_file(), "S08_PROTECTED_OPEN_NOT_READY")
        write_json(queue / (args.phase + ".json"), {"requested": True})
    else:
        need((queue / "ready.json").is_file(), "S08_PROTECTED_OPEN_NOT_READY")
        argv = args.command[1:] if args.command[:1] == ["--"] else args.command
        argv = desktop_command(stage, argv)
        ident = uuid.uuid4().hex
        write_json(queue / f"{ident}.request.json", argv)
        print(ident, flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    for phase in ("build", "seal", "prepare"):
        command = phases.add_parser(phase)
        command.add_argument("--managed-source", type=Path, required=True)
        if phase in {"build", "seal"}:
            command.add_argument("--output", type=Path, required=True)
        if phase == "build":
            command.add_argument("--target", type=Path, required=True)
        elif phase == "seal":
            command.add_argument("--guard-candidate", type=Path, required=True)
            command.add_argument("--selection-name", default="selected.json")
        elif phase == "prepare":
            command.add_argument("name")
            command.add_argument("--build", required=True)
            command.add_argument("--min-free-bytes", type=int, required=True)
            command.add_argument("--min-free-inodes", type=int, required=True)
    for phase in ("launch", "inside", "attach-desktop", "audit", "finish", "submit"):
        command = phases.add_parser(phase)
        command.add_argument("name")
        if phase == "launch":
            command.add_argument("--desktop-x11", action="store_true")
        elif phase == "attach-desktop":
            command.add_argument("--app", type=Path, required=True)
            command.add_argument("--app-sha256", required=True)
        elif phase == "submit":
            command.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.phase == "build":
        build_roles(args)
    elif args.phase == "seal":
        seal(args)
    else:
        root = root_path(args.name)
        stage = root / "s08-gui"
        if args.phase == "prepare":
            prepare(args, root)
        elif args.phase == "launch":
            launch(root, stage, args.desktop_x11)
        elif args.phase == "inside":
            inside(root, stage)
        else:
            request(args, stage)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda number, _frame: (_ for _ in ()).throw(SystemExit(128 + number)))
    main()
