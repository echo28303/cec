#!/usr/bin/env python3
"""Prepare and observe the isolated S01 installation selected by the S12 desktop."""

import argparse
import importlib.util
import os
from pathlib import Path
import re
import signal
import time


SOURCE = Path(__file__).resolve()
CHECKOUT = SOURCE.parents[1]
spec = importlib.util.spec_from_file_location("s12_native_operator", SOURCE.with_name("w21-s12-local-operator.py"))
s12 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s12)
s11, s10, s01, a8, artifacts = s12.s11, s12.s10, s12.s01, s12.a8, s12.artifacts
need, read, save, digest = s12.need, s12.read, s12.save, s12.digest
MANAGED, PEERS = s12.MANAGED, s12.PEERS
ORIGINALS = (*PEERS, MANAGED)
PURPOSE = "CEC Wallet GUI S12 isolated native operator"


def process_identity(pid):
    proc = Path("/proc") / str(pid)
    state = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return {
        "pid": pid,
        "start_ticks": int(state[19]),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "net_namespace": os.readlink(proc / "ns/net"),
        "user_namespace": os.readlink(proc / "ns/user"),
    }


def selected_namespace(host_net, host_user):
    namespace = process_identity(os.getpid())
    devices = [line.split(":", 1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]]
    need(namespace["net_namespace"] != host_net and namespace["user_namespace"] != host_user
         and devices == ["lo"], "S12_PRIVATE_LOOPBACK_NETWORK_NAMESPACE")
    return namespace


def replace_cut(output, value):
    next_cut = output / f"latest-verified-cut-{value['header_height']}.json"
    save(next_cut, value)
    next_cut.replace(output / "latest-verified-cut.json")
    artifacts.fsync_dir(output)


class DesktopFixture:
    def __init__(self, live):
        self.live = live
        self.output = live.output
        self.endpoints = s10.endpoints_for(live.nodes[MANAGED])
        self.home = live.role_home(MANAGED)
        self.latest = 0

    def marker(self, name, seconds):
        path = self.output / name
        abort = self.output / "desktop-aborted.json"

        def published():
            need(not abort.exists(), "S12_DESKTOP_REPORTED_ABORT")
            return {"record": read(path)} if path.is_file() else None

        return self.live.wait(published, name, seconds)["record"]

    def verified_cut(self, height, label):
        self.live.wait(lambda: self.live.tip(ORIGINALS) >= height, label, 180)
        signed = s10.observe_signed(self.live, height)
        self.live.capture(height, PEERS[0])
        self.live.owned.finite(label, [
            self.live.root / "bin/helper", "--cec-dpos-s01-candidate", "--verify-evidence",
            "--genesis", self.live.root / "engine-genesis.json", "--genesis-sha256",
            self.live.prepared["genesis_sha256"], "--height", str(height),
            "--blocks", self.live.root / "history",
        ], 60)
        self.live.mark(label, **signed, verification_sha256=digest(self.output / f"{label}.stdout"))

    def publish_cut(self, height, *, first=False):
        if height <= self.latest:
            return read(self.output / "latest-verified-cut.json")
        self.live.capture(height, PEERS[0])
        pin = self.live.independent_pin(height, PEERS[1])
        # The wallet verifies the selected header and the captured signed
        # history against its own independent trust guard before using it.
        cut = {"header_height": height, "pin_sha256": digest(pin)}
        if first:
            save(self.output / "first-verified-cut.json", cut)
        replace_cut(self.output, cut)
        self.latest = height
        return cut

    def current_financial_cut(self):
        cuts = self.live.common_financial_cut(ORIGINALS, MANAGED)
        if not cuts or cuts[0]["height"] < 11:
            return None
        height = cuts[0]["height"]
        cut = self.publish_cut(height)
        pin = read(self.output / f"independent-header-{height}.json")
        if not s12.joined_operator_cut(self.live, height, pin["header_hash"], financial=True):
            return None
        if not all((self.live.financial_status(role) or {}).get("financial_ready") for role in ORIGINALS):
            return None
        return cut

    def wait_with_history(self, name, *, financially_active=False, seconds=240):
        path = self.output / name

        def progressed():
            need(not (self.output / "desktop-aborted.json").exists(), "S12_DESKTOP_REPORTED_ABORT")
            if path.is_file():
                return {"record": read(path)}
            height = self.live.tip(PEERS)
            if height > self.latest:
                self.publish_cut(height)
            if financially_active:
                self.live.join_financial_cut(ORIGINALS, MANAGED)
            return None

        return self.live.wait(progressed, name, seconds)["record"]

    def exercise(self, selection):
        # Preparing custody need not wait until the final app is built. The
        # controller owns no live services while waiting for the desktop.
        self.marker("desktop-enabled.json", float("inf"))
        s10.expect_endpoints_closed(self.endpoints)
        s11.check_native_owner_locks(self.home, held=False)
        need(s11.signer_manifest(self.live, s12.SCHEMA) == selection,
             "S12_DESKTOP_ENABLE_CHANGED_INITIAL_SIGNING_HISTORY")
        self.live.mark("desktop_enable_inert", endpoints_closed=len(self.endpoints))
        self.live.launch(PEERS)
        save(self.output / "peers-ready.json", {"roles": PEERS})
        self.marker("desktop-started.json", 360)
        s11.check_native_owner_locks(self.home, held=True)

        for label, height in (("first_block", 1), ("one_epoch", 5), ("two_epochs", 10)):
            self.verified_cut(height, label)
        self.publish_cut(10, first=True)
        ready = self.live.wait(self.current_financial_cut, "S12_GUI_FINANCIALLY_READY_SIGNED_SUCCESSOR", 180)
        save(self.output / "admin-ready.json", ready)
        save(self.output / "before-desktop-metadata.json", s12.passive_cut(self.live))
        self.wait_with_history("desktop-metadata.json", financially_active=True)

        self.wait_with_history("desktop-stopped.json")
        s10.expect_endpoints_closed(self.endpoints)
        s11.check_native_owner_locks(self.home, held=False)
        first_stopped = s12.stopped_identity(self.home)
        save(self.output / "first-stopped-file-identities.json", first_stopped)

        resumed = self.wait_with_history("desktop-resumed.json")
        s11.check_native_owner_locks(self.home, held=True)
        stopped_height = resumed["stopped_height"]
        need(type(stopped_height) is int and stopped_height >= 10, "S12_RESUME_ORIGINAL_STOP_HEIGHT")

        def resumed_commit():
            tip = self.live.tip(ORIGINALS)
            for height in range(stopped_height + 1, tip + 1):
                signed = s10.observe_signed(self.live, height, present=True)
                if signed is not None:
                    return signed
            return None

        signed = self.live.wait(resumed_commit, "S12_GUI_RESUMED_SAME_SIGNER_COMMIT", 180)
        self.verified_cut(signed["height"], "resumed_signed_successor")
        self.publish_cut(signed["height"])
        resume_pin = self.live.independent_pin(signed["height"], PEERS[1])
        save(self.output / "resume-signed.json", {**signed, "pin_sha256": digest(resume_pin)})
        self.wait_with_history("desktop-final-stopped.json")
        s10.expect_endpoints_closed(self.endpoints)
        s11.check_native_owner_locks(self.home, held=False)
        final_stopped = s12.stopped_identity(self.home)
        save(self.output / "final-stopped-file-identities.json", final_stopped)

        stopped_height = int(read(self.home / "engine/data/priv_validator_state.json")["height"])
        first_peer_height = max(self.live.tip(PEERS), stopped_height) + 1
        self.live.wait(lambda: self.live.tip(PEERS) >= first_peer_height + 1,
                       "S12_GUI_PEER_DUTY_SUCCESSOR", 100)
        stopped_vote = s10.observe_signed(self.live, first_peer_height, present=False)
        need(stopped_vote is not None, "S12_STOPPED_SIGNER_DID_NOT_SIGN_PEER_SUCCESSOR")
        final_cut = self.publish_cut(first_peer_height + 1)
        save(self.output / "stopped-history-ready.json", {**final_cut, "absent_at": first_peer_height})
        self.marker("desktop-cold-complete.json", 360)
        need(s12.stopped_identity(self.home) == final_stopped, "S12_COLD_READ_CHANGED_NATIVE_STOPPED_FILES")
        return {"final_cut": final_cut, "resume_signed_height": signed["height"], "stopped_vote": stopped_vote}


def serve(args):
    namespace = selected_namespace(args.host_network, args.host_user)
    root = s01.root_path(args.name)
    output = CHECKOUT / ".local/s12" / args.name
    need(not root.exists() and not output.exists() and len(os.fsencode(output / "desktop.sock")) < 108,
         "S12_NEW_FIXTURE_AND_SHORT_PRIVATE_DESKTOP_SOCKET")
    store, _, build = s01.load_build(args.build)
    provenance = build["provenance"]
    need(provenance["purpose"] == PURPOSE and provenance["rust"]["source"] == s11.build_source.rust_inputs()
         and provenance["selected_source_sha256"][str(SOURCE.relative_to(CHECKOUT))] == digest(SOURCE),
         "S12_EXACT_DESKTOP_FIXTURE_BUILD")
    preparer = store.verify(provenance["wallet_sha256"])
    s01.prepare(args)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    a8.b07.private_directory(output)
    with s01.controller_lock(root):
        live = s01.Live(root, output)
        fixture = DesktopFixture(live)
        failure = None
        try:
            s12.check_cadence(live)
            selection = s11.signer_manifest(live, s12.SCHEMA)
            manifest = root / "s12-operator.json"
            save(manifest, selection)
            manifest_sha = digest(manifest)
            live.owned.finite("prepare-desktop-custody", [
                preparer, root, output, manifest_sha, "--prepare-desktop-custody",
            ], 120)
            owner = read(output / "desktop-custody-ready.json")["wallet_owner_hex"]
            roles = s11.public_roles(live, owner)
            save(output / "public-role-check.json", roles)
            pool = live.public["nodes"][s12.ADMIN]
            selection_path = output / "desktop-selection.json"
            save(selection_path, {
                "operator_root": str(root), "operator_manifest_sha256": manifest_sha,
                "wallet_root": str(output), "custody_sha256": digest(output / "fixture-custody.json"),
                "genesis_sha256": live.prepared["genesis_sha256"], "permit_sha256": live.prepared["permit_sha256"],
                "pool": pool["pool_hex"], "administrator": pool["operator_hex"],
            })
            save(output / "desktop-ready.json", {
                **namespace, "selection": str(selection_path), "selection_sha256": digest(selection_path),
                "operator_root": str(root), "wallet_root": str(output), "build_id": args.build,
                "preparer_sha256": provenance["wallet_sha256"], "profile": s01.PROFILE,
                "block_interval_ms": 12000, "epoch_blocks": 5, "source_commit": live.selection["source_commit"],
            })
            live.mark("desktop_fixture_prepared", selection_sha256=digest(selection_path),
                      prepare_seconds=live.prepared["seconds"])
            result = fixture.exercise(selection)
        except BaseException as error:
            failure = error
            save(output / "fixture-abort.json", {"class": type(error).__name__, "reason": str(error)})
            raise
        finally:
            s10.cleanup(live, failure)
    endpoints = [endpoint for node in live.nodes for endpoint in s10.endpoints_for(node)]
    s10.expect_endpoints_closed(endpoints)
    save(output / "result.json", {"status": "PASS", "selected_endpoints_closed": len(endpoints), **result})


def run(args):
    host = process_identity(os.getpid())
    local = CHECKOUT / ".local"
    local.mkdir(mode=0o700, exist_ok=True)
    store = artifacts.resolve_store_root()
    common = Path(os.path.commonpath((local, store)))
    # S01 materializes immutable executables by hard link under the managed
    # store lock. Both paths must be visible through the same mount.
    need(common != Path("/") and local.stat().st_dev == store.stat().st_dev,
         "S12_ARTIFACT_AND_FIXTURE_SAME_FILESYSTEM")
    os.execve("/usr/bin/bwrap", [
        "bwrap", "--unshare-user", "--unshare-net", "--new-session", "--die-with-parent",
        "--ro-bind", "/", "/", "--bind", str(common), str(common), "--dev-bind", "/dev", "/dev",
        "--proc", "/proc", "--tmpfs", "/tmp", "--chdir", str(CHECKOUT), "--",
        "/usr/bin/python3", "-B", str(SOURCE), "serve", args.name,
        "--build", args.build, "--support-commit", args.support_commit,
        "--min-free-bytes", str(args.min_free_bytes), "--min-free-inodes", str(args.min_free_inodes),
        "--host-network", host["net_namespace"], "--host-user", host["user_namespace"],
    ], os.environ)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freeze = commands.add_parser("freeze", help="freeze actual Rust and authenticated retained native roles")
    freeze.add_argument("name")
    freeze.add_argument("--guard-candidate", type=Path, required=True)
    for command in ("run", "serve"):
        sub = commands.add_parser(command)
        sub.add_argument("name")
        sub.add_argument("--build", required=True)
        sub.add_argument("--support-commit", required=True)
        sub.add_argument("--min-free-bytes", type=int, default=2**30)
        sub.add_argument("--min-free-inodes", type=int, default=1024)
        if command == "serve":
            sub.add_argument("--host-network", required=True)
            sub.add_argument("--host-user", required=True)
    args = parser.parse_args()
    need(re.fullmatch(r"s12-gui-[a-z0-9-]{1,32}", args.name), "S12_VERSIONED_DESKTOP_SELECTION")
    if args.command == "freeze":
        output = CHECKOUT / ".local/w21-s12-builds" / args.name
        s11.freeze(output, args.guard_candidate, rust_roles=s12.RUST_ROLES, build_label="s12", purpose=PURPOSE,
                   scripts=(*s11.SCRIPTS, s12.SOURCE.name, SOURCE.name))
        return
    need(args.min_free_bytes > 0 and args.min_free_inodes > 0, "S12_POSITIVE_RESOURCE_FLOORS")
    if args.command == "run":
        run(args)
        return

    def interrupted(_signum, _frame):
        # Chain polls retry temporary socket errors. A controller stop must
        # escape that retry boundary and perform the ordered shutdown.
        raise KeyboardInterrupt("S12 desktop fixture interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    serve(args)


if __name__ == "__main__":
    main()
