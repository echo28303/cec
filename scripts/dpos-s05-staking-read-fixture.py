#!/usr/bin/env python3
"""Seed one disposable protected staking position for the ordinary S05 reader."""

import argparse
import importlib.util
import os
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("s05_dpos_s01", SOURCE / "scripts/dpos-s01.py")
s01 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s01)
need, read, save, digest = s01.need, s01.read, s01.save, s01.digest
MEMBERS = s01.ORIGINALS
PREPARED_SCHEMA = "cec-w21-w27-s05-seed-preparation-v1"


def pinned(path):
    return {"path": str(path), "sha256_hex": digest(path)}


def prepared_selection(build_id, support_commit):
    return {
        "schema": PREPARED_SCHEMA,
        "build_id": build_id,
        "support_commit": support_commit,
        "driver_sha256_hex": digest(Path(__file__)),
    }


def prepare(args, root):
    need(not os.path.lexists(root), "S05_FIXTURE_ROOT_MUST_BE_ABSENT")
    s01.prepare(args)
    save(root / "s05-prepared.json", prepared_selection(args.build, args.support_commit))


def captured_successor(live, height):
    live.observe_height(height, MEMBERS)
    live.capture(height, 0)
    pin = live.independent_pin(height, 1)
    block = read(live.root / f"history/block-{height}.json")["result"]
    commit = read(live.root / f"history/commit-{height}.json")["result"]["signed_header"]
    need(block["block_id"]["hash"].lower() == read(pin)["header_hash"]
         and commit["header"] == block["block"]["header"]
         and commit["commit"]["block_id"] == block["block_id"],
         "S05_INDEPENDENT_SIGNED_HEADER_SELECTION")
    return pinned(pin)


def selected_cut(live, later_pin):
    root, output = live.root, live.output
    confirm = read(output / "owner-confirm.request.json")
    retained = read(root / "owner-deposit-confirmation.json")
    candidate = read(root / "owner-deposit-candidate.json")
    deposit = read(root / "owner-deposit-intent.json")
    cut = confirm["history_height"]
    inclusion = retained["height"]
    pin = confirm["history_pin"]
    need(retained["completed"] is True and retained["outputs"] == 1
         and retained["payout_atoms"] == 0 and retained["plan"] == candidate["plan"]
         and retained["transaction"] == candidate["transaction"]
         and 10 < inclusion <= cut
         and deposit["op"] == "deposit" and deposit["principal_atoms"] == 25
         and deposit["role"] == "delegation" and deposit["fee"] == 0,
         "S05_RETAINED_ORIGINAL_CLAIM_SEED")
    need(pinned(Path(pin["path"])) == pin and read(Path(pin["path"]))["header_height"] == cut + 1
         and read(Path(later_pin["path"]))["header_height"] == live.captured == cut + 2,
         "S05_EXACT_OWNER_CUT_AND_LATER_SUCCESSOR")
    profile = root / "profile"
    engine = root / "v0/engine/config/genesis.json"
    need(digest(engine) == live.prepared["genesis_sha256"], "S05_SELECTED_ENGINE_GENESIS")
    return {
        "schema": "cec-w21-w27-s05-staking-read-fixture-v1",
        "root": str(root),
        "build": pinned(root / "artifact-build.json"),
        "driver_sha256_hex": digest(Path(__file__)),
        "profile": {
            "id_hex": s01.PROFILE,
            "block_interval_ms": live.network["block_interval_ms"],
            "epoch_blocks": live.network["epoch_blocks"],
            "directory": str(profile),
            "files": [pinned(profile / name) for name in (
                "Cargo.lock", "initialization-trust.json", "nam-parameters.bin", "nam-verifier.bin",
            )],
        },
        "engine_genesis": pinned(engine),
        "authorization": confirm["authorization"],
        "history_helper": pinned(Path(confirm["history_helper"])),
        "history_blocks": str(root / "history"),
        "archive_worker": confirm["archive_worker"],
        "cut": {"height": cut, "successor": pin},
        "later_cut": {"height": cut + 1, "successor": later_pin},
        "owner": {
            "vault": str(root / "owner"),
            "directory": str(root / "owner/account"),
            "identity": pinned(root / "owner-identity.json"),
            "password_file": str(root / "owner-password.bin"),
            "chain_guard": str(root / "owner-chain-guard"),
            "original_height": read(root / "owner-setup.json")["height"],
        },
        "original": {
            "confirmed": pinned(root / "owner-deposit-confirmation.json"),
            "candidate": pinned(root / "owner-deposit-candidate.json"),
            "inclusion_height": inclusion,
            "plan": retained["plan"],
            "transaction": retained["transaction"],
            "principal_atoms": deposit["principal_atoms"],
            "pool": deposit["pool"],
        },
    }


def seed(root):
    selection = read(root / "selection.json")
    need(read(root / "s05-prepared.json") == prepared_selection(
        selection["build_id"], selection["support_commit"]), "S05_EXACT_PREPARATION")
    with s01.controller_lock(root):
        output = root / "s05-seed"
        s01.a8.b07.private_directory(output)
        live = s01.Live(root, output)
        stopped = False
        try:
            live.launch(MEMBERS)
            for height in (1, 5, 10):
                captured_successor(live, height)
            live.readiness()
            # Includes exact approved proof, submission, native inclusion and
            # original confirmation. The ordinary S05 process runs after stop.
            live.deposit()
            cut = read(output / "owner-confirm.request.json")["history_height"]
            later_pin = captured_successor(live, cut + 2)
            fixture = selected_cut(live, later_pin)
            finality = live.stop(MEMBERS)
            stopped = True
            need(set(finality) == set(MEMBERS), "S05_ALL_ORIGINAL_SIGNERS_STOPPED")
            last_signed_height = min(int(row["highest_private_height"]) for row in finality.values())
            last_committed_height = min(int(row["floor_height"]) for row in finality.values())
            need(last_committed_height >= live.captured, "S05_STOPPED_NATIVE_HISTORY_FLOOR")
            fixture["history_boundary"] = {
                "captured_height": live.captured,
                "minimum_native_signed_height": last_signed_height,
                "minimum_native_committed_height": last_committed_height,
            }
        finally:
            try:
                if not stopped and (live.engines or live.apps):
                    live.stop(MEMBERS, audit=False)
            finally:
                cleanup = s01.a8.b01.cleanup(live.owned)
                save(output / "cleanup.json", cleanup)
        need(cleanup and all(row["group_empty"] and not row["forced"]
                             and row["exit_code"] == 0 for row in cleanup),
             "S05_OWNED_PROCESS_CLEANUP")
        fixture["cleanup"] = pinned(output / "cleanup.json")
        save(output / "fixture.json", fixture)
        print(output / "fixture.json", flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    preparation = phases.add_parser("prepare")
    preparation.add_argument("name")
    preparation.add_argument("--build", required=True)
    preparation.add_argument("--support-commit", required=True)
    preparation.add_argument("--min-free-bytes", type=int, required=True)
    preparation.add_argument("--min-free-inodes", type=int, required=True)
    phases.add_parser("seed").add_argument("name")
    args = parser.parse_args()
    need(args.name.startswith("w21-s05-") and len(args.name) > len("w21-s05-"),
         "S05_DISPOSABLE_FIXTURE_NAME")
    root = s01.root_path(args.name)
    if args.phase == "prepare":
        prepare(args, root)
    else:
        seed(root)


if __name__ == "__main__":
    main()
