#!/usr/bin/env python3
"""Build and select the immutable managed roles for one inactive S01 candidate."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tomllib

from cec_artifacts import NAME, Store, need, observe, read_json, write_json

CHECKOUT = Path(__file__).resolve().parents[1]
BUILDS = CHECKOUT / ".local/dpos-s01-builds"
PROFILE = "78234d4a98243889157f164ec6a870e1adf4c071a0a485a3ad8f792fcd0ce412"
BOUNDARY = "DPOS-S01"
A8_BUILD = "463573576bd89bd122f8fc68dcfb5169ab800a180b6934831d3942175b3b0247"
RUST_INPUTS = ("Cargo.lock", "Cargo.toml", "rust-toolchain.toml", ".cargo", "crates", "artifacts")
RUST_ROLES = {
    "node": ("cec-node", False, ["build", "-p", "cec-node", "--bin", "cec-node"]),
    "fixture": ("cec_abci", True, ["test", "-p", "cec-abci", "--lib", "--no-run"]),
    "owner": ("cec_wallet", True, ["test", "-p", "cec-wallet", "--lib", "--no-run"]),
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(*args, cwd=CHECKOUT):
    return subprocess.check_output(["git", *args], cwd=cwd)


def changed_inputs(scope):
    paths = git("diff", "--name-only", "-z", "HEAD", "--", *scope)
    paths += git("ls-files", "--others", "--exclude-standard", "-z", "--", *scope)
    return {os.fsdecode(path) for path in paths.split(b"\0") if path}


def rust_inputs():
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    configs = (cargo_home / "config.toml", cargo_home / "config")
    files = {name: sha(CHECKOUT / name) for name in sorted(changed_inputs(RUST_INPUTS)) if (CHECKOUT / name).is_file()}
    for path in [*(CHECKOUT / name for name in RUST_INPUTS[:3]), *configs]:
        if path.is_file():
            files[str(path.relative_to(CHECKOUT) if path.is_relative_to(CHECKOUT) else path)] = sha(path)
    return {"head": git("rev-parse", "HEAD").decode().strip(), "files": files,
            "delta_sha256": hashlib.sha256(git("diff", "--binary", "HEAD", "--", *RUST_INPUTS)).hexdigest()}


def verify_hashes(files):
    for relative, expected in files.items():
        need(sha(CHECKOUT / relative) == expected, f"S01_SOURCE_CHANGED: {relative}")


def rust_build(output, target_dir):
    BUILDS.mkdir(mode=0o700, parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    store = Store(create=False)
    source = rust_inputs()
    write_json(output / "source-before.json", source)
    env = {**os.environ, "CARGO_BUILD_JOBS": "16", "CARGO_TARGET_DIR": str(target_dir.resolve())}
    main_checkout = (CHECKOUT / git("rev-parse", "--git-common-dir").decode().strip()).resolve().parent
    env.setdefault("CLANG_PATH", str(main_checkout / ".local/toolchains/clang18/usr/bin/clang-18"))
    env.setdefault("LIBCLANG_PATH", "/usr/lib/x86_64-linux-gnu/libclang-18.so.18")
    need(os.access(env["CLANG_PATH"], os.X_OK) and Path(env["LIBCLANG_PATH"]).is_file(), "S01_CLANG")
    receipts = {}
    for role, (name, is_test, options) in RUST_ROLES.items():
        features = "pndr-local-network-candidate"
        if role == "owner":
            features += ",wallet-accounts-candidate"
        argv = ["cargo", *options, "-j", "16", "--locked", "--release", "--features", features,
                "--message-format=json"]
        log = output / f"{role}.jsonl"
        print(f"Building S01 {role}", flush=True)
        with log.open("xb") as stdout, (output / f"{role}.stderr").open("xb") as stderr:
            subprocess.run(argv, cwd=CHECKOUT, env=env, check=True, stdout=stdout, stderr=stderr)
        selected = []
        with log.open() as stream:
            for line in stream:
                row = json.loads(line)
                if (row["reason"] == "compiler-artifact" and row["target"]["name"] == name
                        and row["profile"]["test"] == is_test and row["executable"]):
                    selected.append(row)
        need(len(selected) == 1, f"S01_CARGO_ARTIFACT_{role}")
        binary = Path(selected[0]["executable"])
        receipts[role] = {"argv": argv, "artifact": selected[0], "log_sha256": sha(log),
                          "binary_sha256": store.import_file(binary)}
        need(rust_inputs() == source, "S01_RUST_SOURCE_CHANGED_DURING_BUILD")
    settings = ("CARGO_BUILD_JOBS", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER",
                "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "CLANG_PATH", "LIBCLANG_PATH",
                "CARGO_PROFILE_RELEASE_DEBUG", "CARGO_PROFILE_RELEASE_STRIP", "CARGO_PROFILE_RELEASE_OPT_LEVEL",
                "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
    write_json(output / "rust-receipt.json", {"source": source, "roles": receipts,
               "cargo": subprocess.check_output(["cargo", "--version"], cwd=CHECKOUT, env=env, text=True).strip(),
               "rustc": subprocess.check_output(["rustc", "-vV"], cwd=CHECKOUT, env=env, text=True),
               "build_environment": {key: env[key] for key in settings if key in env}})


def reusable_roles(store, engine_lock_path, lock):
    path = store.root / "builds" / f"{A8_BUILD}.json"
    need(sha(path) == A8_BUILD, "S01_A8_MANIFEST_CHANGED")
    historical = read_json(path)
    engine = historical["provenance"]["role_builds"]["engine"]
    archive = historical["provenance"]["role_builds"]["archive"]
    need(sha(engine_lock_path) == engine["lock_sha256"], "S01_ENGINE_LOCK_CHANGED")
    need(historical["roles"]["engine"]["sha256"] == lock["engine"]["binary_sha256"], "S01_ENGINE_IDENTITY")
    cargo = tomllib.loads((CHECKOUT / "Cargo.lock").read_text())
    for package in lock["rust_abci"]["packages"]:
        need(any(all(candidate.get(key) == value for key, value in package.items()) for candidate in cargo["package"]),
             f"S01_ENGINE_WIRE_DEPENDENCY: {package['name']}")
    verify_hashes(archive["checked_source_sha256"])
    archive_scope = ("experiments/pndr-private", "crates/cec-crypto", "crates/cec-nam/src")
    need(not git("diff", archive["source_commit"], "--", *archive_scope)
         and not git("ls-files", "--others", "--exclude-standard", "--", *archive_scope), "S01_ARCHIVE_SOURCE_CHANGED")
    paths = {role: store.verify(historical["roles"][role]["sha256"], historical["roles"][role]["bytes"])
             for role in ("engine", "archive")}
    return paths, {"build_id": A8_BUILD, "engine": engine, "archive": archive}


def freeze(output, args):
    store = Store(create=False)
    rust_path = output / "rust-receipt.json"
    rust = read_json(rust_path)
    need(rust["source"] == rust_inputs(), "S01_RUST_BUILD_SOURCE_CHANGED")
    need(set(rust["roles"]) == set(RUST_ROLES), "S01_RUST_BUILD_ROLE_SET")
    engine_lock_path = CHECKOUT / "artifacts/abci-engine-lock.json"
    engine_lock = read_json(engine_lock_path)
    roles, reused = reusable_roles(store, engine_lock_path, engine_lock)
    roles.update({role: store.verify(receipt["binary_sha256"]) for role, receipt in rust["roles"].items()})

    guard = read_json(args.guard_candidate)
    need(guard["status"] == "COMPONENT_TESTS_PASS" and guard["upstream_commit"] == engine_lock["engine"]["commit"]
         and guard["original_engine_lock_sha256"] == sha(engine_lock_path), "S01_GUARD_ENGINE_LOCK")
    verify_hashes({f"tools/engine-guard/{name}": expected for name, expected in guard["source_sha256"].items()})
    verify_hashes(guard["test_dependency_sha256"])
    roles["guard"] = Path(guard["binary"])
    observe(roles["guard"], guard["binary_sha256"], readonly=True)

    observer = read_json(args.observer_lock)
    need(observer == read_json(args.observer_evidence / "resolved-lock.json")
         and observer["status"] == "VERIFIED_LOCAL_BUILD"
         and observer["capability"] == "cec-dpos-s01-candidate-v1"
         and observer["engine_commit"] == engine_lock["engine"]["commit"]
         and observer["engine_lock_sha256"] == sha(engine_lock_path), "S01_OBSERVER_ENGINE_LOCK")
    verify_hashes(observer["sources_sha256"])
    roles["helper"] = args.observer_evidence / "cec-engine-observer"
    observe(roles["helper"], observer["binary_sha256"])

    runner = ("scripts/dpos-s01-build.py", "scripts/dpos-s01.py", "scripts/dpos-b10-a8.py",
              "scripts/dpos-b10-a7.py", "scripts/dpos-b10-a8-journey.py", "scripts/cec_artifacts.py")
    source = {name: sha(CHECKOUT / name) for name in runner}
    source.update({name: expected for name, expected in rust["source"]["files"].items() if not Path(name).is_absolute()})
    provenance = {"boundary": BOUNDARY, "profile": PROFILE, "source_commit": rust["source"]["head"],
                  "selected_source_sha256": source, "reused_a8": reused, "rust": rust,
                  "rust_receipt_sha256": sha(rust_path), "guard": guard, "observer": observer,
                  "guard_receipt_sha256": sha(args.guard_candidate), "observer_receipt_sha256": sha(args.observer_lock),
                  "guard_commands_sha256": sha(args.guard_candidate.parent / "commands.json"),
                  "observer_commands_sha256": sha(args.observer_evidence / "commands.json")}
    build_id = store.publish_build(roles, provenance)
    _, selected = store.select(build_id)
    expected = {"guard": guard["binary_sha256"], "helper": observer["binary_sha256"]}
    expected.update({role: receipt["binary_sha256"] for role, receipt in rust["roles"].items()})
    expected.update({role: roles[role].name for role in ("engine", "archive")})
    need(all(row["sha256"] == expected[role] for role, row in selected["roles"].items()), "S01_BUILD_ROLE_CHANGED")
    verify_hashes(source)
    write_json(output / "selected.json", {"build_id": build_id, "store": str(store.root), "roles": selected["roles"]})
    print(build_id)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    rust = commands.add_parser("rust")
    rust.add_argument("name")
    rust.add_argument("--target-dir", type=Path, required=True)
    selected = commands.add_parser("freeze")
    selected.add_argument("name")
    selected.add_argument("--guard-candidate", type=Path, required=True)
    selected.add_argument("--observer-lock", type=Path, required=True)
    selected.add_argument("--observer-evidence", type=Path, required=True)
    args = parser.parse_args()
    need(NAME.fullmatch(args.name), "S01_BUILD_NAME")
    output = BUILDS / args.name
    if args.command == "rust":
        rust_build(output, args.target_dir)
    else:
        freeze(output, args)


if __name__ == "__main__":
    main()
