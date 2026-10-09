#!/usr/bin/env python3
"""Validate and stage the public inputs used by focused W07 fixtures."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import uuid


ROOT = Path(__file__).resolve().parents[3]
INPUTS = Path(__file__).resolve().parent / "fixture-inputs/w07-signed-history-v1"
MANIFEST_SHA256 = "5a85205fba68e603eb9eb4ee2cedcbb27d51dd43b1d970088b651c0c1b111bd2"
INPUT_SCHEMA = "cec-w07-snapshot-inputs-v1"
FIXTURE_SCHEMA = "cec-wallet-w07-snapshot-fixture-v1"
HISTORY_HEIGHTS = [5, 6, 7]
CHECKPOINT_HEIGHTS = list(range(1, 8))
MAX_DESCRIPTOR_BYTES = 64 * 1024
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_OBSERVER_BYTES = 1024 * 1024 * 1024

PUBLIC_PATHS = {
    "Cargo.lock": ROOT / "Cargo.lock",
    "crypto-lock.json": INPUTS / "crypto-lock.json",
    "crypto-profile.json": INPUTS / "crypto-profile.json",
    "engine-genesis.json": INPUTS / "engine-genesis.json",
    "verification-key.bin": INPUTS / "verification-key.bin",
}
for _height in CHECKPOINT_HEIGHTS:
    PUBLIC_PATHS[f"history/block-{_height}.json"] = INPUTS / "history" / f"block-{_height}.json"
    PUBLIC_PATHS[f"history/commit-{_height}.json"] = INPUTS / "history" / f"commit-{_height}.json"

FIXTURE_FIELDS = {
    "schema", "engine_genesis_file", "engine_genesis_sha256", "expected_config_hash",
    "native_observer", "native_observer_sha256", "crypto_profile", "crypto_profile_sha256",
    "crypto_lock", "crypto_lock_sha256", "verification_key", "verification_key_sha256",
    "cargo_lock", "cargo_lock_sha256", "history_dir", "history_heights", "checkpoints",
}
LOWER_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class FixtureError(Exception):
    """A fixed, safe fixture error code."""


def need(value: object, code: str) -> None:
    if not value:
        raise FixtureError(code)


def _pairs_no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        need(key not in value, "W07_SNAPSHOT_FIXTURE_ENCODING")
        value[key] = item
    return value


def _read_regular(path: Path, maximum: int, code: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise FixtureError(code) from None
    try:
        metadata = os.fstat(fd)
        need(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= maximum, code)
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = os.read(fd, min(1024 * 1024, maximum + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            need(size <= maximum, code)
        return b"".join(chunks)
    except OSError:
        raise FixtureError(code) from None
    finally:
        os.close(fd)


def _sha256(path: Path, maximum: int, *, executable: bool = False) -> str:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise FixtureError("W07_SNAPSHOT_OBSERVER_FILE") from None
    digest = hashlib.sha256()
    try:
        metadata = os.fstat(fd)
        need(stat.S_ISREG(metadata.st_mode), "W07_SNAPSHOT_OBSERVER_FILE")
        need(metadata.st_size <= maximum, "W07_SNAPSHOT_OBSERVER_BOUND")
        if executable:
            need(metadata.st_mode & 0o111 != 0, "W07_SNAPSHOT_OBSERVER_EXECUTABLE")
            need(metadata.st_mode & 0o022 == 0, "W07_SNAPSHOT_OBSERVER_WRITABLE")
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            need(total <= maximum, "W07_SNAPSHOT_OBSERVER_BOUND")
            digest.update(chunk)
    except OSError:
        raise FixtureError("W07_SNAPSHOT_OBSERVER_FILE") from None
    finally:
        os.close(fd)
    return digest.hexdigest()


def _json(path: Path, maximum: int, code: str) -> object:
    raw = _read_regular(path, maximum, code)
    try:
        return json.loads(raw, object_pairs_hook=_pairs_no_duplicates)
    except FixtureError:
        raise
    except (UnicodeError, ValueError):
        raise FixtureError(code) from None


def _keys(value: object, expected: set[str]) -> dict[str, object]:
    need(type(value) is dict and set(value) == expected, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    return value  # type: ignore[return-value]


def _string(value: object) -> bool:
    return type(value) is str and bool(value) and "\x00" not in value


def _text(value: object) -> bool:
    return type(value) is str and "\x00" not in value


def _string_list(value: object) -> bool:
    return type(value) is list and all(_string(item) for item in value)


def _sha_text(value: object) -> bool:
    return type(value) is str and LOWER_SHA256.fullmatch(value) is not None


def _public_id(value: object) -> None:
    item = _keys(value, {"hash", "parts"})
    need(_text(item["hash"]), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    parts = _keys(item["parts"], {"hash", "total"})
    need(_text(parts["hash"]) and type(parts["total"]) is int,
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")


HEADER_FIELDS = {
    "app_hash", "chain_id", "consensus_hash", "data_hash", "evidence_hash", "height",
    "last_block_id", "last_commit_hash", "last_results_hash", "next_validators_hash",
    "proposer_address", "time", "validators_hash", "version",
}
COMMIT_FIELDS = {"block_id", "height", "round", "signatures"}
SIGNATURE_FIELDS = {"block_id_flag", "signature", "timestamp", "validator_address"}


def _public_header(value: object, expected_height: int) -> None:
    header = _keys(value, HEADER_FIELDS)
    need(all(_text(header[name]) for name in HEADER_FIELDS - {"last_block_id", "version"}),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    need(header["height"] == str(expected_height), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    _public_id(header["last_block_id"])
    version = _keys(header["version"], {"block"})
    need(_string(version["block"]), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")


def _public_commit(value: object, *, expected_height: int | None = None,
                   signature_count: int | None = None) -> None:
    commit = _keys(value, COMMIT_FIELDS)
    _public_id(commit["block_id"])
    need(_string(commit["height"]) and type(commit["round"]) is int,
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    signatures = commit["signatures"]
    need(type(signatures) is list, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    if signature_count is not None:
        need(len(signatures) == signature_count, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    for signature in signatures:
        item = _keys(signature, SIGNATURE_FIELDS)
        need(type(item["block_id_flag"]) is int
             and (item["signature"] is None or _string(item["signature"]))
             and _string(item["timestamp"]) and _text(item["validator_address"])
             and (item["signature"] is not None or item["validator_address"] == ""),
             "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    if expected_height is not None:
        need(commit["height"] == str(expected_height), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")


def _check_public_genesis(value: object) -> None:
    genesis = _keys(value, {"app_hash", "app_state", "chain_id", "consensus_params",
                            "genesis_time", "initial_height", "validators"})
    need(_text(genesis["app_hash"])
         and all(_string(genesis[name]) for name in ("chain_id", "genesis_time", "initial_height")),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    state = _keys(genesis["app_state"], {"config_hash_hex", "crypto_profile_descriptor_hex",
                                        "genesis_bundles_hex", "genesis_metadata_hex",
                                        "network_descriptor_hex", "schema_version"})
    need(all(_string(value) for value in state.values()), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    params = _keys(genesis["consensus_params"], {"abci", "block", "evidence", "validator", "version"})
    abci = _keys(params["abci"], {"vote_extensions_enable_height"})
    block = _keys(params["block"], {"max_bytes", "max_gas"})
    evidence = _keys(params["evidence"], {"max_age_duration", "max_age_num_blocks", "max_bytes"})
    validator = _keys(params["validator"], {"pub_key_types"})
    version = _keys(params["version"], {"app"})
    need(all(_string(item) for group in (abci, block, evidence, version) for item in group.values())
         and _string_list(validator["pub_key_types"]), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    validators = genesis["validators"]
    need(type(validators) is list and len(validators) == 4, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    for entry in validators:
        row = _keys(entry, {"address", "name", "power", "pub_key"})
        key = _keys(row["pub_key"], {"type", "value"})
        need(_string(row["address"]) and _text(row["name"]) and _string(row["power"])
             and all(_string(key[name]) for name in key), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")


PROFILE_FIELDS = {
    "actions_per_payment", "bundle_selector", "circuit_version", "consensus_crypto_dependencies",
    "crypto_features", "genesis_flags", "native_empty_root_hex", "note_version", "payment_flags",
    "profile_name", "proof_length_bytes", "proof_system", "protocol_version", "schema_version", "spend_authorization",
    "tree_depth", "validator_signature", "value_pool", "verification_key_fingerprint", "wire_revision",
}
LOCK_FIELDS = {
    "bundle_selector", "cargo_lock_sha256", "circuit_version", "compatibility_report_path",
    "compatibility_report_sha256", "dependencies", "enabled_features", "genesis_flags",
    "native_empty_root_hex", "negative_vector_sha256", "note_version", "payment_flags",
    "positive_vector_sha256", "profile_name", "proof_length_bytes", "protocol_version",
    "qualification_evidence_sha256", "rust_toolchain", "schema_version", "status",
    "validator_signature", "value_pool", "verification_key_fingerprint",
}


def _check_public_profile(value: object) -> None:
    profile = _keys(value, PROFILE_FIELDS)
    need(_string_list(profile["crypto_features"]), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    need(type(profile["consensus_crypto_dependencies"]) is list,
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    for row in profile["consensus_crypto_dependencies"]:
        item = _keys(row, {"checksum_or_commit", "name", "version"})
        need(all(_string(v) for v in item.values()), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    fingerprint = _keys(profile["verification_key_fingerprint"], {"method", "value_hex"})
    need(all(_string(v) for v in fingerprint.values()), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    strings = ("bundle_selector", "circuit_version", "native_empty_root_hex", "note_version",
               "profile_name", "proof_system", "protocol_version", "spend_authorization",
               "schema_version", "validator_signature", "value_pool")
    integers = ("actions_per_payment", "genesis_flags", "payment_flags", "proof_length_bytes",
                "tree_depth", "wire_revision")
    need(all(_string(profile[name]) for name in strings)
         and all(type(profile[name]) is int for name in integers),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")


def _check_public_lock(value: object) -> None:
    lock = _keys(value, LOCK_FIELDS)
    need(_string_list(lock["enabled_features"]), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    need(type(lock["dependencies"]) is list, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    for row in lock["dependencies"]:
        item = _keys(row, {"checksum_or_commit", "name", "source", "version"})
        need(all(_string(v) for v in item.values()), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    evidence = _keys(lock["qualification_evidence_sha256"],
                     {"independent_encoding", "key_export", "native_vectors", "profile_facts"})
    fingerprint = _keys(lock["verification_key_fingerprint"], {"method", "value_hex"})
    need(all(_sha_text(v) for v in evidence.values()) and all(_string(v) for v in fingerprint.values()),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    for name in ("cargo_lock_sha256", "compatibility_report_sha256", "negative_vector_sha256",
                 "positive_vector_sha256"):
        need(_sha_text(lock[name]), "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    path = lock["compatibility_report_path"]
    need(_string(path) and not Path(path).is_absolute() and ".." not in Path(path).parts
         and ".local" not in Path(path).parts, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    strings = ("bundle_selector", "circuit_version", "native_empty_root_hex", "note_version",
               "profile_name", "protocol_version", "rust_toolchain", "schema_version", "status",
               "validator_signature", "value_pool")
    integers = ("genesis_flags", "payment_flags", "proof_length_bytes")
    need(all(_string(lock[name]) for name in strings)
         and all(type(lock[name]) is int for name in integers),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")


def _check_public_history_block(value: object, height: int) -> None:
    response = _keys(value, {"id", "jsonrpc", "result"})
    need(type(response["id"]) is int and _string(response["jsonrpc"]),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    result = _keys(response["result"], {"block", "block_id"})
    _public_id(result["block_id"])
    block = _keys(result["block"], {"data", "evidence", "header", "last_commit"})
    data = _keys(block["data"], {"txs"})
    evidence = _keys(block["evidence"], {"evidence"})
    transactions = data["txs"]
    wanted_count = 1 if height == 5 else 0
    need(type(transactions) is list and len(transactions) == wanted_count
         and evidence["evidence"] == [], "W07_SNAPSHOT_INPUTS_HISTORY_TX_SET")
    for transaction in transactions:
        need(_string(transaction), "W07_SNAPSHOT_INPUTS_HISTORY_TX_SET")
        try:
            encoded = base64.b64decode(transaction, validate=True)
        except (ValueError, binascii.Error):
            raise FixtureError("W07_SNAPSHOT_INPUTS_HISTORY_TX_ENCODING") from None
        need(0 < len(encoded) <= MAX_INPUT_BYTES, "W07_SNAPSHOT_INPUTS_HISTORY_TX_BOUND")
    _public_header(block["header"], height)
    _public_commit(block["last_commit"])


def _check_public_history_commit(value: object, height: int) -> None:
    response = _keys(value, {"id", "jsonrpc", "result"})
    need(type(response["id"]) is int and _string(response["jsonrpc"]),
         "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    result = _keys(response["result"], {"canonical", "signed_header"})
    need(type(result["canonical"]) is bool, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    signed = _keys(result["signed_header"], {"commit", "header"})
    _public_commit(signed["commit"], expected_height=height, signature_count=4)
    _public_header(signed["header"], height)


def _public_manifest() -> dict[str, object]:
    """Validate the frozen public bundle independently of the selected checkout."""
    raw = _read_regular(INPUTS / "manifest.json", MAX_DESCRIPTOR_BYTES,
                        "W07_SNAPSHOT_INPUTS_MANIFEST")
    need(hashlib.sha256(raw).hexdigest() == MANIFEST_SHA256,
         "W07_SNAPSHOT_INPUTS_MANIFEST_HASH")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs_no_duplicates)
    except FixtureError:
        raise
    except (UnicodeError, ValueError):
        raise FixtureError("W07_SNAPSHOT_INPUTS_MANIFEST") from None
    manifest = _keys(value, {"schema", "expected_config_hash", "history_heights",
                             "checkpoint_heights", "files"})
    need(manifest["schema"] == INPUT_SCHEMA
         and _sha_text(manifest["expected_config_hash"])
         and manifest["history_heights"] == HISTORY_HEIGHTS
         and manifest["checkpoint_heights"] == CHECKPOINT_HEIGHTS,
         "W07_SNAPSHOT_INPUTS_MANIFEST")
    files = _keys(manifest["files"], set(PUBLIC_PATHS))
    for name, path in PUBLIC_PATHS.items():
        want = files[name]
        need(_sha_text(want), "W07_SNAPSHOT_INPUTS_MANIFEST")
        # Cargo.lock is an external source compatibility pin, not a member of
        # this frozen bundle. Check it separately before descriptor use.
        if name == "Cargo.lock":
            continue
        actual = hashlib.sha256(_read_regular(path, MAX_INPUT_BYTES,
                                              "W07_SNAPSHOT_INPUTS_MEMBER")).hexdigest()
        need(actual == want, "W07_SNAPSHOT_INPUTS_MEMBER_HASH")

    # The tracked directory is a strict public-member allowlist. No descriptor,
    # run trace, wallet file, database or unreviewed extra member is accepted.
    allowed_files = {"manifest.json", "engine-genesis.json", "crypto-profile.json",
                     "crypto-lock.json", "verification-key.bin"}
    allowed_files.update(f"history/{kind}-{height}.json"
                         for height in CHECKPOINT_HEIGHTS for kind in ("block", "commit"))
    allowed_dirs = {"history"}
    for path in INPUTS.rglob("*"):
        relative = path.relative_to(INPUTS).as_posix()
        metadata = path.lstat()
        need(not stat.S_ISLNK(metadata.st_mode), "W07_SNAPSHOT_INPUTS_MEMBER_TYPE")
        if stat.S_ISDIR(metadata.st_mode):
            need(relative in allowed_dirs, "W07_SNAPSHOT_INPUTS_MEMBER_SET")
        else:
            need(stat.S_ISREG(metadata.st_mode) and relative in allowed_files,
                 "W07_SNAPSHOT_INPUTS_MEMBER_SET")
    _check_public_genesis(_json(PUBLIC_PATHS["engine-genesis.json"], MAX_INPUT_BYTES,
                                "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA"))
    _check_public_profile(_json(PUBLIC_PATHS["crypto-profile.json"], MAX_INPUT_BYTES,
                                 "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA"))
    lock = _json(PUBLIC_PATHS["crypto-lock.json"], MAX_INPUT_BYTES,
                 "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    _check_public_lock(lock)
    profile = _json(PUBLIC_PATHS["crypto-profile.json"], MAX_INPUT_BYTES,
                    "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    need(type(lock) is dict and type(profile) is dict, "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
    for name in ("bundle_selector", "circuit_version", "genesis_flags", "native_empty_root_hex",
                 "note_version", "payment_flags", "profile_name", "proof_length_bytes",
                 "protocol_version", "validator_signature", "value_pool", "verification_key_fingerprint"):
        need(lock[name] == profile[name], "W07_SNAPSHOT_INPUTS_PROFILE_LOCK_MISMATCH")
    need(lock["cargo_lock_sha256"] == files["Cargo.lock"],
         "W07_SNAPSHOT_INPUTS_PROFILE_LOCK_MISMATCH")
    for height in CHECKPOINT_HEIGHTS:
        block = _json(PUBLIC_PATHS[f"history/block-{height}.json"], MAX_INPUT_BYTES,
                      "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
        commit = _json(PUBLIC_PATHS[f"history/commit-{height}.json"], MAX_INPUT_BYTES,
                       "W07_SNAPSHOT_INPUTS_PUBLIC_SCHEMA")
        _check_public_history_block(block, height)
        _check_public_history_commit(commit, height)
    return manifest


def _manifest() -> dict[str, object]:
    manifest = _public_manifest()
    actual = hashlib.sha256(_read_regular(PUBLIC_PATHS["Cargo.lock"], MAX_INPUT_BYTES,
                                          "W07_SNAPSHOT_SOURCE_LOCK_REQUIRED")).hexdigest()
    need(actual == manifest["files"]["Cargo.lock"], "W07_SNAPSHOT_SOURCE_LOCK_MISMATCH")
    return manifest


def _canonical_file(path: Path, code: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        raise FixtureError(code) from None
    need(resolved == path.absolute(), code)
    try:
        need(stat.S_ISREG(resolved.lstat().st_mode), code)
    except OSError:
        raise FixtureError(code) from None
    return resolved


def _observer(path_text: str) -> tuple[Path, str]:
    path = Path(path_text)
    if not path.is_absolute():
        path = ROOT / path
    image = _canonical_file(path, "W07_SNAPSHOT_OBSERVER_FILE")
    digest = _sha256(image, MAX_OBSERVER_BYTES, executable=True)
    return image, digest


def _descriptor(manifest: dict[str, object], observer: Path, observer_sha256: str) -> dict[str, object]:
    files = manifest["files"]
    checkpoints = []
    for height in CHECKPOINT_HEIGHTS:
        checkpoints.append({
            "height": height,
            "block_sha256": files[f"history/block-{height}.json"],
            "commit_sha256": files[f"history/commit-{height}.json"],
        })
    return {
        "schema": FIXTURE_SCHEMA,
        "engine_genesis_file": str(PUBLIC_PATHS["engine-genesis.json"].resolve(strict=True)),
        "engine_genesis_sha256": files["engine-genesis.json"],
        "expected_config_hash": manifest["expected_config_hash"],
        "native_observer": str(observer),
        "native_observer_sha256": observer_sha256,
        "crypto_profile": str(PUBLIC_PATHS["crypto-profile.json"].resolve(strict=True)),
        "crypto_profile_sha256": files["crypto-profile.json"],
        "crypto_lock": str(PUBLIC_PATHS["crypto-lock.json"].resolve(strict=True)),
        "crypto_lock_sha256": files["crypto-lock.json"],
        "verification_key": str(PUBLIC_PATHS["verification-key.bin"].resolve(strict=True)),
        "verification_key_sha256": files["verification-key.bin"],
        "cargo_lock": str(PUBLIC_PATHS["Cargo.lock"].resolve(strict=True)),
        "cargo_lock_sha256": files["Cargo.lock"],
        "history_dir": str((INPUTS / "history").resolve(strict=True)),
        "history_heights": HISTORY_HEIGHTS,
        "checkpoints": checkpoints,
    }


def _local_descriptor_path(path_text: str) -> Path:
    local = ROOT / ".local"
    try:
        local_metadata = local.lstat()
    except OSError:
        raise FixtureError("W07_SNAPSHOT_FIXTURE_PATH") from None
    need(stat.S_ISDIR(local_metadata.st_mode) and not stat.S_ISLNK(local_metadata.st_mode),
         "W07_SNAPSHOT_FIXTURE_PATH")
    path = Path(path_text)
    if not path.is_absolute():
        path = ROOT / path
    path = Path(os.path.abspath(path))
    try:
        relative = path.relative_to(local.absolute())
    except ValueError:
        raise FixtureError("W07_SNAPSHOT_FIXTURE_PATH") from None
    parent = local
    for component in relative.parts[:-1]:
        parent = parent / component
        try:
            metadata = parent.lstat()
        except OSError:
            raise FixtureError("W07_SNAPSHOT_FIXTURE_PATH") from None
        need(stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode),
             "W07_SNAPSHOT_FIXTURE_PATH")
    try:
        metadata = path.lstat()
    except OSError:
        raise FixtureError("W07_SNAPSHOT_FIXTURE_REQUIRED") from None
    need(stat.S_ISREG(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode)
         and stat.S_IMODE(metadata.st_mode) == 0o600,
         "W07_SNAPSHOT_FIXTURE_PATH")
    return path


def validate_descriptor(path_text: str) -> dict[str, object]:
    manifest = _manifest()
    path = _local_descriptor_path(path_text)
    raw = _read_regular(path, MAX_DESCRIPTOR_BYTES, "W07_SNAPSHOT_FIXTURE_REQUIRED")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs_no_duplicates)
    except FixtureError:
        raise
    except (UnicodeError, ValueError):
        raise FixtureError("W07_SNAPSHOT_FIXTURE_ENCODING") from None
    need(type(value) is dict and set(value) == FIXTURE_FIELDS,
         "W07_SNAPSHOT_FIXTURE_SCHEMA")
    descriptor: dict[str, object] = value
    need(descriptor["schema"] == FIXTURE_SCHEMA, "W07_SNAPSHOT_FIXTURE_SCHEMA")
    observer_path = descriptor["native_observer"]
    need(_string(observer_path), "W07_SNAPSHOT_FIXTURE_SCHEMA")
    observer, observer_sha = _observer(observer_path)
    need(descriptor["native_observer"] == str(observer)
         and descriptor["native_observer_sha256"] == observer_sha,
         "W07_SNAPSHOT_FIXTURE_HASH")
    expected = _descriptor(manifest, observer, observer_sha)
    for field, wanted in expected.items():
        need(descriptor[field] == wanted, "W07_SNAPSHOT_FIXTURE_HASH")
    return descriptor


def _output_path(path_text: str) -> Path:
    local = ROOT / ".local"
    try:
        local.mkdir(mode=0o700, exist_ok=True)
        metadata = local.lstat()
    except OSError:
        raise FixtureError("W07_SNAPSHOT_FIXTURE_OUTPUT") from None
    need(stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode),
         "W07_SNAPSHOT_FIXTURE_OUTPUT")
    output = Path(path_text)
    if not output.is_absolute():
        output = ROOT / output
    output = Path(os.path.abspath(output))
    try:
        relative = output.relative_to(local.absolute())
    except ValueError:
        raise FixtureError("W07_SNAPSHOT_FIXTURE_OUTPUT") from None
    parent = local
    for component in relative.parts[:-1]:
        parent = parent / component
        try:
            metadata = parent.lstat()
        except FileNotFoundError:
            try:
                parent.mkdir(mode=0o700)
                metadata = parent.lstat()
            except OSError:
                raise FixtureError("W07_SNAPSHOT_FIXTURE_OUTPUT") from None
        except OSError:
            raise FixtureError("W07_SNAPSHOT_FIXTURE_OUTPUT") from None
        need(stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode),
             "W07_SNAPSHOT_FIXTURE_OUTPUT")
    return output


def create_snapshot_descriptor(observer_text: str, output_text: str) -> Path:
    manifest = _manifest()
    observer, observer_sha = _observer(observer_text)
    descriptor = _descriptor(manifest, observer, observer_sha)
    encoded = (json.dumps(descriptor, sort_keys=True, separators=(",", ":")) + "\n").encode()
    output = _output_path(output_text)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(output, flags, 0o600)
    except FileExistsError:
        existing = _read_regular(output, MAX_DESCRIPTOR_BYTES, "W07_SNAPSHOT_FIXTURE_OUTPUT")
        need(existing == encoded, "W07_SNAPSHOT_FIXTURE_OUTPUT_EXISTS")
        validate_descriptor(str(output))
        return output
    except OSError:
        raise FixtureError("W07_SNAPSHOT_FIXTURE_OUTPUT") from None
    try:
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        try:
            output.unlink()
        except OSError:
            pass
        raise FixtureError("W07_SNAPSHOT_FIXTURE_OUTPUT") from None
    validate_descriptor(str(output))
    return output


def barrier_command() -> list[str]:
    local = ROOT / ".local"
    try:
        local_mode = local.lstat().st_mode
    except OSError:
        raise FixtureError("W07_BARRIER_LOCAL_REQUIRED") from None
    need(stat.S_ISDIR(local_mode) and not stat.S_ISLNK(local_mode), "W07_BARRIER_LOCAL_REQUIRED")
    runner = ROOT / "crates/cec-lab/tests/w07_barrier_peer_runtime.py"
    support_files = (
        ROOT / "scripts/ironwood-native-namespace-smoke.py",
        ROOT / "scripts/cec-bench-concurrent.py",
        ROOT / "scripts/cec-w07-barrier-peer.py",
        ROOT / "crates/cec-lab/tests/w07_barrier_peer.py",
    )
    for path in (runner, *support_files):
        try:
            need(stat.S_ISREG(path.lstat().st_mode) and not stat.S_ISLNK(path.lstat().st_mode),
                 "W07_BARRIER_FIXTURE_SOURCE")
        except OSError:
            raise FixtureError("W07_BARRIER_FIXTURE_SOURCE") from None
    service_manager = shutil.which("systemd-run")
    unshare = shutil.which("unshare")
    python = shutil.which("python3")
    need(service_manager is not None, "W07_BARRIER_SYSTEMD_RUN_MISSING")
    need(unshare is not None, "W07_BARRIER_UNSHARE_MISSING")
    need(python is not None, "W07_BARRIER_PYTHON_MISSING")
    unit = "cec-ram-w07-barrier-" + uuid.uuid4().hex[:12] + ".service"
    argv = [service_manager, "--user", "--wait", "--pipe", "--collect", "--quiet",
            "--unit=" + unit, "--working-directory=" + str(ROOT),
            "--property=RuntimeMaxSec=120", "--property=TimeoutStopSec=10",
            "--property=KillMode=control-group", "--property=SendSIGKILL=yes",
            "--property=TasksMax=64", "--", unshare,
            "--user", "--net", "--map-current-user", "--keep-caps",
            python, "-B", str(runner), "--parent"]
    need(argv[-1] == "--parent" and "--" in argv, "W07_BARRIER_PARENT_ARGUMENT")
    return argv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="validate a generated Rust snapshot descriptor")
    validate.add_argument("--fixture")
    fixtures = commands.add_parser("fixtures", help="generate a local descriptor or print a fixture command")
    fixture_commands = fixtures.add_subparsers(dest="fixture_command", required=True)
    snapshot = fixture_commands.add_parser("snapshot", help="write a descriptor for the tracked public history")
    snapshot.add_argument("--observer")
    snapshot.add_argument("--output")
    fixture_commands.add_parser("barrier-command", help="validate tools and print the actual-process invocation")
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            need(args.fixture, "W07_SNAPSHOT_FIXTURE_REQUIRED")
            validate_descriptor(args.fixture)
            print("W07_SNAPSHOT_FIXTURE_VALID")
            return 0
        if args.fixture_command == "snapshot":
            need(args.observer, "W07_SNAPSHOT_OBSERVER_REQUIRED")
            need(args.output, "W07_SNAPSHOT_FIXTURE_OUTPUT_REQUIRED")
            print(create_snapshot_descriptor(args.observer, args.output))
            return 0
        if args.fixture_command == "barrier-command":
            print(json.dumps(barrier_command()))
            return 0
        raise FixtureError("W07_FIXTURE_COMMAND")
    except FixtureError as error:
        print(error.args[0], file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
