#!/usr/bin/env python3
"""Own issuer records and provider startup for an isolated installed wallet."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import ctypes
from datetime import datetime
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import time

from cec_artifacts import Refused, canonical, fsync_dir, need, observe

ROOT = Path("/run/cec-wallet-installed")
INSTALLATION_SCHEMA = "cec-isolated-linux-operational-installation-v1"
AUTHORIZATION_SCHEMA = "cec-wallet-installed-local-network-authorization-v1"
BINDING_SCHEMA = "cec-wallet-installed-configuration-v1"
ROLES = ("p", "q", "r")
STAGING = ("original", "recovery-backend", "receive-key.cipher", "change-key.cipher")
SERVICES = ("enrollment", "own-receive-enrollment", "writer-context", "own-receive-original",
            "sender-original")
PRIVATE_SERVICE_FILES = ("original-recovery-kit", "receiver-endpoint-evidence-v1", "sa/config",
                         "sb/config", "ra/config", "rb/config")
SOCKETS = ("c.sock", "sa/m.sock", "sb/m.sock", "ra/m.sock", "rb/m.sock")
BASE_ADMISSION = b"CEC-ISOLATED-MANAGED-ADMISSION\x01"
ADMISSION = b"CEC-ISOLATED-OPERATIONAL-ADMISSION\x01"
INITIAL_READER = b"CEC-GUI-S18-INITIAL-RECEIVER-DISCOVERY\x01"
SUCCESSOR_READER = b"CEC-GUI-S18-RECEIVER-DISCOVERY\x01"
TERM = b"CEC-ISOLATED-MANAGED-TERM-SUCCESSOR\x01"
PIN = b"CEC-ISOLATED-MANAGED-HEADER-PIN\x01"
SUCCESSOR_PIN = b"CEC-ISOLATED-MANAGED-SUCCESSOR-HEADER-PIN\x01"
READER_FILE = "receiver-discovery-initial-v1.json"
EVIDENCE_FILE = "receiver-endpoint-evidence-initial-v1"
FUNDING_FILE = "provider-funding-v1.json"
FUNDING_SCHEMA = "cec-wallet-installed-provider-funding-v1"
INITIAL_FUNDING_TAG = b"CEC-GUI-S22-INITIAL-FUNDING\x01"
INITIAL_FUNDING_BODY = "s22-initial-funding-mandate.body"
INITIAL_FUNDING_SIGNATURE = "s22-initial-funding-mandate.signature"
INITIAL_FUNDING_FIELDS = (
    "schema", "selection", "installation", "p_owner", "p_original", "q_destination", "q_root",
    "q_package", "q_signed", "q_bundle", "q_policy", "p_change_signed", "p_change_bundle",
    "p_change_policy", "context", "original", "origin", "required_until", "payer_until", "principal", "fee",
)
CAPSULE_HEADER = b"age-encryption.org/v1\n"
ADMISSION_FILES = ("live-authorization.json", "history-trust", "runtime.json", EVIDENCE_FILE,
                   READER_FILE, FUNDING_FILE, "signature")
TERM_FILES = ("receiver-endpoint-evidence-v1", "receiver-discovery-v1.json",
              "managed-successor-01.json", "managed-successor-01.sig")
TERM_INPUT_FIELDS = frozenset(("schema", "version", "installation_sha256", "predecessor_admission_sha256",
    "owner_q", "original_q_sha256", "owner_p", "original_p_sha256", "funding_original_id",
    "funding_request_sha256", "funding_recipient_package_sha256", "funding_observation_sha256",
    "funding_audit_sha256", "settled_candidate", "settled_height", "settled_index", "settled_fee",
    "successor_hash", "not_before", "valid_until"))
PUBLIC_LIMIT = 262144
CHILD_ENV = {"PATH": "/usr/sbin:/usr/bin", "RAYON_NUM_THREADS": "4"}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def decode(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, "DUPLICATE_FIELD")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def digest(raw):
    return hashlib.sha256(raw).digest()


def identity(value, size=32):
    raw = bytes.fromhex(value)
    need(len(raw) == size and any(raw) and raw.hex() == value, "INVALID_IDENTITY")
    return raw


def private_dir(path):
    need(path.is_absolute() and canonical(path) == path, "NONCANONICAL_DIRECTORY")
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
         and stat.S_IMODE(info.st_mode) == 0o700, "PRIVATE_DIRECTORY_REQUIRED")
    return path


def owner_file(path, limit=PUBLIC_LIMIT):
    need(path.is_absolute() and canonical(path) == path, "NONCANONICAL_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
             and not before.st_mode & 0o077 and before.st_nlink == 1
             and before.st_size <= limit, "PRIVATE_BOUNDED_FILE_REQUIRED")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    need(len(raw) == before.st_size == after.st_size and before.st_ctime_ns == after.st_ctime_ns,
         "FILE_CHANGED_DURING_READ")
    return raw


def file_pin(path, *, target=None):
    return {"path": str(path if target is None else target), "sha256_hex": digest(owner_file(path)).hex()}


def selected_bytes(path, expected, limit=PUBLIC_LIMIT):
    result = owner_file(path, limit)
    need(digest(result) == identity(expected), "SELECTED_FILE_CHANGED")
    return result


@contextmanager
def opened_directory(path):
    private_dir(path)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        yield fd
    finally:
        os.close(fd)


def rename_noreplace(directory, source, target):
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    need(rename is not None, "ATOMIC_NOREPLACE_RENAME_UNAVAILABLE")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(directory, os.fsencode(source), directory, os.fsencode(target), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def publish(path, raw, replace=False):
    with opened_directory(path.parent) as directory:
        fd, temporary = tempfile.mkstemp(prefix=".new-", dir=path.parent)
        temporary = Path(temporary).name
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            if replace:
                os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            else:
                rename_noreplace(directory, temporary, path.name)
            os.fsync(directory)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass


def retain(path, raw):
    try:
        publish(path, raw)
    except FileExistsError:
        need(owner_file(path, len(raw)) == raw, "CONFLICTING_IMMUTABLE_RECORD")
        fsync_dir(path.parent)


def exact_present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


@contextmanager
def owner_lock(directory, name):
    private_dir(directory)
    fd = os.open(directory / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "rb+") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_uid == os.geteuid() and info.st_nlink == 1, "INVALID_OWNER_LOCK")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def openssl(arguments, *, pass_fds=()):
    return subprocess.run(["/usr/bin/openssl", *arguments], check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=CHILD_ENV,
                          timeout=15, pass_fds=pass_fds).stdout


def public_key(key):
    owner_file(key, 512)
    public = openssl(["pkey", "-in", key, "-pubout", "-outform", "DER"])
    need(len(public) == 44 and public[:-32] == bytes.fromhex("302a300506032b6570032100"),
         "ISSUER_ED25519_REQUIRED")
    return public[-32:]


def issuer_init(root):
    issuer = private_dir(root / "issuer")
    with owner_lock(issuer, "writer.lock"):
        key = issuer / "key.pem"
        if not exact_present(key):
            retain(key, openssl(["genpkey", "-algorithm", "ed25519"]))
        public = public_key(key).hex()
        fsync_dir(issuer)
        return public


def signature(key, message, expected=None):
    with os.fdopen(os.memfd_create("installed-issuer-message", os.MFD_CLOEXEC), "w+b") as source:
        source.write(message)
        source.flush()
        source.seek(0)
        descriptor = f"/proc/self/fd/{source.fileno()}"
        if expected is None:
            result = openssl(["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", descriptor],
                             pass_fds=(source.fileno(),))
            need(len(result) == 64, "ISSUER_SIGNATURE_SIZE")
            return result
        need(len(expected) == 64, "ISSUER_SIGNATURE_SIZE")
        with os.fdopen(os.memfd_create("installed-issuer-signature", os.MFD_CLOEXEC), "w+b") as proof:
            proof.write(expected)
            proof.flush()
            proof.seek(0)
            openssl(["pkeyutl", "-verify", "-rawin", "-inkey", key, "-in", descriptor,
                     "-sigfile", f"/proc/self/fd/{proof.fileno()}"],
                    pass_fds=(source.fileno(), proof.fileno()))
    return expected


def worker(pin):
    need(set(pin) == {"path", "sha256_hex"}, "INVALID_WORKER_SELECTION")
    path = Path(pin["path"])
    need(path.is_absolute() and canonical(path) == path, "NONCANONICAL_WORKER")
    observe(path, identity(pin["sha256_hex"]).hex(), readonly=True)
    return path


def trusted_selection(root, args):
    raw = selected_bytes(root / "public-retained/installation.json", args.selection_sha256, 8192)
    selected = decode(raw)
    instance = identity(args.instance_id).hex()
    issuer = identity(args.issuer_public_key)
    key = root / "issuer/key.pem"
    need(selected["schema"] == INSTALLATION_SCHEMA and selected["instance_id_hex"] == instance
         and selected["admission_public_key"] == issuer.hex() and issuer == public_key(key),
         "INDEPENDENT_ISSUER_OR_INSTANCE_MISMATCH")
    origin = selected["clock_seconds"]
    term = selected["initial_action_seconds"]
    need(type(origin) is int and origin > 0 and term in (1800, 3600)
         and selected["funded_until"] == origin + term
         and owner_file(root / "funding-origin", 8) == origin.to_bytes(8, "big"),
         "INSTALLATION_TERM_MISMATCH")
    public = root / "public-retained"
    selected_bytes(public / "history/manifest.json", selected["history_manifest_sha256"])
    permit = decode(selected_bytes(public / "pndr-local-authorization.json",
                                   selected["bootstrap_permit_sha256"]))
    binding = permit["pndr_binding"]
    owners = binding["owners"]
    need(permit["schema_version"] == AUTHORIZATION_SCHEMA and binding["schema_version"] == BINDING_SCHEMA
         and len(owners) == 3 and owners[1]["owner_key_hex"] == issuer.hex()
         and owners[1]["owner_root"] == str(root / "desktop/source/account")
         and all(owner["endpoint_root"] == str(root / role) for role, owner in zip(ROLES, owners)),
         "BOOTSTRAP_AUTHORIZATION_MISMATCH")
    return selected, permit, key


def selected_workers(args, selected, permit):
    paths = decode(selected_bytes(args.workers, args.workers_sha256))
    helper, roles, reader = (paths[name] for name in ("history_helper", "workers",
                                                     "initial_receiver_worker"))
    expected = permit["pndr_binding"]["workers"]
    def signed_pin(role):
        return {key: expected[role][key] for key in ("path", "sha256_hex")}
    need(helper == selected["history_helper"]
         and helper["sha256_hex"] == permit["native_artifacts"]["observer_sha256_hex"]
         and reader == signed_pin("current_discovery")
         and all(roles[name] == signed_pin(name) for name in (
             "archive", "verifier", "envelope", "provider", "contact", "seal")),
         "WORKERS_DO_NOT_MATCH_SIGNED_CONFIGURATION")
    return helper, roles, reader


def provider_plan(root, archive):
    def path_blob(path):
        raw = os.fsencode(path)
        return len(raw).to_bytes(4, "big") + raw
    return (b"PNDRCURRENTD\x01\x01" + path_blob(root) + path_blob(root / "clock")
            + path_blob(archive["path"]) + identity(archive["sha256_hex"])
            + b"".join(path_blob(root / "w" / role / name) for role in ROLES for name in STAGING))


def runtime_config(root, permit, setup, until, helper, roles, reader):
    account = root / "desktop/source/account"
    q = root / "q"
    def installed_pin(name):
        return file_pin(root / "w/q" / name, target=account / name)
    recipients = {}
    for role in ("p", "r"):
        cipher = file_pin(root / "w" / role / "receive-key.cipher")
        locator = cipher["sha256_hex"]
        recipients[locator] = {"enrollment": file_pin(q / "routes" / locator / "enrollment"),
                               "key_cipher": cipher}
    service = {
        "archive_codec": "dpos_i5_local_v1", "current_local_plan": file_pin(root / "provider-setup-plan"),
        "endpoint_root": str(q), "enrollment": file_pin(q / "enrollment"),
        "receive_enrollment": file_pin(q / "own-receive-enrollment"),
        "writer_context": file_pin(q / "writer-context"), "original": installed_pin("original"),
        "replacement_bootstrap": None, "recovery_backend": installed_pin("recovery-backend"),
        "clock": str(root / "clock"), "recipients": recipients,
        "sender_key_cipher": installed_pin("change-key.cipher"),
        "discovery_original": file_pin(q / "own-receive-original"),
        "discovery_key_cipher": installed_pin("receive-key.cipher"), "required_until": until,
        "archive_worker": roles["archive"], "archive_verifier": roles["verifier"],
        "envelope_worker": roles["envelope"], "provider_worker": roles["provider"],
        "current_discovery_worker": reader,
    }
    public = root / "public-retained"
    return {
        "schema": "cec-pndr-owner-runtime-v3", "owner_root": str(account),
        "wallet_directory": str(account / "wallet"), "restored_indexed_directory": None,
        "keyring_directory": str(account / "keyring"), "socket": str(root / "runtime/account/actor.sock"),
        "open_mode": "published", "receive_only": False,
        "expected": {name: permit[source] for name, source in (
            ("network_hex", "network_id_hex"), ("config_hex", "config_hash_hex"),
            ("profile_hex", "proof_profile_id_hex"), ("genesis_hex", "genesis_hash_hex"))},
        "own_contact_root_hex": setup[96:128].hex(), "own_change_root_hex": setup[128:160].hex(),
        "engine_genesis": file_pin(public / "engine-genesis.json"),
        "profile_directory": str(public / "profile"), "history_helper": helper,
        "history_blocks": str(root / "history"), "public_pages": str(account / "public-pages"),
        "contact_history_worker": roles["contact"], "seal_worker": roles["seal"], "escrow_worker": None,
        "services": service, "release": {"mode": "local", "authorization": {
            "path": str(root / "admission/live-authorization.json"), "sha256_hex": digest(encode(permit)).hex()},
            "api_address": permit["nodes"][0]["api_address"], "maximum_response_bytes": 1048576,
            "timeout_ms": 30000}, "requests": None, "startup_timeout_seconds": 300,
        "proof_timeout_seconds": 1800, "seal_timeout_ms": 120000, "history_target": None,
    }


def history_config(root, permit, helper, authorization):
    profile = decode(owner_file(root / "public-retained/profile/initialization-trust.json"))
    return {
        "schema": "cec-pndr-original-dpos-s06-history-source-v3", "history": {
            "schema": "cec-pndr-original-current-history-source-v2", "profile": "dpos-s06-local-v3",
            "source": {"schema": "cec-pndr-original-history-source-v1",
                       "engine_genesis_sha256_hex": permit["engine_genesis_sha256_hex"],
                       "address": permit["nodes"][0]["api_address"]},
            "genesis_artifact_hex": permit["genesis_artifact_hex"], "proof_hex": profile["proof"],
            "policy_hex": profile["policy"], "descriptor_hex": profile["descriptor"],
            "local_authorization_b64": base64.b64encode(authorization).decode()},
        "history_helper_path": helper["path"], "history_helper_sha256_hex": helper["sha256_hex"],
        "binding": permit["pndr_binding"],
    }


def mkdir_private(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    return private_dir(path)


def evidence_projection(root, reader):
    executable = worker(reader)
    path = root / "q/receiver-endpoint-evidence-v1"
    result = subprocess.run([executable, "--project-installed-receiver", path], check=True,
                            env=CHILD_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120)
    evidence = owner_file(path, 131072)
    need(evidence.startswith(b"PNDRW09EV1"), "INVALID_REDUCED_RECEIVER_EVIDENCE")
    facts = decode(result.stdout)
    # The provider verifies its exact original. Join its result to the
    # protected owner's staging, while the service enrollment and kit stay q-owned.
    original = owner_file(root / "w/q/original", 160)
    need(set(facts) == {"schema", "original_sha256", "enrollment_sha256", "service_kit_sha256",
                        "receiver_evidence_sha256", "origin", "funded_until", "prepaid"}
         and facts["schema"] == FUNDING_SCHEMA
         and len(original) == 160 and identity(facts["original_sha256"]) == digest(original)
         and identity(facts["receiver_evidence_sha256"]) == digest(evidence)
         and all(identity(facts[key]) == digest(owner_file(root / "q" / name, 16384)) for key, name in (
             ("enrollment_sha256", "enrollment"), ("service_kit_sha256", "original-recovery-kit")))
         and type(facts["origin"]) is int and 0 < facts["origin"] < facts["funded_until"]
         and type(facts["funded_until"]) is int and len(facts["prepaid"]) == 2
         and all(type(amount) is int and amount > 0 for amount in facts["prepaid"]),
         "RECEIVER_FUNDING_EVIDENCE_CHANGED")
    return evidence, facts


def seal_evidence(verifier, recipient, evidence):
    executable = worker(verifier)
    result = subprocess.run([executable, "--seal-installed-provider-capsule", recipient], check=True,
                            input=evidence, env=CHILD_ENV, stdout=subprocess.PIPE, timeout=120)
    need(result.stdout.startswith(CAPSULE_HEADER) and len(result.stdout) <= PUBLIC_LIMIT,
         "INVALID_SEALED_PROVIDER_EVIDENCE")
    return result.stdout


def reader_message(prefix, setup, runtime, reader, evidence, *, predecessor=None):
    return (prefix + setup[:96] + (b"" if predecessor is None else digest(predecessor))
            + digest(runtime) + digest(evidence)
            + identity(reader["sha256_hex"]) + digest(reader["path"].encode()))


def reader_sidecar(reader, evidence, signature_bytes, *, initial):
    schema = "cec-gui-s18-receiver-discovery-initial-v1" if initial else "cec-gui-s18-receiver-discovery-v1"
    return encode({"schema": schema, "evidence_sha256": digest(evidence).hex(),
                   "worker": reader, "signature_hex": signature_bytes.hex()})


def base_message(setup, bundle):
    return BASE_ADMISSION + setup[:96] + digest(bundle["history-trust"]) + digest(bundle["runtime.json"])


def admission_message(setup, bundle):
    return (ADMISSION + digest(base_message(setup, bundle))
            + digest(bundle[READER_FILE]) + digest(bundle[EVIDENCE_FILE]) + digest(bundle[FUNDING_FILE]))


def read_bundle(directory, names):
    private_dir(directory)
    need(set(item.name for item in directory.iterdir()) == set(names), "INCOMPLETE_ISSUER_RECORD")
    return {name: owner_file(directory / name) for name in names}


def store_bundle(directory, bundle):
    # One rename publishes the complete issuer record. A crash before the
    # rename leaves no admitted owner and no externally usable signature.
    with tempfile.TemporaryDirectory(prefix=".enrollment-", dir=directory.parent) as pending:
        pending = Path(pending)
        for name, raw in bundle.items():
            publish(pending / name, raw)
        with opened_directory(directory.parent) as parent:
            rename_noreplace(parent, pending.name, directory.name)
            os.fsync(parent)


def project_bundle(root, bundle, names):
    admission = private_dir(root / "admission")
    # Harden retries against a changed projection before supplying any bytes.
    for name in names:
        path = admission / name
        if exact_present(path):
            need(owner_file(path, len(bundle[name])) == bundle[name], "CONFLICTING_ADMISSION_PROJECTION")
    for name in names:
        retain(admission / name, bundle[name])


def check_setup(root, selection, permit):
    setup = owner_file(root / "w/q/setup-admission", 160)
    original = owner_file(root / "w/q/original", 160)
    context = b"".join(identity(permit[name]) for name in (
        "network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex"))
    owners = tuple(identity(owner["owner_key_hex"]) for owner in permit["pndr_binding"]["owners"])
    need(len(setup) == 160 and len(original) == 160 and setup[:32] == identity(selection)
         and any(setup[32:64]) and setup[32:64] not in owners and setup[64:96] == digest(original)
         and original[:128] == context and any(setup[96:128]) and any(setup[128:160])
         and setup[96:128] != setup[128:160], "CROSSED_OR_INCOMPLETE_SETUP_HANDOFF")
    recipient = owner_file(root / "w/q/setup-authority-recipient", 96).decode("ascii")
    need(len(recipient) == 62 and recipient.startswith("age1") and recipient.isalnum()
         and recipient == recipient.lower(), "INVALID_PROTECTED_RECIPIENT")
    return setup, recipient


def admitted_bundle(root, args, key, reader):
    bundle = read_bundle(root / "issuer/enrollment", (*ADMISSION_FILES, "setup"))
    setup = bundle["setup"]
    need(len(setup) == 160 and setup[:32] == identity(args.selection_sha256), "CROSSED_RETAINED_ENROLLMENT")
    sidecar = decode(bundle[READER_FILE])
    evidence = bundle[EVIDENCE_FILE]
    facts = decode(bundle[FUNDING_FILE])
    need(evidence.startswith(CAPSULE_HEADER) and facts["original_sha256"] == setup[64:96].hex(),
         "CONFLICTING_RETAINED_PROVIDER_EVIDENCE")
    initial = reader_message(INITIAL_READER, setup, bundle["runtime.json"], reader, evidence,
                             predecessor=base_message(setup, bundle))
    retained_signature = identity(sidecar["signature_hex"], 64)
    need(bundle[READER_FILE] == reader_sidecar(reader, evidence, retained_signature, initial=True),
         "CONFLICTING_RETAINED_READER")
    signature(key, initial, retained_signature)
    signature(key, admission_message(setup, bundle), bundle["signature"])
    fsync_dir(root / "issuer")
    return bundle


def admit(root, args, selected, permit, key, helper, roles, reader):
    issuer = root / "issuer"
    setup, recipient = check_setup(root, args.selection_sha256, permit)
    if exact_present(issuer / "enrollment"):
        bundle = admitted_bundle(root, args, key, reader)
        need(bundle["setup"] == setup, "CONFLICTING_OWNER_OR_ORIGINAL")
        need(decode(bundle[FUNDING_FILE])["wrapping_recipient"] == recipient,
             "CONFLICTING_NATIVE_RECIPIENT")
        # Re-entry must also match all selected provider/worker facts. Always
        # recover the existing signed record, even after the action term ends.
        permit["pndr_binding"]["owners"][1]["owner_key_hex"] = setup[32:64].hex()
        need(bundle["runtime.json"] == encode(runtime_config(root, permit, setup,
             selected["funded_until"], helper, roles, reader)), "CONFLICTING_PROVIDER_OR_WORKER_BYTES")
    else:
        need(selected["clock_seconds"] <= int(time.time()) < selected["funded_until"], "INITIAL_TERM_NOT_CURRENT")
        need(not exact_present(root / "admission/signature"), "MISSING_ISSUER_ENROLLMENT")
        permit["pndr_binding"]["owners"][1]["owner_key_hex"] = setup[32:64].hex()
        raw_permit = encode(permit)
        history = encode(history_config(root, permit, helper, raw_permit))
        runtime = encode(runtime_config(root, permit, setup, selected["funded_until"], helper, roles, reader))
        raw_evidence, facts = evidence_projection(root, reader)
        need(facts["original_sha256"] == setup[64:96].hex() and facts["origin"] == selected["clock_seconds"]
             and selected["funded_until"] < facts["funded_until"], "WRONG_ORIGINAL_PROVIDER_AUTHORITY")
        evidence = seal_evidence(roles["verifier"], recipient, raw_evidence)
        bundle = {"setup": setup, "live-authorization.json": raw_permit, "history-trust": history,
                  "runtime.json": runtime, EVIDENCE_FILE: evidence,
                  FUNDING_FILE: encode({**facts, "wrapping_recipient": recipient})}
        message = reader_message(INITIAL_READER, setup, runtime, reader, evidence,
                                 predecessor=base_message(setup, bundle))
        bundle[READER_FILE] = reader_sidecar(reader, evidence, signature(key, message), initial=True)
        bundle["signature"] = signature(key, admission_message(setup, bundle))
        store_bundle(issuer / "enrollment", bundle)
    project_bundle(root, bundle, ADMISSION_FILES)
    return digest(admission_message(setup, bundle)).hex()


def socket_identity(path):
    info = path.lstat()
    need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
         "INVALID_PROVIDER_SOCKET")
    return info.st_dev, info.st_ino


def project_provider(root, linked):
    source, target = root / "q", private_dir(root / "provider-view/q")
    need(all(not exact_present(target / name) for name in PRIVATE_SERVICE_FILES),
         "UNSAFE_RETAINED_PROVIDER_PROJECTION")
    scratch = private_dir(root / "public-view/w")
    allowed = list(SERVICES)
    for role in ("p", "r"):
        raw = owner_file(root / "w" / role / "receive-key.cipher", 65536)
        retain(mkdir_private(scratch / role) / "receive-key.cipher", raw)
        locator = digest(raw).hex()
        mkdir_private(mkdir_private(target / "routes") / locator)
        allowed.append(f"routes/{locator}/enrollment")
    for name in ("sa", "sb", "ra", "rb"):
        mkdir_private(target / name)
    regular = {Path(name) for name in allowed}
    sockets = {Path(name) for name in SOCKETS}
    directories = {part for name in regular | sockets for part in name.parents}
    for directory in directories:
        for child in private_dir(target / directory).iterdir():
            leaf = directory / child.name
            expected = (stat.S_ISREG if leaf in regular else stat.S_ISSOCK if leaf in sockets
                        else stat.S_ISDIR if leaf in directories else None)
            need(expected is not None and expected(child.lstat().st_mode),
                 "UNEXPECTED_PROVIDER_PROJECTION_NODE")
    for name in allowed:
        retain(target / name, owner_file(source / name, 32768))
    for name in SOCKETS:
        expected = socket_identity(source / name)
        destination = target / name
        # A stale alias cannot be absorbed into the newly owned generation.
        os.link(source / name, destination, follow_symlinks=False)
        linked[destination] = expected
        need(socket_identity(destination) == expected, "CROSSED_PROVIDER_SOCKET_PROJECTION")


def provider(root, args):
    plan = root / "provider-setup-plan"
    selected_bytes(plan, args.plan_sha256, 16384)
    executable = Path(args.coordinator)
    need(executable.is_absolute() and canonical(executable) == executable, "NONCANONICAL_COORDINATOR")
    _, pin = observe(executable, identity(args.coordinator_sha256).hex(), readonly=True)
    linked = {}
    stop = False
    def request_stop(_signal, _frame):
        nonlocal stop
        stop = True
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, request_stop)
    with owner_lock(root / "provider-view", "owner.lock"):
        process = subprocess.Popen([executable, "--local-current", plan], stdin=subprocess.DEVNULL,
                                   env=CHILD_ENV, start_new_session=True)
        try:
            deadline = time.monotonic() + 240
            all_endpoints = [root / "q" / name for name in SOCKETS]
            all_endpoints.extend(root / role / "c.sock" for role in ("p", "r"))
            while not stop and not all(exact_present(path) for path in all_endpoints):
                need(process.poll() is None and time.monotonic() < deadline, "PROVIDER_STARTUP_INCOMPLETE")
                time.sleep(0.1)
            if not stop:
                executing = (Path("/proc") / str(process.pid) / "exe").stat()
                need((executing.st_dev, executing.st_ino) == (pin.st_dev, pin.st_ino),
                     "MAPPED_COORDINATOR_IMAGE_CHANGED")
                project_provider(root, linked)
                print("installed provider projection ready", flush=True)
                while not stop and process.poll() is None:
                    time.sleep(0.25)
                need(stop, "PROVIDER_STOPPED_WITHOUT_OWNER_REQUEST")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    # Report an abnormal join. Keep the retained stores and
                    # recorded socket aliases fenced for operator diagnosis.
                    raise Refused("PROVIDER_NORMAL_JOIN_TIMEOUT")
            if process.returncode == 0:
                for path, expected in linked.items():
                    need(socket_identity(path) == expected, "PROVIDER_PROJECTION_OWNERSHIP_CHANGED")
                    path.unlink()
                for parent in {path.parent for path in linked}:
                    fsync_dir(parent)
            need(process.returncode == 0, "PROVIDER_NORMAL_JOIN_FAILED")


def independent_cut(root, height, header_hash, *, fresh):
    need(type(height) is int and 10 < height <= 4096, "INVALID_CUT_HEIGHT")
    block = decode(owner_file(root / f"history/block-{height}.json"))
    block = block.get("result", block)
    signed_header = decode(owner_file(root / f"history/commit-{height}.json"))
    signed_header = signed_header.get("result", signed_header)["signed_header"]
    commit = signed_header["commit"]
    need(block["block_id"]["hash"].lower() == header_hash == commit["block_id"]["hash"].lower()
         and block["block"]["header"] == signed_header["header"]
         and int(signed_header["header"]["height"]) == height == int(commit["height"]),
         "SIGNED_CUT_IDENTITY")
    if fresh:
        timestamp = datetime.fromisoformat(block["block"]["header"]["time"].replace("Z", "+00:00")).timestamp()
        need(0 <= time.time() - timestamp <= 36, "CURRENT_CUT_OUTSIDE_OBSERVER_WINDOW")


def retained_term(root, bundle, key):
    successor = read_bundle(root / "issuer/successor-01", TERM_FILES)
    proposal = decode(successor["managed-successor-01.json"])
    choice = decode(successor["receiver-discovery-v1.json"])
    evidence = successor["receiver-endpoint-evidence-v1"]
    reader = decode(bundle[READER_FILE])["worker"]
    proof = identity(choice["signature_hex"], 64)
    signature(key, reader_message(SUCCESSOR_READER, bundle["setup"], bundle["runtime.json"], reader, evidence), proof)
    need(successor["receiver-discovery-v1.json"] == reader_sidecar(reader, evidence, proof, initial=False)
         and proposal["receiver_discovery_sha256"] == digest(successor["receiver-discovery-v1.json"]).hex()
         and proposal["predecessor_admission_sha256"] == digest(admission_message(bundle["setup"], bundle)).hex(),
         "CROSSED_RETAINED_SUCCESSOR")
    signature(key, TERM + digest(successor["managed-successor-01.json"]), successor["managed-successor-01.sig"])
    fsync_dir(root / "issuer")
    return successor, proposal


def renew(root, args, selected, permit, key, bundle, reader):
    requested = decode(selected_bytes(args.proposal, args.proposal_sha256, 8192))
    need(set(requested) == TERM_INPUT_FIELDS, "INVALID_SUCCESSOR_PROPOSAL_FIELDS")
    successor = root / "issuer/successor-01"
    if exact_present(successor):
        terminal, previous = retained_term(root, bundle, key)
        del previous["receiver_discovery_sha256"]
        need(requested == previous, "SUCCESSOR_ALREADY_COMMITTED")
    else:
        setup = bundle["setup"]
        proof = decode(selected_bytes(args.provider_proof, args.provider_proof_sha256, 16384))
        until = proof["min_max_funded_until"]
        need(proof["schema"] == "cec-wallet-gui-s20-provider-horizon-v1"
             and proof["capacity_id_hex"] == permit["pndr_binding"]["capacity_id_hex"]
             and proof["origin"] == selected["clock_seconds"]
             and until == min(proof[role]["max_funded_until"] for role in ("p", "q"))
             and all(len(proof[role]["prepaid"]) == 2 and all(type(n) is int and n > 0 for n in proof[role]["prepaid"])
                     for role in ("p", "q")), "INVALID_PROVIDER_FUNDING_PROOF")
        owner_p = permit["pndr_binding"]["owners"][0]["owner_key_hex"]
        need(requested["schema"] == "cec-isolated-linux-managed-term-successor-v1" and requested["version"] == 1
             and requested["installation_sha256"] == args.selection_sha256
             and requested["predecessor_admission_sha256"] == digest(admission_message(setup, bundle)).hex()
             and requested["owner_q"] == setup[32:64].hex() and requested["original_q_sha256"] == setup[64:96].hex()
             and requested["owner_p"] == owner_p
             and requested["original_p_sha256"] == digest(owner_file(root / "w/p/original", 160)).hex()
             and selected["funded_until"] <= requested["not_before"] <= int(time.time())
             < requested["valid_until"] < until, "SUCCESSOR_OWNER_OR_TERM_MISMATCH")
        observation = decode(selected_bytes(args.funding_observation, requested["funding_observation_sha256"]))
        audit = decode(selected_bytes(args.funding_audit, requested["funding_audit_sha256"]))
        height = requested["settled_height"]
        candidate = requested["settled_candidate"]
        need(identity(requested["funding_original_id"], 16).hex() == observation["original"]
             and identity(requested["funding_request_sha256"]).hex() == observation["request_sha256"]
             and identity(requested["funding_recipient_package_sha256"]).hex() == observation["recipient_package_sha256"]
             and observation["candidate"] == candidate and observation["height"] == height
             and observation["initial_protection"] == "established" and observation["proof_dispatched"] is True
             and audit["operation_count"] == 1 and audit["monetary_records_complete"] is True
             and len(audit["monetary_records"]) == 1, "NO_AUTHENTICATED_FUNDING_ORIGINAL")
        effect = audit["monetary_records"][0]
        need(effect["transaction"] == candidate and effect["height"] == height
             and effect["index"] == requested["settled_index"] and effect["fee"] == requested["settled_fee"] == 1
             and len(effect["outputs"]) == 2 and len(effect["nullifiers"]) == 1, "FUNDING_EFFECT_CHANGED")
        independent_cut(root, height + 1, identity(requested["successor_hash"]).hex(), fresh=False)
        _, renewed_facts = evidence_projection(root, reader)
        original_facts = decode(bundle[FUNDING_FILE])
        del original_facts["wrapping_recipient"]
        need(renewed_facts == original_facts, "RECEIVER_EVIDENCE_CHANGED_SINCE_ENROLLMENT")
        evidence = bundle[EVIDENCE_FILE]
        message = reader_message(SUCCESSOR_READER, setup, bundle["runtime.json"], reader, evidence)
        discovery = reader_sidecar(reader, evidence, signature(key, message), initial=False)
        proposal = encode({**requested, "receiver_discovery_sha256": digest(discovery).hex()})
        terminal = dict(zip(TERM_FILES, (evidence, discovery, proposal, signature(key, TERM + digest(proposal)))))
        store_bundle(successor, terminal)
    project_bundle(root, terminal, TERM_FILES)
    return digest(terminal["managed-successor-01.json"]).hex()


def publish_pin(root, args, selected, permit, key, bundle):
    raw = selected_bytes(args.pin_file, args.pin_sha256, 16384)
    pin = decode(raw)
    need(pin["schema"] == "cec-s07-independent-header-pin-v1"
         and pin["chain_id"] == "cec0-" + permit["config_hash_hex"][:40]
         and all(pin[a] == permit[b] for a, b in (
             ("engine_genesis_sha256", "engine_genesis_sha256_hex"), ("cec_genesis_hash", "genesis_hash_hex"),
             ("descriptor", "descriptor_id_hex"), ("config_hash", "config_hash_hex"),
             ("local_profile", "local_profile_hex"))), "CROSSED_INDEPENDENT_HEADER_PIN")
    height = pin["header_height"]
    independent_cut(root, height, identity(pin["header_hash"]).hex(), fresh=True)
    prefix = PIN + identity(args.selection_sha256)
    name = "current-pin.json"
    terminal = root / "issuer/successor-01"
    if exact_present(terminal):
        successor, proposal = retained_term(root, bundle, key)
        need(proposal["not_before"] <= int(time.time()) < proposal["valid_until"]
             and height > proposal["settled_height"] + 1, "SUCCESSOR_HEADER_NOT_CURRENT")
        prefix = SUCCESSOR_PIN + identity(args.selection_sha256) + digest(successor["managed-successor-01.json"])
        name = "successor-01-current-pin.json"
    else:
        need(selected["clock_seconds"] <= int(time.time()) < selected["funded_until"], "INITIAL_TERM_NOT_CURRENT")
    admission = root / "admission"
    immutable = admission / f"pin-{args.pin_sha256}.json"
    retain(immutable, raw)
    envelope_path = admission / name
    if exact_present(envelope_path):
        old = decode(owner_file(envelope_path, 32768))
        old_raw = base64.b64decode(old["pin_b64"], validate=True)
        signature(key, prefix + digest(old_raw), identity(old["signature_hex"], 64))
        old_height = decode(old_raw)["header_height"]
        need(old_height < height or old_height == height and old_raw == raw, "CURRENT_HEADER_REWIND_OR_CONFLICT")
        if old_raw == raw:
            return args.pin_sha256
    envelope = encode({"pin_b64": base64.b64encode(raw).decode(),
                       "signature_hex": signature(key, prefix + digest(raw)).hex()})
    publish(envelope_path, envelope, replace=True)
    return args.pin_sha256


def initial_funding_id(value, size=32):
    need(type(value) is list and len(value) == size
         and all(type(part) is int and 0 <= part <= 255 for part in value)
         and any(value), "INVALID_NATIVE_INITIAL_FUNDING_ID")
    return bytes(value)


def authorize_initial_funding(root, args, selected, permit, key, bundle):
    selection = decode(selected_bytes(root / "selection.json", args.workers_sha256))
    origin, until = selected["clock_seconds"], selected["funded_until"]
    payer_until = origin + 3600
    need(selection["schema"] == "cec-wallet-installed-local-selection-v1"
         and selection["fixture"] == str(root)
         and selection["instance_id_hex"] == args.instance_id
         and selection["funding_authorized"] is True
         and selection["initial_action_seconds"] == selected["initial_action_seconds"] == 1800
         and (selection["funded_seconds"], selection["amounts"]["funding_atoms"],
              selection["amounts"]["funding_fee_atoms"]) == (3600, 50, 1)
         and origin <= int(time.time()) < until < payer_until
         and not exact_present(root / "peer-incoming-original.json"), "INITIAL_FUNDING_SCOPE")

    need(re.fullmatch(r"[0-9a-f]{32}", args.generation), "INITIAL_FUNDING_GENERATION")
    state = private_dir(root / "services" / args.generation)
    request = decode(selected_bytes(state / "requests/installed-stage-fund.json", args.request_sha256, 8192))
    result = decode(selected_bytes(state / "installed-stage-fund-result.json", args.result_sha256, 8192))
    need(request == {"selection_sha256": args.workers_sha256, "generation": args.generation,
                     "arguments": [args.share_sha256]}
         and result == {"selection_sha256": args.workers_sha256, "request_sha256": args.request_sha256,
                        "status": "PASS", "exit": 0}, "INITIAL_FUNDING_NATIVE_STAGE_REQUIRED")

    observation = decode(selected_bytes(root / "s22-initial-funding-mandate.json", args.stage_sha256, 65536))
    body = selected_bytes(root / INITIAL_FUNDING_BODY, args.body_sha256, 32768)
    need(body.startswith(INITIAL_FUNDING_TAG), "INITIAL_FUNDING_BODY_TAG")
    mandate = decode(body[len(INITIAL_FUNDING_TAG):])
    need(set(mandate) == set(INITIAL_FUNDING_FIELDS)
         and body == INITIAL_FUNDING_TAG + json.dumps(
             {field: mandate[field] for field in INITIAL_FUNDING_FIELDS}, separators=(",", ":")).encode()
         and set(observation) == {"schema", "draft", "revision", "body_sha256", "mandate"}
         and observation["schema"] == "cec-wallet-gui-s22-staged-funding-v1"
         and observation["body_sha256"] == args.body_sha256 and mandate == observation["mandate"]
         and mandate["schema"] == "cec-wallet-gui-s22-initial-funding-v1",
         "INITIAL_FUNDING_CANONICAL_NATIVE_MANDATE")
    identity(observation["draft"])
    identity(observation["revision"])
    for field in INITIAL_FUNDING_FIELDS[1:14]:
        initial_funding_id(mandate[field])
    initial_funding_id(mandate["original"], 16)
    need(type(mandate["context"]) is list and len(mandate["context"]) == 4
         and all(type(mandate[name]) is int and 0 < mandate[name] < (1 << 64)
                 for name in ("origin", "required_until", "payer_until", "principal", "fee")),
         "INVALID_NATIVE_INITIAL_FUNDING_TERMS")

    context = [identity(permit[name]) for name in
               ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex")]
    setup, _ = check_setup(root, args.selection_sha256, permit)
    live = decode(bundle["live-authorization.json"])
    owners = permit["pndr_binding"]["owners"]
    payer = owner_file(root / "w/p/original", 160)
    peer = decode(owner_file(root / "peer-receiving.json", 65536))
    share = selected_bytes(root / "exchange/receiving-share.bin", args.share_sha256, 32768)
    signed_bundle = share[18:]
    need(len(signed_bundle) > 0 and share.startswith(b"CECSHARE\x01\x01")
         and int.from_bytes(share[10:14], "big") == len(signed_bundle) and share[14:18] == bytes(4)
         and signed_bundle.startswith(b"PNDRS08B\x02")
         and digest(signed_bundle) == initial_funding_id(mandate["q_signed"]), "INITIAL_FUNDING_EXACT_COPIED_PACKAGE")
    need(setup == bundle["setup"] and owner_file(root / "admission/signature", 64) == bundle["signature"]
         and initial_funding_id(mandate["selection"]) == identity(args.workers_sha256)
         and initial_funding_id(mandate["installation"]) == identity(args.selection_sha256)
         and initial_funding_id(mandate["p_owner"]) == identity(owners[0]["owner_key_hex"])
         == identity(live["pndr_binding"]["owners"][0]["owner_key_hex"]) == identity(peer["destination"])
         and owners[0]["owner_root"] == str(root / "custody/p/account")
         and len(payer) == 160 and payer[:128] == b"".join(context)
         and initial_funding_id(mandate["p_original"]) == digest(payer)
         and initial_funding_id(mandate["q_destination"]) == setup[32:64]
         == identity(live["pndr_binding"]["owners"][1]["owner_key_hex"])
         and initial_funding_id(mandate["q_root"]) == setup[96:128]
         and initial_funding_id(mandate["q_package"]) == identity(args.share_sha256)
         and [initial_funding_id(part) for part in mandate["context"]] == context
         and (mandate["origin"], mandate["required_until"], mandate["payer_until"],
              mandate["principal"], mandate["fee"]) == (origin, until, payer_until, 50, 1)
         and peer["valid_until"] == payer_until, "INITIAL_FUNDING_OWNER_CONTEXT_OR_TERMS")

    horizon = decode(selected_bytes(state / "provider-horizon.log", args.provider_proof_sha256, 8192))
    funded = decode(bundle[FUNDING_FILE])
    need(horizon["schema"] == "cec-wallet-gui-s20-provider-horizon-v1"
         and horizon["capacity_id_hex"] == permit["pndr_binding"]["capacity_id_hex"]
         and horizon["origin"] == funded["origin"] == origin
         and horizon["q"]["max_funded_until"] == funded["funded_until"]
         and horizon["q"]["prepaid"] == funded["prepaid"]
         and horizon["min_max_funded_until"] == min(horizon[role]["max_funded_until"] for role in ("p", "q"))
         and payer_until < horizon["min_max_funded_until"]
         and all(len(horizon[role]["prepaid"]) == 2
                 and all(type(amount) is int and amount > 0 for amount in horizon[role]["prepaid"])
                 for role in ("p", "q")), "INITIAL_FUNDING_PROVIDER_CEILING")

    # Retain the same signed native original through a lost issuer reply.
    # The mandate narrows one workflow and never issues financial approval.
    retained = root / "issuer/initial-funding"
    projected = root / INITIAL_FUNDING_SIGNATURE
    if exact_present(retained):
        record = read_bundle(retained, (INITIAL_FUNDING_BODY, INITIAL_FUNDING_SIGNATURE))
        need(record[INITIAL_FUNDING_BODY] == body, "CONFLICTING_INITIAL_FUNDING_ORIGINAL")
        proof = signature(key, body, record[INITIAL_FUNDING_SIGNATURE])
    else:
        need(not exact_present(projected), "UNOWNED_INITIAL_FUNDING_SIGNATURE")
        proof = signature(key, body)
        store_bundle(retained, {INITIAL_FUNDING_BODY: body, INITIAL_FUNDING_SIGNATURE: proof})
    retain(projected, proof)
    return digest(proof).hex()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("issuer-init", help="return the public key of this instance's issuer")
    provision = commands.add_parser("provider", help="run the selected provider and maintain its public projection")
    provision.add_argument("--plan-sha256", required=True)
    provision.add_argument("--coordinator", required=True, type=Path)
    provision.add_argument("--coordinator-sha256", required=True)
    issue = commands.add_parser("admit", help="admit exactly one protected owner or recover its prior admission")
    reopen = commands.add_parser("reproject", help="project the already signed enrollment and any first successor")
    pin = commands.add_parser("pin", help="publish the selected independent, current signed header cut")
    successor = commands.add_parser("renew", help="commit the one funded same-owner successor")
    funding = commands.add_parser("authorize-initial-funding", help="sign one exact staged and unapproved funding original")
    for command in (issue, reopen, pin, successor, funding):
        command.add_argument("--selection-sha256", required=True)
        command.add_argument("--issuer-public-key", required=True)
        command.add_argument("--instance-id", required=True)
        command.add_argument("--workers", required=True, type=Path)
        command.add_argument("--workers-sha256", required=True)
    pin.add_argument("--pin-file", "--pin", required=True, type=Path)
    pin.add_argument("--pin-sha256", required=True)
    successor.add_argument("--proposal", required=True, type=Path)
    successor.add_argument("--proposal-sha256", required=True)
    successor.add_argument("--funding-observation", required=True, type=Path)
    successor.add_argument("--funding-audit", required=True, type=Path)
    successor.add_argument("--provider-proof", required=True, type=Path)
    successor.add_argument("--provider-proof-sha256", required=True)
    for option in ("generation", "share-sha256", "request-sha256", "result-sha256", "stage-sha256",
                   "body-sha256", "provider-proof-sha256"):
        funding.add_argument("--" + option, required=True)
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        root = private_dir(ROOT)
        if args.command == "issuer-init":
            print(issuer_init(root))
        elif args.command == "provider":
            provider(root, args)
        else:
            with owner_lock(root / "issuer", "writer.lock"):
                selected, permit, key = trusted_selection(root, args)
                helper, roles, reader = selected_workers(args, selected, permit)
                if args.command == "admit":
                    print(admit(root, args, selected, permit, key, helper, roles, reader))
                    return
                bundle = admitted_bundle(root, args, key, reader)
                if args.command == "reproject":
                    project_bundle(root, bundle, ADMISSION_FILES)
                    if exact_present(root / "issuer/successor-01"):
                        successor, _ = retained_term(root, bundle, key)
                        project_bundle(root, successor, TERM_FILES)
                    print(digest(admission_message(bundle["setup"], bundle)).hex())
                elif args.command == "pin":
                    print(publish_pin(root, args, selected, permit, key, bundle))
                elif args.command == "authorize-initial-funding":
                    print(authorize_initial_funding(root, args, selected, permit, key, bundle))
                else:
                    print(renew(root, args, selected, permit, key, bundle, reader))
    except Refused as error:
        raise SystemExit(str(error)) from None
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit("INSTALLED_SERVICE_INPUT_OR_PROCESS_ERROR") from None


if __name__ == "__main__":
    main()
