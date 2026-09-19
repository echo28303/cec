#!/usr/bin/env python3
"""Public CLI refusal tests for the separately built genuine F01 fixture.

Run only inside the actual RAM wrapper. The caller explicitly supplies a reviewed
helper path/hash from the pending component build, not an active qualification.
No private run, key, native daemon, proof or wallet is opened by these tests.
Genuine proof/store positives are Rust tests in the new example; this file never
turns a synthetic CLI refusal into native qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import unittest

SCHEMA = "cec-publication-formed-withholding-fixture-v1"
HELPER = None
HELD = None
DIRECTORY = None
ATTEMPTS = 0
IDENTITY = None


def identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_uid, st.st_nlink)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def create(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


def job():
    # Deliberately nonexistent public paths. Every tested refusal precedes the
    # run-path boundary. Never substitute an initialized or retained private run.
    return dict(schema=SCHEMA, run="/PUBLIC-SYNTHETIC-F01-NONEXISTENT/run",
                run_id="PUBLIC-SYNTHETIC-F01", manifest_sha256="11" * 32,
                config_hash_hex="22" * 32, profile_id_hex="33" * 32,
                engine_genesis_sha256="44" * 32, action="seed",
                output="/PUBLIC-SYNTHETIC-F01-NONEXISTENT/result.json",
                artifact_directory="/PUBLIC-SYNTHETIC-F01-NONEXISTENT/artifacts",
                sender="alice", recipient="bob", amount=40, conflicting_amount=150)


class FixtureCLI(unittest.TestCase):
    def invoke(self, raw, expected, *, wrong_hash=False, extra=(), symlink=False):
        global ATTEMPTS
        ATTEMPTS += 1
        self.assertLessEqual(ATTEMPTS, 64)
        before = identity(os.fstat(HELD))
        self.assertEqual(before, IDENTITY)
        self.assertEqual(identity(os.stat(HELPER, follow_symlinks=False)), IDENTITY)
        prefix = DIRECTORY / f"attempt-{ATTEMPTS:03d}"
        input_path = prefix.with_suffix(".input.json")
        create(input_path, raw)
        if symlink:
            alias = prefix.with_suffix(".symlink.json")
            alias.symlink_to(input_path)
            input_path = alias
        digest = "00" * 32 if wrong_hash else hashlib.sha256(raw).hexdigest()
        argv = [f"/proc/self/fd/{HELD}", "--input", str(input_path), "--input-sha256", digest, *extra]
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, pass_fds=(HELD,), close_fds=True)
        try:
            stdout, stderr = child.communicate(timeout=10)
        except BaseException:
            child.kill()
            child.wait(timeout=5)
            raise
        finally:
            # Popen.communicate/wait owns and reaps this direct child; no inferred
            # descendant or private runtime process identity is recorded.
            if child.stdout is not None:
                child.stdout.close()
            if child.stderr is not None:
                child.stderr.close()
        create(prefix.with_suffix(".stdout"), stdout)
        create(prefix.with_suffix(".stderr"), stderr)
        create(prefix.with_suffix(".result.json"), encoded(dict(
            schema="cec-f01-public-cli-attempt-v1", ordinal=ATTEMPTS,
            pid=child.pid, exit_code=child.returncode, direct_child_reaped=True,
            argv=argv, input_sha256=digest, expected_refusal=expected,
            stdout_sha256=hashlib.sha256(stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(stderr).hexdigest())))
        self.assertEqual(stdout, b"")
        self.assertEqual(child.returncode, 1)
        self.assertEqual(stderr, f"FORMED_WITHHOLDING_FIXTURE_FAILURE: {expected}\n".encode())
        self.assertEqual(identity(os.fstat(HELD)), before)
        self.assertEqual(identity(os.stat(HELPER, follow_symlinks=False)), before)

    def test_01_wrong_input_hash_precedes_shape(self):
        self.invoke(encoded(job()), "INPUT_HASH", wrong_hash=True)

    def test_02_old_tags_never_reuse_old_semantics(self):
        for schema in ("cec-publication-conflict-fixture-v0", "cec-publication-collector-loss-fixture-v1"):
            with self.subTest(schema=schema):
                value = job(); value["schema"] = schema
                self.invoke(encoded(value), "JOB_SCHEMA")

    def test_03_duplicate_fields_are_rejected(self):
        raw = encoded(job()).replace(b"{", b'{"action":"seed",', 1)
        self.invoke(raw, "JOB_JSON")

    def test_04_unknown_field_is_not_ignored(self):
        value = job(); value["arbitrary_receipt_path"] = "/PUBLIC-NOT-OPENED"
        self.invoke(encoded(value), "JOB_JSON")

    def test_05_seed_recipe_is_fixed(self):
        self.invoke(encoded(job()), "RUN_CANONICAL")
        for key, changed in (("amount", 41), ("conflicting_amount", 149), ("sender", "bob"), ("recipient", "alice")):
            with self.subTest(key=key):
                value = job(); value[key] = changed
                self.invoke(encoded(value), "SEED_JOB")

    def test_06_phase_fields_do_not_cross_seed_boundary(self):
        value = job(); value["receipt_sha256"] = "66" * 32
        self.invoke(encoded(value), "SEED_JOB")

    def test_07_malformed_context_refuses_before_run_access(self):
        for key in ("manifest_sha256", "config_hash_hex", "profile_id_hex", "engine_genesis_sha256"):
            with self.subTest(key=key):
                value = job(); value[key] = "INVALID"
                self.invoke(encoded(value), "JOB_DIGEST")

    def test_08_extra_cli_arguments_and_symlink_refuse(self):
        self.invoke(encoded(job()), "USAGE_INPUT", extra=("--native-launch",))
        self.invoke(encoded(job()), "PRIVATE_BOUNDED_INPUT", symlink=True)

    def test_09_missing_phase_proof_is_not_a_default(self):
        value = job()
        for key in ("sender", "recipient", "amount", "conflicting_amount"):
            del value[key]
        value.update(action="verify-inclusion", expected_pre_state_sha256="55" * 32)
        self.invoke(encoded(value), "INCLUSION_JOB")

    def test_10_unbounded_height_does_not_wrap(self):
        value = job()
        for key in ("sender", "recipient", "amount", "conflicting_amount"):
            del value[key]
        value.update(action="verify-empty-prefixes", expected_pre_state_sha256="55" * 32,
                     formation_height=(1 << 64) - 1, signed_height=4096, receipt_sha256="66" * 32)
        self.invoke(encoded(value), "EMPTY_PREFIX_JOB")


def main():
    global HELPER, HELD, DIRECTORY, IDENTITY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--helper-sha256", required=True)
    parser.add_argument("--evidence-directory", type=Path, required=True)
    args = parser.parse_args()
    # Enforced wrapper resource facts; the outer evidence producer retains the
    # before/after swap samples and exact unit closure independently.
    cgroup = Path("/proc/self/cgroup").read_text().strip()
    if not cgroup.startswith("0::/") or "/cec-ram-" not in cgroup:
        raise ValueError("RAM_WRAPPER_REQUIRED")
    base = Path("/sys/fs/cgroup") / cgroup[3:].lstrip("/")
    if (base / "memory.swap.max").read_text().strip() != "0" or (base / "memory.swap.current").read_text().strip() != "0":
        raise ValueError("ZERO_SWAP_REQUIRED")
    HELPER = args.helper
    if not HELPER.is_absolute() or HELPER.resolve(strict=True) != HELPER:
        raise ValueError("HELPER_CANONICAL")
    HELD = os.open(HELPER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(HELD); IDENTITY = identity(st)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= 1024**3:
            raise ValueError("HELPER_BOUND")
        digest = hashlib.sha256()
        while block := os.read(HELD, 1024**2):
            digest.update(block)
        if digest.hexdigest() != args.helper_sha256 or identity(os.fstat(HELD)) != IDENTITY:
            raise ValueError("HELPER_PIN")
        DIRECTORY = args.evidence_directory
        DIRECTORY.mkdir(mode=0o700)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(FixtureCLI)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        create(DIRECTORY / "summary.json", encoded(dict(schema="cec-f01-public-cli-tests-v1", tests=result.testsRun,
            failures=len(result.failures), errors=len(result.errors), skips=len(result.skipped), attempts=ATTEMPTS,
            helper_sha256=args.helper_sha256, native_network="NOT_RUN", genuine_proofs="NOT_RUN")))
        return 0 if result.wasSuccessful() and result.testsRun == 10 and not result.skipped else 1
    finally:
        os.close(HELD)


if __name__ == "__main__":
    raise SystemExit(main())
