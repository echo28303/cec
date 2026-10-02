#!/usr/bin/env python3
"""Reject tampered qualification inputs without changing runtime artifacts.

Use an actual successful, not-yet-frozen generation/export fixture. This is a
bounded provenance regression, not a native proof or application gate by itself.
The JSON input contains the exact intended freeze argv and a fresh scratch path.
Use scoped enforcement for this formal freeze qualification's unchanged
zero-swap evidence criterion; ordinary development does not require the wrapper.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    spec = json.loads(args.input.read_text())
    scratch = Path(spec["scratch"]).resolve()
    assert scratch.is_relative_to(root / ".local") and not scratch.exists()
    os.umask(0o077)
    scratch.mkdir()
    command = [sys.executable, "-B", str(root / "tools/crypto/freeze_profile.py")]
    base = spec["arguments"]
    assert type(base) is dict and all(type(k) is str and type(v) is str for k, v in base.items())
    observed = []

    def snapshot():
        return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (root / "artifacts").rglob("*") if p.is_file()}

    before = snapshot()

    def rejected(name, changes, expected):
        options = {**base, **changes}
        argv = command + [part for key, value in options.items() for part in ["--" + key, value]]
        result = subprocess.run(argv, cwd=root, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30, check=False)
        assert result.returncode != 0, f"tampered input accepted: {name}"
        assert expected.encode() in result.stderr, (name, result.stderr.decode())
        assert snapshot() == before, f"artifact mutation on refusal: {name}"
        observed.append({"case": name, "exit_code": result.returncode,
                         "rejection": expected, "artifacts_unchanged": True})

    facts = json.loads(Path(base["facts"]).read_text())
    for name, field, value in [("boolean_wire_version", "wire_revision", False),
                               ("float_flag_policy", "payment_flags", 7.0)]:
        path = scratch / (name + ".json")
        path.write_text(json.dumps({**facts, field: value}))
        rejected(name, {"facts": str(path)}, "QUALIFICATION_VALUE_TYPE")
    duplicate = scratch / "duplicate-facts.json"
    duplicate.write_text('{"wire_revision":0,' + Path(base["facts"]).read_text().strip()[1:])
    rejected("duplicate_facts_member", {"facts": str(duplicate)}, "DUPLICATE_JSON_MEMBER")
    for name, member, expected in [
            ("changed_negative_vector", "duplicate-nullifier.bin", "ACTUAL_GENERATED_VECTORS_CHANGED"),
            ("changed_derived_slice", "proof.bin", "ACTUAL_CHECKED_VECTOR_SLICES_CHANGED")]:
        directory = scratch / name
        shutil.copytree(base["vectors"], directory)
        target = directory / member
        content = bytearray(target.read_bytes())
        content[-1] ^= 1
        target.write_bytes(content)
        rejected(name, {"vectors": str(directory)}, expected)
    rejected("wrong_generation_binary", {"native-binary": base["facts-binary"]},
             "QUALIFICATION_VALUE_TYPE")
    rejected("wrong_export_binary", {"exporter-binary": base["facts-binary"]},
             "QUALIFICATION_VALUE_TYPE")
    print(json.dumps({"schema": "cec-freeze-input-rejection-v1", "status": "PASS",
                      "cases": observed, "count": len(observed),
                      "runtime_artifacts_unchanged": snapshot() == before}))


if __name__ == "__main__":
    main()
