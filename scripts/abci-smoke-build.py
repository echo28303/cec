#!/usr/bin/env python3
"""Rebuild the exact local P0 CometBFT selection from its checked manifest.

Installs only the pinned Go archive below .local, and keeps public source under
cec-support/upstream. Does not modify host toolchain selection or use sudo.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import urllib.request
from datetime import datetime, timezone
import uuid

from cec_resource_policy import _default_support, load_policy, require_fixed_budget, cpu_envelope, apply_cpu_envelope


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "artifacts/abci-engine-lock.json"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    os.umask(0o077)
    policy = load_policy()
    # Reconstruct the checked binary with its recorded flags; a smaller policy
    # refuses this recipe rather than silently producing a different build.
    require_fixed_budget(policy, go_package_jobs=4, go_cpu_threads=4)
    envelope = cpu_envelope(policy)
    apply_cpu_envelope(envelope, policy)
    lock = json.loads(MANIFEST.read_text())
    engine, toolchain = lock["engine"], lock["go_toolchain"]
    support = _default_support()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + uuid.uuid4().hex[:8]
    evidence = support / "evidence/p0-abci/rebuild" / stamp
    evidence.mkdir(parents=True)
    (evidence / "resource-policy.json").write_text(json.dumps(policy, indent=2) + "\n")
    (evidence / "cpu-envelope.json").write_text(json.dumps(envelope, indent=2) + "\n")
    records = []
    environment = os.environ.copy()
    environment.update({"GOTOOLCHAIN": "local", "GOMAXPROCS": "4",
                        "GOPATH": str(ROOT / ".local/go-mod"),
                        "GOCACHE": str(ROOT / ".local/go-cache")})

    def run(name: str, argv: list[str], cwd: Path = ROOT) -> bytes:
        result = subprocess.run(argv, cwd=cwd, env=environment, capture_output=True, check=False)
        (evidence / (name + ".stdout")).write_bytes(result.stdout)
        (evidence / (name + ".stderr")).write_bytes(result.stderr)
        records.append({"name": name, "argv": argv, "cwd": str(cwd), "exit_code": result.returncode})
        (evidence / "commands.json").write_text(json.dumps(records, indent=2) + "\n")
        if result.returncode:
            raise RuntimeError(f"{name} failed with {result.returncode}; inspect {evidence}")
        return result.stdout

    download = ROOT / ".local/downloads" / Path(toolchain["url"]).name
    download.parent.mkdir(parents=True, exist_ok=True)
    if not download.exists():
        with urllib.request.urlopen(toolchain["url"]) as response, download.open("xb") as file:
            while data := response.read(1024 * 1024):
                file.write(data)
    if sha(download) != toolchain["archive_sha256"]:
        raise RuntimeError("Go archive checksum mismatch; retained for inspection")
    installation = ROOT / ".local/toolchains" / toolchain["version"]
    go = installation / "go/bin/go"
    if not installation.exists():
        installation.mkdir(parents=True)
        with tarfile.open(download) as archive:
            archive.extractall(installation, filter="data")
    if sha(go) != toolchain["bin_go_sha256"]:
        raise RuntimeError("Go executable checksum mismatch")
    assert run("go-version", [str(go), "version"]).decode().strip() == "go version go1.27.1 linux/amd64"
    source = support / "upstream/cometbft-v0.38.26-cec-reference"
    if not source.exists():
        run("clone", ["git", "clone", "--filter=blob:none", "--depth", "1", "--branch", engine["tag"],
                      engine["upstream_url"], str(source)])
    commit = run("source-commit", ["git", "rev-parse", "HEAD"], source).decode().strip()
    if commit != engine["commit"]:
        raise RuntimeError("engine commit mismatch")
    patch = ROOT / engine["dependency_patch"]
    if sha(patch) != engine["dependency_patch_sha256"]:
        raise RuntimeError("dependency patch checksum mismatch")
    changes = run("source-status", ["git", "status", "--porcelain"], source).decode()
    if not changes:
        run("patch-check", ["git", "apply", "--check", str(patch)], source)
        run("patch", ["git", "apply", str(patch)], source)
    else:
        paths = [line[3:] for line in changes.splitlines()]
        if sorted(paths) != ["go.mod", "go.sum"]:
            raise RuntimeError("unexpected engine checkout changes; left untouched")
    if sha(source / "go.mod") != engine["go_mod_sha256"] or sha(source / "go.sum") != engine["go_sum_sha256"]:
        raise RuntimeError("engine dependency manifest mismatch")
    run("module-download", [str(go), "mod", "download"], source)
    run("module-verify", [str(go), "mod", "verify"], source)
    output = ROOT / ".local/bin" / engine["binary_basename"]
    output.parent.mkdir(parents=True, exist_ok=True)
    run("engine-build", [str(go), "build", "-p", "4", "-trimpath", "-mod=readonly", "-o", str(output), "./cmd/cometbft"], source)
    if sha(output) != engine["binary_sha256"]:
        raise RuntimeError("engine binary differs from recorded build; inspect without assuming equivalence")
    if sha(source / "go.mod") != engine["go_mod_sha256"] or sha(source / "go.sum") != engine["go_sum_sha256"]:
        raise RuntimeError("engine build changed a dependency lock")
    print(json.dumps({"status": "PASS", "engine": str(output), "sha256": sha(output), "evidence": str(evidence)}))


if __name__ == "__main__":
    main()
