#!/usr/bin/env python3
"""Pin warm and observation-only desktop launch specs for a prepared S12 fixture."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat


CHECKOUT = Path(__file__).resolve().parents[1]
REVIEW_FILES = {
    "peers_ready": "peers-ready.json",
    "first_cut": "first-verified-cut.json",
    "admin_ready": "admin-ready.json",
    "latest_cut": "latest-verified-cut.json",
    "first_stopped": "first-stopped-file-identities.json",
    "initial_stop_audit": "initial-stop-audit.json",
    "resume_signed": "resume-signed.json",
    "stopped_history": "stopped-history-ready.json",
}


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def private(path, kind):
    info = path.lstat()
    if (path.resolve(strict=True) != path or not kind(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("S12_PLANS_PRIVATE_PATH")


def mount(path, kind, *, writable=False, sha=None):
    entry = {"path": str(path), "kind": kind, "writable": writable}
    if sha is not None:
        entry["sha256"] = sha
    return entry


def plans(ready_path, ready_sha):
    if digest(ready_path) != ready_sha:
        raise ValueError("S12_PLANS_READY_DIGEST")
    ready = read(ready_path)
    wallet = ready_path.parent
    run = wallet.name
    operator = Path(ready["operator_root"])
    selection_path = wallet / "desktop-selection.json"
    manifest_path = operator / "s12-operator.json"
    if (ready_path.name != "desktop-ready.json" or not re.fullmatch(r"s12-gui-[a-z0-9-]{1,32}", run)
            or wallet != CHECKOUT / ".local/s12" / run
            or operator != CHECKOUT / ".local/dpos-s01" / run
            or ready["wallet_root"] != str(wallet) or ready["selection"] != str(selection_path)):
        raise ValueError("S12_PLANS_PAIRED_ROOTS")
    for directory in (wallet, operator):
        private(directory, stat.S_ISDIR)
    factor = wallet / "fixture-factor.bin"
    binding_path = wallet / "fixture-custody.json"
    for path in (ready_path, selection_path, manifest_path, factor, binding_path):
        private(path, stat.S_ISREG)
    selection = read(selection_path)
    manifest = read(manifest_path)
    roles = read(operator / "public.json")["nodes"]
    admin, managed = roles[0], roles[3]
    permit_sha = digest(operator / "authorization.json")
    if (ready["selection_sha256"] != digest(selection_path)
            or selection["wallet_root"] != str(wallet) or selection["operator_root"] != str(operator)
            or selection["operator_manifest_sha256"] != digest(manifest_path)
            or selection["custody_sha256"] != digest(binding_path)
            or selection["permit_sha256"] != permit_sha or manifest["authorization_sha256_hex"] != permit_sha
            or manifest["signer_public_key_hex"] != managed["native_public_key_hex"]
            or admin["native_public_key_hex"] == managed["native_public_key_hex"]
            or admin["pool_hex"] == managed["pool_hex"]
            or selection["pool"] != admin["pool_hex"]
            or selection["administrator"] != admin["operator_hex"]):
        raise ValueError("S12_PLANS_CROSSED_SELECTION_OR_ROLE")
    binding = read(binding_path)
    review = {
        "signer": managed["native_public_key_hex"],
        "managed_pool": managed["pool_hex"],
        "pool_signer": admin["native_public_key_hex"],
        "pool": admin["pool_hex"],
        "administrator": admin["operator_hex"],
        "metadata": "S12 desktop operator metadata",
        "expected_context": {
            name: bytes(binding[name]).hex() for name in ("network", "configuration", "profile", "genesis")
        },
        **{name: str(wallet / leaf) for name, leaf in REVIEW_FILES.items()},
    }
    mounts = {
        "wallet": mount(wallet, "directory", writable=True),
        "selection": mount(selection_path, "file", sha=ready["selection_sha256"]),
        "factor": mount(factor, "file"),
    }
    common = {
        "schema": "peerlync-s12-desktop-launch-v1",
        "namespace": {"path": str(ready_path), "sha256": ready_sha},
        "relay": str(wallet),
        "review": review,
    }
    return {
        "warm": common | {
            "lane": "warm", "mounts": mounts | {"operator": mount(operator, "directory", writable=True)},
            "forbidden": {},
        },
        "cold": common | {
            "lane": "cold", "mounts": mounts, "forbidden": {
                "signer": str(operator / "v3/engine/config/priv_validator_key.json"),
                "permit": str(operator / "authorization.json"),
            },
        },
    }


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--ready-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    ready = args.ready.absolute()
    output = args.output.absolute()
    private(output, stat.S_ISDIR)
    for lane, plan in plans(ready, args.ready_sha256).items():
        path = output / f"fixture-{ready.parent.name}-{lane}.json"
        with path.open("x") as stream:
            json.dump(plan, stream, sort_keys=True, indent=2)
            stream.write("\n")
        print(f"{path} {digest(path)}")


if __name__ == "__main__":
    main()
