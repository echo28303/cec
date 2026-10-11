#!/usr/bin/env python3
"""Export the exact pinned local build; no RPC, signers, or deployment."""

import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def keccak(data):
    return subprocess.check_output(["cast", "keccak", "0x" + data.hex()], text=True).strip()


def export():
    subprocess.run(["forge", "build"], cwd=ROOT, check=True)
    build = json.loads((ROOT / "out/NativeEthSwap.sol/NativeEthSwap.json").read_text())
    metadata = build["metadata"]
    settings = metadata["settings"]
    if (
        metadata["compiler"]["version"] != "0.8.30+commit.73712a01"
        or settings["optimizer"] != {"enabled": True, "runs": 200}
        or settings["evmVersion"] != "cancun"
        or settings["metadata"]["bytecodeHash"] != "ipfs"
        or build["deployedBytecode"].get("immutableReferences", {})
    ):
        raise SystemExit("BUILD_SETTINGS_MISMATCH")
    source = ROOT / "src/NativeEthSwap.sol"
    if metadata["sources"]["src/NativeEthSwap.sol"]["keccak256"] != keccak(source.read_bytes()):
        raise SystemExit("BUILD_SOURCE_MISMATCH")
    artifact_dir = ROOT / "artifacts"
    artifact_dir.mkdir(exist_ok=True)
    abi = artifact_dir / "NativeEthSwap.abi.json"
    abi.write_text(json.dumps(build["abi"], indent=2) + "\n")
    creation = bytes.fromhex(build["bytecode"]["object"].removeprefix("0x"))
    runtime = bytes.fromhex(build["deployedBytecode"]["object"].removeprefix("0x"))
    (artifact_dir / "NativeEthSwap.bytecode.json").write_text(
        json.dumps({"creation": "0x" + creation.hex(), "runtime": "0x" + runtime.hex()}, indent=2) + "\n"
    )
    foundry = subprocess.check_output(["forge", "--version"], text=True).splitlines()
    provenance = {
        "schema": "cec-native-eth-contract-build-v1",
        "source_sha256": sha(source),
        "foundry_config_sha256": sha(ROOT / "foundry.toml"),
        "test_sha256": sha(ROOT / "test/NativeEthSwap.t.sol"),
        "compiler": "solc-" + metadata["compiler"]["version"],
        "foundry": foundry[0].removeprefix("forge Version: ") + "-" + foundry[1].split()[-1],
        "evm": settings["evmVersion"],
        "optimizer_runs": settings["optimizer"]["runs"],
        "creation_sha256": hashlib.sha256(creation).hexdigest(),
        "runtime_sha256": hashlib.sha256(runtime).hexdigest(),
        "runtime_keccak256": keccak(runtime),
        "immutable_references": {},
        "abi_sha256": sha(abi),
        "runtime_note": "No immutables. Compare exact complete runtime bytes at the agreed escrow address; no public deployment.",
    }
    (artifact_dir / "build-provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print("ARTIFACT_EXPORT_PASS")


if __name__ == "__main__":
    export()
