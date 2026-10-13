#!/usr/bin/env python3
"""Focused, disposable loopback EVM qualification of the reviewed public gas caps.

Deploys the exact retained bytecode to its own Anvil process. This fixture uses
Anvil-owned disposable accounts solely to measure transaction gas; it does not
exercise, enable, or qualify public signing or Ethereum finality. No private
preimage is sent to estimation. Reports contain hashes and gas, never calldata.
"""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time


ROOT = Path(__file__).resolve().parents[1]
RUNTIME_KECCAK = "0xf8031e007df6580a0bae2a04626349f52d41a1b2ded95b428cb4b6bfae1cd07d"
CAPS = {"fund": 300000, "claim": 200000, "refund": 150000, "withdraw": 360000}


def word(value):
    if isinstance(value, int):
        return value.to_bytes(32, "big").hex()
    if isinstance(value, bytes):
        assert len(value) == 32
        return value.hex()
    return value.removeprefix("0x").rjust(64, "0")


def run(policy_version="1.0"):
    caps = dict(CAPS)
    if policy_version == "1.1":
        caps["fund"] = 400000
    elif policy_version != "1.0":
        raise ValueError("UNKNOWN_POLICY_VERSION")
    started = time.monotonic()
    artifact_path = ROOT / "contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"
    artifacts = json.loads(artifact_path.read_text())
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    process = subprocess.Popen(
        ["anvil", "--host", "127.0.0.1", "--port", str(port), "--chain-id", "31337",
         "--hardfork", "cancun", "--accounts", "5", "--mnemonic-random", "24", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    request_id = 0
    calls = {}
    observations = []
    fixture_secrets = []
    private_preimage_estimation_requests = 0

    def rpc(method, params):
        nonlocal request_id, private_preimage_estimation_requests
        request_id += 1
        calls[method] = calls.get(method, 0) + 1
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": request_id,
                               "method": method, "params": params})
            if method == "eth_estimateGas" and any(secret in body.lower() for secret in fixture_secrets):
                private_preimage_estimation_requests += 1
                raise RuntimeError("PRIVATE_PREIMAGE_ESTIMATION_FORBIDDEN")
            connection.request("POST", "/", body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            data = response.read(2 * 1024 * 1024 + 1)
            assert response.status == 200 and len(data) <= 2 * 1024 * 1024
            decoded = json.loads(data)
            assert decoded.get("id") == request_id and "error" not in decoded, "LOCAL_RPC_ERROR"
            return decoded["result"]
        finally:
            connection.close()

    def calldata(signature, *args):
        selector = rpc("web3_sha3", ["0x" + signature.encode().hex()])[2:10]
        return "0x" + selector + "".join(word(arg) for arg in args)

    def transact(sender, data, gas, *, to=None, value=0, success=True, label):
        tx = {"from": sender, "data": data, "gas": hex(gas), "value": hex(value)}
        if to is not None:
            tx["to"] = to
        txhash = rpc("eth_sendTransaction", [tx])
        receipt = rpc("eth_getTransactionReceipt", [txhash])
        receipt_deadline = time.monotonic() + 10
        while receipt is None and time.monotonic() < receipt_deadline:
            time.sleep(0.025)
            receipt = rpc("eth_getTransactionReceipt", [txhash])
        assert receipt is not None, "LOCAL_RECEIPT_MISSING"
        used = int(receipt["gasUsed"], 16)
        actual_success = int(receipt["status"], 16) == 1
        price = int(receipt["effectiveGasPrice"], 16)
        observations.append({"variant": label, "gas_limit": gas, "gas_used": used,
                             "effective_gas_price_wei": price,
                             "charged_gas_wei": used * price,
                             "receipt_success": actual_success, "expected_success": success,
                             "transaction": txhash, "block_hash": receipt["blockHash"]})
        assert actual_success == success and used < gas, "GAS_OR_EXECUTION_POLICY_FAILURE"
        return receipt

    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None, "LOCAL_EVM_START_FAILED"
            try:
                accounts = rpc("eth_accounts", [])
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() >= deadline:
                    raise RuntimeError("LOCAL_EVM_START_TIMEOUT") from None
                time.sleep(0.05)
        funder, recipient, relay, alternate, _ = accounts
        deployed = transact(funder, artifacts["creation"], 2000000, label="deploy_exact_artifact")
        escrow = deployed["contractAddress"]
        runtime = rpc("eth_getCode", [escrow, "latest"])
        assert runtime == artifacts["runtime"], "RUNTIME_BYTES_CHANGED"
        assert rpc("web3_sha3", [runtime]) == RUNTIME_KECCAK, "RUNTIME_HASH_CHANGED"
        rejector = transact(funder, "0x6005600c60003960056000f360006000fd", 100000,
                            label="deploy_rejecting_fixture")["contractAddress"]
        principal = 10**18
        estimate_checks = []

        def credit(scenario, claimed):
            now = int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)
            expiry = now + 10000
            secret = os.urandom(32)
            fixture_secrets.append(secret.hex())
            funding = calldata("fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)",
                               recipient, funder, principal, hashlib.sha256(secret).digest(),
                               expiry, os.urandom(32), os.urandom(32))
            estimate_head = rpc("eth_getBlockByNumber", ["latest", False])
            estimated = int(rpc("eth_estimateGas", [{"from": funder, "to": escrow,
                            "data": funding, "value": hex(principal)}, estimate_head["number"]]), 16)
            padded = (estimated * 6 + 4) // 5
            estimate_checks.append({"variant": scenario + "_fund_estimate", "estimate": estimated,
                                    "policy_gas": padded, "ceiling": caps["fund"],
                                    "block_hash": estimate_head["hash"],
                                    "block_number": estimate_head["number"],
                                    "fits": padded <= caps["fund"]})
            # The historical v1 fixture intentionally measured an unsupported
            # funding call and reported FAIL. A v1.1 candidate always uses the
            # mandatory estimate margin and refuses an unsupported estimate.
            if policy_version == "1.1":
                assert padded <= caps["fund"], "FUNDING_ESTIMATE_EXCEEDS_POLICY"
                chosen = padded
            else:
                chosen = caps["fund"]
            estimate_checks[-1]["chosen_gas"] = chosen
            funded = transact(funder, funding, chosen, to=escrow, value=principal,
                              label=scenario + "_fund")
            swap_id = funded["logs"][0]["topics"][1]
            if claimed:
                claim = calldata("claim(bytes32,bytes32)", swap_id, secret)
                transact(relay, claim, CAPS["claim"], to=escrow, label=scenario + "_claim")
                # Repeating exact disclosed claim is the contract-level retirement case.
                transact(recipient, claim, CAPS["claim"], to=escrow, success=False,
                         label=scenario + "_claim_retirement")
            else:
                rpc("evm_setNextBlockTimestamp", [expiry])
                refund = calldata("refund(bytes32)", swap_id)
                refunded = transact(relay, refund, CAPS["refund"], to=escrow,
                                     label=scenario + "_refund_at_equality")
                refund_block = rpc("eth_getBlockByNumber", [refunded["blockNumber"], False])
                assert int(refund_block["timestamp"], 16) == expiry, "REFUND_EQUALITY_NOT_EXERCISED"
                transact(funder, refund, CAPS["refund"], to=escrow, success=False,
                         label=scenario + "_refund_retirement")
            beneficiary = recipient if claimed else funder
            credit_call = calldata("credits(bytes32)", swap_id)
            assert int(rpc("eth_call", [{"to": escrow, "data": credit_call}, "latest"]), 16) == principal
            transact(beneficiary, calldata("withdrawTo(bytes32,address)", swap_id, rejector),
                     CAPS["withdraw"], to=escrow, success=False, label=scenario + "_rejecting_withdrawal")
            assert int(rpc("eth_call", [{"to": escrow, "data": credit_call}, "latest"]), 16) == principal
            before = int(rpc("eth_getBalance", [alternate, "latest"]), 16)
            transact(beneficiary, calldata("withdrawTo(bytes32,address)", swap_id, alternate),
                     CAPS["withdraw"], to=escrow, label=scenario + "_alternate_withdrawal")
            assert int(rpc("eth_getBalance", [alternate, "latest"]), 16) - before == principal
            assert int(rpc("eth_call", [{"to": escrow, "data": credit_call}, "latest"]), 16) == 0
            rpc("evm_setNextBlockTimestamp", [expiry + 1])
            transact(funder, funding, chosen, to=escrow, value=principal, success=False,
                     label=scenario + "_expired_exact_funding_retirement")

        credit("claim", True)
        credit("refund", False)
        for signature in ["activeLiabilities()", "totalCredits()"]:
            assert int(rpc("eth_call", [{"to": escrow, "data": calldata(signature)}, "latest"]), 16) == 0
        return {"schema": "cec-eth-public-gas-qualification-v1",
                "policy_version": policy_version,
                "funding_gas_ceiling": caps["fund"],
                "funding_fee_ceiling_wei": caps["fund"] * 100_000_000_000,
                "status": "PASS" if all(r["fits"] for r in estimate_checks) else "FAIL",
                "artifact_sha256": hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
                "runtime_keccak256": RUNTIME_KECCAK, "chain_id": 31337,
                "fixture": "isolated_loopback_anvil_no_public_finality",
                "private_preimage_estimation_requests": private_preimage_estimation_requests,
                "gas_observations": observations, "nonsecret_estimates": estimate_checks,
                "method_counts": calls, "elapsed_seconds": time.monotonic() - started}
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--policy-version", choices=("1.0", "1.1"), default="1.0")
    args = parser.parse_args()
    result = run(args.policy_version)
    with args.output.open("x") as report:
        json.dump(result, report, indent=2)
        report.write("\n")
    print(json.dumps({"status": result["status"], "variants": len(result["gas_observations"]),
                      "estimates": result["nonsecret_estimates"]}))
    raise SystemExit(0 if result["status"] == "PASS" else 1)
