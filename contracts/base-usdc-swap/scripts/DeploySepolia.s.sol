// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BaseUsdcSwap} from "../src/BaseUsdcSwap.sol";

interface DeployVm {
    function startBroadcast() external;
    function stopBroadcast() external;
}
/// Prepared only; public execution needs current owner authorization/test funds.
/// Use an encrypted keystore or hardware signer via forge's account interface.

contract DeploySepolia {
    DeployVm constant VM = DeployVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant TOKEN = 0x036CbD53842c5426634e7929541eC2318f3dCF7e;

    function run() external returns (BaseUsdcSwap deployed) {
        require(block.chainid == 84532, "BASE_SEPOLIA_ONLY");
        require(TOKEN.code.length != 0, "TOKEN_MISSING");
        VM.startBroadcast();
        deployed = new BaseUsdcSwap(TOKEN, 6);
        VM.stopBroadcast();
    }
}
