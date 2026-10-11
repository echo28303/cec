// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {TokenFixture} from "./TokenFixture.sol";

/// Explicit local upgrade fixture. This is never Circle provenance or an escrow upgrade path.
contract TokenProxyFixture {
    bytes32 private constant SLOT = 0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3;

    constructor(address implementation) {
        assembly {
            sstore(SLOT, implementation)
        }
    }

    function setImplementationFixture(address implementation) external {
        assembly {
            sstore(SLOT, implementation)
        }
    }

    fallback() external {
        assembly {
            let target := sload(SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

contract TokenFixtureV2 is TokenFixture {
    constructor() TokenFixture(6) {}

    function implementationVersionFixture() external pure returns (uint256) {
        return 2;
    }
}
