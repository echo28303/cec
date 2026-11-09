// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BaseUsdcSwap} from "../src/BaseUsdcSwap.sol";
import {TokenFixture} from "./TokenFixture.sol";

interface Vm {
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert() external;
    function chainId(uint256) external;
}

contract BaseUsdcSwapTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    TokenFixture t;
    BaseUsdcSwap e;
    address constant FUNDER = address(0x1111);
    address constant PAYEE = address(0x2222);
    address constant RELAY = address(0x3333);
    bytes32 constant SECRET = bytes32(uint256(7));
    bytes32 h;
    uint64 expiry;

    function setUp() public {
        vm.warp(1000);
        expiry = 2000;
        h = sha256(abi.encodePacked(SECRET));
        t = new TokenFixture(6);
        e = new BaseUsdcSwap(address(t), 6);
        t.mint(FUNDER, 10000000);
        vm.prank(FUNDER);
        t.approve(address(e), 10000000);
    }

    function fund() internal returns (bytes32) {
        vm.prank(FUNDER);
        return e.fund(PAYEE, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2)));
    }

    function state(bytes32 id) internal view returns (BaseUsdcSwap.State s) {
        (,,,,,,, s) = e.swaps(id);
    }

    function testClaimPermissionlessFixedRecipient() public {
        bytes32 id = fund();
        vm.prank(RELAY);
        e.claim(id, SECRET);
        require(t.balanceOf(PAYEE) == 1000000 && t.balanceOf(RELAY) == 0 && e.liabilities() == 0);
        require(state(id) == BaseUsdcSwap.State.Claimed);
        vm.expectRevert();
        e.claim(id, SECRET);
        vm.expectRevert();
        fund();
    }

    function testRefundExactBoundaryAndTombstone() public {
        bytes32 id = fund();
        vm.warp(expiry - 1);
        vm.expectRevert();
        e.refund(id);
        vm.warp(expiry);
        vm.expectRevert();
        e.claim(id, SECRET);
        vm.prank(RELAY);
        e.refund(id);
        require(t.balanceOf(FUNDER) == 10000000 && state(id) == BaseUsdcSwap.State.Refunded);
        vm.expectRevert();
        e.refund(id);
    }

    function testClaimImmediatelyBeforeExpiry() public {
        bytes32 id = fund();
        vm.warp(expiry - 1);
        e.claim(id, SECRET);
    }

    function testDonationsDoNotFundOrBecomeLiability() public {
        t.mint(address(e), 99);
        bytes32 id = fund();
        require(e.liabilities() == 1000000);
        e.claim(id, SECRET);
        require(t.balanceOf(address(e)) == 99 && e.liabilities() == 0);
    }

    function testCopiedTermsDifferentFunderCannotReserveId() public {
        bytes32 expected = e.idFor(FUNDER, PAYEE, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2)));
        t.mint(RELAY, 1000000);
        vm.prank(RELAY);
        t.approve(address(e), 1000000);
        vm.prank(RELAY);
        bytes32 other = e.fund(PAYEE, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2)));
        require(other != expected && fund() == expected);
    }

    function testIdBindsEntireDomainAndTerms() public {
        bytes32 id = e.idFor(FUNDER, PAYEE, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2)));
        require(id != e.idFor(FUNDER, RELAY, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2))));
        vm.chainId(block.chainid + 1);
        require(id != e.idFor(FUNDER, PAYEE, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2))));
        BaseUsdcSwap other = new BaseUsdcSwap(address(t), 6);
        require(id != other.idFor(FUNDER, PAYEE, 1000000, h, expiry, bytes32(uint256(1)), bytes32(uint256(2))));
    }

    function testWrongHashAndMalformedSecret() public {
        bytes32 id = fund();
        vm.expectRevert();
        e.claim(id, bytes32(uint256(8)));
        (bool ok,) = address(e).call(abi.encodePacked(e.claim.selector, id, bytes31(0)));
        require(!ok);
    }

    function testRejectInvalidFundingAndToken() public {
        vm.expectRevert();
        new BaseUsdcSwap(address(0x123), 6);
        TokenFixture wrong = new TokenFixture(18);
        vm.expectRevert();
        new BaseUsdcSwap(address(wrong), 6);
        vm.prank(FUNDER);
        vm.expectRevert();
        e.fund(address(e), 1, h, expiry, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.warp(expiry);
        vm.expectRevert();
        fund();
    }

    function testSelectedEighteenDecimalsExactLargeClaimAndRefund() public {
        TokenFixture token18 = new TokenFixture(18);
        BaseUsdcSwap escrow18 = new BaseUsdcSwap(address(token18), 18);
        uint256 amount = 100000000000000000000;
        token18.mint(FUNDER, amount * 2);
        vm.prank(FUNDER);
        token18.approve(address(escrow18), amount * 2);
        vm.prank(FUNDER);
        bytes32 claimId = escrow18.fund(PAYEE, amount, h, expiry, bytes32(uint256(11)), bytes32(uint256(12)));
        escrow18.claim(claimId, SECRET);
        require(token18.balanceOf(PAYEE) == amount && escrow18.liabilities() == 0);
        vm.prank(FUNDER);
        bytes32 refundId = escrow18.fund(PAYEE, amount, h, expiry, bytes32(uint256(13)), bytes32(uint256(14)));
        vm.warp(expiry);
        escrow18.refund(refundId);
        require(token18.balanceOf(FUNDER) == amount && token18.balanceOf(address(escrow18)) == 0);
        require(escrow18.liabilities() == 0 && token18.allowance(FUNDER, address(escrow18)) == 0);
    }

    function testPrecisionSelectionIsExplicitAndDomainBindsIt() public {
        vm.expectRevert();
        new BaseUsdcSwap(address(t), 18);
        vm.expectRevert();
        new BaseUsdcSwap(address(t), 0);
        vm.expectRevert();
        new BaseUsdcSwap(address(t), 8);
        require(e.expectedDecimals() == 6 && e.VERSION() == 2);
        bytes32 actual = e.idFor(FUNDER, PAYEE, 1, h, expiry, bytes32(uint256(1)), bytes32(uint256(2)));
        bytes32 selected = keccak256(
            abi.encode(
                e.DOMAIN(),
                uint256(2),
                block.chainid,
                address(e),
                address(t),
                uint8(6),
                FUNDER,
                PAYEE,
                uint256(1),
                h,
                expiry,
                bytes32(uint256(1)),
                bytes32(uint256(2))
            )
        );
        bytes32 wrongPrecision = keccak256(
            abi.encode(
                e.DOMAIN(),
                uint256(2),
                block.chainid,
                address(e),
                address(t),
                uint8(18),
                FUNDER,
                PAYEE,
                uint256(1),
                h,
                expiry,
                bytes32(uint256(1)),
                bytes32(uint256(2))
            )
        );
        require(actual == selected && actual != wrongPrecision);
    }

    function testFalseReturningFundingRollback() public {
        t.configure(1, false);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0 && t.balanceOf(FUNDER) == 10000000);
    }

    function testNoReturnAndMalformedReturnUnsupported() public {
        t.configure(6, false);
        vm.expectRevert();
        fund();
        t.configure(7, false);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0 && t.balanceOf(FUNDER) == 10000000);
    }

    function testRevertingFundingRollback() public {
        t.configure(2, false);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0);
    }

    function testRecipientFeeFundingRollback() public {
        t.configure(3, false);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0);
    }

    function testSenderFeeFundingRollback() public {
        t.configure(4, false);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0);
    }

    function payoutFailure(uint8 mode, bool paused) internal {
        bytes32 id = fund();
        t.configure(mode, paused);
        vm.expectRevert();
        e.claim(id, SECRET);
        require(state(id) == BaseUsdcSwap.State.Active && e.liabilities() == 1000000 && t.balanceOf(PAYEE) == 0);
        t.configure(0, false);
        e.claim(id, SECRET);
    }

    function testFalseReturningPayoutRollback() public {
        payoutFailure(1, false);
    }

    function testRevertingPayoutRollback() public {
        payoutFailure(2, false);
    }

    function testFeeRecipientPayoutRollback() public {
        payoutFailure(3, false);
    }

    function testFeeSenderPayoutRollback() public {
        payoutFailure(4, false);
    }

    function testPauseAfterDisclosureRollback() public {
        payoutFailure(0, true);
    }

    function testDenylistPayoutRollbackAndRefundRecovery() public {
        bytes32 id = fund();
        t.deny(PAYEE, true);
        vm.expectRevert();
        e.claim(id, SECRET);
        require(state(id) == BaseUsdcSwap.State.Active && e.liabilities() == 1000000);
        vm.warp(expiry);
        e.refund(id);
        require(state(id) == BaseUsdcSwap.State.Refunded);
    }

    function testReentrancyFundingGuard() public {
        t.setCallback(address(e), abi.encodeCall(e.refund, (bytes32(0))));
        t.configure(5, false);
        fund();
        require(t.callbackRejected() && e.liabilities() == 1000000);
    }

    function testReentrancySettlementGuard() public {
        bytes32 id = fund();
        t.setCallback(address(e), abi.encodeCall(e.claim, (id, SECRET)));
        t.configure(5, false);
        e.claim(id, SECRET);
        require(t.callbackRejected() && t.balanceOf(PAYEE) == 1000000 && e.liabilities() == 0);
    }

    function testPauseAndDenylistFundingRollback() public {
        t.configure(0, true);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0);
        t.configure(0, false);
        t.deny(FUNDER, true);
        vm.expectRevert();
        fund();
        require(e.liabilities() == 0);
    }

    function testRefundFailedTransferRetainsActiveLiability() public {
        bytes32 id = fund();
        vm.warp(expiry);
        t.deny(FUNDER, true);
        vm.expectRevert();
        e.refund(id);
        require(state(id) == BaseUsdcSwap.State.Active && e.liabilities() == 1000000);
        t.deny(FUNDER, false);
        e.refund(id);
        require(state(id) == BaseUsdcSwap.State.Refunded);
    }

    function testDuplicateActiveFundingIsRejected() public {
        bytes32 id = fund();
        vm.expectRevert();
        fund();
        require(state(id) == BaseUsdcSwap.State.Active && e.liabilities() == 1000000);
    }

    function testHashLeadingZeros() public pure {
        require(
            sha256(abi.encodePacked(bytes32(0))) == 0x66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
        );
    }
}
