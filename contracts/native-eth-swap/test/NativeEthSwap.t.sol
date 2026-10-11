// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {NativeEthSwap} from "../src/NativeEthSwap.sol";

interface Vm {
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert(bytes4) external;
    function expectRevert() external;
    function chainId(uint256) external;
    function deal(address, uint256) external;
}

/// Adversarial contract-wallet fixture, not a supported adapter signer.
contract BeneficiaryFixture {
    bool public rejecting;
    uint256 public callbacks;
    bool public reentryRejected;
    address public target;
    bytes public callback;

    function configure(bool reject_, address target_, bytes calldata callback_) external {
        rejecting = reject_;
        target = target_;
        callback = callback_;
    }

    function withdraw(NativeEthSwap escrow, bytes32 id) external {
        escrow.withdraw(id);
    }

    function withdrawTo(NativeEthSwap escrow, bytes32 id, address destination) external {
        escrow.withdrawTo(id, destination);
    }

    receive() external payable {
        require(!rejecting, "fixture rejects");
        callbacks += 1; // SSTORE requires more than the transfer stipend.
        if (target != address(0)) {
            (bool ok,) = target.call(callback);
            reentryRejected = !ok;
        }
    }
}

/// Only the adversarial test fixture has selfdestruct, never the escrow.
contract ForcedEthFixture {
    constructor(address payable destination) payable {
        selfdestruct(destination);
    }
}

contract NativeEthSwapTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    NativeEthSwap e;
    address constant FUNDER = address(0x1111);
    address constant PAYEE = address(0x2222);
    address constant REFUND = address(0x4444);
    address constant RELAY = address(0x3333);
    bytes32 constant SECRET = bytes32(uint256(7));
    bytes32 constant NONCE = bytes32(uint256(1));
    bytes32 constant OFFER = bytes32(uint256(2));
    uint256 constant AMOUNT = 1 ether;
    bytes32 h;
    uint64 constant EXPIRY = 2000;

    function setUp() public {
        vm.warp(1000);
        vm.deal(FUNDER, 20 ether);
        vm.deal(RELAY, 20 ether);
        vm.deal(address(this), 20 ether);
        h = sha256(abi.encodePacked(SECRET));
        e = new NativeEthSwap();
    }

    function fund() internal returns (bytes32) {
        return fundTo(PAYEE, REFUND, NONCE);
    }

    function fundTo(address recipient, address refundRecipient, bytes32 nonce) internal returns (bytes32) {
        vm.prank(FUNDER);
        return e.fund{value: AMOUNT}(recipient, refundRecipient, AMOUNT, h, EXPIRY, nonce, OFFER);
    }

    function state(bytes32 id) internal view returns (NativeEthSwap.State s) {
        (,,,,,,,, s) = e.swaps(id);
    }

    function accounting(uint256 active, uint256 credit, uint256 balance) internal view {
        require(e.activeLiabilities() == active && e.totalCredits() == credit);
        require(address(e).balance == balance && active + credit <= balance);
    }

    function rejectFunding(uint256 value, uint256 principal) internal {
        vm.prank(FUNDER);
        vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
        e.fund{value: value}(PAYEE, REFUND, principal, h, EXPIRY, NONCE, OFFER);
        accounting(0, 0, 0);
        require(FUNDER.balance == 20 ether);
    }

    function testExactNonzeroFunding() public {
        bytes32 id = fund();
        require(state(id) == NativeEthSwap.State.Active && e.credits(id) == 0);
        (address f, address r, address rr, uint256 amount, bytes32 lock, uint64 expiry, bytes32 nonce, bytes32 offer,) =
            e.swaps(id);
        require(f == FUNDER && r == PAYEE && rr == REFUND && amount == AMOUNT);
        require(lock == h && expiry == EXPIRY && nonce == NONCE && offer == OFFER);
        accounting(AMOUNT, 0, AMOUNT);
        require(FUNDER.balance == 19 ether);
    }

    function testInsufficientFunding() public {
        rejectFunding(AMOUNT - 1, AMOUNT);
    }

    function testExcessiveFunding() public {
        rejectFunding(AMOUNT + 1, AMOUNT);
    }

    function testZeroFunding() public {
        rejectFunding(0, 0);
    }

    function testZeroValueNonzeroPrincipal() public {
        rejectFunding(0, AMOUNT);
    }

    function testNonzeroValueZeroPrincipal() public {
        rejectFunding(1, 0);
    }

    function testInvalidBeneficiariesAndCommitments() public {
        address[4] memory invalid = [address(0), address(e), address(0), address(e)];
        for (uint256 i; i < invalid.length; ++i) {
            vm.prank(FUNDER);
            vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
            e.fund{value: AMOUNT}(
                i < 2 ? invalid[i] : PAYEE, i < 2 ? REFUND : invalid[i], AMOUNT, h, EXPIRY, NONCE, OFFER
            );
        }
        vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
        e.fund{value: AMOUNT}(PAYEE, REFUND, AMOUNT, bytes32(0), EXPIRY, NONCE, OFFER);
        vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
        e.fund{value: AMOUNT}(PAYEE, REFUND, AMOUNT, h, EXPIRY, bytes32(0), OFFER);
        vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
        e.fund{value: AMOUNT}(PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, bytes32(0));
        accounting(0, 0, 0);
    }

    function testClaimResolvesWithoutPaymentPermissionless() public {
        bytes32 id = fund();
        vm.prank(RELAY);
        e.claim(id, SECRET);
        require(state(id) == NativeEthSwap.State.Claimed && e.credits(id) == AMOUNT);
        require(PAYEE.balance == 0 && RELAY.balance == 20 ether);
        accounting(0, AMOUNT, AMOUNT);
        vm.prank(PAYEE);
        e.withdraw(id);
        require(PAYEE.balance == AMOUNT && e.credits(id) == 0);
        accounting(0, 0, 0);
    }

    function testRefundExactBoundaryUsesImmutableRefundBeneficiary() public {
        bytes32 id = fund();
        vm.warp(EXPIRY - 1);
        vm.expectRevert(NativeEthSwap.Deadline.selector);
        e.refund(id);
        vm.warp(EXPIRY);
        vm.expectRevert(NativeEthSwap.Deadline.selector);
        e.claim(id, SECRET);
        vm.prank(RELAY);
        e.refund(id);
        require(state(id) == NativeEthSwap.State.Refunded && e.credits(id) == AMOUNT);
        vm.prank(FUNDER);
        vm.expectRevert(NativeEthSwap.Unauthorized.selector);
        e.withdrawTo(id, FUNDER);
        vm.prank(REFUND);
        e.withdraw(id);
        require(REFUND.balance == AMOUNT && FUNDER.balance == 19 ether);
        accounting(0, 0, 0);
    }

    function testClaimImmediatelyBeforeExpiryWinsOverRefund() public {
        bytes32 id = fund();
        vm.warp(EXPIRY - 1);
        e.claim(id, SECRET);
        vm.warp(EXPIRY);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.refund(id);
        require(state(id) == NativeEthSwap.State.Claimed && e.credits(id) == AMOUNT);
    }

    function testRefundWinsOverLateClaim() public {
        bytes32 id = fund();
        vm.warp(EXPIRY);
        e.refund(id);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.claim(id, SECRET);
        require(state(id) == NativeEthSwap.State.Refunded);
    }

    function testExpiredFundingRejected() public {
        vm.warp(EXPIRY);
        vm.expectRevert(NativeEthSwap.Deadline.selector);
        fund();
        accounting(0, 0, 0);
    }

    function testDuplicateOperationsAndTombstone() public {
        bytes32 id = fund();
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        fund();
        e.claim(id, SECRET);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.claim(id, SECRET);
        vm.prank(PAYEE);
        e.withdraw(id);
        vm.prank(PAYEE);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.withdraw(id);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        fund();
        require(state(id) == NativeEthSwap.State.Claimed);
    }

    function testDuplicateRefund() public {
        bytes32 id = fund();
        vm.warp(EXPIRY);
        e.refund(id);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.refund(id);
    }

    function testWrongAndMalformedPreimageRemainActive() public {
        bytes32 id = fund();
        vm.expectRevert(NativeEthSwap.Hashlock.selector);
        e.claim(id, bytes32(uint256(8)));
        (bool ok,) = address(e).call(abi.encodePacked(e.claim.selector, id, bytes31(0)));
        require(!ok && state(id) == NativeEthSwap.State.Active);
        accounting(AMOUNT, 0, AMOUNT);
    }

    function testExact32ByteLeadingZeroPreimage() public {
        bytes32 zeroHash = sha256(abi.encodePacked(bytes32(0)));
        require(zeroHash == 0x66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925);
        vm.prank(FUNDER);
        bytes32 id = e.fund{value: AMOUNT}(PAYEE, REFUND, AMOUNT, zeroHash, EXPIRY, NONCE, OFFER);
        e.claim(id, bytes32(0));
        require(e.credits(id) == AMOUNT);
    }

    function testCopiedCallCannotPreemptActualFunder() public {
        bytes32 expected = e.idFor(FUNDER, PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, OFFER);
        vm.prank(RELAY);
        bytes32 other = e.fund{value: AMOUNT}(PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, OFFER);
        require(other != expected && state(expected) == NativeEthSwap.State.Absent);
        require(fund() == expected);
        accounting(2 * AMOUNT, 0, 2 * AMOUNT);
    }

    function testAllTermsAndDomainBound() public {
        bytes32 id = fund();
        require(
            id
                == keccak256(
                    abi.encode(
                        e.DOMAIN(),
                        e.VERSION(),
                        block.chainid,
                        address(e),
                        FUNDER,
                        PAYEE,
                        REFUND,
                        AMOUNT,
                        h,
                        EXPIRY,
                        NONCE,
                        OFFER
                    )
                )
        );
        bytes32[8] memory altered = [
            e.idFor(RELAY, PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, OFFER),
            e.idFor(FUNDER, RELAY, REFUND, AMOUNT, h, EXPIRY, NONCE, OFFER),
            e.idFor(FUNDER, PAYEE, RELAY, AMOUNT, h, EXPIRY, NONCE, OFFER),
            e.idFor(FUNDER, PAYEE, REFUND, AMOUNT + 1, h, EXPIRY, NONCE, OFFER),
            e.idFor(FUNDER, PAYEE, REFUND, AMOUNT, bytes32(uint256(9)), EXPIRY, NONCE, OFFER),
            e.idFor(FUNDER, PAYEE, REFUND, AMOUNT, h, EXPIRY + 1, NONCE, OFFER),
            e.idFor(FUNDER, PAYEE, REFUND, AMOUNT, h, EXPIRY, bytes32(uint256(9)), OFFER),
            e.idFor(FUNDER, PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, bytes32(uint256(9)))
        ];
        for (uint256 i; i < altered.length; ++i) {
            require(id != altered[i]);
            vm.expectRevert(NativeEthSwap.InvalidState.selector);
            e.claim(altered[i], SECRET);
        }
        bytes32 otherLane = keccak256(
            abi.encode(
                keccak256("CEC-BASE-USDC-SWAP-V1"),
                e.VERSION(),
                block.chainid,
                address(e),
                FUNDER,
                PAYEE,
                REFUND,
                AMOUNT,
                h,
                EXPIRY,
                NONCE,
                OFFER
            )
        );
        require(id != otherLane);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.claim(otherLane, SECRET);
    }

    function testCrossChainAndContractIdsDoNotReplay() public {
        uint256 originalChain = block.chainid;
        bytes32 id = fund();
        vm.chainId(originalChain + 1);
        bytes32 otherChain = e.idFor(FUNDER, PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, OFFER);
        require(id != otherChain);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.claim(otherChain, SECRET);
        vm.chainId(originalChain);
        NativeEthSwap other = new NativeEthSwap();
        require(id != other.idFor(FUNDER, PAYEE, REFUND, AMOUNT, h, EXPIRY, NONCE, OFFER));
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        other.claim(id, SECRET);
    }

    function testMultipleObligationsDonationsAndForcedEth() public {
        (bool donated,) = address(e).call{value: 7}("");
        require(donated);
        new ForcedEthFixture{value: 11}(payable(address(e)));
        accounting(0, 0, 18);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.withdraw(bytes32(0));
        bytes32 a = fund();
        bytes32 b = fundTo(RELAY, REFUND, bytes32(uint256(3)));
        accounting(2 * AMOUNT, 0, 2 * AMOUNT + 18);
        e.claim(a, SECRET);
        accounting(AMOUNT, AMOUNT, 2 * AMOUNT + 18);
        vm.warp(EXPIRY);
        e.refund(b);
        accounting(0, 2 * AMOUNT, 2 * AMOUNT + 18);
        vm.prank(PAYEE);
        e.withdraw(a);
        accounting(0, AMOUNT, AMOUNT + 18);
        vm.prank(REFUND);
        e.withdraw(b);
        accounting(0, 0, 18);
        require(e.credits(a) == 0 && e.credits(b) == 0);
    }

    function testRejectingPayeeClaimFinalityRetryAndAlternateRecovery() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        recipient.configure(true, address(0), "");
        bytes32 id = fundTo(address(recipient), REFUND, NONCE);
        e.claim(id, SECRET);
        require(recipient.callbacks() == 0 && state(id) == NativeEthSwap.State.Claimed);
        vm.expectRevert(NativeEthSwap.PaymentFailed.selector);
        recipient.withdraw(e, id);
        require(e.credits(id) == AMOUNT && state(id) == NativeEthSwap.State.Claimed);
        accounting(0, AMOUNT, AMOUNT);
        vm.warp(EXPIRY);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.refund(id);
        vm.expectRevert(NativeEthSwap.PaymentFailed.selector);
        recipient.withdraw(e, id);
        recipient.withdrawTo(e, id, PAYEE);
        require(PAYEE.balance == AMOUNT && recipient.callbacks() == 0 && e.credits(id) == 0);
        accounting(0, 0, 0);
    }

    function testRejectingRefundRecipientRetryAndAlternateRecovery() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        recipient.configure(true, address(0), "");
        bytes32 id = fundTo(PAYEE, address(recipient), NONCE);
        vm.warp(EXPIRY);
        e.refund(id);
        vm.expectRevert(NativeEthSwap.PaymentFailed.selector);
        recipient.withdraw(e, id);
        require(e.credits(id) == AMOUNT && state(id) == NativeEthSwap.State.Refunded);
        recipient.withdrawTo(e, id, REFUND);
        require(REFUND.balance == AMOUNT);
        accounting(0, 0, 0);
    }

    function testWithdrawalFailureCanRetrySamePayee() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        recipient.configure(true, address(0), "");
        bytes32 id = fundTo(address(recipient), REFUND, NONCE);
        e.claim(id, SECRET);
        vm.expectRevert(NativeEthSwap.PaymentFailed.selector);
        recipient.withdraw(e, id);
        recipient.configure(false, address(0), "");
        recipient.withdraw(e, id);
        require(address(recipient).balance == AMOUNT && recipient.callbacks() == 1);
        accounting(0, 0, 0);
    }

    function testGasDemandingPayeeWithdrawsWithoutStipend() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        bytes32 id = fundTo(address(recipient), REFUND, NONCE);
        e.claim(id, SECRET);
        require(recipient.callbacks() == 0);
        recipient.withdraw(e, id);
        require(recipient.callbacks() == 1 && address(recipient).balance == AMOUNT);
        accounting(0, 0, 0);
    }

    function testUnauthorizedRedirectAndInvalidDestinations() public {
        bytes32 id = fund();
        e.claim(id, SECRET);
        address[3] memory unauthorized = [FUNDER, RELAY, REFUND];
        for (uint256 i; i < unauthorized.length; ++i) {
            vm.prank(unauthorized[i]);
            vm.expectRevert(NativeEthSwap.Unauthorized.selector);
            e.withdrawTo(id, unauthorized[i]);
        }
        vm.prank(PAYEE);
        vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
        e.withdrawTo(id, address(0));
        vm.prank(PAYEE);
        vm.expectRevert(NativeEthSwap.InvalidTerms.selector);
        e.withdrawTo(id, address(e));
        require(e.credits(id) == AMOUNT);
        vm.prank(PAYEE);
        e.withdrawTo(id, RELAY);
        require(RELAY.balance == 21 ether);
        accounting(0, 0, 0);
    }

    function testReentrantSameCreditBlocked() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        bytes32 id = fundTo(address(recipient), REFUND, NONCE);
        e.claim(id, SECRET);
        recipient.configure(false, address(e), abi.encodeCall(e.withdrawTo, (id, RELAY)));
        recipient.withdraw(e, id);
        require(recipient.reentryRejected() && e.credits(id) == 0 && address(recipient).balance == AMOUNT);
        accounting(0, 0, 0);
    }

    function testReentrantOtherCreditBlockedAndRemainsRecoverable() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        bytes32 a = fundTo(address(recipient), REFUND, NONCE);
        bytes32 b = fundTo(address(recipient), REFUND, bytes32(uint256(3)));
        e.claim(a, SECRET);
        e.claim(b, SECRET);
        recipient.configure(false, address(e), abi.encodeCall(e.withdraw, (b)));
        recipient.withdraw(e, a);
        require(recipient.reentryRejected() && e.credits(b) == AMOUNT && e.credits(a) == 0);
        accounting(0, AMOUNT, AMOUNT);
        recipient.configure(false, address(0), "");
        recipient.withdraw(e, b);
        require(address(recipient).balance == 2 * AMOUNT);
        accounting(0, 0, 0);
    }

    function testReentrantResolutionBlocked() public {
        BeneficiaryFixture recipient = new BeneficiaryFixture();
        bytes32 a = fundTo(address(recipient), REFUND, NONCE);
        bytes32 b = fundTo(PAYEE, REFUND, bytes32(uint256(3)));
        e.claim(a, SECRET);
        recipient.configure(false, address(e), abi.encodeCall(e.claim, (b, SECRET)));
        recipient.withdraw(e, a);
        require(recipient.reentryRejected() && state(b) == NativeEthSwap.State.Active);
        accounting(AMOUNT, 0, AMOUNT);
        e.claim(b, SECRET);
        require(e.credits(b) == AMOUNT);
    }

    function testAbsentAndActiveWithdrawRejected() public {
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.withdraw(bytes32(0));
        bytes32 id = fund();
        vm.prank(PAYEE);
        vm.expectRevert(NativeEthSwap.InvalidState.selector);
        e.withdraw(id);
    }

    function testFuzzPrincipalAccounting(uint256 principal) public {
        principal = principal % 1e30 + 1;
        vm.deal(FUNDER, principal);
        vm.prank(FUNDER);
        bytes32 id = e.fund{value: principal}(PAYEE, REFUND, principal, h, EXPIRY, NONCE, OFFER);
        accounting(principal, 0, principal);
        e.claim(id, SECRET);
        accounting(0, principal, principal);
        vm.prank(PAYEE);
        e.withdraw(id);
        accounting(0, 0, 0);
        require(PAYEE.balance == principal && FUNDER.balance == 0);
    }
}
