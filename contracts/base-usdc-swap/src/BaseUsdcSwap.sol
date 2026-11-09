// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// Fixed-token, fixed-payee escrow. Donations are permanently unallocated.
contract BaseUsdcSwap is ReentrancyGuard {
    bytes32 public constant DOMAIN = keccak256("CEC-FIXED-TOKEN-SWAP-V2");
    uint256 public constant VERSION = 2;
    IERC20 public immutable token;
    uint8 public immutable expectedDecimals;
    uint256 public liabilities;

    enum State {
        Absent,
        Active,
        Claimed,
        Refunded
    }

    struct Swap {
        address funder;
        address recipient;
        uint256 amount;
        bytes32 hashlock;
        uint64 refundAt;
        bytes32 nonce;
        bytes32 offer;
        State state;
    }

    mapping(bytes32 => Swap) public swaps;

    error InvalidTerms();
    error InvalidState();
    error Deadline();
    error Hashlock();
    error Accounting();

    event Funded(
        bytes32 indexed id,
        address indexed funder,
        address indexed recipient,
        uint256 amount,
        bytes32 hashlock,
        uint64 refundAt,
        bytes32 nonce,
        bytes32 offer
    );
    event Claimed(bytes32 indexed id, bytes32 secret);
    event Refunded(bytes32 indexed id);

    constructor(address token_, uint8 expectedDecimals_) {
        if (expectedDecimals_ != 6 && expectedDecimals_ != 18) revert InvalidTerms();
        if (token_.code.length == 0) revert InvalidTerms();
        (bool ok, bytes memory data) = token_.staticcall(abi.encodeWithSignature("decimals()"));
        if (!ok || data.length != 32 || abi.decode(data, (uint256)) != expectedDecimals_) revert InvalidTerms();
        token = IERC20(token_);
        expectedDecimals = expectedDecimals_;
    }

    function idFor(
        address funder,
        address recipient,
        uint256 amount,
        bytes32 hashlock,
        uint64 refundAt,
        bytes32 nonce,
        bytes32 offer
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN,
                VERSION,
                block.chainid,
                address(this),
                address(token),
                expectedDecimals,
                funder,
                recipient,
                amount,
                hashlock,
                refundAt,
                nonce,
                offer
            )
        );
    }

    function fund(address recipient, uint256 amount, bytes32 hashlock, uint64 refundAt, bytes32 nonce, bytes32 offer)
        external
        nonReentrant
        returns (bytes32 id)
    {
        if (
            amount == 0 || recipient == address(0) || recipient == address(this) || msg.sender == address(this)
                || hashlock == bytes32(0) || nonce == bytes32(0) || offer == bytes32(0)
        ) revert InvalidTerms();
        if (block.timestamp >= refundAt) revert Deadline();
        id = idFor(msg.sender, recipient, amount, hashlock, refundAt, nonce, offer);
        if (swaps[id].state != State.Absent) revert InvalidState();
        uint256 beforeEscrow = token.balanceOf(address(this));
        uint256 beforeFunder = token.balanceOf(msg.sender);
        if (beforeEscrow < liabilities) revert Accounting();
        swaps[id] = Swap(msg.sender, recipient, amount, hashlock, refundAt, nonce, offer, State.Active);
        liabilities += amount;
        if (!token.transferFrom(msg.sender, address(this), amount)) revert Accounting();
        uint256 afterEscrow = token.balanceOf(address(this));
        uint256 afterFunder = token.balanceOf(msg.sender);
        if (
            afterEscrow < beforeEscrow || afterEscrow - beforeEscrow != amount || beforeFunder < afterFunder
                || beforeFunder - afterFunder != amount || afterEscrow < liabilities
        ) revert Accounting();
        emit Funded(id, msg.sender, recipient, amount, hashlock, refundAt, nonce, offer);
    }

    function claim(bytes32 id, bytes32 secret) external nonReentrant {
        Swap storage s = swaps[id];
        if (s.state != State.Active) revert InvalidState();
        if (block.timestamp >= s.refundAt) revert Deadline();
        if (sha256(abi.encodePacked(secret)) != s.hashlock) revert Hashlock();
        s.state = State.Claimed;
        liabilities -= s.amount;
        _pay(s.recipient, s.amount);
        emit Claimed(id, secret);
    }

    function refund(bytes32 id) external nonReentrant {
        Swap storage s = swaps[id];
        if (s.state != State.Active) revert InvalidState();
        if (block.timestamp < s.refundAt) revert Deadline();
        s.state = State.Refunded;
        liabilities -= s.amount;
        _pay(s.funder, s.amount);
        emit Refunded(id);
    }

    function _pay(address recipient, uint256 amount) private {
        uint256 beforeEscrow = token.balanceOf(address(this));
        uint256 beforeRecipient = token.balanceOf(recipient);
        if (beforeEscrow < liabilities + amount) revert Accounting();
        if (!token.transfer(recipient, amount)) revert Accounting();
        uint256 afterEscrow = token.balanceOf(address(this));
        uint256 afterRecipient = token.balanceOf(recipient);
        if (
            beforeEscrow < afterEscrow || beforeEscrow - afterEscrow != amount || afterRecipient < beforeRecipient
                || afterRecipient - beforeRecipient != amount || afterEscrow < liabilities
        ) revert Accounting();
    }
}
