// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Native ETH escrow with immutable payees and per-swap pull credits.
/// Donations (including forced ETH) remain permanently unallocated.
contract NativeEthSwap {
    bytes32 public constant DOMAIN = keccak256("CEC-NATIVE-ETH-SWAP-V1");
    uint256 public constant VERSION = 1;

    enum State {
        Absent,
        Active,
        Claimed,
        Refunded
    }

    struct Swap {
        address funder;
        address recipient;
        address refundRecipient;
        uint256 amount;
        bytes32 hashlock;
        uint64 refundAt;
        bytes32 nonce;
        bytes32 offer;
        State state;
    }

    mapping(bytes32 => Swap) public swaps;
    mapping(bytes32 => uint256) public credits;
    uint256 public activeLiabilities;
    uint256 public totalCredits;
    bool private entered;

    error InvalidTerms();
    error InvalidState();
    error Deadline();
    error Hashlock();
    error Accounting();
    error Unauthorized();
    error PaymentFailed();
    error Reentrancy();

    event Funded(
        bytes32 indexed id,
        address indexed funder,
        address indexed recipient,
        address refundRecipient,
        uint256 amount,
        bytes32 hashlock,
        uint64 refundAt,
        bytes32 nonce,
        bytes32 offer
    );
    event Claimed(bytes32 indexed id, bytes32 secret);
    event Refunded(bytes32 indexed id);
    event Withdrawn(bytes32 indexed id, address indexed beneficiary, address indexed destination, uint256 amount);

    modifier nonReentrant() {
        if (entered) revert Reentrancy();
        entered = true;
        _;
        entered = false;
    }

    receive() external payable {}

    function idFor(
        address funder,
        address recipient,
        address refundRecipient,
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
                funder,
                recipient,
                refundRecipient,
                amount,
                hashlock,
                refundAt,
                nonce,
                offer
            )
        );
    }

    function fund(
        address recipient,
        address refundRecipient,
        uint256 amount,
        bytes32 hashlock,
        uint64 refundAt,
        bytes32 nonce,
        bytes32 offer
    ) external payable nonReentrant returns (bytes32 id) {
        if (
            amount == 0 || msg.value != amount || !_validPayee(recipient) || !_validPayee(refundRecipient)
                || msg.sender == address(this) || hashlock == bytes32(0) || nonce == bytes32(0) || offer == bytes32(0)
        ) revert InvalidTerms();
        if (block.timestamp >= refundAt) revert Deadline();
        id = idFor(msg.sender, recipient, refundRecipient, amount, hashlock, refundAt, nonce, offer);
        if (swaps[id].state != State.Absent) revert InvalidState();
        swaps[id] = Swap(msg.sender, recipient, refundRecipient, amount, hashlock, refundAt, nonce, offer, State.Active);
        activeLiabilities += amount;
        _accounting();
        emit Funded(id, msg.sender, recipient, refundRecipient, amount, hashlock, refundAt, nonce, offer);
    }

    function claim(bytes32 id, bytes32 secret) external nonReentrant {
        Swap storage s = swaps[id];
        if (s.state != State.Active) revert InvalidState();
        if (block.timestamp >= s.refundAt) revert Deadline();
        if (sha256(abi.encodePacked(secret)) != s.hashlock) revert Hashlock();
        s.state = State.Claimed;
        _credit(id, s.amount);
        emit Claimed(id, secret);
    }

    function refund(bytes32 id) external nonReentrant {
        Swap storage s = swaps[id];
        if (s.state != State.Active) revert InvalidState();
        if (block.timestamp < s.refundAt) revert Deadline();
        s.state = State.Refunded;
        _credit(id, s.amount);
        emit Refunded(id);
    }

    function withdraw(bytes32 id) external nonReentrant {
        _withdraw(id, _beneficiary(id));
    }

    function withdrawTo(bytes32 id, address destination) external nonReentrant {
        _withdraw(id, destination);
    }

    function _validPayee(address payee) private view returns (bool) {
        return payee != address(0) && payee != address(this);
    }

    function _beneficiary(bytes32 id) private view returns (address) {
        Swap storage s = swaps[id];
        if (s.state == State.Claimed) return s.recipient;
        if (s.state == State.Refunded) return s.refundRecipient;
        revert InvalidState();
    }

    function _credit(bytes32 id, uint256 amount) private {
        activeLiabilities -= amount;
        totalCredits += amount;
        credits[id] = amount;
        _accounting();
    }

    function _withdraw(bytes32 id, address destination) private {
        address beneficiary = _beneficiary(id);
        if (msg.sender != beneficiary) revert Unauthorized();
        if (!_validPayee(destination)) revert InvalidTerms();
        uint256 amount = credits[id];
        if (amount == 0) revert InvalidState();
        _accounting();
        credits[id] = 0;
        totalCredits -= amount;
        (bool paid,) = payable(destination).call{value: amount}("");
        if (!paid) revert PaymentFailed();
        _accounting();
        emit Withdrawn(id, beneficiary, destination, amount);
    }

    function _accounting() private view {
        if (activeLiabilities + totalCredits > address(this).balance) revert Accounting();
    }
}
