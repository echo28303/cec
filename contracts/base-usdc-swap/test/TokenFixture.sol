// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Explicit precision-selected local test fixture; never canonical Circle USDC.
contract TokenFixture {
    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    uint8 public immutable decimals;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public denied;
    bool public paused;
    uint8 public mode; // 1=false, 2=revert, 3=recipient fee, 4=sender fee, 5=reentrancy, 6=no return, 7=malformed return
    address public callback;
    bytes public callbackData;
    bool public callbackRejected;

    constructor(uint8 decimals_) {
        decimals = decimals_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function configure(uint8 mode_, bool paused_) external {
        mode = mode_;
        paused = paused_;
    }

    function deny(address a, bool value) external {
        denied[a] = value;
    }

    function setCallback(address target, bytes calldata data) external {
        callback = target;
        callbackData = data;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return _transfer(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        return _transfer(from, to, amount);
    }

    function _transfer(address from, address to, uint256 amount) private returns (bool) {
        require(!paused && !denied[from] && !denied[to], "ISSUER_BLOCKED");
        if (mode == 6) {
            assembly {
                return(0, 0)
            }
        }
        if (mode == 7) {
            assembly {
                return(0, 31)
            }
        }
        if (mode == 1) return false;
        if (mode == 2) revert("TRANSFER_FAILED");
        if (mode == 5) {
            (bool ok,) = callback.call(callbackData);
            callbackRejected = !ok;
        }
        balanceOf[from] -= amount + (mode == 4 ? 1 : 0);
        balanceOf[to] += amount - (mode == 3 ? 1 : 0);
        emit Transfer(from, to, amount);
        return true;
    }
}
