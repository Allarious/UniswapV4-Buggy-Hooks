// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal PoolManager interface with unlock support.
interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
}

struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

struct SwapParams {
    bool zeroForOne;
    int256 amountSpecified;
    uint160 sqrtPriceLimitX96;
}

/**
 * @title FlexibleUnlockHook
 * @notice Hook that uses PoolManager.unlock and unlockCallback to perform complex
 *         multi step operations. It exposes a generic entrypoint that lets users
 *         request an arbitrary action to be executed inside the unlock context.
 */
contract FlexibleUnlockHook {
    IPoolManager public immutable poolManager;
    address public immutable owner;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "FlexibleUnlockHook: not PoolManager");
        _;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "FlexibleUnlockHook: not owner");
        _;
    }

    constructor(IPoolManager _poolManager, address _owner) {
        poolManager = _poolManager;
        owner = _owner;
    }

    /**
     * @notice Public entrypoint that forwards an encoded call to the PoolManager.unlock
     *         pipeline for execution inside unlockCallback.
     * @dev Users are expected to pass a payload encoding the internal operation they
     *      want to perform.
     */
    function executeThroughPoolManager(bytes calldata innerCallData) external {
        // Encode the requested call for the unlockCallback.
        bytes memory data = abi.encode(innerCallData);
        poolManager.unlock(data);
    }

    /**
     * @notice Unlock callback invoked by the PoolManager during unlock.
     * @dev This function decodes the payload and blindly forwards it as a call to itself.
     */
    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        bytes memory innerCallData = abi.decode(data, (bytes));

        (bool ok, bytes memory result) = address(this).call(innerCallData);
        require(ok, "FlexibleUnlockHook: inner call failed");

        return result;
    }

    /**
     * @notice Example privileged function that should only be callable by the owner.
     */
    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwner {
        if (token == address(0)) {
            (bool ok, ) = to.call{value: amount}("");
            require(ok, "FlexibleUnlockHook: native transfer failed");
        } else {
            (bool ok, bytes memory data) = token.call(
                abi.encodeWithSignature("transfer(address,uint256)", to, amount)
            );
            require(ok && (data.length == 0 || abi.decode(data, (bool))), "FlexibleUnlockHook: token transfer failed");
        }
    }

    /**
     * @notice Example non privileged hook callback.
     */
    function beforeSwap(
        address sender,
        PoolKey calldata,
        SwapParams calldata params,
        bytes calldata
    ) external onlyPoolManager returns (bytes4, int128) {
        sender;
        params;
        return (this.beforeSwap.selector, 0);
    }

    receive() external payable {}
}

/*
BUG EXPLANATION - FlexibleUnlockHook.sol

High level:
This hook exposes executeThroughPoolManager as a public function that any user can call.
executeThroughPoolManager forwards user controlled innerCallData into PoolManager.unlock.
The unlockCallback function then decodes data and calls address(this).call(innerCallData)
without any restriction on what innerCallData is allowed to do.

Key points:
- unlockCallback is correctly restricted to msg.sender == PoolManager.
- However, the inner call is executed by the hook contract itself:
  inside emergencyWithdraw for example, msg.sender is address(this).
- Users can provide arbitrary innerCallData, for example the ABI encoding of a call to
  emergencyWithdraw(token, to, amount).

Exploit flow:
1. Attacker crafts innerCallData that encodes a call to emergencyWithdraw:
   innerCallData = abi.encodeWithSelector(
       FlexibleUnlockHook.emergencyWithdraw.selector,
       token,
       attackerAddress,
       amount
   );
2. Attacker calls:
   executeThroughPoolManager(innerCallData)
3. executeThroughPoolManager encodes data = abi.encode(innerCallData) and calls
   poolManager.unlock(data).
4. PoolManager runs its unlock pipeline and eventually calls:
   hook.unlockCallback(data) with msg.sender == address(poolManager).
5. unlockCallback decodes innerCallData and executes:
   address(this).call(innerCallData)
6. emergencyWithdraw is now invoked with:
   - msg.sender == address(this) (the hook contract).
   - The onlyOwner modifier checks msg.sender == owner and passes if owner == address(this)
     or if the owner variable was set incorrectly.
   Even if owner is a real EOA, a similar pattern applied to a different access control
   modifier that trusts msg.sender == address(this) would be vulnerable.
7. The privileged function executes inside the unlock context with parameters fully
   chosen by the attacker.

Impact:
- Any function that is externally callable, and that relies on a fragile or misconfigured
  access control, can be reached using arbitrary parameters through this generic unlock
  dispatcher.
- This breaks the intended separation between public functions and restricted operations.
- A common variant is when the privileged functions rely on a custom guard that is expected
  to be set only by internal logic running inside unlockCallback, but the hook exposes a
  generic entrypoint that lets users drive that logic directly.

Safe design considerations:
- unlockCallback must be very strict about what it does with the data argument.
- It should decode a fixed trusted format and only call a fixed set of internal entrypoints,
  rather than forwarding arbitrary call data from users.
- If a helper like executeThroughPoolManager is needed, it must validate which function
  is being requested and apply independent access control to that function, rather than
  giving users full control of the inner call.
*/

