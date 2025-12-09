// File: NonUniqueSaltHook.sol
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal PoolManager interface for modifyLiquidity.
interface IPoolManager {
    struct ModifyLiquidityParams {
        int24 tickLower;
        int24 tickUpper;
        int128 liquidityDelta;
        bytes32 salt;
    }

    struct BalanceDelta {
        int128 amount0;
        int128 amount1;
    }

    function modifyLiquidity(
        PoolKey calldata key,
        ModifyLiquidityParams calldata params,
        bytes calldata hookData
    ) external returns (BalanceDelta memory);
}

struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

/**
 * @title NonUniqueSaltHook
 * @notice Hook that owns positions in the PoolManager on behalf of users and assigns
 *         each user a "managed position" identified by a salt. The hook uses a simple
 *         salt derivation scheme when calling PoolManager.modifyLiquidity.
 */
contract NonUniqueSaltHook {
    IPoolManager public immutable poolManager;

    mapping(address => uint256) public userShares;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "NonUniqueSaltHook: not PoolManager");
        _;
    }

    constructor(IPoolManager _poolManager) {
        poolManager = _poolManager;
    }

    /**
     * @notice External function that lets a user deposit liquidity into a managed position.
     */
    function depositManagedPosition(
        PoolKey calldata key,
        int24 tickLower,
        int24 tickUpper,
        int128 liquidityDelta
    ) external {
        // Derive a salt based only on the user address.
        bytes32 salt = keccak256(abi.encode(msg.sender));

        IPoolManager.ModifyLiquidityParams memory params = IPoolManager.ModifyLiquidityParams({
            tickLower: tickLower,
            tickUpper: tickUpper,
            liquidityDelta: liquidityDelta,
            salt: salt
        });

        IPoolManager.BalanceDelta memory delta = poolManager.modifyLiquidity(key, params, "");

        // Basic example accounting: treat positive amount0 as a "value" measure.
        if (delta.amount0 > 0) {
            userShares[msg.sender] += uint256(uint128(delta.amount0));
        }
    }

    /**
     * @notice Hook callback after liquidity modification. Does not alter deltas.
     */
    function afterAddLiquidity(
        address sender,
        PoolKey calldata,
        IPoolManager.ModifyLiquidityParams calldata,
        IPoolManager.BalanceDelta calldata,
        bytes calldata
    ) external onlyPoolManager returns (bytes4) {
        sender;
        return this.afterAddLiquidity.selector;
    }
}

/*
BUG EXPLANATION - NonUniqueSaltHook.sol

High level:
This hook owns positions in the PoolManager and calls modifyLiquidity using a salt that
is derived only from the user address:

    salt = keccak256(abi.encode(msg.sender))

The salt is used by the PoolManager to distinguish positions that are owned by this hook.
By basing the salt only on msg.sender, the hook silently merges all positions of a given
user across:
- different pools
- different tick ranges
- different strategies inside the hook

What goes wrong:
- In Uniswap v4, the combination of (pool key, tick range, salt) is used to identify a
  specific liquidity position.
- If the salt does not include at least the distinguishing parameters (tick range, possibly
  pool id and strategy id), multiple logically separate positions will collide.
- Here, two separate calls:
  - depositManagedPosition(poolA, tickLower1, tickUpper1, L1)
  - depositManagedPosition(poolB, tickLower2, tickUpper2, L2)
  with the same msg.sender both use the same salt, because salt depends only on the user.

Abuse and impact:
1. Positions that should be separate are merged under a single salt.
   - This can cause accounting logic that relies on per position information to behave
     incorrectly, for example when unwinding only one leg of a complex strategy.
2. An attacker can intentionally front run other users:
   - If this hook is reused across multiple products, two independent strategies that
     both delegate to this hook may accidentally share the same salt for the same user.
   - Changing liquidity for one "strategy" will affect the combined position, which the
     second strategy believes it owns exclusively.
3. In more advanced designs, salts can be used to encode a "position id" that includes
   risk parameters or fee shares. A non unique salt allows a malicious actor to collide
   with an existing position and influence its behavior or fee allocations.

Correct design:
- Salts must be chosen so that they uniquely describe the logical position inside the hook.
- That usually means including:
  - pool id or pool key
  - tickLower and tickUpper
  - possibly a strategy id or hook internal configuration
  - and the user address, if user specific ownership is needed
- A safer pattern is:
    salt = keccak256(abi.encode(msg.sender, key, tickLower, tickUpper, strategyId))
  so that distinct positions cannot accidentally or deliberately collide.
*/

