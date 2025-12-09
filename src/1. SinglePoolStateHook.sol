// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal PoolManager interface for demonstration.
interface IPoolManager {
    // In a real deployment this would contain swap and liquidity modification entrypoints.
}

/// @notice Simplified PoolKey type that identifies a v4 pool.
struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

/// @notice Simplified liquidity params.
struct ModifyLiquidityParams {
    int24 tickLower;
    int24 tickUpper;
    int128 liquidityDelta;
}

/**
 * @title SinglePoolStateHook
 * @notice Example hook that tracks simple global liquidity statistics.
 *         This is written as if it is meant to serve one pool that uses this hook.
 */
contract SinglePoolStateHook {
    IPoolManager public immutable poolManager;

    /// @notice Stored pool key that is assumed to represent "the" pool using this hook.
    PoolKey public configuredPool;

    /// @notice Flag that indicates whether the hook has been initialized.
    bool public initialized;

    /// @notice Aggregate liquidity across all positions managed via this hook.
    uint128 public totalTrackedLiquidity;

    /// @notice Per provider liquidity tracked by this hook.
    mapping(address => uint128) public providerLiquidity;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "SinglePoolStateHook: not PoolManager");
        _;
    }

    constructor(IPoolManager _poolManager) {
        poolManager = _poolManager;
    }

    /**
     * @notice Called after a pool that uses this hook is initialized.
     * @dev Stores the pool key in state and flips the initialized flag.
     */
    function afterInitialize(
        address sender,
        PoolKey calldata key,
        uint160 sqrtPriceX96,
        int24 tick,
        bytes calldata
    ) external onlyPoolManager returns (bytes4) {
        // Record the first pool that initializes with this hook.
        configuredPool = key;
        initialized = true;

        sender;
        sqrtPriceX96;
        tick;

        return this.afterInitialize.selector;
    }

    /**
     * @notice Hook called after liquidity is modified.
     * @dev Tracks provider liquidity in a very simple way.
     */
    function afterAddLiquidity(
        address sender,
        PoolKey calldata key,
        ModifyLiquidityParams calldata params,
        bytes calldata
    ) external onlyPoolManager returns (bytes4) {
        // Compute absolute liquidity delta.
        uint128 absDelta = params.liquidityDelta >= 0
            ? uint128(uint128(params.liquidityDelta))
            : uint128(uint128(-params.liquidityDelta));

        // Update aggregate accounting based on the assumption that we are dealing
        // with the single configured pool only.
        totalTrackedLiquidity += absDelta;
        providerLiquidity[sender] += absDelta;

        // Silence unused variable warning.
        key;

        return this.afterAddLiquidity.selector;
    }
}

/*
BUG EXPLANATION - SinglePoolStateHook.sol

High level:
This hook assumes that it is serving a single pool and that this assumption is enforced
by the onlyPoolManager modifier. That assumption is incorrect. In Uniswap v4 every pool
shares the same PoolManager singleton, so any pool that references this hook in its
PoolKey will make the same callbacks into this contract.

What goes wrong:
- The hook stores a single global PoolKey in configuredPool and treats all later callbacks
  as if they relate to this one configured pool.
- The only access control present is onlyPoolManager, which checks only that msg.sender
  is the PoolManager singleton. It does not verify which concrete pool is using the hook.
- Any other pool can be created with this hook set in its PoolKey. All liquidity changes
  from that second pool will update totalTrackedLiquidity and providerLiquidity, even though
  those values are supposed to belong to the first pool.

Concrete abuse:
1. Honest pool H is created and initialized with this hook.
   - Liquidity providers on H rely on totalTrackedLiquidity and providerLiquidity for
     downstream logic, for example fee distribution or penalty schemes.
2. Attacker creates a second pool A that also points to this hook in its PoolKey.
   - Since the PoolManager is the same singleton, afterAddLiquidity for pool A will call
     into this hook successfully.
3. Attacker adds and removes liquidity on pool A in a way that manipulates
   totalTrackedLiquidity and providerLiquidity for their address.
   - None of this activity touches honest pool H, but it still modifies the accounting
     variables that the hook uses for H.
4. Any logic built on top of these variables, for example:
   - share minting based on providerLiquidity
   - rate calculations that depend on totalTrackedLiquidity
   will now be corrupted by cross pool activity.

Core issue:
The contract uses single global state to represent "its pool", guarded only by msg.sender
being the PoolManager. In Uniswap v4 the PoolManager is shared by all pools, so this does
not prevent a second pool from using the same hook and overwriting or corrupting the state.
Correct designs either:
- fully separate state per PoolKey or PoolId, or
- implement an explicit "single pool" constraint that prevents re use by other pools
  (for example by locking in a specific PoolId during the first initialization and then
  checking that all later callbacks use that same PoolId).
*/

