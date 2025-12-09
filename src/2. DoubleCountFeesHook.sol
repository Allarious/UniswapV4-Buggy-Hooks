// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal PoolManager interface for demonstration.
interface IPoolManager {
    // Placeholder for real PoolManager functions.
}

struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

struct ModifyLiquidityParams {
    int24 tickLower;
    int24 tickUpper;
    int128 liquidityDelta;
}

/// @notice Simplified BalanceDelta type used in hooks.
struct BalanceDelta {
    int128 amount0;
    int128 amount1;
}

/**
 * @title DoubleCountFeesHook
 * @notice Example hook that issues shares for LPs based on liquidity modification deltas.
 *         It tries to separate principal and fees and then mints share tokens.
 */
contract DoubleCountFeesHook {
    IPoolManager public immutable poolManager;
    address public immutable shareToken; // pretend ERC20 for shares

    mapping(address => uint256) public shares;
    uint256 public totalShares;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "DoubleCountFeesHook: not PoolManager");
        _;
    }

    constructor(IPoolManager _poolManager, address _shareToken) {
        poolManager = _poolManager;
        shareToken = _shareToken;
    }

    /**
     * @notice Called after liquidity is modified.
     * @dev Uses both callerDelta and feesAccrued to compute how many shares to mint.
     */
    function afterModifyLiquidity(
        address sender,
        PoolKey calldata,
        ModifyLiquidityParams calldata params,
        BalanceDelta calldata callerDelta,
        BalanceDelta calldata feesAccrued,
        bytes calldata
    ) external onlyPoolManager returns (bytes4) {
        // For simplicity, treat token0 deltas as the basis for shares.
        // Convert to positive value that represents "value going to the LP".
        int256 rawDelta = int256(callerDelta.amount0) + int256(feesAccrued.amount0);

        if (rawDelta > 0 && params.liquidityDelta > 0) {
            uint256 mintedShares = uint256(rawDelta);

            shares[sender] += mintedShares;
            totalShares += mintedShares;

            // In a real implementation the contract would mint share tokens here.
            // For example: IShareToken(shareToken).mint(sender, mintedShares);
        }

        return this.afterModifyLiquidity.selector;
    }
}

/*
BUG EXPLANATION - DoubleCountFeesHook.sol

High level:
This hook tries to compute how many LP shares to mint based on both callerDelta and
feesAccrued that are passed to afterModifyLiquidity. It blindly adds the two together:

    rawDelta = callerDelta.amount0 + feesAccrued.amount0

and uses rawDelta as the basis for minted shares.

The problem:
In the real Uniswap v4 modifyLiquidity pipeline, callerDelta already includes the effect
of fees that are credited to the caller for that position change. feesAccrued is a
separate view of the fees component that is split out for accounting purposes. Treating
callerDelta and feesAccrued as independent values and summing them double counts the
fee part of the modification.

Attack scenario:
1. An LP position on a pool has built up a large amount of uncollected fees.
2. A user calls a liquidity change through this hook, for example a small add or remove
   on that position.
3. The PoolManager computes callerDelta and feesAccrued as usual:
   - callerDelta.amount0 reflects the net balance transfer to or from the LP including
     both principal and any fees realized by the modification.
   - feesAccrued.amount0 reflects the fees part of that change.
4. The hook computes:
     rawDelta = callerDelta.amount0 + feesAccrued.amount0
   so the fee component is added twice.
5. mintedShares is set equal to rawDelta, so the user receives more shares than the
   value they actually contributed.

Impact:
- LPs who interact with a position when it has a large pending fee component can mint
  an inflated amount of shares.
- Those extra shares dilute other holders or allow the attacker to withdraw more funds
  than they actually put in when they later redeem.
- The distortion grows with the size of the fee component and can be repeated by
  repeatedly touching positions that accumulate fees.

Correct approach:
The hook must treat callerDelta and feesAccrued according to the actual modifyLiquidity
semantics. If the goal is to track principal separately from fees, the correct pattern
is usually:
- principalDelta = callerDelta - feesComponent
or simply:
- treat callerDelta as the net value allocated to the LP, and use feesAccrued only
  for separate fee accounting, not as an extra value source for share minting.
*/

