// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal PoolManager interface for demonstration.
interface IPoolManager {
    // Real implementation omitted.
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
 * @title RewardReentrancyHook
 * @notice Hook that pays out rewards in native ETH whenever a swap is executed.
 *         It keeps per trader reward balances and tries to pay them out automatically.
 */
contract RewardReentrancyHook {
    IPoolManager public immutable poolManager;
    address public immutable rewardDistributor;

    mapping(address => uint256) public pendingRewards;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "RewardReentrancyHook: not PoolManager");
        _;
    }

    constructor(IPoolManager _poolManager, address _rewardDistributor) {
        poolManager = _poolManager;
        rewardDistributor = _rewardDistributor;
    }

    /**
     * @notice External function for the distributor to top up rewards for a trader.
     */
    function addReward(address trader) external payable {
        require(msg.sender == rewardDistributor, "RewardReentrancyHook: not distributor");
        pendingRewards[trader] += msg.value;
    }

    /**
     * @notice Swap hook that attempts to automatically pay out any pending reward to the trader.
     */
    function afterSwap(
        address sender,
        PoolKey calldata,
        SwapParams calldata,
        int128,
        bytes calldata
    ) external onlyPoolManager returns (bytes4, int128) {
        uint256 reward = pendingRewards[sender];

        if (reward > 0) {
            // Pay out the reward to the trader.
            (bool ok, ) = sender.call{value: reward}("");
            require(ok, "RewardReentrancyHook: reward transfer failed");

            // Zero out the balance after sending the funds.
            pendingRewards[sender] = 0;
        }

        return (this.afterSwap.selector, 0);
    }

    receive() external payable {}
}

/*
BUG EXPLANATION - RewardReentrancyHook.sol

High level:
This hook pays ETH rewards to traders during afterSwap by calling sender.call with
pendingRewards[sender] as value, then sets pendingRewards[sender] = 0 after the call.

The contract does not protect against reentrancy and performs state updates after
an external call to a potentially untrusted address.

Reentrancy window:
- The call sender.call{value: reward}("") sends ETH and allows sender to execute arbitrary
  logic in its fallback or receive function.
- If sender is a contract, it can perform reentrant calls while the first afterSwap
  execution is still on the stack.
- Although the PoolManager may protect against direct reentrancy, the hook itself exposes
  addReward and other external entrypoints that do not guard against reentrancy.

Attack scenario:
1. Attacker deploys a contract A that:
   - Has a fallback or receive function that, when it receives ETH, calls
     RewardReentrancyHook.addReward(A) with some carefully chosen value or performs
     any other state changing interaction with the hook.
2. Reward distributor seeds a reward for A via addReward(A) so that
   pendingRewards[A] = R > 0.
3. A performs a swap through a router that uses this hook, so afterSwap is called with
   sender = A.
4. afterSwap reads reward = pendingRewards[A] (which is R) and executes:
   sender.call{value: reward}("");
5. A's fallback runs during this call and can:
   - Call addReward(A) again, increasing pendingRewards[A] while the first afterSwap is
     still running.
   - Or call any other function on the hook that assumes non reentrant execution.
6. Control returns to afterSwap, which then sets pendingRewards[A] = 0.
   Depending on the exact sequence of actions, the attacker can cause:
   - multiple payouts for the same logical reward, or
   - inconsistent reward accounting, or
   - other state corruption if more complex logic is added later.

Impact:
- Because state is updated after the external call and there is no reentrancy guard,
  the hook is fragile with respect to complex interactions in receiver fallback logic.
- It is easy to extend this pattern into a full double spend of rewards if the attacker
  can get the hook to observe pendingRewards[A] > 0 multiple times before it is set to 0.

Safer design:
- Use a reentrancy guard on the hook, especially around functions that send ETH or
  make arbitrary external calls.
- Apply the checks effects interactions pattern:
  - read state
  - update state
  - then perform external calls
- For this function, that would mean setting pendingRewards[sender] = 0 before
  sending ETH, or using a pull based withdrawal model instead of automatic payout
  inside the callback.
*/

