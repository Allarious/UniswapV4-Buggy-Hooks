// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal PoolManager interface for demonstration.
interface IPoolManager {
    // Pool entrypoints omitted for brevity.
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
 * @title SignatureWhitelistHook
 * @notice Hook that tries to implement a signature-based whitelist for traders.
 *         Users submit an offchain signature from the admin that approves them.
 *         The whitelist is enforced in beforeSwap.
 */
contract SignatureWhitelistHook {
    IPoolManager public immutable poolManager;
    address public immutable admin;

    bytes32 public immutable DOMAIN_SEPARATOR;
    bytes32 public constant WHITELIST_TYPEHASH =
        keccak256("Whitelist(address user,uint256 deadline)");

    mapping(address => bool) public isWhitelisted;

    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "SignatureWhitelistHook: not PoolManager");
        _;
    }

    constructor(IPoolManager _poolManager, address _admin) {
        poolManager = _poolManager;
        admin = _admin;

        uint256 chainId;
        assembly {
            chainId := chainid()
        }

        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("SignatureWhitelistHook")),
                keccak256(bytes("1")),
                chainId,
                address(this)
            )
        );
    }

    /**
     * @notice Register a user as whitelisted using an admin signature.
     */
    function whitelistWithSignature(
        address user,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= deadline, "SignatureWhitelistHook: expired");

        bytes32 structHash = keccak256(abi.encode(WHITELIST_TYPEHASH, user, deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));

        address recovered = ecrecover(digest, v, r, s);
        require(recovered == admin, "SignatureWhitelistHook: invalid signature");

        isWhitelisted[user] = true;
    }

    /**
     * @notice Swap guard hook that checks if the logical sender is whitelisted.
     * @dev The PoolManager passes in the logical sender as the first parameter.
     */
    function beforeSwap(
        address sender,
        PoolKey calldata,
        SwapParams calldata params,
        bytes calldata
    ) external onlyPoolManager returns (bytes4, int128) {
        require(isWhitelisted[sender], "SignatureWhitelistHook: sender not whitelisted");

        // Hook does not override swap deltas, it only enforces access control.
        params;
        return (this.beforeSwap.selector, 0);
    }
}

/*
BUG EXPLANATION - SignatureWhitelistHook.sol

High level:
The hook tries to enforce that only whitelisted addresses can trade by checking
isWhitelisted[sender] in beforeSwap. The sender parameter is the logical sender chosen
by the caller of the PoolManager, not necessarily msg.sender. This creates a problem when
routers or aggregators are involved.

Call path with a router:
1. A router contract R calls PoolManager.swap on behalf of a user U.
   - msg.sender at PoolManager level is R.
   - R can fill in the sender argument passed to the hook however it wants, since it
     controls the calldata.
2. PoolManager executes the swap and calls the hook:
   beforeSwap(sender, key, params, hookData)
3. The hook sees sender and checks isWhitelisted[sender]:
   - If R chooses to set sender to any whitelisted address W, the check passes.
   - The hook does not look at msg.sender or any form of authenticated identity.

Abuse:
- A router or any contract that calls into the PoolManager can set sender to a whitelisted
  address W even if the actual beneficiary or the funds being swapped belong to a totally
  different user.
- Once a single whitelisted address exists, any router that is willing to use that address
  in the sender field can give whitelist style routing to arbitrary users.
- If the router itself is compromised, the attacker can bypass the intended KYC or
  access control by plugging any whitelisted address into the sender argument, even if
  that address has nothing to do with the transaction.

Impact:
- The whitelist is logically attached to the untrusted sender parameter rather than to a
  property that the hook can reliably authenticate.
- The hook gives a false sense of enforcement: in an ecosystem where routing infrastructure
  is built on top of PoolManager, the effective control over who trades is delegated to
  routers rather than the hook's admin.
- This breaks the expectation that only individually whitelisted EOAs can access the hook.

Safer patterns:
- Treat sender as advisory information only and enforce access control based on
  msg.sender if the hook is meant to be used only by specific entrypoint contracts.
- If the goal is to whitelist EOAs that access through routers, combine whitelist checks
  with constraints on which routers are allowed, or require signatures that bind both
  the ultimate user and the specific router contract into the authorization.
*/

