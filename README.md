# Uniswap v4 Hook Vulnerability Workshop

This repository contains **six intentionally vulnerable Uniswap v4 hooks**, implemented as standalone contracts for research and educational use.

Each hook:

* is written to resemble a realistic production design,
* implements a commonly proposed pattern in the v4 ecosystem,
* compiles and runs in a standard Foundry environment, and
* contains **one specific vulnerability** that can be exploited in a multi-pool v4 deployment.

You are encouraged to:

* read the code,
* identify the issue,
* design and implement mitigations,
* write proofs and tests around the behavior.

These examples are meant to illustrate **core failure modes** of Uniswap v4 hook design, including:

* incorrect pool-to-hook trust assumptions,
* incorrect accounting of `callerDelta`/`feesAccrued`,
* unsafe signature-based whitelists,
* unlock callback misuse,
* reentrancy and payout timing,
* position collision via non-unique salts.

---

# Folder Structure

```
src/
  1_SinglePoolStateHook.sol
  2_DoubleCountFeesHook.sol
  3_SignatureWhitelistHook.sol
  4_FlexibleUnlockHook.sol
  5_RewardReentrancyHook.sol
  6_NonUniqueSaltHook.sol

script/
test/
```

Each file is self-contained and only uses minimal interface stubs to keep focus on the vulnerability, not dependency management.

---

# How to Use This Repo

## 1) Read each hook as if it were a code review

Open each file and imagine it was a pull request to your team.
Try to identify:

* what the author **intended** the feature to do,
* where assumptions are made about the PoolManager,
* what edge cases the author didn’t consider,
* how attackers could reach those code paths.

Treat the hook as **production code that passed CI** but was not audited yet.

---

## 2) Model real PoolManager behavior

All hooks assume a **shared PoolManager**, which is the core security boundary of v4.

Consider:

* Any pool can register a hook,
* The hook only sees `msg.sender == poolManager`,
* The hook must **disambiguate state by PoolKey**,
* Call context (user vs router) matters,
* Symmetry of swap logic matters.

If a design ignores these realities, it is exploitable.

---

## 3) Write attacks & tests

Example strategy:

* Build a fake PoolManager that mimics the callback surface.
* Deploy two pools, both pointing to the same hook.
* Prove cross-pool state corruption.
* Use formatted delta values to demonstrate accounting bugs.
* Test direct vs indirect calls through a router to bypass signature verification.
* Explore reentrancy in token rewards.
* Show position collisions using salts.

The repository supports a typical Foundry layout, so you can write tests like:

```solidity
contract TestSinglePoolState is Test {
    SinglePoolStateHook hook;
    FakePoolManager manager;

    function setUp() public {
        manager = new FakePoolManager();
        hook = new SinglePoolStateHook(manager);
    }

    // write exploits here...
}
```

---

# Suggested Learning Path

These six examples progress from **structural errors** to **contextual protocol misunderstandings**:

1. **Global state and pool isolation**
   State is shared and there is no pool identity, even when the author believes otherwise.

2. **Liquidity delta accounting and fee attribution**
   When does `callerDelta` include fees? When is `feesAccrued` separate?

3. **Whitelists vs call paths**
   The logical sender in hooks is not necessarily the beneficiary. Routers are first-class citizens.

4. **Unlock callback and arbitrary execution**
   If `unlockCallback` decodes arbitrary call data, you’ve built a meta-execution engine.

5. **Reward payout and reentrancy**
   You are executing untrusted code mid-swap and updating state afterward.

6. **Salt uniqueness and position identity**
   Positions must be uniquely identified across pools, ticks, strategies, and users.

These failures represent **real categories of risk** observed in multi-pool v4 prototyping.

---

# Solutions & Bug Explanations

The vulnerabilities are explained at the bottom of each `.sol` file, with detailed commentary on exploit paths, assumptions, and recommended mitigations.

## File Map

* `1_SinglePoolStateHook.sol`
  *Incorrect assumption: only its pool calls this hook.*
  The author believes `onlyPoolManager` implies isolation from other pools. In v4, PoolManager is global.

* `2_DoubleCountFeesHook.sol`
  *Double counting fees.*
  The hook treats `callerDelta + feesAccrued` as “total value”, not realizing `callerDelta` already contains fees.

* `3_SignatureWhitelistHook.sol`
  *Signature whitelist bypass via routers.*
  The hook trusts `sender`, a user-controlled parameter, instead of authenticating identity.

* `4_FlexibleUnlockHook.sol`
  *Arbitrary execution via `unlockCallback`.*
  The hook forwards attacker-crafted calldata internally, enabling privilege escalation.

* `5_RewardReentrancyHook.sol`
  *Reentrancy and state update ordering.*
  ETH is sent before clearing storage, and external code runs mid-swap.

* `6_NonUniqueSaltHook.sol`
  *Position collision due to insufficient salt entropy.*
  The salt does not encode pool/tick/strategy dimensions, collapsing multiple positions.

---

# License

MIT.
Use freely for educational and research purposes.
Do **not** use these contracts in production.
