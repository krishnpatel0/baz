---
name: staking_restaking
description: Staking, liquid staking and restaking bugs — LST exchange-rate manipulation, withdrawal queues, oracle-reported rewards, EigenLayer/Karak-style slashing and operator delegation, MasterChef/Synthetix reward accounting, unbonding and slashing edge cases, validator deposit front-running (Lido-style), and late-staker reward theft — with Foundry fork PoCs
---

# Staking, Liquid Staking and Restaking

Staking contracts hold user principal and promise a share of future rewards; liquid staking tokens (LSTs) and restaking add a share price that depends on off-chain/validator state and on slashing. Real = principal stolen or frozen, rewards stolen from other stakers, share price manipulable for profit, withdrawals impossible, or slashing accounting that destroys honest users' funds. Noise = rounding dust with no amplification, reward timing "unfairness" the docs describe, admin-only parameter errors.

Related: `web3/vault_share_accounting` (ERC4626 inflation, rounding), `web3/oracle_manipulation` (reward/NAV oracles), `web3/governance_attacks` (staked-token voting), `web3/token_integration` (rebasing stETH, fee-on-transfer), `web3/mev_frontrunning_dos`.

## Where it hides

| Area | What to read |
|---|---|
| Reward accounting | `rewardPerTokenStored`, `accRewardPerShare`, `rewardDebt`, `updateReward` modifier, `notifyRewardAmount`, `rewardRate`, `periodFinish`, `pendingReward` |
| Pool management | `add(allocPoint, lpToken)`, `set`, `massUpdatePools`, `emergencyWithdraw`, `migrate`, duplicate LP tokens, reward token == staked token |
| LST share price | `totalPooledEther`, `totalShares`, `getPooledEthByShares`, `exchangeRate`, rebase oracle report, `submit/deposit` mint math |
| Withdrawal queue | `requestWithdrawal`, `claim`, `finalize`, NFT/ID queues, batching, `lockedEther`, epoch/rate snapshots |
| Restaking | `delegateTo`, `queueWithdrawals`, `completeQueuedWithdrawal`, `slash*`, `operatorShares`, `beaconChainETHStrategy`, `podOwnerShares`, checkpoints |
| Validator onboarding | `depositToBeaconChain`, `withdrawalCredentials`, pubkey/signature registries, deposit security/guardians |
| Unbonding | cooldown/`unbondingPeriod`, `claimableAt`, slash during unbonding, rate at request vs at claim |

## Detection

```bash
grep -rnE "rewardPerToken|accRewardPerShare|rewardDebt|notifyRewardAmount|updateReward|massUpdatePools|periodFinish" src/
grep -rnE "totalShares|getPooledEthBy|getSharesBy|exchangeRate|totalPooledEther|requestWithdraw|finalize|claimWithdraw" src/
grep -rnE "slash|queueWithdraw|completeQueued|delegateTo|operatorShares|withdrawalCredentials|depositToBeacon" src/
slither . --detect divide-before-multiply,incorrect-equality,reentrancy-no-eth,uninitialized-state,timestamp
```

Invariants:
- Sum of user claimable rewards <= rewards funded; `sum(rewardDebt-adjusted pending) <= rewardToken.balanceOf(this) - principal`.
- A new staker cannot claim any reward earned before they staked; unstaking and restaking does not reset or inflate pending.
- Share price (assets/shares) is non-decreasing except by slashing, and cannot be moved by an unprivileged donation or single-block manipulation.
- Total claimable withdrawals <= assets held by queue (`lockedEther`); finalising a request uses a share price that cannot be gamed between request and claim.
- Slashing reduces *only* the slashed operator's delegated stake, never un-slashed stakers, and withdrawal queue entries are slashed consistently whether queued before/after the slash.
- Each deposited validator key maps to protocol-controlled `withdrawalCredentials`.

Signal -> meaning:

| Signal | Meaning |
|---|---|
| `rewardPerToken()` with `totalSupply == 0` returns stored value; `notifyRewardAmount` called then | rewards for the empty period are stuck, or taken by the first staker |
| reward `add(lpToken)` without `require(!poolExists[lpToken])` | duplicate pool: reward variables / allocation mismatch (MasterChef) |
| stake token == reward token and `balanceOf(this)` used in share math | rewards counted as stake, or withdrawals draw on rewards |
| `rewardRate = reward / duration` overwrite without adding leftover | undistributed rewards lost on `notifyRewardAmount` |
| `claim` uses current share price, `request` records ETH amount (or the reverse) | free option: request at one price, claim at another |
| LST mint = `amount * totalShares / totalPooledEther` while `totalPooledEther` includes donations | first-depositor/donation inflation (ERC4626-like) |
| TVL sums balances but omits queued/pending withdrawals or counts them twice | share price too low or too high at mint (Renzo H-02 below) |
| rebase oracle reports rewards with no sanity bound (`maxAPR`) | oracle compromise or bug mints/burns share price instantly |
| `completeQueuedWithdrawal` applies slashing factor at completion only | users who queue early escape/take a slash asymmetrically |
| `depositToBeaconChain(pubkey, withdrawalCredentials, ...)` with pubkey not pre-checked | deposit front-run: attacker pre-registers key with own credentials |

False-positive filters: is the "first staker gets rewards" case intentional (docs say rewards notified before any stake accrue to first staker)? Does a minimum stake/dead share exist? Can attacker profit exceed gas and capital cost? Is share manipulation bounded by `minDeposit`/`maxRebase`? A rounding issue of one wei per call is not a bug unless loopable.

## Exploitation shapes

### 1. Reward accounting: late staker and zero-supply
Synthetix-style `updateReward` must run before every balance change. Checks: stake after `notifyRewardAmount` while `totalSupply == 0` captures the whole period; `notifyRewardAmount` overwrites `rewardRate` and loses leftovers; `earned()` for an account created at a `rewardPerTokenStored` that was not updated; `getReward` before `updateReward`; transfer of the staked receipt token without updating both users' rewards.

```solidity
// vulnerable: balance changed before accounting
function stake(uint a) external { balances[msg.sender] += a; total += a; _updateReward(msg.sender); }
// fixed
function stake(uint a) external updateReward(msg.sender) { balances[msg.sender] += a; total += a; }
```
Flash-stake: if rewards accrue per block to current stakers and `stake`/`unstake` has no delay, flash-loan stake right before rewards are distributed (or before the reward is notified) and exit in the same block; check `rewardsDuration` and whether `notifyRewardAmount` is permissionless or called by a keeper at predictable times.

### 2. MasterChef pool bugs
Duplicate LP token in `add` (rewards split wrongly, `lpSupply = balanceOf(this)` counts both pools' deposits); stake token equals reward token (pool share counted from contract balance includes pending rewards); `emergencyWithdraw` leaves `rewardDebt` stale for a later re-entry; `set` called without `massUpdatePools` so past rewards are retroactively re-weighted; `accRewardPerShare` precision loss on small supply (1e12 vs 1e18).

### 3. LST exchange-rate manipulation and withdrawal queues
- Share price = `totalPooledEther / totalShares`. If direct ETH/stETH donation, `selfdestruct` ETH, or an unaccounted balance changes the numerator, first-depositor inflation and rounding theft apply (see `web3/vault_share_accounting`). Compare against the protocol's internal buffer accounting.
- Withdrawal queue: request and claim must use consistent rates; finalising in batches by ID with a rate snapshot per batch; a user cancelling or transferring a request NFT; `claim` that pays the min of requested vs current (fine) vs max (loss).
- Race between oracle report and requests: users who request before a negative report (slashing) should be socialised the loss; check that requests created between report and finalisation are not paid at the pre-loss rate.
- Oracle-reported rewards: quorum of reporters, bound on rate change per report, `reportBlock` replay, report that includes balance of validators exited but not yet credited.
- Depegs/TVL: the mint price of the LST/LRT depends on a TVL calculation across strategies, queued withdrawals, EigenLayer withdrawals and idle balances; omit one bucket and the mint rate is wrong (Renzo).

### 4. Restaking and slashing (EigenLayer/Karak/Symbiotic-style)
- Operator delegation: delegator shares tied to operator; deregistering or unregistering while a slash request is pending lets the operator escape; delegating to an operator and queueing withdrawal in the same epoch changes which slash applies.
- Slashing scaling factors vs queued withdrawals: queued shares must be scaled by the slashing that happened between queue and completion; implementations that apply it only at one end cause asymmetric loss.
- Rounding in share conversion can make a user's converted assets exceed the total restaked amount, underflowing a checkpoint/snapshot and permanently bricking snapshots and withdrawals (Karak H-03).
- Slashing a native vault where slashed balance is not reflected in burnt shares locks ETH (Karak H-01).
- Unvalidated slash handler/store address set by an operator makes `slashAssets()` revert so the operator cannot be slashed (Karak H-02).
- Beacon-chain ETH: checkpoint timing, validator verification before/after checkpoint, withdrawal-credentials proofs, `podOwnerShares` negative balances.
- Withdrawal delay: integrators (LRTs) that count queued withdrawals as zero TVL, or as free-to-withdraw, are mispriced.

### 5. Validator deposit front-running (Lido-class)
The Beacon deposit contract credits the *first* deposit's `withdrawal_credentials` for a pubkey and does not verify the deposit signature on top-ups. A malicious node operator (or any actor who sees the pubkey) front-runs the protocol's 32 ETH deposit with a >= 1 ETH deposit using the same pubkey but attacker-controlled withdrawal credentials; the protocol's 32 ETH then goes to a validator the attacker controls on exit. Fix patterns: deposit-security module with guardians who sign the deposit root and check the pubkey is not pre-deposited, pre-deposits of 1 ETH, or protocol-controlled key registry with proof of possession verified on-chain. Check any protocol that deposits to the beacon deposit contract using operator-supplied pubkeys: is there a guardian/validator for pubkey-uniqueness and credentials before the deposit? After Pectra (EIP-7251/6110) and new 0x01/0x02 deposit types, re-check.

### 6. Unbonding and slashing edge cases
Rate at request vs claim; slashed during unbonding (should be slashed, or request becomes unclaimable); `unbondingPeriod` shortened by admin applies retroactively; `cooldown` reset by a 1 wei stake; stake on behalf of another user resets their cooldown (griefing, medium); claim reverts when contract balance < sum of requests due to slashing and one user's claim blocks others (queue head-of-line DoS).

## Foundry fork PoC template

```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv
interface IStaking { function stake(uint) external; function withdraw(uint) external; function getReward() external;
  function earned(address) external view returns (uint); function notifyRewardAmount(uint) external; }
contract LateStaker is Test {
  IStaking s = IStaking(0x...); IERC20 stk = IERC20(0x...); IERC20 rwd = IERC20(0x...);
  address honest = makeAddr("honest"); address attacker = makeAddr("attacker");
  function test_flashStakeSteal() public {
    deal(address(stk), honest, 100e18); deal(address(stk), attacker, 1_000_000e18);
    vm.prank(honest); s.stake(100e18);
    vm.warp(block.timestamp + 6 days);                       // honest earns for 6 of 7 days
    uint honestBefore = s.earned(honest);
    vm.startPrank(attacker); s.stake(1_000_000e18);          // late entry
    vm.warp(block.timestamp + 1);                            // minimum time (or same block if no delay)
    s.getReward(); s.withdraw(1_000_000e18); vm.stopPrank();
    assertGt(rwd.balanceOf(attacker), 0);                    // expected: ~0 if accounting correct
    assertLt(s.earned(honest), honestBefore + 100e18);       // honest diluted
  }
}
```
For LST/queue issues: `vm.store` is not needed; use `deal` for the underlying, fork the real LST and call `submit`, then simulate an oracle report by pranking the oracle address on the fork only. For restaking: `vm.prank(operator)`, `vm.prank(delegator)`, call `queueWithdrawals`, `vm.roll` past the delay, trigger slash from the slasher address, then `completeQueuedWithdrawal`; assert shares/asset balances.

## Variants and edge cases

- **stETH/wstETH**: stETH transfers can move 1-2 wei less than requested (shares rounding); rebasing balance inside contracts that cache `balanceOf`. Use wstETH or shares accounting.
- **Beacon-chain proofs**: EIP-4788 root retention (about 27 hours) bounds proof timing; Pectra changes the deposit/withdrawal request flows (consolidation, execution-layer triggered exits).
- **L2 LSTs**: price from L1 via cross-chain oracle with delay; bridged LST prices stale during depeg.
- **OpenZeppelin**: ERC4626 virtual shares (4.9+ / 5.x) mitigate first-depositor inflation for vault-style staking; `ERC20Votes` staked-token voting adds `governance_attacks` surface.
- **Solidity**: pre-0.8 unchecked reward math; `1e12` precision constants for `accRewardPerShare` with 18-decimal rewards and tiny `lpSupply`.

## Tooling in Baz's sandbox

```bash
forge test --fork-url $RPC --fork-block-number N -vvv --match-test test_flashStakeSteal
forge test --match-contract Invariant -vvv                    # handler-based invariants: rewards paid <= funded
slither . --exclude-dependencies --detect divide-before-multiply,incorrect-equality,uninitialized-state
echidna . --contract StakingProps --config echidna.yaml       # property: sum(earned) <= funded
medusa fuzz
halmos --contract StakingSpec --function check_noRewardForLateStaker
cast call $LST "getPooledEthByShares(uint256)(uint256)" 1000000000000000000 --rpc-url $RPC   # read-only recon
cast call $LST "totalSupply()(uint256)" --rpc-url $RPC
```
Never send a transaction to a live chain, and never deposit to the real beacon deposit contract; the deposit front-run is shown only by simulating the call order on a local fork.

## Proof standard and triage reality

Show a fork PoC with exact token balances before/after: the attacker's gain equals honest stakers' loss, or the LST share price moved, or a queued withdrawal is permanently stuck, plus the capital and time needed (blocks to wait, cooldown). Severity: theft of principal/yield, insolvency, permanently frozen funds = High/Critical; temporary lock or self-loss = Medium/Low; dust rounding = informational. Common invalid reasons: design choice documented (rewards for empty period go to the first staker; one reviewer invalidated "rewards locked when totalSupply is zero" in a Codehawks contest), admin/guardian/operator trust ("operator can be malicious" is in scope only for restaking where operators are untrusted by design), rewards manipulation needing the reward funder to misbehave, griefing at attacker's own cost with no victim loss. Immunefi staking programs usually exclude validator/consensus-layer issues and require a concrete fork PoC.

## Tells from real findings

- **Lido / Rocket Pool deposit front-running** — a malicious node operator front-runs the protocol's deposit with a >= 1 ETH deposit for the same pubkey and attacker-controlled withdrawal credentials; fixed with the Deposit Security Module (Immunefi: Lido and Rocket Pool front-running bugfix review, Oct 2021, reported by StakeWise founder; Lido post-mortem https://blog.lido.fi/vulnerability-response-update/, Immunefi https://immunefi.com/blog/bug-fix-reviews/rocketpool-and-lido-frontrunning-bugfix-review/).
- **Renzo, TVL omits queued withdrawals** — `getTokenBalanceFromStrategy` checks the queued amount for `address(this)` instead of `address(token)`, so collateral in the EigenLayer withdrawal process is not counted, deflating TVL and over-minting ezETH (Code4rena 2024-04 Renzo H-02, https://code4rena.com/reports/2024-04-renzo; a related H-08 in the mitigation review).
- **Karak restaking slashing** — H-01 native-vault slash does not burn shares so ETH locks; H-02 unvalidated `slashStore` makes slashing revert; H-03 rounding error causes underflow that blocks snapshots/withdrawals; H-04 operator unregisters during a slash veto window (Code4rena 2024-07 Karak H-01..H-04, https://code4rena.com/reports/2024-07-karak).
- **EigenLayer slashing-order edge case** — beacon-chain slashing factor ignores the deposit scaling factor, so verifying a second validator before vs after a checkpoint yields 30 ETH vs 36 ETH withdrawable; EigenLayer acknowledged it as intended (Sigma Prime research, https://sigmaprime.io/blog/eigenlayer-slashing-edge-case/; no bounty stated).
- **First staker steals rewards** — WenWin `Staking.sol` rewards can be taken by the first staker when accounting at zero supply is wrong (Code4rena 2023-03 WenWin #338 / #370).
- **Reward lost when `totalSupply == 0`** — `notifyRewardAmount` accepted while no one is staked and ~18.6 tokens were locked forever (Immunefi Audit Competition: ZeroLend #29047, https://reports.immunefi.com/zerolend/29047-sc-insight-reward-is-lost-when-totalsupply).
- **MasterChef duplicate pools** — `add()` does not check the LP token is already a pool, disrupting reward variables; rated Medium in a MasterChef audit and repeated in Aura's ConvexMasterChef (Code4rena 2022-05 Aura #149/#151; Sushi MasterChef audit coverage, Cointelegraph).
- **Puffer slashing during EigenLayer withdrawal** — Immunefi competition report titled "Slash during a withdrawal from EigenLayer will …" (Immunefi: Puffer Finance #28788, severity and detail (unverified); only the title was read).
- **Rio Network withdrawal requests vs `settleEpochFromEigenLayer`** — H-1 on creating withdrawal requests in conjunction with epoch settlement (Sherlock 2024-02 Rio Network H-1; only the title was read, details (unverified)).
