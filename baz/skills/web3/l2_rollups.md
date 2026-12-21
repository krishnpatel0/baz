---
name: l2_rollups
description: L2 and rollup-specific smart-contract bugs — block.number/timestamp semantics, opcode and compiler support (PUSH0), address aliasing for L1->L2 calls, sequencer downtime and forced inclusion, gas pricing, Arbitrum retryable tickets, OP Stack messenger/withdrawal proofs and challenge window, zkSync/EraVM differences (CREATE2, msg.value, system contracts), cross-domain messenger misuse
---

# L2 and Rollup Behaviour Differences

Code audited as "Ethereum mainnet" is deployed to Arbitrum, Optimism/Base, zkSync Era, Scroll, Linea,
Polygon zkEVM, Blast, Mantle and others. Each differs in block semantics, opcodes, gas, and how L1 and L2
talk to each other. Most reports in this class are Medium; they become High when funds are lost
or frozen (wrong oracle price during sequencer outage, hijacked cross-domain call, unclaimable withdrawal).
Only report a difference if the code is meant to be deployed on that chain (check README/deployments).

## Where it hides

| Area | Look for |
|---|---|
| Time/blocks | `block.number`, `block.timestamp`, `blockhash`, delays, cooldowns, TWAP windows, vesting, auctions, "same block" checks |
| Oracles | Chainlink feeds without sequencer uptime check; heartbeat/grace period; L1-only feeds |
| L1->L2 inbox | `createRetryableTicket`, `depositTransaction`, `sendMessage`, aliased `msg.sender`, refund/`excessFeeRefundAddress` |
| L2->L1 | withdrawal initiation, `proveWithdrawalTransaction`, `finalizeWithdrawalTransaction`, `outbox.executeTransaction`, challenge window |
| Messengers | `L1CrossDomainMessenger`/`L2CrossDomainMessenger`, `xDomainMessageSender()`, `relayMessage`, `replayMessage`, `ArbSys`, `AddressAliasHelper` |
| Deployment | Solidity version/`evmVersion`, CREATE/CREATE2 derivation, `selfdestruct`, precompiles, library linking |
| Gas | `gasleft()`/hardcoded gas stipends, L1 data fee, `tx.gasprice`, gas-limit parameters on cross-chain calls, `block.gaslimit` |
| Tokens | bridged vs native (USDC.e), rebasing (Blast yield/gas modes), `transfer` 2300 gas to AA wallets |

## Detection

### Block and time semantics
- **Arbitrum**: `block.number` returns the *synced L1 block number* (approximate, lags, constant across many L2 blocks);
  use `ArbSys(0x64).arbBlockNumber()` for the L2 number. `block.timestamp` is the sequencer's timestamp, not tied to the L1 block.
- **Optimism/OP Stack**: L2 blocks every 2s; many txs per second but `block.number` advances with L2 blocks; `block.timestamp`
  monotonic but sequencer-chosen within bounds.
- **zkSync**: `block.number` is L2 batch/miniblock based; timestamp from the operator; `blockhash` is different (not an L1 hash).
- Delay/cooldown logic using `block.number` counts (e.g. "must wait 5 blocks") assumes ~12s blocks → on L2 these windows are seconds or collapse to zero.
  Prefer `block.timestamp`; check any constant like `BLOCKS_PER_DAY`, APR per block, `blocksPerYear`.
- `blockhash`-based randomness: sequencer/proposer influence + L2 differences.

### Opcode and compiler support
- `PUSH0` (Solidity ≥0.8.20 default `shanghai`) was missing on several L2s at times; deployment either reverts or the contract is bricked. Check
  `foundry.toml evm_version`, pragma, and whether the target chain supports Shanghai/Cancun *now* (many reports on this are marked low/invalid
  once chains upgraded — verify the chain's current state before reporting).
- `TSTORE/MCOPY/BLOBHASH` (Cancun) support; `SELFDESTRUCT` semantics (EIP-6780); `PREVRANDAO` returns a constant/not-random on some L2s (e.g. block.prevrandao on Arbitrum is 1); `COINBASE`, `BASEFEE`, `ORIGIN` differ.
- zkSync Era: no `selfdestruct`/limited `delegatecall` patterns, `extcodecopy` unsupported, library linking required at compile (`zksolc`), different gas metering — see below.
- Hard-coded precompile addresses and system contract addresses are chain-specific.

### Sequencer downtime and censorship
- Chainlink feeds on L2 can return stale-but-"fresh-looking" prices when the sequencer is down; on restart, prices lag. Require
  the L2 sequencer uptime feed (`latestRoundData` → `answer == 0` up, `startedAt` + `GRACE_PERIOD_TIME` elapsed), **and** revert on `answer != 0`, **and** handle a zero `startedAt`.
- Users cannot interact during downtime but liquidators can be delayed too (loans become unliquidatable then instantly bad-debt on restart); borrowers repay window closed → unfair liquidations right after restart. Real protocols add a grace period for repay/liquidation.
- Forced inclusion: users can post via L1 (delayed inbox / `depositTransaction`); contracts that assume a single sequencer ordering (auctions, commit-reveal) are bypassed by delayed-inbox ordering.
- Sequencer ordering is FCFS (Arbitrum) / priority fee (Base/OP): MEV and frontrun assumptions differ (`web3/mev_frontrunning_dos`).

### Gas
- Hard-coded gas for cross-chain calls (L1->L2 `gasLimit`, `maxSubmissionCost`, messenger `minGasLimit`) underestimates real cost → relayed message fails and is stuck or needs manual replay.
- L1 data fee: `tx.gasprice` and `gasleft()` do not reflect L1 posting cost; fee refund/reimbursement logic (keepers, relayers, gas-credit systems) charging only L2 gas undercharges.
- Arbitrum `gasleft()`/`GASLIMIT` vs EVM, `block.gaslimit` huge; loops bounded by gas assumptions differ.
- `transfer`/`send` 2300 gas: breaks on zkSync/AA wallets and anywhere recipient does work.

## Cross-domain messaging

### Address aliasing (L1 -> L2)
When an L1 *contract* sends a message to Arbitrum (retryable) or OP (`depositTransaction`), the L2 `msg.sender`/`tx.origin` is
`l1Address + 0x1111000000000000000000000000000000001111` (mod 2^160). EOAs are not aliased (OP: only contracts; Arbitrum: EOAs not
aliased for direct deposits but aliased when sent through the delayed inbox as contract calls — read the docs for the specific inbox path).
- L2 contracts that whitelist an L1 contract address directly (`require(msg.sender == L1_GOVERNOR)`) reject legit calls; or the reverse:
  they accept calls where `msg.sender` equals a different L1 account's alias.
- Use `AddressAliasHelper.undoL1ToL2Alias(msg.sender)` / the messenger's `xDomainMessageSender()`.
- Refund addresses (`excessFeeRefundAddress`, `callValueRefundAddress`) default to the aliased sender when a contract does not set them → funds credited to an address nobody controls (L2 alias of a contract that cannot act). Always pass an L2 address you control.
- EIP-7702 delegated EOAs (code-bearing accounts) interact with aliasing assumptions ("EOA vs contract") — recent audits flag this.

### Arbitrum retryable tickets
- A ticket is: auto-redeem attempt on L2; if it fails it sits in a buffer for 7 days and **anyone** can `redeem` it; if it expires unredeemed, funds not yet delivered are lost unless `keepalive` or recreated.
- **Out-of-order execution**: several tickets created in one L1 tx are not guaranteed to execute in order or all succeed; both tickets failing lets anyone redeem B before A. Contracts relying on "claim_rewards then unstake" ordering can be griefed. Trail of Bits shipped Slither detector `out-of-order-retryable`.
- `maxSubmissionCost` too low → ticket creation fails/refunds; `gasLimit` too low → auto-redeem fails → permissionless manual redeem uses attacker-chosen gas price? (gas limit is fixed, price paid by caller).
- L2 target with `msg.value`/`callValueRefundAddress` semantics: failed ticket refunds `l2CallValue` to `callValueRefundAddress` after expiry/cancel; if unset equals aliased sender.
- Check the L2 side for `onlyFromL1` using `msg.sender == AddressAliasHelper.applyL1ToL2Alias(l1Counterpart)` and its immutability.

### OP Stack
- Cross-domain messenger: `xDomainMessageSender()` is only valid *during* a relayed call (reverts/`DEFAULT_L2_SENDER` otherwise). Receivers must check `msg.sender == messenger && messenger.xDomainMessageSender() == expectedRemote`.
- Failed relays are stored and replayable by anyone via `relayMessage` replay (`failedMessages`); receivers not idempotent under replay or gas-underprovisioned (`minGasLimit`) can be griefed or executed twice-with-partial-state. Gas griefing: caller forcing insufficient gas — fixed in the messenger through `RELAY_*` gas reservations; still check custom wrappers.
- Withdrawals (Bedrock/fault proofs): `proveWithdrawalTransaction` → wait challenge window (≈7 days; pre-Bedrock legacy withdrawals had their own timing) → `finalizeWithdrawalTransaction`. Integrators that credit L1 balance at *prove* time or before finalisation, treat a proven-but-not-finalised withdrawal as final, or ignore that the dispute game can be invalidated/blacklisted, can be double-credited or paid early.
- Custom bridges: `finalizeBridgeETH/ERC20` must check `msg.sender == messenger` and remote `xDomainMessageSender`; `OptimismMintableERC20` mapping (`remoteToken`) assumptions; deposit amount credited vs actually transferred.
- `depositTransaction` from contracts is aliased; EOAs are not.

### zkSync Era (EraVM)
- **CREATE/CREATE2 address derivation differs** (bytecode hash based, system `ContractDeployer`, prefix constants). Counterfactual addresses computed with the Ethereum formula (`keccak(0xff, deployer, salt, keccak(initcode))`) don't match → factories, CREATE2-based predictions, clones and AA account prediction break. Use `L2ContractHelper.computeCreate2Address`/zkSync-aware libraries. Minimal proxies/Solady `LibClone` need chain-aware variants.
- **msg.value is simulated** through the `MsgValueSimulator` system contract; sending value to a contract is a call to the simulator. Low-level `call{value:}` works but gas accounting and `extcodesize` checks in the simulator path differ; a Code4rena zkSync contest found a High where a call to MsgValueSimulator with non-zero value could call back to the sender itself with `msg.data`.
- No `selfdestruct`; `delegatecall` into non-system code restrictions; `transfer`/`send` 2300 gas fails; compiler `zksolc` needs `isSystem` flag for some system calls; precompile addresses differ; native account abstraction (all accounts may be contracts → `tx.origin`/`extcodesize` EOA checks fail, `ecrecover` on `msg.sender` is not a valid signature check).
- ERC-4337 EntryPoint is not canonical on zkSync; native AA paymasters have their own flow (`web3/account_abstraction_wallets`).
- `block.number`/`block.timestamp`/`gasleft()` values differ; L1->L2 messages use `requestL2Transaction` with `l2GasLimit`/`l2GasPerPubdataByteLimit` and a `refundRecipient`.

### Other chains (quick map)
| Chain | Gotchas |
|---|---|
| Arbitrum | `block.number` = L1 sync, `ArbSys`, retryables, aliasing, `prevrandao` constant, 7-day withdrawal |
| OP Mainnet/Base | messenger, aliasing, 7-day finalisation, L1 data fee precompile `GasPriceOracle`, sequencer feed |
| Blast | native yield/gas modes: rebasing ETH/USDB, contracts must configure claimable yield/gas (`blast.configure…`) — funds locked if not set |
| Polygon zkEVM / Scroll / Linea | opcode/precompile gaps (`ecrecover` ok, `PUSH0`, `modexp` limits), different gas for `SSTORE/KECCAK`, bridge message semantics |
| Mantle | native gas token is MNT (`msg.value`/`address.balance` is MNT, not ETH) |
| Any "ETH-like" L2 with custom gas token | `msg.value` units/decimals differ |

## Exploitation shapes

```solidity
// vulnerable: L2 receiver trusts the un-aliased L1 address
function onlyL1Gov() internal view { require(msg.sender == L1_GOVERNANCE, "not gov"); }
// correct (Arbitrum): require(msg.sender == AddressAliasHelper.applyL1ToL2Alias(L1_GOVERNANCE));
// correct (OP): require(msg.sender == address(messenger) && messenger.xDomainMessageSender() == L1_GOVERNANCE);

// vulnerable: delay measured in blocks
require(block.number >= lastAction[msg.sender] + 5, "delay");  // Arbitrum: L1-synced, ~constant for many L2 blocks / OP: each tx can be its own block
// fix: block.timestamp + a duration

// vulnerable oracle
(, int256 price,, uint256 updatedAt,) = feed.latestRoundData();
require(block.timestamp - updatedAt < HEARTBEAT);               // no sequencer uptime check, no grace period
```

Chains of impact: stale/low oracle price after outage → mass liquidation or free borrow at restart (High if concrete loss);
wrong aliasing → governance/admin calls unreachable (frozen) or reachable by unintended L1 caller; retryable out-of-order → lost
rewards/stuck state; withdrawal credited before finalisation → double spend of bridged liquidity; zkSync CREATE2 mismatch → funds sent to a counterfactual
address nobody can deploy.

## Foundry PoC templates

```bash
# fork L2 state; set the matching hardfork where possible
forge test --fork-url $ARB_RPC --fork-block-number N --match-test test_delay -vvv
```
```solidity
function test_blockNumberDelay() public {
    // On an Arbitrum fork block.number is the L1-synced number
    vm.createSelectFork(vm.envString("ARB_RPC"), N);
    uint256 b = block.number;
    vm.roll(b); vm.warp(block.timestamp + 2);           // many L2 blocks, same synced block.number
    target.open(); target.close();                      // passes the "5 block" delay in the same effective number
}
function test_sequencerOutage() public {
    // mock the uptime feed: answer==1 (down), then answer==0 with startedAt just now
    vm.mockCall(feed, abi.encodeWithSelector(AggregatorV3Interface.latestRoundData.selector),
        abi.encode(uint80(1), int256(1), uint256(0), uint256(block.timestamp), uint80(1)));
    vm.expectRevert(); oracle.getPrice();               // proves the protocol reverts; if it returns, report
}
function test_aliasing() public {
    address l1 = address(0x1234);
    address aliased = address(uint160(l1) + uint160(0x1111000000000000000000000000000000001111));
    vm.prank(aliased); l2Contract.onlyFromL1();         // must succeed; plain l1 must fail
}
```
OP messenger: `vm.prank(address(L2_MESSENGER)); vm.mockCall(address(L2_MESSENGER), abi.encodeWithSignature("xDomainMessageSender()"), abi.encode(L1_ADDR));`.
zkSync: use `foundry-zksync` (`forge test --zksync`) if available; otherwise compute addresses with the zkSync formula and compare to the Ethereum one in a plain unit test.

## Variants and edge cases
- Chain upgrades change behaviours (PUSH0, Cancun, Nitro `block.number` changes, EIP-7702 support timing); state the chain, block and date.
- Same contract on many L2s: a bug that needs chain X must name a deployment on chain X.
- Rollup bridges allow an operator/sequencer to delay but not steal — "sequencer is centralised" is invalid unless the protocol's own liveness assumptions are violated by it.
- ERC-20 bridged variants: `USDC.e` blacklist/permit differences; `USDT` approve-to-zero; native-vs-bridged address mismatch in allowlists.
- L2 `msg.value`/`ETH` is not guaranteed to be the gas token (Mantle MNT, Polygon POL history).

## Tooling in Baz's sandbox
```bash
slither . --detect timestamp,block-timestamp,incorrect-equality,weak-prng,reentrancy-eth
slither . --detect out-of-order-retryable      # Arbitrum Inbox createRetryableTicket ordering (Slither >= 0.10.1)
grep -rnE "block\.number|blocksPerYear|BLOCKS_PER|createRetryableTicket|depositTransaction|xDomainMessageSender|AddressAliasHelper|ArbSys|sequencerUptime|latestRoundData|extcodesize|selfdestruct|\.transfer\(|PUSH0|evm_version|pragma solidity" src/ foundry.toml
forge test --fork-url $RPC --fork-block-number N -vvv
cast call 0x0000000000000000000000000000000000000064 "arbBlockNumber()(uint256)" --rpc-url $ARB_RPC   # read-only
cast block latest --rpc-url $RPC ; cast chain-id --rpc-url $RPC
solc-select install 0.8.19 && solc-select use 0.8.19     # compare codegen for pre-Shanghai chains
```
Verify `foundry-zksync`/`zksolc` is present via `containers/verify-tools.sh`; if not, list it as missing and reason from docs. Never send transactions or bridge funds.

## Proof standard and triage reality
- Show a fork test on the target chain (or a mocked-feed unit test) proving a concrete loss/freeze. "Block.number differs on Arbitrum" alone is a Low/Medium unless a security delay/oracle depends on it.
- Medium typical: sequencer-uptime check missing (valid on Sherlock/Codehawks only when the protocol deploys to L2 and uses Chainlink), PUSH0 deployment failure (often rejected if the chain now supports it or if only deployment fails with no funds at risk), block-count delay on L2.
- High: aliasing/messenger misuse that lets an unauthorised party call privileged L2 code or locks funds; withdrawal double-credit; unbacked credit via bridge misuse.
- Invalid: assumes sequencer malice beyond documented liveness; admin-set wrong chain addresses; chain not in scope; issue exists only on testnets.

## Tells from real findings
- Tigris: `_checkDelay` counted blocks with `block.number`; on Arbitrum the value is L1-synced and on Optimism each tx can be its own block, so the open→close delay could be bypassed; judge rated Medium because it depends on config and external behaviour (Code4rena 2022-12 Tigris #419).
- Arbitrum retryables executed out of order: with two tickets both failing, anyone can redeem B before A; or A fails and B lands alone; example staking `claim_rewards`/`unstake` loses rewards; mitigation is order-independent design; Slither detector `out-of-order-retryable` (Trail of Bits blog, 2024-03-01; illustrative, no named protocol).
- Sequencer uptime check missing around `getGasPrice()` on Arbitrum (Sherlock 2023-06 GFX #65, Medium, with duplicates); same bug class marked valid in Codehawks Foundry DeFi Stablecoin and The Standard but invalid in other Codehawks contests, and a Zaros report notes the uptime check existed but did not revert on an invalid round, defeating the grace period.
- PUSH0 deployment failure on Arbitrum validated Medium in Codehawks 2023-12 Voting Booth (#28, #188) but only Low in Boss Bridge and Horse Store and invalid in Sablier/Ditto/Morpheus — severity depends on actual chain support at contest time. A Sherlock JOJO Exchange issue on Arbitrum PUSH0 was escalated (outcome not confirmed here) (Sherlock 2023-12 JOJO #32).
- zkSync CREATE2: `create2` address derivation differs on zkEVM, so account creation broke; validated Medium (Codehawks 2024-07 Biconomy #96).
- zkSync MsgValueSimulator: a call to the simulator with non-zero `msg.value` could call back to the sender with `msg.data`, High (Code4rena 2023-03 zkSync Era system contracts; exact finding ID not confirmed).
- Optimism Bedrock: malicious user could finalise someone else's withdrawal with less than the specified gas limit, loss of funds, High (Sherlock 2023-01 Optimism H-1; title confirmed, details not read); the 7-day window moved from messenger to `OptimismPortal`, raising a legacy-withdrawal timing question (Sherlock 2023-01 Optimism).
- Later fault-proof era: `proveWithdrawalTransaction` rejected valid dispute games when `respectedGameType` changed (Spearbit Upgrade 13, 2025-02; detail from search snippet only).
- Address aliasing of unexpected EOAs flagged in Arbitrum L1-L3 teleporter review (Trail of Bits 2024-04, tied to EIP-7702; detail from search snippet only).
