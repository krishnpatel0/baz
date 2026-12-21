---
name: governance_attacks
description: On-chain and hybrid governance attacks — flash-loan voting and snapshot timing, delegation double-counting, proposal execution and timelock bypass, quorum/threshold manipulation, malicious proposal payloads (hidden delegatecall, CREATE2/selfdestruct swap), emergency and guardian roles, Governor Bravo / OpenZeppelin Governor quirks, and Snapshot-vs-executor mismatch — with Foundry fork PoCs
---

# Governance Attacks

Governance controls upgrades, treasuries, oracles and parameters, so a governance bug is usually a full-protocol bug. Real = an attacker without privileged keys can pass or execute a proposal, drain a treasury, or brick voting. Noise = "whales can vote", "a quorum is low" with no way to reach it, admin/multisig trust, social-attack scenarios the program excludes.

Related: `web3/upgradeable_proxies` (what a passed proposal can upgrade), `web3/access_control_initialization` (re-initialisable governance, e.g. storage collisions), `web3/defi_exploits` (flash-loan capital), `web3/signature_replay` (off-chain votes by signature), `web3/web3_offchain` (Snapshot/relayer infra).

## Where it hides

| Component | What to read |
|---|---|
| Vote weight | `getVotes`, `getPastVotes`, `balanceOf` used directly, `checkpoints`, `numCheckpoints`, `delegate`, `delegateBySig` |
| Proposal lifecycle | `propose`, `queue`, `execute`, `cancel`, `state`, `proposalSnapshot`, `votingDelay`, `votingPeriod`, `proposalThreshold`, `quorum` |
| Timelock | `TimelockController`/`Timelock.sol`: `schedule`, `execute`, `minDelay`, `PROPOSER/EXECUTOR/CANCELLER` roles, `GRACE_PERIOD` |
| Emergency paths | `emergencyCommit`, `guardian`, `veto`, `cancel`, `pause`, fast-track executors with lower thresholds |
| Payloads | proposal `targets/values/calldatas`, spell/executor contracts, `delegatecall` executors, CREATE2-deployed payloads |
| Hybrid | Snapshot space votes + multisig/Zodiac Reality/oSnap executor; bridge/messenger governance (cross-chain `receiveMessage` executes proposals) |
| Token | ERC20Votes, vote-escrow (veToken), staking-derived power, LP-token power, rebasing tokens, non-transferable votes |

## Detection

```bash
grep -rnE "function (propose|queue|execute|cancel|castVote|castVoteBySig|delegate|delegateBySig|getPastVotes|getVotes|quorum)\b" src/
grep -rnE "balanceOf\(.*\).*(vote|power|weight)|votingPower|emergency|guardian|veto|delegatecall" src/
grep -rnE "block\.(number|timestamp)" src/ | grep -iE "snapshot|checkpoint|vote|propos"
slither . --detect controlled-delegatecall,suicidal,arbitrary-send-eth,unprotected-upgrade
```

Invariants:
- Vote weight for a proposal is read at a block strictly before voting could begin (`proposalSnapshot`) from a checkpoint, never from live `balanceOf`/staked amount.
- Total weight cast <= total supply at the snapshot; moving tokens or re-delegating after the snapshot does not change past weight and cannot be counted twice.
- A queued/passed proposal's executed payload equals the code/calldata voters saw (hash of targets/values/calldatas, and code hash of any payload contract, is bound).
- `execute` only after `eta` and before grace expiry; no path executes without a queue; `cancel` cannot be abused to cancel every proposal.
- Any role that can bypass the delay (guardian, emergency, `DEFAULT_ADMIN_ROLE` of the timelock) is a multisig/timelock itself, and the timelock does not hold its own admin role.

Signal -> meaning:

| Signal | Meaning |
|---|---|
| `votes = token.balanceOf(voter)` at `castVote` time | flash-loan voting; one-tx propose+vote+execute |
| votes read from `block.number` checkpoint of the *current* block or `getPastVotes(block.number)` | same-block manipulation (should be `snapshot < block.number`) |
| `propose` snapshot at creation, voting period 0 delay | borrow, delegate, propose and vote in the same block |
| `delegate()` moves voting power but a staking/LP wrapper also counts the same tokens | double counting (token power + staked power + LP power) |
| `emergencyCommit` / fast path with supermajority of *current* stake and short delay | flash-loan supermajority bypasses the timelock |
| `executor.delegatecall(payload)` where payload address is user-supplied or CREATE2-derived | payload swap / arbitrary storage write after approval |
| proposal description is the only thing voters check | metamorphic/CREATE2 swap: code differs from what was approved |
| timelock `execute` open to anyone but proposal hash not bound to `eta` | replay/early execution |
| quorum computed from `totalSupply()` live, or from a value an attacker can lower (burn, unlock) | defeated proposals can pass; quorum fraction update affects past proposals |
| guardian can `cancel` any queued proposal with no limit | governance censorship (DoS); real only if guardian role is not documented as such |

False-positive filters: does the token require a delegation and a voting-delay of >= 1 block (OZ default snapshot uses `votingDelay`), making flash-loan votes impossible? Is the exploit only possible if the DAO's own multisig is malicious? Is the token itself flash-loanable (not in AMM/lending markets) at all? Cost vs payout: voting power purchases that need > the treasury are not an attack.

## Exploitation shapes

### 1. Flash-loan voting and snapshot timing
If vote weight is current balance (or a checkpoint of the current block), borrow tokens, vote, and repay inside one transaction. Also check if a delayed vote start still allows a "borrow for the snapshot block" attack when the snapshot is `block.number` of `propose` (attacker proposes in a block where they hold borrowed tokens and keep them, because the borrow is in the same block as `propose`). Fixes: `getPastVotes(snapshotBlock)` with snapshot at `propose block + votingDelay`, require delegate-before-snapshot, optional holding period.

```solidity
// vulnerable: live balance as weight
function castVote(uint id, bool support) external {
    uint w = token.balanceOf(msg.sender);     // flash-loanable
    proposals[id].forVotes += w;
}
// fixed: snapshot checkpoint
uint w = token.getPastVotes(msg.sender, proposals[id].snapshot);
```

### 2. Fast path / emergency commit with flash-loaned supermajority
An "emergency" function that bypasses the delay but requires a supermajority of *current* voting stake lets an attacker flash-borrow, deposit to gain stake, vote, and commit in one block. Real example below (Beanstalk). Check every alternative execution path, not just the headline `execute`.

### 3. Delegation double-counting and vote movement
- `delegate` updates the delegatee's checkpoint but not the delegator's previous one (or updates twice) so weight appears twice.
- Staked/LP/wrapper tokens counted in addition to the underlying: stake, vote, unstake, transfer, vote again from a second address, if weight is read live or snapshot is per-account not per-token.
- Transfer after voting: if the contract tracks `votes` per proposal at vote time but allows token movement before snapshot closes, the same tokens vote from several addresses (`castVote` reading current power instead of snapshot power).
- `delegateBySig` replay or missing nonce/chainId (see `web3/signature_replay`).
- Non-checkpointed tokens: rebasing tokens or tokens that mint on claim distort `totalSupply` and quorum.

### 4. Quorum and threshold manipulation
Quorum computed from live `totalSupply` (burn tokens to shrink it), threshold computed from a changeable parameter, or `GovernorVotesQuorumFraction` updates retroactively changing the outcome of past proposals (OpenZeppelin advisory CVE-2022-31198). Proposal threshold check against live balance allows a flash loan to create proposals; spam proposals to block a short voting window or exceed `proposalMaxOperations`.

### 5. Malicious proposal payloads
- **Hidden delegatecall/selfdestruct**: the proposal calls an executor contract that looks like a prior approved one but contains `selfdestruct`, then a CREATE2 redeploy to the same address with different code after approval. Check the executor contract's code for `selfdestruct`/`delegatecall` and whether address is deterministically deployable (EIP-6780 limits selfdestruct on Cancun+ chains to same-tx destruction; many L2s/forks and pre-Dencun deployments still allow it).
- **Calldata not matching description**: Bravo-style `signatures` + `calldatas` encoding bugs, descriptions that hash to a different action.
- **Init-hijack of governance**: governance/staking proxies that can be re-initialised take over vote weights directly.
- **Proposal spam / front-running**: proposal IDs derived from hash of contents without proposer bound let an attacker front-run `propose` with identical content, blocking the original (OpenZeppelin advisory GHSA-5h3x-9wvq-w4m2 / CVE-2023-34234).

### 6. Timelock, guardian and role bypass
- Timelock `PROPOSER/EXECUTOR/CANCELLER` granted to EOAs; timelock holds its own `TIMELOCK_ADMIN_ROLE`; `minDelay` changeable by a single role without going through the timelock itself.
- `execute` callable before `eta` due to off-by-one (`<` vs `<=`), or grace period never enforced, so stale proposals execute at a later, hostile moment.
- Guardian/veto roles that can both cancel and propose.
- Cross-chain governance: `receiveMessage`/relayer validates sender chain id but not sender contract, or a Snapshot-passed vote is executed by a multisig that can deviate from the result (oSnap/Reality modules constrain this; plain multisig does not).

### 7. Off-chain Snapshot + on-chain executor mismatch
Snapshot is signalling only. If the executor is a multisig or a module that does not verify the Snapshot result and proposal hash, the "decentralised vote" is advisory. Check: strategy contracts used for weight (`erc20-balance-of`, custom strategies can be manipulated or can be changed by the space admin), and vote start/snapshot block set to a past block with flash-loaned or since-sold balances.

## Foundry fork PoC template

```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv
interface IGov { function propose(address[] memory,uint256[] memory,bytes[] memory,string memory) external returns (uint);
  function castVote(uint,uint8) external; function queue(uint) external; function execute(uint) external; function state(uint) external view returns (uint8); }
contract FlashVote is Test {
  IGov gov = IGov(0x...); IERC20 gtoken = IERC20(0x...);
  function test_flashVote() public {
    uint amt = 5_000_000e18;
    deal(address(gtoken), address(this), amt);                // stands in for flash loan; replace with real
    gtoken.transfer(attacker, amt);                           // or Balancer flashLoan -> receiveFlashLoan
    vm.startPrank(attacker);
    (address[] memory t, uint[] memory v, bytes[] memory c) = _payload();   // e.g. treasury.transfer(attacker, X)
    uint id = gov.propose(t, v, c, "x");
    vm.roll(block.number + VOTING_DELAY + 1);                 // only if delay is 0 this shows same-block power
    gov.castVote(id, 1);
    vm.roll(block.number + VOTING_PERIOD + 1);
    vm.warp(block.timestamp + TIMELOCK_DELAY + 1);
    gov.queue(id); gov.execute(id);
    vm.stopPrank();
    assertEq(treasuryToken.balanceOf(attacker), X);
  }
}
```
If the contract uses live balance, `deal` + one tx (no `vm.roll`) proves flash-loan voting. For CREATE2 swap PoC, use `vm.etch`/`create2` on the fork and `vm.expectRevert` on EIP-6780 chains to show whether it works there.

## Variants and edge cases

- **OpenZeppelin Governor**: `GovernorCompatibilityBravo` ABI-encoding bug with explicit signatures (GHSA-m6w8-fq7v-ph4m, fixed in 4.4.2); proposal front-running in 4.9.0 (GHSA-5h3x-9wvq-w4m2, fixed 4.9.1, opt-in protection by `proposer` suffix in description); `GovernorVotesQuorumFraction` quorum update retroactively affects past proposals (GHSA-xrc4-737v-9q75). Check the pinned version and mode (`clock()` as block number vs timestamp, matters on L2).
- **Governor Bravo/Compound**: `proposalMaxOperations`, `votingDelay >= 1`, `guardian` cancel, `Timelock.GRACE_PERIOD`; forks that remove the `getPriorVotes` check or the proposer-threshold check at cancel time.
- **veTokens/escrow**: voting power decays; rounding at unlock time; lock-extend/vote-weight inflation on the same block; `checkpoint()` called lazily.
- **L2**: block time differs, `block.number` on Arbitrum is not L2 block; voting period in blocks gives wrong wall-clock duration. Cross-chain vote aggregation can double-count a token bridged to two chains within the snapshot.
- **EIP-6780** (Cancun): `selfdestruct` only deletes in the creating tx; CREATE2 metamorphic swap no longer works on Ethereum mainnet after Dencun, but still on chains/EVMs that lag, so check target chain.

## Tooling in Baz's sandbox

```bash
forge test --fork-url $RPC --fork-block-number N -vvv --match-test test_flashVote
slither . --detect controlled-delegatecall,suicidal,unprotected-upgrade,arbitrary-send-eth
cast call $GOV "proposalSnapshot(uint256)(uint256)" $ID --rpc-url $RPC       # read-only recon
cast call $GOV "quorum(uint256)(uint256)" $BLOCK --rpc-url $RPC
cast code $PAYLOAD --rpc-url $RPC | grep -ci "ff"                            # rough selfdestruct opcode scan
cast 4byte-decode $CALLDATA ; cast --calldata-decode "fn(address,uint256)" $CALLDATA
echidna . --contract GovInvariants     # invariant: sum(forVotes) <= snapshot supply
```
Never send a transaction to a live chain; never cast votes or propose against live governance.

## Proof standard and triage reality

Provide a fork PoC that reaches the claimed outcome (treasury moved, upgrade executed, proposal bypasses timelock) from an unprivileged address, with the capital needed (flash-loan availability and fee for the token). Severity: unprivileged takeover or treasury drain = Critical/High; DoS of governance (proposal blocking) = Medium; low-quorum or "whale can win" = Low/out of scope. Common invalid reasons: governance attacks that require social engineering or a majority of honest voters to be asleep; "admin can" arguments; economic cost > treasury; token not flash-loanable; documented guardian/emergency powers; known community decisions. Many Immunefi programs exclude governance-majority attacks; read scope first. Hybrid Snapshot findings are usually out of scope unless the executor is in-scope code.

## Tells from real findings

- **Beanstalk, flash-loaned supermajority via `emergencyCommit`** — attacker flash-borrowed to gain >2/3 of Stalk, and `emergencyCommit` on BIP-18 executed after 24h-bypass rules; no flash-loan-resistant measure on vote share (Incident: Beanstalk, 2022-04-17, ~$182M lost; Immunefi hack analysis https://immunefi.com/blog/bug-fix-reviews/hack-analysis-beanstalk-governance-attack-april-2022/).
- **Tornado Cash, metamorphic proposal** — proposal looked like prior approved #16 but added `emergencyStop()` with `selfdestruct`; after passing, the contract was destroyed and redeployed via CREATE2 with malicious code to the same address, granting the attacker voting control (Incident: Tornado Cash governance, May 2023, ~$1-3M reported; Coinbase "Exploiting governance with metamorphic proposals").
- **Audius, governance takeover through re-initialisation** — storage collision let initialize functions be called again, the attacker delegated a huge voting weight and passed proposal #85 moving ~18M AUDIO from the treasury (Incident: Audius, 2022-07-23, ~$6M of tokens, sold for ~$1.1M; Audius post-mortem https://blog.audius.co/posts/audius-governance-takeover-post-mortem-7-23-22).
- **Compound Proposal 289** — Golden Boys/Humpy proposal passed 682,191 to 633,636 after ~228k COMP was delegated to the proposer from exchange-withdrawn wallets; moved 499,000 COMP (~$24M) until rescinded (Incident-ish: Compound, 2024-07-28; The Block coverage). Shows quorum/delegation-timing risk with no code bug.
- **Vote weight read at vote time, RAAC** — `Governance.castVote` used current voting power instead of the proposal-creation snapshot, so tokens could be moved and voted again (Codehawks 2025-02 RAAC #1453).
- **OpenZeppelin Governor advisories** — proposal creation front-run blocking (CVE-2023-34234, GHSA-5h3x-9wvq-w4m2), quorum update retroactively affecting past defeated proposals (CVE-2022-31198, GHSA-xrc4-737v-9q75), Bravo-compatibility ABI-encoding bug (GHSA-m6w8-fq7v-ph4m).
