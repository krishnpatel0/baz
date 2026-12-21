---
name: mev_frontrunning_dos
description: Ordering and liveness bugs in EVM protocols — front-running and sandwiching (missing slippage/deadline, minOut=0), commit-reveal flaws, griefing and denial of service (unbounded loops, push-payment reverts, block gas limit, 63/64 gas griefing, returndata bombs, dust/zero-amount griefing, forced ether), insecure randomness (blockhash, prevrandao, VRF misuse), timestamp dependence, and how to rate MEV findings honestly
---

# MEV, Front-running, Griefing and DoS

Two families: **ordering** (someone sees your transaction, or the pending state, and
acts first or around it) and **liveness** (someone makes a function revert, run out of gas,
or never finish). Both are only as severe as the money and users behind them. Related:
`web3/defi_exploits` (oracle and AMM manipulation that uses ordering), `web3/signature_replay`
(permit front-run), `web3/token_integration` (blocklist/hook reverts), `web3/solidity_vulnerabilities`.

Real when: a **third party** can extract user/protocol value that the code could have protected
(sandwich of a protocol-owned swap with `minOut = 0`), or can freeze funds or a core flow
cheaply and persistently (unbounded array, push payment, forced ether). Noise when: the loss is
bounded by the caller's own chosen slippage, the "victim" is the attacker, only an admin can
trigger it, the DoS costs more than it blocks, or the program excludes MEV/griefing (read scope first).

## Where it hides

Protocol-owned swaps (`harvest`, `compound`, `rebalance`, `sellProfits`, `liquidate`, zap/deposit
helpers, fee conversion) callable by anyone or a keeper; user swaps through an aggregator wrapper
that sets its own `amountOutMin`; auctions, mints and reveals; lotteries/raffles/NFT traits;
loops over user-growable arrays (reward distributors, payout splits, validator sets, order queues);
refund and withdrawal loops; anything that sends ETH/tokens to many addresses in one tx.

## Part A: Front-running and sandwiching

### Detection

```
rg -n "amountOutMin|minAmountOut|minOut|amountOutMinimum|sqrtPriceLimitX96|deadline|block\.timestamp" src/
rg -n "swapExactTokensForTokens|exactInput|exactInputSingle|swap\(|exchange\(|remove_liquidity" src/
rg -n "slippage|MIN_AMOUNT|0\)\s*;" src/                   # hard-coded zeros near swaps
```

| Signal | Meaning |
|---|---|
| `amountOutMinimum: 0` / `minOut = 0` / `1` in a router call | 100% slippage tolerance: sandwich takes essentially the whole trade value |
| `deadline = block.timestamp` or `type(uint256).max` | no expiry; a validator can hold the tx and execute late at a worse price |
| `sqrtPriceLimitX96 = 0` on Uniswap V3 with `minOut = 0` | no price bound |
| slippage computed on-chain from the **same pool** (`getAmountsOut`, spot reserves, `slot0`) | attacker moves the pool first, so the "minimum" moves too: no protection |
| `minOut` taken from caller but the function is `external` and callable by a bot with `minOut = 0` on **protocol funds** | attacker is caller, so they pick zero; protocol funds are the victim |
| Slippage set as a **percent of an oracle** that is itself stale/manipulable | partial protection only |
| Deposits/withdrawals to vaults with no `minShares`/`minAssets` | share-price manipulation sandwiches the user (ERC4626 `deposit` without a min-out wrapper) |
| Liquidity add/remove with min set to desired amounts (zero slack) | any price move reverts: griefing |
| Governance/parameter change tx with no timelock, exploitable by pre/post actions | front-run admin parameter changes (e.g. fee set, oracle swap), only counts if unprivileged users profit |
| Approve race, `initialize` front-run, first-depositor race | ordering on deployment/setup, see below |

False-positive filters before reporting a sandwich:
1. Who sets the minimum? **If the end user chooses it in the call, it is their parameter**: not a protocol bug (unless the wrapper hides/overrides it or the UI default is 0).
2. Is the swap protocol-owned and **who bears the loss**? Protocol-owned and permissionless-to-trigger is the strong case.
3. Is the pool deep? Value extractable = f(trade size, pool depth, fee). Compute it on the fork; a $200 swap through a deep pool is dust.
4. Is the chain/builder environment private-mempool by design (Flashbots Protect, sequencer-ordered L2 with no public mempool)? Sandwiches are harder on L2 sequencers with FCFS ordering, but not impossible via sequencer-side or L1-origin ordering.

### Exploitation shapes

**Sandwich of a protocol swap.**
```solidity
// VULNERABLE: anyone can call; swaps all accumulated fees with minOut = 0
function sellProfits() external {
    router.exactInputSingle(ISwapRouter.ExactInputSingleParams({
        tokenIn: reward, tokenOut: weth, fee: 3000, recipient: address(this),
        deadline: block.timestamp, amountIn: bal, amountOutMinimum: 0, sqrtPriceLimitX96: 0 }));
}
// FIXED: owner/keeper-set min from a TWAP/Chainlink bound, real deadline passed by caller, restrict caller
```
Attack: front-run (buy `tokenOut`, push price), let `sellProfits` execute at the bad price, back-run
(sell). PoC proves profit net of fees/gas, and that the protocol received less than the oracle price.

**Just-in-time (JIT) liquidity** (Uniswap V3): add liquidity right before a swap and remove after to
steal fees from passive LPs. Protocol-level only if the protocol's own LP accounting is farmed
(fee distribution to pooled LPs without time-weighting). Usually design, not a bug.

**Front-run of a first-depositor / initialization.**
`initialize()` left callable on a proxy right after deployment: front-run to take ownership (deploy
and init in one tx via factory or constructor). Vault first-depositor inflation (see `web3/defi_exploits`)
is also an ordering attack.

**Front-running reveals and "winner-takes-all" actions.**
- Commit-reveal flaws: commitment does not include `msg.sender` or a secret (anyone can copy the
  revealed value and reveal first); commit hash is of a low-entropy value (brute-forcable);
  reveal window can be skipped by never revealing when the outcome is bad (selective reveal);
  commit and reveal in the same block; commitments can be re-submitted after seeing others.
  Fix: `keccak256(abi.encode(msg.sender, value, salt))`, reveal in a later block, penalize non-reveal.
- Name/ENS-style registrations, bounties, "first to call wins" claims: copy the pending tx's calldata
  with higher gas and win. Real if the prize is value and not just a name.
- Liquidations and arbitrage: front-running is the *design*; report only if protocol's own incentive
  breaks (e.g. the liquidation bonus can be captured by one MEV bot permanently with no competition).
- Oracle update front-run: `updatePrice()` public + `borrow` in the next tx lets a searcher trade on a
  known-in-advance price move (latency arbitrage); real only when it gives risk-free extraction from the
  protocol, not from market participants who accepted oracle lag.

**Cross-block / multi-block MEV (PoS):** TWAP windows shorter than ~ a few blocks on thin pools can be
shifted by a builder proposing consecutive blocks. Feasible for rich validators; cost vs profit analysis
required. Mention, do not lead with it.

### Foundry sandwich PoC template

```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv
contract SandwichPoC is Test {
    ISwapRouter router = ISwapRouter(0xE592427A0AEce92De3Edee1F18E0157C05861564);
    IProtocol p = IProtocol(0x...);
    function test_sandwich() public {
        deal(address(weth), attacker, 5_000 ether);
        uint256 protoBefore = p.expectedValue();                 // what protocol should get at fair price
        vm.startPrank(attacker);
        weth.approve(address(router), type(uint256).max);
        router.exactInputSingle(buy_params);                      // 1. front-run: push reward token price UP / WETH down
        vm.stopPrank();
        p.sellProfits();                                          // 2. victim tx (protocol-owned), minOut = 0
        vm.startPrank(attacker);
        router.exactInputSingle(sell_params);                     // 3. back-run: sell back
        vm.stopPrank();
        int256 profit = int256(weth.balanceOf(attacker)) - 5_000 ether;
        assertGt(profit, 0);                                      // net of 0.3% x2 fees; flash loan optional (Balancer 0-fee)
        assertLt(p.received(), protoBefore * 95 / 100);           // protocol lost > 5% vs fair price
    }
}
```
State the loop honestly: this is an upper bound; live MEV competition shifts most profit to the builder.
Use Balancer flash loan (`0xBA12222222228d8Ba445958a75a0704d566BF2C8`) if capital matters; `deal` is fine otherwise.

## Part B: Griefing and Denial of Service

### Detection

```
rg -n "for \(.*\.length|while \(|\.push\(|delete .*\[" src/                   # loops over growable storage
rg -n "\.call\{value|\.transfer\(|\.send\(|safeTransfer\(.*\)" src/            # push payments in loops
rg -n "address\(this\)\.balance\s*(==|!=)" src/                                # forced-ether strict equality
rg -n "try .* catch|\.call\(|staticcall\(|returndatacopy|returndatasize" src/  # untrusted external calls
slither . --detect calls-loop,costly-loop,locked-ether,incorrect-equality,low-level-calls,return-bomb
```

| Signal | Meaning |
|---|---|
| loop over `users[]`/`orders[]`/`validators[]` that anyone can append to | unbounded gas: block gas limit DoS. Cost to attacker: one array push per entry |
| in-loop `payable(user).transfer/call` where one reverting recipient aborts all | push-payment DoS (use pull) |
| `require(token.transfer(...))` in a loop with blocklist-able recipients | one blocked address freezes payout |
| `address(this).balance == x` or `balanceOf(this) == x` as invariant/state gate | forced ether/donation bricks it (SELFDESTRUCT/coinbase/pre-send still force-send ETH; EIP-6780 only removed code deletion, not the balance transfer) |
| `if (!success) revert` on call to a user-chosen address in a critical path (auction outbid refund, liquidation payout, reward claim for one user in a global flow) | one malicious contract halts the state machine |
| `address.call(data)` with no returndata cap, target attacker-controlled | returndata bomb: `bytes memory` decode copies huge returndata, OOG in the caller |
| relayer/executor with `gasleft()` check missing, forwards gas to untrusted target | 63/64 rule: callee burns 63/64 of gas, 1/64 left cannot finish; or caller sets low gas so inner call fails but outer succeeds (griefing: meta-tx marked "executed" with the inner failed) |
| `require(x > 0)` / `amount != 0` on pathways triggered by attacker-sent dust | zero/dust transfers revert queue processing (e.g. `claim` with 1-wei rewards that revert on fee rounding to 0) |
| state keyed by user-controlled id with unbounded growth, then read in `view` used by other contracts | read DoS: `getAll()` exceeds gas for integrators |
| auction/bid: refund loop, `highestBidder` payout, `bid` requires contract-receivable refund | bidder contract with reverting `receive()` locks the auction (King-of-the-Ether pattern) |
| withdraw queue / epoch processing that must clear `N` entries in one call | attacker spams `N` tiny entries |
| `transfer`/`send` (2300 gas) to contracts/smart wallets (Safe, 4337) | legitimate recipients cannot receive: self-DoS; real if it traps user funds |
| ERC721 `safeTransferFrom` to arbitrary recipient inside a loop | a recipient's `onERC721Received` reverts |
| `selfdestruct` receiver assumed empty / `extcodesize` check as caller-is-EOA | bypass via constructor-time calls and EIP-7702 |
| permit in a flow with no fallback | permit front-run DoS (`web3/signature_replay`) |

Severity filters: DoS must be **persistent or high-impact** — funds locked for all users, a
protocol function (withdraw/liquidate/settle) permanently unusable, or a liveness break with
bad-debt consequence. A single user can grief themselves = invalid. Temporary DoS the owner can
undo (`skip` a bad entry, `emergencyWithdraw`) is Low/Medium depending on duration. State the
**attacker cost** (gas to push 10,000 entries vs value locked).

### Exploitation shapes

**Unbounded loop.** Attacker registers N cheap entries (or donates dust to many accounts); the
distribution/settlement/`withdrawAll` loop exceeds the block gas limit (30M on mainnet; L2 limits differ,
but some L2s charge L1 data cost that makes loops cost even more). PoC: loop `for (i < N) p.join()` from
many addresses (`vm.addr(i)`), then show the victim call reverts with out-of-gas or `gasleft` shows
> limit (`vm.pauseGasMetering` is not a proof; use `forge test --gas-limit 30000000`).

**Push-payment revert.**
```solidity
contract Griefer { receive() external payable { revert(); } function bid() external payable { auction.bid{value: msg.value}(); } }
// auction: refunds previous bidder with require(prev.send(amount)). Griefer is highest bidder forever.
```
Fix: pull-over-push (`mapping(address=>uint) credits; withdraw()`), or `try`/ignore failure on refund.

**Forced ether.** `selfdestruct(payable(target))` still transfers the full balance after Dencun
(EIP-6780 only stops code/storage deletion for pre-existing contracts); also coinbase rewards and
pre-computed-address deposits. PoC: `vm.deal(address(target), target.balance + 1)` simulates it.
Invariant to break: `require(balance == totalDeposits)` in `withdraw`/`finalize`.

**63/64 and gas griefing.**
- Callee-side: relayer calls `target.call{gas: g}(data)` and records "executed"; attacker supplies
  just enough gas for the outer to finish while the inner (target) runs out: the user's meta-tx is
  consumed but failed. Fix: require `gasleft() >= g * 64/63 + overhead` before the call (EIP-150 pattern; OpenZeppelin `Address` helpers and 4337 do this).
- Caller-side: callee returns/reverts with a huge payload to burn the caller's memory-copy gas
  (**returndata bomb**), even when the caller ignores the data. A high-level call or `(bool ok, bytes memory d) = t.call(..)` copies
  the whole returndata; `(bool ok,) = t.call(..)` is safe in recent compilers, high-level calls with decoded returns are not. Use assembly with a returndata cap (`ExcessivelySafeCall`, Solady `LibCall`), or low-level `call` with `0` output size in assembly.

**Dust / zero-amount griefing.** Anyone can send 1 wei or 0 tokens to a victim's position
(`transfer(victim, 1)`) to reset a lockup timer, add a stake entry to an unbounded list, change a
nonce, or break `balance == recorded` invariants. Also minimum-deposit checks bypassed with dust to
create cheap entries. Check hooks that update "last activity" on incoming transfers.

**Block stuffing / timing DoS.** Rarely profitable except on very high-value timed games (last-bid
auctions, liveness-based exits); mention only with numbers.

**Gas token/refund and `gasleft`-based tricks** on L2s: L2 gas accounting for calldata differs; a loop that passes on L1 may fail on an L2 (or the reverse). Test with the chain's real RPC fork.

### Foundry PoC (DoS)

```solidity
function test_dos_unboundedLoop() public {
    for (uint256 i; i < 5000; i++) { address u = address(uint160(i + 1000)); vm.prank(u); p.register{value: MIN}(); }
    vm.prank(user);
    vm.expectRevert();                       // fails with OOG at the 30M limit
    p.distribute{gas: 30_000_000}();
}
function test_dos_pushRevert() public {
    Griefer g = new Griefer(p);  vm.deal(address(g), 1 ether); g.bid();
    vm.prank(honest); vm.expectRevert(); p.bid{value: 2 ether}();   // cannot outbid: refund to g reverts
}
function test_dos_forcedEther() public {
    new Forcer{value: 1 wei}(payable(address(p)));                  // constructor selfdestructs to p
    vm.expectRevert(); p.finalize();                                // strict equality on balance
}
```

## Part C: Randomness and timestamps

| Smell | Exploit |
|---|---|
| `block.timestamp`, `block.number`, `blockhash(block.number - 1)`, `block.coinbase`, `block.difficulty`/`prevrandao` as the seed | miner/validator influence, or **simulate and abort**: a contract caller computes the outcome in the same transaction and reverts on a bad result. Make the roll in the attacker's tx and revert if lose (works because it is atomic) |
| `msg.sender`/`tx.origin` in the seed | attacker iterates over addresses off-chain and submits only winning ones (Puppy-Raffle-style rarity gaming) |
| `blockhash(n)` for `n` older than 256 blocks returns 0 | a late reveal gets hash = 0, deterministic result |
| `prevrandao` post-Merge: proposer can bias one bit by skipping a slot | only for high-value, single-shot outcomes |
| `block.timestamp` ± ~12s, `<`/`>` conditions on narrow windows (auction end, rate accrual, vesting cliffs) | proposer shifts by seconds; matters only when value hinges on exact second |
| Randomness derived from **revealed metadata** before mint is final | mint, check traits, cancel/reroll (Meebits-class: attacker simulated the token ID in the mempool and cancelled unwanted ones) |
| Chainlink VRF: `requestRandomWords` result used in the same tx path as `fulfillRandomWords` with user able to react (e.g. user can cancel/withdraw after the request but before fulfillment) | selective abort: user withdraws bet when the request is pending and they can guess; fix with state lock until fulfillment |
| VRF `requestConfirmations` too low for the value (reorg risk); callback reverts (fulfillment gas too low → the request is lost forever, funds locked) | DoS/fairness |
| VRF subscription underfunded or consumer removable | liveness: game stuck |
| `fulfillRandomWords` reads state the user can change after requesting (bet size, entries) | post-request manipulation |
| Using the same random word for multiple unrelated draws without `keccak256(word, i)` | correlated outcomes |

PoC for "simulate and abort": attacker contract calls the game, checks balance/trait, `revert` if
not a winner, loops across blocks until it wins; prove expected profit vs honest odds.
Timestamp: use `vm.warp(block.timestamp + 12)` to show the boundary condition changes the outcome.

## Variants and edge cases

- **Private mempools and builders:** Flashbots Protect / MEV Blocker make public-mempool sandwiching of *their users* harder, so a protocol-owned swap from a public keeper is the stronger claim. L2s with a centralized sequencer are mostly FCFS; sandwiches there need sequencer cooperation or gossip, so programs often downgrade L2 MEV findings.
- **Solidity/EVM:** `block.prevrandao` replaced `difficulty` at the Merge (value is a RANDAO mix, not unpredictable-for-the-proposer); Dencun (EIP-4844) changed L2 data cost; Pectra (EIP-7702) breaks "caller is EOA" assumptions; EIP-6780 as above.
- **OpenZeppelin:** `Address.sendValue` forwards all gas and reverts on failure (push-payment DoS if used in loops); `SafeERC20` does not cap returndata; v5 `ReentrancyGuardTransient` uses transient storage (not on every L2).
- **Uniswap V3/V4 hooks:** hooks can revert or consume gas to DoS pools/hooks integrators; `beforeSwap` hooks that read spot price enable manipulation.
- **L2 reorg/delay semantics:** sequencer downtime means `block.timestamp` jumps; Chainlink L2 feeds need a sequencer-uptime check (grace period). Missing sequencer check is a recognized Medium, not MEV.

## Tooling in Baz's sandbox

```bash
slither . --detect calls-loop,costly-loop,incorrect-equality,locked-ether,timestamp,weak-prng,low-level-calls
forge test --match-test test_sandwich --fork-url $RPC --fork-block-number N -vvvv --gas-report
forge test --gas-limit 30000000 --match-test test_dos
echidna . --contract Harness --test-mode property      # property: critical function never reverts under attacker-controlled state growth
medusa fuzz --target-contracts Harness --test-limit 100000
halmos --loop 4 --function check_never_reverts          # bounded model check of "withdraw always succeeds when funded"
cast block latest --rpc-url $RPC -f prevrandao,timestamp
cast call 0xBA12222222228d8Ba445958a75a0704d566BF2C8 "getPoolTokens(bytes32)" $ID --rpc-url $RPC   # depth/liquidity facts
anvil --fork-url $RPC --fork-block-number N --block-time 0   # local mempool-order simulation with manual mining (evm_setAutomine false, evm_mine)
```
Order-dependent PoCs: `anvil` with `evm_setAutomine(false)` plus `cast send --async` lets you place
victim and attacker txs in one block locally. Read-only RPC and local forks only; never broadcast to
a live network or sandwich real mempool transactions.

## Proof standard and triage reality

- **Ordering findings**: show the three steps and the numbers: fair-price outcome vs sandwiched outcome,
  loss in USD, attacker profit net of fees (and a flash loan if needed). "Could be sandwiched" with
  no number is closed Informational.
- **DoS findings**: show the revert/out-of-gas on a fork, the cost to the attacker, and what is
  locked and for how long. Funds permanently frozen = High; core function broken persistently = Medium;
  one-shot/recoverable = Low.
- **Randomness**: show a profitable exploit loop or the deterministic precomputation. Statistical bias
  alone is Low unless the prize is large.
- **How to judge MEV honestly:** classify as (1) user chose weak slippage: not a bug; (2) protocol
  swap with no minOut and permissionless trigger: Medium/High scaled by amounts; (3) frontrun that steals
  a named user's funds without their consent: High; (4) market-structure MEV (arbitrage, liquidation
  races): out of scope.
- Common invalid reasons: "MEV/frontrunning" excluded in scope; admin/keeper-only call with trusted keeper;
  slippage set by the user; theoretical gas limit exceed with a cap present elsewhere; attacker cost
  exceeds profit; chain with a private/FCFS mempool; known issue in README.
- Many contest judges rate missing-slippage on protocol-owned swaps High only when funds loss is direct and
  quantified; borderline cases are Medium. Rating differs across contests; read the contest's
  severity doc.

## Tells from real findings

- **Zero minOut on a permissionless protocol swap is routinely High.** Many submissions flagged `amountOutMinimum: 0` in `Fees.sellProfits()` and were judged valid High (CodeHawks 2023-07 Beedle, 20,000 USDC pot).
- **The same pattern is not always High.** A zero `minAmountOut` report on The Standard was argued High but rated Medium and marked invalid on that issue (CodeHawks 2023-12 The Standard).
- **No slippage and no deadline on router and pool** was High (Code4rena 2021-07 Spartan); LaunchEvent `createPair` with min == desired amounts was Medium for revert-griefing (Code4rena 2022-01 Trader Joe); `addLiquidity` using whole contract balance with fixed 95% minimums let an attacker unbalance the ratio and block users (Code4rena 2021-11 Malt, Medium).
- **Permit front-run DoS** received Medium or Insight in competitions (Immunefi audit competitions, ZeroLend and Puffer Finance) and High when the deposit path had no fallback (Zellic ether.fi liquifier, High).
- **Push-payment/refund loop lock:** an NFT sale's refund loop could be stalled by a bidder contract, and a wrong progress check froze the team's ~$34M in proceeds (Incident: Akutars, 2022-04, ~11,539 ETH locked).
- **Return-data bombs and gas theft by implementation** were raised as Insight against a relayer-style contract and recommended `ExcessivelySafeCall` (Immunefi audit competition: DeGate).
- **Forced ether with strict equality** bricked `withdrawFees()` with one wei sent via selfdestruct; many valid duplicates (CodeHawks 2023-10 Puppy Raffle).
- **Randomness:** `block.difficulty` + `msg.sender` rarity was gamed off-chain by submitting only winning rolls, validated H-03 (CodeHawks 2023-10 Puppy Raffle); Meebits' mint metadata was visible pre-mint so an attacker rerolled until a rare ID (Incident: Meebits, 2021-05); MechMaster's puzzle rarity from blockhash/coinbase/difficulty let an attacker mint chosen high-value items (Verichains write-up).
