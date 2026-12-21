---
name: amm_dex_math
description: AMM and DEX math and integration bugs — constant-product and concentrated-liquidity errors, Uniswap v2/v3/v4 (hooks, tick crossing, fee growth), Curve stableswap and read-only reentrancy, Balancer rate providers and rounding (the 2023 and 2025 incident classes), slippage and price-limit handling, swap routers and aggregator calldata injection, LP accounting, k-invariant checks, with Foundry invariant tests
---

# AMM / DEX Math and Integration Bugs

Covers (1) bugs inside an AMM's own pricing/liquidity math (forks, new curves, hooks) and (2) bugs in
protocols that *integrate* AMMs (routers, vaults, lenders reading pools, zappers). Real when
swaps, mints or burns let someone extract more than they put in, break the invariant, freeze LP
funds, or let a caller spend someone else's approval. Noise: rounding dust under gas cost, MEV
sandwiching a user who chose their own slippage, issues in the audited upstream library at an
unmodified version (Uniswap v2/v3 core are battle-tested: bugs are in **forks and integrations**).
Related: `web3/oracle_manipulation` (pool prices as oracles), `web3/vault_share_accounting`
(LP share math, rounding rules), `web3/defi_exploits` (overview), `web3/solidity_vulnerabilities`
(reentrancy basics).

## Where it hides

- Uniswap v2/v3/v4 forks and "improved" pairs (fee changes, `k` tweaks, custom fee-on-transfer support).
- New curves: stableswap, weighted, concave/volatility-based, bonding curves, LBPs, order-book hybrids.
- v4 hooks and custom accounting; v3 position managers/wrappers (Arrakis/Gamma-style LP vaults).
- Routers, zaps, aggregators and "swap adapters" (1inch/0x/Paraswap/ODOS calldata passthrough).
- Lenders and vaults that read pool state: `getReserves`, `slot0`, `get_virtual_price`, `getRate`.
- Cross-pool arbitrage/liquidation bots in protocol code (`flashSwap` callbacks).

## Detection

```bash
grep -rnE "getReserves|sqrtPriceX96|slot0|tickCumulative|feeGrowthGlobal|feeGrowthInside|liquidityNet|swap\(|exactInput|exactOutput|amountOutMinimum|sqrtPriceLimitX96|deadline|get_virtual_price|get_dy|getRate|getPoolTokens|rateProviders|scalingFactors|_upscale|_downscale" src/
grep -rnE "\.call\(|\.delegatecall\(|functionCall\(|swapTarget|swapData|callData" src/   # aggregator passthrough
slither . --detect divide-before-multiply,reentrancy-eth,reentrancy-no-eth,arbitrary-send-erc20,controlled-delegatecall,unused-return
slither . --print human-summary ; slither-check-upgradeability . Name --new-contract-name V2
```

| Signal | Meaning |
|---|---|
| `require(balance0*balance1 >= reserve0*reserve1*1e6)` replaced/omitted after swap | k-invariant check missing or fee-adjusted wrongly: swap out more than paid |
| Fee computed as `amountIn * 3 / 1000` but check uses `997/1000` of one side only | k-check mismatch with fee, usually drained via flash-swap |
| `amountOut = reserveOut * in / (reserveIn + in)` with round-down on out but missing fee/rounding up on in | trader favoured; repeated small swaps drain |
| `amountOutMin = 0`, `deadline = block.timestamp`, `sqrtPriceLimitX96 = 0` in protocol-internal swap | sandwich the protocol; user-supplied value ignored |
| `swap(..., data)` where `data` forwarded to arbitrary `target.call` | calldata injection: attacker passes `transferFrom(victim, attacker, amt)` against a token the router is approved on |
| Router `transferFrom(msg.sender, ...)` where `from` is a parameter | steal from anyone who approved the router |
| Pool reads `balanceOf(this)` for reserves and a token has hooks/rebase/fee | reserve desync; `skim`/`sync` mispricing |
| `get_virtual_price()` / `getRate()` read in a function not guarded against pool callback | read-only reentrancy |
| `tick`/`liquidity` update in `crossTick` wrong sign for `zeroForOne` | liquidity net applied twice/never |
| Fee growth subtraction `feeGrowthGlobal - feeGrowthBelow - feeGrowthAbove` in `checked` math | v3 relies on wrap-around; checked arithmetic (≥0.8) reverts: bricked positions (the famous v3-fork bug) |

Real vs false positive: reproduce on a fork or local deployment of the **exact** commit; compare the
fork's diff against upstream (`git diff` against Uniswap/Curve/Balancer tag) — a bug is usually in
the delta, not the unchanged code. Check whether the "missing" check exists in `_update`, in
the callback, or in a wrapper before calling it missing.

## Constant-product and k-invariant

Uniswap v2 math (reference):

```
amountOut = (amountIn*997 * reserveOut) / (reserveIn*1000 + amountIn*997)   // rounds down: pool favoured
amountIn  = (reserveIn * amountOut * 1000) / ((reserveOut - amountOut) * 997) + 1   // +1: round up
swap check: (b0*1000 - in0*3) * (b1*1000 - in1*3) >= r0*r1*1000^2
mint: first LP = sqrt(a0*a1) - MINIMUM_LIQUIDITY; later = min(a0*S/r0, a1*S/r1)
```

Bug patterns:
- **Check weaker than math**: invariant uses unadjusted balances (no fee) → fee never collected, or the adjusted check uses `1000` vs `10000` scale mismatch (a fork that changes the fee scale in one side of the check but not the other lets the swapper take far more than paid; diff against upstream's `1000**2`).
- **Rounding direction**: out rounded **up**, in rounded **down** (missing `+1`). Each swap leaks ≤ 1 wei, but with large `reserveIn/reserveOut` ratio (tiny-priced tokens) 1 wei out of the cheap token is large value; plus repeated calls in a loop.
- **Mint rounding**: LP mint using `a0*S/r0` w/o `min` → deposit one-sided to get LP for free; `MINIMUM_LIQUIDITY` removed → LP inflation attack identical to ERC4626 (see `web3/vault_share_accounting`).
- **Burn rounding**: `amount = liquidity * balance / S` uses `balance` (including donations): donate right before `burn` to raise others' withdrawal — benign; but a pair that mints fee-LP on `kLast` can be gamed via `sync` after donation.
- **`skim`/`sync`**: donation + `sync` to move price without paying fees; wrappers that trust `getReserves` after a `sync`.
- **Fee-on-transfer/rebasing tokens** in a pair that assumes amounts: swap supporting-fee variants must use balance deltas. A pair that doesn't can be drained by a deflationary token (classic BSC fork loss).
- **Flash-swap callback with no reentrancy guard where `lock` modifier missing**: reentering `swap`/`mint`/`burn` from `uniswapV2Call`.
- **Overflow in `uint112` reserves**: `balance <= uint112(-1)` require removed; or cast to uint112 truncating.
- **Custom curves**: invariant `x*y = k` not preserved after fees or with `withdraw`; non-monotonic region (e.g. `x^a y^b` weights not summing to 1); price at boundaries; zero reserve division. Always write the invariant down and assert it after random ops (below).

## Concentrated liquidity (Uniswap v3 / forks)

Moving parts: `sqrtPriceX96`, `tick`, `liquidity`, `tickBitmap`, `feeGrowthGlobal0/1X128`, `feeGrowthOutside`, `Position.tokensOwed`.

- **Tick crossing**: on crossing tick `t` with `zeroForOne`, `liquidity -= liquidityNet[t]` (sign flips per direction). When price lands exactly on a tick, `tick = nextTick - 1` for zeroForOne. Off-by-one in fork implementations produces swaps that skip or double-count liquidity.
- **Fee growth**: `feeGrowthInside = global - below - above` **relies on unchecked wrap-around**. Porting to `pragma ^0.8` without `unchecked {}` (or with a Solidity 0.8 Vault wrapper that computes fees in checked math) makes positions with large `feeGrowthOutside` revert on `collect/burn` → LP funds locked. Look for `uint256` subtraction without `unchecked` in `Tick.getFeeGrowthInside` and `Position.update` ports. `tokensOwed` is `uint128` and silently overflows after enough fees (upstream risk accepted; wrapper contracts must `collect` regularly).
- **Liquidity math**: `getAmount0Delta/getAmount1Delta` rounding flags (`roundUp` when pool receives, down when pays out). Fork changes the flag → drain by tiny mint/burn cycles; each `mint` should round up amounts owed, `burn` round down.
- **Out-of-range minting**: single-sided deposit amount computation when `sqrtP` ≤ `sqrtLower` or ≥ `sqrtUpper`; wrapper assumes both tokens needed.
- **`sqrtPriceLimitX96`**: must be strictly between current price and `MIN/MAX_SQRT_RATIO`. Passing the min/max or zero from user input: swap goes to infinity with `amountOutMin` the only protection. Protocols that pass `0` for "no limit" must rely on `amountOutMinimum`.
- **`exactOutput` path order reversed**: path encoded `tokenOut→...→tokenIn`; wrapper encoding mistakes cost funds.
- **Callbacks**: `uniswapV3SwapCallback` must verify `msg.sender` is the canonical pool (computed via `PoolAddress.computeAddress(factory, key)` with `fee`); missing → anyone calls the callback to pull tokens from a payer encoded in `data` (arbitrary `transferFrom` with approvals). Same for `uniswapV3MintCallback`, `uniswapV2Call`, `pancakeCall`.
- **LP vault wrappers** (Gamma, Arrakis forks): share price uses spot `slot0` for token ratio → deposit/withdraw sandwiching; a `rebalance` that swaps through the pool with `sqrtPriceLimit` = anything; TWAP check absent. Real losses came from this class (Gamma Strategy Jan 2024, ~$3.4M; Visor, Dec 2021, ~$8.2M on `deposit` via fake token contract). Treat deposit using an attacker-chosen "pool" or "token0" as arbitrary-call.
- **Positions NFT `approve`/`operator`**: `collect` recipient, `decreaseLiquidity` with owner-or-approved check; `permit` replay.

## Uniswap v4 and hooks

v4 uses a singleton `PoolManager`, **flash accounting** (`unlock` → callbacks → net settle via transient storage), custom accounting hooks and native ETH (`address(0)`).

- **Hook permissions** are encoded in the hook **address bits**; a hook that sets flags it doesn't implement, or an implementation that omits a flag the code assumes, silently skips logic. Verify via `Hooks.validateHookPermissions` and `getHookPermissions()`.
- Hooks can charge custom fee, return delta (`beforeSwapReturnDelta`, `afterSwapReturnDelta`): sign mistakes make the pool pay the swapper. Return-delta accounting: `BeforeSwapDelta` packs specified/unspecified amounts; unspecified token can be inverted for `exactOutput`.
- **Hook callable by anyone**: hook functions must check `msg.sender == address(poolManager)`; missing → arbitrary state changes (e.g. `afterAddLiquidity` reward crediting) from a non-pool caller.
- **Dynamic fees**: `updateDynamicLPFee` callable; a fee set to `LPFeeLibrary.OVERRIDE_FEE_FLAG` per swap; `fee >= 1_000_000` reverts; denial-of-swap when a hook reverts (pool bricked, LP funds stuck unless `withdraw` possible).
- **Reentrancy through hooks**: hook calling back into `PoolManager` (allowed via `unlock` context) while the hook's own invariants are half-updated; hook that makes an external call to an arbitrary token (ERC777/ERC1363).
- **Flash accounting**: currency delta must be zero at the end of `unlock`; in custom routers, a path that `take`s without `settle`... `CurrencyNotSettled` reverts, but wrappers that bypass by `sync`-ing the same currency twice or settle with `msg.value` in a `multicall` (msg.value reuse; same class as v3 multicall `msg.value` reuse) can double-spend ETH.
- **TWAP**: no built-in oracle; an "oracle hook" must be audited like the old oracle: window, cardinality, manipulation.
- **Position keys and salts**: hook-managed positions keyed by `(owner, ticks, salt)`; a hook that pools users' liquidity under one position must account per-user (share inflation; see `web3/vault_share_accounting`).
- **Native ETH**: `address(0)` currency `transfer` with 2300 gas / contract recipients rejecting ETH locks funds on `take`.

## Curve (stableswap) and read-only reentrancy

Stableswap invariant `A·n^n Σx + D = A·D·n^n + D^(n+1) / (n^n Πx)` solved numerically (`get_D`, `get_y` Newton iterations).

- **Newton convergence**: `get_D`/`get_y` loops cap at 255; extreme imbalances or tiny pools fail to converge (`revert`) → withdrawal/swap DoS or frozen pool for forks with custom `A`.
- **`A` ramping**: `ramp_A` must have min time (1 day) and max change (×10); forks that skip this allow instantaneous price manipulation by admin (admin issue) or by timing.
- **Precision/rate multipliers**: `PRECISION_MUL` for decimals; ERC20 with 6-decimal / non-18 decimals → one coin treated as 1e12× larger = free value. Rate-providing tokens (cTokens, wstETH `rates()`): rate changes mid-tx.
- **`remove_liquidity_one_coin`** fee/rounding: `dy = ... - 1`; "−1" rounding protects pool; forks remove it.
- **Read-only reentrancy**: Curve ETH pools call the recipient (via raw `send`/`call` in `remove_liquidity`) *before* updating `balances/totalSupply`; during that callback `get_virtual_price()` returns a temporarily inflated value. Any protocol (lender, vault) that reads `get_virtual_price()` in a `view` or a non-`nonReentrant` function can be tricked: attacker calls `remove_liquidity` with a malicious receiver, and in the receive hook calls the victim protocol (borrow against inflated LP). Mitigation: call a state-changing pool function first (`remove_liquidity(0,[0,0])` / `withdraw_admin_fees`) to trigger the lock, or use pool-specific reentrancy-check (`vault.manageUserBalance` empty for Balancer). Affected: Conic (Jul 2023, ~$3M, the ETH omnipool), plus many integrations. The Vyper reentrancy-lock compiler bug (0.2.15/16/0.3.0) broke `nonReentrant` itself on Curve pools (Jul 2023, ~$70M+ across alETH/msETH/pETH/CRV-ETH pools).
- **Metapool/base-pool**: `get_virtual_price` of base used inside meta; stale `base_cache_updated`.
- **Trusted pool list**: protocol that accepts any Curve-style pool address from a registry/user (factory pools are permissionless); attacker deploys fake pool returning crafted `get_virtual_price`/`coins`.

## Balancer (rate providers and rounding)

- **Scaling**: pool scales balances by `scalingFactors` (`10^(18−decimals) × rate`). `_upscale` rounds **down**, `_downscale` direction depends on the leg (`Up` for amounts the pool pays/receives per spec). For **exact-out** swaps the pool must round amounts in so the trader pays at least ε more; if rounding goes the wrong way for a leg, each swap leaves 1–few wei "free" — with tiny scaled balances (a few wei, e.g. after being drained to near 0) the relative error becomes percent-level.
- **Rate providers** (`IRateProvider.getRate()`) return 1e18-scaled rates for yield-bearing assets (wstETH, rETH, sDAI). Pool math depends on it: stale/manipulable provider, provider returning an unscaled rate, or a rate that changes mid-batch.
- **`batchSwap` transient balances**: the Vault settles net deltas at the end of a batch; swaps between pool tokens (BPT included in composable pools) can be chained in one tx so pool invariant `D` is recomputed on states the designers didn't test: (i) push balances to boundary (tiny balance via exact-out of almost everything), (ii) do swaps where rounding error is non-negligible relative to balance, (iii) repeat to ratchet BPT/rate down, (iv) buy back. Final profit = extracted value across pool tokens.
- **Join/exit callbacks and `getRate`** (BPT price): read-only reentrancy via `Vault.exitPool` ETH transfer before updates; guard by `VaultReentrancyLib.ensureNotInVaultContext(vault)` (Balancer) in consumers.
- **Linear/boosted pools**: wrapped token rates, `setTargets`, `unwrap` loss; main token unwrapped via external call during swap.
- **Weighted pools**: pow approximations (`LogExpMath`) with `MAX_IN_RATIO`/`MAX_OUT_RATIO` 30% limits; rounding in `_calcOutGivenIn` flagged `mulDown/divUp` per call.

Review recipe for any Balancer-style fork: list every `mulDown/mulUp/divDown/divUp` in swap paths and ask "who loses if this rounds the wrong way?"; fuzz `exactOut` swaps with tiny balances.

## Slippage, deadlines and price limits in integrations

- Protocol-owned swaps (compounding, liquidation, rebalance, fee conversion) with `amountOutMin = 0` or computed from the **same** pool's spot (`getAmountsOut` before the swap) = no protection: sandwich it. Check the amount in play and whether the function is callable by anyone or only keeper (a trusted keeper can still be sandwiched).
- `deadline = block.timestamp` is a no-op deadline; stale tx executes at a later price. Low severity alone; Medium combined with a large trade where the user supplied no control.
- Slippage in **percent of an oracle price** vs of spot: ok only with a decent oracle (see `web3/oracle_manipulation`).
- Multi-hop `path` supplied by user without checking `path[0]`/`path[last]` equals the expected asset: attacker passes a path that ends in a token they control (fake token whose `transfer` hooks reenter) → drains accounting that trusts `balanceOf` changes.
- `exactInput` with a fee-on-transfer token via router that doesn't support it: reverts → DoS only.
- Leftover approvals: router approved with `type(uint256).max`; after swap, residual allowance + a route-able token drains the integration (see below).

## Swap routers and aggregator calldata injection

Pattern: a zap/router takes `(token, amount, swapTarget, swapData)` and does `swapTarget.call(swapData)`.

```solidity
function zapIn(address token, uint256 amt, address target, bytes calldata data) external {
    IERC20(token).transferFrom(msg.sender, address(this), amt);
    IERC20(token).approve(target, amt);
    (bool ok,) = target.call(data);            // target and data fully attacker-controlled
    require(ok);
}
```

Attacks:
1. `target = USDC`, `data = transferFrom(victim, attacker, X)`: router is the spender of anyone who previously approved it (users who did `approve(router, max)` to zap earlier). Immunefi-class "arbitrary call from router" (Li.Fi, Jul 2022 ~$600k, `swapData` arbitrary call; Socket/Bungee gateway, Jan 2024, ~$3.3M; Transit Swap, Oct 2022; Dexible Feb 2023; Seneca Feb 2024 — all pass-through call bugs).
2. `target = token`, `data = approve(attacker, max)` from the router's own balance (router holds dust or fees).
3. `target = protocol vault`: call arbitrary protocol functions *as the router* (which may be whitelisted/privileged, e.g. an `onlyRouter` hook).
4. Reentrancy via `target` into the same router before accounting finishes.
5. Return-data mismatch: router measures `balanceOf(this)` delta instead of trusting the aggregator; if it trusts `swapTarget` returned amount, attacker lies.

Fixes: whitelist `target` and function selectors; do not allow `target` = any token the router has allowances on; never use `msg.sender` approvals pulled by the router for arbitrary callers (`from` must be `msg.sender`); measure balance deltas; `nonReentrant`.

Detection: grep `\.call\(`/`functionCall` where target or data comes from calldata; list tokens the contract holds approvals for; check for `approve(target, ...)` that survive after the call.

## LP accounting (wrappers and gauges)

- LP share math over a pool whose price can be moved: depositing in the manipulated pool (single-sided adds with `zap`), `getAmountsForLiquidity` using spot `slot0`.
- Fee-on-LP: `collect()` returns uncollected fees *not* counted in `totalAssets` until harvest → share price jump (sandwich, see `web3/vault_share_accounting`).
- Impermanent-loss accounting in range-order vaults: when out of range, vault holds single asset; `totalAssets` valuation using oracle price vs pool price creates deposit arbitrage.
- LP tokens as collateral: use fair pricing; `Pair.skim` donations; `kLast`.
- `permit`/`increaseAllowance` race on LP tokens in routers (`removeLiquidityWithPermit` front-run griefing: attacker consumes permit signature, transaction reverts; Low).

## Exploitation: Foundry fork PoC and local invariant harness

Mainnet-fork exploit skeleton for an AMM-fork/zap bug:

```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv
interface IPair { function swap(uint,uint,address,bytes calldata) external; function getReserves() external view returns (uint112,uint112,uint32); function token0() external view returns (address); function token1() external view returns (address); }

contract AmmPoC is Test {
    IPair pair = IPair(0x...);
    function setUp() public { vm.createSelectFork(vm.envString("RPC"), N); }

    function test_kInvariantBreak() public {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        uint256 k0 = uint256(r0) * r1;
        // pay in just enough to pass the broken check, take out more than the fee-adjusted amount
        deal(pair.token0(), address(pair), r0 + 1000);     // the "input" (transfer in before swap, like a router)
        pair.swap(0, uint256(r1) * 90 / 100, address(this), "");
        (uint112 n0, uint112 n1,) = pair.getReserves();
        emit log_named_uint("k before", k0); emit log_named_uint("k after", uint256(n0) * n1);
        assertLt(uint256(n0) * n1, k0);                    // invariant violated => theft of LP value
    }
}
```

Zap/aggregator injection PoC: `deal(USDC, victim, 1000e6); vm.prank(victim); IERC20(USDC).approve(address(router), type(uint256).max);` then `router.zapIn(DAI, 1, USDC, abi.encodeCall(IERC20.transferFrom, (victim, attacker, 1000e6)))`; assert `USDC.balanceOf(attacker)`.

Read-only reentrancy PoC shape: attacker contract is the receiver of `remove_liquidity` (ETH pool); in `receive()` call `victim.borrow()` (reads inflated `get_virtual_price`), record value, return; assert borrowed value > collateral's fair value.

### Invariant tests (Foundry)

```solidity
contract PairHandler is Test {
    Pair pair; MockToken t0; MockToken t1; uint256 public minK;
    function swap(uint256 amt, bool dir) external { amt = bound(amt, 1, pair.r0() / 2); /* transfer in, compute out via router math, call swap */ _k(); }
    function addLiq(uint256 a, uint256 b) external { /* bound, mint */ }
    function removeLiq(uint256 s) external { /* bound, burn */ }
    function _k() internal { /* after each op, record k per LP share */ }
}
contract AmmInvariants is Test {
    // k per unit liquidity never decreases (fees make it grow)
    function invariant_kPerShareMonotone() public { assertGe(kPerShare(), lastKPerShare); }
    function invariant_reservesMatchBalances() public { /* reserves <= balances; skim-only delta */ }
    function invariant_noFreeLunch() public { /* any actor's total value (at start prices) <= initial + fees paid by others */ }
    function invariant_roundTrip() public { /* swap A→B→A returns < input */ }
    function invariant_lpRoundTrip() public { /* mint then burn returns <= deposit */ }
    function invariant_feeGrowthNoRevert() public { /* collect() never reverts for positions with liquidity */ }
}
```

Config: `[invariant] runs=500 depth=100 fail_on_revert=false`. Add handlers for tiny amounts (1–1000 wei) and for extreme reserve ratios (set reserves with `deal` and `sync`) — rounding bugs only show up at the edges. For stableswap/weighted pools: assert `D` (or the weighted invariant) non-decreasing after every swap and unchanged ±ε after pure joins/exits. `echidna . --contract AmmEchidna --test-mode property` and `medusa fuzz` express the same properties (`echidna_k_nondecreasing`). `halmos` can prove `getAmountOut(getAmountIn(x)) >= x` style rounding lemmas for small ranges.

## Variants and edge cases

- Solidity ≥ 0.8 vs Uniswap v3's pre-0.8 wrap-around reliance (`FullMath`, `TickMath`, fee growth): v3-core uses `unchecked`/0.7.6; forks and libs like `Uniswap/v3-core` 0.8 branch need explicit `unchecked`. `FullMath.mulDiv` is safe; `uint128(liquidity)` casts need `SafeCast`.
- v2 pairs on chains with `block.timestamp` quirks (Arbitrum ≈ L1 timestamp); L2 sequencer MEV differs: sandwiching is rarer on sequencer-ordered L2s (still real on Ethereum, BSC, Polygon).
- Tokens with transfer hooks (ERC777), blacklists (USDC), fees, rebases, 0-transfer reverts (BNB), non-standard returns (USDT): pair/router must use `SafeERC20` and balance deltas.
- ETH/WETH: v2 router `swapExactETHForTokens` refunds; `receive()` allowing only WETH; `multicall` with `msg.value` reused across calls (v3 `PeripheryPayments` caveat: `refundETH` required, and routers that loop `delegatecall` with `msg.value` double-count).
- Chains with different pool bytecode hash (zkSync, Blast): `computeAddress` for callback verification must use the chain's init-code hash; mismatch disables callback validation.

## Tooling (sandbox)

```bash
cast call $PAIR "getReserves()(uint112,uint112,uint32)" --rpc-url $RPC --block $N
cast call $POOL "slot0()(uint160,int24,uint16,uint16,uint16,uint8,bool)"
cast call $CURVE "get_virtual_price()(uint256)"
forge test --fork-url $RPC --fork-block-number $N --match-test test_kInvariantBreak -vvvv
forge inspect $CONTRACT storage-layout        # check hook / upgradeable layout
slither . --detect divide-before-multiply,reentrancy-no-eth,arbitrary-send-erc20,controlled-delegatecall
echidna . --contract AmmEchidna --config echidna.yaml ; medusa fuzz ; halmos --function check_
```

Diffing a fork against upstream: clone upstream at its tag into the scratch workspace and `diff -ru`; spend time only on deltas. Never broadcast; PoCs use forks and `deal`.

## Proof standard and triage reality

- Show invariants numerically (k/D before/after, per-LP value), the exact transaction path (calldata for the swap/zap), and final attacker profit with the victim's loss, on a fork at a stated block.
- Severity: arbitrary `transferFrom` from approvers = Critical (proves with one approving user); k-invariant break = Critical (drain pool); read-only reentrancy on a protocol with borrowable assets = High/Critical (proof of overborrow); rounding drain = High only if profitable after gas (show a loop and net gain); missing slippage on internal swaps = Medium/Low (MEV-excluded in many programs); fee growth revert locking LP positions = High (frozen funds).
- Common invalid reasons: upstream-audited unchanged code, only profitable with unrealistic capital, depends on a malicious token the protocol doesn't list, MEV/sandwich out of scope, griefing with no gain, admin sets bad parameter (A, fee, hook), duplicate of prior audit.

## Tells from real findings

- Balancer V2 Composable Stable Pools: wrong-direction rounding in exact-out scaling plus rate providers and low liquidity, exploited with `batchSwap` loops. (Incident: Balancer V2, 2025-11-03, ~$95–128M reported; post-mortems by Balancer, Trail of Bits, Check Point, OpenZeppelin)
- Curve ETH pools and Vyper 0.2.15–0.3.0 `nonreentrant` bug; and Conic ETH omnipool via read-only reentrancy on `get_virtual_price`. (Incident: Curve/Alchemix/JPEG'd/Metronome, 2023-07-30, ~$70M; Conic, 2023-07-21, ~$3M)
- Aggregator/zap arbitrary-call bugs: Li.Fi (2022-07, ~$600k), Transit Swap (2022-10, ~$21M), Dexible (2023-02, ~$2M), Socket (2024-01, ~$3.3M), Seneca (2024-02, ~$6M). (Incident: each protocol)
- Visor and Gamma: LP vault wrappers trusting caller-supplied or spot price/token addresses. (Incident: Visor, 2021-12-21; Gamma, 2024-01-04)
- Uniswap v3 fork fee-growth `checked` arithmetic bricking positions: recurring Medium/High in contests of v3 forks; search Solodit for "feeGrowthInside" "underflow" to find reports and PoC style.
- v4 hook reviews: Spearbit/Cantina/OpenZeppelin v4 hook reports list `msg.sender == poolManager` checks and permission-flag mismatches as the typical High/Medium. Fetch the hooks audits on Solodit before writing a hook finding.
