---
name: token_integration
description: Token-integration bugs in EVM protocols — weird ERC20s (fee-on-transfer, rebasing, no-return USDT, blocklists, pausable/upgradeable, decimals != 18, multiple entry points, ERC777 hooks), approve races and infinite approvals, balance-diff accounting, ERC721/1155 safe-transfer callbacks, NFT marketplace and royalty bugs, Merkle airdrop and vesting claim bugs — with Foundry fork PoCs
---

# Token Integration Bugs

Protocols are written against an imagined "standard" ERC20. Real tokens differ,
and the gap is where funds are lost. The question for every external token
interaction: **which tokens can reach this code, and what does the code assume
about them?** Related: `web3/solidity_vulnerabilities` (reentrancy through hooks),
`web3/defi_exploits` (vault inflation, reward accounting), `web3/signature_replay` (permit).

Real when: a token that the protocol *supports or can be made to support* (whitelisted,
listed by governance, or permissionless pools/markets where the attacker supplies the token)
breaks an accounting invariant. Noise when: the token is not in scope, never listed, and the
protocol explicitly states only standard tokens (check README/docs "Weird token" section; many
contests list which weird tokens are in/out of scope).

## Where it hides

Vaults and pools (deposit/withdraw/swap), lending collateral, staking and reward distributors,
escrow/OTC/auction contracts, bridges (lock/mint), payment splitters, NFT marketplaces and
launchpads, airdrop/vesting contracts, anything doing `transferFrom` then using the **argument**
as the received amount.

## Weird ERC20 matrix

| Behavior | Examples | What breaks | Check |
|---|---|---|---|
| Fee-on-transfer | STA, PAXG, some reflection tokens | contract credits `amount` but received `amount - fee`; last withdrawer reverts, or pool insolvent | does code use `balanceAfter - balanceBefore`? |
| Rebasing / elastic supply | stETH (shares), AMPL, aTokens | cached balances go stale; balance can shrink without a transfer; 1-2 wei rounding in stETH transfers | cached `totalDeposits` vs live `balanceOf` |
| Missing return value | USDT, BNB, OMG (pre-0.4.22 style) | `require(token.transfer(...))` or `IERC20.transfer` interface returning `bool` reverts on decode; unchecked variants silently fail | `SafeERC20` used? |
| Returns false instead of reverting | ZRX, some older tokens | unchecked `transfer` return = free theft of "paid" amount | return value checked? |
| Approve requires zero first | USDT, KNC | `approve(spender, x)` reverts if allowance != 0 | `forceApprove` / reset to 0? |
| Approve reverts on max / non-zero | some tokens revert for amounts > 2^96 (UNI/COMP use `uint96`) | `type(uint256).max` approve reverts or clamps; allowance decrement path differs | `uint96` tokens: max special-cased as "infinite" |
| Blocklist / blacklist | USDC, USDT | single blocked address freezes a shared pool withdrawal; push payment to blocked recipient reverts the batch | pull pattern? one bad recipient halts loop? |
| Pausable | BNB, many governance-pausable tokens | liquidation, repay, or withdraw reverts while token paused: lending bad debt | liquidation path depends on token transfer success |
| Upgradeable proxy token | USDC, USDT (admin-controlled) | behavior may change later (fee turned on) | note as assumption, usually admin-trust |
| decimals != 18 | USDC/USDT 6, WBTC 8, GUSD 2, some 24+ | price/ratio math hard-coded to 1e18; decimals mismatch between collateral and debt; `decimals()` not guaranteed to exist | `10**decimals` used, or 1e18 constant? |
| High decimals | some >18 | overflow in `amount * 1e18` | |
| Multiple entry points / proxy tokens | Synthetix-style proxies, TUSD legacy address | `token != rescueToken` guard bypassed via the second address; same token listed twice double counts | compare by address only? |
| Transfer hooks | ERC777 (imBTC), ERC1363, ERC721 receivers | reentrancy on `transfer`, even with "just ERC20" interface | state updated before transfer? (CEI) |
| Transfer of 0 reverts | LEND, some older | zero-amount calls (rewards, empty claims, dust) revert the whole flow | `if (amount > 0)` guard? |
| Self-transfer quirks | various | `balance[from] -= x; balance[to] += x` with from == to | |
| Non-standard `balanceOf` | tokens with reflection or share-based views | `balanceOf(this)` is not the amount transferable | |
| Flash-mintable / flash-lendable | DAI, WETH10 | `balanceOf` can be inflated in a callback | |
| Callbacks on `transferFrom` to attacker-chosen token | any permissionless pool | attacker creates a token that reenters, lies on `balanceOf`, or reverts selectively | is the token address user-supplied? |
| Deflationary burn on transfer | some "burn" tokens | like fee-on-transfer | |
| `permit` absent but fallback present (WETH) | WETH9 | phantom permit, see `web3/signature_replay` | |
| Revert-on-large / revert-on-zero address | some | `transfer(address(0))` behaviors, burn addresses | |
| Low-liquidity / honeypot tokens | permissionless listings | attacker-supplied token manipulates the oracle or fee path | |

Reference list: the well-known "weird-erc20" catalog (d-xo) for exact behaviors per token.

## Detection

```
rg -n "\.transfer\(|\.transferFrom\(|\.approve\(|safeTransfer|balanceOf\(address\(this\)\)" src/
rg -n "IERC20\(.*\)\.(transfer|transferFrom|approve)\(" src/        # unsafe vs SafeERC20
rg -n "decimals\(\)|1e18|10 \*\* 18|10\*\*18" src/                  # hard-coded decimals
rg -n "onERC721Received|onERC1155Received|_safeMint|safeTransferFrom|tokensReceived" src/
slither . --detect unchecked-transfer,arbitrary-send-erc20,erc20-interface,reentrancy-balance
```

Invariants to test (Echidna/Medusa/Foundry invariant):
- `sum(user balances recorded) <= token.balanceOf(address(this))` after any call sequence (solvency).
- deposit `x` then immediately withdraw returns `<= x` and the protocol's balance does not drop.
- accounting uses *received* amount: with a mock fee-on-transfer token (fee 1%), the invariant still holds.

| Signal | Meaning |
|---|---|
| `shares = amount * totalSupply / totalAssets` after `transferFrom(msg.sender, this, amount)` using `amount` | fee-on-transfer inflates shares |
| `require(token.transfer(...))` with `IERC20` interface returning bool | breaks on USDT (revert on decode) |
| `token.approve(spender, x)` twice in a flow | USDT reverts second time |
| `totalDeposits` storage and `balanceOf(this)` both used | rebasing / donation desync |
| loop `for (i...) token.transfer(recipients[i], ...)` | one blocklisted recipient freezes everyone |
| `address(token) != X` guard | multiple entry point bypass |
| unchecked `token.transfer` return | silent failure, user "paid" while nothing moved |
| `safeTransferFrom` to unknown contracts then state change | hook reentrancy |

False-positive filters: token whitelist contains only plain USDC/WETH (and the protocol's trust
assumption says so); fee-on-transfer only applies if the token has a fee **switch** that is
admin-controlled (then it is admin trust unless the protocol claims support); accounting uses
balance diffs; function is `onlyOwner` with a vetted token.

## Exploitation

### 1. Fee-on-transfer / balance-diff accounting

```solidity
// VULNERABLE
function deposit(uint256 amt) external {
    token.transferFrom(msg.sender, address(this), amt);
    balances[msg.sender] += amt;           // credits amt, received amt - fee
}
// FIXED
uint256 before = token.balanceOf(address(this));
token.safeTransferFrom(msg.sender, address(this), amt);
uint256 got = token.balanceOf(address(this)) - before;
balances[msg.sender] += got;
```
Balancer lost ~$450-500k when pools holding STA (fee-on-transfer) combined with `gulp()` let an
attacker repeatedly swap, resync the pool's stored balance to near zero, and buy everything with dust.
When the token is permissionless, the attacker **creates** the weird token; show the pool is insolvent.

### 2. USDT-style failures

`IERC20(usdt).transfer(...)` reverts because USDT returns nothing: funds stuck (DoS) when the
protocol has *only* the interface path. Combined with approve-zero-first: second deposit
reverts after a partial approve consumption (allowance left non-zero). PoC: fork mainnet,
`deal(USDT, ...)`, call the real function with real USDT `0xdAC17F958D2ee523a2206206994597C13D831ec7`.

### 3. ERC777 / hook reentrancy (Uniswap-v1 + imBTC, Lendf.me)

An ERC777 token calls `tokensToSend`/`tokensReceived` via the ERC1820 registry during a plain
`transfer`/`transferFrom`. Protocols that do `transferFrom` before updating state are reentrant
even though they "only use IERC20". Lendf.me lost ~$25M this way: supply ERC777 collateral, reenter
`withdraw`/`borrow` before the balance is updated. Check: are any supported tokens ERC777/ERC1363?
Is the accounting update before the transfer (CEI) or `nonReentrant`?

### 4. Blocklist and pausable freezes

Attacker (or a sanctioned user) gets one address blocklisted/inserted as a recipient, or a withdrawal
queue pays recipients in a loop; the blocked transfer reverts the whole batch.
Lending: liquidation or repay requires `transferFrom` of a pausable/blocklisted token; borrower
who is blocked can't be liquidated, bad debt accrues. Severity usually requires the freeze to be
triggerable by an unprivileged party or a realistic third-party event; hypothetical issuer action alone
is Low/Informational unless the program lists it.

### 5. Approve race and infinite approval

- Classic ERC20 race: owner changes allowance `A -> B`; spender front-runs and spends `A`, then `B`
  (use `increaseAllowance` / set to 0 first). Low in practice; real only when the spender is a
  non-trusted contract and the amounts are large.
- Infinite approvals to a protocol router/proxy that can be upgraded or has an arbitrary-call path
  (`execute(target, data)`): any user who approved the protocol is drainable (SwapNet-style arbitrary
  call exploits). Check every `call(target, data)` where `target`/`data` come from the user and
  where the contract holds allowances: attacker passes `token.transferFrom(victim, attacker, amt)`
  as the call. This is the highest-impact approval bug; Critical when a live approved user exists.
- `transferFrom(from, ...)` where `from` is a parameter not equal to `msg.sender` and not checked
  (arbitrary-send-erc20).

### 6. Decimals and unit mismatches

```solidity
// VULNERABLE: assumes both tokens have 18 decimals
uint256 collateralValue = amount * price / 1e18;
// USDC (6 decimals): off by 1e12 in the attacker's favor
```
Foundry: `deal` 1e6 USDC, show protocol credits 1e18-equivalent. Common in oracle math (feed decimals
8 vs token decimals), LP share math, fee bps on low-decimal tokens (rounds to zero), and cross-token
`amountOutMin` comparisons.

### 7. Rebasing and donation desync

Protocol stores `totalStaked` and compares with `balanceOf(this)` for surplus/yield. stETH
balances move without transfers; negative rebase makes `totalStaked > balance`, last withdrawers revert.
Donation to inflate `balanceOf` breaks share price or reward calc (see `web3/defi_exploits` ERC4626 inflation).
1-2 wei stETH transfer rounding breaks exact-equality checks (`require(received == amount)`).

### 8. ERC721 / ERC1155 callbacks

- `_safeMint`/`safeTransferFrom` calls `onERC721Received` on the recipient **after** minting but often
  **before** `totalSupply`/counter/limit updates: reenter `mint()` to exceed max supply or per-wallet cap
  (check `_mint` + state ordering, and `nonReentrant`).
- ERC1155 `onERC1155BatchReceived` can reenter mid-batch with partially updated balances.
- Refund/sale flows that `safeTransferFrom` an NFT to a seller contract that reverts: auction or
  listing cancellation DoS (`web3/mev_frontrunning_dos`).
- Marketplaces that accept `ERC721` and `ERC1155` through one interface and confuse `amount` semantics:
  `ERC1155` with `amount = 0` pass, ERC721 treated as `ERC1155` with arbitrary `tokenId` quantities.
- Verify `ownerOf(tokenId) == seller` at fill time, not only at listing time; stale listings on transferred
  NFTs; listing signatures not bound to the exact `tokenId` or collection (see `web3/signature_replay`).

### 9. Royalties, fees and marketplace logic

- Royalty reads (`royaltyInfo`/EIP-2981) from an attacker-controlled collection: it returns `royalty > salePrice`
  and the underflow/revert freezes the sale, or returns a recipient that reverts (push payment DoS).
- Fee-on-top vs fee-inside: `price + fee` vs `price - fee` rounding to zero allows 0-fee sales for small amounts.
- Wash trading/airdrop-farming bugs: paying yourself nets a rewards claim larger than the fee.
- Order cancel doesn't invalidate on-chain approval to the marketplace/conduit.
- ETH vs WETH offers: refund to a contract bidder that reverts blocks outbidding.

### 10. Airdrops, Merkle claims, vesting

| Bug | Cue / exploit |
|---|---|
| No claimed-bit | same proof claims repeatedly until drained (`mapping(address=>bool) claimed` missing, or set after transfer through a hook) |
| Claimed state keyed by `msg.sender` but leaf pays `to` param | claim for others, or claim once per `to` |
| Leaf is `keccak256(abi.encodePacked(addr, amount))` with 64-byte total (e.g. two `bytes32`) | second preimage: an intermediate node is presented as a leaf with crafted `addr/amount` words. Only real if attacker controls those 64 bytes and the contract accepts any length. Use double-hash or a leaf prefix; `abi.encodePacked(address, uint256)` is 52 bytes, so not 64: **verify the length before reporting** |
| Packed dynamic leaf fields | `abi.encodePacked(string, uint)` collisions between user ids |
| Root set once but also **updatable by anyone** / not onlyOwner | take over distribution |
| Proof not tied to `msg.sender` | front-run a victim's claim tx and send the tokens to the victim's address (harmless) or claim for self (if `to` unbound) |
| Multi-claim windows/tiers | claim in tier 1 and tier 2 with the same leaf |
| Claim token not checked | different token's root accepted (`multiple airdrops share a root`) |
| Vesting `release()` computed on `balanceOf` rather than total allocation | transfers in change schedule; vested amount recomputed on top-ups |
| Vesting cliff/duration units (seconds vs days) | immediate full unlock; `startTime` in the past |
| Vesting position is an NFT or transferable | transfer after claiming/with unreleased state, double count |
| Revocation leaves claimed amounts double-counted | `released` not reset, or revoke sends unvested to owner twice |
| `block.timestamp` start set by caller | `start = 0` fully vested |
| Allowlist `merkle root` shared between mint + airdrop | proof reuse across contracts (include contract and chain in leaf) |

Proof tools: `cast keccak`, OpenZeppelin `MerkleProof.verify`; in PoC, build a tiny tree in Foundry
(`vm.ffi` avoided; compute leaves in Solidity), show second claim succeeds.

## Foundry fork PoC template

```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv
contract TokenPoC is Test {
    IERC20 constant USDT = IERC20(0xdAC17F958D2ee523a2206206994597C13D831ec7);
    Protocol p = Protocol(0x...);
    function test_feeOnTransfer() public {
        FeeToken ft = new FeeToken(100);                 // 1% fee mock
        p.listToken(address(ft));                        // only if listing is permissionless in scope
        deal(address(ft), attacker, 1_000e18);
        vm.startPrank(attacker); ft.approve(address(p), type(uint256).max);
        p.deposit(address(ft), 1_000e18);                // credited 1000, received 990
        p.withdraw(address(ft), 1_000e18);               // takes 10 from other depositors
        vm.stopPrank();
        assertGt(ft.balanceOf(attacker), 1_000e18 * 99 / 100);
    }
    function test_usdtStuck() public {
        deal(address(USDT), user, 1_000e6, true);
        vm.startPrank(user); (bool ok,) = address(USDT).call(abi.encodeCall(IERC20.approve, (address(p), 1_000e6)));
        vm.expectRevert(); p.depositUsingInterfaceToken(1_000e6);   // bool-return interface decode fails
    }
}
```
Use `deal(token, addr, amt, true)` for tokens with rebasing/shares storage (stETH). Mock the
weird token inside the test when the protocol allows permissionless tokens; for whitelisted
tokens, fork and use the real token. Show before/after protocol balance and a victim's lost withdrawal.

## Variants and edge cases

- OpenZeppelin `SafeERC20`: v4 `safeApprove` reverts on non-zero to non-zero; v5 uses `forceApprove`. Handles no-return tokens, not fee-on-transfer.
- `SafeERC20` checks for **contract code**: `safeTransfer` on an EOA/not-yet-deployed address "succeeds". Calling an `address` that has no code passes a low-level call (older libs); the exploit: attacker-chosen "token" address with no code makes `safeTransferFrom` a no-op while the protocol credits the deposit (check for `extcodesize`/library version).
- Solidity >= 0.8.x for `uint96` allowance tokens (UNI/COMP): `approve(max)` stores `uint96.max` and treats it as infinite; amount > 2^96 reverts.
- L2s: bridged tokens differ from L1 (USDC.e vs native USDC, different decimals, proxies with different admin); address check against L1 constants fails.
- Tokens that call back via ERC1363 `transferAndCall` / `approveAndCall`.
- EIP-7702 EOAs behave like contracts for `onERC721Received` style hooks and call-based checks.
- ERC4626 vaults as tokens: `convertToAssets` can be manipulated; `asset()` with weird behavior propagates.

## Tooling in Baz's sandbox

```bash
slither . --detect unchecked-transfer,arbitrary-send-erc20,erc20-interface,reentrancy-eth
slither-check-erc src/Token.sol Token                      # ERC20/721 conformance of the *project's* tokens
forge test --fork-url $RPC --fork-block-number N --match-test test_ -vvv
forge inspect Protocol storage-layout                       # confirm cached vs live accounting variables
echidna . --contract Harness --test-mode assertion          # solvency invariant with a fee-on-transfer mock token
medusa fuzz                                                 # medusa.json: targetContracts + mock weird tokens
halmos --function check_deposit_withdraw_roundtrip
cast call $TOKEN "decimals()(uint8)" --rpc-url $RPC
cast storage $TOKEN 0x0 --rpc-url $RPC                      # inspect implementation/proxy slots
```
Write mock tokens (fee, rebase, hook, no-return, blocklist, pausable) once into the Foundry test
harness and run the protocol's invariants against all of them. Read-only RPC and forks only.

## Proof standard and triage reality

- State which tokens are reachable: in the whitelist at the fork block (`cast call` the registry), or
  attacker-supplied. A fee-on-transfer exploit with a token the protocol cannot hold is invalid.
- Quantify: loss amount, who loses (LPs, depositors, protocol), attacker cost.
- Severity: insolvency or direct theft High; permanent freeze of funds High/Medium; temporary or
  per-user freeze Medium/Low; gas-only, admin-token-trust, or "USDT approve" nuisance Low/Info.
- Common invalid reasons: weird token explicitly out of scope; admin chose the token; protocol says
  "only standard ERC20"; Merkle second-preimage with leaf that is not 64 bytes or not attacker-controlled
  (judges reject without a concrete 64-byte attacker-controlled leaf); approve race on trusted spender.
- Do not call real contracts with value; fork-only.

## Tells from real findings

- **Fee-on-transfer plus public `gulp()` drained Balancer pools.** Attacker looped swaps of the deflationary STA, then resynced stored balance to near zero and bought the other assets with dust (Incident: Balancer, 2020-06-28, ~$450-500k; the pools held STA and STONK).
- **ERC777 hooks reenter "ERC20-only" code.** imBTC's `tokensToSend` reentered Uniswap v1's imBTC/ETH pool and then Lendf.me (a Compound-v1 fork without reentrancy guard or CEI) to fake collateral (Incident: Uniswap imBTC pool + dForce Lendf.me, 2020-04, ~$25M, returned).
- **Airdrop with no claimed-state tracking** lets one valid proof drain the pool; judged valid and High in a Cyfrin CodeHawks airdropper contest (CodeHawks AI First Flight Airdropper, 2024).
- **Merkle second-preimage reports need a real 64-byte leaf.** Code4rena's Drips audit flagged a split-hash preimage issue (Code4rena 2023-01 Drips); a second-preimage report on a Sablier airdrop contract was ruled Invalid (CodeHawks, Invalid; judges want a concrete attacker-controlled 64-byte leaf).
- **Slippage in token-side logic:** Malt's `addLiquidity` used the contract's whole token balance with fixed 95% minimums; sending extra tokens unbalanced the ratio and reverted users (Code4rena 2021-11 Malt, Medium). Trader Joe's `createPair` used min == desired amounts (Code4rena 2022-01 Trader Joe, Medium).
- **Arbitrary external call + live approvals is the big one**: SwapNet-class aggregator exploits pass `transferFrom(victim, attacker, amt)` as the "swap data" to a contract holding user allowances (reported write-ups in 2025-2026 on dev.to, not independently verified here).
- **Weird-token catalogs help scoping.** Contest READMEs (Sherlock, Code4rena) usually list which weird tokens count; read them before writing a fee-on-transfer report.
