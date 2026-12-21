---
name: solidity_vulnerabilities
description: EVM/Solidity vulnerability classes with detection cues and exploit shapes — reentrancy variants, access control and initialization, proxy/delegatecall, signatures, arithmetic and rounding, token integration quirks, DoS, randomness, cross-chain messaging
---

# Solidity / EVM Vulnerability Classes

Use with `web3/smart_contract_audit` (workflow + Foundry PoC). Each row: what to
look for, how it's exploited, what the PoC must show.

## Reentrancy

| Variant | Cue | Exploit shape |
|---|---|---|
| Classic | external call (`.call{value:}`, token transfer to receiver) **before** state update (balance zeroed after) | attacker contract re-enters `withdraw` from `receive()`; PoC: attacker drains more than deposited |
| Cross-function | function A calls out mid-update; function B reads the stale state | re-enter B (e.g. `transfer` shares) during A's callback |
| Cross-contract / read-only | view function (`getPrice`, `getRate`, LP virtual price) read by **another protocol** during the callback, while state is inconsistent | Curve/Balancer read-only reentrancy: price inflated mid-`remove_liquidity`, borrow against it |
| Token hooks | ERC777 `tokensReceived`, ERC721 `onERC721Received`, ERC1155 `onERC1155Received`, `safeMint`, flash-loan callbacks, Uniswap V3 callbacks | same as classic via the hook |
| `nonReentrant` gaps | guard on some functions but not the sibling that shares state; guard in a different contract (cross-contract) | |

## Access control and initialization

| Cue | Exploit |
|---|---|
| State-changing `external`/`public` function without a modifier (setters, `mint`, `setOracle`, `sweep`, `rescueTokens`, `upgradeTo`) | call it as attacker |
| `initialize()` callable by anyone (missing `initializer`), or implementation contract never initialized | take ownership; on UUPS implementations call `upgradeToAndCall` → `selfdestruct` (pre-Cancun) / brick, or take ownership of logic used by delegatecall |
| `tx.origin == owner` | phishing contract call by owner |
| Role checks against wrong variable, `msg.sender` vs `_msgSender()` with trusted forwarder misconfig | spoof sender via forwarder |
| Unprotected `selfdestruct`/`delegatecall` | destroy or hijack |
| Callback functions (`onFlashLoan`, `uniswapV3SwapCallback`, `executeOperation`) not checking `msg.sender`/initiator | call them directly with crafted data to move the contract's funds |

## Proxies and delegatecall

| Cue | Exploit |
|---|---|
| Storage layout mismatch between proxy and implementation, or between upgrade versions (inserted variables) | variables collide; e.g. owner overwritten by a user-controlled slot |
| `delegatecall` to user-supplied address/data | arbitrary storage write in caller context |
| Function selector clashes in transparent proxies | admin function shadowing |
| Diamond (EIP-2535) facets with unprotected `diamondCut` or shared storage slots | |

## Signatures

| Cue | Exploit |
|---|---|
| Signed message without nonce | replay the same signature |
| No `chainid` / contract address in the digest (not EIP-712 domain separated) | replay on another chain or another deployment |
| `ecrecover` result not checked against `address(0)` | invalid signature recovers to 0 and matches an unset signer |
| Raw `ecrecover` with high-`s` values accepted | malleable signature → second valid sig (matters when signatures are used as IDs) |
| `abi.encodePacked` with multiple dynamic types | hash collisions (`("a","bc")` == `("ab","c")`) |
| `permit` front-running | griefing — usually low |
| Signature covers some parameters but not all (amount, recipient, deadline) | attacker changes the unsigned ones |

## Arithmetic and accounting

| Cue | Exploit |
|---|---|
| Division before multiplication; rounding toward user on mint/withdraw | repeat tiny operations to extract rounding dust at scale, or first-depositor attacks |
| ERC4626 / share vaults with `totalAssets()` based on `balanceOf(this)` | **inflation attack**: first depositor deposits 1 wei, donates a large amount, later depositors get 0 shares (see `web3/defi_exploits`) |
| `unchecked` blocks, explicit downcasts (`uint128(x)`), Solidity < 0.8 without SafeMath | overflow/truncation to bypass limits |
| Decimal assumptions (18 vs 6/8) | mispriced collateral |
| Reward-per-share updated after balance change | claim rewards for time not staked |
| Fee-on-transfer / rebasing tokens credited by `amount` instead of balance delta | withdraw more than received → drain other users |

## Token integration

| Quirk | Breaks |
|---|---|
| Missing return value (USDT, BNB) with `IERC20.transfer` returning bool | reverts or silent failure — use SafeERC20 |
| `approve` requiring zero first (USDT) | DoS of integrations |
| Blocklists / pausable tokens (USDC, USDT) | funds stuck if a recipient is blocked; liquidation DoS |
| ERC777 hooks | reentrancy |
| Tokens with multiple addresses / proxies | double counting |
| `balanceOf(address(this))` used for accounting | donation manipulation |

## Denial of service and griefing

- Unbounded loops over user arrays → block gas limit; attacker adds many entries.
- External call in a loop where one failing recipient reverts all (push payments) → use pull.
- `require(balance == x)` strict equality broken by donated ETH (`selfdestruct` forced send) or tokens.
- Front-running initialization or pool creation with bad parameters.

## Randomness and MEV

- `block.timestamp`, `blockhash`, `prevrandao` as randomness → predictable by contracts in the same block.
- Commit-reveal without binding, slippage parameters `amountOutMin = 0`, deadlines `type(uint256).max` → sandwichable (usually Medium/Low; many programs exclude MEV).

## Cross-chain and bridges

- Message verification gaps: unverified `msg.sender` on the receiver (LayerZero `lzReceive`, CCIP, Wormhole VAAs), trusted remote not checked, replay across chains, nonce handling.
- Mint on destination without lock on source; withdrawal proof verification (Merkle) accepting crafted leaves (leaf/node confusion, `0x00` root).

## Merkle proofs

- Leaf hashed with the same function as internal nodes and length 64 bytes → second-preimage (submit an internal node as a leaf). Use double hashing / distinct prefixes.
- Claim not marked per index/address → reclaim.

Reference cases: search `web_search` / rekt.news / DeFiHackLabs for incidents
matching the pattern (DeFiHackLabs has a Foundry PoC for most historic hacks —
reuse their structure).

## Anti-patterns

- Gas optimizations, missing events, floating pragma, centralization notes — not bounty findings.
- Theoretical overflow under Solidity ≥ 0.8 outside `unchecked`.
- Reentrancy where the callee is a trusted, non-reentrant contract with no hooks.

Related: `web3/reentrancy`, `web3/access_control_initialization`, `web3/upgradeable_proxies`; `web3/signature_replay` (signatures, permit, meta-tx), `web3/token_integration` (weird ERC20/NFT/airdrop bugs), `web3/mev_frontrunning_dos` (slippage, griefing/DoS, randomness).
