---
name: signature_replay
description: Signature and authorization-message bugs in EVM contracts — ecrecover pitfalls (address(0), malleability, v values), missing nonce/deadline/chainId, EIP-712 domain mistakes, cross-chain and cross-contract replay, permit/Permit2 abuse and permit front-run DoS, ERC-1271 contract signatures, cross-function signature reuse, abi.encodePacked hash collisions, off-chain order books and meta-transactions — with Foundry fork PoCs
---

# Signature Replay and Authorization Bugs

A signature is a bearer authorization. Every bug here is the same question asked
differently: **what exactly did the signer agree to, and can the same bytes be
made to mean something else, somewhere else, or a second time?** Related:
`web3/solidity_vulnerabilities` (one-line cues), `web3/token_integration`
(permit on odd tokens), `web3/web3_offchain` (what wallets show the signer).

Real when: the replay moves funds, mints, changes ownership/roles, or freezes
a user's flow (permit DoS on a deposit path). Noise when: the signer is the
admin/owner and the "replay" only repeats an action they would repeat anyway,
the replayed action is idempotent, or the signed message is explicitly
single-use by state the attacker cannot reset.

## Where it hides

| Pattern | Examples |
|---|---|
| Gasless / meta-transactions | ERC-2771 forwarders, relayers, "execute with signature" |
| Token approvals | EIP-2612 `permit`, DAI-style `permit`, Permit2 `permitTransferFrom` / `permit` |
| Off-chain order books | Seaport, 0x, Cowswap, Seaport-style listings, RFQ quotes, limit orders, lending offers (Blur/NFTfi-style loan offers) |
| Whitelist / mint vouchers | `mint(amount, sig)`, signed allowlists, claim vouchers, "oracle-signed price" updates |
| Signed oracle / keeper data | price + timestamp signed by a trusted key; bridge/relay message attestations |
| Smart wallets | ERC-1271 `isValidSignature`, Safe, ERC-4337 `userOp` signature validation |
| Multisig-in-contract | custom `execTransaction`, threshold signature arrays |

## Detection

Grep first, read second:

```
rg -n "ecrecover|ECDSA\.|SignatureChecker|isValidSignature|_hashTypedData|DOMAIN_SEPARATOR|\.permit\(|permitTransferFrom|nonces\[|keccak256\(abi\.encodePacked" src/
slither . --detect incorrect-signature   # sparse; do not rely on it
```

Per signed message, fill this table. Every empty cell is a candidate bug:

| Bound to | Must be in the signed digest | Missing means |
|---|---|---|
| Signer intent / action | function selector or typehash (distinct per action) | sig for `A` valid for `B` (cross-function reuse) |
| Parameters | every param the contract uses: recipient, amount, token, fee, data | caller swaps unsigned params (front-run changes `to`) |
| Replay | per-signer nonce consumed on use, or unique order hash marked used | same sig replayed N times |
| Time | `deadline` checked `>= block.timestamp` | stale sig valid forever |
| Chain | `chainId` (in EIP-712 domain, recomputed if fork) | cross-chain replay |
| Contract | `verifyingContract` | replay across proxies/forks/redeployments of same code |
| Caller | `msg.sender` when only one party may submit | sig is a bearer cheque |

### ecrecover pitfalls

| Smell | Meaning |
|---|---|
| `ecrecover` result compared to `signer` without `!= address(0)`, and `signer` can be unset (default `address(0)`) | invalid sig (`v=0`, junk) recovers to 0 and equals the unset signer. Authorization bypass |
| raw `ecrecover` without `s <= secp256k1n/2` check | malleable twin signature `(r, n-s, v^1)`. Harmful only if the **signature bytes** are used as replay key (`usedSigs[keccak256(sig)]`) or as an ID |
| `v` not constrained to 27/28 | in a raw assembly path, odd `v` may give different recover results; OZ `ECDSA` rejects |
| signature length not checked (65 vs 64-byte EIP-2098 compact) | different encodings of the same sig; again matters only for sig-as-key |
| `ECDSA.tryRecover` return error ignored | fail-open |
| `abi.decode`d `v,r,s` from user bytes without length validation | revert vs silent garbage |
| `ecrecover` against a hash the user chooses (not a digest the contract builds) | forgery by signing any hash you control, e.g. verify `(hash, sig)` where `hash` is caller-supplied |

False-positive filter: malleability with a nonce/used-hash keyed on the **message** (not the sig) is harmless.
OZ `ECDSA` >= 4.7.3 rejects high-`s` and `address(0)`; check the pinned version
(`lib/openzeppelin-contracts` / `package.json`) before reporting.

### Hash construction

- `abi.encodePacked(a, b)` with two dynamic types (`string`, `bytes`, arrays) collides: `("ab","c")` and `("a","bc")` hash equal. Real if both are attacker-influenced and the sig covers one split. Use `abi.encode` or EIP-712 `encodeData`.
- Signed dynamic arrays hashed as `keccak256(abi.encodePacked(array))` collide across element boundaries for `uint8[]`-like packed types.
- EIP-712 `string`/`bytes` members must be `keccak256`'d; arrays are hash of concatenated element hashes; struct members need their own typehash. A wrong typehash string (field order, typo, missing nested type) means off-chain tools and the contract disagree, usually a functional bug but sometimes a collision.
- Digest built from `keccak256("\x19Ethereum Signed Message:\n32", hash)` (EIP-191) vs EIP-712 `"\x19\x01"`: if a contract accepts both for the same signer, check whether an `eth_sign`-style blind signature can be re-purposed.

### EIP-712 domain mistakes

| Smell | Bug |
|---|---|
| `DOMAIN_SEPARATOR` computed once in constructor/initializer, used after a chain fork | replay on fork chain (use OZ `EIP712` which recomputes if `chainid` changes) |
| `verifyingContract` omitted or `address(this)` missing | replay across clones/proxies |
| Upgradeable contract: domain `name`/`version` set in `initialize` but `_domainSeparatorV4` cached in implementation constructor | wrong separator, or all proxies share one |
| Clone factory: all clones share one domain | sig for clone A valid at clone B (pass the clone address) |
| `chainId` hard-coded from deploy-time constant | cross-chain replay if redeployed on an L2 at the same address |
| Domain `salt`/`version` ignored on upgrade; same typehash for V1 and V2 semantic changes | old sigs valid under new semantics |

### Nonce and deadline

- Nonce global instead of per-signer, or per-signer but **not consumed** on failure paths or on a revert-swallowing `try`.
- Nonce is a bitmap/unordered (Permit2 style): check the bit is set **before** external calls.
- Nonce consumed *after* an external call: reentrancy re-uses it (see `web3/solidity_vulnerabilities`).
- `deadline` accepted as `0` meaning "no expiry", or compared with `<` vs `<=` irrelevant, or **absent** on long-lived signed prices/quotes.
- Nonce is incremented by *any* caller of a public `permit`: this is the permit front-run DoS below.
- Sequential nonce lets the signer cancel by using it; unordered nonces need explicit invalidation. Missing cancel path = signer cannot revoke a leaked order (matters for order books).

## Exploitation

### 1. Zero-address / unset signer

```solidity
// VULNERABLE
function claim(uint256 amt, uint8 v, bytes32 r, bytes32 s) external {
    bytes32 h = keccak256(abi.encode(msg.sender, amt));
    require(ecrecover(h, v, r, s) == signer, "bad sig");   // signer == address(0) before setSigner()
    token.transfer(msg.sender, amt);
}
// FIXED: use OZ ECDSA.recover (reverts on 0) and require(signer != address(0)) in setSigner
```
PoC: call `claim(max, 0, 0, 0)` on a fork where `signer` slot reads zero (`cast storage`).

### 2. Cross-chain replay (the Wintermute class)

Signature or transaction valid on chain A is valid on chain B because chainId is not bound
(pre-EIP-155 transactions, or digests without `chainId`). For contract sigs: check the same
contract address exists on the other chain (CREATE2 / same deployer+nonce) and the signer
holds balance/approvals there.
Detection: `block.chainid` absent from digest and no domain separator; or contract deployed
at the same address on several chains in the protocol's own docs.

### 3. Replay across contracts / proxies

Two deployments of the same code (V1 and V2, or per-market clones) with the same signer
and a digest not including `address(this)`. Sig meant for market A drains market B.
Foundry: deploy two instances in `setUp`, sign once, call both.

### 4. Cross-function reuse

```solidity
function withdraw(address to, uint256 amt, bytes sig)  { verify(keccak256(abi.encode(to, amt)), sig); ... }
function borrow  (address to, uint256 amt, bytes sig)  { verify(keccak256(abi.encode(to, amt)), sig); ... }
```
Same digest layout, no per-action typehash: a `withdraw` signature authorizes `borrow`.

### 5. Permit and Permit2

- **Phantom permit** (tokens with non-reverting fallback, e.g. WETH on mainnet): `token.permit(...)`
  returns without reverting and sets nothing; if the protocol then pulls tokens using an
  *existing* allowance from the victim, the "signature" was never checked. Multichain
  `anySwapOutUnderlyingWithPermit` let an attacker pass an arbitrary `from` and drain anyone
  who had approved the router. Check: does the code assume `permit` success implies the
  allowance came from that signature? Does it verify `allowance` after?
- **Permit front-run DoS (griefing):** a user submits `permit(sig)` + `deposit()` in one tx through
  a contract. Anyone seeing the tx in the mempool calls `permit(sig)` directly first; the nonce is
  consumed, the user's call reverts. Severity depends on **who loses and how persistently**: a
  one-off revert the user retries with the allowance already set is Low/Informational; a protocol
  flow with no fallback path (single entry that always calls `permit`, e.g. a zap/deposit that cannot
  proceed) is Medium. Fix: `try token.permit(...) {} catch {}` then rely on `allowance` (OZ `safePermit`
  documents this).
- **Permit2:** (a) `permit`/`permitTransferFrom` signature `spender` is the **caller contract**; if a
  router lets the user choose the `owner` for `permitTransferFrom` from a signature they do not own,
  or accepts `owner` unchecked, anyone can use anyone's signature. (b) Unlimited
  `AllowanceTransfer` approvals with long expiry linger. (c) Witness data omitted: signature binds
  tokens/amounts but not the swap recipient, so a relayer swaps the recipient. (d) `SignatureTransfer`
  nonce bitmap: check word/bit logic in any custom wrapper.
- **DAI-style permit** (`permit(holder, spender, nonce, expiry, allowed, v, r, s)`) has a different
  selector than EIP-2612; wrappers that always call the 2612 signature silently no-op on DAI-like tokens
  (and on tokens with a fallback, see phantom permit).
- Protocol takes a permit **for tokens the user chooses** and then uses `msg.sender`'s allowance to
  the protocol: arbitrary-`from` bugs (`transferFrom(from, ...)` with `from` as parameter) are the
  more common critical, check any `transferFrom` whose `from` is not `msg.sender`.

### 6. ERC-1271 smart-wallet signatures

- App calls `isValidSignature(hash, sig)` on an account the **user supplies**: attacker passes a contract
  that always returns the magic value `0x1626ba7e`. Valid-signature bypass if "owner" is user-chosen
  rather than a stored address. Only trust 1271 for a signer address the protocol already knows.
- Replay across a single owner's multiple smart accounts: wallet's `isValidSignature(hash, sig)` only
  checks the owner signed `hash`, so one owner signature validates on every account they control.
  Fix is to wrap with an account-bound EIP-712 (`replaySafeHash`). Seen as a disclosed
  class affecting Permit2-based and some off-chain order signing flows.
- 1271 `staticcall` can be used for reentrancy-like state reads (view reentrancy); gas griefing by
  a verifier that consumes all forwarded gas; or returns data of unexpected size (returndata bomb,
  see `web3/mev_frontrunning_dos`).
- ERC-6492 (pre-deploy wallets) lets the verifier *deploy* a contract during validation; check that
  `SignatureChecker` variant is not exposed to attacker-chosen factory calls.
- ERC-4337: `validateUserOp` signature must bind `userOpHash` (includes entrypoint and chainId);
  custom aggregators/paymasters that sign over fewer fields let bundlers alter gas fields (DoS or theft of fee).

### 7. Off-chain order books (Seaport / 0x / RFQ style)

| Check | Failure |
|---|---|
| order hash marked filled/cancelled **before** transfer | double fill via reentrancy |
| partial-fill accounting (`numerator/denominator`) | rounding allows fill for 0 consideration |
| order has no expiry or the maker has no on-chain cancel | stale order filled at a stale price after market moves (high only if the maker cannot cancel and funds are drained) |
| `conduit`/zone/validator trusted from the order itself | malicious zone returns "valid" or reverts to freeze fills |
| signature covers `offer` but fee recipients / `consideration` are caller-extendable | taker adds consideration items to redirect payments |
| bulk-signature (Merkle) orders: tree height or index not bound | an index/side proof forges a different order in the same bulk root |
| ERC-1271 maker | maker contract can change `isValidSignature` result after listing (rug a filled-then-revoked order) |
| lending offers (loan/rental) signed once and reusable across NFTs/collections | `tokenId` or collection not in the digest, so one offer is accepted for any NFT |

### 8. Meta-transactions

- ERC-2771 forwarder trusts the last 20 bytes of calldata as sender. If the target is also callable via
  `multicall`/`delegatecall` batching, an attacker crafts calldata where the appended "sender" is arbitrary
  (known `multicall` + `ERC2771Context` issue, patched in OZ >= 4.9.3 / 5.x).
- Forwarder `execute` without per-request nonce or without `msg.value` accounting; relayer pays gas, user
  replays to drain relayer refunds.
- Trusted forwarder address changeable by anyone, or the target trusts *any* forwarder.

## Foundry fork PoC template

```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv
import "forge-std/Test.sol";
contract ReplayPoC is Test {
    Target t = Target(0x...);                 // vulnerable contract at fork
    uint256 pk = 0xA11CE;  address signer;
    function setUp() public { signer = vm.addr(pk); }
    function test_replay() public {
        // victim's honest signed message; in a real report, build it exactly as the front end does
        bytes32 digest = t.hashOf(victimAmt, victim);              // or reproduce _hashTypedDataV4
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);     // vm.sign on a known key only on fork
        vm.prank(user); t.execute(victimAmt, v, r, s);             // intended use
        uint256 before = token.balanceOf(attacker);
        vm.prank(attacker); t.execute(victimAmt, v, r, s);         // replay: must revert; if not, bug
        assertGt(token.balanceOf(attacker), before);
        // cross-chain: vm.chainId(10); redeploy at same address with `deployCodeTo`, replay again
        // malleability: bytes32 s2 = bytes32(uint256(0xFFFF..BAAEDCE6AF48A03BBFD25E8CD0364141) - uint256(s)); uint8 v2 = v == 27 ? 28 : 27;
    }
}
```
Useful cheats: `vm.sign`, `vm.addr`, `vm.chainId`, `vm.warp` (deadline), `deployCodeTo`,
`vm.etch` (test 1271 magic-value contract), `vm.prank`. For tokens, `deal(token, user, amt)`.
When the victim's real signing key is unavailable, the PoC proves the **verification logic**
with a test key; state this explicitly: "I act as signer holding key K; the contract accepts it where it should not."

## Variants and edge cases

- OpenZeppelin: `ECDSA` malleability/zero-address fixes in 4.7.3; `SignatureChecker` 1271 support; v5 `ECDSA.recover` returns errors via custom errors; `EIP712` caches domain with `_cachedChainId` recompute; `ERC2771Context` multicall patch 4.9.3.
- Solady `ECDSA.tryRecover*` returns `address(0)` on bad sigs instead of reverting (the plain `recover*` reverts); check which one the call site uses and whether the result is compared to a possibly-zero signer.
- L2s: `block.chainid` correct everywhere, but `block.number`/`timestamp` semantics differ (deadline windows); same-address deployments across L2s increase replay surface.
- Account abstraction chains (zkSync, Starknet-style) change `ecrecover` availability: check precompile support if the contract is deployed there.
- `ecrecover` returns `address(0)` on gas-starved precompile failure with no revert: the same zero-address check applies.
- EIP-7702 delegated EOAs: `isValidSignature` of a delegated account and "caller is EOA" checks (`tx.origin == msg.sender`, `extcodesize`) change behavior.

## Tooling in Baz's sandbox

```bash
slither . --print human-summary                      # find external calls/ecrecover users
slither . --detect incorrect-equality,unchecked-lowlevel
semgrep --config p/smart-contracts src/ 2>/dev/null  # optional if rules are mounted
forge test --match-test test_replay --fork-url $RPC --fork-block-number N -vvvv
halmos --function check_nonce_consumed                # symbolic: nonce increments on every success path
echidna . --contract Harness --config echidna.yaml    # property: same sig cannot succeed twice
cast call $TOKEN "nonces(address)(uint256)" $USER --rpc-url $RPC
cast call $TOKEN "DOMAIN_SEPARATOR()(bytes32)" --rpc-url $RPC
cast wallet sign --private-key $TESTKEY --data --from-file typed.json    # EIP-712 sig with a test key
```
Echidna/Halmos property worth writing: "after `f(sig)` succeeds once, a second call with the same
sig/params reverts" and "nonce strictly increases." Read-only RPC and local forks only.

## Proof standard and triage reality

- Show the **second use**: first call succeeds and is intended; second call (or call on another
  chain/contract/function) succeeds and moves value. Print balances before and after.
- Show who the victim is and why they signed what they signed. "Attacker needs the victim's signature"
  is fine when the signature is public by design (order books, mint vouchers, permits broadcast in a mempool).
  It is not a bug if the attacker needs a private key or an off-chain secret.
- Severity: fund theft via replay High/Critical; permit front-run DoS with a fallback path Low/Informational,
  without a fallback and on a core flow Medium; malleability when keyed on message Informational.
- Common invalid reasons: signer is trusted admin and the sig is meant to be reusable; chain is not
  deployed elsewhere (cross-chain replay with no second deployment); relies on a compromised key; protocol
  documents that signatures are bearer instruments; signature does not control funds.
- Never sign or submit anything against live contracts; use test keys on a fork.

## Tells from real findings

- **Phantom permit is a theft path.** Multichain's router called `permit` on WETH, which has a fallback and never reverts, then spent an existing allowance from an arbitrary `from` (Incident: Multichain, 2022-01, ~$1.3M; Dedaub "Phantom functions and the billion-dollar no-op").
- **Same address on another chain is a signature.** Optimism sent 20M OP to a Safe address that existed only on mainnet; an attacker replayed the Safe factory's pre-EIP-155 deployment on Optimism and took control (Incident: Wintermute/Optimism, 2022-06, 20M OP, partly recovered).
- **Permit nonce can be burned by anyone.** A deposit-with-permit path where "front-runners can cancel any permit deposit" was rated High by the auditor because the flow had no fallback (Zellic, ether.fi liquifier). The same pattern in SushiSwap RouteProcessor3's `safePermit` was Informational because the user could just retry (Zellic). Severity turns on whether a fallback exists.
- **Contest judges split on permit DoS.** Immunefi competitions on ZeroLend and Puffer received many "permit inside the function can DoS" reports, mostly closed as Informational or Medium with `try/catch` plus an allowance check as the fix, and with the warning that a bare empty `catch` hides expired-signature errors.
- **1271 replay across accounts.** Alchemy disclosed that many smart accounts' `isValidSignature` validates only an owner's signature over a hash, so one owner's signature is valid on all their accounts; Permit2-style and some order-signing flows were affected (Disclosure: Alchemy ERC-1271 signature replay, 2023-10).
- **Academic base rate.** An analysis of 1,419 audit reports found 108 with signature replay descriptions in five classes, so "missing chain/contract/nonce binding" is among the most reported crypto bugs (arXiv 2511.09134).
- **Order-book fills with partial amounts or user-chosen validators** are not in a source I read in detail; treat the Seaport rows above as audit-checklist items, not cited findings.
