---
name: account_abstraction_wallets
description: Smart-contract wallets and account abstraction — ERC-4337 (validateUserOp, gas-field signing, paymaster deposit draining and postOp griefing, factory/initCode front-running, nonce keys, storage rules), ERC-7579 modules, Safe modules/guards/fallback handlers (delegatecall, guard bypass), session keys and permission scoping, ERC-1271 replay, EIP-7702 delegation risks — with Foundry PoCs
---

# Account Abstraction and Smart Wallets

A smart wallet is custody code. Bugs are usually: someone other than the owner can make the
account execute, a signature is valid somewhere it should not be, a sponsor/bundler can be
made to pay for nothing, or an account is initialised/deployed with the wrong owner. Funds at
risk are the wallet's assets (Critical) or the paymaster's deposit (High/Medium); pure gas
griefing of a bundler is usually Low/Informational.

## Where it hides

| Component | Bug-prone surface |
|---|---|
| Account (4337) | `validateUserOp`, `execute/executeBatch`, `isValidSignature`, `initialize`, `upgradeTo`, module install/uninstall |
| Paymaster | `validatePaymasterUserOp`, `postOp`, token pricing, deposit/stake handling, signature of sponsorship |
| Factory | `createAccount`, `getAddress`, salt derivation, `initCode` handling |
| Aggregator | `validateSignatures`, `aggregateSignatures` |
| ERC-7579 modules | validators, executors, hooks, fallback handlers; `onInstall/onUninstall`, module type confusion |
| Safe | `execTransaction`, modules (`execTransactionFromModule`), guards (`checkTransaction/checkAfterExecution`), fallback handler, `setup` delegatecall |
| Session keys | permission struct (target, selector, value, spend limit, time window), enforcement per call vs batch |
| EIP-7702 | authorization tuples, delegated implementation storage/initialisation, `tx.origin`/`extcodesize` assumptions |

## ERC-4337 detection

1. **Entrypoint-only execution.** `execute`, `executeBatch`, `validateUserOp`, `postOp`, module install: must require
   `msg.sender == entryPoint` (or the account itself / an authorised executor). Grep: `function execute|onlyEntryPoint|_requireFromEntryPoint`.
2. **Signature covers the whole op.** Use the `userOpHash` supplied by the EntryPoint; it includes gas fields,
   nonce, entrypoint address and chainId. If the account hashes only `callData` (or builds its own hash), gas
   fields (`preVerificationGas`, `verificationGasLimit`, `maxFeePerGas`, paymaster data) are attacker-malleable.
   Custom hashes that omit `block.chainid` give cross-chain replay (intentional only for chain-agnostic designs).
3. **`validateUserOp` return value.** Must return 1 (`SIG_VALIDATION_FAILED`) on bad sig, not revert/ignore; packed
   `validAfter/validUntil/aggregator` bits decoded correctly; `missingAccountFunds` paid to `msg.sender`. Returning 0 on an
   `ecrecover` that yields `address(0)` is a total takeover.
4. **Stateless validation.** The EntryPoint validates every op in a bundle before executing any; `validateUserOp` that writes
   storage (cached signer, counters) can be overwritten by a later op's validation. Also ERC-7562 storage/opcode rules —
   violating accounts get censored by public bundlers (availability, not theft).
5. **Nonce.** Nonce is `key(192) | seq(64)`. Accounts that use `getNonce(address,0)` only or reuse a key for independent flows
   cannot parallelise; modules that keep their own nonce in `userOp.nonce` key bits must not collide with other validators' keys.
6. **Reverts don't refund.** Once validation passes, the account (or paymaster) pays for gas even if execution reverts.
7. **Factory.** The CREATE2 salt must depend on the owner and install-time config; `createAccount` must be idempotent
   (return the existing account, not revert) and `initialize` must be one-shot and not callable on the implementation.
8. **Upgrade/self-call.** `upgradeTo`/`installModule`/`setOwner` must be `onlySelf` or `onlyEntryPoint`-with-owner-auth,
   not "anyone via execute through a module".

### Paymaster
| Mechanism | Bug |
|---|---|
| Post-execution ERC-20 charge in `postOp` | user revokes allowance between simulation and `handleOps`; `postOp` reverts, EntryPoint still pays the bundler from the paymaster deposit → deposit drained (griefing/theft by a malicious bundler) |
| Prefund based on declared gas limits | EntryPoint charges a 10% penalty on unused execution gas; inflated gas limits drain the paymaster beyond what it charges the user |
| Shared deposit pool, no per-user cap | one sponsored sender burns the pool; add per-sender limits/escrow |
| Sponsorship signature without `chainid`/`paymaster address`/`validUntil` | replay across chains or time; or the opposite — account hash replayable across chains while paymaster signature is chain-bound |
| Price oracle for token→ETH stale/manipulable | pay in worthless token |
| `postOp` refund `actualGasCost` mismatch vs validation estimate | refund > charged (owner-exploitable mismatch) |
| EntryPoint version changes (0.6 → 0.7/0.8) | patterns safe on 0.6 (post-op charging) are unsafe on 0.7 — check `PackedUserOperation` and `postOp` semantics |
| `withdrawTo`/`withdrawStake` unprotected | anyone drains the deposit/stake |

### Signature aggregation and ERC-1271
- `isValidSignature(hash, sig)` over a raw hash not bound to the account → replay across accounts of the same owner and across chains.
  Wrap in EIP-712 (`verifyingContract`, `chainId`) or `hash = keccak(accountAddr, chainid, hash)` (the Solady/Coinbase "replay-safe hash").
- Return exactly `0x1626ba7e`; do not return truthy on empty/short signature; handle ERC-6492 (counterfactual) wrappers carefully:
  an attacker-supplied factory call inside a 6492 signature is arbitrary code execution in the verifier context.
- Multisig/aggregated signatures: signer-sort/dup checks as in `web3/signature_replay`.

## Safe (Gnosis) detection
- **Modules** can execute with the Safe's full authority and bypass owner thresholds. Any `enableModule` reachable by non-owners, or a
  module with its own weak auth (anyone can call `executeFromSafe`), is takeover. Modules enabled through `setup` `to/data` delegatecall run arbitrary code at setup.
- **Delegatecall**: `execTransaction(..., operation=DelegateCall)` into a contract can rewrite any slot, including the guard, modules mapping, threshold
  and owners. A guard that blocks delegatecall only for some targets is bypassable by delegatecalling a helper that clears the guard slot.
  Zero-trust: `delegatecall` allowed only to an allowlist of audited targets (MultiSend/MultiSendCallOnly; `MultiSend` itself is delegatecalled by design).
- **Guards**: `checkTransaction` before, `checkAfterExecution` after. Does the guard also apply to module transactions (`ModuleGuard`, Safe ≥ 1.5)?
  On older Safe versions module calls skip the transaction guard — a policy enforced only in the guard is bypassed through any enabled module.
  Guards that revert on valid txs can brick the Safe (no recovery without the guard-removal tx passing the guard itself).
- **Fallback handler**: set via `setFallbackHandler`; `isValidSignature`/ERC-1271 from the handler (CompatibilityFallbackHandler) uses `signMessage` and
  message hashes; a malicious/broken handler receives calls with the original `msg.sender` appended — handlers that trust that suffix without caller check are spoofable.
- **Return values**: `execTransactionFromModule` returns `bool success`; integrators that ignore it believe an action happened.
- **Signature types** (`v==0` contract sig, `v==1` approved hash, `v>30` eth_sign): contract-signature `s` points into the signature blob — validate offsets.
- **Nonce/safeTxHash** domain includes chain id and Safe address (v1.3+); old clones/forks with `chainId` omitted can replay.

## ERC-7579 modular accounts
- Module type confusion: a module installed as validator but also callable as executor/hook; `onInstall` with attacker-chosen data.
- `uninstallModule` leaves storage (re-install keeps stale permissions) or reverts in `onUninstall` → module cannot be removed (permanent bad module).
- Fallback handlers selectors: a module registered for a selector that collides with account admin functions (e.g. `execute`) gets the account's `msg.sender` context.
- Hooks (pre/post execution) that can be disabled by the very call they are meant to guard.
- Executors with `executeFromExecutor`: check batch mode/call type decoding (single/batch/delegatecall) — delegatecall mode must be restricted.
- ERC-4337 + 7579 validators selected by `nonce` key: a validator's signature may be accepted for the wrong account if the validator doesn't bind `msg.sender`.

## Session keys and permission scoping
- Permission checked per top-level op but the op is a batch → inner calls unchecked. Require per-call enforcement.
- Selector allowlist without target allowlist (or vice-versa); allowed `approve`/`transfer` spender not bound; `delegatecall` allowed.
- Value limits compared with `msg.value` instead of the inner call's value; spend limit not decremented on revert/reset windows; `validUntil` = 0 interpreted as "never expires".
- Session key can call the account itself (`installModule`, `setOwner`, `upgrade`) → privilege escalation. Permission must exclude `address(this)`.
- Revocation must be effective in the same block (no cached permission), and survive account upgrade.

## EIP-7702 (EOA delegation)
- Account code is chosen by the EOA owner by signing an authorization tuple `(chainId, address, nonce)`. chainId `0` is valid on every chain — wallets
  that sign chain-agnostic authorizations enable replay; delegation target must be audited and chain-checked.
- Delegated implementation `initialize()` callable by anyone before the owner sets it → attacker front-runs and becomes owner/trusted entrypoint. Safe pattern: only `msg.sender == address(this)`
  once, or sign-the-init-data and bundle with the type-4 transaction.
- Storage is NOT cleared on re-delegation; implementation storage layouts must use ERC-7201 namespaced slots, else storage confusion between implementations.
- Protocol side: `tx.origin == msg.sender`, `extcodesize == 0`, `isContract` as EOA proof are no longer sound; ERC-721/1155 `onReceived` hooks fire for delegated EOAs; `transfer()`/2300 gas to delegated EOA may revert.
- Sweeper/phishing patterns: one signed delegation to a malicious contract gives it permanent control. Real losses are mostly user-side; for protocols, report broken EOA assumptions only with a reachable fund-loss path.
- ERC-1271 for delegated EOAs: signatures from the EOA key still validate via `ecrecover` AND the delegate's `isValidSignature` can approve something else — decide which one the protocol trusts.

## Exploitation shapes (minimal)
```solidity
// vulnerable: signature over callData only; gas fields unsigned
function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missing) external returns (uint256) {
    bytes32 h = keccak256(op.callData).toEthSignedMessageHash();
    return ECDSA.recover(h, op.signature) == owner ? 0 : 1;   // bundler can inflate preVerificationGas, replay on other chains
}
// fixed: use the EntryPoint-provided userOpHash (includes gas, nonce, entrypoint, chainId)
function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missing) external onlyEntryPoint returns (uint256) {
    if (ECDSA.recover(userOpHash.toEthSignedMessageHash(), op.signature) != owner) return 1;
    if (missing != 0) { (bool ok,) = payable(msg.sender).call{value: missing}(""); ok; }
    return 0;
}
```
Other shapes: unprotected `execute` (anyone drains); factory with owner-less salt (attacker deploys the counterfactual address with their own
`initialize` before the victim's first op, victim funds pre-sent to the address are taken); `initialize` on the implementation then `selfdestruct`/delegatecall (pre-Dencun);
paymaster `postOp` revert loop; guard bypass via module/delegatecall; session key escalating to `installModule`.

## Foundry PoC template
```solidity
// forge test --fork-url $RPC --fork-block-number N -vvv ; EntryPoint v0.7 at 0x0000000071727De22E5E9d8BAf0edAc6f37da032
import "forge-std/Test.sol";
contract AAExploit is Test {
    IEntryPoint ep = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    function test_counterfactualTakeover() public {
        address victim = makeAddr("victim"); address attacker = makeAddr("attacker");
        address predicted = factory.getAddress(victim, 0);        // victim's expected account
        deal(address(token), predicted, 1_000e18);                 // victim pre-funds the counterfactual address
        vm.prank(attacker);
        address a = factory.createAccount(attacker, 0);            // salt ignores owner => same address
        assertEq(a, predicted);
        vm.prank(attacker); IAccount(a).execute(address(token), 0, abi.encodeCall(IERC20.transfer, (attacker, 1_000e18)));
    }
    function test_paymasterPostOpDrain() public {
        uint256 d0 = ep.balanceOf(address(paymaster));
        // user: approve in simulation, revoke before handleOps; bundler (this) submits with high maxFeePerGas
        // handleOps([op], payable(bundler)); assert deposit decreased with no tokens collected
    }
}
```
Signature PoCs: sign with `vm.sign(pk, hash)` and replay the same bytes on a second `vm.createSelectFork` / `vm.chainId(other)`; for Safe use a deployed Safe proxy
via `SafeProxyFactory` on the fork, enable a module with `vm.prank(address(safe))` and show the guard is not consulted.

## Variants and edge cases
- EntryPoint v0.6 vs v0.7/v0.8 (packed userOp, `postOp` modes, EIP-712 userOpHash in 0.8); the `UserOperation` packing/hash quirks (see Alchemy's packing write-up).
- Chains without the canonical EntryPoint or with different gas semantics (zkSync native AA — `web3/l2_rollups`); bundler/paymaster RIP-7560 native AA differences.
- ERC-6492, ERC-7739 (nested typed data for ERC-1271), ERC-7562 validation rules, ERC-7579 vs ERC-6900 module standards differ in hooks/permissions.
- OpenZeppelin/Solady `SignatureChecker` handles EOA+1271; `isValidSignatureNow` consumes gas — griefing with huge `returndata` in malicious wallets (use gas-limited staticcall).

## Tooling in Baz's sandbox
```bash
slither . --detect arbitrary-send-eth,controlled-delegatecall,suicidal,unprotected-upgrade,missing-zero-check
grep -rnE "validateUserOp|validatePaymasterUserOp|postOp|isValidSignature|execTransactionFromModule|checkTransaction|delegatecall|initialize\(|installModule|createAccount|getNonce" src/
forge test --match-test test_counterfactualTakeover -vvv --fork-url $RPC
halmos --function check_onlyEntryPointExecutes          # symbolic access control
echidna . --contract AccountInvariant                   # invariant: only owner/entrypoint changes balances/owners
cast call $FACTORY "getAddress(address,uint256)(address)" $OWNER 0 --rpc-url $RPC
```
No local bundler is bundled: simulate `handleOps` directly against the EntryPoint in Foundry (call `ep.handleOps` as an EOA bundler with `vm.prank`).

## Proof standard and triage reality
- Critical/High: theft of wallet assets, unauthorised owner takeover, drain of paymaster deposit by an unprivileged actor. Show a fork test with before/after balances.
- Medium: gas/fee griefing of a sponsor, DoS of module uninstall, guard brick. Low: needs trusted bundler/malicious owner, or only affects censorship by public bundlers.
- Invalid: "owner can do X" (they own the wallet), module installed by the owner behaving as designed, requires user to sign a malicious 7702 tuple (user-side phishing), simulation-only issues with no on-chain path.
- Check scope: many contests list the reference implementation (e.g. SimpleAccount) as out of scope; dispute severity if a replay needs a signature the product itself hands out.

## Tells from real findings
- Coinbase Smart Wallet / MagicSpend: account userOp hash omitted chain id (for cross-chain replay) while MagicSpend's withdrawal hash includes `block.chainid`, so a replayed sponsored op reverts on the paymaster; the issue page shows it ended as QA because approvals cannot be reused across chains (one search snippet claims the judge raised it to High — unverified) (Code4rena 2024-03 Coinbase #98).
- Autonolas GuardCM: the guard blocked `delegatecall` only when the target was the timelock, so the community multisig could delegatecall a helper that cleared the guard slot and then schedule timelock actions freely; rated high, fix: reject all delegatecall at the top of `checkTransaction` (Code4rena 2023-12 Autonolas #437).
- Paymaster post-execution token charging: if `postOp` reverts (e.g. allowance revoked after simulation) the EntryPoint does not retry and still pays the bundler from the paymaster deposit; unused-gas penalty (10%) is not in prefund math — named examples SEND `TokenPaymaster` and Pimlico `SingletonPaymasterV7`, mitigated off-chain rather than eliminated (OtterSec, "ERC-4337 paymasters", 2025-12).
- Six recurring smart-account mistakes: unprotected execute, signature not covering gas fields, state writes in `validateUserOp` overwritten within a bundle, ERC-1271 replay across accounts/chains, paymaster `postOp` revert drain, and un-gated `initialize` on 7702 accounts (Trail of Bits, "Six mistakes in ERC-4337 smart accounts", 2026-03; generic patterns, no specific audit named).
- Biconomy Nexus factory: `createAccount(initData, salt)` derives the CREATE2 salt from user-supplied data; front-running via a pre-deployed contract was validated, while "attacker hijacks the address" was invalidated because users choose unique salt and initData (Codehawks 2024-07 Biconomy #171 and related; judging was inconsistent across submissions).
- Safe module return value: `execTransactionFromModule` returns a success bool that integrators ignored, filed as low (Cantina Optimism "Safers Safes" report).
- EIP-7702: front-running an unprotected `initialize()` to become the trusted entrypoint/owner, and chainId-0 authorizations replayable on every chain; empirical phishing study counts most observed delegations pointing to malicious contracts (practitioner write-up rya-sge 2026-02; arXiv 2512.12174; IACR ePrint 2026/2060 — preprints, treat as analysis not audit findings).
- ERC-1271 replay was publicised by curiousapple's post-mortem (referenced by Trail of Bits above) — verify EIP-712 domain binding before trusting any wallet signature.
