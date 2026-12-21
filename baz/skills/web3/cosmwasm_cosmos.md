---
name: cosmwasm_cosmos
description: CosmWasm contract and Cosmos SDK chain auditing — missing sender/admin checks, reply and submessage handling, migrate admin, IBC hooks and packet callbacks, Uint128/Decimal rounding, storage key collisions, bech32 address normalization; chain-level ABCI panics, non-determinism, ante handler bypass, IBC denom/channel spoofing, module account sends, gas metering — with cw-multi-test and Go keeper-test PoCs
---

# CosmWasm and Cosmos SDK Chains

Two layers, two bug families. **Contracts** (Rust, CosmWasm) fail like any message-passing system:
unchecked `info.sender`, wrong message ordering, unvalidated addresses, rounding. **Chains** (Go, Cosmos SDK + CometBFT)
fail differently: a panic or error in a Begin/EndBlocker halts every validator, non-determinism splits consensus, and a custom
ante handler or IBC middleware can be bypassed. Related: `web3/access_control_initialization`, `web3/amm_dex_math`,
`web3/token_integration` (token quirks), `web3/solana_programs` (account validation analogy), `web3/web3_offchain`.

Real when: funds can be stolen/minted/locked, or the chain can be halted/forked by an unprivileged message. Noise when: the
requirement needs governance/admin to act maliciously, only the caller's own funds are at risk, or a panic is recovered in message
handling (message-handler panics roll back; BeginBlock/EndBlock/PreBlock ones do not).

## Where it hides

- CosmWasm: DEXes/AMMs (Astroport-style), lending/vaults, staking/reward/vesting, CW20/CW721 wrappers, cross-chain/IBC apps (ICS-20 wrappers, ICA), governance/DAO (cw-dao), multisigs.
- Chain code: custom modules (`x/`), bridge modules, ante-handler decorators, `PreBlocker`/`BeginBlocker`/`EndBlocker`, `PrepareProposal`/`ProcessProposal`, vote extensions, IBC middleware (ibc-hooks, packet-forward, rate limits), wasm bindings (Stargate/Any/custom queries).
- Forks of Ethermint/Evmos/Cronos-style EVM chains and chains embedding wasmd.

## Detection

### CosmWasm code smells

```bash
rg -n "pub fn execute|fn execute_" src/                      # every entrypoint; list the auth for each
rg -n "info\.sender|info\.funds|must_pay|one_coin|may_load" src/
rg -n "deps\.api\.addr_validate|Addr::unchecked|addr_canonicalize|String" src/   # unchecked addresses
rg -n "reply\(|SubMsg|reply_on|reply_always|ReplyOn|REPLY_ID|msg\.id" src/
rg -n "migrate|set_contract_version|cw2::" src/              # migrate guards
rg -n "Uint128|Decimal|Uint256|checked_|saturating_|mul_floor|mul_ceil|multiply_ratio" src/
rg -n "Map::new|Item::new|\"[a-z_]*\"" src/state.rs          # namespace collisions
rg -n "ibc_packet_|ibc_channel_|ibc_.*callback|IbcMsg::|ibc_timeout" src/
rg -n "CosmosMsg::Stargate|CosmosMsg::Any|QueryRequest::Stargate|Custom" src/
rg -n "unwrap\(\)|expect\(|\[.*\]|panic!|unreachable!" src/  # panics in contracts abort tx; fine, but not in sudo/hooks
```

Checks per entrypoint: who may call (`info.sender` vs stored admin), what funds are required (`info.funds` is attacker-chosen:
verify denom, exactly-one-coin, and amount), whether addresses are validated and normalized, and whether the state transition
is atomic with its submessages.

### Signal -> meaning (contracts)

| Signal | Meaning |
|---|---|
| `execute` arm with no `info.sender == admin/owner` check, mutating config | privilege escalation or config takeover |
| `info.funds` ignored or `info.funds[0]` indexed without denom/length check | free mint/credit: attacker attaches a junk denom or nothing |
| `reply` that does `match msg.id { _ => ... }` or never checks `msg.id` | wrong submessage's result drives state; confused-deputy |
| `reply_on_success` but state changed before submessage and not reverted on failure | partial state: failure leaves bookkeeping updated, funds unmoved |
| `SubMsg::reply_always` and error swallowed | transfer failed silently; accounting assumes success |
| `migrate` callable w/o checking contract admin or version | anyone w/ code-id rights re-initializes; also missing `cw2` version check allows downgrade |
| `Addr::unchecked(user_str)` stored/compared | uppercase/lowercase bech32 variants bypass lists and duplicate keys |
| Two `Map::new("balances")`/same prefix for different types | storage key collision |
| `Decimal::from_ratio(a,b)` with `b == 0` or floor where ceil needed | panic or rounding in user's favor |
| IBC callbacks (`ibc_packet_timeout/ack`) that mutate state without verifying the packet originated here | spoofed ack/timeouts double-credit |
| Stargate/Any message built from user bytes | dispatch of arbitrary SDK msgs from the contract's account |

### Real vs false positive

Check the deployed instantiation: an `admin` set to a DAO/multisig makes migrate checks sound; a `None` admin makes `migrate` impossible. A missing check that is
enforced by the chain (e.g. wasmd only lets the contract admin send `MsgMigrateContract`) is fine; the contract-level `migrate` still needs the right state migrations.
`execute` panics are safe (tx reverts); `sudo`, `ibc_*`, and `reply` failures can be non-reverting depending on `ReplyOn`.

## Exploitation (contracts)

### 1. Missing sender/admin checks and info.funds

```rust
// VULNERABLE: anyone can change the owner
ExecuteMsg::UpdateConfig { owner } => { CONFIG.update(deps.storage, |mut c| -> StdResult<_> { c.owner = deps.api.addr_validate(&owner)?; Ok(c) })?; Ok(Response::new()) }
// FIXED
ensure_eq!(info.sender, CONFIG.load(deps.storage)?.owner, ContractError::Unauthorized {});
```

Deposit logic: `info.funds` can contain several coins or the wrong denom. Use `cw_utils::must_pay(&info, "uatom")?` or `one_coin`.
Also check "duplicate coin" and "zero amount" edge cases, and that CW20 `Receive` hooks verify `info.sender == the cw20 contract` (any contract can call `Receive`).

### 2. Reply / submessage handling

```rust
// VULNERABLE: reply trusts msg.id loosely and assumes success data
fn reply(deps: DepsMut, _env: Env, msg: Reply) -> StdResult<Response> {
    let res = msg.result.into_result().map_err(StdError::generic_err)?;
    PENDING.remove(deps.storage);          // cleared even for unrelated id
    ...
}
```

Cases: (a) multiple submessages sharing a reply id (use distinct constants and `match`); (b) intermediate state in a global `PENDING` item overwritten by
nested/parallel calls — re-entrancy-by-submessage; (c) `reply_always` that treats failure as success; (d) gas-limit submessages that fail to consume expected gas;
(e) order assumptions: `messages` run after the main execution and revert together, but `reply` runs inside the same tx before later messages. CosmWasm has no classic
callbacks into the caller within one call, but token hooks, CW20 `Send`, IBC and submessages do re-enter.

### 3. Migrate and admin

`migrate` should be admin-gated by the chain, verify `cw2::get_contract_version` (right contract name, version greater), and run explicit state migrations.
A new code-id with an incompatible storage layout corrupts `Item`/`Map` reads. Also: an admin of `None` vs a leaked admin key; `update_admin` single-step.

### 4. IBC hooks and packet handling

- Verify channel/port in `ibc_channel_open/connect`, ordering (ordered vs unordered), and version string; reject unexpected counterparty ports.
- Ack/timeout handlers must correlate with a stored in-flight packet (sequence + channel) and run exactly once. Duplicate processing double-refunds.
- ICS-20 wrappers: the `denom` in the packet is `transfer/<channel>/<denom>` path-prefixed; a token arriving on a malicious chain's channel can carry a lookalike denom. Never key trust on the bare base denom; key on the full IBC hash/port-channel path.
- ibc-hooks/wasm hooks: callbacks executed on receive; a hook's `OnTimeout` can recursively execute in vulnerable ibc-go versions (see Tells).

### 5. Rounding and `Uint128` / `Decimal`

CosmWasm `Uint128` ops `+ - *` panic on overflow/underflow (tx aborts; fine) — but `checked_*` and `saturating_*` variants hide it, `multiply_ratio` floors,
`Decimal` has 18 decimals so `Decimal::from_ratio(a,b)` truncates. Share-based vaults reproduce the ERC-4626 inflation bug (first depositor, donation by `BankMsg::Send`) — see
`web3/vault_share_accounting`. Mixed-decimal assets (6 vs 18) in price math; `u128 as u64` casts with `as` truncate silently; `Uint256` downcasts via `try_into`.
Fee on zero/dust amounts rounding to 0 (free swaps). Rounding direction: shares minted floor, shares burned ceil, fees ceil.

### 6. Storage key collisions and address normalization

`Map<&str, _>` keys are raw bytes: concatenated composite keys (`format!("{}{}", a, b)`) collide ("1","10" vs "11","0"). Reuse of an `Item`/`Map` namespace string across types corrupts data.
Bech32 addresses are valid in lowercase or uppercase; `Addr::unchecked` or comparing raw strings lets `COSMOS1…` bypass a blocklist, create duplicate pool keys, or lock CW20 sent to the uppercase form. Always `deps.api.addr_validate` (patched in modern wasmd to normalize) and compare `Addr`.

### 7. Other contract checks

Query-after-write consistency, `BankMsg::Send` to a blocked/module address failing the whole message, CW20 allowance expiry, `Expiration` units (height vs time), `unwrap()` on user-controlled data in `sudo` (chain-called, panics there can halt), unbounded iteration over `Map::range` (gas DoS), and cross-contract queries returning stale data.

## Exploitation (Cosmos SDK chains)

### Panics and errors in unprotected hooks

Messages run under `runMsgs` with recover, so a panic reverts only that tx. **`PreBlocker`, `BeginBlocker`, `EndBlocker` (and some ABCI handlers) are not protected**:
an error or panic halts the chain. Attack: make state that trips the hook — a recipient equal to a blocked address making `SendCoinsFromModuleToAccount` error in a bridge hook, division by zero in reward math, an unbounded loop. Hunt:
`rg -n "func .*(BeginBlock|EndBlock|PreBlock)" x/` then trace every `return err`, `panic`, `MustXxx`, `sdk.MustNewDecFromStr`, `.Quo(` where the divisor is user-influenced.

### Non-determinism

Go map iteration, `time.Now()`, floating point, `rand`, goroutines, reading local files/env, unordered `range` over `map` that builds events/state. Validators disagreeing on app hash = chain halt.
Hunt: `rg -n "range .*map\[|time\.Now|math/rand|float64|go func" x/ app/`. Real finding shape: iteration over a Go map to build commit info or emit ordered state.

### Ante handler bypass

Order matters: a custom decorator that checks balance before a fee-deducting decorator, or messages routed to the wrong ante chain (e.g. EVM tx without the extension option going through the non-EVM chain), lets fees be skipped. Nested messages (`MsgExec`, authz, `MsgSubmitProposal`
containing messages, wasm `Stargate`/`Any` messages) can bypass per-message checks that only inspect top-level messages (blocklists, min-commission, gas rules). Check every decorator against every way a message can be wrapped.

### IBC denom and channel spoofing

Trust is per (port, channel), not per base denom. Look for code that accepts a denom `uatom` without the `ibc/` hash check, parses the denom path by string, or lets a counterparty chain mint under a chosen path.
Channel-opening handlers that don't restrict counterparty ports; middleware that routes by channel id string without escaping; ICS-20 receive that accepts packets where source chain == destination chain (Huckleberry shape).

### Module account sends and blocked addresses

`SendCoins` to a module account blocked by `BlockedAddrs` returns an error; a `SendCoinsFromModuleToModule` in a hook with attacker-chosen recipient halts. Minting to a module that can't receive, burning from an account with locked coins, and vesting accounts (locked vs spendable) also bite.

### Gas metering

CosmWasm gas is converted from Wasm gas to SDK gas (multiplier); queries and `Stargate` calls may be undercharged, giving CPU-DoS. Gas-less paths (`sudo`, hooks, begin/end block) must be bounded. Custom `GasMeter` handling in ante: infinite gas meter in `PrepareProposal` or `CheckTx` vs `DeliverTx` mismatch is an attack surface. Look for loops over user-sized collections inside paid-for-by-chain code.

### Consensus-handler mismatches

`PrepareProposal` must produce what `ProcessProposal` accepts; over-validation causes liveness loss, under-validation admits invalid data. Vote extensions: `ExtendVote`/`VerifyVoteExtension` must match what proposals inject; late precommits skip verification.

### Escalation

Missing check -> config takeover -> drain; reply confusion -> mint/duplicate credit; IBC spoof/double-ack -> drain escrow; ante bypass -> fee theft or censorship-resistant spam; hook panic -> chain halt (Critical on most chain programs); non-determinism -> chain split.

## Variants and edge cases

- CosmWasm 1.x vs 2.x: `Addr` handling, `Binary`/`Empty` types, capability names (`cosmwasm_1_x`, `cosmwasm_2_x`), `Coin`/`Uint256` helpers; `cosmwasm-std < 2.2.0` had a capability-validation bypass (CVE-2025-25500).
- wasmd versions: IBC channel open error handling advisory (GHSA-79xg-q4qm-7v9w), address-normalization patch; upgrade of host changes contract semantics.
- SDK versions: `PreBlocker` introduced 0.47; ABCI++ in 0.50 (vote extensions); module `Msg` service Any-unpacking (`cosmos-sdk/types/tx`) reduces but does not remove nested-message bypasses.
- EVM-on-Cosmos chains (Ethermint family): two tx types, two ante chains; check refund and fee paths.

## Tooling in Baz's sandbox

Installed: `cargo`/`rustc`, `semgrep`/`opengrep`/`ast-grep`, `govulncheck`, `z3`. Not installed: wasmd, `cosmwasm-check`, `cargo-generate`, `cw-orchestrator` and a `wasm32-unknown-unknown` target (see missing list).

```bash
cargo test                       # cw-multi-test unit tests in the target repo
cargo clippy -- -D warnings
cargo audit                      # if installed
govulncheck ./...                # Go chain code: known-vulnerable deps (cosmos-sdk, ibc-go, wasmd, cometbft)
semgrep --config p/golang x/     # plus custom rules for map iteration / time.Now
rg -n "range .*map\[|time\.Now|panic\(|Must" x/ app/
```

### Local test harness (equivalent of the Foundry PoC)

cw-multi-test PoC (Rust, no chain needed):

```rust
use cw_multi_test::{App, ContractWrapper, Executor};
use cosmwasm_std::{coins, Addr};
#[test]
fn attacker_updates_owner() {
    let mut app = App::default();
    let code = app.store_code(Box::new(ContractWrapper::new(execute, instantiate, query)));
    let admin = Addr::unchecked("admin");
    let c = app.instantiate_contract(code, admin.clone(), &InstantiateMsg{..}, &[], "pool", Some(admin.to_string())).unwrap();
    let attacker = Addr::unchecked("attacker");
    app.execute_contract(attacker.clone(), c.clone(), &ExecuteMsg::UpdateConfig{ owner: attacker.to_string() }, &[]).unwrap();
    // assert attacker is now owner / balances moved
}
```

Add funds with `app.sudo(SudoMsg::Bank(BankSudo::Mint{..}))` and use `execute_contract(.., &coins(100, "junk"))` to test denom confusion. For reply/IBC, `cw-multi-test` supports submessages; IBC needs `cw-multi-test`'s IBC modules or the target's `ibc-test-tube`/`osmosis-test-tube` if available. For Go chain bugs: a keeper test with `simapp`/`testutil` that sends the malicious message and calls `app.BeginBlocker(ctx)`, expecting a panic or error, is the equivalent PoC. Run only locally, never against a live chain (`wasmd` localnet or `osmosisd` local if one is supplied).

## Proof standard and triage

- Contract bugs: a passing multi-test that moves funds or takes ownership, with the exact `ExecuteMsg` JSON. Chain bugs: a unit/integration test showing the halt, split, or bypass; for a halt, the minimum transaction/state and which hook panics.
- Chain programs (Immunefi, HackerOne chain targets, Cosmos/Osmosis/Sei style) rate chain halt, consensus split and fund theft as Critical; contract programs use funds-at-risk. Chain-halting by privileged validators/governance is generally out of scope.
- Common invalid reasons: needs admin/governance, requires contract admin to migrate maliciously, testnet-only, already-patched version in the program's pinned dependency, out-of-scope wasm/IBC component, theoretical non-determinism with no demonstrated divergence.

## Tells from real findings

- Cosmos ICS-23 "Dragonberry" (Oct 2022): the spec lacked a soundness definition, so a forged proof of absence/existence could be accepted; forged IBC timeouts escalated to ICS-20 double-spend (potentially iteratively draining escrow); no funds lost; patch added structural validation of IAVL proofs. Trick: audit proof verification against the *spec*, not only the code. (Cosmos Forum, "Dragonberry and Elderflower retrospective")
- BNB Chain (Oct 2022, ~$566M): an IAVL range-proof validation bug (distinct from Dragonberry) let forged proofs mint funds out of the bridge. Trick: light-client/proof verifiers on bridges are the highest-value targets. (Incident: BNB Chain Token Hub, 2022-10-06, ~$566M; Halborn "Explained")
- ibc-go ibc-hooks (ASA-2024-007, Apr 2024): `OnTimeout` callback logic could be executed recursively on CosmWasm-enabled chains using the ibc-hooks middleware around ICS-20 transfer, allowing escrow loss or unexpected minting; rated critical (CVSS 9.1 per Wiz). Trick: any middleware callback that runs contract code must be single-shot. (GHSA-j496-crgh-34mx)
- "Huckleberry" IBC bug (GO-2023-1860): in relays where the source chain is also the destination chain, arbitrary state transitions could be triggered. Trick: test self-loop channel cases. (Go vulndb GO-2023-1860, via search summary; details unverified beyond the advisory text)
- CosmWasm bech32 case bug (Halborn zero-day): uppercase bech32 addresses bypassed lowercase-assuming checks — blocklists, duplicate pools, CW20 locked at uppercase address; fixed in `addr_validate`. Trick: test every address input with uppercase. (Halborn, "discovers zero day vulnerability in CosmWasm")
- CosmWasm advisory 2023-003: host `write_to_contract` called the contract-supplied `allocate`, which could re-enter the host repeatedly and exhaust its stack. Trick: Wasm host-function boundaries. (Oak/OtterSec "Cosmos security: an otter's guide", citing JumpCrypto)
- Cronos fee theft: `MsgEthereumTx` without the Ethereum extension option was routed to non-Ethereum ante handlers so fees were not collected. Trick: check ante-chain routing on every tx variant. (OtterSec "Cosmos security: an otter's guide")
- mezo-org/mezod bridge: attacker set the recipient to a blocked address so `SendCoinsFromModuleToAccount` errored inside `PreBlocker` and halted the chain. Trick: any module send in a block hook with attacker-influenced recipient. (OtterSec "Cosmos security: an otter's guide")
- seda-chain / Babylon consensus handlers: `PrepareProposal` injected vote extensions without matching `VerifyVoteExtension` rules; a proposal larger than `MaxTxBytes` was rejected by CometBFT. Trick: compare Prepare vs Process rules line by line. (OtterSec "Cosmos security: an otter's guide")
- Babylon Genesis Chain, Critical: CosmWasm Stargate/Any messages bypassed AnteHandler checks. Trick: nested-message wrappers skip top-level-only checks. (Zellic, Babylon Genesis Chain assessment; title confirmed via search, page itself returned 403 so details unverified)
- Nibiru, Critical: sender not checked for Wasm messages in the `x/wasm` binding exec layer. Trick: bindings that accept a sender field from the contract instead of deriving it. (Zellic, Nibiru assessment; title confirmed via search, page returned 403, details unverified)
