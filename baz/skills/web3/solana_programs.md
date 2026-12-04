---
name: solana_programs
description: Solana (Rust/Anchor) program auditing — account validation gaps (owner, signer, PDA seeds, type cosplay), CPI and arbitrary program invocation, arithmetic, closing accounts and reinitialization, token-2022 quirks — with LiteSVM/solana-program-test PoCs
---

# Solana Programs (Rust / Anchor)

On Solana, every account a program touches is passed in by the caller. Most
critical bugs are **missing validation of an account**: the attacker passes an
account they control where the program expected a trusted one.

## Tooling

Neither `solana` nor `anchor` is in the sandbox. Read-only work needs only the
JSON-RPC API:

```bash
RPC=https://api.mainnet-beta.solana.com
curl -s $RPC -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["<ACCOUNT>",{"encoding":"base64"}]}'
curl -s $RPC -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getProgramAccounts","params":["<PROGRAM_ID>",{"encoding":"base64","dataSlice":{"offset":0,"length":0}}]}' | jq '.result | length'
```

For local PoCs install the official toolchain (this runs vendor install scripts;
do it only for a program you are actively testing):

```bash
sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"      # solana CLI
cargo install --git https://github.com/coral-xyz/anchor avm --locked && avm install latest && avm use latest
# PoC harnesses: litesvm (fast, in-process) or solana-program-test; Trident for fuzzing
solana program dump -u m <PROGRAM_ID> prog.so                       # deployed bytecode
solana account -u m <ACCOUNT> --output json                         # live account state
```

Source: the program's repo at the deployed hash (verify with `solana-verify` /
OtterSec verified builds) or IDL (`anchor idl fetch <PROGRAM_ID> -u m`).

## Vulnerability classes

| Class | Cue (native / Anchor) | Exploit |
|---|---|---|
| Missing signer check | `AccountInfo` authority without `is_signer` check; Anchor `AccountInfo`/`UncheckedAccount` instead of `Signer` | act as any authority |
| Missing owner check | account data deserialized without checking `account.owner == program_id` (or token program) | pass a fake account you created with crafted data |
| Type cosplay | two account types with same layout, no discriminator check (native) | pass account of type A where B expected |
| PDA seed / bump issues | seeds not including the user key; `find_program_address` result not compared; non-canonical bump accepted | access/modify another user's PDA, create colliding PDAs |
| Arbitrary CPI | `invoke` with a program id taken from accounts without checking it equals the expected program (e.g. token program) | substitute a malicious program that "transfers" nothing but returns success |
| Account confusion between instructions | same account passed twice (`from == to`), mutable aliasing | double counting |
| `has_one` / `constraint` missing in Anchor | vault's `authority` not tied to the signer | withdraw from others' vaults |
| Reinitialization | `init_if_needed`, or native init without "already initialized" flag | overwrite authority on an existing account |
| Closing accounts | lamports zeroed but data/discriminator not cleared, account revived in same tx | reuse closed account state |
| Arithmetic | `+ - *` on u64 in release builds wraps unless `overflow-checks = true` in Cargo profile; `as` casts truncate | inflate balances |
| Rounding | share/price math in favour of the user | dust extraction / inflation (see `web3/defi_exploits`) |
| Oracle | Pyth/Switchboard price without confidence/staleness/status checks; wrong feed account not validated | mispriced collateral |
| Token-2022 extensions | transfer fees, transfer hooks, confidential transfers, permanent delegate, non-transferable | accounting by amount instead of delta; hooks reentering |
| Sysvar spoofing | instructions sysvar not checked to be the real sysvar (Wormhole 2022 class) | fake signature verification |
| Remaining accounts | `ctx.remaining_accounts` iterated without validation | inject arbitrary accounts |

## PoC (LiteSVM sketch)

```rust
// tests/exploit.rs — load the deployed .so and live accounts, then run the attack ix
use litesvm::LiteSVM;
use solana_sdk::{signature::Keypair, signer::Signer, transaction::Transaction};

#[test]
fn exploit() {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, "prog.so").unwrap();
    // svm.set_account(vault_pubkey, account_dumped_from_mainnet);   // copy live state
    let attacker = Keypair::new();
    svm.airdrop(&attacker.pubkey(), 10_000_000_000).unwrap();
    let ix = build_malicious_ix(&attacker.pubkey() /* , fake accounts */);
    let tx = Transaction::new_signed_with_payer(&[ix], Some(&attacker.pubkey()), &[&attacker], svm.latest_blockhash());
    svm.send_transaction(tx).unwrap();
    // assert attacker token balance increased / victim vault decreased
}
```

Dump live accounts with `solana account -u m <pubkey> --output json-compact` and
load them so the PoC runs against real state.

## Proof standard

- Test harness reproducing the instruction sequence against deployed bytecode + live account state, with balances before/after for attacker and victim.
- Never send transactions to mainnet; devnet only if you deploy your own copy.

## Anti-patterns

- Upgrade-authority centralization reports.
- Overflow claims when `overflow-checks = true` is set in the release profile.
- Findings that require the victim to sign a malicious transaction (phishing).
