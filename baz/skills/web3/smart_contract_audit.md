---
name: smart_contract_audit
description: Smart-contract bug hunting for Immunefi/HackerOne/Code4rena-style programs — scoping deployed contracts, keyless source retrieval (Sourcify, Blockscout, Heimdall for unverified bytecode), rebuilding the exact compilation, slither, invariant fuzzing (Foundry, echidna, medusa) and symbolic checks (halmos), and proving every finding with a Foundry mainnet-fork PoC
---

# Smart Contract Audit and Bug Bounty Workflow

Web3 programs pay for **demonstrated loss or lock of funds**, not for code smells.
Every claim comes with a runnable Foundry test on a fork of the live chain that
shows the attacker's balance going up or the protocol's funds becoming stuck.
Read `web3/solidity_vulnerabilities` for the class reference and
`web3/defi_exploits` for economic attacks.

## 0. Tools (all in the sandbox)

Foundry (`forge`, `cast`, `anvil`, `chisel`), `slither`, `echidna`,
`medusa`, `halmos`, `heimdall`, `solc-select`. No API key is needed for any
step below. Public RPCs: `https://ethereum-rpc.publicnode.com`, and
`https://<chain>-rpc.publicnode.com` for base, arbitrum-one, optimism, polygon-bor,
bsc. They rate-limit: pin a block, keep fork tests few, and use `ETH_RPC_URL`
when the operator gave one. Never use a funded key; PoCs use fork-local
addresses only, and nothing is ever broadcast.

## 1. Scope and source

- Program page: in-scope **addresses** and chains, repos and commits, the impact
  table (Critical: direct theft of user funds, permanent freezing, insolvency;
  High: theft of unclaimed yield, temporary freezing; Medium: griefing, DoS; Low:
  promised returns not delivered), out-of-scope list (often oracle manipulation
  with flash loans, 51% attacks, known issues, admin-key risks), and the
  published audits (their findings are known issues).
- **One agent per protocol.** Group its addresses; the shared state between them
  is where bugs are.

Per address, in `/workspace/apps/<protocol>/<address>/`:

```bash
A=0x...; CHAIN=1          # chain id: 1 eth, 8453 base, 10 optimism, 42161 arbitrum, 137 polygon, 56 bsc
# Verified? Name, compiler, and the implementation behind a proxy (Blockscout knows
# every proxy pattern; `cast implementation` only reads the EIP-1967 slot):
curl -s "https://eth.blockscout.com/api/v2/smart-contracts/$A" | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('name'),d.get('is_verified'),d.get('compiler_version'),[i['address_hash'] for i in d.get('implementations') or []])"
# Fastest analysis of a verified contract: slither fetches and compiles it itself
slither "sourcify-$CHAIN:$A" --json slither.json
```

**Rebuild the exact compilation as a Foundry project** (needed for your own
tests and the fuzzers). Sourcify gives every source file and the
compiler settings; files under the developer's absolute paths keep their
relative layout, and import-style paths (`@openzeppelin/...`) get a remapping:

```bash
curl -s "https://sourcify.dev/server/v2/contract/$CHAIN/$A?fields=sources,compilation" > sourcify.json
python3 - <<'EOF'
import json, os
d = json.load(open("sourcify.json")); c = d["compilation"]; s = c["compilerSettings"]
absolute = [k for k in d["sources"] if k.startswith("/")]
root = os.path.commonpath([os.path.dirname(k) for k in absolute]) if absolute else ""
remaps = set(s.get("remappings") or [])
for k, f in d["sources"].items():
    q = os.path.join("src", os.path.relpath(k, root) if k.startswith("/") else k)
    os.makedirs(os.path.dirname(q), exist_ok=True); open(q, "w").write(f["content"])
    if not k.startswith("/"): remaps.add(f"{k.split('/')[0]}/=src/{k.split('/')[0]}/")
opt = s.get("optimizer") or {}
open("foundry.toml", "w").write(
    '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\n'
    f'solc_version = "{c["compilerVersion"].split("+")[0]}"\n'
    f'optimizer = {str(opt.get("enabled", False)).lower()}\noptimizer_runs = {opt.get("runs", 200)}\n'
    f'evm_version = "{s.get("evmVersion", "paris")}"\nremappings = {json.dumps(sorted(remaps))}\n')
print(c["name"], c["compilerVersion"])
EOF
forge build
```

Not on Sourcify but verified on Blockscout: its `source_code` and
`additional_sources` give the same files. With `ETHERSCAN_API_KEY` set,
`cast etherscan-source $A -d src --chain <chain>` also works.

**Unverified contract (no source on Blockscout, Sourcify or the chain's own
explorer): decompile it, always.** An implementation behind a proxy counts:
the proxy's source is not the code that runs. Use any RPC of that chain that
answered (`https://<chain>-rpc.publicnode.com`, the chain's official one).
Findings then need a fork PoC more than ever, since the source is a guess.

```bash
heimdall decompile $A --rpc-url <rpc of that chain> --include-sol -o heimdall/
cast code $A --rpc-url <rpc> | cast selectors          # function selectors; match them with cast 4byte
```

Note the live state that matters: TVL per contract (`cast balance`,
`cast call <token> "balanceOf(address)(uint256)" <pool>`), owner and admin
(`cast call <c> "owner()(address)"`, the EIP-1967 admin slot), paused flags,
caps, oracle sources, and every external contract it calls.

## 2. Understand before hunting

For each contract write down (in a note):

- **Value flows**: every function that moves tokens or ETH in or out, and who can call it.
- **Invariants**: `sum(userShares) == totalShares`, `totalAssets >= totalDebt`,
  "a user withdraws at most what they deposited plus yield", "only a position's
  owner can close it", "the liquidation price comes from a manipulation-resistant
  oracle".
- **Trust boundaries**: external calls (tokens, oracles, other protocols,
  callbacks), privileged roles, upgradeability.
- **Token assumptions**: fee-on-transfer, rebasing, 6/8/18 decimals, ERC777
  hooks, tokens returning `false`, USDT-style approve.

Findings are violations of these invariants by an unprivileged caller.

## 3. Static passes (leads, not findings)

```bash
slither . --exclude-dependencies --filter-paths "test|lib|node_modules" --print human-summary
slither . --exclude-dependencies --detect reentrancy-eth,reentrancy-no-eth,arbitrary-send-eth,\
unprotected-upgrade,suicidal,controlled-delegatecall,uninitialized-state,unchecked-transfer,\
incorrect-equality,divide-before-multiply,weak-prng,tx-origin
```

Then grep with intent:

| grep | Look at |
|---|---|
| `delegatecall`, `.call{`, `.call(` | target and data controlled by the caller? return value checked? reentrancy |
| `initialize`, `initializer`, `reinitializer`, `_disableInitializers` | unprotected or re-callable initializers (implementation contracts too) |
| `onlyOwner`, `onlyRole`, `require(msg.sender` | missing on state-changing functions; roles granted to the wrong address |
| `ecrecover`, `ECDSA.recover`, `permit`, `signature` | replay (nonce, chain id, contract), malleability, zero-address recover |
| `block.timestamp`, `blockhash`, `block.prevrandao` | randomness and timing assumptions |
| `getReserves`, `slot0`, `latestAnswer`, `latestRoundData`, `balanceOf(address(this))` | spot-price and donation manipulation; stale oracle checks |
| `unchecked {`, casts `uint128(`, `int256(` | overflow and truncation |
| `/` before `*`, `mulDiv`, rounding direction | precision loss, rounding in the attacker's favour |
| loops over users or positions | unbounded gas, DoS |
| `transfer(`, `send(` (2300 gas), missing `safeTransfer` | stuck funds, unchecked returns |

## 4. Break the invariants with tools

The invariants from step 2 become tests; the tools search for inputs that break
them. A broken invariant is a lead to turn into a fork PoC.

**Foundry fuzz and invariant tests** (first choice; they run against the rebuilt
project or a fork):

```solidity
contract VaultInvariants is Test {
    Vault vault; Handler handler;
    function setUp() public { vault = new Vault(...); handler = new Handler(vault); targetContract(address(handler)); }
    function invariant_solvent() public view { assertGe(token.balanceOf(address(vault)), vault.totalAssets()); }
}
```
```bash
forge test --match-contract VaultInvariants -vvv     # [invariant] runs/depth in foundry.toml
```

The **handler** wraps the real entry points with bounded inputs (`bound(x, 1, 1e24)`)
and several actors, so the fuzzer explores realistic sequences.

**echidna / medusa** (property fuzzers, often deeper on long call sequences):
properties are `function echidna_<name>() public returns (bool)` (echidna) or
`function property_<name>() public returns (bool)` (medusa) in a contract that
deploys the system in its constructor and exposes the actions as public
functions. Put that contract under `src/` (or another source dir), **not
`test/`**: medusa compiles through crytic-compile, which skips `test/`, and then
finds nothing to fuzz.

```bash
echidna src/Properties.sol --contract Properties --test-limit 100000
medusa init      # writes medusa.json; set fuzzing.targetContracts to ["Properties"]
medusa fuzz      # [FAILED] Property Test: ... comes with the shrunk call sequence
```

**halmos** (symbolic: proves a property for every input, best for math and
rounding): tests named `check_*` with symbolic arguments, run with the z3
solver that is installed (halmos's default solver is not, and it may not
download one):

```bash
halmos --contract MathCheck --function check_ --solver z3   # a FAIL prints the counterexample
```

## 5. Prove with a Foundry fork test

Keep the PoC in its own project, compiled with a current solc, and talk to the
deployed contracts through interfaces: the target may be compiled with an old
compiler (USDC's implementation is 0.6.12) that your test cannot share.

```bash
mkdir -p /workspace/apps/<protocol>/poc && cd $_ && forge init --no-git --force .
```

```solidity
// test/Exploit.t.sol
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;
import "forge-std/Test.sol";

interface IVault {
    function deposit(uint256 assets, address receiver) external returns (uint256);
    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256);
}
interface IERC20 { function balanceOf(address) external view returns (uint256);
                   function approve(address, uint256) external returns (bool); }

contract ExploitTest is Test {
    IVault constant VAULT = IVault(0x0000000000000000000000000000000000000000); // in-scope address
    IERC20 constant USDC  = IERC20(0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48);
    address attacker = makeAddr("attacker");

    function setUp() public {
        vm.createSelectFork("https://ethereum-rpc.publicnode.com", 19_000_000); // pin a block
        deal(address(USDC), attacker, 1_000e6);                                   // attacker's own capital
    }

    function testExploit() public {
        uint256 before = USDC.balanceOf(attacker);
        vm.startPrank(attacker);
        USDC.approve(address(VAULT), type(uint256).max);
        // ... the attack steps ...
        vm.stopPrank();
        uint256 profit = USDC.balanceOf(attacker) - before;
        emit log_named_decimal_uint("attacker profit (USDC)", profit, 6);
        assertGt(profit, 0, "no profit");
    }
}
```

```bash
forge test --match-test testExploit -vvvv
```

PoC rules:

- Pin the fork block; state the block number and date in the report.
- The attacker starts with only what it could really have: its own funds, or a
  flash loan from a real provider (or `deal` plus a note saying so).
- Show the **victim side** too: whose funds were lost (`assertLt` on pool or user
  balances), or that a user can no longer withdraw (expect the revert).
- Keep the `-vvvv` trace and the terminal output as the proof (an `evidence_steps`
  command step running `forge test`).
- For stuck funds, show a legitimate user's withdraw reverting after the attack.

## 6. Severity and report

- Map to the program's impact table, not CVSS. Quantify: funds at risk = TVL in
  the affected contracts at the fork block.
- Report (Immunefi style; Baz exports `immunefi.md`): summary, vulnerability
  details (code lines at the deployed commit or the Sourcify file), impact
  (category from their table and the amount), proof of concept (the full test,
  the command and its output), recommended fix.

## Done means

Per address, before `record_coverage` and finishing:

1. The code that runs was read: the verified source of the implementation, or
   its Heimdall decompile when unverified.
2. `slither` ran on it (source), or the decompile was reviewed by hand.
3. The value flows and invariants from step 2 are written in a note.
4. The tools tried to break them: on quick scans at least one targeted check
   (a Foundry fuzz or invariant test, or a halmos `check_` on the core math,
   such as shares, fees and rounding); on standard and deep scans the step-4
   fuzzing in full.
5. Every attack idea you name was either proven on a fork or ruled out with
   the evidence (the guard in the code and the live state that keeps it shut).

A coverage row is honest: `ruled_out` only for code you read and attacks you
actually tried, one row per risk area you tested, not a list of areas you
skimmed. Code you never read (no source, no decompile) is `needs_follow_up`
with the reason, never `ruled_out`, and the report says it was not reviewed.

## Anti-patterns

- Findings without a PoC: most web3 programs close them.
- "Audited" for a contract whose running code you never read.
- Admin-only "attacks", compromised-key scenarios, governance doing its job.
- Sending transactions to a live chain instead of a fork. **Never broadcast.**
- Ignoring `paused`, caps and allowlists on the live deployment: the fork has
  them; if the exploit needs them off, it is not live.
- Reporting static-analysis output, out-of-scope contracts, test files, or issues
  already in the published audits.
