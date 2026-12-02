---
name: smart_contract_audit
description: Smart-contract bug hunting methodology for Immunefi/HackerOne/Code4rena-style programs — scoping deployed contracts, source retrieval, static analysis, invariant thinking, and proving every finding with a Foundry mainnet-fork PoC
---

# Smart Contract Audit and Bug Bounty Workflow

Web3 programs pay for **demonstrated loss or lock of funds**, not for code smells.
Every claim must come with a runnable Foundry test on a fork of the live chain
that shows the attacker's balance going up or the protocol's funds becoming
stuck. Read `web3/solidity_vulnerabilities` for the class reference and
`web3/defi_exploits` for economic attacks.

## 0. Tooling (install on demand in the sandbox)

Preinstalled: Foundry (`forge`, `cast`, `anvil`, `chisel`), `slither`, `solc-select`.

```bash
solc-select install 0.8.24 && solc-select use 0.8.24   # match the contract's pragma
forge --version && slither --version
# optional, on demand: pipx install halmos (symbolic tests); cargo install aderyn
```

You need an RPC URL for forking (`ETH_RPC_URL`; public endpoints work for
light use, an archive node for historical blocks). Ask the operator for one if
none is configured; never use a funded private key — PoCs use fork-local
addresses only.

## 1. Scope

- Read the program page: in-scope contract **addresses** and chains, in-scope repos/commits, impact table (Critical: direct theft of user funds, permanent freezing, protocol insolvency; High: theft of unclaimed yield, temporary freezing; Medium: griefing, DoS; Low: contract fails to deliver promised returns without loss), and the out-of-scope list (often: oracle manipulation with flash loans on some programs, 51% attacks, known issues, centralization/admin-key risks, issues requiring compromised keys).
- Map deployed addresses to source: `cast etherscan-source <addr> -d src/ --chain mainnet` (needs `ETHERSCAN_API_KEY`) or the repo at the deployed commit. For proxies: `cast implementation <proxy>` (EIP-1967 slot) and audit the **implementation**, then check `initialize` state on both.
- Note the live state that matters: TVL per contract (`cast balance`, `cast call <token> "balanceOf(address)(uint256)" <pool>`), owner/admin (`cast call <c> "owner()(address)"`), paused flags, oracle sources.

## 2. Understand before hunting

For each contract write down (in notes, `create_note`):
- **Value flows**: every function that moves tokens/ETH in or out, and who can call it.
- **Invariants**: e.g. `sum(userShares) == totalShares`, `totalAssets >= totalDebt`, "a user can withdraw at most what they deposited plus yield", "only the owner of a position can close it", "price used for liquidation comes from a manipulation-resistant oracle".
- **Trust boundaries**: external calls (tokens, oracles, other protocols, callbacks), privileged roles, upgradeability.
- **Assumptions about tokens**: standard ERC20? fee-on-transfer, rebasing, 6/8/18 decimals, ERC777 hooks, tokens that return `false`, USDT-style approve?

Findings are violations of these invariants by an unprivileged caller.

## 3. Static passes (leads, not findings)

```bash
slither . --exclude-dependencies --filter-paths "test|lib|node_modules" \
  --print human-summary
slither . --detect reentrancy-eth,reentrancy-no-eth,arbitrary-send-eth,unprotected-upgrade,\
suicidal,controlled-delegatecall,uninitialized-state,unchecked-transfer,incorrect-equality,\
divide-before-multiply,weak-prng,tx-origin --exclude-dependencies
```

Then grep with intent:

| grep | Look at |
|---|---|
| `delegatecall`, `.call{`, `.call(` | target and data controlled by caller? return value checked? reentrancy |
| `initialize`, `initializer`, `reinitializer`, `_disableInitializers` | unprotected or re-callable initializers (implementation contracts too) |
| `onlyOwner`, `onlyRole`, `require(msg.sender` | missing on state-changing functions; roles granted to wrong address |
| `ecrecover`, `ECDSA.recover`, `permit`, `signature` | replay (nonce/chainid/contract), malleability, zero-address recover |
| `block.timestamp`, `blockhash`, `block.prevrandao` | randomness / timing assumptions |
| `getReserves`, `slot0`, `latestAnswer`, `latestRoundData`, `balanceOf(address(this))` | spot-price / donation manipulation; stale oracle checks |
| `unchecked {`, casts `uint128(`, `int256(` | overflow/truncation |
| `/ ` before `*`, `mulDiv`, rounding direction | precision loss, rounding in attacker's favour |
| loops over arrays of users/positions | unbounded gas → DoS |
| `transfer(`, `send(` (2300 gas), `safeTransfer` missing | stuck funds / unchecked returns |

## 4. Prove with a Foundry fork test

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
        vm.createSelectFork(vm.envString("ETH_RPC_URL"), 19_000_000); // pin a block
        deal(address(USDC), attacker, 1_000e6);                        // attacker's own capital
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
forge init poc --no-commit && cd poc   # or work inside the target repo
forge test --match-test testExploit -vvvv --fork-url "$ETH_RPC_URL"
```

PoC rules:
- Pin the fork block; state the block number and date in the report.
- Attacker starts with only what it could realistically have (its own funds, or a flash loan — model it with the real flash-loan provider or `deal` plus a note).
- Show the **victim side** too: whose funds were lost (`assertLt` on pool/user balances) or that a user can no longer withdraw (expect revert).
- Use `-vvvv` traces in evidence; capture the terminal output as the report's proof (`evidence_steps` command step running `forge test`).
- For "stuck funds", show a legitimate user's withdraw reverting after the attack.

## 5. Severity and report

- Map to the program's impact table, not CVSS. Quantify: funds at risk = TVL in affected contracts at the fork block.
- Report layout (Immunefi style; Baz exports `immunefi.md`): Summary, Vulnerability details (code lines with links at the commit), Impact (category from their table + amount), Proof of Concept (the full test + command + output), Recommended fix.

## Anti-patterns

- Findings without a PoC — most web3 programs close them.
- Admin/owner-only "attacks", compromised-key scenarios, or governance doing its job — out of scope almost everywhere.
- Testing on mainnet (sending transactions) instead of a fork. **Never broadcast.**
- Ignoring `paused`/caps/whitelists present on the live deployment (your fork has them — if the exploit needs them off, it isn't live).
- Reporting issues in out-of-scope contracts, test files, or already-known issues listed in audits.
