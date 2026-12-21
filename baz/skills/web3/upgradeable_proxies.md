---
name: upgradeable_proxies
description: Upgradeable proxy security on EVM — delegatecall semantics, storage layout collisions across upgrades, EIP-1967 slots, transparent vs UUPS (missing _authorizeUpgrade, implementation takeover), beacons, diamonds (EIP-2535) selector/storage clashes, metamorphic contracts (CREATE2+selfdestruct, post-Cancun), immutables in implementations, selector clashes with proxy admin, plus cast storage / forge inspect / slither layout diffing
---

# Upgradeable Proxies

A proxy keeps the **state** (storage, balances, approvals); an implementation supplies the **code** via
`delegatecall`. Bugs here put the whole protocol at stake: attacker-controlled upgrade, storage corruption that
rewrites `owner`/balances/initialized flags, bricked proxies (frozen funds), or an unprotected implementation.
Real = unprivileged attacker (or a normal upgrade by trusted devs that *destroys* state — only in scope if the program
reviews upgrade safety, e.g. an upgrade in scope for a contest) can change code/state or freeze funds. Noise =
"admin can upgrade" (centralization). Read with `web3/access_control_initialization` (initializers, implementation
takeover), `web3/solidity_vulnerabilities`, `web3/smart_contract_audit` (source retrieval and fork PoCs).

Related: `web3/reentrancy` (guard state across proxies), `web3/defi_exploits`.

## 1. Delegatecall semantics (the whole class follows from this)

`delegatecall(impl, data)` runs `impl`'s bytecode in the **caller's** storage, balance, `address(this)`, `msg.sender`
and `msg.value`. Consequences:
- Variables are addressed by **slot number**, not name. Proxy and implementation must agree on layout.
- `constructor` code in the implementation never runs for the proxy → state set there is empty in the proxy
  (`owner == 0`). Use `initialize` (see `web3/access_control_initialization`). `immutable` and `constant` values
  are baked into the **implementation bytecode**, so they are the implementation's, shared by every proxy
  pointing to it, and change with every new implementation.
- `address(this)` inside implementation = proxy: `selfdestruct` in the implementation destroys the **proxy**
  (pre-Dencun) — but `selfdestruct` of the *implementation itself* (called directly) leaves proxies with no code
  → every call returns success with empty data and funds sit frozen.
- `extcodesize(address(this))` / `isContract(address(this))` checks and `codehash` pins differ for the proxy (minimal proxy
  bytecode) vs. the implementation.
- Context confusion: a function like `onlyProxy` (`require(address(this) != __self)`) in OZ UUPS prevents the
  implementation from being used directly; `notDelegated` does the reverse for `proxiableUUID`.
- Return data/revert bubbling: the proxy fallback must `returndatacopy` and `return/revert` faithfully; custom
  proxies in assembly that mis-handle `returndatasize == 0` or forget `revert` produce silent success.

## 2. EIP-1967 and slots

Standard unstructured slots (so the proxy's admin/impl do not collide with implementation vars):

| What | Slot |
|---|---|
| Implementation | `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` = `bytes32(uint(keccak256("eip1967.proxy.implementation")) - 1)` |
| Admin | `0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103` |
| Beacon | `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50` |
| OZ 4.x `Initializable` | normal storage: slot 0 (`_initialized` uint8 + `_initializing` bool) |
| OZ 5.x `Initializable` (ERC-7201) | `0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00` |
| OZ 5.x `OwnableStorage` | `0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300` |
| ERC-1822 UUPS `proxiableUUID` | `0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7` |

Read them (read-only RPC):
```bash
cast storage $PROXY 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url $RPC   # impl
cast storage $PROXY 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103 --rpc-url $RPC   # admin
cast implementation $PROXY --rpc-url $RPC ; cast admin $PROXY --rpc-url $RPC
cast storage $PROXY 0 --rpc-url $RPC ; cast storage $PROXY 1 ...          # raw slots; compare to layout
cast call $PROXY "proxiableUUID()(bytes32)" --rpc-url $RPC               # on the IMPLEMENTATION; UUPS => 0x360894...
cast code $PROXY --rpc-url $RPC | head -c 200                            # minimal proxy? 363d3d373d3d3d363d73<impl>5af4...
```
Not EIP-1967 (older OZ `AdminUpgradeabilityProxy` using `org.zeppelinos.proxy.implementation`, Compound `Unitroller`
with storage slot 0/1 for admin/impl, custom proxies, Gnosis Safe proxy `masterCopy` at slot 0, Audius). Blockscout's
`/api/v2/smart-contracts/$A` lists `implementations[]` for every known pattern. If an "implementation" slot is empty,
look at slot 0 and the code (`DELEGATECALL` target literal or beacon).

Pre-1967 custom proxies put `owner`/`implementation` in **normal slots 0/1**, so the implementation's own `uint` at slot 0 overwrites the admin.

## 3. Storage layout collisions

### 3.1 Across upgrades
v2 must keep v1's layout and only **append**. Dangerous changes:
- Insert/delete/reorder a variable → everything after shifts: `owner` ← a user-controlled balance, `paused` ← total supply.
- Change type size/packing (`uint128, uint128` → `uint256`; `bool` + `address` packed in one slot).
- Change base contract inheritance order (C3 linearization changes slot order!) or add a variable to a parent.
- Change `uint8 _initialized` semantics in OZ 4.x → 5.x (see below).
- Struct/array/mapping elements: adding a field to a struct that sits **inside an array or mapping** shifts later elements; adding to the end of a top-level struct that is followed by other variables overlaps them.
- Remove "unused" `__gap` or shrink it incorrectly. A parent's `uint256[50] __gap` must shrink by exactly the vars added.
- Replace `immutable` with storage var (new slot, but value unset) or vice versa (value now baked in; slot becomes dead).

### 3.2 Between proxy and implementation (non-1967)
Proxy admin in slot 0 vs implementation `bool initialized`/`address owner` in slot 0 → writes collide. **Audius (2022)**:
`proxyAdmin` stored at slot 0 shared with `Initializable`'s flags; the flag read as "not initialized"
because admin address bytes made `initializing` look true → anyone re-ran `initialize` on the governance contract.

### 3.3 Between delegatecalled modules/libraries/diamonds
Facets/libraries that declare their own `uint256 x;` at slot 0 write over each other. Diamond Storage
(`keccak256("diamond.storage.x")` struct) avoids it, but two facets using the *same* namespace string with different structs collide.

### 3.4 Namespaced storage / ERC-7201
Namespace slot is `keccak256(abi.encode(uint256(keccak256("ns")) - 1)) & ~bytes32(uint256(0xff))`. A mistyped or reused namespace, or a struct re-layout in an upgrade, silently shifts fields. Upgrading from OZ 4.x (`Ownable` `_owner` slot 0, `Initializable` slot 0) to 5.x (namespaced) without migration resets owner/initializer reads → admin 0 or re-initializable.

### 3.5 Detecting with tools
```bash
# Layouts of both versions (compile each as its own project/commit)
forge inspect src/V1.sol:Token storageLayout --json > v1.json
forge inspect src/V2.sol:Token storageLayout --json > v2.json
diff <(jq -r '.storage[]|"\(.slot) \(.offset) \(.label) \(.type)"' v1.json) <(jq -r '.storage[]|"\(.slot) \(.offset) \(.label) \(.type)"' v2.json)
# Slither
slither-check-upgradeability . V1 --new-contract-name V2 --proxy-name Proxy --proxy-filename src/Proxy.sol
slither . --print variable-order        # layout; also `slither-read-storage`
slither-read-storage $ADDR --rpc-url $RPC --contract-name Token --storage-layout   # actual on-chain values
# solc directly
solc --storage-layout --pretty-json src/V1.sol -o out
# OZ Upgrades plugin (if node in sandbox) validates: npx @openzeppelin/upgrades-core validate
```
Verified on chain: rebuild V_old from Sourcify at the old implementation address (history via `cast logs`
`Upgraded(address)` events `0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b`) and diff against the newest.
Slots in v2 for which the proxy has **non-zero data under a different label** are the exploit surface.

## 4. Proxy flavours and their bugs

### 4.1 Transparent proxy (OZ)
Admin calls route to proxy functions (`upgradeTo`, `changeAdmin`); non-admin calls go to the implementation. Bugs:
- **Selector clash**: an implementation function with the same 4-byte selector as a proxy admin function (4 bytes = brute-forceable; the textbook case is `collate_propagate_storage(bytes16)` colliding with `burn(uint256)`, both `0x42966c68`) is **unreachable** for non-admins or, reversed, lets users hit admin functions. Compute: `cast sig "func(...)"` for every external implementation signature and compare with the proxy's. Compiler checks collisions inside one contract, not across proxy/implementation.
- Admin address also used as a regular user: admin cannot call implementation functions (calls revert `ProxyDeniedAdminAccess` in OZ 5) — if the admin is the same contract as a core protocol component that must call into the implementation → permanent revert (freeze/DoS).
- `ProxyAdmin` ownership: `ProxyAdmin.owner()` is `Ownable` (see Ownable2Step bugs). Compromise of ProxyAdmin owner = upgrade.
- OZ 5 per-proxy `ProxyAdmin` created in the constructor, `admin` immutable semantics: `changeAdmin` removed.
- Old (<4.x) `TransparentUpgradeableProxy.upgradeTo` vs `upgradeToAndCall` with `payable` data: `upgradeToAndCall` executes arbitrary `delegatecall(data)` in the *proxy* — dev tooling that calls it with an attacker-supplied `data` is takeover.

### 4.2 UUPS (ERC-1822/1967)
Upgrade logic lives in the **implementation**; the proxy has only fallback.
- **Missing/empty `_authorizeUpgrade`** (`function _authorizeUpgrade(address) internal override {}`) → anyone calls `upgradeToAndCall(evil, data)` on the proxy. The most common Critical here. Check the access modifier on the *override*, not on the abstract base.
- **Upgrade logic removed in a new version** (v2 forgets to inherit `UUPSUpgradeable`) → `upgradeTo` no longer exists, **the proxy is permanently frozen**. OZ's `upgradeTo` checks `proxiableUUID` of the new implementation to prevent this; custom versions without it brick.
- **`_authorizeUpgrade` permits a non-owner** via role misconfig (see AccessControl) or `msg.sender == address(this)` self-check reachable by `multicall`.
- **Uninitialized implementation**: anyone becomes `owner`, calls `upgradeToAndCall` on the *implementation*; pre-Cancun payload `selfdestruct` destroys it → all proxies bricked. See `web3/access_control_initialization` §3.3. Fix: `_disableInitializers()` in the constructor.
- `upgradeToAndCall(newImpl, data)` `data` executes via `delegatecall` in the proxy: a malicious or buggy `newImpl` reaches proxy storage. Also `payable` → `msg.value` stuck.
- `proxiableUUID` mismatch or `onlyProxy` missing: calling `upgradeTo` on the implementation directly must revert (`UUPSUnauthorizedCallContext`); if it works, the attacker upgrades *the implementation address* itself.
- Version skew: OZ < 4.5 UUPS `_upgradeToAndCallSecure` rollback test vs. later `_upgradeToAndCallUUPS`. OZ 4.1.0–4.3.1 vulnerable to uninitialized-impl takeover (advisory Sept 2021).

### 4.3 Beacon proxies
Many proxies read implementation from a beacon (`UpgradeableBeacon.implementation()`): one `upgradeTo` on the beacon changes **all** proxies. Bugs: beacon owner/`upgradeTo` unprotected; beacon address settable (`setBeacon` unprotected); per-proxy `initialize` front-run; migration state (immutable in the implementation) applied to all at once; `BeaconProxy` uses the beacon slot, and `ERC1967Utils.upgradeBeaconToAndCall` data-delegatecall.

### 4.4 Minimal proxies (EIP-1167 clones)
`Clones.clone(impl)` then `initialize`: front-run risk (see §access skill); immutable args clones (`ClonesWithImmutableArgs`) read args from **calldata tail** → any caller that appends bytes can corrupt them when the clone is reached through other proxies/multicall. Clones cannot be upgraded; the implementation contains the logic forever; `selfdestruct` in implementation (pre-Dencun) kills all clones.

### 4.5 Diamonds (EIP-2535)
Selector → facet lookup in `DiamondStorage` (`facetAddressAndSelectorPosition`). Bugs:
- **Selector clash** between facets: `diamondCut` accepts duplicates only if `Replace`; but two functions with different names/args sharing a selector (`cast sig` collisions) in different facets mean one shadows the other; in diamonds the loupe shows the wrong facet.
- `diamondCut` access control (owner) and `LibDiamond.enforceIsContractOwner()` missing on `diamondCut`/`ownershipFacet.transferOwnership`; `init` `delegatecall` payload executed in the diamond's storage by whoever can call `diamondCut` — admin only, but a facet's `init` function **callable by anyone** because it is public in the facet.
- **Facet storage**: each facet's `AppStorage` struct must be identical across all facets (AppStorage pattern) — adding a field to one copy in one facet breaks all; Diamond Storage namespaces must be unique per library; struct changes upgrade-inserted fields shift data.
- A facet that is a **plain contract with `selfdestruct` or `delegatecall`** (callable via diamond and destructs the diamond's code — only with pre-Dencun semantics and when delegatecall into a destructible facet: the diamond keeps code, but the facet's code disappears → calls succeed returning nothing).
- Facet `fallback`/`receive` shadowing; `facets()` loupe spoof.
- Reentrancy lock per facet (see `web3/reentrancy`).
- Removing selectors for `diamondCut` itself = frozen upgradeability (by design for immutability; a finding if unintended).
- Diamond-based protocols to check: `Aavegotchi`, `Gains Network`, `GMX`-style (`Router`), Perpetual protocols.

### 4.6 Metamorphic contracts (CREATE2 + selfdestruct)
A factory `CREATE2`-deploys a contract whose init code *fetches its runtime from a mutable source*; `selfdestruct` then redeploy at the **same address** with different code. Attack: protocol whitelists or trusts an address after auditing its code, then the owner/attacker swaps it (governance proposals that point to a "safe" contract that later morphs — Tornado Cash governance 2023, ~$1M, attacker used a self-destructable proposal contract deployed via CREATE2 and replaced it with malicious code to gain 1.2M votes).
Post-Cancun/Dencun (EIP-6780, Mar 2024): `SELFDESTRUCT` removes code **only if called in the same transaction as the contract's creation**; otherwise it just sends ETH. So metamorphism requires create + destruct + (CREATE2 redeploy) all in one transaction, which is far less useful against trusted-address registries. Still check: pre-Dencun chains/forks (some L2s/sidechains adopted late — verify per chain), same-tx create-and-swap tricks (`CREATE2` deployer + `CREATE`-based nonce derivation) against allowlists of **codehash** pinned at registration.
Look for: `selfdestruct` in any implementation, factory `create2(salt)` where init code is built from a mutable `implementation()` call, protocols that check `extcodehash` at admission time but not at call time.

### 4.7 Immutables and constructors in implementations
- Immutables are in the implementation's runtime code; sharing across proxies (a single implementation per chain) is fine, but setting `immutable token = X` assumes all proxies use X.
- `immutable` read in an `initializer` — fine; mutable `address public x = SOME` initial values are **not set** in proxies (constructor/field initializers don't run): `bool public paused = false` fine, `uint public fee = 30;` is `0` in the proxy → fee zero or missing cap.
- `constructor` used to set `owner`; works for non-proxy, broken for proxy (see §1).
- `selfdestruct`/`delegatecall` in implementation: `address(this)` problem (above).
- `UUPS` `__self = address(this)` immutable used by `onlyProxy` — if the implementation is itself deployed behind another proxy, `__self` mismatch.

### 4.8 Upgrade process hazards (in scope for contests that review upgrade code)
- `upgradeToAndCall(newImpl, "")` with new initializer expecting `reinitializer(2)` → forget to call → v2 not initialized, state zero (e.g. `maxLTV = 0` → all liquidatable).
- New implementation changes selector set → integrators calling old selectors revert (silent DoS); `fallback` behaviour changes.
- Upgrade tx is front-runnable if the init data is public: someone calls `initialize` on the new implementation first when both `upgradeTo` and `initialize` are separate txs.
- Timelocks: upgrade queued, then implementation contents changed via metamorphic/proxy-of-proxy after review.
- Proxies of proxies (`TransparentUpgradeableProxy` → `ERC1967Proxy`): admin slots overlap in unusual setups.

## 5. Detection

```bash
# 1. Identify proxy kind, impl, admin, beacon — see §2 cast commands, and:
curl -s "https://eth.blockscout.com/api/v2/smart-contracts/$A" | jq '.implementations, .proxy_type'
# 2. Static
slither . --detect unprotected-upgrade,controlled-delegatecall,delegatecall-loop,suicidal,uninitialized-state,unprotected-initialize,msg-value-loop
slither . --print function-summary --print vars-and-auth          # auth on _authorizeUpgrade / upgradeTo / diamondCut
slither-check-upgradeability . MyContract --proxy-name MyProxy    # checks: initializer, constructor, state-var initial values, layout, function-id collision
slither-check-upgradeability . V1 --new-contract-name V2          # compare versions
# 3. Selector clash proxy vs implementation
slither . --print function-id                                     # all selectors per contract
cast sig "upgradeTo(address)" ; cast 4byte 0x3659cfe6
# 4. Source greps
grep -rnE "_authorizeUpgrade|upgradeTo|upgradeToAndCall|UUPSUpgradeable|_disableInitializers|__gap|delegatecall|selfdestruct|create2|diamondCut|IBeacon" src
grep -rnE "constructor\s*\(" src                                  # in an upgradeable context: state set here is lost
```

| Signal | Meaning |
|---|---|
| `_authorizeUpgrade` empty / no modifier | anyone upgrades → Critical |
| UUPS contract without `_disableInitializers` in constructor and live implementation `owner()==0` | uninitialized implementation takeover |
| v2 does not inherit `UUPSUpgradeable` | proxy freeze on upgrade |
| `forge inspect` diff shows inserted/reordered variable | corruption on upgrade; exploitable if a user-controlled value lands in `owner`/`paused`/`implementation` |
| `constructor` assigns non-`immutable` state in an implementation | empty in proxy |
| Facets share a plain slot or the same namespace string | collision |
| `selfdestruct`/`delegatecall(user-supplied)` anywhere in logic | proxy/implementation destruction |
| `__gap` missing in upgradeable parent with later additions | child collision on parent change |
| `create2` + mutable `implementation()` used in init code | metamorphic |
| Selector of an implementation function equals an admin function | clash (transparent) |

False positives: layout change is *append-only*; `owner` can only be a trusted multisig (admin-only, centralization); the "unprotected" `upgradeTo` is in the implementation but `onlyProxy` blocks direct calls and the proxy's `_authorizeUpgrade` is guarded; the program excludes upgrade authority; the contract is not actually used behind a proxy (verify with `cast storage` slot 1967 non-zero).

## 6. Exploitation — Foundry fork PoCs

**(a) UUPS implementation takeover** (see access skill for the initialize details):
```solidity
function test_uups_impl_takeover() public {
    vm.createSelectFork(vm.envString("RPC"), BLOCK);
    address impl = address(uint160(uint(vm.load(PROXY, 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc))));
    address me = makeAddr("attacker");
    vm.startPrank(me);
    IUUPS(impl).initialize(me);                                   // implementation uninitialized
    IUUPS(impl).upgradeToAndCall(address(new Kill()), abi.encodeCall(Kill.boom, ()));
    vm.stopPrank();
    // pre-Dencun chain only: impl code gone; proxy calls return empty -> funds frozen
    assertEq(impl.code.length, 0);
}
contract Kill { function boom() external { selfdestruct(payable(msg.sender)); } function proxiableUUID() external pure returns (bytes32) { return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc; } }
```
`vm.etch`/`vm.store` are fine to set up local state (e.g. simulate post-upgrade layout) but the PoC must start from real forked state; do not "set owner" with `vm.store` as the exploit.

**(b) Missing `_authorizeUpgrade`**: `vm.prank(attacker); IUUPS(PROXY).upgradeToAndCall(address(new Drainer()), abi.encodeCall(Drainer.drain,(attacker)));` then assert attacker balance; `Drainer.drain` runs in the proxy's context and can `transfer` every token.

**(c) Storage collision on upgrade** (for upgrade-review contests): fork at the block before upgrade, `vm.prank(proxyAdminOwner); proxy.upgradeTo(newImpl)` (the fork-local prank), then call `owner()`/`balanceOf(attacker)`/`paused()` and assert a corrupted value, or `vm.load` slot `N` before/after.
```solidity
bytes32 before_ = vm.load(PROXY, bytes32(uint(1)));
vm.prank(ADMIN); IProxy(PROXY).upgradeTo(NEW_IMPL);
assertEq(IToken(PROXY).owner(), address(uint160(uint(before_))), "owner clobbered");
```

**(d) Diamond selector shadow / unprotected init**: `IDiamondLoupe(D).facetAddress(sel)` returns attacker-influenced facet; call the facet's public `init` through the diamond; assert storage change with `vm.load`.

**(e) Metamorphic (pre-Dencun fork only)**: deploy factory, create2 contract A, register it, `A.kill()`, re-create2 with new init code at the same address (`forge test --evm-version shanghai`), assert code at the address differs and protocol still trusts it. State clearly which chain's hardfork the fork uses.

Chains/escalations: takeover → upgrade to malicious logic → drain everything the proxy holds or can approve; or brick (freeze). Layout collision → overwrite owner/paused/`implementation` or balances → mint/steal. Beacon owner → upgrade all pools at once. Diamond init → set owner → add malicious facet.

## 7. Variants and version notes
- OZ Contracts Upgradeable: 4.x `Initializable` with `_disableInitializers()` since 4.6 (4.3.2 first mitigation); 5.x `ERC1967Utils`, `UUPSUpgradeable.UPGRADE_INTERFACE_VERSION = "5.0.0"`, `ProxyAdmin` per transparent proxy; `AccessControlDefaultAdminRules`.
- Solady `UUPSUpgradeable` (assembly): `_authorizeUpgrade` is still the single hook; `ERC1967Factory` deploys deterministic proxies with admin front-run risk on `deployDeterministic`.
- Compiler: `via-ir` changes memory/stack but not storage layout; `solc >= 0.8.24` transient storage keywords `transient` have their own layout (not in `storageLayout` by default — use `--transient-storage-layout` in newer solc).
- EVM: Dencun (EIP-6780) 2024-03; Pectra (EIP-7702) 2025-05 — delegated EOAs have code `0xef0100‖addr`; "implementation" for EOA delegation is chosen by the EOA owner, not a protocol proxy but the same trust problem applies to contracts checking `code.length`. L2s adopt Cancun separately — verify chain and block.
- Beacon/TransparentProxy changes in OZ 5 (`ProxyAdmin` immutable); old projects still on 4.x `changeAdmin`.
- Vyper proxies: `create_minimal_proxy_to`, blueprints (EIP-5202) — blueprint preamble `0xFE71` check.
- Safe proxy: `masterCopy` at slot 0; `setup()` must be called; Safe `FallbackManager`/`ModuleManager` use `delegatecall` for modules (`execTransactionFromModule` with Operation.DelegateCall).
- Upgrade-safety checkers: OpenZeppelin Upgrades plugin validations (hardhat/foundry `Upgrades.deployUUPSProxy`) catch many layout errors; absent in many repos.

## 8. Tooling in Baz's sandbox
```bash
cast storage / cast implementation / cast admin / cast code / cast call / cast logs / cast sig / cast 4byte
forge inspect <file:Contract> storageLayout|methodIdentifiers|bytecode     # layouts & selectors
slither-check-upgradeability, slither-read-storage, slither --print function-id,variable-order,vars-and-auth
solc-select install 0.8.20 && solc-select use 0.8.20 ; solc --storage-layout
heimdall decompile $A         # for unverified proxy targets; look for DELEGATECALL targets and slot constants
forge test --fork-url $RPC --fork-block-number N --evm-version cancun
anvil --fork-url $RPC --fork-block-number N                  # interactive local fork with cast
halmos --function check_layout_preserved                     # optional
```
`@openzeppelin/upgrades-core` (npm) is not confirmed installed — Slither's `slither-check-upgradeability` and `forge inspect` diff cover the same ground; report as optional missing tool if node is absent.
All on-chain interactions are read-only or on a local fork.

## 9. Proof standard and triage
- Prove with a fork test starting from live state: (1) unauthorized upgrade or takeover executed and funds moved/frozen, or (2) a concrete upgrade simulation where layout shift corrupts a named variable and shows loss. A layout diff alone is not enough unless the program is an upgrade review.
- Severity: unprotected upgrade/uninitialized-impl takeover with funds at risk = Critical; implementation brick = High/Critical (pre-Dencun) or Low post-Dencun without consequence; collision exploitable by users = Critical; collision only on a future upgrade by trusted devs = Medium/Low (prevention) unless in an upgrade-scoped audit.
- Common invalid: "owner can upgrade" (centralization); uninitialized implementation with no assets and no delegatecall surface; theoretical selector collision with no reachable function; known issue in prior audit; mocks/test contracts.
- Never initialize, upgrade, or `selfdestruct` against live contracts; for urgent live exposures (uninitialized implementation holding funds) report immediately.

## Tells from real findings
- UUPS uninitialized-implementation advisory: any holder of an uninitialized UUPS implementation could set themselves as upgrader and `delegatecall`→`selfdestruct`; OpenZeppelin initialized 150+ implementations and shipped `_disableInitializers` (OpenZeppelin forum, Sept 2021; OZ 4.1.0–4.3.1).
- Harvest Finance uninitialized proxies: uninitialized implementation contracts of Uniswap V3 vault proxies, reported through Immunefi, $200k bounty (Immunefi: Harvest Finance bugfix review).
- Audius: proxy admin kept in slot 0 collided with OZ `Initializable` flags so the governance `initialize` could be re-called; attacker took governance and moved ~18.5M AUDIO (Incident: Audius, 2022-07-23, ~$6M).
- Tornado Cash governance: attacker got a proposal approved whose contract was `CREATE2` + `selfdestruct` capable, then replaced code at the same address with malicious logic granting 1.2M votes (Incident: Tornado Cash governance, May 2023, ~$1M) — metamorphic trust break; post-EIP-6780 this requires same-tx creation.
- Parity multisig library: an unprotected initializer on the shared wallet library let a user take ownership and `selfdestruct` the library, freezing ~$150M in dependent wallets (Incident: Parity, 2017-11-06) — the original "don't leave the implementation unprotected / don't allow selfdestruct in delegatecall target".
- Nomad bridge: upgrade initialized the trusted root to `0x00`, so any unproven message validated (Incident: Nomad, 2022-08-01, ~$190M) — an upgrade-time initialization value that changes a security default.
- Compound-style `Unitroller` admin/implementation in plain slots 0/1: a Comptroller implementation variable at the same slot as `admin`/`pendingImplementation` collides if layout not preserved — a plausible pattern in Compound forks (not tied to a specific report I read); check `slither-check-upgradeability` output on any Compound/cToken fork.
