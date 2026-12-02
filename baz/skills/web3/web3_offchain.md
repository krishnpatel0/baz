---
name: web3_offchain
description: The off-chain half of web3 targets — dApp front ends, wallet signing flows, API/indexer backends, relayers and keepers, RPC and node exposure, key and seed leakage — where most web3 bug-bounty payouts outside contract code come from
---

# Web3 Off-Chain Surfaces

Most web3 programs also pay for their websites, APIs, wallets and
infrastructure. Bugs here can be worse than contract bugs: a compromised front
end or a leaked relayer key drains users without touching contract logic.
Combine with the normal web skills; this skill lists what is specific.

## Attack surface

| Component | What to test |
|---|---|
| dApp front end | XSS / supply chain (injected script = draining approvals), CSP, `dangerouslySetInnerHTML` with token metadata, IPFS/ENS-hosted builds, subdomain takeover of app domains |
| Signing flows | what the UI asks the wallet to sign vs what is shown: `eth_sign`/`personal_sign` of opaque hashes, unlimited `approve`, `setApprovalForAll`, Permit2/`permit` signatures with attacker-controlled spender, EIP-712 domain mismatch |
| Backend APIs | off-chain order books, signature-based listings (NFT marketplaces), referral/points systems, KYC, withdrawal queues — IDOR/auth like any API |
| Indexers / subgraphs | GraphQL endpoints (The Graph, Hasura) — data exposure, query cost DoS (bounded) |
| Relayers / keepers / bots | endpoints that submit transactions with the protocol's hot key: can you make them sign/send arbitrary calldata, pay your gas, or replay? |
| Bridges' off-chain components | guardians/validators APIs, attestation services, signature aggregation |
| RPC / nodes | exposed `geth`/`erigon` JSON-RPC with `personal_*`, `admin_*`, `debug_*` namespaces; unlocked accounts (`eth_accounts` non-empty + `eth_sendTransaction`) |
| Wallet apps / extensions | `mobile/*` and browser-extension surfaces: deep links that pre-fill transactions, origin spoofing in connection prompts, seed stored unencrypted, postMessage handlers |
| Secrets | private keys/mnemonics in JS bundles, GitHub, Docker images, `.env` (`PRIVATE_KEY=0x`, 12/24-word mnemonics) |

## Detection — probe and signal

| Probe | Signal |
|---|---|
| Grep bundles/repos for `0x[a-fA-F0-9]{64}`, `mnemonic`, `PRIVATE_KEY`, 12/24 BIP-39 words in sequence | key material. Validate **read-only**: derive the address (`cast wallet address --private-key K`) and check its balance/role (`cast balance`, `cast call <c> "owner()"`). Never move funds. |
| `curl -s -X POST <rpc> -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}'` | non-empty list on the protocol's node = unlocked accounts (critical if funded/privileged); also try `rpc_modules`, `admin_nodeInfo`, `personal_listWallets`, `txpool_content` |
| Order/listing APIs accepting signatures | replay a cancelled order's signature, change unsigned fields, use another user's order id (IDOR) |
| Points / airdrop / referral endpoints | farming via missing sybil checks is usually out of scope; IDOR, race (`race_conditions`) and auth bypass are not |
| Front-end asset loading from third-party CDNs without SRI | supply-chain exposure (report only with a concrete takeover path, e.g. expired domain hosting a script) |
| Transaction-building APIs (`/api/swap/quote` returns calldata) | can you make the API return calldata sending funds to an address you choose for **another** user (parameter injection, cache poisoning — `cache_poisoning`)? |
| Wallet connect / SIWE login | nonce reuse, domain/URI not checked in Sign-In with Ethereum message, signature of one dApp accepted by another |

## Proof standard

- Same as web findings, plus the on-chain consequence: for a key leak, the derived address, its role/balance at a block, and that you did **not** use it. For signing-flow bugs, the exact payload the victim signs and a fork simulation (`cast run`/Foundry) of what it allows.

## Anti-patterns

- Moving, "rescuing" or testing funds with a leaked key — never.
- Phishing-style scenarios requiring users to sign obviously malicious requests from a non-official site.
- Reporting public RPC endpoints of third-party providers.
