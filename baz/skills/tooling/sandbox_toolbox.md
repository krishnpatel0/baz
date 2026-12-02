---
name: sandbox_toolbox
description: Map of every tool and wordlist in the Baz sandbox by task — which binary to reach for, where helper files live, and what still needs an on-demand install
---

# Sandbox Toolbox

Use the installed tool before writing your own. Each row: task → tool → note.

## Recon and discovery

| Task | Tools |
|---|---|
| Subdomains / DNS | `subfinder`, `dnsx`, `massdns`, `dig`; on newer images also `alterx` (permutations), `tlsx` (cert SANs), `asnmap`/`mapcidr` (ASN ranges), `cdncheck` |
| Ports / services | `naabu`, `nmap` (+NSE), `ncat` |
| HTTP probing, screenshots, tech | `httpx -title -tech-detect -screenshot`, `whatweb`, `wafw00f`, `tech_detect` tool |
| Crawl / archives / JS | `katana -jc`, `gospider`, `gau`, `waybackurls`, JS-Snooper, jsniper.sh, `retire`, `js-beautify` (the `crawl_hosts`, `url_harvest` and `js_harvest` tools wrap these); `uro`, `gowitness` on newer images |
| Content / params | `ffuf`, `feroxbuster`, `gobuster`, `dirsearch`, `arjun`, `x8` |
| Secrets | `trufflehog`, `gitleaks` |
| TLS | `sslyze` |

## Web exploitation

| Task | Tools |
|---|---|
| Templates / scanners | `nuclei`, `wapiti`, `nikto` |
| SQLi / XSS / cmdi | `sqlmap`, `dalfox`, `commix` |
| Smuggling | `smuggler` |
| JWT | `jwt_tool`, `jwtxpl` (jwtxploiter), `john` (crack HS256 with `passwords/jwt-secrets.txt`) |
| Deserialization | `ysoserial` (wrapper with module opens), `phpggc` (php-cli installed) |
| OOB | `interactsh-client` |
| gRPC | `grpcurl`; Python `blackboxprotobuf` |
| WebSocket | Python `websockets` in `/app/.venv` |
| SAML | Python `signxml`, `lxml` |
| .NET ViewState / keys | `badsecrets` |
| Brute force (only where allowed) | `hydra` |
| WAF fingerprint / bypass | `wafw00f`; sqlmap `--tamper`, `dalfox --waf-evasion`, commix `--tamper` — method in `exploitation/waf_bypass` |

## Code analysis

`opengrep` (alias `semgrep`; rules in `/opt/opengrep-rules`), `ast-grep`/`sg`,
`tree-sitter`, `bandit`, `eslint`, `jshint`, `trivy fs`, `govulncheck`.

## Mobile, reversing, firmware, native

| Task | Tools |
|---|---|
| Android static | `apktool`, `jadx`, `apkleaks` |
| Dynamic (needs operator device/emulator) | `adb`, `frida`, `frida-ps`, `objection` |
| Reversing | `radare2`/`r2`, `rabin2`, `strings`, `gdb`, `strace`, `ltrace`, `upx` — Ghidra on demand: `sudo apt-get install -y ghidra` |
| Firmware | `binwalk`, `unsquashfs`, `qemu-<arch>` (e.g. `qemu-arm`, `qemu-mips`) |
| Fuzzing | `afl-fuzz` (afl++), `clang -fsanitize=fuzzer,address` |

## Web3

`forge`, `cast`, `anvil`, `chisel` (Foundry), `slither`, `solc-select`. On demand:
Solana CLI / Anchor (`web3/solana_programs`), `halmos`, `echidna`. Forking needs an
RPC URL (`ETH_RPC_URL`) from the operator.

## Infrastructure and post-exploitation

| Task | Tools |
|---|---|
| Service clients | `redis-cli`, `mysql`, `psql`, `ldapsearch`, `smbclient`, `nxc` (netexec), impacket scripts (`impacket-*`), `snmpwalk`, `showmount`, `rsync`, `mosquitto_sub`, `swaks` |
| Plumbing | `socat`, `ncat`, `proxychains4`, `tcpdump`, `7z` |
| Privesc helpers to upload | `/opt/privesc/`: `linpeas.sh`, `pspy64`, `deepce.sh`, `cdk`, `winPEASx64.exe`, `winPEAS.bat`, `PrivescCheck.ps1` |

## Wordlists

`/opt/wordlists/` short names → curated SecLists at `/usr/share/seclists/`:

| Need | Path |
|---|---|
| Directories | `discovery/short.txt` (raft-small), `medium.txt` (raft-medium), `large.txt` (DirBuster medium) |
| Files / words / extensions | `discovery/files.txt`, `words.txt`, `extensions.txt` |
| API / GraphQL / Spring | `discovery/api.txt`, `api-endpoints.txt`, `graphql.txt`, `spring-boot.txt` |
| CMS | `discovery/wp-plugins.txt`, `/usr/share/seclists/Discovery/Web-Content/CMS/` |
| Parameters | `params/all.txt` (burp-parameter-names), `params/ldap.txt` |
| Subdomains | `dns/small.txt` (5k), `medium.txt` (20k), `large.txt` (110k) |
| Passwords | `passwords/top1000.txt`, `top10k.txt`, `default-credentials/`, `jwt-secrets.txt` |
| Fuzzing payloads | `fuzz/` (LFI, XSS, SQLi, special chars, ...) |
| Upload payloads | `/usr/share/seclists/Payloads/` (file names, zip traversal, images), `/usr/share/seclists/Web-Shells/` |

Anything else: `git clone --depth 1 https://github.com/danielmiessler/SecLists /tmp/SecLists`.

## Python

`/app/.venv` (default `python3`): requests, httpx, h2, bs4, lxml, pyjwt,
cryptography, pycryptodome, websockets, mmh3, signxml, blackboxprotobuf,
badsecrets, dnspython, Caido SDK. Install more with `pip install` (venv) or `pipx`.
