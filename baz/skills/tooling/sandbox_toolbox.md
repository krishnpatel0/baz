---
name: sandbox_toolbox
description: Map of every tool and wordlist in the Baz sandbox by task — which binary to reach for, where helper files live, and what still needs an on-demand install
---

# Sandbox Toolbox

Use the installed tool before writing your own. Each row: task → tool → note.

Proxy: curl, python, sqlmap, dalfox, commix and the browser go through Caido, so
test traffic is captured. Bulk probing tools run direct (wrappers in
`/usr/local/baz-direct/bin`): httpx, katana, nuclei, naabu, subfinder, dnsx, tlsx,
gau, waybackurls, waymore, gospider, ffuf, feroxbuster, gobuster, dirsearch, kr,
x8, arjun, gowitness, getJS, subjs. A `502` page titled `Caido` is the proxy failing
upstream, not the host: retry direct with `curl --noproxy '*'`.

## Recon and discovery

| Task | Tools |
|---|---|
| Subdomains / DNS | `subfinder`, `dnsx`, `massdns`, `dig`, `alterx` (permutations), `tlsx` (cert SANs), `asnmap`/`mapcidr` (ASN ranges), `cdncheck`, `subzy` (takeovers) |
| Internet-wide data | Shodan API with `$SHODAN_API_KEY` and InternetDB (`shodan` skill) |
| Ports / services | `naabu`, `nmap` (+NSE), `ncat` |
| HTTP probing, screenshots, tech | `httpx -title -tech-detect -screenshot`, `gowitness`, `whatweb`, `wafw00f`, `tech_detect` tool |
| Crawl / archives / JS | `katana -jc`, `gospider`, `gau`, `waybackurls`, `waymore`, `getJS`, `subjs`, `xnLinkFinder`, `jsluice`, `sourcemapper`, `~/tools/JS-Snooper/js_snooper.sh`, `~/tools/jsniper.sh/jsniper.sh`, `retire`, `js-beautify`, `uro`, `unfurl`, `anew`, `qsreplace` |
| Content / params | `ffuf`, `feroxbuster`, `gobuster`, `dirsearch`, `kr` (kiterunner, API routes), `shortscan` (IIS 8.3 names), `cewler` (target wordlists), `arjun`, `x8`; wordlists in `/opt/wordlists/assetnote/` and `/usr/share/seclists/` (`hidden_surface` skill) |
| HTTP chains | Python `requests.Session` scripts with an assertion per step (`hurl` skill; the Hurl binary is not installed) |
| GraphQL | `clairvoyance` (schema recovery without introspection) |
| Known CVEs | `vulnx`, `nuclei` (templates in `~/.local/nuclei-templates`), Exploit-DB index `/opt/exploitdb/files_exploits.csv`, `poc-vet` (check a downloaded PoC before running it; `version_1day` skill) |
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
| Brute force (only where the program explicitly allows it; default credentials on your own lab are the usual case) | `hydra` with `-t 1 -W 3` and a short list |
| WAF fingerprint / bypass | `wafw00f`; sqlmap `--tamper`, `dalfox --waf-evasion`, commix `--tamper` — method in `exploitation/waf_bypass` |

## Code analysis

`opengrep` (alias `semgrep`; rules in `/opt/opengrep-rules`), `ast-grep`/`sg`,
`tree-sitter`, `bandit`, `eslint`, `jshint`, `trivy fs`, `govulncheck`.

## Mobile, reversing, firmware, native

| Task | Tools |
|---|---|
| Android (static only) | `apkeep` (download by package id), `apksigner` (verify the signer), `apktool`, `jadx`, `apkleaks` |
| Reversing | `radare2`/`r2`, `rabin2`, `strings`, `gdb`, `strace`, `ltrace`, `upx` — Ghidra on demand: `sudo apt-get install -y ghidra` |
| Firmware | `binwalk`, `unsquashfs`, `qemu-<arch>` (e.g. `qemu-arm`, `qemu-mips`) |
| Fuzzing | `afl-fuzz` (afl++), `clang -fsanitize=fuzzer,address` |

## Web3

`forge`, `cast`, `anvil`, `chisel` (Foundry: build, fuzz and invariant tests,
mainnet-fork PoCs), `slither` (static analysis), `echidna` and
`medusa` (property fuzzing), `halmos` (symbolic tests), `heimdall` (decompile an
unverified contract from its bytecode), `solc-select`. Forking works on public
RPCs (`https://ethereum-rpc.publicnode.com` and the same per chain);
`ETH_RPC_URL` from the operator is faster. Solana: `web3/solana_programs`.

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
| Upload payloads | `/usr/share/seclists/Payloads/` (file names, zip traversal, images); `/usr/share/seclists/Web-Shells/` is reference only — prove execution with a fixed-output marker file (`exploitation/post_exploitation`), never an interactive webshell |

Anything else: `git clone --depth 1 https://github.com/danielmiessler/SecLists /tmp/SecLists`.

## Python

`/app/.venv` (default `python3`): requests, httpx, h2, bs4, lxml, pyjwt,
cryptography, pycryptodome, websockets, mmh3, signxml, blackboxprotobuf,
badsecrets, dnspython, Caido SDK. Install more with `pip install` (venv) or `pipx`.
