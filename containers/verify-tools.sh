#!/bin/bash
# Verify the sandbox tool rack: every tool the skills and system prompt name must
# resolve and run. Usage (from the repo root):
#   docker run --rm --entrypoint bash -v "$PWD/containers:/c" baz-sandbox:dev /c/verify-tools.sh
# Exit code = number of missing tools.

source /home/pentester/.profile 2>/dev/null || true
missing=0
have() { for b in "$@"; do if command -v "$b" >/dev/null 2>&1; then printf 'ok   %s\n' "$b"; else printf 'MISS %s\n' "$b"; missing=$((missing + 1)); fi; done; }

echo "== recon / web"
have nmap ncat naabu subfinder dnsx httpx katana gospider gau waybackurls ffuf feroxbuster gobuster \
     dirsearch arjun x8 wafw00f whatweb nikto sslyze massdns nuclei wapiti sqlmap dalfox commix smuggler \
     interactsh-client vulnx subzy trufflehog gitleaks trivy retire js-beautify eslint jshint obscura cloudflared
echo "== code analysis"
have opengrep semgrep ast-grep sg tree-sitter bandit govulncheck
echo "== auth / exploitation"
have jwt_tool jwtxpl john hydra ysoserial phpggc php java grpcurl
echo "== mobile / reversing / firmware / native"
have apkeep apktool jadx apksigner apkleaks r2 rabin2 gdb strace ltrace binwalk upx \
     unsquashfs qemu-arm afl-fuzz clang
echo "== web3"
have forge cast anvil chisel slither solc-select crytic-compile echidna medusa halmos z3 heimdall \
     cargo rustc solana
echo "== infrastructure / post-exploitation"
have redis-cli mysql psql ldapsearch smbclient nxc impacket-secretsdump snmpwalk showmount rsync \
     mosquitto_sub swaks socat tcpdump proxychains4 7z
echo "== browser / proxy"
have chromium playwright-mcp chrome-devtools-mcp supergateway agent-browser caido-cli
echo "== privesc helpers (/opt/privesc)"
for f in linpeas.sh pspy64 deepce.sh cdk winPEASx64.exe winPEAS.bat PrivescCheck.ps1; do
    if [ -s "/opt/privesc/$f" ]; then echo "ok   $f"; else echo "MISS $f"; missing=$((missing + 1)); fi
done
echo "== python venv modules"
for m in requests httpx h2 bs4 lxml jwt cryptography Crypto websockets mmh3 signxml blackboxprotobuf badsecrets dns caido_sdk_client; do
    if /app/.venv/bin/python -c "import $m" 2>/dev/null; then echo "ok   py:$m"; else echo "MISS py:$m"; missing=$((missing + 1)); fi
done
echo "== wordlists"
for f in discovery/short.txt discovery/medium.txt discovery/files.txt discovery/common.txt discovery/api.txt \
         discovery/graphql.txt discovery/wp-plugins.txt params/all.txt params/ldap.txt dns/medium.txt \
         passwords/top1000.txt passwords/jwt-secrets.txt usernames/top100.txt fuzz/LFI/LFI-Jhaddix.txt; do
    if [ -s "/opt/wordlists/$f" ]; then echo "ok   $f"; else echo "MISS $f"; missing=$((missing + 1)); fi
done
dangling=$(find -L /opt/wordlists -type l | wc -l)
echo "dangling wordlist links: $dangling"; missing=$((missing + dangling))
echo
echo "missing: $missing"
exit "$missing"
