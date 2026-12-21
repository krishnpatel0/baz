# Every stage starts from this exact Kali image. `:latest` alone changes
# whenever Kali publishes, which throws away the whole build cache (an
# hours-long rebuild). Move to a newer Kali on purpose: update the digest
# (`docker buildx imagetools inspect kalilinux/kali-rolling:latest`).
ARG BASE_IMAGE=kalilinux/kali-rolling:latest@sha256:84f3e2652478d27ec240743a5935be6948c409e099207f407517f7891ab56321

# ---------------------------------------------------------------------------
# Builder stage: compile the Go tools here so the Go toolchain (~225MB) and the
# module/build caches never reach the runtime image. The resulting binaries are
# statically linked and copied into the final stage.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS gobuilder

RUN apt-get update && \
    apt-get install -y kali-archive-keyring && \
    apt-get update && \
    apt-get install -y --no-install-recommends golang-go git ca-certificates

ENV GOBIN=/out/bin
ENV CGO_ENABLED=0
RUN mkdir -p /out/bin && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest 2>/dev/null || true; \
    go install -v github.com/tomnomnom/waybackurls@latest 2>/dev/null || true; \
    go install -v github.com/hahwul/dalfox/v2@latest 2>/dev/null || true; \
    go install -v github.com/PentestPad/subzy@latest 2>/dev/null || true; \
    go install -v github.com/projectdiscovery/cvemap/cmd/vulnx@latest && \
    go install -v github.com/jaeles-project/gospider@latest && \
    go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest && \
    go install -v golang.org/x/vuln/cmd/govulncheck@latest
# DNS resolution at scale (recon), gRPC client (protocols/grpc).
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/fullstorydev/grpcurl/cmd/grpcurl@latest
# Recon extras (non-fatal): TLS SAN/cert pivoting, ASN -> CIDR, CIDR expansion,
# subdomain permutations, CDN/WAF detection, visual recon.
RUN for pkg in \
        github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
        github.com/projectdiscovery/asnmap/cmd/asnmap@latest \
        github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest \
        github.com/projectdiscovery/alterx/cmd/alterx@latest \
        github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest \
        github.com/sensepost/gowitness@latest \
        github.com/bitquark/shortscan/cmd/shortscan@latest; do \
        go install -v "$pkg" || echo "WARNING: $pkg not installed"; \
    done
# pspy is uploaded to targets during privilege-escalation work, never run here;
# built static so it runs on any Linux target.
RUN mkdir -p /out/privesc && \
    git clone --depth 1 https://github.com/DominicBreuker/pspy.git /tmp/pspy && \
    cd /tmp/pspy && go build -o /out/privesc/pspy64 . || echo "WARNING: pspy not built"

RUN git clone --depth 1 --branch v1.8.0 https://github.com/projectdiscovery/katana.git /tmp/katana && \
    cd /tmp/katana && \
    go get github.com/jackc/pgx/v5@v5.9.0 && \
    go mod tidy && \
    go build -o /out/bin/katana ./cmd/katana

RUN GOBIN=/out/gitleaks go install -v -ldflags "-X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" github.com/zricethezav/gitleaks/v8@v8.30.1

# ---------------------------------------------------------------------------
# Wordlist stage: full SecLists is 1.85 GB; ship a curated subset at the SAME
# paths under /usr/share/seclists (agents and models type those paths from
# habit), never the whole package. Missing files fail the build loudly: the
# previous curated copy used `|| true` and silently shipped empty folders.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS wordlists
RUN apt-get update && apt-get install -y kali-archive-keyring && apt-get update && \
    apt-get install -y --no-install-recommends seclists
RUN set -eu; \
    S=/usr/share/seclists; O=/out/seclists; mkdir -p "$O"; cd "$S"; \
    keep() { for p in "$@"; do \
        if [ -e "$p" ]; then cp -a --parents "$p" "$O/"; else echo "$p" >> /out/MISSING; fi; \
    done; }; \
    keep Discovery/Web-Content/raft-small-directories.txt Discovery/Web-Content/raft-small-files.txt \
         Discovery/Web-Content/raft-small-words.txt Discovery/Web-Content/raft-medium-directories.txt \
         Discovery/Web-Content/raft-medium-directories-lowercase.txt Discovery/Web-Content/raft-medium-files.txt \
         Discovery/Web-Content/raft-medium-words.txt Discovery/Web-Content/raft-medium-extensions.txt \
         Discovery/Web-Content/common.txt Discovery/Web-Content/quickhits.txt Discovery/Web-Content/big.txt \
         Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt Discovery/Web-Content/combined_directories.txt \
         Discovery/Web-Content/burp-parameter-names.txt Discovery/Web-Content/BurpSuite-ParamMiner \
         Discovery/Web-Content/graphql.txt Discovery/Web-Content/api Discovery/Web-Content/common-api-endpoints-mazen160.txt \
         Discovery/Web-Content/Common-DB-Backups.txt Discovery/Web-Content/web-extensions.txt \
         Discovery/Web-Content/Web-Servers Discovery/Web-Content/Programming-Language-Specific \
         Discovery/Web-Content/hashicorp-consul-api.txt Discovery/Web-Content/hashicorp-vault.txt \
         Discovery/Web-Content/mcp-server.txt Discovery/Web-Content/oauth-oidc-scopes.txt \
         Discovery/Web-Content/LinuxFileList.txt Discovery/Web-Content/UnixDotfiles.fuzz.txt \
         Discovery/Web-Content/JavaScript-Miners.txt Discovery/Web-Content/Logins.fuzz.txt \
         Discovery/Web-Content/default-web-root-directory-linux.txt Discovery/Web-Content/default-web-root-directory-windows.txt \
         Discovery/DNS/subdomains-top1million-5000.txt Discovery/DNS/subdomains-top1million-20000.txt \
         Discovery/DNS/subdomains-top1million-110000.txt Discovery/DNS/bitquark-subdomains-top100000.txt \
         Discovery/DNS/namelist.txt Discovery/DNS/deepmagic.com-prefixes-top500.txt Discovery/DNS/tlds.txt \
         Discovery/DNS/services-names.txt Discovery/Infrastructure Discovery/SNMP Discovery/Variables \
         Passwords/Common-Credentials/Pwdb_top-1000.txt Passwords/Common-Credentials/Pwdb_top-10000.txt \
         Passwords/Common-Credentials/10k-most-common.txt Passwords/Common-Credentials/darkweb2017_top-10000.txt \
         Passwords/Default-Credentials Passwords/scraped-JWT-secrets.txt \
         Usernames/top-usernames-shortlist.txt Usernames/cirt-default-usernames.txt Usernames/Names \
         Payloads/File-Names Payloads/Zip-Traversal Payloads/Images Payloads/Anti-Virus \
         Web-Shells Pattern-Matching README.md; \
    # every CMS list under 2 MB (wp-plugins, wp-themes, drupal, joomla, ...)
    find Discovery/Web-Content/CMS -maxdepth 1 -type f -size -2M -exec cp -a --parents {} "$O/" \; ; \
    # all fuzzing lists except the 363 MB User-Agents corpus
    find Fuzzing -path Fuzzing/User-Agents -prune -o -type f -print | while read -r f; do cp -a --parents "$f" "$O/"; done; \
    printf '%s\n' "Curated SecLists subset shipped by the Baz sandbox (full set: 1.85 GB)." \
        "Need something missing? git clone --depth 1 https://github.com/danielmiessler/SecLists /tmp/SecLists" \
        > "$O/README-baz.txt"; \
    if [ -s /out/MISSING ]; then echo "SecLists paths moved upstream; update the Dockerfile:"; cat /out/MISSING; exit 1; fi; \
    du -sh "$O"

# ---------------------------------------------------------------------------
# Hidden-surface stage (skill reconnaissance/hidden_surface): content-discovery
# tools and Assetnote's wordlists, built from real-world crawl data. Assetnote
# renames its files on every refresh, so the current names come from its index;
# each list lands under a stable name in /out/assetnote. Kept in its own stages
# and copied in at the end of the image so changes here rebuild only that layer.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS surfacebuilder
RUN apt-get update && apt-get install -y kali-archive-keyring && apt-get update && \
    apt-get install -y --no-install-recommends golang-go git ca-certificates gcc libc6-dev
ENV GOBIN=/out/bin
RUN mkdir -p /out/bin && for pkg in \
        github.com/assetnote/kiterunner/cmd/kiterunner@latest \
        github.com/tomnomnom/anew@latest \
        github.com/tomnomnom/unfurl@latest \
        github.com/tomnomnom/qsreplace@latest \
        github.com/denandz/sourcemapper@latest \
        github.com/003random/getJS/v2@latest \
        github.com/lc/subjs@latest; do \
        CGO_ENABLED=0 go install -v "$pkg" || echo "WARNING: $pkg not installed"; \
    done; \
    # jsluice parses JavaScript with tree-sitter, which needs cgo.
    CGO_ENABLED=1 go install -v github.com/BishopFox/jsluice/cmd/jsluice@latest \
        || echo "WARNING: jsluice not installed"; \
    [ -x /out/bin/kiterunner ] && ln -s kiterunner /out/bin/kr || true; \
    rm -rf /root/go /root/.cache

FROM ${BASE_IMAGE} AS assetnote
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN set -u; O=/out/assetnote; mkdir -p "$O/tech" "$O/kite"; cd "$O"; \
    for f in automated kiterunner technologies manual; do \
        curl -fsSL --retry 3 "https://wordlists.assetnote.io/data/$f.json"; echo; \
    done | grep -oE "https://wordlists-cdn\.assetnote\.io/(\./)?(raw)?data/[a-z]+/[A-Za-z0-9_.-]+" \
         | sed 's#/\./#/#' | sort -u > index.txt; \
    get() { url=$(grep -E "$1" index.txt | head -1); \
        if [ -n "$url" ]; then curl -fsSL --retry 3 -o "$2" "$url" || echo "WARNING: $2"; else echo "WARNING: no $1"; fi; }; \
    for pair in apiroutes:apiroutes directories_1m:directories parameters_top_1m:parameters php:php \
                aspx_asp_cfm_svc_ashx_asmx:aspx jsp_jspa_do_action:jsp cgi_pl:cgi txt:txt xml:xml; do \
        get "/automated/httparchive_${pair%%:*}_[0-9_]+\.txt$" "${pair##*:}.txt"; \
    done; \
    for tech in adobe_experience_manager apache cherrypy coldfusion django express flask laravel rails spring symfony tomcat yii zend; do \
        get "/technologies/httparchive_${tech}_[0-9_]+\.txt$" "tech/${tech}.txt"; \
    done; \
    for m in bak dot_filenames raft-large-directories raft-large-files raft-large-words do cfm; do \
        get "/manual/${m}\.txt$" "${m}.txt"; \
    done; \
    get "/kiterunner/swagger-wordlist\.txt$" swagger-wordlist.txt; \
    for k in routes-small routes-large; do \
        get "/kiterunner/${k}\.kite\.tar\.gz$" "kite/${k}.kite.tar.gz" && \
        tar -xzf "kite/${k}.kite.tar.gz" -C kite && rm -f "kite/${k}.kite.tar.gz"; \
    done; \
    rm -f index.txt; ls -la "$O" "$O/kite"; du -sh "$O"
# Exploit-DB's index (skill version_1day): CVE -> exploit file, fetched raw on demand.
RUN mkdir -p /out/exploitdb && curl -fsSL --retry 3 -o /out/exploitdb/files_exploits.csv \
        https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv \
    || echo "WARNING: exploit-db index not fetched"

# ---------------------------------------------------------------------------
# Caido stage: install the PINNED Caido CLI (containers/caido.version), verified
# against Caido's published SHA-512. The binary comes from containers/vendor/,
# filled on the host by `bash scripts/fetch-caido.sh`, because the build network
# often cannot reach caido.download. If it is absent the stage tries the pinned
# URL once more; if that fails too the build stops: an image without Caido
# captures no traffic, so it must never ship silently.
# A separate stage, so the 43 MB archive never lands in a runtime layer.
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS caido
RUN apt-get update && apt-get install -y kali-archive-keyring && apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl openssl && \
    rm -rf /var/lib/apt/lists/*
COPY containers/caido.version /tmp/caido.version
COPY containers/vendor/ /tmp/vendor/
RUN set -eu; . /tmp/caido.version; \
    case "$(uname -m)" in \
        x86_64) arch=x86_64; expected="$CAIDO_SHA512_X86_64" ;; \
        aarch64|arm64) arch=aarch64; expected="$CAIDO_SHA512_AARCH64" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    name="caido-cli-v${CAIDO_VERSION}-linux-${arch}.tar.gz"; \
    src="/tmp/vendor/$name"; \
    if [ ! -s "$src" ]; then \
        echo "containers/vendor/$name not found; trying caido.download"; \
        curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 20 -o "$src" \
            "https://caido.download/releases/v${CAIDO_VERSION}/$name" || rm -f "$src"; \
    fi; \
    if [ ! -s "$src" ]; then \
        echo "ERROR: Caido CLI v${CAIDO_VERSION} is not available to the build." >&2; \
        echo "       Run on the host, from the repo root:  bash scripts/fetch-caido.sh" >&2; \
        exit 1; \
    fi; \
    actual=$(openssl dgst -sha512 -binary "$src" | base64 -w0); \
    if [ "$actual" != "$expected" ]; then \
        echo "ERROR: SHA-512 mismatch for $name (got $actual)" >&2; exit 1; \
    fi; \
    mkdir -p /out && tar -xzf "$src" -C /out && chmod 0755 /out/caido-cli; \
    /out/caido-cli --version | grep -F "$CAIDO_VERSION"

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE}

LABEL description="AI Agent Penetration Testing Environment with Comprehensive Automated Tools"

# Never write docs, man pages or non-English locales. Deleting them in a later
# layer (as this file used to) does not shrink the image — the bytes stay in
# the layer that installed them. Excluding them at install time does.
# man1 must still exist as a directory: JRE postinst creates alternatives there.
RUN printf '%s\n' \
        'path-exclude=/usr/share/doc/*' 'path-include=/usr/share/doc/*/copyright' \
        'path-exclude=/usr/share/man/*' 'path-exclude=/usr/share/info/*' \
        'path-exclude=/usr/share/locale/*' 'path-include=/usr/share/locale/en*' \
        'path-include=/usr/share/locale/locale.alias' \
        > /etc/dpkg/dpkg.cfg.d/01-baz-nodoc && \
    mkdir -p /usr/share/man/man1

# pip/uv/pipx caches were baked into layers (387 MB of ~/.cache/uv); never keep them.
ENV PIP_NO_CACHE_DIR=1 UV_NO_CACHE=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && \
    apt-get install -y kali-archive-keyring sudo && \
    apt-get update && \
    apt-get upgrade -y && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash pentester && \
    usermod -aG sudo pentester && \
    echo "pentester ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers && \
    touch /home/pentester/.hushlogin

RUN mkdir -p /home/pentester/tools /app/certs && \
    chown -R pentester:pentester /app/certs /home/pentester/tools

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    wget curl git vim nano unzip tar \
    apt-transport-https ca-certificates gnupg lsb-release \
    software-properties-common \
    gcc libc6-dev \
    python3 python3-pip python3-venv python3-setuptools \
    # headers: badsecrets pulls yara-python, a C extension built at install
    python3-dev \
    net-tools dnsutils whois \
    file xxd \
    jq parallel ripgrep grep psmisc \
    less procps htop \
    iproute2 iputils-ping netcat-traditional \
    nmap ncat ndiff \
    sqlmap nuclei subfinder naabu ffuf \
    nodejs npm pipx \
    golang-go \
    libcap2-bin \
    gdb strace ltrace \
    libnss3-tools \
    chromium fonts-liberation fonts-noto-core fonts-noto-cjk \
    feroxbuster \
    gobuster \
    hydra \
    john \
    whatweb \
    nikto \
    sslyze \
    nbtscan \
    massdns \
    wapiti \
    # runtime for phpggc (it shipped without php and could not run)
    php-cli \
    # network plumbing for proofs and tunnels
    socat tcpdump proxychains4 p7zip-full \
    # database and directory clients for proving reach (post_exploitation)
    default-mysql-client postgresql-client ldap-utils \
    && rm -rf /var/lib/apt/lists/*


RUN setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)

USER pentester
RUN openssl ecparam -name prime256v1 -genkey -noout -out /app/certs/ca.key && \
    openssl req -x509 -new -key /app/certs/ca.key \
    -out /app/certs/ca.crt \
    -days 3650 \
    -subj "/C=US/ST=CA/O=Security Testing/CN=Testing Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" && \
    openssl pkcs12 -export \
    -out /app/certs/ca.p12 \
    -inkey /app/certs/ca.key \
    -in /app/certs/ca.crt \
    -passout pass:"" \
    -name "Testing Root CA" && \
    chmod 644 /app/certs/ca.crt && \
    chmod 600 /app/certs/ca.key && \
    chmod 600 /app/certs/ca.p12

USER root
RUN cp /app/certs/ca.crt /usr/local/share/ca-certificates/ca.crt && \
    update-ca-certificates

RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

USER pentester
WORKDIR /tmp

# Go tools are built in the gobuilder stage; copy the static binaries only.
COPY --from=gobuilder --chown=pentester:pentester /out/bin/ /home/pentester/go/bin/

RUN nuclei -update-templates

RUN pipx install arjun && \
    pipx install dirsearch && \
    pipx inject dirsearch 'setuptools<81' && \
    pipx install wafw00f && \
    (pipx install uro || echo "WARNING: uro not installed") && \
    rm -rf /home/pentester/.cache

ENV NPM_CONFIG_PREFIX=/home/pentester/.npm-global
RUN mkdir -p /home/pentester/.npm-global

RUN npm install -g retire@latest && \
    npm install -g eslint@latest && \
    npm install -g js-beautify@latest && \
    npm install -g @ast-grep/cli@latest && \
    npm install -g tree-sitter-cli@latest && \
    npm install -g agent-browser@0.26.0 && \
    # Browser inspection layer. chrome-devtools-mcp turns the DevTools panel
    # (console, network bodies, isolated cookie jars, evaluate_script) into MCP
    # tool calls; supergateway republishes its stdio transport over HTTP so the
    # host-side MCP client can reach it. Both pinned: the bridge command in
    # baz/browser/stack.py is built against this exact argument surface.
    npm install -g chrome-devtools-mcp@1.12.0 && \
    npm install -g supergateway@4.2.1 && \
    # Playwright MCP: the agents' hands on real pages (the browser_* tools). It
    # attaches over CDP to the same Chromium the DevTools server inspects (see
    # baz/browser/stack.py); pinned to the version playwright_tools.json mirrors.
    npm install -g @playwright/mcp@0.0.85 && \
    npm cache clean --force && \
    # ast-grep ships two identical binaries (`ast-grep` and `sg`); dedupe (~52MB)
    ln -sf ast-grep /home/pentester/.npm-global/lib/node_modules/@ast-grep/cli/sg

ENV AGENT_BROWSER_EXECUTABLE_PATH=/usr/bin/chromium
ENV AGENT_BROWSER_USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
ENV AGENT_BROWSER_ARGS="--disable-blink-features=AutomationControlled,--no-first-run,--no-default-browser-check,--lang=en-US"
ENV AGENT_BROWSER_SCREENSHOT_DIR=/workspace/.agent-browser-screenshots
ENV AGENT_BROWSER_IDLE_TIMEOUT_MS=180000
USER root
RUN set -eu; \
    { \
        for var in AGENT_BROWSER_EXECUTABLE_PATH AGENT_BROWSER_USER_AGENT \
                   AGENT_BROWSER_ARGS AGENT_BROWSER_SCREENSHOT_DIR \
                   AGENT_BROWSER_IDLE_TIMEOUT_MS; do \
            eval "value=\${$var}"; \
            printf 'export %s="${%s:-%s}"\n' "$var" "$var" "$value"; \
        done; \
    } > /tmp/agent-browser.sh; \
    install -m 0644 /tmp/agent-browser.sh /etc/profile.d/agent-browser.sh; \
    rm /tmp/agent-browser.sh; \
    env -i bash -lc 'test "${AGENT_BROWSER_IDLE_TIMEOUT_MS}" = "180000"'
USER pentester
RUN /home/pentester/.npm-global/bin/agent-browser doctor --offline --quick

RUN set -eux; \
    TS_PARSER_DIR="/home/pentester/.tree-sitter/parsers"; \
    mkdir -p "${TS_PARSER_DIR}"; \
    for repo in tree-sitter-java tree-sitter-javascript tree-sitter-python tree-sitter-go tree-sitter-bash tree-sitter-json tree-sitter-yaml tree-sitter-typescript; do \
        if [ "$repo" = "tree-sitter-yaml" ]; then \
            repo_url="https://github.com/tree-sitter-grammars/${repo}.git"; \
        else \
            repo_url="https://github.com/tree-sitter/${repo}.git"; \
        fi; \
        if [ ! -d "${TS_PARSER_DIR}/${repo}" ]; then \
            git clone --depth 1 "${repo_url}" "${TS_PARSER_DIR}/${repo}"; \
        fi; \
    done; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" "${TS_PARSER_DIR}/tree-sitter-typescript-typescript"; \
    fi; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" "${TS_PARSER_DIR}/tree-sitter-typescript-tsx"; \
    fi; \
    tree-sitter init-config >/dev/null 2>&1 || true; \
    TS_CONFIG="/home/pentester/.config/tree-sitter/config.json"; \
    mkdir -p "$(dirname "${TS_CONFIG}")"; \
    [ -f "${TS_CONFIG}" ] || printf '{}\n' > "${TS_CONFIG}"; \
    TMP_CFG="$(mktemp)"; \
    jq --arg p "${TS_PARSER_DIR}" '.["parser-directories"] = ((.["parser-directories"] // []) + [$p] | unique)' "${TS_CONFIG}" > "${TMP_CFG}"; \
    mv "${TMP_CFG}" "${TS_CONFIG}"

WORKDIR /home/pentester/tools
RUN git clone https://github.com/aravind0x7/JS-Snooper.git && \
    chmod +x JS-Snooper/js_snooper.sh && \
    git clone https://github.com/xchopath/jsniper.sh.git && \
    chmod +x jsniper.sh/jsniper.sh && \
    git clone https://github.com/ticarpi/jwt_tool.git && \
    chmod +x jwt_tool/jwt_tool.py

USER root

# Install trufflehog into a pentester-owned dir on PATH so its runtime self-update
# (which replaces the binary in place) succeeds: as non-root `pentester` it cannot
# overwrite a root-owned binary under /usr/local/bin, which otherwise fails with
# "cannot move binary" and aborts the scan. Pin the initial version for
# reproducible builds; self-update then pulls fresh detectors at runtime.
ARG TRUFFLEHOG_VERSION=3.99.2
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /home/pentester/.local/bin "v${TRUFFLEHOG_VERSION}" && \
    chown -R pentester:pentester /home/pentester/.local
COPY --from=gobuilder /out/gitleaks/gitleaks /usr/local/bin/gitleaks

ARG TRIVY_VERSION=0.76.1
ARG TRIVY_SHA256_X86=c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0
ARG TRIVY_SHA256_AARCH64=e174dff2a6dba5e3ae41f8d0537a6324405bd08132497340304c6b20e0f16a1f
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) TRIVY_ARCH="64bit"; TRIVY_SHA256="${TRIVY_SHA256_X86}" ;; \
        aarch64|arm64) TRIVY_ARCH="ARM64"; TRIVY_SHA256="${TRIVY_SHA256_AARCH64}" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" -o /tmp/trivy.tgz; \
    echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    rm -f /tmp/trivy /tmp/trivy.tgz; \
    trivy --version

# CVE-2026-111497: out-of-bounds write in the brotli decoder, fixed in brotli
# 1.2.1 (Debian 1.2.1-1; 1.2.0-4.1 has left the archive). kali-rolling ships 1.2.0-4; node, curl and
# python3 in this image all load the shared libbrotlidec, so every HTTP client here
# would decode a malicious `Content-Encoding: br` response with the vulnerable
# code. Install the fixed Debian packages until Kali picks them up.
ARG BROTLI_DEB_VERSION=1.2.1-1
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    for pkg in libbrotli1 python3-brotli; do \
        curl -fsSL "https://deb.debian.org/debian/pool/main/b/brotli/${pkg}_${BROTLI_DEB_VERSION}_${ARCH}.deb" -o "/tmp/${pkg}.deb"; \
    done; \
    dpkg -i /tmp/libbrotli1.deb /tmp/python3-brotli.deb; \
    rm -f /tmp/libbrotli1.deb /tmp/python3-brotli.deb; \
    test "$(dpkg-query -W -f='${Version}' libbrotli1)" = "${BROTLI_DEB_VERSION}"; \
    node -e 'const z=require("zlib");z.brotliDecompressSync(z.brotliCompressSync(Buffer.from("ok")))'

ARG OPENGREP_VERSION=1.31.0
ARG OPENGREP_SHA256_X86=dbbe3c2058dbe600c449a8ba22ea79a1643a6660658400090d0323a8d0d31147
ARG OPENGREP_SHA256_AARCH64=2b713a29a00237f85408b83002fc111db5b94c7fa8d263f0a93184a960655d9d
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) OPENGREP_ARCH="x86"; OPENGREP_SHA256="${OPENGREP_SHA256_X86}" ;; \
        aarch64|arm64) OPENGREP_ARCH="aarch64"; OPENGREP_SHA256="${OPENGREP_SHA256_AARCH64}" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_${OPENGREP_ARCH}" -o /tmp/opengrep; \
    echo "${OPENGREP_SHA256}  /tmp/opengrep" | sha256sum -c -; \
    install -m 0755 /tmp/opengrep /usr/local/bin/opengrep; \
    rm -f /tmp/opengrep; \
    opengrep --version

# Opengrep ships no rule registry of its own; bake the community ruleset so
# scans run offline. Keep only rule YAML and LICENSE; drop tests, fixtures,
# tooling, and rules marked with a proprietary license.
ARG OPENGREP_RULES_REF=f1d2b562b414783763fd02a6ed2736eaed622efa
RUN set -eux; \
    mkdir -p /opt/opengrep-rules; \
    curl -fsSL "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/${OPENGREP_RULES_REF}" \
        | tar -xz --strip-components=1 -C /opt/opengrep-rules; \
    cd /opt/opengrep-rules; \
    rm -rf .github scripts stats; \
    find . -maxdepth 1 -type f ! -name LICENSE -delete; \
    find . -mindepth 2 -type f \( ! \( -name '*.yaml' -o -name '*.yml' \) -o -name '*.test.yaml' -o -name '*.test.yml' -o -name '.*' \) -delete; \
    grep -rlZ 'license: proprietary' . | xargs -0 -r rm -f; \
    find . -type d -empty -delete; \
    chmod -R a+rX /opt/opengrep-rules

# Baz-authored rules that close gaps in the community ruleset.
COPY containers/opengrep-rules/ /opt/opengrep-rules/baz/
RUN chmod -R a+rX /opt/opengrep-rules/baz

USER pentester

RUN pipx install bandit && rm -rf /home/pentester/.cache

RUN npm install -g jshint && npm cache clean --force

USER root
# opengrep is the maintained semgrep fork with the same CLI; one engine, two names
# (semgrep itself used to be installed too: 373 MB for a duplicate).
RUN ln -sf /usr/local/bin/opengrep /usr/local/bin/semgrep

# Docs, man pages and locales are excluded at install time (dpkg.cfg.d above),
# so there is nothing to purge here; deleting files in a later layer never
# shrank the image anyway.

ENV PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"
ENV VIRTUAL_ENV="/app/.venv"


# --- offensive tooling that skills reference but the image lacked -----------
# Grouped with the reason each one is here, because a bare package list gives a
# future maintainer no way to tell what is safe to drop.
USER root
RUN set -eux; \
    # deserialization: the skill documents ysoserial chains with no generator.
    # ysoserial is a jar and needs a JRE the image did not carry.
    #
    # Split into its own RUN, and non-fatal. As one `&&` chain, the GitHub
    # download is a single point of failure for the whole block: when it failed,
    # the JRE install never ran either, so `java` was absent and the wrapper
    # script was a dud that only failed at scan time. A missing tool that is
    # silently absent is worse than one that reports itself missing.
    # Both `apt-get update` and the man1 directory are required here:
    #  - line ~231 wiped /var/lib/apt/lists/*, so apt cannot resolve the
    #    package without a refresh ("Unable to locate package ...");
    #  - the cleanup step deletes /usr/share/man/*, and without the man1
    #    directory the JRE postinst fails in update-alternatives, which leaves
    #    the package half-configured and java unusable. Verified in the build.
    mkdir -p /usr/share/man/man1; \
    if apt-get update >/dev/null 2>&1 && \
       apt-get install -y --no-install-recommends default-jre-headless; then \
        mkdir -p /opt/ysoserial; \
        # Two traps this block has already fallen into:
        #  1. ysoserial with no args prints usage and exits 64, so requiring a
        #     zero exit rejected a working jar;
        #  2. on a modern JRE (this image ships JDK 25) ysoserial's reflection
        #     is blocked by the module system and every gadget dies with
        #     InaccessibleObjectException unless the JDK is told to open the
        #     packages it reflects into.
        # So the wrapper carries the --add-opens flags and verification proves
        # the flags work: generate a real payload and check for the Java
        # serialization magic bytes (ac ed), which no JVM output can fake.
        if curl -fsSL --retry 3 --retry-delay 2 -o /opt/ysoserial/ysoserial.jar \
             "https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar" \
          && command -v java >/dev/null 2>&1 \
          && java \
                 --add-opens=java.base/java.util=ALL-UNNAMED \
                 --add-opens=java.base/java.lang.reflect=ALL-UNNAMED \
                 --add-opens=java.base/java.text=ALL-UNNAMED \
                 --add-opens=java.base/java.lang=ALL-UNNAMED \
                 --add-opens=java.base/java.net=ALL-UNNAMED \
                 --add-opens=java.base/java.io=ALL-UNNAMED \
                 --add-opens=java.base/java.util.concurrent=ALL-UNNAMED \
                 -jar /opt/ysoserial/ysoserial.jar CommonsCollections6 id 2>/dev/null \
                 | head -c2 | od -An -tx1 | grep -qi 'ac ed'; then \
            printf '%s\n' '#!/bin/bash' \
                'exec java \' \
                '  --add-opens=java.base/java.util=ALL-UNNAMED \' \
                '  --add-opens=java.base/java.lang.reflect=ALL-UNNAMED \' \
                '  --add-opens=java.base/java.text=ALL-UNNAMED \' \
                '  --add-opens=java.base/java.lang=ALL-UNNAMED \' \
                '  --add-opens=java.base/java.net=ALL-UNNAMED \' \
                '  --add-opens=java.base/java.io=ALL-UNNAMED \' \
                '  --add-opens=java.base/java.util.concurrent=ALL-UNNAMED \' \
                '  -jar /opt/ysoserial/ysoserial.jar "$@"' \
                > /usr/local/bin/ysoserial; \
            chmod +x /usr/local/bin/ysoserial; \
            echo "ysoserial installed and verified"; \
        else \
            rm -f /opt/ysoserial/ysoserial.jar /usr/local/bin/ysoserial; \
            echo "WARNING: ysoserial not installed (download failed or jar unusable)"; \
        fi; \
    else \
        echo "WARNING: default-jre-headless not installed; ysoserial unavailable"; \
    fi; \
    # PHP gadget chains
    git clone --depth 1 https://github.com/ambionics/phpggc.git /opt/phpggc && \
    ln -sf /opt/phpggc/phpggc /usr/local/bin/phpggc && \
    chmod +x /opt/phpggc/phpggc; \
    # HTTP request smuggling: the http2_desync skill documents CL.TE/TE.CL with
    # no detector
    mkdir -p /opt/smuggler && \
    curl -sSL -o /opt/smuggler/smuggler.py \
        "https://raw.githubusercontent.com/defparam/smuggler/master/smuggler.py" && \
    printf '%s\n' '#!/bin/bash' \
        'exec python3 /opt/smuggler/smuggler.py "$@"' \
        > /usr/local/bin/smuggler && \
    chmod +x /usr/local/bin/smuggler; \
    # command injection: commix is a git project, not a pipx package
    git clone --depth 1 https://github.com/commixproject/commix.git /opt/commix 2>/dev/null || true; \
    if [ -f /opt/commix/commix.py ]; then \
        printf '%s\n' '#!/bin/bash' \
            'exec python3 /opt/commix/commix.py "$@"' \
            > /usr/local/bin/commix; \
        chmod +x /usr/local/bin/commix; \
    fi; \
    # x8: hidden-parameter discovery (reconnaissance/parameter_discovery);
    # Rust release binary, so fetched rather than built.
    if curl -fsSL --retry 3 -o /tmp/x8.tgz \
         "https://github.com/Sh1Yo/x8/releases/latest/download/x86_64-linux-x8.gz"; then \
        gunzip -c /tmp/x8.tgz > /usr/local/bin/x8 2>/dev/null || tar -xzf /tmp/x8.tgz -C /usr/local/bin x8; \
        chmod +x /usr/local/bin/x8; rm -f /tmp/x8.tgz; x8 --version || echo "WARNING: x8 not runnable"; \
    else echo "WARNING: x8 not downloaded"; fi; \
    rm -rf /var/lib/apt/lists/* /root/.cache
ENV PATH="/root/go/bin:/opt/phpggc:$PATH"
USER pentester

# --- wordlists --------------------------------------------------------------
# Curated SecLists subset (built in the `wordlists` stage) at its normal path,
# plus short task-named links under /opt/wordlists that skills reference.
# Every link is verified: a dangling one fails the build.
USER root
COPY --from=wordlists /out/seclists/ /usr/share/seclists/
RUN set -eu; \
    S=/usr/share/seclists; W=/opt/wordlists; \
    mkdir -p $W/discovery $W/params $W/dns $W/passwords $W/usernames; \
    link() { ln -sfn "$S/$1" "$W/$2"; }; \
    link Discovery/Web-Content/raft-small-directories.txt   discovery/short.txt; \
    link Discovery/Web-Content/raft-medium-directories.txt  discovery/medium.txt; \
    link Discovery/Web-Content/raft-medium-files.txt        discovery/files.txt; \
    link Discovery/Web-Content/raft-medium-words.txt        discovery/words.txt; \
    link Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt discovery/large.txt; \
    link Discovery/Web-Content/common.txt                   discovery/common.txt; \
    link Discovery/Web-Content/quickhits.txt                discovery/quickhits.txt; \
    link Discovery/Web-Content/api/objects.txt              discovery/api.txt; \
    link Discovery/Web-Content/common-api-endpoints-mazen160.txt discovery/api-endpoints.txt; \
    link Discovery/Web-Content/graphql.txt                  discovery/graphql.txt; \
    link Discovery/Web-Content/Common-DB-Backups.txt        discovery/backup.txt; \
    link Discovery/Web-Content/Programming-Language-Specific/Java-Spring-Boot.txt discovery/spring-boot.txt; \
    link Discovery/Web-Content/CMS/wp-plugins.fuzz.txt      discovery/wp-plugins.txt; \
    link Discovery/Web-Content/CMS/wp-themes.fuzz.txt       discovery/wp-themes.txt; \
    link Discovery/Web-Content/web-extensions.txt           discovery/extensions.txt; \
    link Discovery/Web-Content/burp-parameter-names.txt     params/all.txt; \
    link Fuzzing/LDAP-active-directory-attributes.txt       params/ldap.txt; \
    link Discovery/DNS/subdomains-top1million-5000.txt      dns/small.txt; \
    link Discovery/DNS/subdomains-top1million-20000.txt     dns/medium.txt; \
    link Discovery/DNS/subdomains-top1million-110000.txt    dns/large.txt; \
    link Passwords/Common-Credentials/Pwdb_top-1000.txt     passwords/top1000.txt; \
    link Passwords/Common-Credentials/Pwdb_top-10000.txt    passwords/top10k.txt; \
    link Passwords/Default-Credentials                      passwords/default-credentials; \
    link Passwords/scraped-JWT-secrets.txt                  passwords/jwt-secrets.txt; \
    link Usernames/top-usernames-shortlist.txt              usernames/top100.txt; \
    link Fuzzing                                            fuzz; \
    # ffuf/dirsearch/gobuster defaults
    mkdir -p /home/pentester/tools/wordlists; \
    ln -sfn $W/discovery/medium.txt /home/pentester/tools/wordlists/dirs.txt; \
    ln -sfn $W/discovery/common.txt /home/pentester/tools/wordlists/common.txt; \
    ln -sfn $W/fuzz /home/pentester/tools/wordlists/fuzz; \
    bad=$(find -L $W /home/pentester/tools/wordlists -type l); \
    if [ -n "$bad" ]; then echo "dangling wordlist links:"; echo "$bad"; exit 1; fi; \
    chown -R pentester:pentester $W /home/pentester/tools/wordlists; \
    du -shL $W /usr/share/seclists
USER pentester

RUN echo 'export WORDLISTS=/opt/wordlists' >> /home/pentester/.bashrc && \
    echo 'export WORDLISTS=/opt/wordlists' >> /home/pentester/.profile

WORKDIR /app

# Caido CLI: pinned version, installed from the verified copy built in the
# `caido` stage. See containers/caido.version and scripts/fetch-caido.sh.
COPY --from=caido /out/caido-cli /usr/local/bin/caido-cli
COPY containers/caido.version /opt/baz/caido.version

ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# /workspace is created as root: the preceding USER pentester switch would
# otherwise make this fail, and the build stops here rather than at anything
# to do with the workspace itself.
USER root
RUN mkdir -p /workspace && chown -R pentester:pentester /workspace /app

USER pentester
RUN python3 -m venv /app/.venv && \
    /app/.venv/bin/pip install --no-cache-dir caido-sdk-client && \
    /app/.venv/bin/pip install --no-cache-dir \
        requests httpx beautifulsoup4 lxml pyjwt cryptography && \
    # libraries the skills' PoC snippets import: websockets (protocols/websocket),
    # pycryptodome (frameworks/laravel cookie decrypt), mmh3 (favicon hash,
    # origin discovery), signxml (protocols/saml), blackboxprotobuf (protocols/grpc),
    # badsecrets (frameworks/aspnet), h2 (HTTP/2 races), dnspython
    # Installed one by one and non-fatally: one package needing a C build
    # (yara-python, pulled by a dependency) must not take the image down.
    for mod in websockets pycryptodome mmh3 signxml blackboxprotobuf badsecrets h2 dnspython; do \
        /app/.venv/bin/pip install --no-cache-dir "$mod" || echo "WARNING: $mod not installed"; \
    done && \
    /app/.venv/bin/pip install --no-cache-dir -r /home/pentester/tools/jwt_tool/requirements.txt && \
    printf '%s\n' \
        '#!/bin/bash' \
        'exec /app/.venv/bin/python /home/pentester/tools/jwt_tool/jwt_tool.py "$@"' \
        > /home/pentester/.local/bin/jwt_tool && \
    chmod +x /home/pentester/.local/bin/jwt_tool

COPY --chown=pentester:pentester baz/tools/proxy/caido_api.py /opt/baz-python/caido_api.py
ENV PYTHONPATH=/opt/baz-python

# Login shells (e.g. `bash -lc`) source /etc/profile, which on Debian/Kali
# hard-resets PATH and drops the image's ENV PATH entries. Re-add the same
# directories here — including /app/.venv/bin — so `python3`/`pip` resolve to
# the venv (which ships requests, httpx, bs4, lxml, pyjwt, cryptography, and the
# Caido SDK) instead of the externally-managed system interpreter.
RUN echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"' >> /home/pentester/.bashrc && \
    echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"' >> /home/pentester/.profile

# --- non-web surfaces ---------------------------------------------------------
# Tools the mobile/, host/, web3/, exploitation/ and technologies/ skills name.
# Each install is non-fatal and reports itself: a missing package must never
# break the image, and must never be silently absent either.
USER root
# The download steps below end in `|| echo WARNING`, so a network failure during a
# build is cached as success. If verify-tools.sh reports tools missing, rebuild with
# `--build-arg TOOLS_REFRESH=$(date +%s)`: every step from here down reruns.
ARG TOOLS_REFRESH=0
RUN set -eux; \
    echo "tools refresh ${TOOLS_REFRESH}"; \
    apt-get update; \
    for pkg in \
        apktool jadx adb apksigner z3 \
        radare2 binwalk upx-ucl squashfs-tools qemu-user-static \
        clang lld \
        redis-tools smbclient snmp nfs-common rsync mosquitto-clients swaks \
        netexec python3-impacket; do \
        apt-get install -y --no-install-recommends -o Acquire::Retries=5 "$pkg" \
            || echo "WARNING: $pkg not installed"; \
    done; \
    rm -rf /var/lib/apt/lists/*

# Privilege-escalation helpers are uploaded to targets (host/* skills), never run
# here. Kept in one place so agents find them: /opt/privesc.
COPY --from=gobuilder /out/privesc/ /opt/privesc/
RUN set -eu; cd /opt/privesc; \
    get() { curl -fsSL --retry 3 -o "$1" "$2" && echo "ok $1" || { rm -f "$1"; echo "WARNING: $1 not downloaded"; }; }; \
    get linpeas.sh       https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh; \
    get winPEASx64.exe   https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe; \
    get winPEAS.bat      https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEAS.bat; \
    get deepce.sh        https://raw.githubusercontent.com/stealthcopter/deepce/main/deepce.sh; \
    get cdk              https://github.com/cdk-team/CDK/releases/latest/download/cdk_linux_amd64; \
    get PrivescCheck.ps1 https://github.com/itm4n/PrivescCheck/releases/latest/download/PrivescCheck.ps1; \
    chmod -R a+rX /opt/privesc; chmod a+x /opt/privesc/*.sh /opt/privesc/cdk /opt/privesc/pspy64 2>/dev/null || true; \
    ls -la /opt/privesc
# apkeep: downloads an in-scope Android app by package id (--program targets).
RUN (curl -fsSL --retry 3 -o /usr/local/bin/apkeep \
        https://github.com/EFForg/apkeep/releases/download/1.1.0/apkeep-x86_64-unknown-linux-gnu \
        && chmod a+x /usr/local/bin/apkeep) \
    || { rm -f /usr/local/bin/apkeep; echo "WARNING: apkeep not installed"; }
# web3 (skill smart_contract_audit): heimdall decompiles unverified contracts
# from their bytecode; echidna and medusa are property fuzzers. Pinned
# releases, each non-fatal. (aderyn ships no Linux binary; not installed.)
RUN set -u; \
    get() { curl -fsSL --retry 3 "$1"; }; \
    (get https://github.com/Jon-Becker/heimdall-rs/releases/download/0.9.3/heimdall-linux-amd64 \
        > /usr/local/bin/heimdall && chmod a+x /usr/local/bin/heimdall) \
        || { rm -f /usr/local/bin/heimdall; echo "WARNING: heimdall not installed"; }; \
    (get https://github.com/crytic/echidna/releases/download/v2.4.0/echidna-2.4.0-x86_64-linux.tar.gz \
        | tar -xz -C /usr/local/bin echidna && chmod a+x /usr/local/bin/echidna) \
        || echo "WARNING: echidna not installed"; \
    (get https://github.com/crytic/medusa/releases/download/v1.5.1/medusa-linux-x64.tar.gz \
        | tar -xz -C /usr/local/bin medusa && chmod a+x /usr/local/bin/medusa) \
        || echo "WARNING: medusa not installed"

USER pentester
# mobile (apkleaks), web3 (slither, solc-select, crytic-compile for echidna and
# medusa, halmos symbolic tests). jwtxploiter used to be pipx-installed as root
# (/root/.local), off the agent's PATH.
RUN for tool in apkleaks slither-analyzer solc-select crytic-compile halmos jwtxploiter; do \
        pipx install "$tool" || echo "WARNING: $tool not installed"; \
    done; \
    rm -rf /home/pentester/.cache
# web3 PoCs: Foundry (forge, cast, anvil, chisel) for mainnet-fork tests
RUN (curl -fsSL https://foundry.paradigm.xyz | bash && /home/pentester/.foundry/bin/foundryup) \
        || echo "WARNING: foundry not installed"; \
    rm -rf /home/pentester/.foundry/cache /home/pentester/.cache
ENV PATH="/home/pentester/.foundry/bin:$PATH"
RUN echo 'export PATH="/home/pentester/.foundry/bin:$PATH"' >> /home/pentester/.bashrc && \
    echo 'export PATH="/home/pentester/.foundry/bin:$PATH"' >> /home/pentester/.profile
# Solana (skill web3/solana_programs): a minimal Rust toolchain for LiteSVM PoC
# tests, and the Solana CLI to dump deployed programs and live accounts.
RUN (curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path) \
        || echo "WARNING: rust not installed"; \
    (sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)") \
        || echo "WARNING: solana cli not installed"; \
    rm -rf /home/pentester/.cargo/registry /home/pentester/.rustup/downloads \
        /home/pentester/.rustup/tmp /home/pentester/.cache
ENV PATH="/home/pentester/.cargo/bin:/home/pentester/.local/share/solana/install/active_release/bin:$PATH"
RUN for f in /home/pentester/.bashrc /home/pentester/.profile; do \
        echo 'export PATH="/home/pentester/.cargo/bin:/home/pentester/.local/share/solana/install/active_release/bin:$PATH"' >> "$f"; \
    done
# Hidden-surface discovery (skill reconnaissance/hidden_surface): link and word
# mining from JavaScript and archives, target wordlist generation, and
# Assetnote's real-world route, directory, parameter and per-technology lists.
RUN for tool in xnLinkFinder waymore cewler clairvoyance; do \
        pipx install "$tool" || echo "WARNING: $tool not installed"; \
    done; \
    rm -rf /home/pentester/.cache
COPY --from=surfacebuilder --chown=pentester:pentester /out/bin/ /home/pentester/go/bin/
COPY --from=assetnote --chown=pentester:pentester /out/assetnote/ /opt/wordlists/assetnote/
# 1-day engine (skill version_1day): PoC vetting and the Exploit-DB index.
COPY --from=assetnote --chown=pentester:pentester /out/exploitdb/ /opt/exploitdb/
COPY --chmod=755 containers/poc-vet /usr/local/bin/poc-vet

USER root
# Tools skills call directly: lsof (agentic_system_security). Orange's hurl is
# not shipped: its binaries need libxml2.so.2, and Kali only has libxml2.so.16
# (tooling/hurl uses a Python session script instead).
RUN apt-get update && \
    apt-get install -y --no-install-recommends lsof || echo "WARNING: lsof not installed"; \
    rm -rf /var/lib/apt/lists/*
# Pinned downloads below retry and fail the build on error rather than caching a
# missing tool (a rerun redoes only the failed step).
# Obscura (github.com/h4ckf0r0day/obscura, Apache-2.0): headless browser used by
# dork_search to render search-engine result pages when no search API key is
# set. Pinned release and checksum: it never upgrades on its own; bump both
# together after reviewing a new release.
ARG OBSCURA_VERSION=v0.2.9
ARG OBSCURA_SHA256=4404ed0ca6f96152a1f57aae2dc3dd41e138da16ac5182d03cdec97a2de28d2f
RUN cd /tmp && \
    curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --connect-timeout 30 -o obscura.tar.gz \
      "https://github.com/h4ckf0r0day/obscura/releases/download/${OBSCURA_VERSION}/obscura-x86_64-linux-stealth.tar.gz" && \
    echo "${OBSCURA_SHA256}  obscura.tar.gz" | sha256sum -c - && \
    mkdir -p /opt/obscura && tar xzf obscura.tar.gz -C /opt/obscura && \
    for bin in $(find /opt/obscura -maxdepth 2 -type f -name 'obscura*' -perm -u+x); do \
        ln -sf "$bin" "/usr/local/bin/$(basename "$bin")"; \
    done && \
    rm -f obscura.tar.gz && obscura --version
# cloudflared (Cloudflare, Apache-2.0): `cloudflared tunnel --url http://localhost:PORT`
# gives a sandbox server a public https://*.trycloudflare.com URL with no account.
# Needed when the target must fetch content you control (fake upstream API,
# webhook receiver that redirects, external DTD, SSRF redirect chain); interactsh
# only logs callbacks and cannot serve responses. Pinned release and checksum.
ARG CLOUDFLARED_VERSION=2026.12.0
ARG CLOUDFLARED_SHA256=55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef
RUN curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --connect-timeout 30 \
      -o /usr/local/bin/cloudflared \
      "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-amd64" && \
    echo "${CLOUDFLARED_SHA256}  /usr/local/bin/cloudflared" | sha256sum -c - && \
    chmod 755 /usr/local/bin/cloudflared && cloudflared --version
COPY containers/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

USER pentester
WORKDIR /workspace

ENTRYPOINT ["docker-entrypoint.sh"]
