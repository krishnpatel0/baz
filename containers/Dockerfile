# ---------------------------------------------------------------------------
# Builder stage: compile the Go tools here so the Go toolchain (~225MB) and the
# module/build caches never reach the runtime image. The resulting binaries are
# statically linked and copied into the final stage.
# ---------------------------------------------------------------------------
FROM kalilinux/kali-rolling:latest AS gobuilder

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

RUN git clone --depth 1 --branch v1.8.0 https://github.com/projectdiscovery/katana.git /tmp/katana && \
    cd /tmp/katana && \
    go get github.com/jackc/pgx/v5@v5.9.0 && \
    go mod tidy && \
    go build -o /out/bin/katana ./cmd/katana

RUN GOBIN=/out/gitleaks go install -v -ldflags "-X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" github.com/zricethezav/gitleaks/v8@v8.30.1

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM kalilinux/kali-rolling:latest

LABEL description="AI Agent Penetration Testing Environment with Comprehensive Automated Tools"

RUN apt-get update && \
    apt-get install -y kali-archive-keyring sudo && \
    apt-get update && \
    apt-get upgrade -y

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
    gdb \
    libnss3-tools \
    chromium fonts-liberation fonts-noto-core fonts-noto-cjk \
    feroxbuster \
    gobuster \
    hydra \
    hashcat \
    whatweb \
    nikto \
    sslyze \
    nbtscan \
    massdns \
    seclists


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
    pipx install wafw00f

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

RUN apt-get install -y wapiti

# CVE-2026-111497: out-of-bounds write in the brotli decoder, fixed in brotli
# 1.2.1 / Debian 1.2.0-4.1. kali-rolling still ships 1.2.0-4, and node, curl and
# python3 in this image all load the shared libbrotlidec, so every HTTP client here
# would decode a malicious `Content-Encoding: br` response with the vulnerable
# code. Install the fixed Debian packages until Kali picks them up.
ARG BROTLI_DEB_VERSION=1.2.0-4.1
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

RUN pipx install bandit

RUN npm install -g jshint

USER root

RUN apt-get autoremove -y && \
    apt-get autoclean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    # Purge non-English locales (~160MB)
    find /usr/share/locale -mindepth 1 -maxdepth 1 -type d \
        ! -name 'en' ! -name 'en_US' ! -name 'C' -exec rm -rf {} + && \
    # Remove package documentation and man pages not needed at runtime (~95MB).
    # Keep the man1 DIRECTORY itself: deleting it makes every later package
    # whose maintainer script creates a man-page alternative fail in
    # update-alternatives with "cannot create symbolic link
    # /usr/share/man/man1/<name>.1.gz.dpkg-tmp: No such file or directory".
    # That is exactly how the ysoserial JRE install died. Empty directories
    # cost nothing; a missing one breaks dpkg.
    rm -rf /usr/share/doc/* /usr/share/doc-base/* /usr/share/man/* && \
    mkdir -p /usr/share/man/man1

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
    # JWT key confusion: jwt_tool is already present; this adds the
    # key-confusion path it does not cover
    pipx install jwtxploiter 2>/dev/null || echo "jwtxploiter unavailable, skipping"
ENV PATH="/root/go/bin:/opt/phpggc:$PATH"
USER pentester

# --- wordlists --------------------------------------------------------------
# ffuf is close to useless without a list, and every scan that needed one was
# downloading it first. Curated subsets, not full SecLists (1.5 GB).
USER root
RUN set -eux; \
    mkdir -p /opt/wordlists/discovery /opt/wordlists/params \
             /opt/wordlists/fuzz /opt/wordlists/passwords /opt/wordlists/usernames; \
    SECLISTS=/usr/share/seclists; \
    [ -d "$SECLISTS" ] || SECLISTS=/usr/share/seclists-main; \
    [ -d "$SECLISTS" ] || SECLISTS=/opt/seclists; \
    cp "$SECLISTS/Discovery/Web-Content/raft-medium-directories.txt" /opt/wordlists/discovery/medium.txt 2>/dev/null || true; \
    cp "$SECLISTS/Discovery/Web-Content/raft-small-directories.txt" /opt/wordlists/discovery/short.txt 2>/dev/null || true; \
    cp "$SECLISTS/Discovery/Web-Content/common.txt" /opt/wordlists/discovery/common.txt 2>/dev/null || true; \
    cp "$SECLISTS/Discovery/Web-Content/api/objects.txt" /opt/wordlists/discovery/api.txt 2>/dev/null || true; \
    cp "$SECLISTS/Discovery/Web-Content/backup-files.txt" /opt/wordlists/discovery/backup.txt 2>/dev/null || true; \
    cp "$SECLISTS/Discovery/Web-Content/quickhits.txt" /opt/wordlists/discovery/quickhits.txt 2>/dev/null || true; \
    find "$SECLISTS/Fuzzing" -maxdepth 1 -name '*.txt' -exec cp {} /opt/wordlists/fuzz/ \; 2>/dev/null || true; \
    cp "$SECLISTS/Passwords/Common-Credentials/10-million-password-list-top-1000.txt" /opt/wordlists/passwords/top1000.txt 2>/dev/null || true; \
    cp "$SECLISTS/Usernames/top-usernames-shortlist.txt" /opt/wordlists/usernames/top100.txt 2>/dev/null || true; \
    # ffuf/dirsearch/gobuster all default to looking here
    mkdir -p /home/pentester/tools/wordlists; \
    ln -sfn /opt/wordlists/discovery/medium.txt /home/pentester/tools/wordlists/dirs.txt; \
    ln -sfn /opt/wordlists/discovery/common.txt /home/pentester/tools/wordlists/common.txt; \
    ln -sfn /opt/wordlists/fuzz /home/pentester/tools/wordlists/fuzz; \
    chown -R pentester:pentester /opt/wordlists /home/pentester/tools/wordlists; \
    du -sh /opt/wordlists
USER pentester

RUN echo 'export WORDLISTS=/opt/wordlists' >> /home/pentester/.bashrc && \
    echo 'export WORDLISTS=/opt/wordlists' >> /home/pentester/.profile

WORKDIR /app

ARG CAIDO_VERSION=

# Resolve the Caido CLI version from their API rather than pinning one.
#
# A pinned version goes stale: 0.56.0 was delisted and every build failed with a
# 404 that looked like a network fault. The API is authoritative and current, so
# the build tracks upstream instead of breaking on their release cadence. Pin by
# passing --build-arg CAIDO_VERSION=x.y.z when reproducibility matters.
RUN set -eux; \
    ARCH=$(uname -m); \
    if [ "$ARCH" = "x86_64" ]; then CAIDO_ARCH="x86_64"; \
    elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then CAIDO_ARCH="aarch64"; \
    else echo "Unsupported architecture: $ARCH" && exit 1; fi; \
    version="${CAIDO_VERSION}"; \
    if [ -z "$version" ]; then \
        version=$(curl -fsSL --retry 3 --connect-timeout 20 https://api.caido.io/releases/latest \
            | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])'); \
    fi; \
    echo "installing caido-cli v${version} for ${CAIDO_ARCH}"; \
    url="https://caido.download/releases/v${version}/caido-cli-v${version}-linux-${CAIDO_ARCH}.tar.gz"; \
    for attempt in 1 2 3 4 5; do \
        if curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o caido-cli.tar.gz "$url"; then break; fi; \
        echo "attempt $attempt failed"; sleep 5; \
    done; \
    # Non-fatal on purpose. caido.download is unreachable from this build
    # network on some hosts (curl: client returned ERROR on write, at the
    # header stage, immediately) while downloading fine from a running
    # container. The proxy is only needed at scan time, and the entrypoint
    # installs the CLI on first use when it is missing — so a build network
    # that cannot reach the CDN must not block the rest of the image.
    if [ -s caido-cli.tar.gz ]; then \
        tar -xzf caido-cli.tar.gz && \
        chmod +x caido-cli && \
        rm caido-cli.tar.gz && \
        mv caido-cli /usr/local/bin/ && \
        echo "caido-cli installed to /usr/local/bin/caido-cli"; \
    else \
        echo "WARNING: caido-cli not installed (caido.download unreachable from the build network);"; \
        echo "         the entrypoint will install it on first use"; \
    fi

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

USER root
COPY containers/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

USER pentester
WORKDIR /workspace

ENTRYPOINT ["docker-entrypoint.sh"]
