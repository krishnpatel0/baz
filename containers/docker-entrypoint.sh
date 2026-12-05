#!/bin/bash
set -e

if [ -n "${BAZ_HOST_UID:-}" ] && [ "${BAZ_HOST_UID}" != "0" ] && [ "${BAZ_HOST_UID}" != "$(id -u)" ]; then
  exec sudo -E -- bash -c '
    set -e
    gid="${BAZ_HOST_GID:-$BAZ_HOST_UID}"
    old_uid="$1"
    old_gid="$2"
    export PATH="$3"
    shift 3
    sed -i "s|^pentester:x:${old_uid}:${old_gid}:|pentester:x:${BAZ_HOST_UID}:${gid}:|" /etc/passwd
    sed -i "s|^pentester:x:${old_gid}:|pentester:x:${gid}:|" /etc/group
    chown -R "${BAZ_HOST_UID}:${gid}" /home/pentester /app/certs
    chown "${BAZ_HOST_UID}:${gid}" /workspace
    exec setpriv --reuid "${BAZ_HOST_UID}" --regid "${gid}" --init-groups "$0" "$@"
  ' "$0" "$(id -u)" "$(id -g)" "$PATH" "$@"
fi

# No-proxy mode (BAZ_PROXY=off on the host, as upstream Strix's
# STRIX_DISABLE_PROXY): no Caido, no proxy settings, traffic goes straight out.
if [ "${BAZ_DISABLE_PROXY:-}" = "1" ]; then
  echo "Proxy disabled — skipping Caido and proxy configuration."
  mkdir -p /workspace/.agent-browser-screenshots
  echo "✅ Container ready"
  cd /workspace
  exec "$@"
fi

CAIDO_PORT=48080
CAIDO_LOG="/tmp/caido_startup.log"
FALLBACK_MARKER=/tmp/baz-pass-through
_ENTRY_CMD=("$@")

# Bulk probing tools run direct, outside Caido. Through the proxy, any upstream
# failure (a TLS handshake the target's CDN rejects, a DNS miss) comes back as
# Caido's own "502 Caido" page: httpx recorded 58 live Cloudflare-fronted hosts
# of one scan as 502, and they were written off as unreachable, while a direct
# probe falls back to plain HTTP or reports the real failure. Capturing tens of
# thousands of probe requests also buries the testing traffic in proxy history.
# curl, python, sqlmap, dalfox, commix and the browser stay on the proxy, so
# test traffic is still captured as evidence. Each binary is wrapped where it
# lives (moved to <tool>.baz-real): agents' login shells put ~/go/bin ahead of
# any wrapper directory, and timeout, xargs and nohup bypass shell functions.
# Pass the tool's own -proxy flag to capture a run anyway. BAZ_DIRECT_TOOLS
# overrides the list ("none" disables it).
DIRECT_TOOLS_DEFAULT="httpx katana nuclei naabu subfinder dnsx tlsx gau waybackurls \
waymore gospider hakrawler ffuf feroxbuster gobuster dirsearch kr x8 arjun gowitness \
getJS subjs cdncheck asnmap shortscan cewler subzy uncover"
install_direct_tools() {
  local list="${BAZ_DIRECT_TOOLS:-$DIRECT_TOOLS_DEFAULT}" tool real
  [ "$list" = "none" ] && return 0
  for tool in $list; do
    # Every copy an agent's login shell could run (not the Python venv's CLIs).
    for real in $(bash -lc "type -ap $tool" 2>/dev/null | sort -u); do
      case "$real" in /app/.venv/*) continue ;; esac
      [ -x "$real" ] && [ ! -e "$real.baz-real" ] || continue
      sudo mv "$real" "$real.baz-real"
      printf '#!/bin/sh\n# baz-direct: run outside the scan proxy\nexec env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy "%s.baz-real" "$@"\n' \
        "$real" | sudo tee "$real" > /dev/null
      sudo chmod 755 "$real"
    done
  done
}

# The container's environment points every tool at http://127.0.0.1:48080
# (Caido). When Caido cannot run, nothing listens there and every curl, ffuf,
# nuclei and browser request fails with "connection refused". So instead of
# exiting (which killed the scan) or starting with a dead proxy, put a plain
# pass-through proxy on Caido's port: traffic flows, just without capture.
# mitmdump tunnels every host without TLS interception; ncat is the fallback
# (it only proxies GET/HEAD/POST/CONNECT). Both bind loopback only.
# The host-side bootstrap uses the same approach when it cannot set Caido up
# (baz/runtime/caido_bootstrap.py: start_proxy_fallback).
start_pass_through() {
  # Marker first: the watchdog must not restart Caido onto this port.
  touch "$FALLBACK_MARKER"
  sudo pkill -x caido-cli 2>/dev/null || true
  for _ in $(seq 40); do (exec 3<>/dev/tcp/127.0.0.1/${CAIDO_PORT}) 2>/dev/null || break; sleep 0.25; done
  if command -v mitmdump >/dev/null 2>&1; then
    setsid nohup mitmdump -q --listen-host 127.0.0.1 -p "${CAIDO_PORT}" --ignore-hosts '.*' \
      > /tmp/pass_through.log 2>&1 < /dev/null &
  else
    setsid nohup ncat -l 127.0.0.1 "${CAIDO_PORT}" -k --proxy-type http --allow 127.0.0.1 \
      > /tmp/pass_through.log 2>&1 < /dev/null &
  fi
  for _ in $(seq 80); do
    if (exec 3<>/dev/tcp/127.0.0.1/${CAIDO_PORT}) 2>/dev/null; then
      echo "WARNING: Caido unavailable — sandbox traffic now uses a pass-through proxy on" >&2
      echo "         :${CAIDO_PORT}. Requests work but are not captured; proxy tools return nothing." >&2
      return 0
    fi
    sleep 0.25
  done
  echo "ERROR: pass-through proxy did not start; sandbox HTTP traffic will fail." >&2
  return 1
}

run_without_caido() {
  start_pass_through || true
  install_direct_tools || true
  mkdir -p /workspace/.agent-browser-screenshots
  exec "${_ENTRY_CMD[@]}"
}

if [ ! -f /app/certs/ca.p12 ]; then
  echo "ERROR: CA certificate file /app/certs/ca.p12 not found."
  exit 1
fi

# Caido enforces a Host allowlist (DNS-rebinding protection) and rejects requests
# whose Host header is a hostname it doesn't recognize. To reach Caido over a
# hostname (rather than an IP literal), set BAZ_CAIDO_ALLOWED_DOMAINS to a
# comma-separated list of hostnames to allow. Unset by default.
# See https://docs.caido.io/app/guides/domain_allowlist
CAIDO_UI_DOMAIN_ARGS=()
if [ -n "${BAZ_CAIDO_ALLOWED_DOMAINS:-}" ]; then
  IFS=',' read -ra _caido_domains <<< "${BAZ_CAIDO_ALLOWED_DOMAINS}"
  for _d in "${_caido_domains[@]}"; do
    [ -n "$_d" ] && CAIDO_UI_DOMAIN_ARGS+=(--ui-domain "$_d")
  done
fi

# The image ships the pinned Caido CLI (containers/caido.version). If it is
# somehow missing, fetch that same pinned version and verify it — never
# "latest", which once broke every build when a release was delisted. The proxy
# env points at Caido itself, so the download bypasses it.
install_pinned_caido() {
  [ -r /opt/baz/caido.version ] || return 1
  # shellcheck disable=SC1091
  . /opt/baz/caido.version
  case "$(uname -m)" in
    x86_64) _arch=x86_64; _expected="$CAIDO_SHA512_X86_64" ;;
    aarch64|arm64) _arch=aarch64; _expected="$CAIDO_SHA512_AARCH64" ;;
    *) return 1 ;;
  esac
  _name="caido-cli-v${CAIDO_VERSION}-linux-${_arch}.tar.gz"
  echo "caido-cli missing; fetching pinned v${CAIDO_VERSION} ..."
  env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
    curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 20 -o "/tmp/$_name" \
    "https://caido.download/releases/v${CAIDO_VERSION}/${_name}" || return 1
  if [ "$(openssl dgst -sha512 -binary "/tmp/$_name" | base64 -w0)" != "$_expected" ]; then
    echo "ERROR: downloaded Caido failed its SHA-512 check; not installing it." >&2
    rm -f "/tmp/$_name"; return 1
  fi
  tar -xzf "/tmp/$_name" -C /tmp && chmod +x /tmp/caido-cli && \
    sudo mv /tmp/caido-cli /usr/local/bin/caido-cli && rm -f "/tmp/$_name" && \
    echo "caido-cli v${CAIDO_VERSION} installed"
}

start_caido() {
  sudo pkill -x caido-cli 2>/dev/null || true
  for _ in $(seq 40); do (exec 3<>/dev/tcp/127.0.0.1/${CAIDO_PORT}) 2>/dev/null || break; sleep 0.25; done
  caido-cli --listen 0.0.0.0:${CAIDO_PORT} \
            --allow-guests \
            --no-logging \
            --no-open \
            "${CAIDO_UI_DOMAIN_ARGS[@]}" \
            --import-ca-cert /app/certs/ca.p12 \
            --import-ca-cert-pass "" >> "$CAIDO_LOG" 2>&1 &
  CAIDO_PID=$!
  echo "Started Caido with PID $CAIDO_PID on port $CAIDO_PORT"
}

# Ready = the GraphQL endpoint answers. 90 s: a cold container on a loaded
# host has been seen to need more than the old 30.
wait_caido_ready() {
  for i in $(seq 1 90); do
    if ! kill -0 "$CAIDO_PID" 2>/dev/null; then
      echo "Caido process exited while starting (after ${i}s)." >&2
      return 1
    fi
    if curl -s -o /dev/null -w "%{http_code}" --noproxy '*' "http://127.0.0.1:${CAIDO_PORT}/graphql/" \
         | grep -qE "^(200|400)$"; then
      echo "Caido API is ready (${i}s)."
      return 0
    fi
    sleep 1
  done
  echo "Caido API did not become ready within 90 seconds." >&2
  return 1
}

# Select a Caido project before any traffic can flow.
#
# Caido's proxy answers **every** proxied request with `500 Internal Server
# Error` until a project is selected — verified in-container: no project -> 500,
# project created but not selected -> 500, selected -> 200. The host SDK
# bootstrap (baz/runtime/caido_bootstrap.py) also selects one, but
# asynchronously, while the proxy settings below are already live.
#
# Guests may own exactly one project, so the host bootstrap reuses the one
# selected here instead of creating a second (which fails with PermissionDenied).
_caido_uuid_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

_caido_graphql() {
  curl -fsS --noproxy '*' -X POST \
       -H "Content-Type: application/json" \
       -H "Authorization: Bearer ${_caido_token}" \
       -d "$1" \
       "http://127.0.0.1:${CAIDO_PORT}/graphql"
}

select_project_once() {
  _caido_token=$(curl -fsS --noproxy '*' -X POST \
      -H "Content-Type: application/json" \
      -d '{"query":"mutation { loginAsGuest { token { accessToken } } }"}' \
      "http://127.0.0.1:${CAIDO_PORT}/graphql" 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["loginAsGuest"]["token"]["accessToken"])' 2>/dev/null || true)
  [ -n "${_caido_token:-}" ] || return 1

  # Validate every id before interpolating it into a mutation: a failed curl or a
  # GraphQL error body would otherwise be spliced straight into the query string.
  _caido_project=""
  while IFS= read -r _candidate; do
    if [[ "$_candidate" =~ $_caido_uuid_re ]]; then
      _caido_project="$_candidate"
      break
    fi
  done < <(_caido_graphql '{"query":"{ projects { id } }"}' 2>/dev/null \
    | python3 -c 'import json,sys; [print(p["id"]) for p in json.load(sys.stdin)["data"]["projects"]]' 2>/dev/null || true)

  if [ -z "$_caido_project" ]; then
    _caido_project=$(_caido_graphql '{"query":"mutation { createProject(input:{name:\"sandbox\",temporary:true}) { project { id } } }"}' 2>/dev/null \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["createProject"]["project"]["id"])' 2>/dev/null || true)
    [[ "$_caido_project" =~ $_caido_uuid_re ]] || return 1
  fi

  _caido_graphql \
    "{\"query\":\"mutation { selectProject(id: \\\"${_caido_project}\\\") { currentProject { project { id } } } }\"}" \
    >/dev/null 2>&1 || return 1
  echo "Caido project selected: ${_caido_project}"
}

select_project() {
  for attempt in 1 2 3 4 5; do
    select_project_once && return 0
    sleep "$attempt"
  done
  echo "WARNING: could not select a Caido project after 5 attempts; proxied requests" >&2
  echo "return 500 until the host bootstrap selects one (or falls back)." >&2
  return 1
}

# Up = started, ready and a project selected. Two start attempts before giving up.
bring_up_caido() {
  for attempt in 1 2; do
    start_caido
    if wait_caido_ready; then
      sleep 1
      select_project || true
      return 0
    fi
    echo "Caido start attempt ${attempt} failed. === Caido log ===" >&2
    tail -n 40 "$CAIDO_LOG" >&2 2>/dev/null || true
  done
  return 1
}

# Supervises Caido for the life of the container: a Caido that dies mid-scan
# is restarted within seconds and gets a project again. After three restarts
# that fail in a row it hands the port to the pass-through proxy rather than
# leave the sandbox without a network. Stops when a fallback has taken over
# (entrypoint or host side — both write the marker before killing Caido).
caido_watchdog() {
  local failures=0
  while sleep 5; do
    [ -e "$FALLBACK_MARKER" ] && return 0
    pgrep -x caido-cli >/dev/null 2>&1 && { failures=0; continue; }
    echo "$(date -u +%FT%TZ) Caido not running; restarting" >> /tmp/caido_watchdog.log
    if bring_up_caido >> /tmp/caido_watchdog.log 2>&1; then
      echo "$(date -u +%FT%TZ) Caido restarted" >> /tmp/caido_watchdog.log
      failures=0
    else
      failures=$((failures + 1))
      if [ "$failures" -ge 3 ]; then
        echo "$(date -u +%FT%TZ) Caido failed to restart 3 times; switching to pass-through" >> /tmp/caido_watchdog.log
        start_pass_through >> /tmp/caido_watchdog.log 2>&1 || true
        return 0
      fi
    fi
  done
}

if ! command -v caido-cli >/dev/null 2>&1; then
  install_pinned_caido || true
fi
# Do NOT exit if Caido cannot run. Exiting kills the container before the scan
# starts, which surfaces as an opaque "exec transport error" from the SDK.
if ! command -v caido-cli >/dev/null 2>&1; then
  echo "ERROR: caido-cli unavailable; HTTP traffic will not be captured, so" >&2
  echo "evidence will be incomplete." >&2
  run_without_caido
fi
if ! bring_up_caido; then
  echo "ERROR: Caido did not start after 2 attempts." >&2
  run_without_caido
fi

echo "Caido is up — the project selected above is reused by the host SDK bootstrap."

echo "Configuring system-wide proxy settings..."

# Keep the bypass list the host passed in (intel and recon sources that are not
# target traffic): agents' commands run in login shells, which read these files,
# so a fixed "localhost,127.0.0.1" here silently sent every CVE lookup through
# the proxy. Expanded now, written as a literal list.
BYPASS="${NO_PROXY:-${no_proxy:-localhost,127.0.0.1}}"

cat << EOF | sudo tee /etc/profile.d/proxy.sh
export http_proxy=http://127.0.0.1:${CAIDO_PORT}
export https_proxy=http://127.0.0.1:${CAIDO_PORT}
export HTTP_PROXY=http://127.0.0.1:${CAIDO_PORT}
export HTTPS_PROXY=http://127.0.0.1:${CAIDO_PORT}
export ALL_PROXY=http://127.0.0.1:${CAIDO_PORT}
export NO_PROXY=${BYPASS}
export no_proxy=${BYPASS}
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EOF

cat << EOF | sudo tee /etc/environment
http_proxy=http://127.0.0.1:${CAIDO_PORT}
https_proxy=http://127.0.0.1:${CAIDO_PORT}
HTTP_PROXY=http://127.0.0.1:${CAIDO_PORT}
HTTPS_PROXY=http://127.0.0.1:${CAIDO_PORT}
ALL_PROXY=http://127.0.0.1:${CAIDO_PORT}
NO_PROXY=${BYPASS}
no_proxy=${BYPASS}
EOF

cat << EOF | sudo tee /etc/wgetrc
use_proxy=yes
http_proxy=http://127.0.0.1:${CAIDO_PORT}
https_proxy=http://127.0.0.1:${CAIDO_PORT}
EOF

# Use POSIX `.` (not the bashism `source`) so these lines are safe when the rc
# files are read by a POSIX shell (e.g. `sh -lc`), which otherwise fails with
# "source: not found". `.` is understood by bash, zsh, and dash alike.
echo ". /etc/profile.d/proxy.sh" >> ~/.bashrc
echo ". /etc/profile.d/proxy.sh" >> ~/.zshrc

. /etc/profile.d/proxy.sh
install_direct_tools || true

echo "✅ System-wide proxy configuration complete"

echo "Adding CA to browser trust store..."
sudo -u pentester mkdir -p /home/pentester/.pki/nssdb
sudo -u pentester certutil -N -d sql:/home/pentester/.pki/nssdb --empty-password
sudo -u pentester certutil -A -n "Testing Root CA" -t "C,," -i /app/certs/ca.crt -d sql:/home/pentester/.pki/nssdb
echo "✅ CA added to browser trust store"

mkdir -p /workspace/.agent-browser-screenshots

# The browser DevTools MCP gateway is NOT started here. baz/browser/stack.py
# owns it and starts it on every scan (connect() -> start_in_sandbox()), which
# is where it can be restarted with the correct flags and released cleanly
# before a restart. Starting a second copy in this entrypoint only guaranteed
# a port collision on 48081: this script runs as root, so the later
# `fuser -k 48081/tcp` from the non-root pentester exec session could not
# release the root-owned listener, and the real gateway died with EADDRINUSE.
# Supervise Caido for the rest of the container's life (see caido_watchdog).
( set +e; caido_watchdog ) < /dev/null > /dev/null 2>&1 &
disown || true

echo "✅ Container ready"

cd /workspace
exec "$@"
