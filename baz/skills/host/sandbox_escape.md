---
name: sandbox_escape
description: Escaping code-execution sandboxes that programs offer as a feature — online IDEs, notebooks, CI runners, serverless functions, AI code interpreters, plugin runtimes — container/VM boundary checks, cross-tenant access, metadata and control-plane reach
---

# Sandbox Escape (Multi-Tenant Code Execution)

Some targets **give you code execution on purpose**: cloud IDEs and notebooks,
CI/CD runners, serverless/edge functions, AI "code interpreter" tools, database
UDFs, plugin/extension runtimes, online judges, browser-based shells. Running
code is not the bug; crossing the boundary is. The bounty-worthy outcomes:

| Outcome | Typical severity |
|---|---|
| Another tenant's data, code, or sessions | critical |
| Host/node root or the orchestrator's credentials (kubelet, cloud IAM role of the host) | critical |
| Control-plane/internal network access (internal APIs, metadata of the host account) | high |
| Persisting beyond the session or affecting other users' sandboxes | high |
| Escalation inside your own sandbox only (root in your own container) | low/none unless it enables one of the above |

Read the program's sandbox rules first — many explicitly allow escape research
and set limits (no DoS, no crypto-mining, stop at proof). Never touch other
tenants' data beyond proving access to a **test tenant you own** (create two
accounts).

## 1. Where am I? (fingerprint the isolation)

```bash
id; uname -a; cat /etc/os-release; hostname
cat /proc/1/cgroup; cat /proc/self/mountinfo | head -50; ls -la /.dockerenv 2>/dev/null
dmesg 2>&1 | head -5                       # gVisor prints "Starting gVisor..."
cat /proc/cpuinfo | grep -m1 'model name'; cat /sys/class/dmi/id/product_name 2>/dev/null   # Firecracker/QEMU/cloud
grep -E 'Cap(Eff|Bnd)' /proc/self/status && capsh --decode=$(grep CapEff /proc/self/status | awk '{print $2}')
grep Seccomp /proc/self/status             # 2 = filtered
cat /proc/self/attr/current 2>/dev/null    # AppArmor/SELinux label
env | sort                                 # tokens, internal endpoints, tenant ids
ls -la /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null
ip addr; ip route; cat /etc/resolv.conf    # network position, cluster DNS search domains
```

Automated checks: upload `deepce.sh`, `cdk` (`cdk evaluate`) and `linpeas.sh`
from the Baz sandbox's `/opt/privesc/` into the target sandbox (see
`host/linux_privilege_escalation`).

| Finding | Meaning |
|---|---|
| gVisor (`runsc`) / Firecracker microVM / Kata | strong boundary — focus on the **service around** the sandbox (APIs, storage, network) rather than kernel escapes |
| Plain container (runc) with default seccomp | kernel attack surface shared with the host; look for misconfiguration first |
| `CapEff` includes `cap_sys_admin`, `cap_sys_ptrace`, `cap_sys_module`, `cap_dac_read_search` | escape primitives (below) |
| Docker/containerd socket mounted, `/var/run/docker.sock`, `/run/containerd/containerd.sock` | full host control |
| Host paths mounted (`/`, `/etc`, `/var/lib/kubelet`, `/proc` of host) | host read/write |
| Kubernetes SA token present | `cloud/kubernetes` RBAC checks |
| hostNetwork / host PID namespace (`ps aux` shows host processes) | node services / other containers visible |

## 2. Boundary checks — probe and signal

| Probe | Signal |
|---|---|
| Cloud metadata: `curl -s -m3 http://169.254.169.254/latest/meta-data/iam/security-credentials/`, GCP `-H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email`, Azure `-H Metadata:true 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'` | role/service account **of the host or platform** (not one assigned to your sandbox by design) — stop at the name (`exploitation/post_exploitation`) |
| Internal network: `ip route`, scan **only** the gateway and RFC1918 hosts named in env/DNS, one port check each (`curl -m2 http://10.x.x.1:10250/pods` kubelet, `:2375` Docker API, `:2379` etcd, `:8080` internal APIs) | control-plane reachable from tenant code |
| Other tenants: shared filesystems (`/tmp`, `/dev/shm`, NFS/EFS mounts), shared caches (Redis/memcached on the network), shared build caches, `/proc` listing other users' processes | data or processes of your **second** test account visible |
| Persistence: files written outside your workspace survive a new session; scheduled jobs; modified shared images/layers | affects other sessions/users |
| Platform API tokens in env/files (`GITHUB_TOKEN`, platform API keys, signed URLs) | scope wider than your tenant? test against your second account |
| Egress | unrestricted outbound — only relevant with abuse potential; usually by design |

## 3. Container escape primitives (when misconfigured)

Run any of these only when the program's sandbox rules explicitly allow escape
research. Otherwise the §1 fingerprint (the socket, the capability, the mount)
is the evidence: report the primitive and stop.

| Condition | Technique (prove with a harmless read of a host file, e.g. `/etc/hostname` of the host) |
|---|---|
| Docker socket | `curl --unix-socket /var/run/docker.sock http://x/containers/json` → run a container with `-v /:/host` and read `/host/etc/hostname` |
| `privileged` / `cap_sys_admin` + cgroup v1 | `release_agent` escape (mount cgroup, set `notify_on_release`, write `release_agent`) — run `cat /etc/hostname > /output` only |
| `cap_sys_module` | load a kernel module — **don't**; report the capability with the proof that `insmod` would be permitted (`cat /proc/sys/kernel/modules_disabled`) |
| `cap_sys_ptrace` + host PID | inject into a host process — report with process listing as evidence; avoid injection |
| `cap_dac_read_search` | `open_by_handle_at` (shocker) to read host files |
| Host `/proc`/`/sys` writable | `core_pattern` / `uevent_helper` tricks — prove writability only |
| Kubelet/etcd/Docker API reachable without auth | `cloud/kubernetes` |
| Writable host mount | read host identifier; do not modify host files |
| Kernel CVEs (Dirty Pipe CVE-2022-0847, nf_tables CVE-2024-1086, OverlayFS CVE-2023-0386, etc.) | only if the program allows kernel exploitation; check version with `uname -r` and distro patches; prefer reporting "kernel X vulnerable, sandbox runs runc with default seccomp" with permission request |

## 4. Language-level sandboxes

| Runtime | Escape idea |
|---|---|
| Python "restricted" exec (AI code tools, template sandboxes) | `().__class__.__base__.__subclasses__()` → `os`/`subprocess`; `__builtins__` recovery; check if the sandbox is only AST filtering |
| JavaScript `vm`/`vm2`/isolated-vm (old versions) | `this.constructor.constructor('return process')()`; vm2 CVEs (2023) |
| Lua/Jinja/Twig/Handlebars sandboxes | see `ssti` |
| WASM runtimes | WASI preopened dirs, host functions exposing FS/network |
| Database UDFs / scripting (PL/Python, Redis `EVAL`, Elasticsearch scripts) | OS command access from the DB process |
| Headless browsers given to tenants | `file://`, `chrome://`, DevTools port exposure (`server_side_rendering`) |

## Proof standard

- Two accounts you own (tenant A executes, tenant B is the victim). Show A reading a marker file/secret you planted in B, or A reaching an internal service/host identity B or the platform owns.
- For host escape: host-level identifier (host `/etc/hostname`, node name, kubelet pod list) obtained from tenant code; isolation fingerprint (§1) included.
- List what you did **not** do (no persistence, no lateral movement, no exploitation of other tenants' real data).

## Anti-patterns

- "I got root in my container" when the container is your own disposable sandbox — not a finding by itself.
- Kernel exploitation, crypto-mining, DoS, or scanning the provider's internal network beyond one targeted check.
- Accessing real other customers' data. Use your second test tenant.
