---
name: linux_privilege_escalation
description: Linux local privilege escalation after initial code execution — fast enumeration, sudo/SUID/capabilities, writable services/cron/PATH, credentials and config reuse, container group membership, kernel versions — with proof limited to what the program allows
---

# Linux Privilege Escalation

Use after a proven RCE, sandbox code execution, or SSH access the program gave
you. **Check the rules first**: most web bug-bounty programs want you to stop at
the initial RCE (`exploitation/post_exploitation`). Privilege escalation is in
scope on sandbox/hosting programs, CTF-like labs, internal-pentest engagements,
and when the program asks for "maximum demonstrated impact". When not allowed,
enumerate passively and **report the escalation path without executing it**.

## 1. Enumerate (fast, read-only)

```bash
id; sudo -n -l 2>/dev/null; uname -a; cat /etc/os-release
find / -perm -4000 -type f 2>/dev/null                     # SUID
find / -perm -2000 -type f 2>/dev/null                     # SGID
getcap -r / 2>/dev/null                                    # file capabilities
cat /etc/crontab; ls -la /etc/cron.* /var/spool/cron 2>/dev/null; systemctl list-timers --all 2>/dev/null
find / -writable -type f -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null | grep -Ev "^/(home|tmp|var/tmp|dev)" | head -50
ls -la /etc/passwd /etc/shadow /etc/sudoers /etc/sudoers.d 2>/dev/null
ss -tlnp 2>/dev/null                                       # local-only services (DBs, admin panels)
ps aux --forest | head -60                                 # root processes, scripts they run
env; cat ~/.bash_history 2>/dev/null | tail -50
grep -rIiE "password|passwd|secret|token|api_key" /etc /opt /var/www /srv /home 2>/dev/null | grep -v Binary | head -40
```

Or upload `linpeas.sh` from the sandbox's `/opt/privesc/` to the target's temp
dir and run it — it highlights the same items in priority order. `/opt/privesc/pspy64`
reveals cron jobs and processes launched by root without needing root.

## 2. Paths — signal and technique

| Signal | Technique |
|---|---|
| `sudo -l` shows `(root) NOPASSWD: /usr/bin/<bin>` | GTFOBins entry for `<bin>` (`find`, `vim`, `less`, `awk`, `python`, `tar`, `zip`, `git`, `env`, `systemctl`, `docker` …); wildcards in sudo rules (`/bin/tar *`) allow option injection |
| `sudo` with `env_keep+=LD_PRELOAD` / `LD_LIBRARY_PATH` | preload library executing as root |
| sudo version < 1.9.5p2 | Baron Samedit (CVE-2021-3156) — kernel/userland CVEs only if permitted |
| SUID binary not standard (custom, `/usr/local/bin/*`) | reverse it (`strings`, `ltrace`): relative command names → PATH hijack; file path inputs → arbitrary read/write |
| SUID standard binaries in GTFOBins (`find`, `bash`, `cp`, `pkexec` old) | GTFOBins SUID section |
| Capabilities: `cap_setuid+ep` on python/perl/node, `cap_dac_read_search`, `cap_sys_admin` | `python3 -c 'import os;os.setuid(0);os.system("id")'` style |
| Writable script run by root cron/timer/service | append a marker command (`id > /tmp/proof`) only if allowed |
| Writable `systemd` unit / `ExecStart` path, writable `/etc/ld.so.conf.d`, writable directories in root's `PATH` | service/library hijack |
| Writable `/etc/passwd` | add a uid 0 user — **destructive**; report instead |
| Group `docker`, `lxd`, `disk`, `adm`, `shadow`, `video` | `docker run -v /:/host` (docker), image import (lxd), raw disk read (disk), logs with secrets (adm) |
| Credentials in configs/history/env reused for root or other users | `su` / ssh with them — demonstrate with `su -c id` only if allowed |
| Local services running as root (Redis without auth, MySQL root no password, internal admin panel) | service-specific: Redis `CONFIG SET dir` writes, MySQL UDF |
| NFS exports with `no_root_squash` (`cat /etc/exports`) | SUID binary via the share |
| Polkit `pkexec` (CVE-2021-4034 PwnKit), Dirty Pipe (5.8 ≤ kernel < 5.16.11), OverlayFS (CVE-2023-0386), nf_tables (CVE-2024-1086), Looney Tunables (glibc CVE-2023-4911) | version-match evidence first; run public exploits only with explicit permission |
| Kubernetes/cloud tokens on the box | `cloud/kubernetes`, `cloud/aws` — often more impact than root |

## 3. Proof (bounded)

- Preferred: a single `id` showing `uid=0(root)` via the path, plus a host identifier (`hostname`, `cat /etc/machine-id`).
- When execution isn't allowed: the enumeration evidence that makes the path certain (e.g. `sudo -l` output + GTFOBins reference; root-owned cron running a world-writable script with `ls -la` of both).
- Clean up any file you created; list them in the report.

## Anti-patterns

- Running kernel exploits that can crash production hosts.
- Adding users, changing passwords, installing persistence, reading `/etc/shadow` hashes and cracking them.
- Treating "found a password in a config" as root without checking it works — or checking it against real users' accounts.
