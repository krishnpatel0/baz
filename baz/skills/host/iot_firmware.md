---
name: iot_firmware
description: IoT and embedded device programs — firmware acquisition and extraction, hardcoded credentials and keys, web/admin interface bugs on device, update and cloud-pairing flaws, companion app and cloud API IDOR, and safe emulation
---

# IoT and Firmware

IoT programs (routers, cameras, smart home, wearables, vehicles' companion
services) usually scope: the **device firmware**, the **cloud API**, and the
**mobile companion app**. Without hardware, firmware analysis and cloud/app
testing still find most bugs.

## Get the firmware

- Vendor download/support pages, update URLs found in the app or firmware (`strings` for `http`), OTA endpoints found in the companion app's code (`mobile/android_apps`).
- If only the device is available: UART/JTAG/flash dumps need hardware — out of the sandbox's reach; ask the operator.

```bash
# preinstalled: binwalk, squashfs-tools (unsquashfs), qemu-user (`qemu-arm`, `qemu-mips`, ...); unblob on demand (pipx install unblob)
binwalk -e firmware.bin
find _firmware.bin.extracted -name "*.sh" -o -name "*.conf" -o -name "passwd" -o -name "shadow" | head
```

## What to look for in the extracted filesystem

| Item | Where | Finding when |
|---|---|---|
| Hardcoded credentials | `/etc/passwd`, `/etc/shadow` (crack offline only with weak known hashes — report presence), init scripts, telnet/ssh enabled in `/etc/init.d` | default root login on every device |
| Private keys / certs shared by all devices | `*.pem`, `*.key`, `/etc/ssl`, TLS client certs for cloud | device impersonation, decrypting traffic of all devices |
| Cloud API keys / MQTT credentials | binaries' strings, configs | access to other customers' devices/telemetry (`reconnaissance/secret_validation`, read-only) |
| Web admin CGI binaries | `/www`, `/cgi-bin`, `lighttpd`/`boa`/`goahead`/`uhttpd` configs | command injection in `system()` calls with request params, auth bypass by path, stack overflows (`exploitation/memory_corruption`) |
| Update mechanism | update scripts/binaries | unsigned firmware accepted, HTTP download, signature check bypass |
| Debug interfaces | `telnetd`, `dropbear` with hardcoded keys, hidden endpoints (`/debug.cgi`, `/goform/telnet`) | |
| Known components | busybox, openssl, dnsmasq, uClibc versions | `cve_queue` |

Grep binaries for dangerous sinks: `strings -n 6 bin | grep -E "system|popen|exec|sprintf"`
then reverse the handler in Ghidra (`exploitation/reverse_engineering`).

## Emulate (no hardware)

- Single binary: `qemu-<arch> -L squashfs-root ./usr/sbin/httpd` (check arch with `file`).
- Whole system: FirmAE / firmadyne (heavy; best-effort) — then test the web UI like any web app.

## Cloud and app side (usually the best bounty value)

| Check | Signal |
|---|---|
| Device pairing/claiming: claim a device by serial/MAC you don't own | device ID enumeration → takeover of others' devices |
| Device APIs: `/devices/<id>/stream`, `/commands` with your token and another device id | IDOR (`idor`) across customers |
| MQTT broker: per-device topic ACLs (`device/<id>/#`) | subscribe to `#` or other device topics with your device's credentials (read-only, a few seconds) |
| Firmware-update endpoint for any device id | download others' configs/firmware with secrets |
| Companion app (`mobile/*`) | keys, endpoints, BLE pairing logic |

## Proof standard

- Firmware version and download source, file paths and offsets of the issue, and — for cloud bugs — two accounts/devices you own showing cross-account access.
- For shared keys: show the same key in two firmware versions/devices and what it unlocks (read-only).

## Anti-patterns

- Physical-access-only attacks (UART root shell) — usually low/out of scope unless they yield fleet-wide secrets.
- Sending commands to devices you don't own; publishing to MQTT topics.
- Reporting outdated busybox without an exploitable path.
