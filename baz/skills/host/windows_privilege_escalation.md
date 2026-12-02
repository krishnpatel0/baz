---
name: windows_privilege_escalation
description: Windows local privilege escalation after code execution (web shells on IIS, thick-client and agent bugs) — token privileges, service and scheduled-task misconfigurations, credential stores, AlwaysInstallElevated, DLL hijacking — and when to stop
---

# Windows Privilege Escalation

Typical bug-bounty context: a web shell or command execution on an IIS/ASP.NET
host (`frameworks/aspnet`), a desktop/agent application flaw (installer,
updater, local service), or a hosted Windows sandbox. As with Linux, many
programs want you to stop at the initial execution — check before escalating,
and report the path with evidence if execution isn't allowed.

## 1. Enumerate

```powershell
whoami /all                                  # user, groups, PRIVILEGES
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"
wmic qfe get HotFixID,InstalledOn            # patch level
net user; net localgroup administrators
tasklist /v; netstat -ano | findstr LISTENING
sc query state= all | findstr SERVICE_NAME
schtasks /query /fo LIST /v | findstr /i "TaskName Run As User Task To Run"
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
cmdkey /list
dir /s /b C:\inetpub\*.config C:\*unattend*.xml C:\Windows\Panther\*.xml 2>nul
```

`/opt/privesc/winPEASx64.exe` (or `winPEAS.bat`) and `/opt/privesc/PrivescCheck.ps1` automate this — upload only where the program allows it; `Seatbelt` on demand.

## 2. Paths — signal and technique

| Signal | Technique |
|---|---|
| `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` (normal for IIS AppPool, MSSQL, service accounts) | Potato family: `PrintSpoofer`, `GodPotato`, `JuicyPotatoNG`, `SweetPotato` → SYSTEM |
| `SeBackupPrivilege` / `SeRestorePrivilege` | read SAM/SYSTEM hives or any file; write protected files |
| `SeDebugPrivilege` | open SYSTEM processes (token theft) |
| `SeLoadDriverPrivilege`, `SeTakeOwnershipPrivilege`, `SeManageVolumePrivilege` | driver load / ownership / volume tricks |
| Service with writable binary path or unquoted path with spaces (`C:\Program Files\Vendor App\svc.exe`) and writable parent dir | replace/plant executable, restart service |
| Service config modifiable (`accesschk.exe -uwcqv <user> *`, or `sc sdshow`) | `sc config <svc> binpath=` |
| Writable directory in system `PATH` / DLL search order of a SYSTEM service (Procmon "NAME NOT FOUND" DLL loads) | DLL hijack |
| Scheduled task running as SYSTEM with writable script/binary | replace |
| `AlwaysInstallElevated` = 1 in both HKLM and HKCU | `msiexec /quiet /i payload.msi` runs as SYSTEM |
| Stored credentials: `cmdkey` entries (`runas /savecred`), unattend.xml, `web.config` connection strings, PowerShell history (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`), Wi-Fi profiles, registry autologon (`HKLM\...\Winlogon` DefaultPassword) | reuse |
| Vulnerable third-party agents/updaters running as SYSTEM (local HTTP/named-pipe APIs) | often the actual bounty target for desktop programs — report against that vendor's program |
| Missing patches for local EoP CVEs (print spooler, Win32k, CLFS) | version evidence; exploitation only with permission |
| Domain-joined host | `technologies/active_directory` for the next steps — usually out of scope for web programs |

## 3. Proof

- `whoami` output as `nt authority\system` (or the escalated user) via the path, plus hostname — only when permitted.
- Otherwise: the privilege list / ACL output / registry values that make the path certain, and the exact technique name.
- Remove uploaded tools and created services/tasks; list them in the report.

## Anti-patterns

- Dumping LSASS / SAM hashes, cracking or reusing them, moving laterally — out of scope in bug bounty.
- Leaving services or scheduled tasks behind.
- Reporting `SeImpersonatePrivilege` on an IIS AppPool alone without the RCE that reaches it.
