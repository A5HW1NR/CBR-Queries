# T1571 - Non-Standard Port

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1571/

Adversaries communicate over non-standard ports to avoid detection by
protocol-based network monitoring. Trickbot is known to use ports 447 and 449.

---

## Trickbot C2 (Ports 447 / 449)

```
(ipport:447 OR ipport:449) process_name:svchost.exe filemod:injectdll64_configs*
```

---

## PowerShell over SMB Port (Port 445)

PowerShell connecting on port 445 may indicate lateral movement or
Pass-the-Hash style attacks:

```
process_name:powershell.exe ipport:445
```

```
process_name:powershell.exe AND netconn_count:[2 TO *] ipport:445
```

---

## netsh with Suspicious Paths (Proxy / Tunnel Setup)

```
process_name:netsh.exe cmdline:appdata/
```

```
process_name:netsh.exe cmdline:ProgramData/
```
