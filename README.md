# Carbon Black Response - Queries

CBR threat hunting and detection queries organized by [MITRE ATT&CK](https://attack.mitre.org/) tactic and technique.

---

## TA0002 - Execution

| File | Technique |
|---|---|
| [T1047-WMI.md](TA0002-Execution/T1047-WMI.md) | T1047 - Windows Management Instrumentation |
| [T1059-CommandAndScriptingInterpreter.md](TA0002-Execution/T1059-CommandAndScriptingInterpreter.md) | T1059 - Command and Scripting Interpreter (PowerShell, cmd, cscript) |
| [T1127-TrustedDeveloperTools.md](TA0002-Execution/T1127-TrustedDeveloperTools.md) | T1127 - Trusted Developer Utilities (MSBuild) |
| [T1204-UserExecution.md](TA0002-Execution/T1204-UserExecution.md) | T1204 - User Execution (Office macros, phishing documents) |
| [T1218-SystemBinaryProxyExecution.md](TA0002-Execution/T1218-SystemBinaryProxyExecution.md) | T1218 - System Binary Proxy Execution (rundll32, regsvr32, mshta, installutil) |

---

## TA0003 - Persistence

| File | Technique |
|---|---|
| [T1053-ScheduledTaskJob.md](TA0003-Persistence/T1053-ScheduledTaskJob.md) | T1053 - Scheduled Task / Job |
| [T1505-ServerSoftwareComponent.md](TA0003-Persistence/T1505-ServerSoftwareComponent.md) | T1505 - Server Software Component (Web Shells) |
| [T1547-BootOrLogonAutostartExecution.md](TA0003-Persistence/T1547-BootOrLogonAutostartExecution.md) | T1547 - Boot or Logon Autostart Execution (Run keys, Startup folder) |

---

## TA0004 - Privilege Escalation

| File | Technique |
|---|---|
| [T1548-AbuseElevationControlMechanism.md](TA0004-PrivilegeEscalation/T1548-AbuseElevationControlMechanism.md) | T1548 - Abuse Elevation Control Mechanism (UAC Bypass) |

---

## TA0005 - Defense Evasion

| File | Technique |
|---|---|
| [T1036-Masquerading.md](TA0005-DefenseEvasion/T1036-Masquerading.md) | T1036 - Masquerading (internal name spoofing, unsigned process chains) |
| [T1055-ProcessInjection.md](TA0005-DefenseEvasion/T1055-ProcessInjection.md) | T1055 - Process Injection (remote thread, CobaltStrike) |
| [T1134-AccessTokenManipulation.md](TA0005-DefenseEvasion/T1134-AccessTokenManipulation.md) | T1134 - Access Token Manipulation (PPID Spoofing) |
| [T1553-SubvertTrustControls.md](TA0005-DefenseEvasion/T1553-SubvertTrustControls.md) | T1553 - Subvert Trust Controls (certificates, signed malware) |
| [T1562-ImpairDefenses.md](TA0005-DefenseEvasion/T1562-ImpairDefenses.md) | T1562 - Impair Defenses (Defender disable, IFEO) |
| [T1574-HijackExecutionFlow.md](TA0005-DefenseEvasion/T1574-HijackExecutionFlow.md) | T1574 - Hijack Execution Flow (DLL hijack, unsigned binaries, driver abuse) |

---

## TA0006 - Credential Access

| File | Technique |
|---|---|
| [T1003-OSCredentialDumping.md](TA0006-CredentialAccess/T1003-OSCredentialDumping.md) | T1003 - OS Credential Dumping (LSASS, mimikatz, procdump) |
| [T1552-UnsecuredCredentials.md](TA0006-CredentialAccess/T1552-UnsecuredCredentials.md) | T1552 - Unsecured Credentials (credentials in command line) |
| [T1558-StealKerberosTickets.md](TA0006-CredentialAccess/T1558-StealKerberosTickets.md) | T1558 - Steal or Forge Kerberos Tickets (klist) |

---

## TA0007 - Discovery

| File | Technique |
|---|---|
| [T1069-T1087-BloodHound.md](TA0007-Discovery/T1069-T1087-BloodHound.md) | T1069 / T1087 - Permission Group / Account Discovery (BloodHound / SharpHound) |
| [T1482-DomainTrustDiscovery.md](TA0007-Discovery/T1482-DomainTrustDiscovery.md) | T1482 - Domain Trust Discovery (ntdsutil, dcdiag, repadmin, rogue DC) |

---

## TA0008 - Lateral Movement

| File | Technique |
|---|---|
| [T1210-ExploitationOfRemoteServices.md](TA0008-LateralMovement/T1210-ExploitationOfRemoteServices.md) | T1210 - Exploitation of Remote Services (EternalBlue / DoublePulsar) |

---

## TA0011 - Command and Control

| File | Technique |
|---|---|
| [T1071-ApplicationLayerProtocol.md](TA0011-CommandAndControl/T1071-ApplicationLayerProtocol.md) | T1071 - Application Layer Protocol (HTTP/HTTPS C2, paste sites) |
| [T1571-NonStandardPort.md](TA0011-CommandAndControl/T1571-NonStandardPort.md) | T1571 - Non-Standard Port (Trickbot ports 447/449, SMB abuse) |

---

## TA0040 - Impact

| File | Technique |
|---|---|
| [T1496-ResourceHijacking.md](TA0040-Impact/T1496-ResourceHijacking.md) | T1496 - Resource Hijacking (coin miners, XMR-Stak, SQLi tools) |

---

## Malware Families

Family-specific behavioral indicators that span multiple tactics:

| File | Families |
|---|---|
| [Emotet-Trickbot-Qakbot-Ryuk.md](Malware-Families/Emotet-Trickbot-Qakbot-Ryuk.md) | Emotet, Trickbot, Qakbot, OrangeWorm, Ryuk |
