# T1071 - Application Layer Protocol

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1071/

Adversaries use common application layer protocols (HTTP, HTTPS, DNS) for C2
to blend in with legitimate traffic. Queries look for unusual processes making
network connections or connecting to suspicious domains.

---

## LOLBins Connecting to Code-Sharing / Paste Sites

Execution tools downloading payloads from public repositories:

```
(process_name:cmd.exe OR process_name:powershell.exe OR process_name:wmic.exe OR process_name:msbuild.exe OR process_name:mshta.exe OR process_name:wscript.exe OR process_name:cscript.exe OR process_name:installutil.exe OR process_name:rundll32.exe OR process_name:regsvr32.exe OR process_name:msxsl.exe OR process_name:regasm.exe OR process_name:regsvcs.exe) (domain:pastebin.com OR domain:dl.dropboxusercontent.com OR domain:githubusercontent.com)
```

---

## Explorer Excessive Network Connections (C2 via Injected Explorer)

```
process_name:explorer.exe AND netconn_count:[500 TO *]
```

---

## Rundll32 Connecting to .ru Domains

```
process_name:rundll32.exe domain:.ru AND netconn_count:[1 TO *]
```

---

## Unsigned Process Connecting via HTTPS with Suspicious DLLs

```
digsig_result:Unsigned ipport:443 modload:winsta.dll path:appdata/local/temp/*
```

---

## MSBuild Network Connections

```
process_name:msbuild.exe (cmdline:http OR cmdline:https)
```

```
process_name:msbuild.exe netconn_count:[1 TO *]
```

---

## Encrypted C2 with Untrusted Root (CobaltStrike Pattern)

```
cmdline:--* AND netconn_count:[2 TO *] AND modload:"c:\windows\syswow64\bcrypt.dll" AND digsig_result:"Untrusted Root"
```

---

## Unsigned Process Connecting to .ru Domains

```
domain:.ru -process_name:iexplore.exe OR -process_name:chrome.exe OR -process_name:microsoftedge.exe OR -process_name:microsoftedgecp.exe OR -process_name:firefox.exe OR -process_name:opera.exe digsig_result:Unsigned
```

---

## Generic Outbound Network Connection Helpers

```
netconn_count:[1 TO *] (ipport:80 OR ipport:443)
```

Private IP exclusion (RFC 1918):

```
ipaddr:10.0.0.0/8 ipaddr:192.168.0.0/16 ipaddr:172.16.0.0/12
```
