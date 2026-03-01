# T1134 - Access Token Manipulation

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1134/

## T1134.004 - Parent PID Spoofing

Adversaries spoof the parent process ID of a spawned process to make it appear
as a child of a legitimate process. The Shell32 CLSID technique is a known
method for spoofing explorer.exe as the parent.

---

## PPID Spoofing via Shell32 / Explorer CLSID

```
process_name:rundll32.exe cmdline:Shell32.dll*  cmdline:SHCreateLocalServerRunDll cmdline:{c08afd90-f2a1-11d1-8455-00a0c91f3880}
```

---

## Proxy Settings Modified from Unusual Location

Registry modification of proxy settings from a process in syswow64 that is
unsigned is a common CobaltStrike / malware C2 setup indicator:

```
(regmod:"\registry\user\.default\software\microsoft\windows\currentversion\internet settings\proxyenable") digsig_result:Unsigned AND path:c:\windows\syswow64\*
```
