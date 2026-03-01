# T1218 - System Binary Proxy Execution

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1218/

Adversaries use signed Windows binaries to proxy execution of malicious code,
bypassing application controls. Common LOLBins include rundll32, regsvr32,
mshta, control.exe, and installutil.

---

## T1218.002 - Control Panel

```
process_name:control.exe
```

---

## T1218.004 - InstallUtil

```
parent_name:cmd.exe process_name:installutil.exe modload:clr.dll -username:SYSTEM
```

```
process_name:installutil.exe modload:clr.dll -username:SYSTEM -cmdline:realtek
```

```
parent_name:cmd.exe process_name:installutil.exe modload:clr.dll
```

```
process_name:installutil.exe modload:clr.dll -username:SYSTEM cmdline:.dll
```

```
process_name:installutil.exe cmdline:.dll -username:SYSTEM
```

---

## T1218.005 - Mshta

### Mshta Loading .NET

```
process_name:mshta.exe modload:mscoree.dll
```

### Mshta Loading Script Engines with Network Connections

```
parent_name:explorer.exe process_name:mshta.exe (modload:jscript.dll OR modload:vbscript.dll) netconn_count:[1 TO *]
```

```
process_name:mshta.exe (modload:jscript.dll OR modload:vbscript.dll) netconn_count:[1 TO *]
```

### Mshta Spawned by Browser Broker

```
parent_name:browser_broker.exe process_name:mshta.exe
```

---

## T1218.010 - Regsvr32 (Squiblydoo)

```
process_name:regsvr32.exe (modload:scrobj.dll) AND childproc_name:powershell.exe
```

```
process_name:regsvr32.exe AND cmdline:f1 AND childproc_name:rundll32.exe AND childproc_count:[2 TO *]
```

---

## T1218.011 - Rundll32

### Rundll32 Loading Script/CLR Objects

```
process_name:rundll32.exe modload:amsi.dll
```

```
process_name:rundll32.exe (modload:scrobj.dll OR modload:clr.dll)
```

```
process_name:rundll32.exe (modload:scrobj.dll OR modload:clr.dll) -username:SYSTEM cmdline:advpack.dll
```

```
process_name:rundll32.exe (modload:scrobj.dll OR modload:clr.dll)  cmdline:ieadvpack.dll
```

```
process_name:rundll32.exe (modload:scrobj.dll OR modload:clr.dll)  cmdline:syssetup.dll
```

### Rundll32 with IE/COM DLLs (PPID Spoofing / Shell32 abuse)

```
"C:\Windows\system32\rundll32.exe" Shell32.dll,Control_RunDLL c:\users\public\test2.dll
```

### Rundll32 Unsigned File Modifications

```
-digsig_result_filemod:Signed process_name:rundll32.exe
```

### Rundll32 Suspicious Network Connections

```
parent_name:winword.exe process_name:rundll32.exe netconn_count:[1 TO *]
```

```
process_name:rundll32.exe domain:.ru AND netconn_count:[1 TO *]
```

### Rundll32 CobaltStrike Indicators

```
(modload:"c:\windows\syswow64\iertutil.dll" modload:"c:\windows\syswow64\ntmarta.dll") process_name:rundll32.exe
```

```
(modload:"c:\windows\syswow64\iertutil.dll" modload:"c:\windows\syswow64\ntmarta.dll") process_name:rundll32.exe AND netconn_count:[1 TO * ]
```

### Rundll32 Spawned by Browser Broker

```
parent_name:browser_broker.exe process_name:rundll32.exe
```

---

## T1218 - dfsvc / ClickOnce Abuse

```
process_name:dfsvc.exe digsig_result_child:"Unsigned" OR digsig_result_child:"Untrusted Root"
```

```
process_name:rundll32.exe childproc_name:dfsvc.exe
```

---

## Suspicious Unsigned Executable Dropped (Non-Browser)

```
is_executable_image_filewrite:True -path:google\chrome\* and -path:google\update\* -digsig_result_filewrite:Signed filemod:local\settings\* filemod:appdata\local\temp\*
```
