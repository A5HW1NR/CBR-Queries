# T1059 - Command and Scripting Interpreter

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1059/

Adversaries abuse command-line interfaces and scripting engines including
PowerShell (T1059.001), cmd.exe (T1059.003), and Windows Script Host
(wscript/cscript, T1059.005).

---

## T1059.001 - PowerShell

### PowerShell Writing Executables to Disk

```
is_executable_image_filewrite:true AND process_name:powershell.exe
```

### PowerShell Writing to Temp

```
process_name:powershell.exe (filemod:c:\windows\temp\*)
```

### PowerShell Network Connections (SMB / Common Ports)

```
process_name:powershell.exe ipport:445
```

```
process_name:powershell.exe AND netconn_count:[2 TO *] ipport:445
```

```
process_name:powershell.exe AND netconn_count:[2 TO *] (ipport:445 OR ipport:80 OR ipport:443 OR ipport:137 OR ipport:138 OR ipport:135 OR ipport:22)
```

```
(process_name:powershell.exe or process_name:powershell_ise.exe) AND netconn_count:[2 TO *] (ipport:445 OR ipport:80 OR ipport:443 OR ipport:137 OR ipport:138 OR ipport:135 OR ipport:22)
```

### PowerShell Spawning Suspicious Child Processes

```
parent_name:powershell.exe process_name:nslookup.exe
```

```
parent_name:powershell.exe AND process_name:nslookup.exe AND netconn_count:[1 TO *]
```

```
parent_name:powershell.exe process_name:csc.exe
```

### PowerShell Loading .NET and Automation DLLs

```
(modload:mscoree.dll AND modload:system.management.automation.dll) -process_name:powershell_ise.exe -process_name:sdiagnhost.exe -process_name:mscorsvw.exe -process_name:powershell.exe -process_name:searchfilterhost.exe
```

```
(modload:mscoree.dll AND modload:system.management.automation.dll AND modload:mscorlib*) -process_name:powershell_ise.exe -process_name:sdiagnhost.exe -process_name:mscorsvw.exe -process_name:powershell.exe -process_name:searchfilterhost.exe
```

---

## T1059.003 - Windows Command Shell (cmd.exe)

### csc.exe Network Connections (C# Compilation with Outbound Traffic)

```
process_name:csc.exe netconn_count:[1 TO *]
```

---

## T1059.005 - Visual Basic / Windows Script Host

### cscript Loading Script Objects and CLR

```
process_name:cscript.exe (modload:scrobj.dll AND modload:clr.dll)
```

---

## Office Applications Spawning Compilers (Macro Execution Indicator)

```
(process_name:excel.exe OR process_name:winword.exe OR process_name:outlook.exe) childproc_name:csc.exe
```

```
(process_name:excel.exe OR process_name:winword.exe OR process_name:outlook.exe) filemod:.cs
```

---

## Office VBA Macro Trust Modification

Modification of `AccessVBOM` registry key indicates macro trust being granted programmatically:

```
(regmod:"\registry\user\s-1-5-21-348440682-330175067-1304115618-242891\software\microsoft\office\14.0\excel\security\accessvbom")
```
