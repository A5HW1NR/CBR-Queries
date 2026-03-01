# T1055 - Process Injection

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1055/

Adversaries inject code into running processes to evade defenses and execute
under the context of a legitimate process. CBR's `crossproc_type` field
exposes remote thread creation.

---

## Remote Thread Injection

```
crossproc_type:"remotethread" AND -process_name:wmiprvse.exe -process_name:svchost.exe -process_name:csrss.exe
```

### MSBuild Injecting into Processes

```
process_name:msbuild.exe AND crossproc_type:"remotethread"
```

```
process_name:msbuild.exe crossproc_name:notepad.exe
```

---

## CobaltStrike Argue / Injection Indicators

CobaltStrike's Argue technique spoofs process arguments. These DLL combinations
in unsigned processes are characteristic:

```
(modload:"c:\windows\syswow64\ntmarta.dll") process_name:svchost.exe
```

```
(modload:"c:\windows\system32\wshtcpip.dll") digsig_result:Unsigned (modload:"c:\windows\system32\wship6.dll")
```

```
(modload:"c:\windows\syswow64\iertutil.dll" modload:"c:\windows\syswow64\ntmarta.dll") process_name:rundll32.exe
```

```
(modload:"c:\windows\syswow64\iertutil.dll" modload:"c:\windows\syswow64\ntmarta.dll") process_name:rundll32.exe AND netconn_count:[1 TO * ]
```

### Unsigned Parent Spawning svchost (CobaltStrike lateral movement)

```
digsig_result_parent:Unsigned (process_name:svchost.exe -username:SYSTEM -username:"NETWORK SERVICE" -username:"LOCAL SERVICE" -cmdline:"UnistackSvcGroup")
```

```
parent_name:rundll32.exe process_name:svchost.exe
```

---

## Spooler Spawning Shell (PrintNightmare / Exploitation)

```
parent_name:spoolsv.exe (process_name:cmd.exe OR process_name:powershell.exe)
```
