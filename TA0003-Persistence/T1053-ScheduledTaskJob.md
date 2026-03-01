# T1053 - Scheduled Task / Job

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1053/

Adversaries use scheduled tasks to maintain persistence or execute code at
specific times. Queries focus on `schtasks.exe` with unusual payloads.

---

## Schtasks Scheduling Interpreters

```
process_name:schtasks.exe cmdline:"cscript.exe"
```

```
process_name:schtasks.exe cmdline:"wscript.exe"
```

```
process_name:schtasks.exe cmdline:"powershell.exe"
```

```
process_name:schtasks.exe cmdline:/c
```

---

## Qakbot / Emotet Scheduled Task Patterns

```
process_name:schtasks.exe (cmdline:powershell.exe OR cmdline:$windowsupdate OR cmdline:.wpq OR cmdline:.wpl)
```

```
process_name:schtasks.exe cmdline:WEEKLY
```

---

## Explorer Loading Task Scheduler DLL

Explorer loading the task scheduler DLL can indicate malware registering a task
from an injected context:

```
process_name:explorer.exe (modload:"c:\windows\syswow64\taskschd.dll")
```

---

## Internal Name Spoofing for schtasks.exe

Detects a binary pretending to be schtasks (T1036 overlap):

```
internal_name:schtasks.exe -process_name:schtasks.exe
```
