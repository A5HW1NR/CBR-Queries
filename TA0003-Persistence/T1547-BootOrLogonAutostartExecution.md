# T1547 - Boot or Logon Autostart Execution

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1547/

Adversaries use Run keys and the Startup folder to execute code at boot or
logon. These are among the most common persistence mechanisms.

---

## T1547.001 - Registry Run Keys

```
regmod:CurrentVersion\Run*
```

```
process_name:winword.exe regmod:software\microsoft\windows\currentversion\run\* modload:vbe*.dll
```

```
parent_name:winword.exe regmod:software\microsoft\windows\currentversion\run\* childproc_name:winword.exe childproc_name:cmd.exe
```

---

## T1547.001 - Startup Folder

```
filemod: "Start Menu\Programs\Startup"
```

```
process_name:cacls.exe cmdline:\startup\
```

---

## Suspicious Path Execution (ProgramData root)

Executables running from the root of ProgramData without a vendor subdirectory
are suspicious:

```
path:programdata\* -path:programdata\*\* -process_name:chgservice.exe -process_name:userprofilemigrationservice.exe -process_name:mm.exe -process_name:mmimage.exe
```

---

## AppData Roaming Execution

```
path:AppData\Roaming\*
```
