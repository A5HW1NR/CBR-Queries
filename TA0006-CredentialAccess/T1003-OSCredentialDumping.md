# T1003 - OS Credential Dumping

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1003/

Adversaries dump credentials from the OS to obtain account login and credential
material. Primary targets include LSASS memory and the SAM database.

---

## T1003.001 - LSASS Memory

### LSASS Writing Unsigned Files

```
process_name:lsass.exe digsig_result_filewrite:"Unsigned"
```

### LSASS Loading Unsigned Modules

```
process_name:lsass.exe AND digsig_result_modload:"Unsigned"
```

### LSASS Writing Mimikatz Log File

```
process_name:lsass.exe filemod:c:\windows\system32\mimilsa.log
```

### Explorer Spawning LSASS (Anomalous Parent)

```
parent_name:explorer.exe process_name:lsass.exe
```

### LSASS Writing Unsigned Files (Coin Miner / Credential Context)

```
process_name:lsass.exe digsig_result_filewrite:"Unsigned"
```

---

## Mimikatz

### Mimikatz by Company Name

```
company_name:"gentilkiwi (Benjamin DELPY)"
```

### Mimikatz Driver (mimidrv)

```
internal_name:mimidrv
```

### Mimikatz Full Module Load Signature

```
(modload:advapi32.dll AND modload:crypt32.dll AND modload:cryptdll.dll AND modload:gdi32.dll AND modload:imm32.dll AND modload:kernel32.dll AND modload:KernelBase.dll AND modload:msasn1.dll AND modload:msvcrt.dll AND modload:ntdll.dll AND modload:rpcrt4.dll AND modload:rsaenh.dll AND modload:samlib.dll AND modload:sechost.dll AND modload:secur32.dll AND modload:shell32.dll AND modload:shlwapi.dll AND modload:sspicli.dll AND modload:user32.dll AND modload:vaultcli.dll)
```

```
(modload:advapi32.dll AND modload:crypt32.dll AND modload:cryptdll.dll AND modload:gdi32.dll AND modload:imm32.dll AND modload:kernel32.dll AND modload:KernelBase.dll AND modload:msasn1.dll AND modload:msvcrt.dll AND modload:ntdll.dll AND modload:rpcrt4.dll AND modload:rsaenh.dll AND modload:samlib.dll AND modload:sechost.dll AND modload:secur32.dll AND modload:shell32.dll AND modload:shlwapi.dll AND modload:sspicli.dll AND modload:user32.dll)
```

### Unsigned Process Loading Credential DLLs (High Fidelity)

```
digsig_result:"Unsigned" modload:samlib.dll modload:advapi32.dll
```

---

## Procdump / LSASS Dump

```
process_name:procdump.exe cmdline:-accepteula
```

```
process_name:procdump.exe cmdline:lsass.exe
```

---

## Credential DLL Loading by Unexpected Processes

### Notepad Loading Vault/SAM DLLs

```
process_name:notepad.exe (modload:vaultcli.dll AND modload:samlib.dll)
```

### PowerShell Loading Credential DLLs

```
(process_name:powershell.exe OR internal_name:powershell) (modload:samlib.dll OR modload:vaultcli.dll)
```

### .NET + CLR + samlib (Credential Access via Managed Code)

```
modload:mscor* AND modload:clr.dll AND -process_name:mscorsvw.exe AND path:c:\users* AND modload:samlib.dll
```

---

## MSBuild Credential Theft

```
process_name:msbuild.exe (modload:vaultcli.dll AND modload:samlib.dll)
```
