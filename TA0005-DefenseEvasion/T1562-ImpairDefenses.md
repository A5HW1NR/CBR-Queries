# T1562 - Impair Defenses

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1562/

Adversaries disable or tamper with security tooling including Windows Defender,
logging, and endpoint sensors to avoid detection.

---

## T1562.001 - Disable or Modify Tools

### Disabling Windows Defender Notifications

```
(regmod:"\registry\machine\software\microsoft\windows defender security center\notifications\disablenotifications")
```

### Disabling Windows Defender Antispyware via Policy

```
(regmod:"\registry\machine\software\policies\microsoft\windows defender\disableantispyware")
```

---

## RDP / termdd.sys Patch Verification

Detect unexpected versions of the terminal driver (e.g., patched for
BlueKeep/CVE-2019-0708):

```
-file_version:6.1.7601.24441 observed_filename:termdd.sys
```

---

## Svchost Loading Unsigned Modules

svchost loading unsigned modules may indicate a tampered or injected service:

```
process_name:svchost.exe digsig_result_modload:unsigned
```

---

## Image File Execution Options Manipulation

IFEO can be used to redirect execution of debugged processes:

```
(regmod:"\registry\machine\software\microsoft\windows nt\currentversion\image file execution options\cmd.exe\verifierdlls")
```
