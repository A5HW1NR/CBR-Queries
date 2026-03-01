# T1548 - Abuse Elevation Control Mechanism

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1548/

## T1548.002 - Bypass User Account Control (UAC)

Adversaries bypass UAC to escalate privileges without triggering a UAC prompt.
A well-known technique uses `eventvwr.exe` and registry hijacking via
`mscfile\shell\open\command`.

Reference: https://enigma0x3.net/2016/08/15/fileless-uac-bypass-using-eventvwr-exe-and-registry-hijacking/

---

## Eventvwr UAC Bypass

### Registry Modification

```
regmod:"mscfile\shell\open\command"
```

### Process Indicator

```
parent_name:powershell.exe process_name:eventvwr.exe
```
