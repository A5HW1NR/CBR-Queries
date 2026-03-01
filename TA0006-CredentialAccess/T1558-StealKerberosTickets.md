# T1558 - Steal or Forge Kerberos Tickets

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1558/

Adversaries steal Kerberos tickets to move laterally or escalate privileges.
`klist.exe` is used to list cached Kerberos tickets and is a reconnaissance
step in pass-the-ticket attacks.

Reference: https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/klist

---

## klist Execution

```
process_name:klist.exe
```
