# T1069 / T1087 - Permission Group Discovery / Account Discovery

MITRE ATT&CK References:
- T1069: https://attack.mitre.org/techniques/T1069/
- T1087: https://attack.mitre.org/techniques/T1087/

BloodHound / SharpHound is a common tool used to enumerate Active Directory
permissions, group memberships, and trust relationships. The queries below
detect its network behavior, command-line patterns, output artifacts, and
named pipe usage.

---

## BloodHound - Network Activity (High Port 445 Traffic)

```
ipport:445 AND netconn_count:[150 TO *] AND -process_name:ntoskrnl.exe AND process_name:*
```

---

## BloodHound - Command Line Arguments

```
cmdline:--ExcludeDC OR cmdline:LoggedOn OR cmdline:ObjectProps OR cmdline:GPOLocalGroup OR product_name:"SharpHound"
```

---

## BloodHound - Output File Artifacts

```
filemod:sessions.csv OR filemod:acls.csv OR filemod:group_membership.csv OR filemod:local_admins.csv OR filemod:computer_props.csv OR filemod:user_props.csv
```

---

## BloodHound - Named Pipe Access

```
filemod:\pipe\samr AND filemod:\pipe\lsarpc AND filemod:pipe\srvsvc
```

```
netconn_count:[100 TO *] AND ipport:445 AND (filemod:lsarpc OR filemod:samr OR filemod:srvsvc)
```
