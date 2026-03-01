# T1482 - Domain Trust Discovery

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1482/

Adversaries enumerate domain trusts and Active Directory structure to plan
lateral movement and privilege escalation. Common tools include built-in
Windows utilities and third-party AD tools.

Reference: https://github.com/clr2of8/DPAT

---

## Built-in Domain Enumeration Tools

```
process_name:ntdsutil.exe
```

```
process_name:dcdiag.exe
```

```
process_name:repadmin.exe
```

```
process_name:netdom.exe
```

---

## Third-Party AD Tools (joeware.net)

Tools from joeware.net (adfind, admod, etc.) are commonly used by attackers
for AD enumeration:

```
company_name:"http://www.joeware.net"
```

---

## Rogue Domain Controller Detection

svchost handling Group Policy (gpsvc) making unexpected domain connections or
running on non-DC hosts may indicate a rogue DC:

```
process_name:svchost.exe AND cmdline:"-k netsvcs -p -s gpsvc" AND domain:* AND -(ipaddr:172.20.1.200 OR ipaddr:10.100.12.4 OR ipaddr:172.20.0.117 OR ipaddr:10.100.86.75 OR ipaddr:10.254.1.120 OR ipaddr:10.254.1.69 OR ipaddr:10.254.1.121)
```

```
process_name:svchost.exe AND cmdline:"-k netsvcs -p -s gpsvc" AND domain:* AND -host_type:"domain_controller"
```

---

## Remote Registry Access

```
process_name:svchost.exe cmdline:RemoteRegistry
```
