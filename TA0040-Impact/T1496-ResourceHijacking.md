# T1496 - Resource Hijacking

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1496/

Adversaries hijack system resources for cryptomining. Indicators include
XMR-Stak artifacts, suspicious coin miner binaries, and malware using
compromised systems in non-standard paths.

Reference: https://github.com/fireice-uk/xmr-stak

---

## XMR-Stak Artifacts

```
filemod:xmrstak_opencl_backend.dll
```

```
filemod:xmrstak_cuda_backend.dll
```

---

## Suspicious Miner Locations

```
observed_filename:c:\windows\debug\
```

```
observed_filename:c:\windows\inf\
```

```
observed_filename:c:\windows\web\
```

---

## Coin Miner - Kingsoft Signed Binary (Known Miner Distribution)

```
digsig_result:"Unsigned" company_name:"Zhuhai Kingsoft Office Software Co.,Ltd"
```

---

## LSASS Spawning Registry / Scheduled Task (Miner Persistence)

Malware injected into LSASS using it to set persistence:

```
parent_name:lsass.exe process_name:cmd.exe childproc_name:reg.exe
```

```
parent_name:lsass.exe process_name:cmd.exe childproc_name:schtasks.exe
```

---

## Miner Account Cleanup

```
process_name:net1.exe cmdline:"net1 user IISUSER_ACCOUNTXX /del"
```

---

## SQLi Dumper / Spam Tools

Tools used for reconnaissance, exploitation, and spam distribution:

```
filemod:"url exploitables.xml"
```

```
filemod:"url list.txt"
```

```
process_name:"sqli dumper.exe"
```

```
process_name:"advanced mass sender.exe"
```

```
process_name:"turbomailer.exe"
```

```
modload:"appvirtdll64_advanced mass sender.dll"
```

```
process_name:storm.exe
```
