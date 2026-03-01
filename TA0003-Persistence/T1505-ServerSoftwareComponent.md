# T1505 - Server Software Component

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1505/

## T1505.003 - Web Shell

Adversaries deploy web shells to maintain persistent access to web servers.
Detection focuses on web-accessible directories receiving new script files
and web server processes spawning shells.

---

## Web Shell File Drop Detection

New script files written to web root directories on servers:

```
(filemod:wwwroot\* or filemod:htdocs\*) and (filemod:.aspx or filemod:.jsp or filemod:.cfm or filemod:.asp or filemod:.php) AND host_type:"server"
```

---

## PHP Spawning Command Shell

PHP spawning cmd.exe is a classic web shell indicator:

```
process_name:php.exe childproc_name:cmd.exe
```

```
parent_name:php.exe process_name:cmd.exe
```

```
parent_name:php.exe process_name:cmd.exe digsig_result_child:"Unsigned"
```
