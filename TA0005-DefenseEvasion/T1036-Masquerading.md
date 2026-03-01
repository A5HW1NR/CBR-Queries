# T1036 - Masquerading

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1036/

Adversaries rename or disguise malicious binaries to appear as legitimate
Windows processes. The `internal_name` field in CBR reveals the original
compiled name, making it possible to detect binaries that lie about their
process name.

---

## Internal Name vs Process Name Mismatch

### wscript.exe Masquerade

```
internal_name:wscript.exe -process_name:wscript.exe
```

```
parent_name:taskeng.exe internal_name:wscript.exe -process_name:wscript.exe
```

### schtasks.exe Masquerade

```
internal_name:schtasks.exe -process_name:schtasks.exe
```

---

## Unsigned Process with Unsigned Parent (Chain Detection)

Entire chain of unsigned processes is a strong malware indicator:

```
digsig_result_parent:"Unsigned" digsig_result_process:"Unsigned" digsig_result_child:"Unsigned"
```

---

## Unsigned Parent Spawning Explorer

```
digsig_result_parent:Unsigned process_name:explorer.exe
```

---

## Unsigned Parent Spawning svchost

```
-digsig_result_parent:Signed process_name:svchost.exe
```

```
digsig_result_parent:Unsigned process_name:svchost.exe
```

---

## Unsigned Parent Spawning raserver

```
digsig_result_parent:Unsigned process_name:raserver.exe
```

---

## Browser Broker Unsigned Children

```
process_name:browser_broker.exe digsig_result_child:Unsigned
```

---

## Conhost Unsigned Parent

```
parent_name:conhost.exe digsig_result_parent:"Unsigned"
```

---

## Userinit Spawning Unsigned Process (Emotet Indicator)

```
parent_name:userinit.exe digsig_result_process:Unsigned
```
