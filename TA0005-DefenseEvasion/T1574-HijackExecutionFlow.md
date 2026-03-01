# T1574 - Hijack Execution Flow

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1574/

Adversaries hijack the way the OS loads code — through DLL search order
manipulation, driver vulnerabilities, or planting unsigned binaries in
system directories.

---

## T1574.001 - DLL Search Order Hijacking

### WBEM DLL Hijack

Malware drops a DLL into the WBEM directory to hijack WMI provider loading:

```
filemod:"wbem\loadperf.dll" OR filemod:"wbem\bcrypt.dll"
```

---

## Unsigned Executables in Sensitive Locations

### Generic Unsigned Binary Detection

```
is_executable_image:"true"  digsig_result:"Unsigned"
```

### Unsigned in Windows Temp

```
is_executable_image:"true"  digsig_result:"Unsigned" observed_filename:c:\windows\temp\
```

### Unsigned in AppData Local Temp

```
is_executable_image:"true"  digsig_result:"Unsigned" observed_filename:\appdata\local\temp\
```

### Unsigned in System32 / SysWOW64

```
is_executable_image:"true"  digsig_result:"Unsigned" observed_filename:c:\windows\syswow64
```

```
(observed_filename:"c:\windows\system32\" OR observed_filename:"c:\windows\syswow64\") is_executable_image:"true" digsig_result:"Unsigned"
```

### Unsigned Files Written to System32

```
filemod:windows\system32\* digsig_result:unsigned digsig_result_filewrite:"Unsigned"
```

### Unsigned Service Registry Entries

```
regmod:services\national* digsig_result:unsigned
```

```
regmod:services\svchostc* digsig_result:unsigned
```

### Unsigned Process Launched by Services.exe from System32

```
path:windows\system32\* digsig_result:unsigned parent_name:services.exe childproc_count:1
```

---

## Driver Research

Query for drivers with bad/invalid/untrusted signatures in the drivers directory:

```
observed_filename:c:\windows\system32\drivers\
```

```
observed_filename:c:\windows\system32\drivers\   digsig_result:"Explicit Distrust"
```

```
(observed_filename:"c:\windows\system32\" OR observed_filename:"c:\windows\syswow64\") .sys
```

```
(observed_filename:"c:\windows\syswow64\drivers") .sys
```

### Old / Pre-2015 Signed Drivers (Potential Vulnerable Driver)

```
(observed_filename:"c:\windows\system32\drivers\") .sys digsig_sign_time:[* TO 2015-10-01T23:59:59]
```

### Kernel Loading Unsigned Modules

```
process_name:ntoskrnl.exe (digsig_result_modload:"Unsigned" OR digsig_result_modload:"Explicit\ Distrust")
```

### Spooler Loading Unsigned Modules

```
process_name:spoolsv.exe -digsig_result_modload:Signed
```

### Suspicious Driver Metadata (RW-Everything / ChongKim Chan)

```
company_name:"RW-Everything"
internal_name:RwDrv.sys
digsig_subject:"ChongKim Chan"
digsig_sign_time:[* TO 2015-10-01T23:59:59]
```

---

## CBR Driver Research URL

Direct CBR binary search URL for drivers with bad signatures:

```
/#/binaries/cb.urlver=1&q=observed_filename%3Ac%3A%5Cwindows%5Csystem32%5Cdrivers%5C&cb.q.digsig_result=(digsig_result%3A"Bad%20Signature"%20or%20digsig_result%3A"Invalid%20Signature"%20or%20digsig_result%3A"Invalid%20Chain"%20or%20digsig_result%3A"Untrusted%20Root"%20or%20digsig_result%3A"Explicit%20Distrust")&rows=10&start=0&sort=server_added_timestamp%20desc
```
