# T1204 - User Execution

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1204/

Detects malicious file execution initiated by a user, commonly via phishing
documents (T1204.002). Office applications spawning unexpected processes or
making network connections are strong indicators.

---

## Office Applications Spawning Processes

```
process_name:excel.exe|winword.exe|powerpnt.exe (cmdline:.dll OR cmdline:.exe)
```

```
process_name:winword.exe cmdline:http:\
```

```
parent_name:winword.exe process_name:rundll32.exe netconn_count:[1 TO *]
```

---

## Office Writing Persistence

Word/Excel writing to the Run key, or launching browsers, indicates macro-based
persistence or credential phishing:

```
process_name:winword.exe regmod:software\microsoft\windows\currentversion\run\* modload:vbe*.dll
```

```
parent_name:winword.exe regmod:software\microsoft\windows\currentversion\run\* childproc_name:winword.exe childproc_name:cmd.exe
```

---

## Browser Spawning from Mail Client

Outlook spawning browsers is a common phishing indicator:

```
parent_name:outlook.exe (process_name:iexplore.exe OR process_name:chrome.exe OR process_name:microsoftedge.exe OR process_name:firefox.exe)
```

---

## Browser Dropping Unsigned Executables

```
digsig_result_child:"Unsigned" ((parent_name:chrome.exe OR parent_name:firefox.exe OR parent_name:iexplore.exe OR parent_name:microsoftedge.exe OR parent_name:outlook.exe) is_executable_image_filewrite:"true")
```

```
digsig_result_process:"Unsigned" ((parent_name:chrome.exe OR parent_name:firefox.exe OR parent_name:iexplore.exe OR parent_name:microsoftedge.exe OR parent_name:outlook.exe) is_executable_image_filewrite:"true")
```

---

## Java Embedded MSI Files

Java launching embedded MSI-bundled classes is suspicious without a valid build context:

```
process_name:java.exe cmdline:-classpath parent_name:javaw.exe (childproc_name:java.exe or childproc_name:conhost.exe)
```

```
process_name:java.exe cmdline:-classpath parent_name:javaw.exe (childproc_name:java.exe or childproc_name:conhost.exe) filemod:appdata\local\temp\*.class
```

Reference: [CarbonBlack MSI/JAR script](https://github.com/cparmn/CarbonBlackResponse/blob/master/msijar.py)

---

## Executable Dropped to Outlook Cache

Executable dropped into an Outlook attachments cache is a strong indicator:

```
filemod:Content.Outlook\*  and is_executable_image_filewrite:True
```

```
filemod:Content.Outlook\*  and -digsig_result_filewrite:Signed
```
