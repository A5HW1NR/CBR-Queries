# T1552 - Unsecured Credentials

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1552/

Adversaries search for credentials stored insecurely, including credentials
passed on the command line.

---

## T1552 - Credentials in Command Line Arguments

Detects credentials passed directly via command-line flags:

```
(cmdline:/user: OR cmdline:/pwd: OR cmdline:/username: OR cmdline:/password:)
```
