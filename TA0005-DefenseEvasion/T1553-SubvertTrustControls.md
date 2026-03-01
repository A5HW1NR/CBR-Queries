# T1553 - Subvert Trust Controls

MITRE ATT&CK Reference: https://attack.mitre.org/techniques/T1553/

## T1553.002 - Code Signing

Adversaries sign malware with stolen, purchased, or fraudulent code-signing
certificates to appear legitimate and bypass security controls.

Research paper on signed malware in relation to WoSign and others:
https://acmccs.github.io/papers/p1435-kimA.pdf

---

## WoSign Certificate Authority (Abused for Signing Malware)

```
digsig_issuer:"WoSign Class 3 Code Signing CA"
```

```
digsig_issuer:"WoSign Class 3 Code Signing CA" company_name:"Microsoft Corporation"
```

---

## Other Suspicious / Abused Certificate Issuers

```
digsig_issuer:"VeriSign Class 3 Code Signing 2010 CA"
```

```
digsig_subject:"CHENGDU YIWO Tech Development Co., Ltd."
```

```
digsig_issuer:"Thawte Code Signing CA - G2"
```

```
digsig_issuer:"thawte SHA256 Code Signing CA"
```

```
digsig_issuer:"WoTrus Code Signing CA"
```

```
digsig_issuer:"DigiCert EV Code Signing CA"
```

```
digsig_issuer:WEXTSLGLZVJPTNNHZG
```

```
digsig_issuer:BNNMZZPTPXHZOIVJJV
```

```
digsig_issuer:PDMPEGXSJGYPPMYBYO
```

```
digsig_issuer:XFAJAAJUQJATWBWBZP
```

---

## Emotet / Qakbot Suspicious Publishers

Malware families frequently use fraudulent publisher names:

```
digsig_publisher:"RMBMS Limited"
```

```
digsig_publisher:"PROVERA LIMITED"
```

```
digsig_publisher:"Skotari Limited"
```

```
digsig_subject:"Skotari Limited"
```

```
digsig_issuer:"Sectigo RSA Code Signing CA"
```

```
digsig_issuer:"COMODO RSA Code Signing CA"
```

```
digsig_publisher:"IMRAN IT SERVICES LTD"
```

```
digsig_publisher:"Evaila IT Ltd"
```

---

## Suspicious / Typosquatted Company Names

Broad hunt for malware using fake or misspelled company metadata:

```
(company_name:"Fatal Enterprice" OR company_name:"FastSpring Past" OR company_name:"Qualifacts Systems Plane" OR company_name:"WehwGWE.hWRGW" OR company_name:"Microsoft Co" OR company_name:"WMI" OR company_name:"SimVentions Hole" OR company_name:"Microsoft Corporatio" OR company_name:"Win Interactive LLC* Right" OR company_name:"PERCo-SC-610T/L" OR company_name:"Hekuriporuc Ltd." OR company_name:"Hikaham Ltd." OR company_name:"С Corporation" OR company_name:"Roni Enterprice" OR company_name:"Conoha.jp" OR company_name:"P.A.C. Nichols" OR company_name:"Server Service Core DLL" OR company_name:"NTLM Shared Functionality" OR company_name:"ImTOO Software Studio" OR company_name:"TeamViewer GmbH" OR company_name:"BST" OR company_name:"America Online, Inc.")
```

---

## OrangeWorm APT

```
company_name:"Indiana Software Foundation"
```

---

## Malware with Blank / Placeholder Company Name

```
company_name:"TODO: <公司名>"
```
