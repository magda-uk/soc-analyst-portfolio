# Security Investigation: Suspicious PowerShell Execution via MS Word
# (True Positive - Initial Access & Execution)

![Windows Security Logs](https://img.shields.io/badge/Windows%20Security%20Logs-0078D6?style=flat-square&logo=windows&logoColor=white)
![Sysmon](https://img.shields.io/badge/Sysmon%20Telemetry-4B275F?style=flat-square&logo=sysinternals&logoColor=white)
![VirusTotal](https://img.shields.io/badge/VirusTotal-394EFF?style=flat-square&logo=virustotal&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT&CK%C2%AE-FF6600?style=flat-square)
![Network Connections](https://img.shields.io/badge/Network%20(Event%20ID%203)-FF3333?style=flat-square)
![True Positive](https://img.shields.io/badge/Verdict-True%20Positive-E50000?style=flat-square)

---

## 📌1. Executive Summary
During routine monitoring, an alert triggered for suspicious PowerShell execution spawned by Microsoft Word on endpoint `Azul_Fifty`. The command-line arguments included execution policy bypass and hidden window flags (`-NoP -ep bypass -w hidden`). 

A structured triage confirmed this as a True Positive. The user interacted with a malicious document (`invoice_Q3_overdue.docm`), which executed a macro to download and drop a secondary payload (`update.exe`) from an external, untrusted IP address. The endpoint was immediately isolated from the network to prevent lateral movement, and the incident was escalated to Tier 2 / Incident Response.

**Verdict**: True Positive

**Impact:** High (Malware execution and C2 connection)

**Action**: Endpoint isolated, Active Directory  credentials reset, IOCs blocked, and ticket escalated to IR team.

> 📖 **Standard Operating Procedure (SOP):** The triage, Sysmon correlation, and containment steps executed in this investigation follow the methodology defined in my [Threat Hunting Playbook: PowerShell Encoded Commands & Execution Evasion](../4.hunting/powershell-encoded/hunting.md).

---

## 🔻2. Incident Summary
This investigation documents the triage of a severe alert indicating "Office Application Spawning Command Shell/PowerShell". The endpoint generated a Sysmon Event ID 1 (Process Creation) showing `WINWORD.EXE` as the parent process to `powershell.exe`.

Forensic correlation across Sysmon telemetry confirmed a malicious sequence:
1. **Execution:** `WINWORD.EXE` spawned `powershell.exe` with evasion flags (`-NoP -ep bypass -w hidden`).
2. **Network Connection:** `powershell.exe` initiated an outbound HTTP connection over port 80 to an external malicious IP (Sysmon Event ID 3).
3. **File Creation:** A suspicious executable (`update.exe`) was written to the user's `AppData\Local\Temp` directory (Sysmon Event ID 11).
4. **Payload Execution:** `powershell.exe` spawned `update.exe` (`Sysmon Event ID 1`), confirming active malware execution.

The SHA256 hash of `update.exe` was submitted to VirusTotal, returning a high detection rate (56/71) identifying it as a generic Trojan/Dropper.

Conclusion: The activity is a True Positive indicating a successful spear-phishing compromise and payload execution.

---

## 🔻3. Alert Context & Initial Hypothesis
During routine log review on the endpoint `Azul_Fifty`, a high-severity SIEM alert was generated: **Office Application Spawning PowerShell**.



  **Initial Threat Hypothesis:** A user opened a malicious spear-phishing attachment containing macros, initiating a "Living off the Land" (LotL) attack using native Windows binaries (PowerShell) to download malware.


---

## 🔻4. Triage & Evidence Analysis

Following a standard 3-step triage methodology:

### 1. The Caller (Who is executing?)
*   ➡️**User:** `CORP\magda`
*   ➡️**Assessment:** Standard domain user. Execution occurred within the user's session context, consistent with a user-initiated phishing payload.

### 2. The Process (What is executing?)
*  ➡️ **Parent Process:** `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`
*  ➡️**Child Process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
*  ➡️**Command Line (Defanged for AV safety ):** 

    **Binary:**      `powershell.exe`

    **Flags:**       `-NoP | -ep bypass | -w hidden`

    **Action 1:**    `(New-Object Net[.]WebClient) → DownloadFile()`

    **Source URL:**  `hxxp://203.0.113[.]45/payload.exe`

    **Destination:** `C:\Users\magda\AppData\Local\Temp\update.exe`

    **Action 2:**   ` Start-Process (executes dropped binary) `


*  ➡️ **Assessment:** Highly Malicious. Word should not spawn PowerShell to bypass execution policies, hide the console window, download an executable over HTTP, and launch it from a temporary directory.

### 3. The Target (What happened next?)
*   ➡️**Target Activity:** Outbound HTTP connection (`Event ID 3`), executable written to disk (`Event ID 11`)  and child process execution .
*   ➡️**Assessment:** Malicious. The script successfully downloaded and saved an executable masquerading as a "legitimate update".



## 🔻 Evidence Collection & Cross-Correlation

### 🔻 Sysmon Event ID 1 : Process Creation (Initial Execution)

- **ParentImage:** 

    `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`
- **Image:** 

    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

- **CommandLine:** 

  `powershell.exe` invoked with execution policy bypass (`-ep bypass`), hidden window (`-w hidden`), and a `WebClient` download cradle targeting `hxxp://203.0.113[.]45/payload.exe` *(see defanged breakdown in Section 2)*.

### 🔻 Sysmon Event ID 3 : Network Connection
- **Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- **DestinationIp:** 

    `203.0.113[.]45` *(RFC 5737 Simulated External C2)*
- **DestinationPort:** 
    
    `80` (HTTP)

### 🔻 Sysmon Event ID 11 : File Creation & Hash Validation
- **Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- **TargetFilename:** `C:\Users\magda\AppData\Local\Temp\update.exe`
- **SHA256:** `4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed414474e4033ac29ccb8653d9b` *(Simulated Lab Hash)*
- **Threat Intelligence:** VirusTotal returned **56/71 detections** (Trojan/Dropper).

### 🔻Sysmon Event ID 1 : Process Creation (Payload Execution)
- **ParentImage:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- **Image:** `C:\Users\magda\AppData\Local\Temp\update.exe`

---

## 🔻5. MITRE ATT&CK Mapping

| Behaviour | MITRE Technique | Reason |
| :--- | :--- | :--- |
| Malicious Word Document | **T1566.001**  Spearphishing Attachment | Initial delivery via macro-enabled document (`invoice_Q3_overdue.docm`). |
| Word Spawning PowerShell | **T1059.001**  PowerShell | Execution of obfuscated/evasive commands via LotL binaries. |
| Payload Downloaded via HTTP | **T1105**  Ingress Tool Transfer | Retrieval of secondary payload (`payload.exe`) from external infrastructure. |
| File Saved as `update.exe` | **T1036.005** Masquerading | Naming the dropped binary to blend in as a legitimate software update. |
---
## 🔻6. Flow Diagram 
```
┌─────────────────────────────┐
│ Alert: Word spawning        │
│ PowerShell                  │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│ Sysmon Event ID 1           │
│ WINWORD.EXE → powershell.exe│
│ Flags: -ep bypass -w hidden │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│ Sysmon Event ID 3           │
│ Outbound HTTP (Port 80)     │
│ → 203.0.113[.]45            │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│ Sysmon Event ID 11 & ID 1   │
│ Drops & executes update.exe │
│ in AppData\Local\Temp       │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│ VirusTotal Validation       │
│ → 56/71 Detections (RED)    │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│ Verdict: TRUE POSITIVE      │
│ ACTION: ISOLATE HOST        │
└─────────────────────────────┘
```


## 🔻7. Indicators of Compromise (IOCs)

| Type | Indicator (Defanged) | Context |
| :--- | :--- | :--- |
| **File Name** | `invoice_Q3_overdue.docm` | Initial phishing attachment |
| **File Name** | `update.exe` | Dropped malicious payload |
| **File Path** | `C:\Users\magda\AppData\Local\Temp\update.exe` | Payload execution path |
| **SHA256** | `4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed414474e4033ac29ccb8653d9b` | Simulated payload hash (56/71 VT) |
| **IP Address** | `203.0.113[.]45` | External payload hosting / C2 server |
| **URL** | `hxxp://203.0.113[.]45/payload.exe` | Payload download URL |

## 🔻8. Resolution & Recommendations

* **Verdict:** True Positive

### 🔻Actions Taken
* **Containment:** Endpoint `Azul_Fifty` was immediately isolated via EDR network containment to prevent lateral movement and C2 communication.
* **Identity:** Active Directory password for `CORP\magda` was reset and active MFA/session tokens were revoked.
* **Blocking:** The malicious IP (`203.0.113[.]45`), URL, and SHA256 hash were added to enterprise Firewall and EDR/AV blocklists.

### 🔻 Escalation
* Ticket escalated to **Tier 2 / Incident Response** for memory forensics, persistence checks (e.g., Registry Run keys, Scheduled Tasks), and scoping to confirm whether any data exfiltration or lateral movement occurred prior to isolation.

## 🔻9. Author

**Magda Dominguez**  
SOC Analyst (L1-ready) | Bristol, UK  
Focused on Blue Team operations, detection engineering, and log analysis.  **Initial Threat 