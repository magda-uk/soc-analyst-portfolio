
# 👩🏽‍💻 Sysmon Log Analysis & Triage Compendium


![Sysmon](https://img.shields.io/badge/Sysmon-v14%2B_Telemetry-1E3A8A?style=flat-square&logo=windows&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-D81B60?style=flat-square)
![Focus](https://img.shields.io/badge/SOC-Blue_Team_Triage-3730A3?style=flat-square)
![Rules](https://img.shields.io/badge/Tuning-XML_%7C_KQL-2EA44F?style=flat-square)


This document consolidates **Sysmon** telemetry and log analyses, covering credential access (**ProcessAccess**), process injection (**CreateRemoteThread**), process creation (**ProcessCreate**), file creation (**FileCreate**), alternate data streams (**ADS**), and DNS/OEM baselining. Designed as an operational reference for **Blue Team and SOC Triage**.

---

## 🏗️ Lab Environment & Telemetry Sources

To build realistic triage and detection workflows, this compendium combines live local Windows telemetry with industry-standard attack datasets:

- **Local Telemetry Setup:**
  - Windows 10/11 environment monitored with **Sysmon v14+** using a customised **SwiftOnSecurity** XML configuration baseline.
  - Captures real-world OS behaviour, developer tooling, browser activity, and OEM background noise (e.g., `svchost.exe`, `WerFault.exe`, PowerShell policy tests, Lenovo Vantage, MOTW/ADS, and DNS/WPAD queries).
- **Attack Dataset Integration:**
  - Incorporates curated malicious EVTX samples (such as the **JPCERT EVTX-ATTACK-SAMPLES** dataset) to analyse critical **True Positives** like LSASS credential dumping (`mimikatz.exe` / `0x1010`).
- **Outcome:** The resulting telemetry (**Event IDs 1, 2, 3, 8, 10, 11, 13, 15, and 22**) was used to map behaviours to **MITRE ATT&CK**, distinguish benign system noise from adversarial activity, and write safe **Sysmon XML** exclusions alongside behavioural **KQL** hunting queries.

---
## 🗺️ 1. Sysmon Event Map - SOC Priority Matrix

| Priority | Event ID | Event Name | Main Detection Use Case | Portfolio Status |
| :--- | :--- | :--- | :--- | :--- |
| **High** | `1` | **ProcessCreate** | Detection of anomalous CLI, LOLBins, script execution | [✅ Documented](./id1-process-creation/) |
| **High** | `2` | **FileCreateTime** | Detection of *Timestomping* techniques (forensic evasion) | [✅ Documented](./id2-time-stomping/Evento%20id-2-timesomping.md) |
| **High** | `3` | **NetworkConnect** | C2 traffic, data exfiltration, non-standard ports | [✅ Documented](./id3-network-connections/local-subnet.md) |
| **High** | `7` | **ImageLoaded** | Suspicious DLL loads, DLL Hijacking / Side-loading | 📌 Reference / Planned |
| **High** | `8` | **CreateRemoteThread** | Code injection into remote processes (Process Injection) | [✅ Documented](./id8-create-remote-thread/README.md) |
| **High** | `10` | **ProcessAccess** | Credential dumping in memory (`lsass.exe`, token stealing) | [✅ Documented](./id10-lsass-access/evtx-mimikatz-lsass-access.md) |
| **High** | `11` | **FileCreate** | *Drop* of executables, payload *staging* in `%TEMP%` / `%APPDATA%` | [✅ Documented](./id11-file-create/event-id-11-filecreate.md) |
| **High** | `13` | **RegistryEvent** | Persistence via RunKeys, services, extension hijacking | [✅ Documented](./id13-registry-modification/multi-event-analysis.md) |
| **High** | `22` | **DNSQuery** | C2 traceability, DGA beaconing, DNS tunneling | [✅ Documented](./id22-dns-queries/README.md) |
| **Medium** | `15` | **FileStreamCreated** | Mark-of-the-Web (MOTW) control and Alternate Data Stream abuse | [✅ Documented](./id15-file-stream-created/EventID15.md) |
| **Medium** | `17 / 18` | **PipeEvent** | Inter-process communication in frameworks like Cobalt Strike / Metasploit | 📌 Reference |
| **Medium** | `19 / 20 / 21` | **WMI / Tampering / FileDelete** | WMI persistence, defense disabling, evidence deletion | 📌 Reference |
| **Low** | `23 - 25` | **Advanced Tampering & Delete** | Advanced *Threat Hunting* and integrity analysis | 📌 Reference |

---
## 🔴 2. Sysmon Event ID 10: LSASS Memory Access via Mimikatz (True Positive)

**Event Summary:** Critical **ProcessAccess** alert capturing unauthorized memory read access against `lsass.exe` by `mimikatz.exe` executed directly from a user's Desktop (`JPCERT EVTX-ATTACK-SAMPLES` dataset). Maps to **TA0006 — Credential Access / T1003.001 (OS Credential Dumping: LSASS Memory)**.

### 📋 Evidence Extract

| Field | Observed Value |
| :--- | :--- |
| **SourceImage** | `C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe` |
| **TargetImage** | `C:\Windows\system32\lsass.exe` |
| **GrantedAccess** | `0x1010` (`PROCESS_VM_READ` + `PROCESS_QUERY_LIMITED_INFORMATION`) |
| **Classification** | **True Positive — Critical** |

### 🚨 Malicious Triage Criteria
- Non-standard executable running directly from a user-writable Desktop directory.
- `GrantedAccess` mask `0x1010` explicitly grants the permissions required to read and dump credentials from LSASS memory (e.g., `sekurlsa::logonpasswords`).
- Call stack (`CallTrace`) confirms the API call originated directly from the `mimikatz.exe` binary.
- **Response Action:** Isolate host, reset compromised credentials/service accounts, and hunt for lateral movement.

> 👉 **Full Deep-Dive:** [Incident Investigation: LSASS Memory Access via Mimikatz](./id10-lsass-access/evtx-mimikatz-lsass-access.md)

---

## 🟡 3. Sysmon Event ID 8: `CreateRemoteThread` Debugging Triage (`WerFault.exe`)

**Event Summary:** High-priority **CreateRemoteThread** alert triggered when Windows Error Reporting (`WerFault.exe`) injected a remote thread into `PushNotificationsLongRunningTask.exe`. Analysis confirmed a legitimate OS debugging routine rather than malicious process injection (**T1055.001**).

### 📋 Evidence Extract

| Field | Observed Value |
| :--- | :--- |
| **SourceImage** | `C:\Windows\System32\WerFault.exe` |
| **TargetImage** | `PushNotificationsLongRunningTask.exe` |
| **StartFunction** | `RtlpQueryProcessDebugInformationRemote` |
| **Classification** | **Benign False Positive (Tuned in XML/KQL)** |

### 🟢 Benign Triage & Tuning Criteria
- Both source and target binaries are signed Microsoft components executing from canonical paths.
- `StartFunction` corresponds to a standard Windows diagnostic/debugging API.
- Tuned carefully to avoid blind spots (preventing DLL Sideloading abuse against `WerFault.exe`).

> 👉 **Full Deep-Dive & Tuning:** [Sysmon Event ID 8  `CreateRemoteThread` Analysis & Index](/3.log-analysis/sysmon/id8-create-remote-thread/createRemoteThread.md)

---

## ⚫ 4. Sysmon Event ID 15: Alternate Data Stream (ADS) Analysis

**Event Summary:** The `chrome.exe` process generated an attached alternate data stream named `:Zone.Identifier` when downloading a PDF file. This operation corresponds to the standard **Mark-of-the-Web (MOTW)** assignment imposed by modern browsers to restrict the execution of external files.

### 📋 Evidence Extract

| Field | Observed Value |
| :--- | :--- |
| **Image** | `C:\Program Files\Google\Chrome\Application\chrome.exe` |
| **TargetFilename** | `BRS Magdalena Dominguez Escudero_CV.pdf:Zone.Identifier` |
| **User Context** | `Azul_Fifty\magda` |
| **Stream Content** | `[ZoneTransfer] ZoneId=3` (Internet Zone) |

### 🟢 Benign Triage Criteria
- The stream identifier is strictly `Zone.Identifier` (native MOTW).
- No anomalous or arbitrary stream names are detected (e.g., `:evil.exe`, `:payload.bin`).
- No correlated events of immediate execution (`Event ID 1`) or memory injection (`Event ID 8` / `10`) exist.

> 👉 **Full Deep-Dive & Tuning:** [Sysmon Event ID 15  Alternate Data Streams (ADS) Investigation](./id15-file-stream-created/EventID15.md)

---

## 🌐 5. Sysmon Event ID 22: DNS Query & OEM CDN Analysis

### 5.1 WPAD Resolution Attempt (`NXDOMAIN`)
Automatic Windows proxy auto-discovery query for `wpad` returning `9003 (NXDOMAIN)`, ruling out active WPAD spoofing or unauthorized `wpad.dat` downloads on the network segment.
> 👉 **Full Deep-Dive:** [Sysmon Event ID 22  WPAD Resolution Attempt](./id22-dns-queries/sysmon-22-wpad.md)

### 5.2 OEM CDN Resolution (`LenovoSecurityAddin.exe`)
Signed Lenovo Vantage module resolving `filedownload.lenovo.com` (`QueryStatus: 0`) through a legitimate **Akamai Edge** CNAME chain (`akadns.net` → `edgekey.net` → `akamaiedge.net` → `::ffff:23.37.197.88`).
> 👉 **Full Deep-Dive:** [Sysmon Event ID 22 — OEM CDN Resolution (Lenovo)](./id22-dns-queries/sysmon-22-lenovo-oem.md) | [All 5 DNS Cases](./id22-dns-queries/README.md)

---

## 🟣 6. Sysmon Event ID 1: Windows & OEM Process Baselining

Understanding normal parent-child lineage prevents false positives and enables **Masquerading (T1036)** detection:

### 6.1 `svchost.exe` Baseline
| Field | Observed Value |
| :--- | :--- |
| **Image** | `C:\Windows\System32\svchost.exe` |
| **CommandLine** | `C:\Windows\system32\svchost.exe -k GPSvcGroup` |
| **ParentImage** | `C:\Windows\System32\services.exe` (`NT AUTHORITY\SYSTEM`) |

### 6.2 OEM Noise Profiling (Lenovo Vantage)
```text
[System Context / Services]
  └── LenovoVantageService.exe
        ├── LenovoHardwareScanAddin.exe    (Physical component diagnostics)
        ├── SmartPanelAddin.exe            (Interface and touchpad management)
        ├── SmartPerformanceAddin.exe      (Power and performance profiles)
        └── LenovoSecurityAddin.exe        (OEM certificate and patch validation)
```
> 👉 **Full Deep-Dives:** [`svchost.exe` Baseline & Masquerading](./id1-process-creation/svchost-baseline.md) | [OEM Process Hierarchy](./id1-process-creation/OEM%20Process%20Hierarchy.md) | [LOLBin Triage: `sc.exe`](./id1-process-creation/sysmon-event-1-lolbin-sc-exe.md)

---
## ⚫ 7. Sysmon Event ID 11: PowerShell Script Policy Test (`FileCreate`)

**Event Summary:** `powershell.exe` created a temporary `.ps1` file (`__PSScriptPolicyTest_*.ps1`) inside `AppData\Local\Temp`. Although script creation in `%TEMP%` mimics typical dropper and payload staging behaviour (**T1105** / **T1059.001**), this is PowerShell's native internal mechanism for checking execution policies and AppLocker / Constrained Language Mode restrictions.

### 📋 Evidence Extract

| Field | Observed Value |
| :--- | :--- |
| **Image** | `powershell.exe` |
| **TargetFilename** | `__PSScriptPolicyTest_q1hvaqtf.xlg.ps1` |
| **Location** | `AppData\Local\Temp` |
| **User Context** | `Azul_Fifty\magda` |
| **Classification** | **Benign High-Signal False Positive** |

### 🟢 Benign Triage Criteria
- Filename matches PowerShell's official internal Script Policy Test pattern (`__PSScriptPolicyTest_*.ps1`).
- File is not executed and contains no malicious payload.
- Executed under an interactive user context with no suspicious flags or correlated alerts (`Event IDs 1, 3, 8, 10`).

> 👉 **Full Deep-Dive:** [Sysmon Event ID 11  `FileCreate` Analyses (PowerShell Policy Test)](./id11-file-create/event-id-11-filecreate.md) & [VS Code](./id11-file-create/EVENT-ID-11-VS.md)
---

## 🟤 8. MITRE ATT&CK Framework Mapping

| Sysmon Event ID | Tactic (TA) | Technique ID | Technique Name | Associated Behaviour |
| :--- | :--- | :--- | :--- | :--- |
| [**ID 1 (ProcessCreate)**](./id1-process-creation/sysmon-event-1-lolbin-sc-exe.md) | **TA0002** Execution | **T1059** / **T1204** | Command & Scripting Interpreter / User Execution | Execution of LOLBins, scripts, or interactive binaries |
| [**ID 2 (FileCreateTime)**](/3.log-analysis/sysmon/id2-time-stomping/Evento%20id-2-timesomping.md) | **TA0005** Defense Evasion | **T1070.006** | Indicator Removal: Timestomp | Malicious alteration of file creation metadata |
| [**ID 3 (NetworkConnect)**](/3.log-analysis/sysmon/id3-network-connections/local-subnet.md) | **TA0011** C2 / **TA0010** Exfiltration | **T1071** / **T1041** | Application Layer Protocol / Exfiltration Over C2 | Remote connections, beaconing, and data egress |
| [**ID 8 (CreateRemoteThread)**](/3.log-analysis/sysmon/id8-create-remote-thread/README.md) | **TA0005** Defense Evasion / **TA0004** PrivEsc | **T1055** | Process Injection | Defense evasion or privilege escalation via memory thread injection |
| [**ID 10 (ProcessAccess)**](/3.log-analysis/sysmon/id10-lsass-access/evtx-mimikatz-lsass-access.md) | **TA0006** Credential Access | **T1003.001** | OS Credential Dumping: LSASS Memory | Opening process handles for credential dumping |
| [**ID 11 (FileCreate)**](/3.log-analysis/sysmon/id11-file-create/event-id-11-filecreate.md) | **TA0011**  Command and Control | **T1105** | Ingress Tool Transfer | Download and staging of secondary executables or scripts (`.ps1`, `.bat`) |
| [**ID 13 (RegistryEvent)**](./id13-registry-modification/multi-event-analysis.md) | **TA0003** Persistence / **TA0004** PrivEsc | **T1547.001** | Boot or Logon Autostart Execution: Registry Run Keys | Adversary persistence using Run/RunOnce keys |
| [**ID 15 (FileStreamCreated)**](/3.log-analysis/sysmon/id15-file-stream-created/EventID15.md) | **TA0005** Defense Evasion | **T1564.004** | Hide Artifacts: Alternate Data Streams | Payload concealment or MOTW control bypass |
| [**ID 22 (DNSQuery)**](/3.log-analysis/sysmon/id22-dns-queries/README.md) | **TA0011** Command and Control | **T1071.004** / **T1568** | DNS Protocol / Dynamic Resolution (DGA, Fast Flux) | Command and Control (C2) covert resolution channels |
---

## 💡 Analyst Summary

- **True Positive vs. False Positive Triage:** Ability to escalate critical threats (`Event ID 10` LSASS dumping via `0x1010` access masks) while accurately clearing high-signal benign activity (`WerFault.exe` debugging, PowerShell `__PSScriptPolicyTest_*.ps1`).
- **Telemetry Triangulation:** Cross-event correlation between process lineage (`ID 1`), file creation (`ID 11`), alternate data streams (`ID 15`), network/DNS activity (`ID 3`, `ID 22`), and memory operations (`ID 8`, `ID 10`).
- **Detection Engineering & Tuning:** Designing safe Sysmon XML exclusions and behavioural KQL hunting queries to suppress OEM and OS noise (Lenovo Vantage, `svchost.exe`, MOTW) without creating blind spots.
- **Behaviour-Based Validation:** Consistent verification of digital signatures, canonical paths, parent-child lineage, CNAME chains, and privilege context (*User vs. SYSTEM*) before closing an alert.

##


> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)