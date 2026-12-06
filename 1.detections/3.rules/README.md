# 🛡️ Detection Rules as Code

![Microsoft Sentinel](https://img.shields.io/badge/Microsoft_Sentinel-KQL_%2F_YAML-1E3A8A?style=flat-square&logo=microsoftazure&logoColor=white)
![Elastic Security](https://img.shields.io/badge/Elastic_Security-EQL-1E3A8A?style=flat-square&logo=elastic&logoColor=white)
![Sigma](https://img.shields.io/badge/Sigma-YAML-1E3A8A?style=flat-square)
![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-D81B60?style=flat-square)

This folder contains deployable detection queries and rule definitions mapped from the conceptual logic in `2.detection-logic` and live lab investigations. Rules are written in native SIEM query languages and vendor-agnostic formats to demonstrate practical **Detection as Code**.

---

## 📋 Available Rules

### 🟦 Microsoft Sentinel (KQL & Analytics Rule YAML)

| Rule | Format | Telemetry | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| [**LSASS Credential Dumping**](sentinel/lsass-credential-dumping.kql) | KQL | MDE (`DeviceProcessEvents`) | `T1003.001` |
| [**Suspicious LSASS Memory Access**](sentinel/suspicious-lsass-access.yaml) | YAML (Analytics Rule) | Sysmon Event ID 10 | `T1003.001` |
| [**CreateRemoteThread Process Injection**](sentinel/create-remote-thread-injection.kql) | KQL | Sysmon Event ID 8 | `T1055.001` |
| [**Suspicious Registry Modification (Run Keys)**](sentinel/suspicious-registrymodification.kql) | KQL | Sysmon Event ID 13 | `T1547.001` |
| [**Suspicious Alternate Data Streams (ADS)**](/3.log-analysis/sysmon/id15-file-stream-created/EventID15.md) | KQL | Sysmon Event ID 15 | `T1564.004` |

### 🟩 Elastic Security (EQL)

| Rule | Format | Telemetry | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| [**LSASS Credential Dumping**](elastic/lsass-credential-dumping.eql) | EQL | Process Creation (Windows) | `T1003.001` |

### 🟨 Sigma (Vendor-Agnostic YAML)

| Rule | Format | Telemetry | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| [**Suspicious LSASS Memory Access**](sigma/suspicious-lsass-access.yaml) | Sigma YAML | Sysmon Event ID 10 | `T1003.001` |
| [**Suspicious PowerShell Execution**](sigma/suspicious-powershell-execution.yml) | Sigma YAML | Process Creation / ScriptBlock | `T1059.001` |
| [**Registry Modification: Run Key Persistence**](sigma/registry-modification-persistence-tracking.yml) | Sigma YAML | [Sysmon Event ID 13](/3.log-analysis/sysmon/id13-registry-modification/multi-event-analysis.md) | `T1547.001` |

---

## 🚧 Roadmap (Work in Progress)

Additional rules currently being translated from detection logic and homelab telemetry:

- ⏳ **Suspicious File Creation** — KQL & EQL implementations
- ⏳ **Authentication Anomalies & Privileged Logon Correlation** — Sentinel KQL (`4672 + Event 1`)
- ⏳ **Registry Modifications** — Additional Sigma rules (Service Hijacking, Shell Extensions)
- ⏳ **Timestomping Evasion** — EQL queries (`T1070.006`)



##


> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)