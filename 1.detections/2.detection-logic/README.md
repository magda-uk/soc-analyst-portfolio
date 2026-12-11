# Detection Logic

Welcome to the **Detection Logic** directory. This folder contains the theoretical and conceptual documentation used to detect specific threats, attacker behaviours, and malware staging techniques.

Instead of relying on platform-specific query languages, these documents break down the core logic, required telemetry (e.g., Sysmon, MDE), MITRE ATT&CK mappings, known false positives, and triage steps.

## Available Content

- [**Suspicious Executable File Creation**](./suspicious-file-creation.md) 
- [**Encoded PowerShell Execution**](./powershell-encoded.md)
- [**Suspicious Registry Modifications**](./registry-modification.md)
- [**LSASS Credential Dumping**](./LSASS-credential-dumping.md)
- [**LSASS Memory Access (Pre-Dumping Stage)**](./LSASS-access.md)

## 🚧 Coming Soon

I am currently researching, testing, and documenting the detection logic for the following threats:

- ⏳ **Authentication Anomalies** (Brute force & anomalous logons)
- ⏳ **Process Injection** (CreateRemoteThread / T1055)
- ⏳ **DNS & WPAD** (Adversary-in-the-Middle techniques)
- ⏳ **Time Stomping** (File attribute manipulation evasion)

---
*Authored by **Magda Dominguez** : Security Operations • Detection Engineering • Blue Team*