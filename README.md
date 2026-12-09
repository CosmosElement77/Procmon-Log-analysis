# Procmon-Log-analysis
A repository showcasing various IOCs(indicators of compromise) upon analyzing a Procmon log file.


# Windows Ransomware & Credential Theft — Procmon DFIR Investigation

![Platform](https://img.shields.io/badge/Platform-Windows%2010%20x64-blue)
![Tooling](https://img.shields.io/badge/Tooling-Sysinternals%20Procmon-informational)
![Focus](https://img.shields.io/badge/Focus-DFIR%20%7C%20Incident%20Response-critical)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-orange)

**Analyst:** Jaivardhan Khanna  
**Artifact Analyzed:** `Logs.PML` (`1,432,511` captured system events)  
**Target Environment:** Windows 10 x64 Workstation  

---

## Executive Summary

Forensic analysis of a Windows Process Monitor capture (`Logs.PML`, 1,432,511 events) confirmed a multi-stage ransomware and credential-theft intrusion on a Windows 10 x64 workstation. Threat actors gained remote administrative execution over Windows SMB/WMI (`\\127.0.0.1\ADMIN$`), staged secondary payloads from an external AWS EC2 server (`54.237.236.103:443`), exported local Windows credential databases (`SAM` and `SYSTEM` registry hives), archived target files for exfiltration (`de.zip`), and encrypted `C:\CriticalData` using custom ransomware (`passed.exe`).

### Key Impact Findings
* **Data Loss & Operational Disruption:** Critical configuration files inside `C:\CriticalData` (`ImportantConfig02.json`, `ImportantConfig03.json`, and `ImportantConfig04.json`) were encrypted in 1 MB chunks with the `.XqQ8w98UAO` extension and the original files deleted, followed by the display of a ransom note (`readme.txt`).
* **Credential Compromise & Lateral Movement Risk:** Local administrator password hashes were dumped via `reg.exe` (`HKLM\SAM` and `HKLM\SYSTEM`), exposing the host and any endpoints sharing local credentials.
* **Data Exfiltration Exposure:** Sensitive files were compressed into `de.zip` via `tar.exe` prior to encryption, indicating staged data theft alongside ransomware impact.
* **Privilege-Context Anomaly (`br0298.exe`):** An attempted browser credential stealer (`br0298.exe browsers`) executed, but file-system telemetry confirmed its activity remained confined to `System32` and `Temp` without reaching `C:\Users\admin`—demonstrating an unsuccessful user-profile collection attempt caused by `%LOCALAPPDATA%` resolving to the `SYSTEM` profile.

---

## Attack Kill Chain & MITRE ATT&CK Mapping

| Stage | Activity Observed | MITRE ATT&CK | Key Procmon Evidence |
| :--- | :--- | :--- | :--- |
| **1. Remote Execution** | Automated command execution over SMB/WMI administrative share | `T1021.002` (SMB/Windows Admin Shares) | `cmd.exe` (`/Q /c`) redirecting stdout (`1>`) to `\\127.0.0.1\ADMIN$\__1698988*` (`CreateFile` -> `SUCCESS`) |
| **2. Masquerading** | Stage-1 executable disguised with forged PE metadata | `T1036` (Masquerading) | `C:\SJi8hednh12.exe` (`PIDs 9208, 7292`) launched from `C:\` using spoofed `"Apache"` file description metadata |
| **3. C2 Payload Staging** | Abuse of native Windows utility to fetch external script | `T1105` (Ingress Tool Transfer) | `certutil.exe` (`PID 3660`) downloading `http://54.237.236.103:443/down.ps1` into `C:\Windows\Temp\` |
| **4. Credential Access** | Registry hive dumping & failed browser credential harvesting | `T1003.002` (Security Account Manager)<br>`T1555.003` (Credentials from Web Browsers) | `reg.exe` (`PIDs 2956, 1300`) exporting `HKLM\SAM` & `HKLM\SYSTEM`; `br0298.exe browsers` (`PIDs 8312, 7200`) confined to `System32`/`Temp` |
| **5. Unsanctioned RMM** | Execution of unauthorized remote access software | `T1219` (Remote Access Software) | `C:\Users\admin\Downloads\AnyDesk.exe` (`PIDs 6408, 2544, 2180`) launched from user `Downloads` |
| **6. Staging & Impact** | Archive creation, chunked encryption & original file deletion | `T1560.001` (Archive via Utility)<br>`T1486` (Data Encrypted for Impact) | `tar.exe` (`PID 6432`) creating `de.zip`; `C:\passed.exe CriticalData` (`PID 7844`) writing `*.XqQ8w98UAO` & deleting originals (`SetDispositionInformationFile`) |

---

## Analytical Methodology

To triage `1,432,511` raw system events down to verified attacker activity in Sysinternals Process Monitor:
1. **Process Hierarchy Reconstruction (`Ctrl + T`):** Inspected the Process Tree to trace parent-child execution chains and identify anomalous executables spawning from remote shells or `C:\Windows\Temp\`.
2. **Targeted Event Filtering (`Ctrl + L`):** Isolated `Process Create` command lines, outbound `TCP` connections, `CreateFile` / `WriteFile` / `SetDispositionInformationFile` disk operations, and `reg.exe` registry exports.
3. **Behavioral Validation:** Cross-referenced file paths, PIDs, and PE metadata to distinguish confirmed malicious modifications from standard Windows OS background noise and unsuccessful execution attempts.

---

## Indicators of Compromise (IOCs)

| IOC Type | Indicator / Artifact | Associated Process (PID) | Context / Significance |
| :--- | :--- | :--- | :--- |
| **Network (IP / URL / Domain)** | `54.237.236.103:443`<br>(`http://54.237.236.103:443/down.ps1`)<br>[`ec2-54-237-236-103.compute-1.amazonaws.com:https`] | `certutil.exe` (`3660`) | External attacker server contacted via `certutil.exe` to download and store a malicious PowerShell script (`down.ps1`) in `C:\Windows\Temp\` |
| **File Path (Executable)** | `C:\SJi8hednh12.exe` | `SJi8hednh12.exe` (`9208`, `7292`) | Randomly named executable launched from `C:\` via the remote shell; uses spoofed `"Apache"` file description metadata to masquerade as legitimate software |
| **File Path (Executable)** | `C:\Windows\Temp\br0298.exe` | `br0298.exe` (`8312`, `7200`, `8004`) | Attempted browser credential stealer (`br0298.exe browsers`); activity remained confined to `System32` and `Temp` |
| **File Path (Executable)** | `C:\passed.exe` | `passed.exe` (`7844`) | Ransomware executable launched with `CriticalData` argument; performs chunked encryption (`*.XqQ8w98UAO`) and deletes originals |
| **Directory** | `C:\CriticalData` | `passed.exe` (`7844`) | Directory enumerated by the attacker via SMB shell and targeted by `passed.exe CriticalData` for encryption/staging |
| **File** | `C:\e993ji9js.dmp` & `C:\ok0o0retrvf.dmp` | `reg.exe` (`2956`, `1300`) | Exported `HKLM\SAM` and `HKLM\SYSTEM` registry hives |
| **File Artifact** | `*.XqQ8w98UAO` & `de.zip` | `tar.exe` (`6432`) | Ransomware encrypted file extension and staged archive for exfiltration |
| **File** | `readme.txt` | `notepad.exe` (`8868`) | Ransom note displayed following file encryption |
| **Host Artifact** | `\\127.0.0.1\ADMIN$\__1698988*` | `cmd.exe` (`3668`, `2128`, `3808`, `2524`, `6048`) | Temporary output files written to the hidden `ADMIN$` share, indicating automated remote command execution over SMB/WMI |
| **Tool (Executable)** | `C:\Users\admin\Downloads\AnyDesk.exe` | `AnyDesk.exe` (`6408`, `2544`, `2180`) | Unsanctioned remote access utility launched from user `Downloads` |

---

## Containment & Remediation Recommendations

* **Immediate Network Isolation:** Isolate the compromised Windows 10 workstation from internal subnets and external internet access to prevent lateral movement or exfiltration of `de.zip`.
* **Perimeter C2 Blocking:** Block `54.237.236.103` (`ec2-54-237-236-103.compute-1.amazonaws.com`) across perimeter firewalls, web proxies, and EDR policies.
* **Credential Rotation:** Reset all local administrator passwords on the host and any systems sharing local credentials (due to `HKLM\SAM` and `HKLM\SYSTEM` hive exports), and rotate credentials for the `admin` user account.
* **Hardening & Prevention:** Restrict inbound workstation-to-workstation SMB (`ADMIN$`) administrative access, deploy Microsoft LAPS for unique local admin passwords, block `certutil.exe` network downloads via Attack Surface Reduction (ASR) rules, and enforce application-control policies blocking unsanctioned RMM tools (`AnyDesk.exe`).

---

## Repository Contents

* [`report/`](./report/) — Full Incident Response Report (`.pdf` / `.docx`)
* [`iocs/`](./iocs/) — Machine-readable IOC list (`iocs.csv`) for SIEM/EDR ingestion
* [`evidence/`](./evidence/) — Annotated Process Monitor screenshots validating SMB share staging, C2 staging, and ransomware file I/O
```[cite: 5]

*(Note: Before pushing, make sure you create the matching `report/`, `iocs/`, and `evidence/` folders in your repo—or adjust the links at the bottom of `README.md` to match the exact folder names you upload.)*

