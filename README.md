# 🔍 Threat Hunter — Linux Enterprise Community Edition (v3.1.0)

[![Version](https://img.shields.io/badge/version-3.1.0-blue.svg)](#)
[![Author](https://img.shields.io/badge/author-Milton%20Armando-blueviolet.svg)](#)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Ubuntu%20%7C%20Kali%20%7C%20Debian%20%7C%20RHEL-orange.svg)](https://kali.org)
[![Security](https://img.shields.io/badge/safety-Read--Only%20Default-green.svg)](#-operational-safety--read-only-default)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20Mapped-red.svg)](#-mitre-attck-technique-coverage)
[![License](https://img.shields.io/badge/license-MIT-brightgreen.svg)](LICENSE)

**Author & Lead Architect:** **Milton Armando**

**Threat Hunter Community Edition** is a zero-dependency, single-file **Threat Hunting, Incident Response, and System Integrity Auditing Framework** written in Bash. Designed specifically for Linux enterprise servers, Kali Linux, and incident response personnel, it provides comprehensive coverage across the **MITRE ATT&CK** matrix, identifying active malware, persistence mechanisms, C2 traffic, privilege escalation vectors, and behavioral anomalies.

---

## 🌟 What's New in v3.1.0

The **v3.1.0 Enterprise Update** addresses critical operational requirements for real-world production Linux environments:

- 🛡️ **Read-Only Safety Default**: Operations run strictly in read-only mode (`READ_ONLY=true`) by default to prevent accidental downtime. System modifications require explicit `--remediate` flags.
- ⚡ **Scoped Scans & Resource Protection**: Replaced unconstrained `find /` scans with targeted system paths (`/etc`, `/usr`, `/opt`, `/home`, `/var`, `/tmp`), automatically bypassing virtual/pseudo filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/snap`, `/sys/fs/cgroup`).
- ⏱️ **YARA Protection & Timeouts**: Enforced 10-second execution timeouts (`timeout 10s yara`) and file size caps (`-size -100M`) on YARA scans.
- 🎯 **False Positive Filtering**: Native suppression of alerts for legitimate web application frameworks (Flask, Django, FastAPI, Gunicorn on `0.0.0.0`), infrastructure management ports (`8443` for Proxmox, VMware, K8s, Tomcat), and private RFC 1918 / local loopback DNS resolvers.
- 📁 **Forensic Quarantine Engine**: Safe metadata-preserving copies (`cp -a`), execution stripping (`chmod 000`), and structured JSON manifest tracking (`quarantine_manifest.json`).
- 🌐 **Modern Socket Statistics**: Migrated socket and connection auditing from deprecated `netstat` to modern `ss`.
- 📊 **Safe HTML Report Renderer**: Uses an inline Python 3 renderer immune to special characters (`&`, `<`, `>`, `/`, `\`) and line break corruption.

---

## 🛠️ Framework Architecture & Modules

```text
Threat Hunter Community - Linux/
├── threat-hunter.sh        # Single-File CLI Executable & Interactive TUI Console
└── README.md               # Framework Documentation
```

### Modular Inspection Suites:

#### 1. 🦠 Malware & Rootkit Detection (`hunt_malware`)
*   **YARA Signature Scanning**: Scans executable binaries and scripts against local YARA rules with strict execution timeouts.
*   **Rootkit Inspection**: Integrates with `chkrootkit` and `rkhunter` for LKM and userland rootkit detection.
*   **Process Behavioral Audit**: Identifies high-CPU cryptocurrency miners (`>80% CPU`) and processes executing out of temporary directories (`/tmp`, `/dev/shm`, `/var/tmp`).
*   **Targeted Binary Hashes**: Computes SHA256 hashes of executable binaries (ELF, `.sh`, `.py`, `.pl`, `.php`) and cross-references them against cached IOC hash feeds.

#### 2. 🔑 Persistence Mechanisms (`hunt_persistence`)
*   **Cron Job Inspection**: Scans `/etc/crontab`, `/etc/cron.*`, and user crontabs for suspicious reverse shells (`nc -e`, `curl | bash`, base64 payloads).
*   **Systemd Unit Audit**: Detects rogue systemd services matching suspicious malware naming conventions.
*   **Autostart File Audit**: Audits system and user startup scripts (`/etc/profile`, `/etc/rc.local`, `.bashrc`, `.profile`, `.config/autostart`).
*   **SSH Authorized Keys**: Inspects `authorized_keys` for unauthorized key volume (>3 keys) and excessive file permissions.
*   **Kernel Modules**: Checks `/proc/modules` against known rootkit driver signatures (`diamorphine`, `suterusu`, `khook`).

#### 3. 🌐 Network & C2 Traffic Analysis (`hunt_network`)
*   **Active Socket Analysis**: Audits `ESTABLISHED` connections using `ss` against malicious IP threat intelligence feeds.
*   **C2 Port Auditing**: Monitors potential command-and-control ports (4444, 1337, 31337, 6667, 8080, 9000).
*   **0.0.0.0 Service Binding**: Flags suspicious interpreters listening globally while filtering out legitimate web frameworks and admin portals.
*   **SYN Flood Scan Detection**: Uses `tcpdump` to capture inbound port scanning attempts.
*   **DNS Configuration Audit**: Inspects `/etc/resolv.conf` for unauthorized external DNS resolvers while whitelisting RFC 1918 private IPs (`10.x`, `172.16-31.x`, `192.168.x`).

#### 4. 📊 Behavioral Anomaly Detection (`hunt_anomalies`)
*   **Resource Utilization**: Triggers alerts when load average exceeds CPU core limits or memory utilization exceeds 92%.
*   **Authentication Log Parsing**: Audits `/var/log/auth.log` and `/var/log/secure` for brute-force password failure bursts.
*   **Binary Integrity Baseline**: Compares SHA256 hashes of critical system utilities (`/bin/ls`, `/bin/ps`, `/bin/ss`, `/usr/bin/ssh`, `/usr/bin/sudo`) against baseline records.

#### 5. ↔️ Lateral Movement & Remote Execution (`hunt_lateral_movement`)
*   **SSH Connection Auditing**: Tracks recent SSH logins from suspicious remote IPs.
*   **Remote Tool Detection**: Identifies execution of lateral movement tools (`psexec`, `winexe`, `smbexec`, `dcomexec`).

#### 6. ⬆️ Privilege Escalation Vectors (`hunt_privilege_escalation`)
*   **SUID/SGID Audit**: Scans system binaries for unknown SUID/SGID executable flags (`T1548.001`).
*   **File Capabilities**: Audits dangerous Linux file capabilities via `getcap` (`cap_sys_admin`, `cap_sys_ptrace`, `cap_dac_override`).
*   **Sudoers Misconfigurations**: Flags `NOPASSWD` entries in `/etc/sudoers`.
*   **World-Writable Files**: Identifies world-writable files in system directories (`/etc`, `/bin`, `/usr/bin`).

---

## 🔒 Operational Safety & Execution Modes

| Mode | Flag | Description | System Modifications |
|---|---|---|---|
| **Read-Only Mode (Default)** | *(None)* | Conducts complete threat hunting and reports findings without altering system state. | **Disabled** (Logging & Reporting Only) |
| **Remediation Mode** | `--remediate` | Enables manual confirmation for blocking IPs or terminating processes. | **Enabled** (Interactive Confirmation Required) |
| **Force / Auto-Quarantine** | `--force` | Enables automatic file quarantine and process termination for critical findings. | **Enabled** (Automated) |

---

## 🎯 MITRE ATT&CK Technique Coverage

| MITRE ID | Technique Name | Detection Module |
|---|---|---|
| **T1204** | User Execution / Malicious File | `hunt_malware` |
| **T1014** | Rootkit Detection | `hunt_malware` |
| **T1498** | Resource Hijacking (Cryptomining) | `hunt_malware` |
| **T1036** | Masquerading | `hunt_malware` |
| **T1053** | Scheduled Task / Cron | `hunt_persistence` |
| **T1543** | Create or Modify System Process | `hunt_persistence` |
| **T1547** | Boot or Logon Autostart Execution | `hunt_persistence` |
| **T1098** | Account Manipulation (SSH Keys) | `hunt_persistence` |
| **T1071** | Application Layer Protocol (C2) | `hunt_network` |
| **T1571** | Non-Standard Port | `hunt_network` |
| **T1046** | Network Service Discovery / Port Scan | `hunt_network` |
| **T1583.002**| DNS Infrastructure Tampering | `hunt_network` |
| **T1565** | Data Manipulation / Hosts Tampering | `hunt_network`, `hunt_anomalies` |
| **T1110** | Brute Force Authentication | `hunt_anomalies` |
| **T1021.004**| Remote Services: SSH | `hunt_lateral_movement` |
| **T1021.002**| Remote Services: SMB / Admin Shares | `hunt_lateral_movement` |
| **T1548.001**| Abuse Elevation Control: Setuid and Setgid | `hunt_privilege_escalation` |
| **T1548.003**| Abuse Elevation Control: Sudoers NOPASSWD | `hunt_privilege_escalation` |

---

## 📋 Dependencies

### Core Required POSIX Tools
```bash
ps  ss  lsof  find  stat  sha256sum  grep  awk  sed  curl  wget  openssl  bc  jq
```

### Recommended External Scanners
- **YARA**: `apt-get install yara` (Malware signature scans)
- **chkrootkit**: `apt-get install chkrootkit` (Kernel rootkit checks)
- **rkhunter**: `apt-get install rkhunter` (System integrity checks)
- **tcpdump**: `apt-get install tcpdump` (Port scan capture)
- **Python 3**: `apt-get install python3` (Safe HTML report rendering)

---

## 🚀 Quick Start

### 1. Permissions
```bash
chmod +x threat-hunter.sh
```

### 2. Run Interactive Threat Hunt (Read-Only)
```bash
sudo ./threat-hunter.sh
```

### 3. Run in Remediation Mode
```bash
sudo ./threat-hunter.sh --remediate
```

---

## 📊 Output Artifacts

Reports are saved in `/opt/threat_hunter/reports/`:

1. **JSON Finding Export** (`findings_<HUNT_ID>_<TIMESTAMP>.json`)
2. **Standalone Dark-Mode HTML Report** (`report_<HUNT_ID>_<TIMESTAMP>.html`)

---

## 👤 Author & Lead Architect

**Milton Armando** — Lead Security Architect & Developer  
* GitHub: [@vdx7607](https://github.com/vdx7607)

---

## 📄 License

Distributed under the **MIT License**. Copyright (c) 2026 **Milton Armando**. See `LICENSE` for details.
