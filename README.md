<h1 align="center">🦉 OBackup</h1>

<p align="center"><b>Offline Backup Configuration & Exposure Auditor</b><br/>
restic · borg · duplicity · bacula/bareos · rclone · cron · systemd timers · exposed artifacts</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OBackup is an offline, read-only auditor for backup configuration and exposed backup artifacts across a wide range of tools (restic, borg, duplicity, bacula/bareos, amanda, rsnapshot, timeshift, deja-dup, duplicati, rclone, cron and systemd timers). It flags unencrypted destinations, plaintext credentials, weak permissions, missing rotation and cleartext transports, and scans directories for exposed SQL dumps, config backups, key files and disk images. Findings map to CWE and MITRE ATT&CK with remediation and a 0–100 risk score, and it never modifies or deletes backups.

## ✨ Features

- Tolerant parsers for restic, borg, duplicity, bacula/bareos, rclone, cron and more
- Detects unencrypted destinations, plaintext creds, weak permissions and no rotation
- Exposed-artifact scanner for SQL dumps, .bak/.old configs, key files and VM images
- Magic-byte sniffing and safe archive member listing
- CWE + MITRE ATT&CK (T1005/T1530/T1552) mapping with per-finding remediation
- Export TXT/MD/JSON/CSV/SARIF with CI gates; strictly read-only

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OBackup.git
cd OBackup
pip install .          # installs the `OBackup` command
# or run it without installing:
python3 -m obackup
```

## 🚀 Usage

```bash
OBackup                                   # interactive menu
OBackup --scan quick
OBackup --config /etc/restic/ --scan-artifacts /var/backups --fail-on high
OBackup --root /mnt/image --scan full --format json -o report.json
OBackup --demo                            # built-in self-test
OBackup --help

# without installing:
python3 -m obackup --help
```

## 🗂️ Project layout

A Python package (`obackup/`): `deps`, `constants`, `ui`, `config`, `severity`, `rules`, `finding_model`, `fs_helpers`, `commands`, `parsers`, `discovery`, `artifacts`, `audit`, `render`, `exports`, `save_export`, `hardening`, `demo`, `rule_catalog`, `interactive`, `menu`, `cli` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
