<h1 align="center">🦉 OBackup</h1>

<p align="center"><b>Offline Backup Configuration & Exposure Auditor</b><br/>
restic · borg · duplicity · bacula/bareos · rclone · cron · systemd timers · exposed artifacts</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBackup/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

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
- Export HTML/TXT/MD/JSON/CSV/SARIF with CI gates; strictly read-only
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any backup setting is refused instead of graded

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
OBackup --root ./image -o report.html            # the file name decides the format
OBackup --root ./image --accept accepted.json    # known exceptions, see below
OBackup --root ./image --baseline old.json       # new and resolved findings
OBackup --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a backup configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OBK-CRED-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`obackup/`): `deps`, `constants`, `ui`, `config`, `severity`, `rules`, `finding_model`, `fs_helpers`, `commands`, `parsers`, `discovery`, `artifacts`, `audit`, `render`, `exports`, `save_export`, `hardening`, `demo`, `rule_catalog`, `interactive`, `menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `view`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBackup/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
