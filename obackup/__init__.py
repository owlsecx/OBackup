#!/usr/bin/env python3
# ============================================================
#      OBackup — Offline Backup Configuration & Exposure Auditor
#     restic | borg | duplicity | bacula | bareos | amanda
#   rsnapshot | timeshift | deja-dup | duplicati | rclone | cron
#        systemd timers | rsync scripts | exposed artifacts
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 2.0.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Tolerant offline parsers for restic, borg/borgmatic,
#          duplicity/duply, bacula & bareos, amanda, rsnapshot,
#          timeshift, deja-dup (dconf dump), duplicati exports,
#          rclone.conf, systemd .service/.timer, crontab lines
#          and ad-hoc rsync / tar / mysqldump / pg_dump scripts
#   [NEW]  Ruleset: unencrypted destinations, plaintext creds,
#          weak store permissions, no rotation / infinite
#          retention, secrets backed up without exclusion,
#          missing encryption flags, same-filesystem targets,
#          cleartext transports (ftp://, rsync://, http://)
#   [NEW]  Exposed-artifact scanner: SQL dumps, .bak/.old/.orig
#          copies of configs, SQLite/DB dumps, tarballs of /etc
#          or /home, shadow copies, git bundles, VM disk images,
#          private keys / .env / wallets, credential files
#   [NEW]  Magic-byte sniffing + safe archive member listing
#   [NEW]  CWE + MITRE ATT&CK (T1005 / T1530 / T1552 ...) map,
#          severity, remediation per finding, risk score 0-100
#   [NEW]  Exports: TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  CI gates (--min-severity, --fail-on), --demo self-test
#   [NEW]  Strictly read-only: never modifies or deletes backups
#
#   GNU General Public License v3.0 — Copyright (c) 2026 khaled.s.haddad
# ============================================================

from .entry_point import main
