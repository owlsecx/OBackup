from __future__ import annotations
from .deps import Dict

# ═══════════════════════════════════════════════════════════════
# RULESET
# ═══════════════════════════════════════════════════════════════
# Each rule: id, title, severity, category, CWE, MITRE, remediation.

MITRE_NAMES: Dict[str, str] = {
    "T1005":     "Data from Local System",
    "T1530":     "Data from Cloud Storage",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.004": "Unsecured Credentials: Private Keys",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1039":     "Data from Network Shared Drive",
    "T1040":     "Network Sniffing",
    "T1213":     "Data from Information Repositories",
    "T1490":     "Inhibit System Recovery",
    "T1485":     "Data Destruction",
    "T1083":     "File and Directory Discovery",
    "T1602":     "Data from Configuration Repository",
}

CWE_NAMES: Dict[str, str] = {
    "CWE-256": "Plaintext Storage of a Password",
    "CWE-260": "Password in Configuration File",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-530": "Exposure of Backup File to an Unauthorized Control Sphere",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-538": "Insertion of Sensitive Information into Externally-Accessible File",
    "CWE-552": "Files or Directories Accessible to External Parties",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-404": "Improper Resource Shutdown or Release",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-1188": "Insecure Default Initialization of Resource",
    "CWE-668": "Exposure of Resource to Wrong Sphere",
    "CWE-214": "Invocation of Process Using Visible Sensitive Information",
    "CWE-261": "Weak Encoding for Password",
    "CWE-295": "Improper Certificate Validation",
}

RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, title: str, severity: str, category: str, cwe: str, mitre: str,
          remediation: str, description: str = "") -> None:
    RULES[rid] = {"id": rid, "title": title, "severity": severity, "category": category,
                  "cwe": cwe, "mitre": mitre, "remediation": remediation,
                  "description": description or title}

# ── Encryption ──
_rule("OBK-ENC-001", "Backup repository created without encryption", "high", "encryption",
      "CWE-311", "T1005",
      "Re-initialise the repository with authenticated encryption (borg init -e repokey-blake2, "
      "restic always encrypts; duplicity: drop --no-encryption and use --encrypt-key).",
      "The backup tool is explicitly told not to encrypt data at rest.")
_rule("OBK-ENC-002", "Encryption flag missing for remote destination", "medium", "encryption",
      "CWE-311", "T1530",
      "Enable client-side encryption before data leaves the host (rclone crypt remote, "
      "duplicity GPG, borg repokey, bareos/bacula PKI Encryption = yes).",
      "Data is shipped to a remote/cloud destination with no client-side encryption configured.")
_rule("OBK-ENC-003", "Weak or legacy encryption mode", "medium", "encryption",
      "CWE-326", "T1005",
      "Use an authenticated mode such as borg repokey-blake2 / keyfile-blake2 or GPG AES256; "
      "avoid 'authenticated' (no confidentiality) and legacy symmetric ciphers.",
      "Encryption mode provides integrity only or relies on deprecated ciphers.")
_rule("OBK-ENC-004", "Archive of sensitive paths created without encryption", "high", "encryption",
      "CWE-312", "T1005",
      "Pipe tar/dump output through gpg/age (tar c /etc | age -r KEY > etc.tar.age) or use an "
      "encrypting backup tool.",
      "A script tars or dumps sensitive data to a plain archive.")
_rule("OBK-ENC-005", "Bacula/Bareos client without data encryption", "low", "encryption",
      "CWE-311", "T1039",
      "Set 'PKI Signatures = Yes', 'PKI Encryption = Yes' and 'PKI Keypair' in the FileDaemon "
      "resource.", "File daemon sends unencrypted data to the storage daemon.")
_rule("OBK-ENC-006", "rclone cloud remote not wrapped by crypt", "medium", "encryption",
      "CWE-311", "T1530",
      "Create a 'type = crypt' remote that wraps the cloud remote and point jobs at it.",
      "Cloud remote stores objects in plaintext at the provider.")
_rule("OBK-ENC-007", "Timeshift / snapshot store on unencrypted volume", "info", "encryption",
      "CWE-311", "T1005",
      "Keep snapshot volumes on LUKS-encrypted storage; snapshots inherit secrets from /etc.",
      "Snapshot tooling has no encryption; protection relies on the underlying disk.")
_rule("OBK-ENC-008", "Deja-Dup / Duplicati configured without encryption", "high", "encryption",
      "CWE-311", "T1530",
      "Enable 'Encrypt backup' / set a passphrase-protected encryption module (aes) for the job.",
      "Desktop backup job runs without encryption.")

# ── Credentials ──
_rule("OBK-CRED-001", "Repository password stored in plaintext", "critical", "credentials",
      "CWE-256", "T1552.001",
      "Use a password command (restic --password-command, BORG_PASSCOMMAND) backed by a secret "
      "store or a root-only 0400 password file outside the backed-up tree.",
      "A backup encryption password/passphrase is written in clear text.")
_rule("OBK-CRED-002", "Cloud access key / secret in plaintext config", "critical", "credentials",
      "CWE-798", "T1552.001",
      "Use instance roles / env_auth, scoped short-lived credentials, or 'rclone config encryption' "
      "(RCLONE_CONFIG_PASS); restrict file to 0600 and rotate the exposed key.",
      "Cloud storage credentials sit in a readable configuration file.")
_rule("OBK-CRED-003", "Database password on command line in backup script", "high", "credentials",
      "CWE-214", "T1552.001",
      "Use ~/.my.cnf / ~/.pgpass (0600) or --defaults-extra-file instead of -p<password> / "
      "PGPASSWORD; command lines are visible in ps and shell history.",
      "mysqldump/pg_dump credentials are embedded in a script or crontab.")
_rule("OBK-CRED-004", "Director/Storage/Client password in plaintext", "medium", "credentials",
      "CWE-260", "T1552.001",
      "Restrict bacula/bareos config files to 0640 root:bacula and use TLS-PSK or certificate "
      "auth; rotate shared secrets.", "Bacula/Bareos resource passwords are shared secrets in files.")
_rule("OBK-CRED-005", "rsync daemon password exposed", "high", "credentials",
      "CWE-256", "T1552.001",
      "Use --password-file with 0600 perms (never RSYNC_PASSWORD in scripts), or switch to rsync "
      "over SSH with a forced-command key.", "rsync credentials are passed insecurely.")
_rule("OBK-CRED-006", "Credential/password file has weak permissions", "high", "credentials",
      "CWE-732", "T1552.001",
      "chmod 0600 (or 0400) the file and chown root; it must not be group/world readable.",
      "A file holding backup secrets can be read by other users.")
_rule("OBK-CRED-007", "Private key / token found in backup config or script", "high", "credentials",
      "CWE-321", "T1552.004",
      "Move keys to a protected key file (0600) referenced by path, and rotate the leaked key.",
      "Key material is embedded inline.")
_rule("OBK-CRED-008", "rclone password obscured (reversible), not encrypted", "medium", "credentials",
      "CWE-261", "T1552.001",
      "'rclone obscure' is reversible; enable config encryption with RCLONE_CONFIG_PASS / "
      "--password-command.", "rclone 'pass' values are only obfuscated.")
_rule("OBK-CRED-009", "Credentials embedded in destination URL", "high", "credentials",
      "CWE-798", "T1552.001",
      "Remove user:password@ from URLs; use a credentials file or agent.",
      "Repository/target URL contains inline credentials.")

# ── Transport ──
_rule("OBK-NET-001", "Backup sent over cleartext protocol", "high", "transport",
      "CWE-319", "T1040",
      "Use sftp://, ssh, https:// or TLS-wrapped endpoints instead of ftp://, rsync://, http:// "
      "or plain webdav.", "Backup data or credentials traverse the network unencrypted.")
_rule("OBK-NET-002", "Bacula/Bareos TLS disabled", "medium", "transport",
      "CWE-319", "T1040",
      "Set 'TLS Enable = yes' and 'TLS Require = yes' on Director, Storage and FileDaemon.",
      "Daemon-to-daemon communication is not TLS-protected.")
_rule("OBK-NET-003", "SSH host key checking disabled for backup transport", "medium", "transport",
      "CWE-295", "T1040",
      "Remove StrictHostKeyChecking=no / UserKnownHostsFile=/dev/null; pin the backup host key.",
      "Backups can be redirected to an attacker-controlled host (MITM).")

# ── Permissions / exposure ──
_rule("OBK-PERM-001", "Backup store / repository is world-accessible", "high", "permissions",
      "CWE-732", "T1005",
      "chmod 0700 the repository / snapshot root and chown to the backup user.",
      "Other local users can read or tamper with backup data.")
_rule("OBK-PERM-002", "Backup configuration file is world-readable", "medium", "permissions",
      "CWE-732", "T1602",
      "chmod 0600 the configuration; it reveals repository locations and often secrets.",
      "Backup job definitions are readable by any user.")
_rule("OBK-PERM-003", "Backup store is world-writable", "critical", "permissions",
      "CWE-732", "T1485",
      "Remove o+w (chmod o-w) immediately; attackers can poison or delete restore points.",
      "Anyone can modify or destroy backups.")

# ── Retention ──
_rule("OBK-RET-001", "No rotation / pruning — backups retained forever", "medium", "retention",
      "CWE-400", "T1005",
      "Add a forget/prune policy (restic forget --keep-daily 7 --keep-weekly 4 --prune, "
      "borg prune, duplicity remove-older-than, rsnapshot retain N).",
      "Old backups (with old secrets) accumulate indefinitely and widen exposure.")
_rule("OBK-RET-002", "Excessive retention period", "low", "retention",
      "CWE-400", "T1005",
      "Align retention with your data-retention policy; very long retention keeps revoked "
      "secrets and personal data recoverable.", "Retention exceeds the configured maximum.")
_rule("OBK-RET-003", "Single restore point / no versioning", "medium", "retention",
      "CWE-693", "T1490",
      "Keep multiple generations (rsnapshot retain >= 2 per level, rsync --link-dest / "
      "--backup-dir); a mirror-only copy propagates ransomware and deletions.",
      "Destination is a pure mirror, deletions/encryption propagate.")

# ── Scope ──
_rule("OBK-SCOPE-001", "Secrets backed up without exclusion", "high", "scope",
      "CWE-530", "T1552.004",
      "Exclude id_rsa*, *.pem, .env, /etc/shadow, wallet.dat, .gnupg, .ssh, *.kdbx or ensure the "
      "destination is encrypted and access-controlled.",
      "Source includes credential material and no exclude rule covers it.")
_rule("OBK-SCOPE-002", "Destination on same filesystem as source", "medium", "scope",
      "CWE-693", "T1490",
      "Store backups on a separate device/host (3-2-1 rule); same-disk copies die with the disk "
      "and are reachable by the same ransomware.", "Backup target shares a device with its source.")
_rule("OBK-SCOPE-003", "Backup destination inside the backed-up tree", "low", "scope",
      "CWE-400", "T1005",
      "Exclude the destination path from the source set to avoid recursive backups.",
      "Destination is a sub-path of the source.")
_rule("OBK-SCOPE-004", "Backup job runs as root writing to a shared location", "medium", "scope",
      "CWE-668", "T1005",
      "Write root-owned backups only to 0700 directories; never /tmp or shared mounts.",
      "Privileged job writes into a world-accessible directory.")

# ── Scheduling ──
_rule("OBK-SCHED-001", "Backup job output/log may leak secrets", "low", "scheduling",
      "CWE-532", "T1552.001",
      "Avoid -v with password-bearing commands; redirect logs to a 0600 file.",
      "Verbose backup output is logged to a shared location.")
_rule("OBK-SCHED-002", "Backup scheduled but no integrity check", "info", "scheduling",
      "CWE-693", "T1490",
      "Schedule 'restic check', 'borg check' or 'duplicity verify' periodically and test restores.",
      "Backups are never verified.")

# ── Artifacts ──
_rule("OBK-ART-001", "Exposed database dump", "high", "artifact",
      "CWE-530", "T1005",
      "Move dumps into an encrypted, 0700 backup store; delete stale copies via your normal "
      "change process (OBackup never deletes).", "SQL / database dump readable by other users.")
_rule("OBK-ART-002", "Backup copy of configuration file (.bak/.old/.orig/~)", "medium", "artifact",
      "CWE-530", "T1552.001",
      "Remove editor/backup copies of configs or restrict them to 0600; they often keep old "
      "passwords.", "Leftover copy of a configuration file.")
_rule("OBK-ART-003", "Copy of shadow / password database", "critical", "artifact",
      "CWE-530", "T1003.008",
      "Restrict to 0600 root and remove from shared locations; rotate affected passwords.",
      "A copy of /etc/shadow-style hashes is lying around.")
_rule("OBK-ART-004", "Unencrypted SQLite / embedded DB copy", "medium", "artifact",
      "CWE-312", "T1005",
      "Keep DB copies in protected stores; encrypt with SQLCipher or the backup tool.",
      "Plain SQLite / Berkeley DB file outside its application directory.")
_rule("OBK-ART-005", "Archive of /etc or /home", "high", "artifact",
      "CWE-530", "T1005",
      "Encrypt the archive (gpg/age) and keep it in a 0700 store off-host.",
      "System or home archive contains configs, keys and history.")
_rule("OBK-ART-006", "Volume shadow / snapshot copy exposed", "high", "artifact",
      "CWE-530", "T1003.008",
      "Restrict snapshot copies (SAM/SYSTEM/NTDS.dit, LVM/btrfs snapshots) to administrators.",
      "Shadow-copy style artifact found.")
_rule("OBK-ART-007", "Git bundle / repository backup exposed", "medium", "artifact",
      "CWE-538", "T1213",
      "Remove or protect git bundles; full history may contain removed secrets.",
      "Git bundle or bare repo archive accessible.")
_rule("OBK-ART-008", "VM disk image with weak permissions", "high", "artifact",
      "CWE-732", "T1005",
      "chmod 0600 VM images (qcow2/vmdk/vdi/vhd/img); they contain entire filesystems.",
      "Readable virtual disk image.")
_rule("OBK-ART-009", "Private key / secret file in backup location", "critical", "artifact",
      "CWE-312", "T1552.004",
      "Restrict to 0600, remove from backup dumps, rotate key.",
      "Key, .env or wallet file exposed in a backup area.")
_rule("OBK-ART-010", "World-readable dump in temporary/shared directory", "high", "artifact",
      "CWE-552", "T1005",
      "Never stage dumps in /tmp, /var/tmp or shared /backup roots; use a private 0700 dir and "
      "umask 077.", "Dump/backup sits in a temporary or shared tree with loose permissions.")
_rule("OBK-ART-011", "Archive contains secret members", "high", "artifact",
      "CWE-530", "T1552.004",
      "Rebuild the archive with exclusions or encryption; restrict perms.",
      "Archive listing shows keys/shadow/.env members.")
_rule("OBK-ART-012", "Backup credential file with plaintext password", "critical", "artifact",
      "CWE-256", "T1552.001",
      "Restrict to 0600 or move to a secret manager; rotate the password.",
      "File such as .my.cnf/.pgpass/credentials contains plaintext secrets.")
_rule("OBK-ART-013", "Generic backup artifact with loose permissions", "low", "artifact",
      "CWE-530", "T1005",
      "Review whether the artifact is still required; tighten to 0600.",
      "Backup-looking file readable by others.")

# ── Parser / meta ──
_rule("OBK-META-001", "Backup tool configuration detected", "info", "inventory",
      "CWE-1188", "T1083",
      "No action — inventory entry.", "Recognised backup configuration (inventory).")
_rule("OBK-META-002", "Unreadable path skipped", "info", "inventory",
      "CWE-1188", "T1083",
      "Run as a user with read access (e.g. root) for complete coverage.",
      "Permission denied while auditing.")

CATEGORIES: Dict[str, str] = {
    "encryption": "Encryption at rest", "credentials": "Credential handling",
    "transport": "Transport security", "permissions": "Store permissions",
    "retention": "Retention & rotation", "scope": "Backup scope",
    "scheduling": "Scheduling & ops", "artifact": "Exposed artifacts",
    "inventory": "Inventory",
}
