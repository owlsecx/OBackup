from __future__ import annotations
from .deps import Dict, Tuple, os, shutil, tempfile
from .audit import run_audit
from .render import render_findings
from .severity import _SEV_RANK
from .ui import err, info, ok, print_header

# ═══════════════════════════════════════════════════════════════
# DEMO SELF-TEST
# ═══════════════════════════════════════════════════════════════

def _w(path: str, text: str, mode: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)

def build_demo_tree(base: str) -> Dict[str, str]:
    p = {
        "restic_bad": os.path.join(base, "etc/restic/backup.env"),
        "restic_good": os.path.join(base, "etc/restic/offsite.env"),
        "restic_pw": os.path.join(base, "etc/restic/offsite.pass"),
        "sql": os.path.join(base, "tmp/shop_db_dump.sql"),
        "shadow": os.path.join(base, "backup/shadow.bak"),
        "rclone": os.path.join(base, "root/.config/rclone/rclone.conf"),
        "borgmatic": os.path.join(base, "etc/borgmatic/config.yaml"),
        "cron": os.path.join(base, "etc/cron.d/nightly-backup"),
    }
    _w(p["restic_bad"],
       "# restic job for /home\n"
       "export RESTIC_REPOSITORY=/srv/restic-repo\n"
       "export RESTIC_PASSWORD=Winter2026!Backup\n", 0o644)
    _w(p["restic_pw"], "x" * 40 + "\n", 0o600)
    _w(p["restic_good"],
       "# encrypted offsite repo, secret in root-only file\n"
       "RESTIC_REPOSITORY=sftp:backup@vault.example.org:/srv/restic\n"
       "RESTIC_PASSWORD_FILE=/etc/restic/offsite.pass\n", 0o600)
    _w(p["sql"],
       "-- MySQL dump 10.13  Distrib 8.0.36\n--\n-- Host: localhost    Database: shop\n"
       "CREATE TABLE `users` (`id` int, `email` varchar(255), `pw` char(60));\n"
       "INSERT INTO `users` VALUES (1,'a@b.c','$2y$10$abcdefghijklmnopqrstuv');\n", 0o644)
    _w(p["shadow"],
       "root:$6$rounds=5000$saltsalt$Qw3rTyHashHashHashHash/abc.:19700:0:99999:7:::\n"
       "daemon:*:19700:0:99999:7:::\n"
       "khaled:$y$j9T$abcdefghijk$lmnopqrstuvwxyz0123456789ABCDEFG:19700:0:99999:7:::\n", 0o644)
    _w(p["rclone"],
       "[s3-offsite]\ntype = s3\nprovider = AWS\nenv_auth = false\n"
       "access_key_id = AKIAIOSFODNN7EXAMPLE\n"
       "secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
       "region = eu-central-1\n", 0o644)
    _w(p["borgmatic"],
       "source_directories:\n    - /home\n    - /etc\n"
       "repositories:\n    - path: ssh://borg@nas.local/./repo\n"
       "encryption_passcommand: cat /root/.borg-pass\n"
       "keep_daily: 7\nkeep_weekly: 4\nchecks:\n    - name: repository\n", 0o600)
    _w(p["cron"],
       "SHELL=/bin/sh\n"
       "30 2 * * * root mysqldump -uroot -pS3cretRoot shop > /tmp/shop_db_dump.sql\n", 0o644)
    os.makedirs(os.path.join(base, "srv/restic-repo"), exist_ok=True)
    os.chmod(os.path.join(base, "srv/restic-repo"), 0o755)
    return p

def run_demo(verbose: bool = True) -> int:
    base = tempfile.mkdtemp(prefix="obackup-demo-")
    try:
        paths = build_demo_tree(base)
        rep = run_audit(root=base, artifacts=[base], full=True)
        fs = rep["findings"]
        def has(rule: str, key: str) -> bool:
            return any(f["rule"] == rule and f["path"] == paths[key] for f in fs)
        def has_any(rules: Tuple[str, ...], key: str) -> bool:
            return any(f["rule"] in rules and f["path"] == paths[key] for f in fs)
        checks = [
            ("restic plaintext RESTIC_PASSWORD", has("OBK-CRED-001", "restic_bad")),
            ("world-readable .sql dump in /tmp", has_any(("OBK-ART-010", "OBK-ART-001"), "sql")),
            (".bak copy of /etc/shadow", has("OBK-ART-003", "shadow")),
            ("rclone.conf access key / secret", has("OBK-CRED-002", "rclone")),
            ("rclone S3 remote not wrapped by crypt", has("OBK-ENC-006", "rclone")),
            ("mysqldump -p password in cron", has("OBK-CRED-003", "cron")),
            ("clean encrypted restic config not flagged",
             not any(f["path"] == paths["restic_good"] and _SEV_RANK[f["severity"]] >= 2 for f in fs)),
            ("restic password file 0600 not flagged",
             not any(f["path"] == paths["restic_pw"] for f in fs)),
        ]
        if verbose:
            print_header("OBackup --demo self-test")
            info("Temporary tree: " + base)
            info(str(len(fs)) + " findings, score " + str(rep["score"]) + "/100 (grade " + rep["grade"] + ")")
            print()
            for name, good in checks:
                (ok if good else err)(("PASS  " if good else "MISS  ") + name)
            print()
            render_findings(rep, "medium", verbose=False)
        missed = [n for n, g in checks if not g]
        if verbose:
            print()
            if missed:
                err(str(len(missed)) + " expected detection(s) missed.")
            else:
                ok("All " + str(len(checks)) + " expected detections confirmed.")
        return 3 if missed else 0
    finally:
        shutil.rmtree(base, ignore_errors=True)
        if verbose:
            info("Temporary tree removed.")
