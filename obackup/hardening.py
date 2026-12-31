from __future__ import annotations
from .deps import Any, Dict
from .audit import filter_findings

# ═══════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════
# HARDENING PLAN  (suggested commands — printed, never executed)
# ═══════════════════════════════════════════════════════════════

def _q(p: str) -> str:
    return "'" + p.replace("'", "'\\''") + "'"

def hardening_plan(rep: Dict[str, Any]) -> str:
    L = ["#!/bin/sh",
         "# OBackup hardening plan — generated " + rep["generated"],
         "# REVIEW EVERY LINE BEFORE RUNNING. OBackup never executes these itself.",
         "# Nothing here deletes data; stale artifacts are only flagged for manual review.",
         "set -eu", "umask 077", ""]
    done = set()
    for f in filter_findings(rep["findings"], "low"):
        p = f["path"]
        key = (f["rule"], p)
        if key in done:
            continue
        done.add(key)
        r = f["rule"]
        L.append("# [" + f["severity"].upper() + "] " + r + " " + f["title"])
        if r in ("OBK-PERM-001", "OBK-PERM-003"):
            L.append("chmod 0700 " + _q(p))
        elif r in ("OBK-CRED-006", "OBK-PERM-002", "OBK-ART-012"):
            L.append("chmod 0600 " + _q(p) + " && chown root:root " + _q(p))
        elif r.startswith("OBK-ART-"):
            L.append("chmod 0600 " + _q(p) + "   # then move into an encrypted, access-controlled store")
            L.append("# review: is " + _q(p) + " still needed? remove via change control if not")
        elif r in ("OBK-CRED-001", "OBK-CRED-002", "OBK-CRED-003", "OBK-CRED-004", "OBK-CRED-005",
                   "OBK-CRED-007", "OBK-CRED-009"):
            L.append("# rotate the exposed secret, then replace it in " + _q(p) + " with a")
            L.append("# password-command / root-only 0400 secret file. Current perms:")
            L.append("stat -c '%A %U:%G %n' " + _q(p))
        elif r == "OBK-RET-001":
            L.append("# add a retention policy, e.g.:")
            L.append("#   restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune")
            L.append("#   borg prune --keep-daily 7 --keep-weekly 4 --keep-monthly 6")
        elif r.startswith("OBK-ENC-"):
            L.append("# enable encryption for the job defined in " + _q(p))
        elif r == "OBK-NET-001":
            L.append("# switch transport in " + _q(p) + " to sftp/ssh/https")
        else:
            L.append("# " + f["remediation"][:150])
        L.append("")
    if len(L) <= 7:
        L.append("# nothing to harden — no findings at or above 'low'.")
    return "\n".join(L) + "\n"
