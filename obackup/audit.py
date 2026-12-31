from __future__ import annotations
from .deps import Any, Dict, List, Optional, datetime, os, time, timezone
from .artifacts import scan_artifacts, scan_shared_dirs
from .constants import __version__
from .discovery import audit_configs
from .finding_model import dedupe, sort_findings
from .fs_helpers import Ctx, rel
from .severity import SEVERITIES, _SEV_WEIGHT, sev_at_least
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

def run_audit(root: str = "/", configs: Optional[List[str]] = None,
              artifacts: Optional[List[str]] = None, full: bool = False,
              deep_configs: bool = False, progress: bool = False, known: bool = True) -> Dict[str, Any]:
    root = os.path.abspath(os.path.expanduser(root or "/"))
    ctx = Ctx(root)
    if not os.path.exists(root):
        ctx.skip(root, "root does not exist")
    else:
        audit_configs(root, ctx, configs, deep=deep_configs or full, progress=progress, known=known)
        if full:
            scan_shared_dirs(root, ctx)
    for a in artifacts or []:
        ap = os.path.abspath(os.path.expanduser(a))
        if not os.path.exists(ap):
            ctx.skip(ap, "not found")
            continue
        sysroot = root if ap.startswith(root.rstrip("/") + "/") or ap == root else "/"
        scan_artifacts(ap, ctx, progress=progress, sysroot=sysroot)
    return build_report(ctx)

def build_report(ctx: Ctx) -> Dict[str, Any]:
    fs = sort_findings(dedupe(ctx.findings))
    for f in fs:
        f["display_path"] = rel(ctx.root, f["path"])
    counts = {s: 0 for s in SEVERITIES}
    for f in fs:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = compute_score(fs)
    return {
        "tool": "OBackup", "version": __version__, "generated": stamp(),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": _hostname(), "root": ctx.root, "findings": fs, "counts": counts,
        "score": score, "grade": grade_for(score), "inventory": ctx.inventory,
        "skipped": ctx.skipped, "stats": {
            "files_seen": ctx.files_seen, "configs_parsed": ctx.configs_parsed,
            "artifacts_checked": ctx.artifacts_checked,
            "elapsed_s": round(time.time() - ctx.started, 2)},
    }

def _hostname() -> str:
    try:
        return os.uname().nodename
    except (AttributeError, OSError):
        return "unknown"

def compute_score(fs: List[Dict[str, Any]]) -> int:
    """100 = clean. Diminishing penalties per rule so one noisy rule can't zero the score."""
    per_rule: Dict[str, int] = {}
    pen = 0.0
    for f in fs:
        w = _SEV_WEIGHT.get(f["severity"], 0)
        if not w:
            continue
        n = per_rule.get(f["rule"], 0)
        pen += w / (1 + n * 0.75)
        per_rule[f["rule"]] = n + 1
    return max(0, int(round(100 - pen)))

def grade_for(score: int) -> str:
    for g, lim in (("A", 90), ("B", 75), ("C", 60), ("D", 40), ("E", 20)):
        if score >= lim:
            return g
    return "F"

_GRADE_COLOR = {"A": C.GREEN + C.BOLD, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE,
                "E": C.RED, "F": C.RED + C.BOLD}

def filter_findings(fs: List[Dict[str, Any]], min_sev: str = "info",
                    include_info_inventory: bool = False) -> List[Dict[str, Any]]:
    out = []
    for f in fs:
        if f["rule"] in ("OBK-META-001", "OBK-META-002") and not include_info_inventory:
            continue
        if sev_at_least(f["severity"], min_sev):
            out.append(f)
    return out


def not_backup(rep: Dict[str, Any], path: str) -> str:
    """Why a file or directory somebody named was not audited, "" if it was."""
    full = os.path.abspath(os.path.expanduser(path))
    if not os.path.exists(full):
        return "not found"
    for item in rep["inventory"] + rep["findings"]:
        if item["path"] == full or item["path"].startswith(full.rstrip("/") + "/"):
            return ""
    return "cannot be read" if not os.access(full, os.R_OK) else "no backup setting or command in it"
