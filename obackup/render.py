from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict
from .audit import _GRADE_COLOR, filter_findings
from .config import CONFIG
from .finding_model import mask
from .fs_helpers import rel
from .rules import CATEGORIES, CWE_NAMES, MITRE_NAMES
from .severity import SEVERITIES, _SEV_COLOR, _SEV_RANK, sev_label
from .ui import C, color, ok, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 50 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    g = rep["grade"]
    print("  │ Root       : " + color(rep["root"], C.CYAN))
    print("  │ Score      : " + score_bar(rep["score"]) + "  " + color(str(rep["score"]) + "/100", C.BOLD)
          + "   Grade " + color(g, _GRADE_COLOR.get(g, C.WHITE)))
    c = rep["counts"]
    parts = []
    for s in SEVERITIES:
        parts.append(color(s.upper() + " " + str(c.get(s, 0)), _SEV_COLOR[s]))
    print("  │ Findings   : " + "  ".join(parts))
    st = rep["stats"]
    print("  │ Coverage   : " + color(str(st["configs_parsed"]) + " configs parsed, " +
                                     str(st["artifacts_checked"]) + " artifacts checked, " +
                                     str(st["files_seen"]) + " files seen, " +
                                     str(len(rep["skipped"])) + " skipped", C.DIM))
    print("  │ Elapsed    : " + color(str(st["elapsed_s"]) + "s", C.DIM))

def render_inventory(rep: Dict[str, Any]) -> None:
    inv = rep.get("inventory") or []
    section("Backup tooling inventory (" + str(len(inv)) + ")")
    if not inv:
        print("  │ " + color("no backup configuration discovered", C.DIM))
        return
    rows = []
    for d in inv[:200]:
        extra = ", ".join(k + "=" + str(v) for k, v in d.items() if k not in ("tool", "path") and v)
        rows.append([color(d["tool"], C.CYAN), rel(rep["root"], d["path"]), mask(extra)])
    table(["Tool", "Path", "Details"], rows, max_col=60)

def render_findings(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    fs = filter_findings(rep["findings"], min_sev)
    section("Findings (" + str(len(fs)) + ")")
    if not fs:
        ok("No findings at or above '" + min_sev + "'.")
        return
    cur = None
    for f in fs:
        if f["category"] != cur and verbose:
            cur = f["category"]
            print()
            print("  " + color("■ " + CATEGORIES.get(cur, cur), C.MAGENTA + C.BOLD))
        loc = f.get("display_path", f["path"]) + (":" + str(f["line"]) if f["line"] else "")
        print("  " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  " +
              color(f["title"], C.WHITE + C.BOLD))
        print("       " + color("at ", C.DIM) + color(loc, C.CYAN) +
              (color("  [" + f["tool"] + "]", C.DIM) if f["tool"] else ""))
        if verbose:
            if f["evidence"] and CONFIG.get("show_evidence", True):
                print("       " + color("evidence: ", C.DIM) + color(f["evidence"], C.YELLOW))
            if f.get("detail"):
                print("       " + color("note: ", C.DIM) + color(f["detail"], C.DIM))
            print("       " + color(f["cwe"] + " " + CWE_NAMES.get(f["cwe"], "") + " │ MITRE " + f["mitre"]
                                    + " " + MITRE_NAMES.get(f["mitre"], ""), C.BLUE))
            wrap_print("fix: " + f["remediation"], indent=7, clr=C.GREEN)

def render_top(rep: Dict[str, Any], n: int = 5) -> None:
    fs = filter_findings(rep["findings"], "medium")
    if not fs:
        return
    section("Top priority actions")
    seen = set()
    i = 0
    for f in fs:
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        i += 1
        cnt = sum(1 for x in fs if x["rule"] == f["rule"])
        print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"] +
              color("  (x" + str(cnt) + ")", C.DIM))
        if i >= n:
            break

def render_by_category(rep: Dict[str, Any]) -> None:
    section("Risk by category")
    fs = filter_findings(rep["findings"], "low")
    rows = []
    for cat, label in CATEGORIES.items():
        if cat == "inventory":
            continue
        items = [f for f in fs if f["category"] == cat]
        worst = max((f["severity"] for f in items), key=lambda s: _SEV_RANK[s], default="")
        bar = color("■" * min(30, len(items)), _SEV_COLOR.get(worst, C.GREEN)) if items else color("✔", C.GREEN)
        rows.append([label, str(len(items)), sev_label(worst) if worst else color("clean", C.GREEN), bar])
    table(["Category", "#", "Worst", ""], rows)

def render_mitre(rep: Dict[str, Any]) -> None:
    section("MITRE ATT&CK / CWE mapping")
    fs = filter_findings(rep["findings"], "low")
    by_t: Dict[str, int] = {}
    by_c: Dict[str, int] = {}
    for f in fs:
        by_t[f["mitre"]] = by_t.get(f["mitre"], 0) + 1
        by_c[f["cwe"]] = by_c.get(f["cwe"], 0) + 1
    rows = [[color(t, C.CYAN), MITRE_NAMES.get(t, ""), str(n)] for t, n in sorted(by_t.items(), key=lambda x: -x[1])]
    if rows:
        table(["Technique", "Name", "Findings"], rows)
    print()
    rows = [[color(c, C.CYAN), CWE_NAMES.get(c, ""), str(n)] for c, n in sorted(by_c.items(), key=lambda x: -x[1])]
    if rows:
        table(["CWE", "Weakness", "Findings"], rows, max_col=60)

def render_skipped(rep: Dict[str, Any], n: int = 10) -> None:
    sk = rep.get("skipped") or []
    if not sk:
        return
    section("Skipped paths (" + str(len(sk)) + ")")
    for s in sk[:n]:
        print("  │ " + color(s, C.DIM))
    if len(sk) > n:
        print("  │ " + color("… " + str(len(sk) - n) + " more (see JSON export)", C.DIM))

def render_report(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    print_header("OBackup Audit Report — " + rep["generated"])
    render_summary(rep)
    render_inventory(rep)
    render_by_category(rep)
    render_findings(rep, min_sev, verbose)
    render_top(rep)
    render_skipped(rep)
    print()
    print(accepted_text(rep), end="")
