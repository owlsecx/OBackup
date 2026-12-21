from __future__ import annotations
from .deps import Optional
from .rules import CATEGORIES, MITRE_NAMES, RULES
from .severity import sev_label
from .ui import C, color, print_header, section

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════

def render_rules(category: Optional[str] = None) -> None:
    print_header("OBackup rule catalogue (" + str(len(RULES)) + " rules)")
    cur = None
    for rid, r in sorted(RULES.items(), key=lambda x: (list(CATEGORIES).index(x[1]["category"]), x[0])):
        if category and r["category"] != category:
            continue
        if r["category"] != cur:
            cur = r["category"]
            section(CATEGORIES.get(cur, cur))
        print("  │ " + color(rid, C.CYAN) + "  " + sev_label(r["severity"]) + "  " + r["title"])
        print("  │      " + color(r["cwe"] + " · " + r["mitre"] + " " + MITRE_NAMES.get(r["mitre"], ""), C.DIM))

def rules_text() -> str:
    L = []
    for rid, r in sorted(RULES.items()):
        L.append(rid.ljust(14) + r["severity"].upper().ljust(9) + r["cwe"].ljust(9) +
                 r["mitre"].ljust(11) + r["title"])
    return "\n".join(L) + "\n"
