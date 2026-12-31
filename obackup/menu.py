from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_artifacts, module_config, module_demo, module_export, module_full, module_inspect, module_mitre, module_plan, module_quick, module_rules, module_settings, module_view
from .ui import C, banner, clear, color, err, pause, terminal_width, warn
from . import ui

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Quick System Audit",  "known backup config locations"),
    ("2",  C.GREEN,   "Full Audit",          "deep config walk + shared-dir sweep"),
    ("3",  C.CYAN,    "Audit Config",        "one config file or directory"),
    ("4",  C.CYAN,    "Artifact Scanner",    "exposed dumps, .bak, images, keys"),
    ("5",  C.CYAN,    "Inspect File",        "magic, perms, parser, archive list"),
    ("6",  C.MAGENTA, "Review Findings",     "filter last report by severity"),
    ("7",  C.MAGENTA, "ATT&CK / CWE Map",    "technique & weakness breakdown"),
    ("8",  C.MAGENTA, "Hardening Plan",      "review-only remediation script"),
    ("9",  C.BLUE,    "Export Report",       "TXT / MD / JSON / CSV / SARIF / HTML"),
    ("10", C.BLUE,    "Rule Catalogue",      "all rules with CWE / MITRE"),
    ("11", C.BLUE,    "Demo Self-Test",      "synthetic tree, verify detections"),
    ("C",  C.BLUE,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "limits, masking, excludes ..."),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_quick,
    "2":  module_full,
    "3":  module_config,
    "4":  module_artifacts,
    "5":  module_inspect,
    "6":  module_view,
    "7":  module_mitre,
    "8":  module_plan,
    "9":  module_export,
    "10": module_rules,
    "11": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
