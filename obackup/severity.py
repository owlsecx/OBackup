from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# SEVERITY MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]
_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEV_WEIGHT: Dict[str, int] = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD, "high": C.RED + C.BOLD,
    "medium": C.ORANGE, "low": C.YELLOW, "info": C.BLUE,
}
_SARIF_LEVEL: Dict[str, str] = {"critical": "error", "high": "error", "medium": "warning",
                                "low": "note", "info": "note"}

def sev_label(sev: str) -> str:
    s = (sev or "info").lower()
    return color("[" + s.upper().center(8) + "]", _SEV_COLOR.get(s, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
