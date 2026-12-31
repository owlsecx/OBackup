from __future__ import annotations
from .deps import Any, Dict, List, Optional, re
from .config import CONFIG
from .rules import RULES
from .severity import _SEV_RANK

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

def finding(rule_id: str, path: str, evidence: str = "", line: int = 0,
            tool: str = "", severity: Optional[str] = None, detail: str = "") -> Dict[str, Any]:
    r = RULES.get(rule_id) or RULES["OBK-META-001"]
    return {
        "rule": rule_id, "title": r["title"], "severity": severity or r["severity"],
        "category": r["category"], "cwe": r["cwe"], "mitre": r["mitre"],
        "remediation": r["remediation"], "path": path, "line": int(line or 0),
        "evidence": _clip(evidence, 200), "tool": tool, "detail": detail,
    }

def _clip(s: str, n: int) -> str:
    s = (s or "").replace("\n", " ").replace("\r", " ").strip()
    return s if len(s) <= n else s[: n - 1] + "…"

_SECRET_VAL_RE = re.compile(
    r"(?i)((?:pass(?:word|phrase|wd)?|secret(?:_access_key|_key)?|access_key(?:_id)?|token|"
    r"api[_-]?key|key_id|account_key|sas_url|client_secret)\s*[=:]\s*['\"]?)([^'\"\s#;]+)")

def mask(text: str) -> str:
    """Mask secret-looking values so reports never re-leak credentials."""
    if not CONFIG.get("mask_secrets", True):
        return text
    def _m(m: "re.Match[str]") -> str:
        v = m.group(2)
        keep = v[:2] if len(v) > 6 else ""
        return m.group(1) + keep + "*" * min(8, max(3, len(v) - len(keep)))
    t = _SECRET_VAL_RE.sub(_m, text)
    t = re.sub(r"(-p)([^\s'\"]{3,})", lambda m: m.group(1) + "********", t)
    t = re.sub(r"(://[^:/@\s]+:)([^@\s]+)(@)", lambda m: m.group(1) + "********" + m.group(3), t)
    t = re.sub(r"(AKIA|ASIA)[0-9A-Z]{16}", lambda m: m.group(1) + "****************", t)
    return t

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in findings:
        k = (f["rule"], f["path"], f["line"], f["evidence"][:80])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["category"],
                                           f["path"], f["line"]))
