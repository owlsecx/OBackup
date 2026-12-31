from __future__ import annotations

from typing import Any, Callable, Dict, List

from .audit import compute_score, grade_for
from .severity import SEVERITIES

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════

_INVENTORY = ("OBK-META-001", "OBK-META-002")      # not findings, only notes


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": f.get("display_path", f["path"]),
            "line": int(f.get("line") or 0), "target": f["tool"], "evidence": f["evidence"], "detail": f["detail"],
            "fix": f["remediation"], "refs": " / ".join(x for x in (f["cwe"], f["mitre"]) if x)}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["rule"] not in _INVENTORY]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept  = [f for f in rep["findings"] if f["rule"] in _INVENTORY or keep(_plain(f))]
    score = compute_score(kept)
    return dict(rep, findings=kept, score=score, grade=grade_for(score),
                counts={s: sum(1 for f in kept if f["severity"] == s) for s in SEVERITIES})


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": rep["root"] if rep["root"] != "/" else "",
            "score": rep["score"], "grade": rep["grade"],
            "targets": [[d["tool"], d["path"]] for d in rep["inventory"]],
            "notes": ["not read: " + s for s in rep["skipped"][:20]]}
