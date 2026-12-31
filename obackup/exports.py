from __future__ import annotations
from .accepted import accepted_text
from .html_report import report_to_html
from .deps import Any, Callable, Dict, Tuple, csv, hashlib, io, json, os, re, textwrap
from .audit import filter_findings
from .constants import __version__, __website__
from .fs_helpers import rel
from .rules import CWE_NAMES, MITRE_NAMES, RULES
from .severity import SEVERITIES, _SARIF_LEVEL

# ═══════════════════════════════════════════════════════════════
# EXPORTERS  (TXT / MD / JSON / CSV / SARIF)
# ═══════════════════════════════════════════════════════════════

def report_to_txt(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(rep["findings"], min_sev)
    L = []
    L.append("=" * 72)
    L.append("OBackup " + __version__ + " — Backup Configuration & Exposure Audit")
    L.append("Generated : " + rep["generated"] + "   Host: " + rep["host"])
    L.append("Root      : " + rep["root"])
    L.append("Score     : " + str(rep["score"]) + "/100   Grade: " + rep["grade"])
    L.append("Counts    : " + ", ".join(s + "=" + str(rep["counts"].get(s, 0)) for s in SEVERITIES))
    st = rep["stats"]
    L.append("Coverage  : " + str(st["configs_parsed"]) + " configs, " + str(st["artifacts_checked"]) +
             " artifacts, " + str(st["files_seen"]) + " files, " + str(len(rep["skipped"])) + " skipped")
    L.append("=" * 72)
    L.append("")
    L.append("INVENTORY")
    L.append("-" * 72)
    for d in rep["inventory"]:
        L.append("  " + d["tool"].ljust(12) + " " + rel(rep["root"], d["path"]))
    if not rep["inventory"]:
        L.append("  (none)")
    L.append("")
    L.append("FINDINGS (" + str(len(fs)) + ")")
    L.append("-" * 72)
    for i, f in enumerate(fs, 1):
        loc = f.get("display_path", f["path"]) + (":" + str(f["line"]) if f["line"] else "")
        L.append(str(i) + ". [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"])
        L.append("   Location   : " + loc + ("  (" + f["tool"] + ")" if f["tool"] else ""))
        if f["evidence"]:
            L.append("   Evidence   : " + f["evidence"])
        if f.get("detail"):
            L.append("   Note       : " + f["detail"])
        L.append("   CWE        : " + f["cwe"] + " " + CWE_NAMES.get(f["cwe"], ""))
        L.append("   MITRE      : " + f["mitre"] + " " + MITRE_NAMES.get(f["mitre"], ""))
        for j, ln in enumerate(textwrap.wrap(f["remediation"], 60)):
            L.append(("   Remediation: " if j == 0 else "                ") + ln)
        L.append("")
    if rep["skipped"]:
        L.append("SKIPPED (" + str(len(rep["skipped"])) + ")")
        L.append("-" * 72)
        for s in rep["skipped"][:500]:
            L.append("  " + s)
    L.append("")
    L.append("OBackup is read-only: no backup or file was modified or deleted. — " + __website__)
    return "\n".join(L) + "\n" + accepted_text(rep)

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("`", "'")

def report_to_md(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(rep["findings"], min_sev)
    L = ["# OBackup Audit Report", "",
         "| Field | Value |", "|---|---|",
         "| Generated | " + rep["generated"] + " |",
         "| Host | " + _md_esc(rep["host"]) + " |",
         "| Root | `" + _md_esc(rep["root"]) + "` |",
         "| Score | **" + str(rep["score"]) + "/100** (grade " + rep["grade"] + ") |",
         "| Findings | " + ", ".join(s + ": " + str(rep["counts"].get(s, 0)) for s in SEVERITIES) + " |",
         "", "## Inventory", ""]
    if rep["inventory"]:
        L += ["| Tool | Path |", "|---|---|"]
        for d in rep["inventory"]:
            L.append("| " + d["tool"] + " | `" + _md_esc(rel(rep["root"], d["path"])) + "` |")
    else:
        L.append("_No backup configuration discovered._")
    L += ["", "## Findings", ""]
    if not fs:
        L.append("_No findings._")
    else:
        L += ["| Severity | Rule | Title | Location | CWE | MITRE |", "|---|---|---|---|---|---|"]
        for f in fs:
            loc = f.get("display_path", f["path"]) + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + f["severity"].upper() + " | " + f["rule"] + " | " + _md_esc(f["title"]) + " | `"
                     + _md_esc(loc) + "` | " + f["cwe"] + " | " + f["mitre"] + " |")
        L += ["", "## Details", ""]
        for i, f in enumerate(fs, 1):
            L.append("### " + str(i) + ". " + _md_esc(f["title"]) + " (" + f["severity"].upper() + ")")
            L.append("")
            L.append("- **Rule:** " + f["rule"])
            L.append("- **Location:** `" + _md_esc(f.get("display_path", f["path"])) + "`")
            if f["evidence"]:
                L.append("- **Evidence:** `" + _md_esc(f["evidence"]) + "`")
            L.append("- **CWE:** " + f["cwe"] + " — " + CWE_NAMES.get(f["cwe"], ""))
            L.append("- **MITRE ATT&CK:** " + f["mitre"] + " — " + MITRE_NAMES.get(f["mitre"], ""))
            L.append("- **Remediation:** " + _md_esc(f["remediation"]))
            L.append("")
    L.append("---")
    L.append("_Generated by OBackup " + __version__ + " — " + __website__ + " (read-only audit)_")
    return "\n".join(L) + "\n" + accepted_text(rep, "md")

def report_to_json(rep: Dict[str, Any], min_sev: str = "info") -> str:
    d = dict(rep)
    d["findings"] = filter_findings(rep["findings"], min_sev, include_info_inventory=True)
    return json.dumps(d, indent=2, default=str)

def report_to_csv(rep: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule", "title", "category", "path", "line", "tool", "evidence",
                "cwe", "mitre", "remediation"])
    for f in filter_findings(rep["findings"], min_sev):
        w.writerow([f["severity"], f["rule"], f["title"], f["category"], f.get("display_path", f["path"]),
                    f["line"], f["tool"], f["evidence"], f["cwe"], f["mitre"], f["remediation"]])
    return buf.getvalue()

def report_to_sarif(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(rep["findings"], min_sev)
    used = sorted({f["rule"] for f in fs})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": r["remediation"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": ["backup", "security", r["cwe"], "MITRE-" + r["mitre"]],
                           "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                 "low": "3.0", "info": "0.0"}[r["severity"]]},
        })
    idx = {rid: i for i, rid in enumerate(used)}
    results = []
    for f in fs:
        loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {
            "uri": "file://" + os.path.abspath(f["path"])}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({
            "ruleId": f["rule"], "ruleIndex": idx[f["rule"]], "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f["title"] + (": " + f["evidence"] if f["evidence"] else "")},
            "locations": [loc],
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"],
                           "tool": f["tool"]},
            "partialFingerprints": {"obackup/v1": hashlib.sha256(
                (f["rule"] + "|" + f["path"] + "|" + str(f["line"])).encode()).hexdigest()[:32]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OBackup", "version": __version__,
                                      "informationUri": "https://" + __website__, "rules": rules}},
                  "results": results,
                  "invocations": [{"executionSuccessful": True,
                                   "endTimeUtc": rep["generated_utc"]}]}],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[Callable[..., str], str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
