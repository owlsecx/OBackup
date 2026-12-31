from __future__ import annotations
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .view import findings_of
from .accepted import load_accepted
from .accepted import apply_accepted
from .deps import Any, Dict, Optional, Path, hashlib, os
from .artifacts import _human, _secret_member, list_archive, scan_artifact, scan_artifacts, sniff
from .audit import build_report, run_audit
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __license__, __version__, __website__
from .demo import run_demo
from .discovery import audit_configs, classify_config, parse_config_file
from .finding_model import _clip
from .fs_helpers import Ctx, mode_str, read_head, safe_stat
from .hardening import hardening_plan
from .render import render_by_category, render_findings, render_mitre, render_report
from .rule_catalog import render_rules, rules_text
from .rules import CATEGORIES
from .save_export import offer_clipboard, offer_export, offer_save
from .severity import SEVERITIES
from .ui import C, ask, color, confirm, err, hint, info, ok, print_header, section, spinner_run, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _need_report() -> Optional[Dict[str, Any]]:
    rep = _LAST.get("report")
    if not rep:
        warn("No audit in this session yet — run option 1-5 first.")
    return rep

def _ask_dir(prompt: str, default: str) -> Optional[str]:
    p = ask(prompt, default).strip().strip("'\"")
    p = os.path.abspath(os.path.expanduser(p))
    if not os.path.exists(p):
        err("Path not found: " + p)
        return None
    if not os.access(p, os.R_OK):
        warn("Path is not readable by this user — results will be partial.")
    return p

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _after(rep: Dict[str, Any], label: str) -> None:
    if not rep["inventory"] and not findings_of(rep) and not rep["stats"]["artifacts_checked"]:
        err("Not graded: no backup setting or command found.")
        return
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, CONFIG.get("min_severity", "info"), verbose=True)
    offer_export(rep, label)

def module_quick() -> None:
    print_header("Quick System Audit — well-known backup locations")
    root = _ask_dir("System root (/, or a mounted image)", "/")
    if not root:
        return
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        hint("Not running as root: /etc/bacula, /root and spool crontabs may be skipped.")
    rep = spinner_run(run_audit, root, None, None, False, False, label="auditing configs")
    _after(rep, "quick")

def module_full() -> None:
    print_header("Full Audit — deep config walk + shared-dir artifact sweep")
    root = _ask_dir("System root", "/")
    if not root:
        return
    extra = ask("Extra artifact dir to scan (blank = none)", "")
    arts = [extra] if extra else None
    warn("A deep walk of '/' can take several minutes. Ctrl-C cancels.")
    rep = spinner_run(run_audit, root, None, arts, True, True, label="full audit")
    _after(rep, "full")

def module_config() -> None:
    print_header("Audit Specific Config File / Directory")
    p = _ask_dir("Config file or directory", str(Path.home()))
    if not p:
        return
    ctx = Ctx("/")
    if os.path.isdir(p):
        audit_configs("/nonexistent-obackup-root", ctx, [p], progress=True)
    else:
        kinds = ["auto", "restic-env", "borg-env", "borgmatic", "rclone", "rsnapshot", "timeshift",
                 "bacula", "bareos", "amanda", "duply", "dejadup", "duplicati", "systemd",
                 "crontab", "crontab-sys", "script"]
        guess = classify_config(p) or "script"
        info("Detected parser: " + guess)
        k = ask("Parser (" + "/".join(kinds) + ")", "auto")
        parse_config_file(ctx, p, None if k == "auto" else k if k in kinds else guess)
        if ctx.configs_parsed == 0:
            parse_config_file(ctx, p, guess)
    _after(build_report(ctx), "config")

def module_artifacts() -> None:
    print_header("Exposed Backup Artifact Scanner")
    p = _ask_dir("Directory to scan", "/tmp")
    if not p:
        return
    root = ask("Offline image root (for /tmp,/backup mapping)", "/")
    root = os.path.abspath(os.path.expanduser(root))
    ctx = Ctx(root)
    spinner_run(scan_artifacts, p, ctx, False, root, label="scanning artifacts")
    _after(build_report(ctx), "artifacts")

def module_inspect() -> None:
    print_header("Inspect Single File")
    p = _ask_dir("File path", "")
    if not p or not os.path.isfile(p):
        err("Not a regular file.")
        return
    st = safe_stat(p)
    head = read_head(p, 1024)
    section("File facts")
    print("  │ Mode    : " + mode_str(st))
    print("  │ Size    : " + _human(st.st_size if st else 0))
    print("  │ Owner   : " + (str(st.st_uid) + ":" + str(st.st_gid) if st else "?"))
    print("  │ Magic   : " + (sniff(head) or "unknown/text"))
    print("  │ Parser  : " + (classify_config(p) or "none"))
    if st:
        print("  │ SHA-256 : " + _sha256(p))
    ctx = Ctx("/")
    parse_config_file(ctx, p)
    scan_artifact(ctx, p, "/")
    rep = build_report(ctx)
    _remember(rep)
    render_findings(rep, "info", verbose=True)
    k = sniff(head)
    if k in ("tar", "zip", "gzip", "bzip2", "xz"):
        names, trunc = list_archive(p, k, ctx)
        section("Archive members (" + str(len(names)) + ("+" if trunc else "") + ")")
        for n in names[:25]:
            print("  │ " + (color(n, C.RED) if _secret_member(n) else color(n, C.DIM)))

def _sha256(p: str) -> str:
    h = hashlib.sha256()
    try:
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unreadable"

def module_view() -> None:
    rep = _need_report()
    if not rep:
        return
    print_header("Review Last Report")
    sev = ask("Minimum severity (" + "/".join(SEVERITIES) + ")", CONFIG.get("min_severity", "info")).lower()
    if sev not in SEVERITIES:
        sev = "info"
    cat = ask("Category filter (blank = all: " + ",".join(c for c in CATEGORIES if c != "inventory") + ")", "")
    if cat and cat in CATEGORIES:
        sub = dict(rep)
        sub["findings"] = [f for f in rep["findings"] if f["category"] == cat]
        render_findings(sub, sev, True)
    else:
        render_findings(rep, sev, True)

def module_mitre() -> None:
    rep = _need_report()
    if rep:
        print_header("ATT&CK / CWE Mapping")
        render_mitre(rep)
        render_by_category(rep)

def module_rules() -> None:
    cat = ask("Category (blank = all)", "")
    render_rules(cat if cat in CATEGORIES else None)
    offer_save(rules_text(), "obackup-rules.txt")

def module_plan() -> None:
    rep = _need_report()
    if not rep:
        return
    print_header("Hardening Plan (review-only shell script)")
    plan = hardening_plan(rep)
    for ln in plan.splitlines()[:80]:
        print("  " + (color(ln, C.DIM) if ln.startswith("#") else color(ln, C.GREEN)))
    if len(plan.splitlines()) > 80:
        info("… truncated on screen; save to view all.")
    offer_save(plan, "obackup-hardening-plan.sh")
    offer_clipboard(plan)

def module_export() -> None:
    rep = _need_report()
    if rep:
        offer_export(rep, "report")

def module_demo() -> None:
    rc = run_demo(True)
    (ok if rc == 0 else err)("Demo exit code " + str(rc))

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OBackup; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "obackup-comparison.html")


def module_settings() -> None:
    print_header("Settings  (" + str(_CONFIG_FILE) + ")")
    keys = list(_DEFAULT_CONFIG)
    while True:
        print()
        for i, k in enumerate(keys, 1):
            v = CONFIG[k]
            vs = ", ".join(v) if isinstance(v, list) else str(v)
            print("  " + color("[" + str(i) + "]", C.GREEN) + " " + k.ljust(20) + " " + color(_clip(vs, 50), C.CYAN))
        print("  " + color("[R]", C.YELLOW) + " reset defaults   " + color("[B]", C.YELLOW) + " back")
        ch = input(color("  [»] Setting to change: ", C.CYAN)).strip().upper()
        if ch in ("B", ""):
            break
        if ch == "R":
            if confirm("Reset all settings to defaults?"):
                CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG); save_config(CONFIG); ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif isinstance(cur, int):
            v = ask(k, str(cur))
            try:
                CONFIG[k] = max(0, int(v))
            except ValueError:
                err("Must be an integer."); continue
        elif isinstance(cur, list):
            v = ask(k + " (comma separated)", ",".join(cur))
            CONFIG[k] = [x.strip() for x in v.split(",") if x.strip()]
        else:
            v = ask(k, str(cur))
            if k == "min_severity" and v not in SEVERITIES:
                err("Must be one of " + ", ".join(SEVERITIES)); continue
            CONFIG[k] = v
        if save_config(CONFIG):
            ok(k + " = " + str(CONFIG[k]))

def module_about() -> None:
    print_header("About OBackup")
    print()
    info("Version : " + __version__ + " — Professional Edition")
    info("Author  : " + __author__)
    info("Website : " + __website__)
    info("License : " + __license__)
    info("Config  : " + str(_CONFIG_FILE))
    print()
    section("Coverage")
    for t in ("restic", "borg / borgmatic", "duplicity / duply", "bacula / bareos", "amanda",
              "rsnapshot", "timeshift", "deja-dup", "duplicati", "rclone", "systemd units",
              "crontabs", "rsync / tar / *dump scripts"):
        print("  │ " + color("•", C.CYAN) + " " + t)
    print()
    hint("OBackup is strictly read-only: it never modifies, moves or deletes backups.")
    hint("Secrets are masked in all output unless mask_secrets is disabled.")
    hint("Audit only systems you own or are authorised to assess.")
