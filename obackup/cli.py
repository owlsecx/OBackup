from __future__ import annotations
from .deps import List, Optional, Path, argparse, json, os, sys, traceback
from .audit import filter_findings, run_audit
from .config import CONFIG
from .constants import __version__, __website__
from .demo import run_demo
from .exports import EXPORTERS
from .hardening import hardening_plan
from .menu import main_menu
from .render import render_findings, render_report, render_summary
from .rule_catalog import render_rules, rules_text
from .rules import RULES
from .severity import SEVERITIES
from .ui import C, color, spinner_run
from . import ui

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OBackup --root /                          audit well-known backup configs
  OBackup --scan full --root /mnt/image     deep offline audit of a mounted image
  OBackup --config ~/.config/rclone/rclone.conf
  OBackup --scan-artifacts /var/backups --min-severity medium
  OBackup --root / --sarif out.sarif --fail-on high      CI gate (exit 2)
  OBackup --list-rules
  OBackup --demo                            self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo detection missed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OBackup", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OBackup — offline backup configuration & exposure auditor (read-only)")
    parser.add_argument("--root", metavar="DIR", help="system root to audit (default /; or a mounted image)")
    parser.add_argument("--config", metavar="FILE", action="append", default=[],
                        help="audit a specific backup config file/dir (repeatable)")
    parser.add_argument("--scan-artifacts", metavar="DIR", action="append", default=[],
                        help="scan DIR for exposed backup artifacts (repeatable)")
    parser.add_argument("--scan", choices=["quick", "full"],
                        help="quick = known config paths; full = deep walk + shared-dir sweep")
    parser.add_argument("--min-severity", choices=SEVERITIES, default=None,
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], metavar="SEV",
                        help="exit 2 if any finding >= SEV (critical|high|medium|low)")
    parser.add_argument("--format", choices=list(EXPORTERS), help="format for -o / stdout")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    for k in EXPORTERS:
        parser.add_argument("--" + k, metavar="FILE", help="also write " + k.upper() + " report to FILE")
    parser.add_argument("--plan", metavar="FILE", nargs="?", const="-",
                        help="emit review-only hardening plan (stdout or FILE)")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--demo", action="store_true", help="run built-in self-test")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--no-mask", action="store_true", help="show secrets unmasked (careful!)")
    parser.add_argument("--no-archives", action="store_true", help="do not list archive members")
    parser.add_argument("--max-depth", type=int, help="directory recursion limit")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary + findings only (no details)")
    parser.add_argument("--version", action="version",
                        version=f"OBackup {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        ui._NO_COLOR = True
    if args.no_mask:
        CONFIG["mask_secrets"] = False
    if args.no_archives:
        CONFIG["inspect_archives"] = False
    if args.max_depth is not None:
        CONFIG["max_depth"] = max(1, min(64, args.max_depth))
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    if min_sev not in SEVERITIES:
        min_sev = "info"

    if args.list_rules:
        if args.format == "json":
            return _emit(json.dumps(RULES, indent=2), args.output)
        if args.output:
            return _emit(rules_text(), args.output)
        render_rules()
        return 0
    if args.demo:
        return run_demo(verbose=True)

    if not (args.root or args.config or args.scan_artifacts or args.scan):
        parser.print_help()
        return 0
    root = args.root or "/"
    if not os.path.isdir(os.path.expanduser(root)):
        print(f"[ERROR] root is not a directory: {root}", file=sys.stderr)
        return 1
    full = args.scan == "full"
    interactive = sys.stdout.isatty() and not args.output and not args.format
    try:
        if interactive:
            rep = spinner_run(run_audit, root, args.config, args.scan_artifacts, full, full,
                              label="auditing")
        else:
            rep = run_audit(root, args.config, args.scan_artifacts, full, full)
    except Exception as e:
        print(f"[ERROR] audit failed: {e}", file=sys.stderr)
        return 1

    rc = 0
    for k, (fn, _ext) in EXPORTERS.items():
        dest = getattr(args, k)
        if dest:
            rc |= _emit(fn(rep, min_sev), dest)
    if args.plan:
        rc |= _emit(hardening_plan(rep), None if args.plan == "-" else args.plan)
    if args.format or args.output:
        fn = EXPORTERS[args.format or "txt"][0]
        rc |= _emit(fn(rep, min_sev), args.output)
    elif not args.plan:
        if args.quiet:
            render_summary(rep)
            render_findings(rep, min_sev, verbose=False)
        else:
            render_report(rep, min_sev, verbose=True)
    if rc:
        return 1
    if args.fail_on:
        bad = [f for f in filter_findings(rep["findings"], args.fail_on)]
        if bad:
            print(f"[FAIL] {len(bad)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 2
    return 0
