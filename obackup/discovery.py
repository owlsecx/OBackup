from __future__ import annotations
from .deps import Iterable, List, Optional, Tuple, os, re, stat, sys
from .config import CONFIG
from .fs_helpers import Ctx, map_path, read_text, safe_stat, walk
from .parsers import inspect_borg_repo, inspect_restic_repo, parse_amanda, parse_amandapass, parse_bacula, parse_borg_env, parse_borgmatic, parse_crontab, parse_dejadup, parse_duplicati, parse_duply, parse_rclone, parse_restic_env, parse_rsnapshot, parse_shell_script, parse_systemd, parse_timeshift
from .ui import progress_bar
from . import ui

# ═══════════════════════════════════════════════════════════════
# CONFIG DISCOVERY
# ═══════════════════════════════════════════════════════════════

# Well-known system locations (relative to --root)
KNOWN_CONFIG_PATHS: List[Tuple[str, str]] = [
    ("/etc/restic", "restic-dir"), ("/etc/borgmatic", "borgmatic-dir"),
    ("/etc/borgmatic.d", "borgmatic-dir"), ("/etc/rsnapshot.conf", "rsnapshot"),
    ("/etc/timeshift/timeshift.json", "timeshift"), ("/etc/timeshift.json", "timeshift"),
    ("/etc/bacula", "bacula-dir"), ("/etc/bareos", "bareos-dir"),
    ("/etc/amanda", "amanda-dir"), ("/etc/duply", "duply-dir"),
    ("/etc/crontab", "crontab-sys"), ("/etc/cron.d", "cron-dir"),
    ("/etc/cron.daily", "script-dir"), ("/etc/cron.weekly", "script-dir"),
    ("/etc/cron.hourly", "script-dir"), ("/etc/cron.monthly", "script-dir"),
    ("/var/spool/cron", "spool-dir"), ("/var/spool/cron/crontabs", "spool-dir"),
    ("/etc/systemd/system", "systemd-dir"), ("/usr/local/bin", "script-dir"),
    ("/usr/local/sbin", "script-dir"), ("/root", "home"), ("/home", "homes"),
    ("/etc/default", "env-dir"), ("/opt", "script-dir"),
]

def classify_config(path: str) -> Optional[str]:
    """Return a parser key for a path, or None if it is not a backup config."""
    b = os.path.basename(path)
    bl = b.lower()
    pl = path.lower()
    if bl == "rclone.conf":
        return "rclone"
    if bl == "rsnapshot.conf" or (bl.startswith("rsnapshot") and bl.endswith(".conf")):
        return "rsnapshot"
    if bl == "timeshift.json":
        return "timeshift"
    if "/borgmatic" in pl and bl.endswith((".yaml", ".yml")):
        return "borgmatic"
    if bl in ("bacula-dir.conf", "bacula-fd.conf", "bacula-sd.conf", "bconsole.conf"):
        return "bacula"
    if "/bareos" in pl and bl.endswith(".conf"):
        return "bareos"
    if "/bacula" in pl and bl.endswith(".conf"):
        return "bacula"
    if bl == "amanda.conf":
        return "amanda"
    if bl == ".amandapass" or bl == "amandapass":
        return "amandapass"
    if "/duply/" in pl and bl == "conf":
        return "duply"
    if "/.duply/" in pl and bl == "conf":
        return "duply"
    if bl in ("user", "dconf-dump.ini", "deja-dup.ini") or "deja-dup" in bl:
        return "dejadup"
    if bl.endswith(".json") and ("duplicati" in pl or bl.startswith("duplicati")):
        return "duplicati"
    if bl.endswith((".service", ".timer")):
        return "systemd"
    if bl == "crontab" or "/cron.d/" in pl:
        return "crontab-sys"
    if "/spool/cron" in pl or bl.endswith(".cron") or bl == "crontab.txt":
        return "crontab"
    if "/restic" in pl and (bl.endswith((".env", ".conf", ".sh")) or "." not in bl):
        return "restic-env"
    if bl in ("restic.env", ".restic.env", "restic.conf", "restic-env", "backup.env"):
        return "restic-env"
    if bl in ("borg.env", ".borg.env", "borg.conf", "borg-env"):
        return "borg-env"
    if bl.endswith((".sh", ".bash")) or "backup" in bl:
        return "script"
    return None

def _looks_like_script(path: str, text: str) -> bool:
    if path.endswith((".py", ".pl", ".rb", ".js", ".mjs", ".go", ".c", ".md", ".txt", ".html")):
        return False
    first = text.split("\n", 1)[0]
    if first.startswith("#!"):
        return bool(re.search(r"\b(sh|bash|dash|zsh|ksh|ash)\b", first))
    return path.endswith((".sh", ".bash"))

def parse_config_file(ctx: Ctx, path: str, kind: Optional[str] = None) -> None:
    kind = kind or classify_config(path)
    if kind is None:
        return
    st = safe_stat(path, follow=True)
    if st is None or not stat.S_ISREG(st.st_mode):
        return
    if st.st_size > int(CONFIG.get("max_file_mb", 4)) * 1024 * 1024:
        return
    text = read_text(path, ctx)
    if text is None:
        return
    ctx.configs_parsed += 1
    try:
        if kind == "rclone":
            parse_rclone(ctx, path, text)
        elif kind == "rsnapshot":
            parse_rsnapshot(ctx, path, text)
        elif kind == "timeshift":
            parse_timeshift(ctx, path, text)
        elif kind == "borgmatic":
            parse_borgmatic(ctx, path, text)
        elif kind in ("bacula", "bareos"):
            parse_bacula(ctx, path, text, kind)
        elif kind == "amanda":
            parse_amanda(ctx, path, text)
        elif kind == "amandapass":
            parse_amandapass(ctx, path, text)
        elif kind == "duply":
            parse_duply(ctx, path, text)
        elif kind == "dejadup":
            parse_dejadup(ctx, path, text)
        elif kind == "duplicati":
            parse_duplicati(ctx, path, text)
        elif kind == "systemd":
            parse_systemd(ctx, path, text)
        elif kind == "crontab-sys":
            parse_crontab(ctx, path, text, system=True)
        elif kind == "crontab":
            parse_crontab(ctx, path, text, system=False)
        elif kind == "restic-env":
            if _looks_like_script(path, text):
                parse_shell_script(ctx, path, text)
            parse_restic_env(ctx, path, text)
        elif kind == "borg-env":
            parse_borg_env(ctx, path, text)
        elif kind == "script":
            if _looks_like_script(path, text):
                parse_shell_script(ctx, path, text)
                if "RESTIC_" in text:
                    parse_restic_env(ctx, path, text)
                if "BORG_" in text:
                    parse_borg_env(ctx, path, text)
    except Exception as e:
        ctx.skip(path, "parser error " + type(e).__name__ + ": " + str(e)[:60])

def _iter_known(root: str, ctx: Ctx) -> Iterable[Tuple[str, Optional[str]]]:
    for sys_p, kind in KNOWN_CONFIG_PATHS:
        p = map_path(root, sys_p)
        if not os.path.exists(p):
            continue
        if kind in ("homes",):
            try:
                for h in os.scandir(p):
                    if h.is_dir(follow_symlinks=False):
                        yield from _iter_home(h.path, ctx)
            except OSError:
                ctx.skip(p)
            continue
        if kind == "home":
            yield from _iter_home(p, ctx)
            continue
        if os.path.isfile(p):
            yield p, None if kind.endswith("-dir") else kind
            continue
        for f in walk(p, ctx, max_depth=3):
            k = classify_config(f)
            if kind == "script-dir" and k is None:
                k = "script"
            if kind == "spool-dir":
                k = "crontab"
            if kind == "cron-dir":
                k = "crontab-sys"
            if kind == "env-dir":
                b = os.path.basename(f).lower()
                k = "restic-env" if "restic" in b else "borg-env" if "borg" in b else (
                    "script" if "backup" in b else None)
            if kind in ("restic-dir",) and k is None:
                k = "restic-env"
            if kind in ("borgmatic-dir",) and f.endswith((".yaml", ".yml")):
                k = "borgmatic"
            if kind in ("duply-dir",) and os.path.basename(f) == "conf":
                k = "duply"
            if kind in ("bacula-dir",) and f.endswith(".conf"):
                k = "bacula"
            if kind in ("bareos-dir",) and f.endswith(".conf"):
                k = "bareos"
            if kind in ("amanda-dir",) and os.path.basename(f) == "amanda.conf":
                k = "amanda"
            if k:
                yield f, k

def _iter_home(home: str, ctx: Ctx) -> Iterable[Tuple[str, Optional[str]]]:
    cands = [".config/rclone/rclone.conf", ".rclone.conf", ".config/borgmatic/config.yaml",
             ".config/borgmatic.d", ".duply", ".config/restic", ".restic.env", ".borg.env",
             ".amandapass", ".config/Duplicati", ".config/dconf/user.ini", "bin", ".local/bin",
             "backup.sh", "backup", "scripts"]
    for c in cands:
        p = os.path.join(home, c)
        if os.path.isfile(p):
            k = classify_config(p) or ("script" if c in ("backup.sh", "backup") else None)
            if k:
                yield p, k
        elif os.path.isdir(p):
            for f in walk(p, ctx, max_depth=3):
                k = classify_config(f)
                if c == ".config/restic" and k is None:
                    k = "restic-env"
                if k:
                    yield f, k

def audit_configs(root: str, ctx: Ctx, extra: Optional[List[str]] = None,
                  deep: bool = False, progress: bool = False,
                  known: bool = True) -> None:
    """Discover & parse backup configs under root (known paths + optional deep walk)."""
    seen = set()
    todo: List[Tuple[str, Optional[str]]] = []
    for p, k in _iter_known(root, ctx) if known else ():
        if p not in seen:
            seen.add(p); todo.append((p, k))
    for e in extra or []:
        p = os.path.abspath(os.path.expanduser(e))
        if os.path.isdir(p):
            for f in walk(p, ctx):
                k = classify_config(f)
                if k and f not in seen:
                    seen.add(f); todo.append((f, k))
        elif p not in seen:
            seen.add(p); todo.append((p, classify_config(p) or "script"))
    if deep:
        for f in walk(root, ctx):
            ctx.files_seen += 1
            k = classify_config(f)
            if k and f not in seen:
                if k == "script" and not f.endswith((".sh", ".bash")):
                    st = safe_stat(f)
                    if st is None or not (st.st_mode & stat.S_IXUSR):
                        continue
                seen.add(f); todo.append((f, k))
            if os.path.basename(f) == "config" and f not in seen:
                d = os.path.dirname(f)
                if os.path.isdir(os.path.join(d, "data")):
                    inspect_borg_repo(ctx, d)
            if os.path.basename(f) == "config" and os.path.basename(os.path.dirname(f)) != "" and \
                    os.path.isdir(os.path.join(os.path.dirname(f), "keys")):
                inspect_restic_repo(ctx, os.path.dirname(f))
    for i, (p, k) in enumerate(todo, 1):
        if progress and not ui._NO_COLOR:
            sys.stdout.write("\r" + progress_bar(i, len(todo), 26, os.path.basename(p)[:30]) + " " * 8)
            sys.stdout.flush()
        parse_config_file(ctx, p, k)
    if progress and not ui._NO_COLOR and todo:
        sys.stdout.write("\r" + " " * 80 + "\r")
