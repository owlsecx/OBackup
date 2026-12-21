from __future__ import annotations
from .deps import Callable, Dict, List, Optional, Tuple, os, re
from .finding_model import finding
from .fs_helpers import Ctx, check_store, cleartext_url, excludes_cover_secrets, is_remote, loose_perms, map_path, mode_str, safe_stat, same_filesystem, source_covers_secrets, url_has_creds, world_readable

# ═══════════════════════════════════════════════════════════════
# COMMAND-LINE ANALYZER  (shared by scripts, cron, systemd)
# ═══════════════════════════════════════════════════════════════

_BACKUP_CMD_RE = re.compile(
    r"\b(rsync|restic|borg|borgmatic|duplicity|duply|tar|mysqldump|mariadb-dump|pg_dump|"
    r"pg_dumpall|mongodump|rclone|rdiff-backup|rsnapshot|timeshift|dd|dump|cpio|zip|7z|"
    r"bconsole|amdump|deja-dup|duplicati-cli|kopia|bup|sqlite3|xtrabackup|mariabackup|"
    r"redis-cli|etcdctl|ldapsearch|slapcat)\b")

def split_cmd(cmd: str) -> List[str]:
    """Tolerant shlex split — falls back to whitespace on bad quoting."""
    import shlex
    try:
        return shlex.split(cmd, comments=False, posix=True)
    except ValueError:
        return cmd.split()

def _flag_val(tokens: List[str], *names: str) -> List[str]:
    out = []
    for i, t in enumerate(tokens):
        for n in names:
            if t == n and i + 1 < len(tokens):
                out.append(tokens[i + 1])
            elif t.startswith(n + "="):
                out.append(t.split("=", 1)[1])
    return out

def _positional(tokens: List[str], start: int = 1) -> List[str]:
    out = []
    skip = False
    for t in tokens[start:]:
        if skip:
            skip = False
            continue
        if t.startswith("-"):
            if t in ("-e", "--exclude", "--exclude-from", "--password-file", "-f", "--files-from",
                     "--include", "--rsh", "--link-dest", "--backup-dir", "-C", "--directory"):
                skip = True
            continue
        if t in ("|", "&&", ";", "||", ">", ">>", "2>&1"):
            break
        out.append(t)
    return out

def analyze_rsync(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    pos = _positional(toks)
    excludes = _flag_val(toks, "--exclude", "--exclude-from")
    if len(pos) >= 2:
        srcs, dest = pos[:-1], pos[-1]
        if cleartext_url(dest) or any(cleartext_url(s) for s in srcs):
            ctx.add(finding("OBK-NET-001", path, raw, ln, tool,
                            detail="rsync daemon protocol (rsync:// or host::module) is unencrypted"))
        if url_has_creds(dest):
            ctx.add(finding("OBK-CRED-009", path, raw, ln, tool))
        if is_remote(dest) and not cleartext_url(dest):
            ctx.add(finding("OBK-ENC-002", path, raw, ln, tool, severity="low",
                            detail="rsync transfers plaintext files; the remote copy is unencrypted at rest"))
        if not is_remote(dest):
            for s in srcs:
                if is_remote(s):
                    continue
                same = same_filesystem(ctx.root, s, dest)
                if same:
                    ctx.add(finding("OBK-SCOPE-002", path, s + " -> " + dest, ln, tool))
                    break
                if dest.rstrip("/").startswith(s.rstrip("/") + "/") and s.rstrip("/"):
                    ctx.add(finding("OBK-SCOPE-003", path, s + " -> " + dest, ln, tool))
            check_store(ctx, dest, tool, ctx.root)
            if dest.startswith(("/tmp", "/var/tmp", "/dev/shm")):
                ctx.add(finding("OBK-SCOPE-004", path, raw, ln, tool))
        hits = source_covers_secrets(srcs)
        if hits and not excludes_cover_secrets(excludes):
            ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), ln, tool))
        if "--delete" in raw and not ("--link-dest" in raw or "--backup-dir" in raw or "--backup" in toks):
            ctx.add(finding("OBK-RET-003", path, raw, ln, tool))
    if "RSYNC_PASSWORD=" in raw:
        ctx.add(finding("OBK-CRED-005", path, raw, ln, tool))
    for pf in _flag_val(toks, "--password-file"):
        st = safe_stat(map_path(ctx.root, pf), follow=True)
        if st is not None and loose_perms(st):
            ctx.add(finding("OBK-CRED-006", map_path(ctx.root, pf), mode_str(st), 0, tool))
    _ssh_opts(ctx, path, ln, raw, tool)

def _ssh_opts(ctx: Ctx, path: str, ln: int, raw: str, tool: str) -> None:
    low = raw.lower()
    if "stricthostkeychecking=no" in low.replace(" ", "") or "userknownhostsfile=/dev/null" in low:
        ctx.add(finding("OBK-NET-003", path, raw, ln, tool))

def _tar_targets(toks: List[str]) -> Tuple[Optional[str], List[str], List[str]]:
    out_file = None
    excludes = _flag_val(toks, "--exclude", "--exclude-from", "-X")
    srcs: List[str] = []
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ("|", ">", ">>", "&&", ";"):
            break
        if t in ("-f", "--file") and i + 1 < len(toks):
            out_file = toks[i + 1]; i += 2; continue
        if t.startswith("--file="):
            out_file = t.split("=", 1)[1]; i += 1; continue
        if re.match(r"^-?[cxtrzjJvpPhaS]+f$", t) and i + 1 < len(toks):
            out_file = toks[i + 1]; i += 2; continue
        if t in ("-C", "--directory", "--exclude", "-X", "--exclude-from"):
            i += 2; continue
        if t.startswith("-") or re.match(r"^[cxtrzjJvpPhaS]+$", t):
            i += 1; continue
        srcs.append(t)
        i += 1
    return out_file, srcs, excludes

def analyze_tar(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    out, srcs, excludes = _tar_targets(toks)
    if not srcs:
        return
    hits = source_covers_secrets(srcs)
    encrypted = bool(re.search(r"\|\s*(gpg|age|openssl\s+enc|ccrypt|gpg2)\b", raw))
    if hits and not encrypted:
        ctx.add(finding("OBK-ENC-004", path, raw, ln, tool))
    if hits and not excludes_cover_secrets(excludes):
        ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), ln, tool))
    if out and out not in ("-",):
        if out.startswith(("/tmp", "/var/tmp", "/dev/shm")):
            ctx.add(finding("OBK-SCOPE-004", path, raw, ln, tool))
        for s in srcs:
            if same_filesystem(ctx.root, s, os.path.dirname(out) or "/"):
                ctx.add(finding("OBK-SCOPE-002", path, s + " -> " + out, ln, tool, severity="low"))
                break
        if not re.search(r"\$\(date|%[YmdHM]|`date", out) and not ("find" in raw and "-delete" in raw):
            pass

def analyze_dbdump(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    prog = os.path.basename(toks[0]) if toks else ""
    if prog in ("mysqldump", "mariadb-dump", "mysql", "xtrabackup", "mariabackup"):
        for i, t in enumerate(toks):
            if re.match(r"^-p\S+", t) or t.startswith("--password="):
                ctx.add(finding("OBK-CRED-003", path, raw, ln, tool)); break
            if t in ("--password",) and i + 1 < len(toks) and not toks[i + 1].startswith("-"):
                ctx.add(finding("OBK-CRED-003", path, raw, ln, tool)); break
    if re.search(r"\bPGPASSWORD=\S+", raw) or re.search(r"\bMYSQL_PWD=\S+", raw):
        ctx.add(finding("OBK-CRED-003", path, raw, ln, tool))
    if prog == "mongodump" and re.search(r"(--password[= ]\S+|mongodb(\+srv)?://[^:/\s]+:[^@\s]+@)", raw):
        ctx.add(finding("OBK-CRED-003", path, raw, ln, tool))
    if prog == "redis-cli" and re.search(r"\s-a\s+\S+", raw):
        ctx.add(finding("OBK-CRED-003", path, raw, ln, tool))
    m = re.search(r">\s*(\S+)", raw)
    if m:
        dest = m.group(1)
        enc = bool(re.search(r"\|\s*(gpg|age|openssl\s+enc|gpg2)\b", raw))
        if dest.startswith(("/tmp", "/var/tmp", "/dev/shm", "/backup")) and not enc:
            ctx.add(finding("OBK-ART-010", path, raw, ln, tool, severity="medium",
                            detail="dump written in cleartext to a shared/temporary location"))
        elif not enc and not dest.startswith("/dev/null"):
            ctx.add(finding("OBK-ENC-004", path, raw, ln, tool, severity="medium"))

def analyze_restic_cmd(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    repos = _flag_val(toks, "-r", "--repo")
    for r in repos:
        _repo_url_checks(ctx, path, ln, r, raw, tool)
        if not is_remote(r):
            check_store(ctx, r, tool, ctx.root)
    if "--insecure-no-password" in toks:
        ctx.add(finding("OBK-ENC-001", path, raw, ln, tool,
                        detail="restic --insecure-no-password disables repository key protection"))
    if re.search(r"RESTIC_PASSWORD=['\"]?[^\s'\"]+", raw):
        ctx.add(finding("OBK-CRED-001", path, raw, ln, tool))
    for pf in _flag_val(toks, "-p", "--password-file"):
        _check_secret_file(ctx, pf, tool)
    if len(toks) > 1 and "backup" in toks:
        srcs = [t for t in _positional(toks, toks.index("backup") + 1)]
        ex = _flag_val(toks, "--exclude", "-e", "--iexclude", "--exclude-file")
        hits = source_covers_secrets(srcs)
        if hits and not excludes_cover_secrets(ex):
            ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), ln, tool, severity="medium",
                            detail="restic encrypts, but secrets are still restorable by anyone holding the key"))

def analyze_borg_cmd(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    if "init" in toks or "rcreate" in toks or "repo-create" in toks:
        modes = _flag_val(toks, "-e", "--encryption")
        for m in modes:
            if m == "none":
                ctx.add(finding("OBK-ENC-001", path, raw, ln, tool))
            elif m in ("authenticated", "authenticated-blake2"):
                ctx.add(finding("OBK-ENC-003", path, raw, ln, tool))
    if re.search(r"BORG_PASSPHRASE=['\"]?[^\s'\"]+", raw):
        ctx.add(finding("OBK-CRED-001", path, raw, ln, tool))
    for t in toks:
        if "::" in t and not t.startswith("-"):
            repo = t.split("::", 1)[0]
            if repo:
                _repo_url_checks(ctx, path, ln, repo, raw, tool)
                if not is_remote(repo):
                    check_store(ctx, repo, tool, ctx.root)
    if "create" in toks:
        idx = toks.index("create")
        pos = [t for t in _positional(toks, idx + 1) if "::" not in t]
        ex = _flag_val(toks, "--exclude", "-e", "--exclude-from", "--pattern")
        hits = source_covers_secrets(pos)
        if hits and not excludes_cover_secrets(ex):
            ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), ln, tool, severity="medium"))

def analyze_duplicity_cmd(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    if "--no-encryption" in toks:
        ctx.add(finding("OBK-ENC-001", path, raw, ln, tool))
    if re.search(r"\bPASSPHRASE=['\"]?[^\s'\"]+", raw) or re.search(r"\bSIGN_PASSPHRASE=\S+", raw):
        ctx.add(finding("OBK-CRED-001", path, raw, ln, tool))
    for t in toks:
        if re.match(r"^[a-z0-9+]+://", t, re.I):
            _repo_url_checks(ctx, path, ln, t, raw, tool)
    if "remove-older-than" not in raw and "remove-all-but-n-full" not in raw and \
            ("full" in toks or "incr" in toks or len(toks) > 2):
        pass
    if "--gpg-options" in raw and re.search(r"--cipher-algo[= ](cast5|3des|idea|blowfish)", raw, re.I):
        ctx.add(finding("OBK-ENC-003", path, raw, ln, tool))

def analyze_rclone_cmd(ctx: Ctx, path: str, ln: int, toks: List[str], raw: str, tool: str) -> None:
    if "RCLONE_CONFIG_PASS=" in raw and re.search(r"RCLONE_CONFIG_PASS=['\"]?[^\s'\"$]+", raw):
        ctx.add(finding("OBK-CRED-001", path, raw, ln, tool))
    if re.search(r"--(s3-secret-access-key|azureblob-key|b2-key|swift-key)[= ]\S+", raw):
        ctx.add(finding("OBK-CRED-002", path, raw, ln, tool))
    if "sync" in toks and "--backup-dir" not in raw:
        ctx.add(finding("OBK-RET-003", path, raw, ln, tool, severity="low",
                        detail="rclone sync mirrors deletions to the remote"))

def _repo_url_checks(ctx: Ctx, path: str, ln: int, repo: str, raw: str, tool: str) -> None:
    if cleartext_url(repo):
        ctx.add(finding("OBK-NET-001", path, repo, ln, tool))
    if url_has_creds(repo):
        ctx.add(finding("OBK-CRED-009", path, repo, ln, tool))

def _check_secret_file(ctx: Ctx, pf: str, tool: str) -> None:
    p = map_path(ctx.root, os.path.expanduser(pf.strip("'\"")))
    st = safe_stat(p, follow=True)
    if st is not None and loose_perms(st):
        ctx.add(finding("OBK-CRED-006", p, mode_str(st), 0, tool,
                        severity="critical" if world_readable(st) else "high"))

_CMD_DISPATCH: Dict[str, Callable[..., None]] = {
    "rsync": analyze_rsync, "tar": analyze_tar, "mysqldump": analyze_dbdump,
    "mariadb-dump": analyze_dbdump, "pg_dump": analyze_dbdump, "pg_dumpall": analyze_dbdump,
    "mongodump": analyze_dbdump, "xtrabackup": analyze_dbdump, "mariabackup": analyze_dbdump,
    "redis-cli": analyze_dbdump, "restic": analyze_restic_cmd, "borg": analyze_borg_cmd,
    "duplicity": analyze_duplicity_cmd, "rclone": analyze_rclone_cmd,
}

def _segments(cmd: str) -> List[str]:
    """Split a shell line into pipeline/sequence segments, keeping env prefixes."""
    parts = re.split(r"\s*(?:&&|\|\||;)\s*", cmd)
    return [p for p in parts if p.strip()]

def analyze_command(ctx: Ctx, path: str, ln: int, cmd: str, tool: str = "script") -> bool:
    """Analyze one shell command line. Returns True if a backup command was recognised."""
    if not _BACKUP_CMD_RE.search(cmd):
        return False
    found = False
    for seg in _segments(cmd):
        toks = split_cmd(seg)
        # drop env assignments / sudo / nice / ionice wrappers
        while toks and (re.match(r"^[A-Z_][A-Z0-9_]*=", toks[0]) or
                        toks[0] in ("sudo", "nice", "ionice", "exec", "nohup", "time", "env",
                                    "flock", "-n", "-c3", "-n19", "timeout")):
            toks = toks[1:]
        if not toks:
            continue
        prog = os.path.basename(toks[0])
        fn = _CMD_DISPATCH.get(prog)
        if fn is None:
            continue
        found = True
        try:
            fn(ctx, path, ln, toks, seg if prog not in ("mysqldump", "pg_dump", "mariadb-dump",
                                                        "pg_dumpall", "tar") else cmd, tool)
        except Exception as e:     # tolerant: never let one weird line stop the audit
            ctx.skip(path + ":" + str(ln), "parser error " + type(e).__name__)
    _ssh_opts(ctx, path, ln, cmd, tool)
    if re.search(r"\b(restic|borg|duplicity)\b.*\s-v{1,3}\b.*>>?\s*/tmp/", cmd):
        ctx.add(finding("OBK-SCHED-001", path, cmd, ln, tool))
    return found

def _join_continuations(text: str) -> List[Tuple[int, str]]:
    """Join backslash-continued lines; return (first_line_no, logical_line)."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for i, line in enumerate(text.splitlines(), 1):
        s = line.rstrip()
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out
