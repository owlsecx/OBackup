from __future__ import annotations
from .deps import Dict, List, Optional, Tuple, configparser, json, os, re
from .commands import _BACKUP_CMD_RE, _check_secret_file, _join_continuations, _repo_url_checks, _ssh_opts, analyze_command
from .config import CONFIG
from .finding_model import finding
from .fs_helpers import Ctx, check_perm_finding, check_store, cleartext_url, excludes_cover_secrets, is_remote, map_path, read_text, same_filesystem, source_covers_secrets

# ═══════════════════════════════════════════════════════════════
# TOOL-SPECIFIC CONFIG PARSERS  (tolerant, best-effort)
# ═══════════════════════════════════════════════════════════════

_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")

def parse_env(text: str) -> Dict[str, Tuple[int, str]]:
    """Parse KEY=VALUE / export KEY=VALUE files (systemd EnvironmentFile, .env, shell)."""
    out: Dict[str, Tuple[int, str]] = {}
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = _ENV_LINE_RE.match(s)
        if m:
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            out[m.group(1)] = (i, v)
    return out

def _is_literal_secret(v: str) -> bool:
    v = (v or "").strip().strip("'\"")
    if not v or v.startswith(("$", "`")) or v in ("changeme", "xxx", "<password>", "''", '""'):
        return bool(v) and v == "changeme"
    if re.match(r"^\$\(.*\)$", v):
        return False
    return True

def _generic_backup_script(ctx: Ctx, path: str, text: str, tool: str) -> None:
    """Shared: walk logical lines, analyze commands, then whole-file retention checks."""
    had_restic = had_borg = had_dup = had_dump = False
    has_prune = has_check = False
    for ln, line in _join_continuations(text):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        analyze_command(ctx, path, ln, s, tool)
        if re.search(r"\brestic\b.*\bbackup\b", s): had_restic = True
        if re.search(r"\bborg\b.*\bcreate\b", s): had_borg = True
        if re.search(r"\bduplicity\b", s) and not re.search(r"remove-", s): had_dup = True
        if re.search(r"\b(mysqldump|pg_dump|pg_dumpall|mongodump)\b.*>", s) or \
                (re.search(r"\btar\b.*-[a-z]*f", s) and re.search(r"(?i)backup|bak|dump|snapshot|/etc|/home", s)):
            had_dump = True
        if re.search(r"\b(forget|prune|remove-older-than|remove-all-but|compact)\b", s): has_prune = True
        if re.search(r"find\b.*(-mtime|-mmin).*(-delete|-exec\s+rm)", s) or re.search(r"\blogrotate\b|\bsavelog\b", s):
            has_prune = True
        if re.search(r"\b(restic|borg)\b.*\bcheck\b|\bduplicity\b.*\bverify\b", s): has_check = True
        for m in re.finditer(r"\b(RESTIC_PASSWORD|BORG_PASSPHRASE|PASSPHRASE|RCLONE_CONFIG_PASS|"
                             r"AWS_SECRET_ACCESS_KEY|B2_ACCOUNT_KEY|AZURE_ACCOUNT_KEY)=(\S+)", s):
            if _is_literal_secret(m.group(2)) and "export" in s.split(m.group(1))[0] + "export":
                rid = "OBK-CRED-002" if m.group(1).startswith(("AWS", "B2", "AZURE")) else "OBK-CRED-001"
                ctx.add(finding(rid, path, s, ln, tool))
        if "-----BEGIN" in s and "PRIVATE KEY" in s:
            ctx.add(finding("OBK-CRED-007", path, "inline private key", ln, tool))
    if (had_restic or had_borg or had_dup or had_dump) and not has_prune:
        ctx.add(finding("OBK-RET-001", path, "no forget/prune/remove-older-than/find -delete", 0, tool))
    if (had_restic or had_borg) and not has_check:
        ctx.add(finding("OBK-SCHED-002", path, "no restic/borg check step", 0, tool))

_STRONG_BACKUP_RE = re.compile(r"\b(rsync|restic|borg|borgmatic|duplicity|duply|mysqldump|mariadb-dump|"
                               r"pg_dump|pg_dumpall|mongodump|rclone|rdiff-backup|rsnapshot|xtrabackup|"
                               r"mariabackup|kopia|bup)\b")

def parse_shell_script(ctx: Ctx, path: str, text: str) -> None:
    if not _STRONG_BACKUP_RE.search(text) and not (
            _BACKUP_CMD_RE.search(text) and re.search(r"(?i)backup", os.path.basename(path) + text[:2000])):
        return
    ctx.inv("script", path)
    _generic_backup_script(ctx, path, text, "script")
    check_perm_finding(ctx, path, "script", False, _text_has_secret(text))

def _text_has_secret(text: str) -> bool:
    return bool(re.search(r"(?i)(password|passphrase|secret|access_key|account_key)\s*[=:]\s*['\"]?[^\s'\"$]{3,}", text)
                or re.search(r"\s-p[^\s'\"]{3,}", text) or "PRIVATE KEY-----" in text)

# ── restic ──
def parse_restic_env(ctx: Ctx, path: str, text: str) -> None:
    env = parse_env(text)
    if not any(k.startswith("RESTIC_") for k in env):
        return
    ctx.inv("restic", path, repo=env.get("RESTIC_REPOSITORY", (0, ""))[1])
    secret = False
    if "RESTIC_PASSWORD" in env and _is_literal_secret(env["RESTIC_PASSWORD"][1]):
        ln, v = env["RESTIC_PASSWORD"]
        ctx.add(finding("OBK-CRED-001", path, "RESTIC_PASSWORD=" + v, ln, "restic"))
        secret = True
    if "RESTIC_PASSWORD_FILE" in env:
        _check_secret_file(ctx, env["RESTIC_PASSWORD_FILE"][1], "restic")
    if "RESTIC_REPOSITORY" in env:
        ln, repo = env["RESTIC_REPOSITORY"]
        _repo_url_checks(ctx, path, ln, repo, repo, "restic")
        if not is_remote(repo):
            check_store(ctx, repo, "restic", ctx.root)
    for k in ("AWS_SECRET_ACCESS_KEY", "B2_ACCOUNT_KEY", "AZURE_ACCOUNT_KEY", "GOOGLE_APPLICATION_CREDENTIALS_JSON",
              "OS_PASSWORD", "ST_KEY"):
        if k in env and _is_literal_secret(env[k][1]):
            ln, v = env[k]
            ctx.add(finding("OBK-CRED-002", path, k + "=" + v, ln, "restic"))
            secret = True
    if "AWS_ACCESS_KEY_ID" in env and "AWS_SECRET_ACCESS_KEY" not in env:
        pass
    check_perm_finding(ctx, path, "restic", True, secret)

# ── borg / borgmatic ──
def parse_borgmatic(ctx: Ctx, path: str, text: str) -> None:
    """Minimal YAML-ish reader good enough for borgmatic configs."""
    ctx.inv("borgmatic", path)
    secret = False
    sources: List[str] = []
    excludes: List[str] = []
    repos: List[str] = []
    keep = False
    has_check = False
    enc_cmd = False
    cur_list = ""
    for i, line in enumerate(text.splitlines(), 1):
        raw = line.rstrip()
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z_]+)\s*:\s*(.*)$", s)
        if m:
            key, val = m.group(1), m.group(2).strip().strip("'\"")
            cur_list = key if not val else ""
            if key == "encryption_passphrase" and val:
                ctx.add(finding("OBK-CRED-001", path, s, i, "borgmatic")); secret = True
            elif key == "encryption_passcommand":
                enc_cmd = True
            elif key.startswith("keep_") and val and val not in ("0",):
                keep = True
            elif key in ("checks", "consistency"):
                has_check = True
            elif key == "path" and val:
                repos.append(val)
            elif key == "ssh_command" and val:
                _ssh_opts(ctx, path, i, val, "borgmatic")
            continue
        m2 = re.match(r"^-\s*(?:path\s*:\s*)?(.+)$", s)
        if m2:
            item = m2.group(1).strip().strip("'\"")
            if cur_list == "source_directories":
                sources.append(item)
            elif cur_list in ("exclude_patterns", "exclude_from", "patterns"):
                excludes.append(item)
            elif cur_list == "repositories":
                repos.append(item)
            elif cur_list in ("checks",):
                has_check = True
    for r in repos:
        _repo_url_checks(ctx, path, 0, r, r, "borgmatic")
        if not is_remote(r):
            check_store(ctx, r, "borgmatic", ctx.root)
    hits = source_covers_secrets(sources)
    if hits and not excludes_cover_secrets(excludes):
        ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), 0, "borgmatic", severity="medium"))
    if not keep:
        ctx.add(finding("OBK-RET-001", path, "no keep_* retention options", 0, "borgmatic"))
    if not has_check:
        ctx.add(finding("OBK-SCHED-002", path, "no checks: section", 0, "borgmatic"))
    for s in sources:
        for r in repos:
            if not is_remote(r) and same_filesystem(ctx.root, s, r):
                ctx.add(finding("OBK-SCOPE-002", path, s + " -> " + r, 0, "borgmatic"))
                break
    check_perm_finding(ctx, path, "borgmatic", True, secret)

def parse_borg_env(ctx: Ctx, path: str, text: str) -> None:
    env = parse_env(text)
    if not any(k.startswith("BORG_") for k in env):
        return
    ctx.inv("borg", path, repo=env.get("BORG_REPO", (0, ""))[1])
    secret = False
    if "BORG_PASSPHRASE" in env and _is_literal_secret(env["BORG_PASSPHRASE"][1]):
        ln, v = env["BORG_PASSPHRASE"]
        ctx.add(finding("OBK-CRED-001", path, "BORG_PASSPHRASE=" + v, ln, "borg")); secret = True
    if "BORG_REPO" in env:
        ln, repo = env["BORG_REPO"]
        _repo_url_checks(ctx, path, ln, repo, repo, "borg")
        if not is_remote(repo):
            check_store(ctx, repo, "borg", ctx.root)
    if "BORG_RSH" in env:
        _ssh_opts(ctx, path, env["BORG_RSH"][0], env["BORG_RSH"][1], "borg")
    if env.get("BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK", (0, ""))[1].lower() == "yes":
        ctx.add(finding("OBK-ENC-001", path, "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=yes",
                        env["BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK"][0], "borg"))
    check_perm_finding(ctx, path, "borg", True, secret)

def inspect_borg_repo(ctx: Ctx, repo_dir: str) -> None:
    """A directory containing a borg 'config' file with [repository] section."""
    cfgp = os.path.join(repo_dir, "config")
    text = read_text(cfgp, ctx)
    if not text or "[repository]" not in text:
        return
    ctx.inv("borg-repo", repo_dir)
    if not re.search(r"^\s*key\s*=", text, re.M) and not os.path.exists(os.path.join(repo_dir, "keys")):
        ctx.add(finding("OBK-ENC-001", repo_dir, "borg repository has no key (encryption none?)",
                        0, "borg", severity="medium"))
    check_store(ctx, repo_dir, "borg", "/")

def inspect_restic_repo(ctx: Ctx, repo_dir: str) -> None:
    if not (os.path.isdir(os.path.join(repo_dir, "keys")) and os.path.isdir(os.path.join(repo_dir, "data"))):
        return
    ctx.inv("restic-repo", repo_dir)
    check_store(ctx, repo_dir, "restic", "/")

# ── duplicity / duply ──
def parse_duply(ctx: Ctx, path: str, text: str) -> None:
    env = parse_env(text)
    ctx.inv("duply", path, target=env.get("TARGET", (0, ""))[1])
    secret = False
    gpg_key = env.get("GPG_KEY", (0, ""))[1]
    gpg_pw = env.get("GPG_PW", (0, ""))[1]
    if gpg_key.lower() == "disabled":
        ctx.add(finding("OBK-ENC-001", path, "GPG_KEY='disabled'", env["GPG_KEY"][0], "duply"))
    if gpg_pw and _is_literal_secret(gpg_pw) and gpg_pw != "_GPG_PASSWORD_":
        ctx.add(finding("OBK-CRED-001", path, "GPG_PW=" + gpg_pw, env["GPG_PW"][0], "duply")); secret = True
    tgt = env.get("TARGET", (0, ""))[1]
    if tgt:
        _repo_url_checks(ctx, path, env["TARGET"][0], tgt, tgt, "duply")
    for k in ("TARGET_PASS", "AWS_SECRET_ACCESS_KEY", "FTP_PASSWORD"):
        if k in env and _is_literal_secret(env[k][1]):
            ctx.add(finding("OBK-CRED-002" if "AWS" in k else "OBK-CRED-001", path,
                            k + "=" + env[k][1], env[k][0], "duply")); secret = True
    if "MAX_AGE" not in env and "MAX_FULL_BACKUPS" not in env and "MAX_FULLBKP_AGE" not in env:
        ctx.add(finding("OBK-RET-001", path, "no MAX_AGE / MAX_FULL_BACKUPS", 0, "duply"))
    src = env.get("SOURCE", (0, ""))[1]
    if src and source_covers_secrets([src]):
        exf = os.path.join(os.path.dirname(path), "exclude")
        ex = read_text(exf) or ""
        if not excludes_cover_secrets(ex.splitlines()):
            ctx.add(finding("OBK-SCOPE-001", path, "SOURCE=" + src, env["SOURCE"][0], "duply",
                            severity="medium"))
    m = re.search(r"--cipher-algo[= ](\w+)", env.get("GPG_OPTS", (0, ""))[1])
    if m and m.group(1).lower() in ("cast5", "3des", "idea", "blowfish"):
        ctx.add(finding("OBK-ENC-003", path, m.group(0), env["GPG_OPTS"][0], "duply"))
    check_perm_finding(ctx, path, "duply", True, secret)

# ── rclone ──
_RCLONE_CLOUD = {"s3", "b2", "azureblob", "drive", "dropbox", "onedrive", "gcs",
                 "google cloud storage", "swift", "box", "pcloud", "mega", "sftp", "ftp",
                 "webdav", "http", "storj", "wasabi", "koofr", "seafile", "sharefile",
                 "jottacloud", "yandex", "qingstor", "oracleobjectstorage", "hidrive"}

def parse_rclone(ctx: Ctx, path: str, text: str) -> None:
    if text.lstrip().startswith("# Encrypted rclone configuration"):
        ctx.inv("rclone", path, encrypted=True)
        check_perm_finding(ctx, path, "rclone", True, False)
        return
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(text)
    except (configparser.Error, ValueError):
        # fall back to a crude section scanner
        cp = configparser.RawConfigParser(strict=False, interpolation=None)
        cleaned = "\n".join(l for l in text.splitlines() if "=" in l or l.strip().startswith("["))
        try:
            cp.read_string(cleaned)
        except (configparser.Error, ValueError):
            ctx.skip(path, "malformed rclone.conf")
            return
    lines = text.splitlines()
    def _ln(key: str, sect: str) -> int:
        in_s = False
        for i, l in enumerate(lines, 1):
            if l.strip() == "[" + sect + "]":
                in_s = True; continue
            if in_s and l.strip().startswith("["):
                break
            if in_s and l.split("=", 1)[0].strip() == key:
                return i
        return 0
    remotes = {s: dict(cp.items(s)) for s in cp.sections()}
    ctx.inv("rclone", path, remotes=list(remotes))
    wrapped = set()
    for name, kv in remotes.items():
        if kv.get("type", "").lower() in ("crypt", "chunker", "compress", "union", "combine", "alias"):
            tgt = kv.get("remote", "")
            wrapped.add(tgt.split(":", 1)[0])
    secret = False
    for name, kv in remotes.items():
        t = kv.get("type", "").lower()
        for k in ("secret_access_key", "access_key_id", "key", "account_key", "sas_url",
                  "client_secret", "token", "service_account_credentials", "api_key",
                  "application_key", "password", "auth_token"):
            v = kv.get(k, "")
            if not v:
                continue
            if k == "access_key_id" and kv.get("secret_access_key"):
                continue
            if t == "crypt":
                continue
            secret = True
            rid = "OBK-CRED-002"
            ev = "[" + name + "] " + k + " = " + v
            if k == "token":
                ev = "[" + name + "] token = {oauth token…}"
            ctx.add(finding(rid, path, ev, _ln(k, name), "rclone"))
            break
        if kv.get("env_auth", "").lower() == "true":
            pass
        for k in ("pass", "password", "password2"):
            if kv.get(k) and t in ("crypt", "sftp", "ftp", "webdav", "smb", "mega", "seafile"):
                ctx.add(finding("OBK-CRED-008", path, "[" + name + "] " + k + " = <obscured>",
                                _ln(k, name), "rclone"))
                secret = True
        if t in _RCLONE_CLOUD and t not in ("sftp",) and name not in wrapped:
            ctx.add(finding("OBK-ENC-006", path, "[" + name + "] type = " + t, _ln("type", name), "rclone"))
        if t in ("ftp",) and kv.get("tls", "").lower() != "true" and kv.get("explicit_tls", "").lower() != "true":
            ctx.add(finding("OBK-NET-001", path, "[" + name + "] ftp without TLS", _ln("type", name), "rclone"))
        if t in ("webdav", "http") and kv.get("url", "").lower().startswith("http://"):
            ctx.add(finding("OBK-NET-001", path, "[" + name + "] url = " + kv["url"], _ln("url", name), "rclone"))
        if t == "s3" and kv.get("endpoint", "").lower().startswith("http://"):
            ctx.add(finding("OBK-NET-001", path, "[" + name + "] endpoint = " + kv["endpoint"],
                            _ln("endpoint", name), "rclone"))
        if t == "crypt" and kv.get("filename_encryption", "").lower() == "off":
            ctx.add(finding("OBK-ENC-003", path, "[" + name + "] filename_encryption = off",
                            _ln("filename_encryption", name), "rclone", severity="low"))
    check_perm_finding(ctx, path, "rclone", True, secret)

# ── rsnapshot ──
def parse_rsnapshot(ctx: Ctx, path: str, text: str) -> None:
    ctx.inv("rsnapshot", path)
    root_dir = ""
    retains: List[Tuple[str, int]] = []
    sources: List[Tuple[int, str, str]] = []
    excludes: List[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = [p for p in re.split(r"\t+", line.strip()) if p]
        if len(parts) == 1:
            parts = line.split()
        key = parts[0]
        if key == "snapshot_root" and len(parts) > 1:
            root_dir = parts[1]
        elif key in ("retain", "interval") and len(parts) > 2:
            try:
                retains.append((parts[1], int(parts[2])))
            except ValueError:
                pass
        elif key == "backup" and len(parts) > 2:
            sources.append((i, parts[1], parts[2]))
        elif key == "exclude" and len(parts) > 1:
            excludes.append(parts[1])
        elif key == "exclude_file" and len(parts) > 1:
            ex = read_text(map_path(ctx.root, parts[1])) or ""
            excludes.extend(ex.splitlines())
        elif key == "ssh_args" and len(parts) > 1:
            _ssh_opts(ctx, path, i, parts[1], "rsnapshot")
        elif key == "backup_script" and len(parts) > 1:
            analyze_command(ctx, path, i, parts[1], "rsnapshot")
    if not retains:
        ctx.add(finding("OBK-RET-001", path, "no retain/interval lines", 0, "rsnapshot"))
    else:
        if all(n <= 1 for _, n in retains):
            ctx.add(finding("OBK-RET-003", path, " ".join(a + "=" + str(b) for a, b in retains), 0, "rsnapshot"))
        total = sum(n for _, n in retains)
        if total > 400:
            ctx.add(finding("OBK-RET-002", path, "total retained snapshots " + str(total), 0, "rsnapshot"))
    if root_dir:
        check_store(ctx, root_dir, "rsnapshot", ctx.root)
        ctx.add(finding("OBK-ENC-007", path, "snapshot_root " + root_dir, 0, "rsnapshot"))
    srcs = [s for _, s, _ in sources if not is_remote(s)]
    hits = source_covers_secrets(srcs)
    if hits and not excludes_cover_secrets(excludes):
        ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), 0, "rsnapshot"))
    for ln, s, _ in sources:
        if is_remote(s):
            if cleartext_url(s):
                ctx.add(finding("OBK-NET-001", path, s, ln, "rsnapshot"))
            continue
        if root_dir and same_filesystem(ctx.root, s, root_dir):
            ctx.add(finding("OBK-SCOPE-002", path, s + " -> " + root_dir, ln, "rsnapshot"))
            break
    check_perm_finding(ctx, path, "rsnapshot", True, False)

# ── timeshift ──
def parse_timeshift(ctx: Ctx, path: str, text: str) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        ctx.skip(path, "malformed timeshift.json")
        return
    if not isinstance(data, dict):
        return
    ctx.inv("timeshift", path, mode="btrfs" if str(data.get("btrfs_mode", "")).lower() == "true" else "rsync")
    counts = {k: data.get(k) for k in ("count_monthly", "count_weekly", "count_daily",
                                       "count_hourly", "count_boot")}
    enabled = {k: str(data.get(k.replace("count", "schedule"), "false")).lower() == "true" for k in counts}
    if not any(enabled.values()):
        ctx.add(finding("OBK-RET-001", path, "no schedule_* enabled (manual snapshots never rotated)",
                        0, "timeshift", severity="low"))
    excl = data.get("exclude", []) or []
    if isinstance(excl, list):
        include_home = any(str(x).startswith("+") and "/home" in str(x) for x in excl) or \
            str(data.get("include_btrfs_home_for_backup", "false")).lower() == "true"
        if include_home and not excludes_cover_secrets([str(x) for x in excl]):
            ctx.add(finding("OBK-SCOPE-001", path, "home directories included", 0, "timeshift",
                            severity="medium"))
    ctx.add(finding("OBK-ENC-007", path, "backup_device_uuid " + str(data.get("backup_device_uuid", "?")),
                    0, "timeshift"))
    if not data.get("backup_device_uuid") or data.get("backup_device_uuid") == data.get("parent_device_uuid"):
        ctx.add(finding("OBK-SCOPE-002", path, "snapshot device equals system device", 0, "timeshift",
                        severity="low"))
    check_perm_finding(ctx, path, "timeshift", False, False)

# ── deja-dup (dconf dump / gsettings ini) ──
def parse_dejadup(ctx: Ctx, path: str, text: str) -> None:
    if "deja-dup" not in text and "org/gnome/deja-dup" not in text:
        return
    ctx.inv("deja-dup", path)
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(text)
    except (configparser.Error, ValueError):
        ctx.skip(path, "malformed dconf dump")
        return
    sect = next((s for s in cp.sections() if s.rstrip("/").endswith("deja-dup")), None)
    if not sect:
        return
    kv = dict(cp.items(sect))
    if kv.get("encrypt", "true").lower() not in ("true", "'true'"):
        ctx.add(finding("OBK-ENC-008", path, "encrypt=" + kv.get("encrypt", ""), 0, "deja-dup"))
    keep = kv.get("delete-after", "")
    if keep.strip() in ("0",):
        ctx.add(finding("OBK-RET-001", path, "delete-after=0 (keep forever)", 0, "deja-dup"))
    elif keep.strip().isdigit() and int(keep) > int(CONFIG.get("retention_days_max", 3650)):
        ctx.add(finding("OBK-RET-002", path, "delete-after=" + keep, 0, "deja-dup"))
    for s in cp.sections():
        if s.endswith("/remote") or s.endswith("/drive") or s.endswith("/local"):
            u = dict(cp.items(s)).get("uri", "") or dict(cp.items(s)).get("folder", "")
            if u.strip("'").lower().startswith(("ftp://", "dav://", "http://")):
                ctx.add(finding("OBK-NET-001", path, u, 0, "deja-dup"))
    inc = kv.get("include-list", "")
    exc = kv.get("exclude-list", "")
    if ("$HOME" in inc or "/home" in inc or "/root" in inc) and not excludes_cover_secrets([exc]):
        ctx.add(finding("OBK-SCOPE-001", path, "include-list=" + inc, 0, "deja-dup", severity="medium"))

# ── duplicati JSON export ──
def parse_duplicati(ctx: Ctx, path: str, text: str) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not isinstance(data, dict) or "Backup" not in data:
        return
    b = data.get("Backup") or {}
    if not isinstance(b, dict):
        return
    ctx.inv("duplicati", path, name=b.get("Name", ""))
    url = str(b.get("TargetURL", ""))
    settings = {}
    for s in b.get("Settings", []) or []:
        if isinstance(s, dict):
            settings[str(s.get("Name", "")).lstrip("-")] = str(s.get("Value", ""))
    secret = False
    if settings.get("no-encryption", "").lower() == "true" or settings.get("encryption-module", "x") == "":
        ctx.add(finding("OBK-ENC-008", path, "no-encryption=true", 0, "duplicati"))
    if settings.get("passphrase"):
        ctx.add(finding("OBK-CRED-001", path, "passphrase=" + settings["passphrase"], 0, "duplicati")); secret = True
    if url:
        if cleartext_url(url):
            ctx.add(finding("OBK-NET-001", path, url, 0, "duplicati"))
        if re.search(r"(auth-password|auth-username|aws-secret-access-key|b2-accountkey|azure-access-key)=",
                     url, re.I):
            ctx.add(finding("OBK-CRED-009", path, url, 0, "duplicati")); secret = True
    ret = settings.get("retention-policy", "") or settings.get("keep-time", "") or settings.get("keep-versions", "")
    if not ret:
        ctx.add(finding("OBK-RET-001", path, "no keep-time / keep-versions / retention-policy", 0, "duplicati"))
    srcs = [str(x) for x in (b.get("Sources") or [])]
    hits = source_covers_secrets(srcs)
    filters = " ".join(str(f.get("Expression", "")) for f in (b.get("Filters") or []) if isinstance(f, dict))
    if hits and not excludes_cover_secrets([filters]):
        ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits), 0, "duplicati"))
    check_perm_finding(ctx, path, "duplicati", True, secret)

# ── bacula / bareos ──
_BAC_RES_RE = re.compile(r"^\s*([A-Za-z]+)\s*\{")

def _bacula_resources(text: str) -> List[Tuple[str, int, Dict[str, Tuple[int, str]]]]:
    """Return [(resource_type, start_line, {directive: (line, value)})] — tolerant brace parser."""
    out: List[Tuple[str, int, Dict[str, Tuple[int, str]]]] = []
    stack: List[Tuple[str, int, Dict[str, Tuple[int, str]]]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _BAC_RES_RE.match(line)
        if m:
            stack.append((m.group(1).lower(), i, {}))
            line = line[m.end():].strip()
        for part in re.split(r";", line):
            part = part.strip()
            if "=" in part and stack:
                k, v = part.split("=", 1)
                k = re.sub(r"\s+", "", k).lower()
                v = v.strip().rstrip("}").strip().strip('"')
                stack[-1][2][k] = (i, v)
        closes = line.count("}") - line.count("{") + (1 if m else 0)
        if "}" in line:
            for _ in range(max(1, line.count("}"))):
                if stack:
                    out.append(stack.pop())
        _ = closes
    while stack:
        out.append(stack.pop())
    return out

def _days(v: str) -> Optional[float]:
    v = v.lower().strip()
    mult = {"sec": 1 / 86400, "min": 1 / 1440, "hour": 1 / 24, "day": 1, "week": 7, "month": 30,
            "quarter": 91, "year": 365}
    total = 0.0
    found = False
    for n, unit in re.findall(r"(\d+)\s*([a-z]*)", v):
        u = next((mult[k] for k in mult if unit.startswith(k[:3]) or unit.startswith(k)), 1.0) if unit else 1 / 86400
        total += int(n) * u
        found = True
    return total if found else None

def parse_bacula(ctx: Ctx, path: str, text: str, tool: str = "bacula") -> None:
    if not re.search(r"(?i)\b(Director|FileDaemon|Storage|Client|Pool|Job)\s*\{", text):
        return
    ctx.inv(tool, path)
    res = _bacula_resources(text)
    secret = False
    tls_any = "tlsenable" in re.sub(r"\s+", "", text.lower())
    for rtype, start, kv in res:
        if "password" in kv:
            ln, v = kv["password"]
            if v and not v.startswith(("[md5]", "@", "|")):
                ctx.add(finding("OBK-CRED-004", path, rtype + " Password = " + v, ln, tool))
                secret = True
        if rtype == "catalog" and "dbpassword" in kv and kv["dbpassword"][1]:
            ctx.add(finding("OBK-CRED-004", path, "Catalog dbpassword = " + kv["dbpassword"][1],
                            kv["dbpassword"][0], tool))
            secret = True
        if rtype in ("filedaemon", "client") and path.endswith(("fd.conf", "-fd.conf")) or \
                (rtype == "filedaemon"):
            if kv.get("pkiencryption", (0, "no"))[1].lower() not in ("yes", "true"):
                ctx.add(finding("OBK-ENC-005", path, rtype + " without PKI Encryption", start, tool))
        if rtype == "pool":
            for k in ("volumeretention", "fileretention", "jobretention"):
                if k in kv:
                    d = _days(kv[k][1])
                    if d is not None and d > float(CONFIG.get("retention_days_max", 3650)):
                        ctx.add(finding("OBK-RET-002", path, k + " = " + kv[k][1], kv[k][0], tool))
            if kv.get("autoprune", (0, "yes"))[1].lower() in ("no", "false"):
                ctx.add(finding("OBK-RET-001", path, "Pool AutoPrune = no", kv["autoprune"][0], tool))
            if kv.get("recycle", (0, "yes"))[1].lower() in ("no", "false") and "volumeretention" not in kv:
                ctx.add(finding("OBK-RET-001", path, "Pool Recycle = no, no VolumeRetention", start, tool,
                                severity="low"))
        if rtype == "fileset":
            pass
        if rtype == "job" or rtype == "jobdefs":
            for k in ("runbeforejob", "runafterjob", "clientrunbeforejob"):
                if k in kv:
                    analyze_command(ctx, path, kv[k][0], kv[k][1], tool)
    # FileSet include/exclude (nested blocks — scan text)
    for m in re.finditer(r"(?is)FileSet\s*\{(.*?)\n\}", text):
        body = m.group(1)
        files = re.findall(r"(?i)File\s*=\s*\"?([^\"\n]+)", body)
        excl_m = re.search(r"(?is)Exclude\s*\{(.*?)\}", body)
        excl = re.findall(r"(?i)File\s*=\s*\"?([^\"\n]+)", excl_m.group(1)) if excl_m else []
        incl = [f for f in files if f not in excl]
        wild = re.findall(r"(?i)Wild(?:File|Dir)?\s*=\s*\"?([^\"\n]+)", body)
        hits = source_covers_secrets(incl)
        if hits and not excludes_cover_secrets(excl + wild):
            ln = text[: m.start()].count("\n") + 1
            ctx.add(finding("OBK-SCOPE-001", path, ", ".join(hits[:4]), ln, tool))
    if not tls_any:
        ctx.add(finding("OBK-NET-002", path, "no 'TLS Enable' directive", 0, tool))
    check_perm_finding(ctx, path, tool, True, secret)

# ── amanda ──
def parse_amanda(ctx: Ctx, path: str, text: str) -> None:
    ctx.inv("amanda", path)
    low = text.lower()
    if re.search(r"^\s*encrypt\s+none\b", low, re.M) or ("define dumptype" in low and "encrypt" not in low):
        ctx.add(finding("OBK-ENC-001", path, "dumptype without 'encrypt client|server'", 0, "amanda",
                        severity="medium"))
    m = re.search(r"^\s*tapecycle\s+(\d+)", low, re.M)
    if m and int(m.group(1)) <= 1:
        ctx.add(finding("OBK-RET-003", path, "tapecycle " + m.group(1), 0, "amanda"))
    if re.search(r"^\s*auth\s+\"?(bsd|bsdudp|bsdtcp)\"?", low, re.M):
        ctx.add(finding("OBK-NET-001", path, "auth bsd* (cleartext, host-based)", 0, "amanda",
                        severity="medium"))
    for i, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*(tapedev|changerdev)\s+\"?(s3|ftp)", line, re.I) or "S3_SECRET_KEY" in line.upper():
            if "S3_SECRET_KEY" in line.upper() or "SECRET" in line.upper():
                ctx.add(finding("OBK-CRED-002", path, line.strip(), i, "amanda"))
    check_perm_finding(ctx, path, "amanda", True, "secret" in low)

def parse_amandapass(ctx: Ctx, path: str, text: str) -> None:
    ctx.inv("amanda", path)
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s and not s.startswith("#") and len(s.split()) >= 2:
            ctx.add(finding("OBK-CRED-004", path, s.split()[0] + " <user%pass>", i, "amanda"))
            break
    check_perm_finding(ctx, path, "amanda", True, True)

# ── systemd ──
def parse_systemd(ctx: Ctx, path: str, text: str) -> None:
    if not _BACKUP_CMD_RE.search(text) and "backup" not in os.path.basename(path).lower():
        return
    ctx.inv("systemd", path)
    secret = False
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith(("ExecStart", "ExecStartPre", "ExecStartPost")) and "=" in s:
            cmd = s.split("=", 1)[1].lstrip("-@+!:")
            analyze_command(ctx, path, i, cmd, "systemd")
        elif s.startswith("Environment=") and "=" in s:
            for m in re.finditer(r"(RESTIC_PASSWORD|BORG_PASSPHRASE|PASSPHRASE|AWS_SECRET_ACCESS_KEY|"
                                 r"B2_ACCOUNT_KEY|RCLONE_CONFIG_PASS)=([^\s\"]+)", s):
                rid = "OBK-CRED-002" if m.group(1).startswith(("AWS", "B2")) else "OBK-CRED-001"
                ctx.add(finding(rid, path, m.group(0), i, "systemd"))
                secret = True
        elif s.startswith("EnvironmentFile="):
            ef = s.split("=", 1)[1].lstrip("-").strip()
            efp = map_path(ctx.root, ef)
            t2 = read_text(efp, ctx)
            if t2:
                parse_restic_env(ctx, efp, t2)
                parse_borg_env(ctx, efp, t2)
    if path.endswith(".service"):
        base = path[: -len(".service")]
        if not os.path.exists(base + ".timer") and "backup" in path.lower():
            pass
        if "User=" not in text and _BACKUP_CMD_RE.search(text):
            if re.search(r"/tmp/|/var/tmp/", text):
                ctx.add(finding("OBK-SCOPE-004", path, "root service writes under /tmp", 0, "systemd"))
    check_perm_finding(ctx, path, "systemd", False, secret)

# ── crontab ──
_CRON_SPEC_RE = re.compile(r"^\s*(@\w+|(?:\S+\s+){5})(.*)$")

def parse_crontab(ctx: Ctx, path: str, text: str, system: bool = False) -> None:
    if not _BACKUP_CMD_RE.search(text):
        return
    ctx.inv("cron", path)
    secret = False
    lines = _join_continuations(text)
    joined_cmds = []
    for ln, line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^[A-Z_][A-Z0-9_]*\s*=", s):
            m = _ENV_LINE_RE.match(s)
            if m and m.group(1) in ("RESTIC_PASSWORD", "BORG_PASSPHRASE", "PASSPHRASE", "RSYNC_PASSWORD",
                                    "PGPASSWORD", "MYSQL_PWD", "AWS_SECRET_ACCESS_KEY"):
                rid = {"RSYNC_PASSWORD": "OBK-CRED-005", "PGPASSWORD": "OBK-CRED-003",
                       "MYSQL_PWD": "OBK-CRED-003", "AWS_SECRET_ACCESS_KEY": "OBK-CRED-002"}.get(m.group(1), "OBK-CRED-001")
                ctx.add(finding(rid, path, s, ln, "cron"))
                secret = True
            continue
        m = _CRON_SPEC_RE.match(s)
        if not m:
            continue
        cmd = m.group(2)
        if system or "/etc/cron.d" in path or path.endswith("/etc/crontab"):
            parts = cmd.split(None, 1)
            cmd = parts[1] if len(parts) > 1 else ""
        cmd = cmd.replace("\\%", "%")
        joined_cmds.append(cmd)
        if analyze_command(ctx, path, ln, cmd, "cron"):
            if re.search(r"(-p\S{3,}|PASSWORD=\S+|PASSPHRASE=\S+)", cmd):
                secret = True
            if re.search(r">>?\s*/tmp/\S*\.log", cmd) and re.search(r"\s-v", cmd):
                ctx.add(finding("OBK-SCHED-001", path, cmd, ln, "cron"))
    allc = " ".join(joined_cmds)
    if re.search(r"\b(restic|borg)\b.*\b(backup|create)\b", allc) and not re.search(r"\b(forget|prune)\b", allc):
        ctx.add(finding("OBK-RET-001", path, "cron backups without forget/prune", 0, "cron", severity="low"))
    check_perm_finding(ctx, path, "cron", False, secret)
