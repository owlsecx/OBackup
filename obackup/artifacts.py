from __future__ import annotations
from .deps import List, Optional, Tuple, os, re, stat, sys, tarfile, time, zipfile
from .config import CONFIG
from .finding_model import finding
from .fs_helpers import Ctx, group_readable, map_path, mode_str, read_head, read_text, safe_stat, walk, world_readable
from .ui import C, color
from . import ui

# ═══════════════════════════════════════════════════════════════
# EXPOSED ARTIFACT SCANNER
# ═══════════════════════════════════════════════════════════════

_MAGIC: List[Tuple[bytes, int, str]] = [
    (b"SQLite format 3\x00", 0, "sqlite"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"BZh", 0, "bzip2"),
    (b"\xfd7zXZ\x00", 0, "xz"),
    (b"\x28\xb5\x2f\xfd", 0, "zstd"),
    (b"PK\x03\x04", 0, "zip"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"ustar", 257, "tar"),
    (b"QFI\xfb", 0, "qcow2"),
    (b"KDMV", 0, "vmdk"),
    (b"# Disk DescriptorFile", 0, "vmdk"),
    (b"conectix", 0, "vhd"),
    (b"vhdxfile", 0, "vhdx"),
    (b"<<< Oracle VM VirtualBox Disk Image >>>", 0, "vdi"),
    (b"# v2 git bundle", 0, "git-bundle"),
    (b"# v3 git bundle", 0, "git-bundle"),
    (b"-----BEGIN PGP MESSAGE", 0, "pgp"),
    (b"\x85\x01", 0, "pgp"),
    (b"\x8c\x0d", 0, "pgp"),
    (b"age-encryption.org/v1", 0, "age"),
    (b"Salted__", 0, "openssl-enc"),
    (b"PGDMP", 0, "pg-custom-dump"),
    (b"regf", 0, "registry-hive"),
    (b"\x00\x06\x15\x61", 12, "berkeley-db"),
    (b"\x62\x31\x05\x00", 12, "berkeley-db"),
    (b"BORG_SEG", 0, "borg-segment"),
    (b"LUKS\xba\xbe", 0, "luks"),
]

def sniff(head: bytes) -> str:
    for sig, off, name in _MAGIC:
        if head[off: off + len(sig)] == sig:
            return name
    txt = head[:400].decode("utf-8", errors="ignore")
    if re.search(r"-- (MySQL|MariaDB) dump|-- PostgreSQL database dump|^CREATE TABLE|^INSERT INTO|"
                 r"^BEGIN TRANSACTION;|^PRAGMA foreign_keys", txt, re.M | re.I):
        return "sql"
    if re.search(r"^-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", txt, re.M):
        return "private-key"
    if re.search(r"^[a-z_][a-z0-9_-]*:(\$[0-9a-z]+\$|\*|!|x?):\d*:", txt, re.M | re.I) and \
            re.search(r":\$(1|2[aby]|5|6|y|gy|7)\$", txt):
        return "shadow"
    if re.search(r"^dn: ", txt, re.M):
        return "ldif"
    return ""

_DUMP_EXT = (".sql", ".sql.gz", ".sql.bz2", ".sql.xz", ".sql.zst", ".dump", ".pgdump", ".mysql",
             ".psql", ".ldif", ".rdb", ".bson", ".mongo")
_DB_EXT = (".sqlite", ".sqlite3", ".db", ".db3", ".mdb", ".accdb", ".kdb", ".frm", ".ibd")
_BAK_SUFFIX = (".bak", ".old", ".orig", ".save", ".backup", ".bkp", ".prev", ".copy", ".tmp",
               "~", ".swp", ".dist", ".sav", ".1")
_ARCHIVE_EXT = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst",
                ".zip", ".7z", ".rar", ".cpio", ".dar", ".gz", ".bz2", ".xz")
_VM_EXT = (".qcow2", ".qcow", ".vmdk", ".vdi", ".vhd", ".vhdx", ".img", ".raw", ".ova", ".ovf",
           ".iso", ".hdd", ".vmem", ".vmsn", ".sav")
_SECRET_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".env", "wallet.dat", "shadow",
                 "gshadow", "shadow-", "master.passwd", "credentials", ".netrc", ".pgpass", ".my.cnf",
                 "secrets.yml", "secrets.yaml", "vault.json", "keystore.jks", ".git-credentials",
                 "authorized_keys", "known_hosts", "htpasswd", ".htpasswd", "ntds.dit", "sam", "system",
                 "security", "key.json", "service-account.json", "terraform.tfstate", ".s3cfg",
                 ".boto", "passwd"}
_SECRET_EXT = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore", ".jks", ".ppk", ".gpg", ".asc",
               ".ovpn", ".tfstate")
_CONFIG_STEMS = (".conf", ".cnf", ".cfg", ".ini", ".yml", ".yaml", ".json", ".xml", ".php", ".env",
                 ".properties", ".toml", "shadow", "passwd", "sudoers", "config", "htaccess",
                 "wp-config.php", "settings.py", ".htpasswd", "fstab", "hosts")
_SHARED_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/backup", "/backups", "/var/backups", "/srv/backup",
                "/mnt/backup", "/var/www", "/srv/www", "/home/ftp", "/var/ftp", "/srv/ftp", "/pub")
_SHADOW_COPY_RE = re.compile(r"(?i)(GLOBALROOT|HarddiskVolumeShadowCopy|\\System Volume Information|"
                             r"/\.snapshots?/|/@snapshots/|/timeshift/snapshots|\.zfs/snapshot|"
                             r"(^|/)(sam|system|security|ntds\.dit)(\.(bak|save|hiv|old))?$)")
_CRED_FILE_NAMES = {".my.cnf", "my.cnf", ".pgpass", "pgpass", ".netrc", "credentials", ".s3cfg",
                    ".boto", "rsyncd.secrets", "rsync.secrets", "rsync.pass", "rsync.password",
                    "restic-password", "restic.pass", "borg-passphrase", "passphrase", ".git-credentials",
                    "bacula-password", "backup.pass", "backup.cred", "credentials.txt", "passwords.txt"}

def _ends(name: str, exts: Tuple[str, ...]) -> Optional[str]:
    for e in exts:
        if name.endswith(e):
            return e
    return None

def _shared_location(sys_path: str) -> Optional[str]:
    for d in _SHARED_DIRS:
        if sys_path == d or sys_path.startswith(d + "/"):
            return d
    return None

def _secret_member(name: str) -> bool:
    n = name.replace("\\", "/").lower()
    base = n.rsplit("/", 1)[-1]
    if base in _SECRET_NAMES and base not in ("passwd", "known_hosts", "authorized_keys", "system", "security"):
        return True
    if base in ("passwd",) and "/etc/" in "/" + n:
        return False
    if _ends(base, (".pem", ".key", ".p12", ".pfx", ".kdbx", ".ppk", ".jks")):
        return True
    if "/.ssh/id_" in "/" + n or "/.gnupg/" in "/" + n or n.endswith("etc/shadow"):
        return True
    return False

def list_archive(path: str, kind: str, ctx: Ctx) -> Tuple[List[str], bool]:
    """Return (member names, truncated?) — read-only, bounded, never extracts."""
    limit = int(CONFIG.get("archive_members", 4000))
    names: List[str] = []
    try:
        if kind == "zip":
            with zipfile.ZipFile(path) as z:
                for zi in z.infolist():
                    names.append(zi.filename)
                    if len(names) >= limit:
                        return names, True
                    if zi.flag_bits & 0x1:
                        names.append("<<encrypted>>")
                        return names, False
        elif kind in ("tar", "gzip", "bzip2", "xz"):
            with tarfile.open(path, "r:*") as t:
                for m in t:
                    names.append(m.name)
                    if len(names) >= limit:
                        return names, True
    except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError):
        return names, False
    except Exception:
        ctx.skip(path, "archive listing failed")
    return names, False

_PLAIN_PW_RE = re.compile(r"(?im)^\s*(password|passwd|pass|passphrase|secret|aws_secret_access_key|"
                          r"secret_key|access_key|account_key)\s*[=:]\s*['\"]?([^\s'\"#]{3,})")

def scan_artifact(ctx: Ctx, path: str, root: str) -> None:
    st = safe_stat(path)
    if st is None or not stat.S_ISREG(st.st_mode):
        return
    ctx.artifacts_checked += 1
    name = os.path.basename(path)
    nl = name.lower()
    if root in ("", "/") or not path.startswith(root.rstrip("/") + "/"):
        sys_path = path
    else:
        sys_path = "/" + path[len(root.rstrip("/")) + 1:]
    shared = _shared_location(sys_path)
    wr = world_readable(st)
    gr = group_readable(st)
    loose = wr or gr
    ev = mode_str(st) + "  " + _human(st.st_size)
    head = read_head(path, 1024) if (st.st_mode & stat.S_IRUSR) or os.access(path, os.R_OK) else b""
    if not head and st.st_size > 0 and not os.access(path, os.R_OK):
        return
    kind = sniff(head)
    encrypted = kind in ("pgp", "age", "openssl-enc", "luks") or nl.endswith((".gpg", ".age", ".enc", ".asc"))
    if encrypted:
        if wr and shared:
            ctx.add(finding("OBK-ART-013", path, ev + "  (encrypted, low risk)", 0, "artifact", severity="info"))
        return

    def _sev_for(base: str) -> Optional[str]:
        if wr and shared:
            return "critical" if base in ("high", "critical") else "high"
        if wr:
            return base
        if gr:
            return {"critical": "high", "high": "medium", "medium": "low"}.get(base, "low")
        return None

    flagged = False
    # 1. shadow-style content or names
    if kind == "shadow" or re.search(r"(^|[._-])g?shadow([._-]|$)|master\.passwd", nl):
        if kind == "shadow" or _ends(nl, _BAK_SUFFIX) or nl in ("shadow", "shadow-", "gshadow"):
            sys_shadow = sys_path in ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-")
            if not sys_shadow or wr:
                sev = "critical" if loose or shared else "medium"
                ctx.add(finding("OBK-ART-003", path, ev + "  type=" + (kind or "name"), 0, "artifact", severity=sev))
                flagged = True
    # 2. private keys / secret files
    if not flagged and (kind == "private-key" or nl in _SECRET_NAMES and nl not in ("passwd", "system", "security",
                        "known_hosts", "authorized_keys", "sam") or _ends(nl, _SECRET_EXT)):
        in_backup_area = bool(shared) or bool(re.search(r"(?i)backup|dump|snapshot|archive|old|copy", sys_path))
        if in_backup_area and loose:
            ctx.add(finding("OBK-ART-009", path, ev + "  " + (kind or "secret file"), 0, "artifact",
                            severity="critical" if wr else "high"))
            flagged = True
        elif kind == "private-key" and wr:
            ctx.add(finding("OBK-ART-009", path, ev + "  world-readable private key", 0, "artifact"))
            flagged = True
    # 3. credential files with plaintext passwords
    if not flagged and (nl in _CRED_FILE_NAMES or re.search(r"(rsync|backup|restic|borg|bacula).*(secret|pass|cred)", nl)):
        txt = read_text(path, ctx, limit_mb=0.25) or ""
        if _PLAIN_PW_RE.search(txt) or (nl in (".pgpass", "pgpass") and txt.count(":") >= 4) or \
                (nl.startswith("rsync") and ":" in txt) or (txt.strip() and len(txt.strip().splitlines()) <= 2
                                                            and "pass" in nl):
            if loose:
                ctx.add(finding("OBK-ART-012", path, ev, 0, "artifact",
                                severity="critical" if wr else "high"))
            else:
                ctx.add(finding("OBK-ART-012", path, ev + "  (0600 — plaintext still at rest)", 0,
                                "artifact", severity="low"))
            flagged = True
    # 4. SQL / DB dumps
    if not flagged and (kind in ("sql", "pg-custom-dump", "ldif") or _ends(nl, _DUMP_EXT)):
        s = _sev_for("high")
        if s:
            rid = "OBK-ART-010" if shared and wr else "OBK-ART-001"
            ctx.add(finding(rid, path, ev + "  type=" + (kind or "dump"), 0, "artifact", severity=s))
        flagged = True
    # 5. SQLite / embedded DB copies
    if not flagged and (kind in ("sqlite", "berkeley-db") or _ends(nl, _DB_EXT)) and kind != "":
        if (shared or _ends(nl, _BAK_SUFFIX) or re.search(r"(?i)backup|dump|copy|old", sys_path)):
            s = _sev_for("medium")
            if s or shared:
                ctx.add(finding("OBK-ART-004", path, ev + "  type=" + kind, 0, "artifact", severity=s or "low"))
        flagged = True
    # 6. VM images
    vm = _ends(nl, _VM_EXT)
    if not flagged and (kind in ("qcow2", "vmdk", "vhd", "vhdx", "vdi") or
                        (vm and vm not in (".img", ".raw", ".iso", ".sav") and st.st_size > 1024 * 1024) or
                        (vm in (".img", ".raw") and st.st_size >= int(CONFIG.get("large_image_mb", 64)) * 1024 * 1024)):
        if loose:
            ctx.add(finding("OBK-ART-008", path, ev + "  type=" + (kind or vm or "image"), 0, "artifact",
                            severity="critical" if wr and shared else ("high" if wr else "medium")))
        flagged = True
    # 7. git bundles
    if not flagged and (kind == "git-bundle" or nl.endswith(".bundle") or re.search(r"\.git\.(tar|tgz|zip)", nl)):
        s = _sev_for("medium")
        if s:
            ctx.add(finding("OBK-ART-007", path, ev, 0, "artifact", severity=s))
        flagged = True
    # 8. shadow copies / registry hives
    if not flagged and (_SHADOW_COPY_RE.search(sys_path) and (kind == "registry-hive" or
                        re.search(r"(?i)(sam|system|security|ntds\.dit)", nl))):
        if loose or kind == "registry-hive":
            ctx.add(finding("OBK-ART-006", path, ev + "  " + (kind or "hive"), 0, "artifact",
                            severity="critical" if wr else "high"))
        flagged = True
    # 9. archives — check member listing for /etc, /home, secrets
    arch = _ends(nl, _ARCHIVE_EXT)
    if not flagged and (arch or kind in ("tar", "zip", "gzip", "bzip2", "xz", "7z", "zstd")):
        members: List[str] = []
        if CONFIG.get("inspect_archives", True) and kind in ("tar", "zip", "gzip", "bzip2", "xz") and \
                st.st_size < 2 * 1024 * 1024 * 1024:
            members, _trunc = list_archive(path, kind, ctx)
        if "<<encrypted>>" in members:
            return
        secret_m = [m for m in members if _secret_member(m)]
        sysarch = bool(re.search(r"(?i)(^|[-_./])(etc|home|root|homes|users|system|full|rootfs)([-_.]|$)", nl)) or \
            any(re.match(r"^\.?/?(etc|home|root)/", m) for m in members[:200])
        if secret_m:
            s = _sev_for("high") or "medium"
            ctx.add(finding("OBK-ART-011", path, ev + "  members: " + ", ".join(secret_m[:4]), 0,
                            "artifact", severity=s))
        if sysarch:
            s = _sev_for("high")
            if s:
                ctx.add(finding("OBK-ART-005", path, ev, 0, "artifact", severity=s))
        elif not secret_m and loose and _BACKUPISH_RE.search(sys_path) and \
                not re.search(r"(?i)/man/|/manpages?/|\.\d[a-z]?\.gz$|/share/doc/", sys_path):
            ctx.add(finding("OBK-ART-013", path, ev, 0, "artifact"))
        flagged = True
    # 10. .bak/.old/.orig copies of configs
    bak = _ends(nl, _BAK_SUFFIX)
    if not flagged and bak:
        stem = nl[: -len(bak)] if bak else nl
        if any(stem.endswith(c) for c in _CONFIG_STEMS) or stem in ("shadow", "passwd", "sudoers", "fstab"):
            txt = read_text(path, ctx, limit_mb=0.25) or ""
            has_pw = bool(_PLAIN_PW_RE.search(txt)) or "DB_PASSWORD" in txt
            base = "high" if has_pw else "medium"
            s = _sev_for(base) or ("low" if has_pw else None)
            if s:
                ctx.add(finding("OBK-ART-002", path, ev + ("  contains password" if has_pw else ""), 0,
                                "artifact", severity=s))
            flagged = True
    # 11. anything else world-readable in /tmp-like dirs that is backup-ish
    if not flagged and shared in ("/tmp", "/var/tmp", "/dev/shm") and wr and \
            _BACKUPISH_RE.search(nl):
        ctx.add(finding("OBK-ART-010", path, ev, 0, "artifact", severity="medium"))

_BACKUPISH_RE = re.compile(r"(?i)(^|[/_.-])(backups?|bak|bkp|db[_-]?dump|sqldump|full[_-]?dump|snapshots?)([/_.-]|$)")

def _human(n: int) -> str:
    f = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or u == "TB":
            return (str(int(f)) if u == "B" else format(f, ".1f")) + u
        f /= 1024
    return str(n)

def scan_artifacts(target: str, ctx: Ctx, progress: bool = False, sysroot: str = "/") -> None:
    """Scan target tree; sysroot is the offline image root used to resolve system paths."""
    root = sysroot
    n = 0
    t0 = time.time()
    for p in walk(target, ctx):
        n += 1
        ctx.files_seen += 1
        try:
            scan_artifact(ctx, p, root)
        except Exception as e:
            ctx.skip(p, "artifact error " + type(e).__name__)
        if progress and not ui._NO_COLOR and n % 250 == 0:
            sys.stdout.write("\r  " + color("scanned " + str(n) + " files  " +
                                            format(time.time() - t0, ".1f") + "s", C.DIM) + " " * 10)
            sys.stdout.flush()
    if progress and not ui._NO_COLOR:
        sys.stdout.write("\r" + " " * 70 + "\r")

def scan_shared_dirs(root: str, ctx: Ctx) -> None:
    """Targeted sweep of /tmp /var/tmp /backup … under root (used by --scan full)."""
    for d in _SHARED_DIRS:
        p = map_path(root, d)
        if os.path.isdir(p):
            for f in walk(p, ctx, max_depth=6):
                ctx.files_seen += 1
                try:
                    scan_artifact(ctx, f, root)
                except Exception as e:
                    ctx.skip(f, "artifact error " + type(e).__name__)
