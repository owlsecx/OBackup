from __future__ import annotations
from .deps import Any, Dict, Iterable, List, Optional, Tuple, fnmatch, os, re, stat, time
from .config import CONFIG
from .finding_model import finding, mask

# ═══════════════════════════════════════════════════════════════
# SAFE FILESYSTEM HELPERS  (read-only, never raise)
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Shared audit context: findings, inventory, skipped paths, counters."""
    def __init__(self, root: str = "/") -> None:
        self.root = root
        self.findings: List[Dict[str, Any]] = []
        self.inventory: List[Dict[str, Any]] = []
        self.skipped: List[str] = []
        self.files_seen = 0
        self.configs_parsed = 0
        self.artifacts_checked = 0
        self.started = time.time()

    def add(self, f: Dict[str, Any]) -> None:
        f["evidence"] = mask(f.get("evidence", ""))
        self.findings.append(f)

    def skip(self, path: str, why: str = "permission denied") -> None:
        if len(self.skipped) < 5000:
            self.skipped.append(path + " (" + why + ")")

    def inv(self, tool: str, path: str, **extra: Any) -> None:
        d = {"tool": tool, "path": path}
        d.update(extra)
        self.inventory.append(d)

def safe_stat(p: str, follow: bool = False) -> Optional[os.stat_result]:
    try:
        return os.stat(p) if follow else os.lstat(p)
    except (OSError, ValueError):
        return None

def mode_str(st: Optional[os.stat_result]) -> str:
    if st is None:
        return "?"
    return stat.filemode(st.st_mode) + " " + oct(stat.S_IMODE(st.st_mode))

def world_readable(st: Optional[os.stat_result]) -> bool:
    return bool(st and st.st_mode & stat.S_IROTH)

def world_writable(st: Optional[os.stat_result]) -> bool:
    return bool(st and st.st_mode & stat.S_IWOTH and not (st.st_mode & stat.S_ISVTX))

def group_readable(st: Optional[os.stat_result]) -> bool:
    return bool(st and st.st_mode & stat.S_IRGRP)

def loose_perms(st: Optional[os.stat_result]) -> bool:
    return world_readable(st) or group_readable(st)

def read_text(p: str, ctx: Optional[Ctx] = None, limit_mb: Optional[float] = None) -> Optional[str]:
    lim = int((limit_mb if limit_mb is not None else CONFIG.get("max_file_mb", 4)) * 1024 * 1024)
    try:
        with open(p, "rb") as f:
            data = f.read(lim)
    except PermissionError:
        if ctx:
            ctx.skip(p)
        return None
    except (OSError, ValueError):
        if ctx:
            ctx.skip(p, "unreadable")
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")

def read_head(p: str, n: int = 512) -> bytes:
    try:
        with open(p, "rb") as f:
            return f.read(n)
    except (OSError, ValueError):
        return b""

def _excluded(p: str) -> bool:
    for g in CONFIG.get("exclude_globs", []) or []:
        try:
            if fnmatch.fnmatch(p, g):
                return True
        except Exception:
            continue
    return False

def walk(root: str, ctx: Optional[Ctx] = None, max_depth: Optional[int] = None) -> Iterable[str]:
    """Yield file paths under root, tolerant of permission errors and loops."""
    md = max_depth if max_depth is not None else int(CONFIG.get("max_depth", 24))
    maxf = int(CONFIG.get("max_files", 200000))
    follow = bool(CONFIG.get("follow_symlinks", False))
    seen_dirs = set()
    count = 0
    stack: List[Tuple[str, int]] = [(root, 0)]
    if os.path.isfile(root):
        yield root
        return
    while stack:
        d, depth = stack.pop()
        st = safe_stat(d, follow=True)
        if st is None:
            continue
        key = (st.st_dev, st.st_ino)
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        try:
            entries = list(os.scandir(d))
        except PermissionError:
            if ctx:
                ctx.skip(d)
            continue
        except OSError:
            if ctx:
                ctx.skip(d, "unreadable")
            continue
        for e in entries:
            p = e.path
            if _excluded(p):
                continue
            try:
                if e.is_dir(follow_symlinks=follow):
                    if depth + 1 <= md:
                        stack.append((p, depth + 1))
                    continue
                if e.is_file(follow_symlinks=follow):
                    count += 1
                    if count > maxf:
                        return
                    yield p
            except OSError:
                if ctx:
                    ctx.skip(p, "stat failed")

def rel(root: str, p: str) -> str:
    """Display path relative to an offline root ('/mnt/img/etc/x' -> '/etc/x')."""
    if root in ("", "/") or not p.startswith(root.rstrip("/") + "/"):
        return p
    return "/" + p[len(root.rstrip("/")) + 1:]

def map_path(root: str, sys_path: str) -> str:
    """Map an absolute system path ('/etc/x') into an offline root ('/mnt/img/etc/x')."""
    if not sys_path:
        return sys_path
    if root in ("", "/"):
        return sys_path
    if sys_path.startswith(root):
        return sys_path
    return os.path.join(root, sys_path.lstrip("/"))

def same_filesystem(root: str, a: str, b: str) -> Optional[bool]:
    """True/False if both paths resolve on disk; None if unknown."""
    def _dev(x: str) -> Optional[int]:
        cur = map_path(root, x)
        for _ in range(64):
            st = safe_stat(cur, follow=True)
            if st is not None:
                return st.st_dev
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        return None
    da, db = _dev(a), _dev(b)
    if da is None or db is None:
        return None
    return da == db

def is_remote(dest: str) -> bool:
    d = (dest or "").strip().strip("'\"")
    if re.match(r"^[a-z][a-z0-9+.-]*://", d, re.I):
        return not d.lower().startswith("file://")
    if re.match(r"^(s3|b2|azure|gs|swift|rclone|sftp|rest|webdav|ftp|ssh|rsync)[:]", d, re.I):
        return True
    if re.match(r"^[\w.-]+@[\w.-]+:", d):       # user@host:path
        return True
    if re.match(r"^[\w.-]+::", d):               # rsync daemon host::module
        return True
    if re.match(r"^[\w.-]+\.[a-z]{2,}:", d, re.I):  # host.tld:path
        return True
    return False

_CLEAR_SCHEMES = ("ftp://", "rsync://", "http://", "webdav://", "dav://", "telnet://", "tftp://")

def cleartext_url(dest: str) -> bool:
    d = (dest or "").strip().strip("'\"").lower()
    if d.startswith(_CLEAR_SCHEMES):
        return True
    if re.match(r"^rest:http://", d) or re.match(r"^[\w.-]+::", d):
        return True
    return False

def url_has_creds(dest: str) -> bool:
    return bool(re.search(r"://[^/@\s:]+:[^/@\s]+@", dest or ""))

_SECRET_PATH_PATTERNS: List[str] = [
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".ssh", ".gnupg", "shadow", "gshadow",
    ".env", "wallet", ".kdbx", ".pem", ".key", ".p12", ".pfx", "credentials", ".aws",
    ".netrc", ".pgpass", ".my.cnf", "secrets", ".docker/config.json", ".kube", "vault",
]

_SENSITIVE_SOURCES: List[str] = ["/", "/etc", "/home", "/root", "/var/lib", "/srv", "/opt",
                                 "/var/www", "~", "$HOME", "/Users"]

def source_covers_secrets(sources: List[str]) -> List[str]:
    """Which sensitive roots are included by the given source paths."""
    hits = []
    for s in sources:
        s2 = s.rstrip("/") or "/"
        if s2 in ("/", "~", "$HOME", "${HOME}") or s2.startswith(("/home", "/root", "/etc")) \
                or any(s2 == x for x in _SENSITIVE_SOURCES) or "/home/" in s2:
            hits.append(s)
        elif any(p in s2.lower() for p in ("id_rsa", ".ssh", "shadow", ".env", "wallet", ".gnupg")):
            hits.append(s)
    return hits

def excludes_cover_secrets(excludes: List[str]) -> bool:
    """Heuristic: do the excludes protect the common secret paths?"""
    joined = " ".join(excludes).lower()
    keys = ["ssh", "shadow", ".env", "gnupg", "wallet", "id_rsa", "*.key", "*.pem", "secret"]
    hit = sum(1 for k in keys if k in joined)
    return hit >= 3

def check_perm_finding(ctx: Ctx, path: str, tool: str, is_config: bool = True,
                       has_secret: bool = False) -> None:
    st = safe_stat(path, follow=True)
    if st is None:
        return
    ev = mode_str(st)
    if has_secret and loose_perms(st):
        ctx.add(finding("OBK-CRED-006", path, ev, tool=tool,
                        severity="critical" if world_readable(st) else "high"))
    elif is_config and world_readable(st):
        ctx.add(finding("OBK-PERM-002", path, ev, tool=tool))

def check_store(ctx: Ctx, path: str, tool: str, root: str) -> None:
    """Check a local repository / snapshot root for weak permissions."""
    if not path or is_remote(path):
        return
    p = map_path(root, os.path.expanduser(path.strip("'\"")))
    st = safe_stat(p, follow=True)
    if st is None:
        return
    if world_writable(st):
        ctx.add(finding("OBK-PERM-003", p, mode_str(st), tool=tool))
    elif st.st_mode & (stat.S_IROTH | stat.S_IXOTH):
        ctx.add(finding("OBK-PERM-001", p, mode_str(st), tool=tool))
    low = p.replace(root.rstrip("/"), "", 1) if root not in ("", "/") else p
    if low.startswith(("/tmp", "/var/tmp", "/dev/shm")):
        ctx.add(finding("OBK-SCOPE-004", p, "repository under " + low.split("/")[1], tool=tool))
