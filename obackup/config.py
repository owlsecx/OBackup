from __future__ import annotations
from .deps import Any, Dict, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR     = Path.home() / "OBackup"
_CONFIG_FILE = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
    "max_file_mb":       4,
    "max_files":         200000,
    "max_depth":         24,
    "follow_symlinks":   False,
    "inspect_archives":  True,
    "archive_members":   4000,
    "retention_days_max": 3650,
    "min_severity":      "info",
    "show_evidence":     True,
    "mask_secrets":      True,
    "large_image_mb":    64,
    "exclude_globs":     ["*/proc/*", "*/sys/*", "*/dev/*", "*/node_modules/*", "*/.cache/*"],
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
