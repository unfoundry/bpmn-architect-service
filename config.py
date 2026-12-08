"""
==============================================================================
BPMN Architect Service - Configuration Loader
==============================================================================
Reads environment variables from the `.env` file or operating system environment.
Provides typed, validated configuration constants used across the application.
Includes automatic directory verification and path normalization.
==============================================================================
"""

import os
import re
from datetime import timedelta
from pathlib import Path
from typing import List, Optional

# Attempt to load dotenv if available
try:
    from dotenv import load_dotenv
    # Resolve the .env path located in the same directory as this file
    env_path = Path(__file__).resolve().parent / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path)
    else:
        # Fall back to default search
        load_dotenv()
except ImportError:
    # If python-dotenv is not yet installed, standard OS environment variables will be used
    pass

# Base directory of the service module
SERVICE_BASE_DIR = Path(__file__).resolve().parent

# ------------------------------------------------------------------------------
# 1. NETWORK & SERVICE BINDINGS
# ------------------------------------------------------------------------------
SERVICE_HOST: str = os.getenv("SERVICE_HOST", "0.0.0.0")
SERVICE_PORT: int = int(os.getenv("SERVICE_PORT", "8001"))
_raw_root = os.getenv("SERVICE_ROOT_PATH", "").strip().strip("/")
SERVICE_ROOT_PATH: str = f"/{_raw_root}" if _raw_root else ""

# Base URL of the static frontend application (used for admin and status links)
UI_BASE_URL: str = os.getenv("UI_BASE_URL", "http://127.0.0.1:8080").strip().rstrip("/")

# Parse comma-separated CORS origins into a list of strings
_cors_raw = os.getenv("CORS_ORIGINS", "*").strip()
CORS_ORIGINS: List[str] = [origin.strip() for origin in _cors_raw.split(",") if origin.strip()]

# ------------------------------------------------------------------------------
# 2. STORAGE & SIZE LIMITS
# ------------------------------------------------------------------------------
# Configurable storage directory path
_storage_dir_raw = os.getenv("STORAGE_DIR", "../diagram_storage").strip()
STORAGE_PATH: Path = (SERVICE_BASE_DIR / _storage_dir_raw).resolve()

# Ensure the storage directory exists on service startup
try:
    STORAGE_PATH.mkdir(parents=True, exist_ok=True)
except Exception as e:
    print(f"[Config Warning] Could not automatically create STORAGE_PATH: {STORAGE_PATH}. Error: {e}")

# Max payload size limit in megabytes
MAX_PAYLOAD_SIZE_MB: int = int(os.getenv("MAX_PAYLOAD_SIZE_MB", "5"))
MAX_PAYLOAD_SIZE_BYTES: int = MAX_PAYLOAD_SIZE_MB * 1024 * 1024

# Storage Audit & File Listing Controls (used by /admin console)
STORAGE_AUDIT_LIMIT: int = int(os.getenv("STORAGE_AUDIT_LIMIT", "100"))
STORAGE_AUDIT_MAX_DAYS: int = int(os.getenv("STORAGE_AUDIT_MAX_DAYS", "0"))

# ------------------------------------------------------------------------------
# 3. DATABASE & AUDIT LOGGING
# ------------------------------------------------------------------------------
def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def parse_retention_timedelta(spec: str) -> Optional[timedelta]:
    """
    Parses retention duration strings like '30d', '12h', '7d'.
    Returns None when retention pruning is disabled ('0', 'none', 'never', '').
    """
    cleaned = (spec or "").strip().lower()
    if not cleaned or cleaned in ("0", "0d", "none", "never", "off"):
        return None
    m = re.match(r"^(\d+)\s*([dhm]?)$", cleaned)
    if not m:
        return timedelta(days=30)
    value = int(m.group(1))
    unit = m.group(2) or "d"
    if value <= 0:
        return None
    if unit == "h":
        return timedelta(hours=value)
    if unit == "m":
        return timedelta(minutes=value)
    return timedelta(days=value)


_default_sqlite_path = (SERVICE_BASE_DIR / "bpmn_architect.db").as_posix()
DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{_default_sqlite_path}").strip()
BUILD_SYS_TABLES: bool = _env_bool("BUILD_SYS_TABLES", True)
ENABLE_AUDIT_LOG: bool = _env_bool("ENABLE_AUDIT_LOG", True)
AUDIT_LOGS_RETENTION: str = os.getenv("AUDIT_LOGS_RETENTION", "30d").strip()
AUDIT_LOGS_RETENTION_DELTA: Optional[timedelta] = parse_retention_timedelta(AUDIT_LOGS_RETENTION)


# ------------------------------------------------------------------------------
# 4. AUTHENTICATION & ACCESS CONTROL
# ------------------------------------------------------------------------------
# Accepted methods: "none", "master-key", "iis-header", "ldap", "iis-ldap"
AUTH_METHOD: str = os.getenv("AUTH_METHOD", "master-key").lower().strip()

# Master Key
MASTER_KEY: str = os.getenv("MASTER_KEY", "dev-master-key-12345").strip()
ALLOW_MASTER_KEY_FALLBACK: bool = _env_bool("ALLOW_MASTER_KEY_FALLBACK", False)

# IIS / Reverse Proxy Header
IIS_HEADER_NAME: str = os.getenv("IIS_HEADER_NAME", "X-Forwarded-User").strip()
STRIP_USERNAME_DOMAIN: bool = _env_bool("STRIP_USERNAME_DOMAIN", True)
_iis_admins_raw = os.getenv("IIS_ADMIN_USERS", "admin,CORP\\admin")
# Normalized list of admin usernames (case-insensitive comparison handled in auth.py)
IIS_ADMIN_USERS: List[str] = [u.strip().lower() for u in _iis_admins_raw.split(",") if u.strip()]

# LDAP / Active Directory Settings
LDAP_SERVER_URL: str = os.getenv("LDAP_SERVER_URL", "ldap://127.0.0.1:389").strip()
LDAP_BIND_DN: str = os.getenv("LDAP_BIND_DN", "").strip()
LDAP_BIND_PASSWORD: str = os.getenv("LDAP_BIND_PASSWORD", "").strip()
LDAP_BASE_DN: str = os.getenv("LDAP_BASE_DN", "").strip()
LDAP_USER_SEARCH_FILTER: str = os.getenv("LDAP_USER_SEARCH_FILTER", "(&(objectClass=user)(sAMAccountName={username}))").strip()
LDAP_ADMIN_GROUP_DN: str = os.getenv("LDAP_ADMIN_GROUP_DN", "").strip().lower()

# Extended LDAPS / TLS & Hybrid IIS-LDAP Options
LDAP_USE_SSL: bool = _env_bool("LDAP_USE_SSL", LDAP_SERVER_URL.lower().startswith("ldaps://"))
LDAP_START_TLS: bool = _env_bool("LDAP_START_TLS", False)
LDAP_TLS_VALIDATE: bool = _env_bool("LDAP_TLS_VALIDATE", True)
LDAP_CA_CERT_FILE: str = os.getenv("LDAP_CA_CERT_FILE", "").strip()
LDAP_NESTED_GROUPS: bool = _env_bool("LDAP_NESTED_GROUPS", True)
LDAP_STRIP_DOMAIN: bool = _env_bool("LDAP_STRIP_DOMAIN", True)
LDAP_CACHE_TTL_SEC: int = int(os.getenv("LDAP_CACHE_TTL_SEC", "300"))

# ------------------------------------------------------------------------------
# 5. GOVERNANCE & FEATURE TOGGLES
# ------------------------------------------------------------------------------
ALLOW_PRIVATE_DIAGRAMS: bool = _env_bool("ALLOW_PRIVATE_DIAGRAMS", True)
_default_vis = os.getenv("DEFAULT_DIAGRAM_VISIBILITY", "public").strip().lower()
DEFAULT_DIAGRAM_VISIBILITY: str = _default_vis if _default_vis in ("public", "private") else "public"

ALLOW_FINAL_LOCKING: bool = _env_bool("ALLOW_FINAL_LOCKING", True)
_final_policy = os.getenv("FINAL_EDIT_POLICY", "author_or_admin").strip().lower()
FINAL_EDIT_POLICY: str = _final_policy if _final_policy in ("admin_only", "author_or_admin", "warn_all") else "author_or_admin"

ALLOW_USER_DELETE: bool = _env_bool("ALLOW_USER_DELETE", False)
ALLOW_PUBLIC_LIBRARY_SEARCH: bool = _env_bool("ALLOW_PUBLIC_LIBRARY_SEARCH", True)
_virtual_folders = os.getenv("VIRTUAL_FOLDERS", "filter").strip().lower()
VIRTUAL_FOLDERS: str = _virtual_folders if _virtual_folders in ("filter", "scope") else "filter"
ENABLE_SVG_ENDPOINT: bool = _env_bool("ENABLE_SVG_ENDPOINT", True)
ENABLE_SOFT_LOCKS: bool = _env_bool("ENABLE_SOFT_LOCKS", True)

# ------------------------------------------------------------------------------
# 6. COOPERATIVE LOCK & SESSION TIMINGS
# ------------------------------------------------------------------------------
LOCK_HEARTBEAT_SEC: int = int(os.getenv("LOCK_HEARTBEAT_SEC", "15"))
LOCK_EXPIRY_PAD_SEC: int = int(os.getenv("LOCK_EXPIRY_PAD_SEC", "15"))
IDLE_TIMEOUT_MIN: int = int(os.getenv("IDLE_TIMEOUT_MIN", "15"))

# Total lifetime of a lock window before expiring if no heartbeat arrives
TOTAL_LOCK_EXPIRY_SEC: int = LOCK_HEARTBEAT_SEC + LOCK_EXPIRY_PAD_SEC

