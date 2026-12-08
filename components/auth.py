"""
==============================================================================
BPMN Architect Service - Authentication & Authorization Provider
==============================================================================
Provides enterprise authentication handling supporting five strategies:

1. 'none'        : Open development mode with full administrative privileges.
2. 'master-key'  : Shared secret header (X-Master-Key or Bearer <token>).
                   Ideal for CI/CD, scripting, or simple secured deployments.
3. 'iis-header'  : Windows Authentication header injected by IIS ARR or reverse
                   proxies (e.g. X-Forwarded-User). Compares username against
                   the configured admin whitelist to grant admin privileges.
4. 'ldap'        : Authenticates via Active Directory / OpenLDAP using HTTP Basic
                   Auth credentials. Checks memberOf against LDAP_ADMIN_GROUP_DN
                   to grant admin privileges.
5. 'iis-ldap'    : Hybrid NHS/Enterprise mode. Trusts the Windows identity header
                   injected by IIS ARR (X-Forwarded-User) and resolves displayName,
                   email, and AD group membership over LDAPS with TTL caching.
==============================================================================
"""

import ssl
import sys
import time
import secrets
from typing import Dict, List, Optional, Tuple
from fastapi import Request, HTTPException, Security, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

import config
from components.models import AuthUser

# HTTP Basic security scheme helper (auto_error=False to allow header inspection first)
basic_security = HTTPBasic(auto_error=False)

# Optional ldap3 import
try:
    from ldap3 import Server, Connection, ALL, SUBTREE, Tls
    HAS_LDAP3 = True
except ImportError:
    HAS_LDAP3 = False

# In-memory TTL cache for LDAP user resolutions: {cache_key: (expires_at, AuthUser)}
_LDAP_USER_CACHE: Dict[str, Tuple[float, AuthUser]] = {}


def clear_ldap_cache() -> None:
    """Clears the in-memory LDAP identity cache."""
    _LDAP_USER_CACHE.clear()


def _escape_ldap_filter(value: str) -> str:
    """Escapes special characters in LDAP search filter values (RFC 4515)."""
    replacements = {
        "\\": r"\5c",
        "*": r"\2a",
        "(": r"\28",
        ")": r"\29",
        "\x00": r"\00",
    }
    return "".join(replacements.get(ch, ch) for ch in value)


def _normalize_username(raw_username: str) -> str:
    """Strips DOMAIN\\ or @domain from Windows usernames when LDAP_STRIP_DOMAIN is enabled."""
    cleaned = raw_username.strip()
    if not config.LDAP_STRIP_DOMAIN:
        return cleaned
    if "\\" in cleaned:
        cleaned = cleaned.split("\\")[-1]
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0]
    return cleaned.strip()


def _build_ldap_server() -> "Server":
    """Constructs an ldap3 Server configured for LDAPS / StartTLS / custom Trust CA."""
    tls_config = None
    if config.LDAP_USE_SSL or config.LDAP_START_TLS:
        validate = ssl.CERT_REQUIRED if config.LDAP_TLS_VALIDATE else ssl.CERT_NONE
        tls_kwargs = {"validate": validate}
        if config.LDAP_CA_CERT_FILE:
            tls_kwargs["ca_certs_file"] = config.LDAP_CA_CERT_FILE
        tls_config = Tls(**tls_kwargs)

    return Server(
        config.LDAP_SERVER_URL,
        use_ssl=config.LDAP_USE_SSL,
        tls=tls_config,
        get_info=ALL,
        connect_timeout=5,
    )


def _is_iis_admin(raw_username: str) -> bool:
    """Checks whether raw or short username matches IIS_ADMIN_USERS."""
    normalized = raw_username.strip().lower()
    short = normalized.split("\\")[-1] if "\\" in normalized else normalized
    return any(normalized == a or short == a for a in config.IIS_ADMIN_USERS)


def _resolve_windows_token_handle(hex_handle: str) -> Optional[str]:
    """
    On Windows Server with IIS HttpPlatformHandler (`forwardWindowsAuthToken="true"`),
    `X-IIS-WindowsAuthToken` is a hex Win32 HANDLE (e.g. '7c8'), not a username.
    Resolves the handle to 'DOMAIN\\username' via advapi32 on Windows.
    """
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        handle = wintypes.HANDLE(int(hex_handle.strip(), 16))
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        # Explicitly declare argtypes/restype so 64-bit pointers & handles are never truncated
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL

        advapi32.LookupAccountSidW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPVOID,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.LookupAccountSidW.restype = wintypes.BOOL

        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        TokenUser = 1
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(handle, TokenUser, None, 0, ctypes.byref(needed))
        if not needed.value:
            err = ctypes.get_last_error()
            print(f"[Auth Windows Token Error] GetTokenInformation size query failed (winerror={err})")
            kernel32.CloseHandle(handle)
            return None

        buf = (ctypes.c_byte * needed.value)()
        if not advapi32.GetTokenInformation(handle, TokenUser, buf, needed, ctypes.byref(needed)):
            err = ctypes.get_last_error()
            print(f"[Auth Windows Token Error] GetTokenInformation failed (winerror={err})")
            kernel32.CloseHandle(handle)
            return None

        sid_ptr = ctypes.cast(buf, ctypes.POINTER(wintypes.LPVOID))[0]
        name_len = wintypes.DWORD(256)
        dom_len = wintypes.DWORD(256)
        name_buf = ctypes.create_unicode_buffer(256)
        dom_buf = ctypes.create_unicode_buffer(256)
        sid_use = wintypes.DWORD(0)

        ok = advapi32.LookupAccountSidW(
            None, sid_ptr, name_buf, ctypes.byref(name_len), dom_buf, ctypes.byref(dom_len), ctypes.byref(sid_use)
        )
        if not ok:
            err = ctypes.get_last_error()
            print(f"[Auth Windows Token Error] LookupAccountSidW failed (winerror={err})")
        kernel32.CloseHandle(handle)
        if not ok:
            return None
        return f"{dom_buf.value}\\{name_buf.value}" if dom_buf.value else name_buf.value
    except Exception as exc:
        print(f"[Auth Windows Token Error] Could not resolve handle '{hex_handle}': {exc}")
        return None


def extract_iis_username(request: Request) -> Optional[str]:
    """
    Extracts the Windows username from `IIS_HEADER_NAME`, automatically resolving
    `X-IIS-WindowsAuthToken` hex handles when running on Windows Server, and
    optionally stripping organisation/domain prefixes (e.g. CHRISTIE\\user -> user).
    """
    raw = request.headers.get(config.IIS_HEADER_NAME)
    if not raw or not raw.strip():
        return None
    val = raw.strip()
    if config.IIS_HEADER_NAME.lower() == "x-iis-windowsauthtoken":
        resolved = _resolve_windows_token_handle(val)
        if resolved:
            val = resolved
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Header 'X-IIS-WindowsAuthToken' contains a Windows token handle ('{val}'), not a username. "
                    "Forward '{LOGON_USER}' via 'X-Forwarded-User' in IIS URL Rewrite, or run on Windows Server with HttpPlatformHandler."
                ),
            )
    if config.STRIP_USERNAME_DOMAIN:
        if "\\" in val:
            val = val.split("\\")[-1].strip()
        if "@" in val:
            val = val.split("@", 1)[0].strip()
    return val


def _check_nested_admin_group(conn: "Connection", user_dn: str) -> bool:
    """
    Uses Active Directory's LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941)
    to verify transitive membership in LDAP_ADMIN_GROUP_DN.
    """
    if not config.LDAP_ADMIN_GROUP_DN:
        return False
    escaped_dn = _escape_ldap_filter(user_dn)
    escaped_grp = _escape_ldap_filter(config.LDAP_ADMIN_GROUP_DN)
    nested_filter = f"(&(distinguishedName={escaped_dn})(memberOf:1.2.840.113556.1.4.1941:={escaped_grp}))"
    conn.search(
        search_base=config.LDAP_BASE_DN,
        search_filter=nested_filter,
        search_scope=SUBTREE,
        attributes=["distinguishedName"],
    )
    return bool(conn.entries)


def _lookup_ldap_user(
    raw_username: str,
    password: Optional[str] = None,
    verify_password: bool = True,
    auth_method: str = "ldap",
) -> Optional[AuthUser]:
    """
    Queries Active Directory / LDAP for a user's profile and group membership.
    When `verify_password=False` (used by hybrid `iis-ldap` mode), trusts the
    upstream IIS Windows Authentication identity and only resolves AD attributes/groups.
    """
    if not HAS_LDAP3:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="LDAP authentication is enabled in configuration, but the 'ldap3' package is not installed.",
        )

    if not config.LDAP_SERVER_URL or not config.LDAP_BASE_DN:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="LDAP_SERVER_URL or LDAP_BASE_DN is not configured in service environment.",
        )

    lookup_name = _normalize_username(raw_username)

    try:
        server = _build_ldap_server()

        if config.LDAP_BIND_DN and config.LDAP_BIND_PASSWORD:
            service_conn = Connection(
                server,
                user=config.LDAP_BIND_DN,
                password=config.LDAP_BIND_PASSWORD,
                auto_bind=False,
            )
            if config.LDAP_START_TLS and not config.LDAP_USE_SSL:
                service_conn.open()
                service_conn.start_tls()
            service_conn.bind()

            safe_user = _escape_ldap_filter(lookup_name)
            search_filter = config.LDAP_USER_SEARCH_FILTER.replace("{username}", safe_user)
            service_conn.search(
                search_base=config.LDAP_BASE_DN,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=["distinguishedName", "memberOf", "sAMAccountName", "displayName", "mail"],
            )

            if not service_conn.entries:
                service_conn.unbind()
                return None

            user_entry = service_conn.entries[0]
            user_dn = str(user_entry.distinguishedName)
            member_of: List[str] = [str(g).lower() for g in getattr(user_entry, "memberOf", [])]
            display_name = str(getattr(user_entry, "displayName", "") or "") or lookup_name
            email = str(getattr(user_entry, "mail", "") or "") or None

            is_admin = False
            if config.LDAP_ADMIN_GROUP_DN:
                is_admin = any(config.LDAP_ADMIN_GROUP_DN in group_dn for group_dn in member_of)
                if not is_admin and config.LDAP_NESTED_GROUPS:
                    is_admin = _check_nested_admin_group(service_conn, user_dn)

            service_conn.unbind()

            if verify_password:
                user_conn = Connection(server, user=user_dn, password=password or "", auto_bind=False)
                if config.LDAP_START_TLS and not config.LDAP_USE_SSL:
                    user_conn.open()
                    user_conn.start_tls()
                if not user_conn.bind():
                    return None
                user_conn.unbind()

            if not is_admin and auth_method == "iis-ldap":
                is_admin = _is_iis_admin(raw_username)

            return AuthUser(
                username=raw_username.strip(),
                role="admin" if is_admin else "editor",
                auth_method=auth_method,
                display_name=display_name,
                email=email,
                groups=member_of,
            )

        else:
            if verify_password:
                user_conn = Connection(server, user=f"{lookup_name}@{config.LDAP_BASE_DN}", password=password or "")
                if not user_conn.bind():
                    return None
                user_conn.unbind()
            is_admin = _is_iis_admin(raw_username) if auth_method == "iis-ldap" else False
            return AuthUser(
                username=raw_username.strip(),
                role="admin" if is_admin else "editor",
                auth_method=auth_method,
                display_name=lookup_name,
            )

    except HTTPException:
        raise
    except Exception as ldap_err:
        print(f"[Auth LDAP Error] Failed during LDAP query: {ldap_err}")
        return None


def _verify_ldap_credentials(username: str, password: str) -> Optional[AuthUser]:
    """Validates username + password against LDAP/AD."""
    return _lookup_ldap_user(username, password=password, verify_password=True, auth_method="ldap")


def resolve_iis_ldap_user(raw_username: str) -> AuthUser:
    """
    Resolves an IIS-authenticated Windows user via LDAPS with TTL caching.
    Falls back to IIS_ADMIN_USERS whitelist if AD lookup fails or is unconfigured.
    """
    cache_key = raw_username.strip().lower()
    now = time.time()
    if config.LDAP_CACHE_TTL_SEC > 0 and cache_key in _LDAP_USER_CACHE:
        expires_at, cached_user = _LDAP_USER_CACHE[cache_key]
        if now < expires_at:
            return cached_user

    resolved = None
    if config.LDAP_SERVER_URL and config.LDAP_BASE_DN and config.LDAP_BIND_DN:
        try:
            resolved = _lookup_ldap_user(raw_username, verify_password=False, auth_method="iis-ldap")
        except HTTPException:
            resolved = None

    if resolved is None:
        short = _normalize_username(raw_username)
        resolved = AuthUser(
            username=raw_username.strip(),
            role="admin" if _is_iis_admin(raw_username) else "editor",
            auth_method="iis-ldap",
            display_name=short,
        )

    if config.LDAP_CACHE_TTL_SEC > 0:
        _LDAP_USER_CACHE[cache_key] = (now + config.LDAP_CACHE_TTL_SEC, resolved)

    return resolved


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPBasicCredentials] = Security(basic_security)
) -> AuthUser:
    """
    FastAPI dependency that extracts and validates user credentials according
    to the configured AUTH_METHOD setting.
    """
    method = config.AUTH_METHOD

    # Optional emergency/automation Master Key fallback when enabled
    if method != "master-key" and config.ALLOW_MASTER_KEY_FALLBACK:
        provided_key = request.headers.get("X-Master-Key")
        if not provided_key:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                provided_key = auth_header[7:].strip()
        if provided_key and secrets.compare_digest(provided_key, config.MASTER_KEY):
            acting_user = request.headers.get("X-Username") or "master-admin"
            return AuthUser(
                username=acting_user.strip(),
                role="admin",
                auth_method="master-key",
                display_name=acting_user.strip(),
            )

    # --------------------------------------------------------------------------
    # 1. OPEN / DEV MODE
    # --------------------------------------------------------------------------
    if method == "none":
        dev_username = request.headers.get("X-Username", "dev-user").strip() or "dev-user"
        return AuthUser(username=dev_username, role="admin", auth_method="none", display_name=dev_username)

    # --------------------------------------------------------------------------
    # 2. MASTER KEY AUTHENTICATION
    # --------------------------------------------------------------------------
    elif method == "master-key":
        provided_key = (
            request.headers.get("X-Master-Key")
            or (request.headers.get("Authorization", "")[7:].strip()
                if request.headers.get("Authorization", "").startswith("Bearer ") else None)
            or request.cookies.get("bpmn_master_key")
            or request.query_params.get("key")
        )

        if not provided_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Please provide a valid 'X-Master-Key' header, 'Bearer' token, or session cookie.",
                headers={"WWW-Authenticate": "Bearer"}
            )

        if not secrets.compare_digest(provided_key, config.MASTER_KEY):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid master key credentials."
            )

        acting_user = request.headers.get("X-Username") or request.cookies.get("bpmn_user") or "master-admin"
        return AuthUser(
            username=acting_user.strip(),
            role="admin",
            auth_method="master-key",
            display_name=acting_user.strip(),
        )

    # --------------------------------------------------------------------------
    # 3. IIS / REVERSE PROXY IDENTITY HEADER
    # --------------------------------------------------------------------------
    elif method == "iis-header":
        username = extract_iis_username(request)
        if not username:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Missing identity header '{config.IIS_HEADER_NAME}'. Ensure Windows Auth is enabled in IIS."
            )

        role = "admin" if _is_iis_admin(username) else "editor"
        return AuthUser(
            username=username,
            role=role,
            auth_method="iis-header",
            display_name=_normalize_username(username),
        )

    # --------------------------------------------------------------------------
    # 4. HYBRID IIS + LDAPS GROUP RESOLUTION
    # --------------------------------------------------------------------------
    elif method == "iis-ldap":
        username = extract_iis_username(request)
        if not username:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Missing identity header '{config.IIS_HEADER_NAME}'. Ensure Windows Auth is enabled in IIS."
            )
        return resolve_iis_ldap_user(username)

    # --------------------------------------------------------------------------
    # 5. LDAP / ACTIVE DIRECTORY BASIC AUTH
    # --------------------------------------------------------------------------
    elif method == "ldap":
        if not credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="LDAP credentials required.",
                headers={"WWW-Authenticate": "Basic realm='BPMN Architect'"}
            )

        auth_user = _verify_ldap_credentials(credentials.username, credentials.password)
        if not auth_user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid LDAP username or password.",
                headers={"WWW-Authenticate": "Basic realm='BPMN Architect'"}
            )

        return auth_user

    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unsupported AUTH_METHOD '{method}' in service configuration."
        )


def require_admin(current_user: AuthUser = Security(get_current_user)) -> AuthUser:
    """
    FastAPI dependency guard enforcing that the active user possesses the 'admin' role.
    """
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative privileges required for this action."
        )
    return current_user
