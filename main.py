"""
==============================================================================
BPMN ARCHITECT SERVICE - MAIN APPLICATION
==============================================================================
Headless, high-performance microservice providing:
- BPMN 2.0 XML and SVG validation & sanitization (XXE/XSS hardened)
- Dual-save persistence for high-availability static web hosting
- Cooperative soft-lock & collaborator presence tracking
- Kroki-like direct SVG image rendering (/api/diagram/{id}/svg)
- Multi-protocol authentication (Master Key, IIS X-Header, LDAP)
==============================================================================
"""

import asyncio
import time
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, FastAPI, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

import config
from components.models import (
    AuthUser,
    IdentityResponse,
    CreateDiagramRequest,
    UpdateMetadataRequest,
    SaveDiagramPayload,
    DiagramSummary,
    FolderSummary,
    RenameFolderRequest,
    PublishVersionRequest,
    LockActionRequest,
    LockStatusResponse,
)
from components.auth import get_current_user, require_admin, resolve_iis_ldap_user, extract_iis_username
from components.database import db
from components.security import validate_bpmn_xml, validate_and_sanitize_svg
from components.storage import storage, sanitize_diagram_id, parse_diagram_ref
from components.lock_manager import lock_manager

# Service Startup Timestamp for live uptime tracking
SERVICE_START_TIME = datetime.now(timezone.utc)

# Setup Jinja2 template rendering for the status board
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


async def _audit_retention_loop():
    """Periodically prunes expired audit logs every 6 hours."""
    while True:
        await asyncio.sleep(6 * 3600)
        try:
            pruned = db.prune_audit_logs()
            if pruned:
                print(f"[Audit Retention] Pruned {pruned} expired audit log entries.")
        except Exception as exc:
            print(f"[Audit Retention Warning] Failed to prune audit logs: {exc}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initializes SQL tables, syncs disk metadata, and starts audit retention."""
    db.init_tables()
    db.sync_from_disk(config.STORAGE_PATH)
    pruned = db.prune_audit_logs()
    if pruned:
        print(f"[Audit Retention] Startup pruned {pruned} expired audit log entries.")
    retention_task = asyncio.create_task(_audit_retention_loop())
    try:
        yield
    finally:
        retention_task.cancel()
        try:
            await retention_task
        except asyncio.CancelledError:
            pass


# Router holding all service endpoints; mounted under SERVICE_ROOT_PATH
router = APIRouter()
STATIC_DIR = Path(__file__).resolve().parent / "static"


def build_app(root_prefix: str = config.SERVICE_ROOT_PATH) -> FastAPI:
    """
    Constructs the FastAPI application mounted strictly under `root_prefix`
    (driven by SERVICE_ROOT_PATH in .env).
    """
    norm = root_prefix.strip().strip("/")
    prefix = f"/{norm}" if norm else ""

    application = FastAPI(
        title="BPMN Architect Service",
        description="Headless API service for collaborative BPMN diagramming and static rendering",
        version="2.0.0",
        docs_url=f"{prefix}/docs",
        redoc_url=f"{prefix}/redoc",
        openapi_url=f"{prefix}/openapi.json",
        lifespan=lifespan,
    )
    application.state.root_prefix = prefix

    if STATIC_DIR.exists():
        application.mount(f"{prefix}/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    application.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return application


# ------------------------------------------------------------------------------
# 2. STATUS BOARD & HEALTH DISCOVERY
# ------------------------------------------------------------------------------

@router.get("/", response_class=HTMLResponse, tags=["System"])
async def service_status_board(request: Request):
    """
    Renders the live operational status board for the BPMN Architect Service.
    """
    now = datetime.now(timezone.utc)
    uptime_delta = now - SERVICE_START_TIME
    uptime_seconds = int(uptime_delta.total_seconds())

    days = uptime_seconds // 86400
    rem = uptime_seconds % 86400
    hours = rem // 3600
    minutes = (rem % 3600) // 60
    seconds = rem % 60

    uptime_formatted = ""
    if days > 0:
        uptime_formatted += f"{days}d "
    if hours > 0 or days > 0:
        uptime_formatted += f"{hours}h "
    uptime_formatted += f"{minutes}m {seconds}s"

    all_diagrams = storage.list_diagrams(include_deleted=False)
    diagram_count = len(all_diagrams)

    # Calculate active locks
    active_locks = 0
    for d in all_diagrams:
        st = await lock_manager.get_status(d["id"])
        d["locked_by"] = st.get("locked_by")
        if st.get("is_locked"):
            active_locks += 1

    storage_str = str(config.STORAGE_PATH)
    storage_short = storage_str if len(storage_str) < 35 else "..." + storage_str[-32:]

    return templates.TemplateResponse(
        request=request,
        name="status.html",
        context={
            "request": request,
            "version": "2.0.0",
            "uptime_seconds": uptime_seconds,
            "uptime_formatted": uptime_formatted,
            "start_iso": SERVICE_START_TIME.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "diagram_count": diagram_count,
            "active_locks_count": active_locks,
            "storage_path": storage_str,
            "storage_path_short": storage_short,
            "max_payload_mb": config.MAX_PAYLOAD_SIZE_MB,
            "auth_method": config.AUTH_METHOD,
            "ui_base_url": config.UI_BASE_URL,
            "root_path": getattr(request.app.state, "root_prefix", config.SERVICE_ROOT_PATH),
            "recent_diagrams": all_diagrams[:10],
        }
    )


@router.get("/health", tags=["System"])
def health_check():
    """
    Returns service health status, runtime configuration, and active auth method.
    """
    return {
        "status": "healthy",
        "service": "BPMN Architect Service",
        "version": "2.0.0",
        "auth_method": config.AUTH_METHOD,
        "max_payload_size_mb": config.MAX_PAYLOAD_SIZE_MB,
        "storage_directory": str(config.STORAGE_PATH),
    }


def _get_capabilities() -> dict:
    """Returns active server-side governance and feature flags for the UI."""
    return {
        "auth_method": config.AUTH_METHOD,
        "allow_private_diagrams": config.ALLOW_PRIVATE_DIAGRAMS,
        "default_diagram_visibility": config.DEFAULT_DIAGRAM_VISIBILITY,
        "allow_final_locking": config.ALLOW_FINAL_LOCKING,
        "final_edit_policy": config.FINAL_EDIT_POLICY,
        "allow_user_delete": config.ALLOW_USER_DELETE,
        "allow_public_library_search": config.ALLOW_PUBLIC_LIBRARY_SEARCH,
        "virtual_folders_mode": config.VIRTUAL_FOLDERS,
        "enable_svg_endpoint": config.ENABLE_SVG_ENDPOINT,
        "enable_soft_locks": config.ENABLE_SOFT_LOCKS,
        "enable_audit_log": config.ENABLE_AUDIT_LOG,
    }


def _client_ip(request: Request) -> Optional[str]:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None


def _assert_can_view(meta: dict, user: AuthUser) -> None:
    """Enforces private diagram read access."""
    if meta.get("visibility") == "private":
        if not user.is_admin and meta.get("author") != user.username:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: this diagram is marked as Private.",
            )


def _assert_can_edit(meta: dict, user: AuthUser, allow_unfinalize: bool = False) -> None:
    """Enforces private visibility and 'Final' lock governance rules."""
    _assert_can_view(meta, user)
    if meta.get("is_final") and not allow_unfinalize:
        policy = config.FINAL_EDIT_POLICY
        if policy == "admin_only" and not user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This diagram is marked as Final. Only administrators may edit or re-open it.",
            )
        if policy == "author_or_admin" and not user.is_admin and meta.get("author") != user.username:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This diagram is marked as Final. Only the author or an administrator may edit or re-open it.",
            )


@router.get("/api/identity", response_model=IdentityResponse, tags=["System"])
async def get_identity(current_user: AuthUser = Depends(get_current_user)):
    """
    Resolves the authenticated user's profile, AD groups, role, and active
    governance/feature flags for the decoupled UI.
    """
    return IdentityResponse(
        username=current_user.username,
        display_name=current_user.display_name or current_user.username,
        email=current_user.email,
        role=current_user.role,
        is_admin=current_user.is_admin,
        auth_method=current_user.auth_method,
        groups=current_user.groups,
        capabilities=_get_capabilities(),
    )


# ------------------------------------------------------------------------------
# 2B. ADMINISTRATIVE PORTAL & AUTHENTICATION
# ------------------------------------------------------------------------------

@router.get("/admin", response_class=HTMLResponse, tags=["Admin"])
async def admin_portal(request: Request):
    """
    Renders the Administrative Management Console.
    Provides session lock overrides, diagram deletion/recovery,
    and storage activity auditing under authenticated administrative governance.
    """
    method = config.AUTH_METHOD
    is_authenticated = False
    current_username = ""
    auth_err = ""

    # Strategy 1: Open / Dev Mode
    if method == "none":
        is_authenticated = True
        current_username = "dev-user (Dev Mode)"

    # Strategy 2: Master Key
    elif method == "master-key":
        provided_key = (
            request.headers.get("X-Master-Key")
            or request.cookies.get("bpmn_master_key")
            or request.query_params.get("key")
        )
        if provided_key:
            if secrets.compare_digest(provided_key.strip(), config.MASTER_KEY):
                is_authenticated = True
                current_username = request.cookies.get("bpmn_user") or "master-admin"
            else:
                auth_err = "Invalid Master Key credentials."

    # Strategy 3: IIS Windows Auth Header (or Hybrid IIS + LDAPS)
    elif method in ("iis-header", "iis-ldap"):
        try:
            raw_user = extract_iis_username(request)
        except HTTPException as iis_exc:
            raw_user = None
            auth_err = str(iis_exc.detail)
        if raw_user:
            if method == "iis-ldap":
                auth_user = resolve_iis_ldap_user(raw_user)
                if auth_user.is_admin:
                    is_authenticated = True
                    current_username = auth_user.display_name or auth_user.username
                else:
                    auth_err = f"User '{raw_user}' is not in the authorized AD admin group."
            else:
                norm = raw_user.lower()
                short = norm.split("\\")[-1] if "\\" in norm else norm
                if any(norm == a or short == a for a in config.IIS_ADMIN_USERS):
                    is_authenticated = True
                    current_username = raw_user
                else:
                    auth_err = f"User '{raw_user}' is authenticated via Windows Auth but not in the admin whitelist."
        elif not auth_err:
            auth_err = f"Missing Windows authentication header '{config.IIS_HEADER_NAME}'."

    # Strategy 4: Active Directory / LDAP Basic Auth
    elif method == "ldap":
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Basic "):
            import base64
            try:
                decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
                u, p = decoded.split(":", 1)
                from components.auth import _verify_ldap_credentials
                auth_user = _verify_ldap_credentials(u, p)
                if auth_user and auth_user.is_admin:
                    is_authenticated = True
                    current_username = auth_user.username
                else:
                    auth_err = "User is not an authorized LDAP administrator."
            except Exception as ldap_exc:
                auth_err = f"LDAP verification failed: {ldap_exc}"

    # If unauthenticated, display the login panel
    if not is_authenticated:
        return templates.TemplateResponse(
            request=request,
            name="admin.html",
            context={
                "request": request,
                "is_authenticated": False,
                "auth_method": method,
                "auth_error": auth_err,
                "current_user": None,
                "diagrams": [],
                "storage_files": [],
                "storage_groups": [],
                "total_storage_files_count": 0,
                "storage_audit_limit": config.STORAGE_AUDIT_LIMIT,
                "storage_audit_max_days": config.STORAGE_AUDIT_MAX_DAYS,
                "active_count": 0,
                "deleted_count": 0,
                "lock_count": 0,
                "ui_base_url": config.UI_BASE_URL,
                "root_path": getattr(request.app.state, "root_prefix", config.SERVICE_ROOT_PATH),
                "storage_path": str(config.STORAGE_PATH),
                "audit_logs": [],
                "audit_retention": config.AUDIT_LOGS_RETENTION,
            }
        )

    # Gather full diagram inventory (including soft-deleted)
    all_diagrams = storage.list_diagrams(include_deleted=True)
    active_count = 0
    deleted_count = 0
    lock_count = 0

    for d in all_diagrams:
        # Query live lock status
        st = await lock_manager.get_status(d["id"])
        d["is_locked"] = st.get("is_locked", False)
        d["locked_by"] = st.get("locked_by")
        d["lock_expires_in_sec"] = st.get("expires_in_sec", 0)

        if d.get("is_deleted"):
            deleted_count += 1
        else:
            active_count += 1

        if d["is_locked"]:
            lock_count += 1

    # Gather physical storage folder activity grouped by Diagram ID
    storage_groups_map = {}
    cutoff_timestamp = 0
    if config.STORAGE_AUDIT_MAX_DAYS > 0:
        cutoff_timestamp = time.time() - (config.STORAGE_AUDIT_MAX_DAYS * 86400)

    total_storage_files_count = 0
    if config.STORAGE_PATH.exists():
        diagram_dirs = [d for d in config.STORAGE_PATH.iterdir() if d.is_dir()]
        for d_dir in diagram_dirs:
            files_in_dir = [p for p in d_dir.rglob("*") if p.is_file()]
            total_storage_files_count += len(files_in_dir)
            if not files_in_dir:
                continue
            latest_m = max(p.stat().st_mtime for p in files_in_dir)
            if cutoff_timestamp > 0 and latest_m < cutoff_timestamp:
                continue

            grp = {
                "id": d_dir.name,
                "has_bpmn": False,
                "bpmn_size_kb": None,
                "has_svg": False,
                "svg_size_kb": None,
                "has_json": False,
                "json_size_kb": None,
                "other_files": [],
                "total_size_kb": 0.0,
                "latest_mtime": latest_m,
                "latest_mtime_iso": datetime.fromtimestamp(latest_m, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "file_count": len(files_in_dir),
            }
            for p in files_in_dir:
                size_kb = round(p.stat().st_size / 1024, 1)
                grp["total_size_kb"] = round(grp["total_size_kb"] + size_kb, 1)
                if p.parent == d_dir and p.name == "diagram.bpmn":
                    grp["has_bpmn"] = True
                    grp["bpmn_size_kb"] = size_kb
                elif p.parent == d_dir and p.name == "diagram.svg":
                    grp["has_svg"] = True
                    grp["svg_size_kb"] = size_kb
                elif p.parent == d_dir and p.name == "metadata.json":
                    grp["has_json"] = True
                    grp["json_size_kb"] = size_kb
                else:
                    rel_name = str(p.relative_to(d_dir))
                    grp["other_files"].append(f"{rel_name} ({size_kb} KB)")
            storage_groups_map[d_dir.name] = grp

    storage_groups = sorted(storage_groups_map.values(), key=lambda g: g["latest_mtime"], reverse=True)[:config.STORAGE_AUDIT_LIMIT]
    audit_logs = db.query_audit_logs(limit=250)

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "request": request,
            "is_authenticated": True,
            "auth_method": method,
            "current_user": current_username,
            "diagrams": all_diagrams,
            "storage_groups": storage_groups,
            "audit_logs": audit_logs,
            "audit_retention": config.AUDIT_LOGS_RETENTION,
            "total_storage_files_count": total_storage_files_count,
            "storage_audit_limit": config.STORAGE_AUDIT_LIMIT,
            "storage_audit_max_days": config.STORAGE_AUDIT_MAX_DAYS,
            "active_count": active_count,
            "deleted_count": deleted_count,
            "lock_count": lock_count,
            "ui_base_url": config.UI_BASE_URL,
            "root_path": getattr(request.app.state, "root_prefix", config.SERVICE_ROOT_PATH),
            "storage_path": str(config.STORAGE_PATH),
        }
    )


@router.post("/api/admin/login", tags=["Admin"])
async def admin_login(payload: dict, response: Response):
    """
    Authenticates administrative session and sets browser cookie.
    """
    master_key = payload.get("master_key", "").strip()
    if config.AUTH_METHOD == "master-key":
        if not secrets.compare_digest(master_key, config.MASTER_KEY):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Master Key.")
        response.set_cookie(
            key="bpmn_master_key",
            value=master_key,
            path="/",
            max_age=86400,
            samesite="lax",
            httponly=False
        )
        return {"status": "success", "username": "master-admin"}
    return {"status": "success", "username": "dev-user"}


@router.post("/api/admin/logout", tags=["Admin"])
async def admin_logout(response: Response):
    """
    Clears administrative session cookie.
    """
    response.delete_cookie(key="bpmn_master_key", path="/")
    return {"status": "logged_out"}


# ------------------------------------------------------------------------------
# 3. DIAGRAM LIBRARY & RETRIEVAL
# ------------------------------------------------------------------------------

@router.get("/api/folders", response_model=List[FolderSummary], tags=["Diagrams"])
async def list_folders(
    include_deleted: bool = False,
    current_user: AuthUser = Depends(get_current_user),
):
    """
    Returns distinct virtual folder paths visible to the authenticated user
    along with diagram counts per folder.
    """
    rows = db.list_folders(
        username=current_user.username,
        is_admin=current_user.is_admin,
        include_deleted=include_deleted if current_user.is_admin else False,
    )
    return [FolderSummary(**r) for r in rows]


@router.post("/api/folders/rename", tags=["Admin"])
async def rename_folder(
    payload: RenameFolderRequest,
    request: Request,
    current_user: AuthUser = Depends(require_admin),
):
    """
    Administrative bulk-rename of a virtual folder prefix (e.g. /Clinical/Old -> /Clinical/New).
    """
    updated = db.rename_folder(payload.old_path, payload.new_path, config.STORAGE_PATH)
    db.log_audit(
        actor=current_user.username,
        action="RENAME_FOLDER",
        details=f"old={payload.old_path}, new={payload.new_path}, updated={updated}",
        client_ip=_client_ip(request),
    )
    return {"status": "success", "updated_count": updated}


@router.get("/api/diagrams", response_model=List[DiagramSummary], tags=["Diagrams"])
async def list_diagrams(
    include_deleted: bool = False,
    q: Optional[str] = None,
    visibility: Optional[str] = None,
    folder: Optional[str] = None,
    recursive: Optional[bool] = None,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Returns an indexed listing of diagrams filtered by visibility, virtual folder
    (exact or recursive, defaulting to VIRTUAL_FOLDERS mode), and optional search query.
    """
    effective_recursive = (config.VIRTUAL_FOLDERS != "scope") if recursive is None else recursive
    records = db.query_diagrams(
        username=current_user.username,
        is_admin=current_user.is_admin,
        include_deleted=include_deleted if current_user.is_admin else False,
        search_query=q,
        visibility=visibility,
        folder=folder,
        recursive=effective_recursive,
    )
    if not config.ALLOW_PUBLIC_LIBRARY_SEARCH and not current_user.is_admin:
        records = [r for r in records if r.get("author") == current_user.username]

    summaries = []
    for r in records:
        diagram_id = r["id"]
        lock_status = await lock_manager.get_status(diagram_id)

        summaries.append(
            DiagramSummary(
                id=r["id"],
                friendly_name=r.get("friendly_name", "Untitled Process"),
                project_name=r.get("project_name", ""),
                project_description=r.get("project_description", ""),
                author=r.get("author", "unknown"),
                last_edited_by=r.get("last_edited_by"),
                visibility=r.get("visibility", "public"),
                folder_path=r.get("folder_path", "/"),
                is_final=bool(r.get("is_final", False)),
                finalized_by=r.get("finalized_by"),
                finalized_at=r.get("finalized_at"),
                latest_version=r.get("latest_version"),
                versions=r.get("versions") or [],
                diagram_type=r.get("diagram_type", "bpmn"),
                created_at=r.get("created_at", ""),
                updated_at=r.get("updated_at", ""),
                is_deleted=r.get("is_deleted", False),
                has_svg=r.get("has_svg", False),
                locked_by=lock_status.get("locked_by"),
                lock_expires_in_sec=lock_status.get("expires_in_sec"),
            )
        )

    return summaries


@router.post("/api/diagram/new", response_model=DiagramSummary, tags=["Diagrams"])
def create_diagram(
    payload: CreateDiagramRequest,
    request: Request,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Registers and creates a new BPMN diagram on disk and in the SQL index.
    """
    if payload.visibility == "private" and not config.ALLOW_PRIVATE_DIAGRAMS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Private diagrams are disabled by server configuration.",
        )

    initial_xml = payload.initial_xml
    if initial_xml and initial_xml.strip():
        is_valid, err_msg, _ = validate_bpmn_xml(initial_xml.encode("utf-8"))
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid initial BPMN XML: {err_msg}"
            )

    meta = storage.create_diagram(
        friendly_name=payload.friendly_name,
        project_name=payload.project_name or "",
        project_description=payload.project_description or "",
        author=current_user.username,
        initial_xml=initial_xml,
        visibility=payload.visibility,
        folder_path=payload.folder_path,
        diagram_type=payload.diagram_type or "bpmn",
    )

    db.log_audit(
        actor=current_user.username,
        action="CREATE_DIAGRAM",
        diagram_id=meta["id"],
        details=f"visibility={meta['visibility']}, name={meta['friendly_name']}",
        client_ip=_client_ip(request),
    )

    return DiagramSummary(
        id=meta["id"],
        friendly_name=meta["friendly_name"],
        project_name=meta["project_name"],
        project_description=meta["project_description"],
        author=meta["author"],
        last_edited_by=meta["last_edited_by"],
        visibility=meta["visibility"],
        folder_path=meta.get("folder_path", "/"),
        is_final=meta["is_final"],
        finalized_by=meta["finalized_by"],
        finalized_at=meta["finalized_at"],
        latest_version=meta.get("latest_version"),
        versions=meta.get("versions") or [],
        diagram_type=meta["diagram_type"],
        created_at=meta["created_at"],
        updated_at=meta["updated_at"],
        is_deleted=meta["is_deleted"],
        has_svg=False,
        locked_by=None,
        lock_expires_in_sec=0
    )


@router.get("/api/diagram/{diagram_id}", response_model=DiagramSummary, tags=["Diagrams"])
async def get_diagram_metadata(
    diagram_id: str,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Retrieves metadata for a diagram (supports `id` or `id@version` / `id@latest`).
    """
    try:
        clean_id, version = parse_diagram_ref(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    meta = storage.get_metadata(clean_id)
    if not meta or meta.get("is_deleted", False):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found or deleted.")

    _assert_can_view(meta, current_user)

    resolved_version = version
    if resolved_version == "latest":
        resolved_version = meta.get("latest_version")

    if resolved_version:
        versions = meta.get("versions") or []
        if not any(v.get("version") == resolved_version for v in versions):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Version '{resolved_version}' not found.")

    lock_status = await lock_manager.get_status(clean_id)
    svg_exists = storage.read_svg(clean_id, version=resolved_version) is not None

    return DiagramSummary(
        id=meta["id"],
        friendly_name=meta.get("friendly_name", "Untitled Process"),
        project_name=meta.get("project_name", ""),
        project_description=meta.get("project_description", ""),
        author=meta.get("author", "unknown"),
        last_edited_by=meta.get("last_edited_by"),
        visibility=meta.get("visibility", "public"),
        folder_path=meta.get("folder_path", "/"),
        is_final=bool(meta.get("is_final", False)),
        finalized_by=meta.get("finalized_by"),
        finalized_at=meta.get("finalized_at"),
        latest_version=meta.get("latest_version"),
        active_version=resolved_version,
        versions=meta.get("versions") or [],
        diagram_type=meta.get("diagram_type", "bpmn"),
        created_at=meta.get("created_at", ""),
        updated_at=meta.get("updated_at", ""),
        is_deleted=meta.get("is_deleted", False),
        has_svg=svg_exists,
        locked_by=lock_status.get("locked_by"),
        lock_expires_in_sec=lock_status.get("expires_in_sec"),
    )


@router.get("/api/diagram/{diagram_id}/xml", tags=["Diagram Content"])
def get_diagram_xml(diagram_id: str):
    """
    Returns raw BPMN 2.0 XML for a diagram (supports `id`, `id@1.2`, or `id@latest`).
    """
    try:
        clean_id, version = parse_diagram_ref(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    if version == "latest":
        meta = storage.get_metadata(clean_id)
        version = meta.get("latest_version") if meta else None

    xml_content = storage.read_bpmn(clean_id, version=version)
    if not xml_content:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="BPMN diagram XML not found on disk.")

    return Response(
        content=xml_content,
        media_type="application/xml; charset=utf-8",
        headers={"Cache-Control": "no-cache, must-revalidate"}
    )


@router.get("/api/diagram/{diagram_id}/svg", tags=["Diagram Content"])
def get_diagram_svg(diagram_id: str):
    """
    Kroki-like endpoint: Returns the pre-rendered, sanitized SVG image for a diagram
    (supports `id`, `id@1.2`, or `id@latest`).
    """
    if not config.ENABLE_SVG_ENDPOINT:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SVG endpoint is disabled.")
    try:
        clean_id, version = parse_diagram_ref(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    if version == "latest":
        meta = storage.get_metadata(clean_id)
        version = meta.get("latest_version") if meta else None

    svg_content = storage.read_svg(clean_id, version=version)
    if not svg_content and version:
        # Fallback to draft SVG if version didn't capture an SVG
        svg_content = storage.read_svg(clean_id)
    if not svg_content:
        # Fallback friendly placeholder SVG if not yet exported
        fallback_svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="80" viewBox="0 0 400 80">'
            '<rect width="100%" height="100%" fill="#f8f9fa" stroke="#dee2e6" rx="6"/>'
            '<text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle" '
            'fill="#6c757d" font-family="sans-serif" font-size="14">'
            'BPMN SVG Preview Pending (Open and Save in Editor)'
            '</text></svg>'
        )
        return Response(content=fallback_svg, media_type="image/svg+xml; charset=utf-8")

    return Response(
        content=svg_content,
        media_type="image/svg+xml; charset=utf-8",
        headers={"Cache-Control": "public, max-age=60"}
    )


# ------------------------------------------------------------------------------
# 4. DUAL-SAVE & METADATA MODIFICATIONS
# ------------------------------------------------------------------------------

@router.post("/api/diagram/{diagram_id}/save", tags=["Diagram Operations"])
async def save_diagram(
    diagram_id: str,
    payload: SaveDiagramPayload,
    request: Request,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Dual-save endpoint: Atomically writes both the validated BPMN 2.0 XML
    and the pre-rendered, sanitized SVG image.
    Verifies governance permissions and that the user holds the active edit token.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    meta = storage.get_metadata(clean_id)
    if not meta or meta.get("is_deleted", False):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found or deleted.")

    _assert_can_edit(meta, current_user)

    # Step 1: Lock Verification
    if config.ENABLE_SOFT_LOCKS:
        lock_state = await lock_manager.get_status(clean_id)
        if lock_state["is_locked"] and lock_state["locked_by"] != current_user.username:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cannot save: Diagram is currently locked by '{lock_state['locked_by']}'."
            )

    # Step 2: Validate BPMN XML (XXE, entity expansion & schema protection)
    xml_bytes = payload.bpmn_xml.encode("utf-8")
    is_valid_xml, xml_err, _ = validate_bpmn_xml(xml_bytes)
    if not is_valid_xml:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"BPMN XML rejected: {xml_err}")

    # Step 3: Sanitize SVG (XSS, script & event handler stripping)
    sanitized_svg = None
    if payload.svg_content and payload.svg_content.strip():
        svg_bytes = payload.svg_content.encode("utf-8")
        is_valid_svg, svg_err, cleaned_svg = validate_and_sanitize_svg(svg_bytes)
        if not is_valid_svg:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"SVG rejected: {svg_err}")
        sanitized_svg = cleaned_svg

    # Step 4: Atomic Persistence
    metadata_updates = {}
    if payload.friendly_name is not None:
        metadata_updates["friendly_name"] = payload.friendly_name
    if payload.project_name is not None:
        metadata_updates["project_name"] = payload.project_name
    if payload.project_description is not None:
        metadata_updates["project_description"] = payload.project_description
    if payload.folder_path is not None:
        metadata_updates["folder_path"] = payload.folder_path
    if payload.visibility in ("public", "private"):
        if payload.visibility == "private" and not config.ALLOW_PRIVATE_DIAGRAMS:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Private diagrams are disabled.")
        if not current_user.is_admin and meta.get("author") != current_user.username:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the author or an admin may change visibility.")
        metadata_updates["visibility"] = payload.visibility
    if payload.is_final is not None:
        if not config.ALLOW_FINAL_LOCKING:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Final locking is disabled.")
        if not current_user.is_admin and meta.get("author") != current_user.username:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the author or an admin may change Final status.")
        metadata_updates["is_final"] = payload.is_final
        metadata_updates["finalized_by"] = current_user.username if payload.is_final else None
        metadata_updates["finalized_at"] = datetime.now(timezone.utc).isoformat() if payload.is_final else None

    updated_meta = storage.save_diagram(
        diagram_id=clean_id,
        bpmn_xml=payload.bpmn_xml,
        sanitized_svg=sanitized_svg,
        editor=current_user.username,
        metadata_updates=metadata_updates if metadata_updates else None
    )

    db.log_audit(
        actor=current_user.username,
        action="SAVE_FINAL_OVERRIDE" if meta.get("is_final") else "SAVE_DIAGRAM",
        diagram_id=clean_id,
        details=f"has_svg={sanitized_svg is not None}",
        client_ip=_client_ip(request),
    )

    # Step 5: Extend active lock upon successful save
    if config.ENABLE_SOFT_LOCKS:
        await lock_manager.acquire_lock(clean_id, current_user.username)

    return {
        "status": "success",
        "message": "Diagram and SVG saved successfully.",
        "updated_at": updated_meta["updated_at"],
        "has_svg": sanitized_svg is not None
    }


@router.post("/api/diagram/{diagram_id}/metadata", tags=["Diagram Operations"])
def update_diagram_metadata(
    diagram_id: str,
    payload: UpdateMetadataRequest,
    request: Request,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Updates descriptive metadata, visibility, and Final governance state.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    meta = storage.get_metadata(clean_id)
    if not meta:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found.")

    _assert_can_edit(meta, current_user, allow_unfinalize=(payload.is_final is False))

    updates = {}
    if payload.friendly_name is not None:
        updates["friendly_name"] = payload.friendly_name
    if payload.project_name is not None:
        updates["project_name"] = payload.project_name
    if payload.project_description is not None:
        updates["project_description"] = payload.project_description
    if payload.folder_path is not None:
        updates["folder_path"] = payload.folder_path

    if payload.visibility is not None:
        if payload.visibility not in ("public", "private"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Visibility must be 'public' or 'private'.")
        if payload.visibility == "private" and not config.ALLOW_PRIVATE_DIAGRAMS:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Private diagrams are disabled.")
        if not current_user.is_admin and meta.get("author") != current_user.username:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the author or an admin may change visibility.")
        updates["visibility"] = payload.visibility

    if payload.is_final is not None:
        if not config.ALLOW_FINAL_LOCKING:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Final locking is disabled.")
        if not current_user.is_admin and meta.get("author") != current_user.username:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the author or an admin may change Final status.")
        updates["is_final"] = payload.is_final
        updates["finalized_by"] = current_user.username if payload.is_final else None
        updates["finalized_at"] = datetime.now(timezone.utc).isoformat() if payload.is_final else None

    result = storage.update_metadata(clean_id, updates, editor=current_user.username)
    db.log_audit(
        actor=current_user.username,
        action="UPDATE_METADATA",
        diagram_id=clean_id,
        details=", ".join(f"{k}={v}" for k, v in updates.items()),
        client_ip=_client_ip(request),
    )

    return {"status": "success", "metadata": result}


@router.post("/api/diagram/{diagram_id}/publish", tags=["Diagram Operations"])
def publish_diagram_version(
    diagram_id: str,
    payload: PublishVersionRequest,
    request: Request,
    current_user: AuthUser = Depends(get_current_user),
):
    """
    Freezes the current active draft into an immutable published version snapshot
    (accessible via `{id}@{version}`). Restricted to the diagram author or admins.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    meta = storage.get_metadata(clean_id)
    if not meta or meta.get("is_deleted", False):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found or deleted.")

    if not current_user.is_admin and meta.get("author") != current_user.username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the diagram author or an administrator may publish a version.",
        )

    try:
        updated_meta = storage.publish_version(
            diagram_id=clean_id,
            version=payload.version,
            publisher=current_user.username,
            notes=payload.notes or "",
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except FileNotFoundError as fe:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(fe))

    db.log_audit(
        actor=current_user.username,
        action="PUBLISH_VERSION",
        diagram_id=clean_id,
        details=f"version={updated_meta.get('latest_version')}",
        client_ip=_client_ip(request),
    )

    return {"status": "published", "version": updated_meta.get("latest_version"), "metadata": updated_meta}


@router.post("/api/diagram/{diagram_id}/delete", tags=["Diagram Operations"])
async def delete_diagram(
    diagram_id: str,
    request: Request,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Marks a diagram as deleted and clears any active edit lock.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    meta = storage.get_metadata(clean_id)
    if not meta:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found.")

    if not config.ALLOW_USER_DELETE:
        if not current_user.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Diagram deletion is restricted to administrators."
            )
    elif meta.get("author") != current_user.username and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the author or an administrator may delete this diagram."
        )

    storage.soft_delete(clean_id, editor=current_user.username)
    await lock_manager.release_lock(clean_id, current_user.username, force=True)
    db.log_audit(
        actor=current_user.username,
        action="DELETE_DIAGRAM",
        diagram_id=clean_id,
        details=f"name={meta.get('friendly_name', clean_id)}",
        client_ip=_client_ip(request),
    )

    return {"status": "deleted", "id": clean_id}


@router.post("/api/diagram/{diagram_id}/restore", tags=["Diagram Operations"])
async def restore_diagram(
    diagram_id: str,
    request: Request,
    current_user: AuthUser = Depends(require_admin)
):
    """
    Administrative recovery: Restores a soft-deleted diagram back to active status.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    meta = storage.get_metadata(clean_id)
    if not meta:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found.")

    storage.update_metadata(clean_id, {"is_deleted": False}, editor=current_user.username)
    db.log_audit(
        actor=current_user.username,
        action="RESTORE_DIAGRAM",
        diagram_id=clean_id,
        details=f"name={meta.get('friendly_name', clean_id)}",
        client_ip=_client_ip(request),
    )
    return {"status": "restored", "id": clean_id, "friendly_name": meta.get("friendly_name", clean_id)}


# ------------------------------------------------------------------------------
# 4B. ADMINISTRATIVE AUDIT LOGS & STORAGE REINDEX
# ------------------------------------------------------------------------------

@router.get("/api/admin/audit-logs", tags=["Admin"])
async def get_audit_logs(
    limit: int = 100,
    offset: int = 0,
    action: Optional[str] = None,
    diagram_id: Optional[str] = None,
    actor: Optional[str] = None,
    current_user: AuthUser = Depends(require_admin),
):
    """Returns paginated audit log entries for administrative review."""
    return db.query_audit_logs(limit=limit, offset=offset, action=action, diagram_id=diagram_id, actor=actor)


@router.post("/api/admin/reindex", tags=["Admin"])
async def admin_reindex_storage(
    request: Request,
    current_user: AuthUser = Depends(require_admin),
):
    """Synchronizes all disk JSON metadata files into the SQL index."""
    synced = db.sync_from_disk(config.STORAGE_PATH)
    db.log_audit(
        actor=current_user.username,
        action="REINDEX_STORAGE",
        details=f"synced={synced}",
        client_ip=_client_ip(request),
    )
    return {"status": "success", "synced_count": synced}


# ------------------------------------------------------------------------------
# 5. COOPERATIVE LOCK & PRESENCE COORDINATION
# ------------------------------------------------------------------------------

@router.post("/api/diagram/{diagram_id}/lock", response_model=LockStatusResponse, tags=["Lock & Presence"])
async def handle_lock_action(
    diagram_id: str,
    payload: LockActionRequest,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Coordinates cooperative soft-lock operations:
    - acquire: Take the edit token
    - heartbeat: Renew edit token and check for handoff requests
    - release: Voluntarily yield the edit token
    - request_handoff: Ask active editor to yield the token
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    action = payload.action

    if action == "acquire":
        meta = storage.get_metadata(clean_id)
        if meta and not meta.get("is_deleted", False):
            _assert_can_edit(meta, current_user)
        res = await lock_manager.acquire_lock(clean_id, current_user.username)
    elif action == "heartbeat":
        res = await lock_manager.heartbeat(clean_id, current_user.username)
    elif action == "release":
        res = await lock_manager.release_lock(clean_id, current_user.username)
    elif action == "request_handoff":
        res = await lock_manager.request_handoff(clean_id, current_user.username)
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported lock action.")

    status_data = await lock_manager.get_status(clean_id)

    return LockStatusResponse(
        diagram_id=clean_id,
        is_locked=status_data["is_locked"],
        locked_by=status_data["locked_by"],
        expires_in_sec=status_data["expires_in_sec"],
        pending_handoff_to=status_data["pending_handoff_to"],
        active_viewers=status_data["active_viewers"],
        status_message=res.get("message", res.get("status", "")),
    )


@router.get("/api/diagram/{diagram_id}/lock/status", response_model=LockStatusResponse, tags=["Lock & Presence"])
async def get_lock_status(diagram_id: str):
    """
    Returns the current lock owner, seconds until expiry, and active viewers.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    data = await lock_manager.get_status(clean_id)
    return LockStatusResponse(
        diagram_id=clean_id,
        is_locked=data["is_locked"],
        locked_by=data["locked_by"],
        expires_in_sec=data["expires_in_sec"],
        pending_handoff_to=data["pending_handoff_to"],
        active_viewers=data["active_viewers"],
        status_message="",
    )


@router.post("/api/diagram/{diagram_id}/presence", tags=["Lock & Presence"])
async def ping_presence(
    diagram_id: str,
    current_user: AuthUser = Depends(get_current_user)
):
    """
    Registers the user as an active viewer of the diagram.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    res = await lock_manager.ping_presence(clean_id, current_user.username)
    return res


@router.post("/api/diagram/{diagram_id}/unlock", tags=["Lock & Presence"])
async def admin_force_unlock(
    diagram_id: str,
    request: Request,
    current_user: AuthUser = Depends(require_admin)
):
    """
    Administrative override: Force releases any active edit token.
    """
    try:
        clean_id = sanitize_diagram_id(diagram_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    res = await lock_manager.release_lock(clean_id, current_user.username, force=True)
    db.log_audit(
        actor=current_user.username,
        action="FORCE_UNLOCK",
        diagram_id=clean_id,
        client_ip=_client_ip(request),
    )
    return res


# Mount all routes strictly under SERVICE_ROOT_PATH
app = build_app(config.SERVICE_ROOT_PATH)
app.include_router(router, prefix=app.state.root_prefix)


# ------------------------------------------------------------------------------
# 6. STANDALONE SERVER RUNNER
# ------------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    print(f"Starting BPMN Architect Service on {config.SERVICE_HOST}:{config.SERVICE_PORT} (prefix='{app.state.root_prefix or '/'}')...")
    uvicorn.run(
        app="main:app",
        host=config.SERVICE_HOST,
        port=config.SERVICE_PORT,
        reload=True,
    )

