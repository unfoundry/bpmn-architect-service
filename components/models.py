"""
==============================================================================
BPMN Architect Service - Pydantic Request & Response Data Models
==============================================================================
Defines strongly-typed schemas used for API inputs, outputs, error representations,
and session identity states.
==============================================================================
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


# ------------------------------------------------------------------------------
# 1. USER & AUTHENTICATION MODELS
# ------------------------------------------------------------------------------

class AuthUser(BaseModel):
    """
    Represents an authenticated user identity and their assigned authorization role.
    """
    username: str = Field(..., description="Unique username or domain account")
    role: str = Field(..., description="Assigned role: 'admin', 'editor', or 'viewer'")
    auth_method: str = Field(..., description="Method used to authenticate: 'master-key', 'iis-header', 'ldap', 'iis-ldap', 'none'")
    display_name: Optional[str] = Field(None, description="Friendly display name (e.g. from Active Directory)")
    email: Optional[str] = Field(None, description="Email address (e.g. from Active Directory)")
    groups: List[str] = Field(default_factory=list, description="Resolved directory group DNs")

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class IdentityResponse(BaseModel):
    """
    Returned by GET /api/identity so the static UI knows who is logged in
    and which server-side governance/feature flags are active.
    """
    username: str
    display_name: str
    email: Optional[str] = None
    role: str
    is_admin: bool
    auth_method: str
    groups: List[str] = Field(default_factory=list)
    capabilities: Dict[str, Any] = Field(default_factory=dict)


# ------------------------------------------------------------------------------
# 2. DIAGRAM METADATA & OPERATIONS
# ------------------------------------------------------------------------------

class CreateDiagramRequest(BaseModel):
    """
    Payload required to register and generate a new BPMN process flow.
    """
    friendly_name: str = Field(..., min_length=1, max_length=120, description="User-friendly name of the flow")
    project_name: Optional[str] = Field("", max_length=120, description="Parent process or project name")
    project_description: Optional[str] = Field("", max_length=1000, description="Optional description of the process")
    initial_xml: Optional[str] = Field(None, description="Optional custom initial BPMN XML string")
    visibility: Optional[str] = Field(None, description="Diagram visibility: 'public' or 'private'")
    folder_path: Optional[str] = Field("/", max_length=500, description="Virtual folder path (e.g. '/Clinical/Emergency')")
    diagram_type: Optional[str] = Field("bpmn", description="Diagram notation type: 'bpmn' or 'dmn'")


class UpdateMetadataRequest(BaseModel):
    """
    Payload for updating diagram descriptive details without modifying XML.
    """
    friendly_name: Optional[str] = Field(None, min_length=1, max_length=120)
    project_name: Optional[str] = Field(None, max_length=120)
    project_description: Optional[str] = Field(None, max_length=1000)
    visibility: Optional[str] = Field(None, description="Diagram visibility: 'public' or 'private'")
    folder_path: Optional[str] = Field(None, max_length=500, description="Virtual folder path")
    is_final: Optional[bool] = Field(None, description="Whether diagram is marked as Final")


class SaveDiagramPayload(BaseModel):
    """
    Dual-save payload submitted when saving an edited diagram:
    Carries both the BPMN 2.0 XML model and the pre-rendered SVG export.
    """
    bpmn_xml: str = Field(..., description="Full BPMN 2.0 XML representation")
    svg_content: Optional[str] = Field(None, description="Pre-rendered SVG export of the diagram")
    friendly_name: Optional[str] = Field(None, max_length=120)
    project_name: Optional[str] = Field(None, max_length=120)
    project_description: Optional[str] = Field(None, max_length=1000)
    visibility: Optional[str] = Field(None, description="Diagram visibility: 'public' or 'private'")
    folder_path: Optional[str] = Field(None, max_length=500, description="Virtual folder path")
    is_final: Optional[bool] = Field(None, description="Whether diagram is marked as Final")


class VersionEntry(BaseModel):
    """Immutable published snapshot metadata."""
    version: str
    published_by: str
    published_at: str
    notes: str = ""


class PublishVersionRequest(BaseModel):
    """Payload to freeze the current draft as a published version."""
    version: str = Field(..., min_length=1, max_length=32, description="Version tag e.g. '1.0', '1.2'")
    notes: Optional[str] = Field("", max_length=500)


class DiagramSummary(BaseModel):
    """
    Summary view of a diagram returned in library listings and metadata lookups.
    """
    id: str
    friendly_name: str
    project_name: str
    project_description: str
    author: str
    last_edited_by: Optional[str] = None
    visibility: str = "public"
    folder_path: str = "/"
    is_final: bool = False
    finalized_by: Optional[str] = None
    finalized_at: Optional[str] = None
    latest_version: Optional[str] = None
    active_version: Optional[str] = None
    versions: List[VersionEntry] = Field(default_factory=list)
    diagram_type: str = "bpmn"
    created_at: str
    updated_at: str
    is_deleted: bool = False
    has_svg: bool = False
    locked_by: Optional[str] = None
    lock_expires_in_sec: Optional[int] = None


class FolderSummary(BaseModel):
    """Virtual folder path and count of visible diagrams."""
    path: str
    count: int


class RenameFolderRequest(BaseModel):
    """Payload to rename or move a virtual folder prefix."""
    old_path: str = Field(..., min_length=1, max_length=500)
    new_path: str = Field(..., min_length=1, max_length=500)
    locked_by: Optional[str] = None
    lock_expires_in_sec: Optional[int] = None


class FolderSummary(BaseModel):
    """Virtual folder path and count of visible diagrams."""
    path: str
    count: int


class RenameFolderRequest(BaseModel):
    """Payload to rename or move a virtual folder prefix."""
    old_path: str = Field(..., min_length=1, max_length=500)
    new_path: str = Field(..., min_length=1, max_length=500)


# ------------------------------------------------------------------------------
# 3. COOPERATIVE LOCK & PRESENCE MODELS
# ------------------------------------------------------------------------------

class LockActionRequest(BaseModel):
    """
    Actions that can be requested on a diagram edit lock:
    - "acquire"        : Attempt to take the lock
    - "heartbeat"      : Renew / extend existing lock
    - "release"        : Voluntarily yield the lock
    - "request_handoff": Ask current lock holder to yield the token
    """
    action: str = Field(..., pattern="^(acquire|heartbeat|release|request_handoff)$")


class LockStatusResponse(BaseModel):
    """
    Current status of the diagram's lock and live viewer presence.
    """
    diagram_id: str
    is_locked: bool
    locked_by: Optional[str] = None
    expires_in_sec: int = 0
    pending_handoff_to: Optional[str] = None
    active_viewers: List[str] = Field(default_factory=list)
    status_message: str = ""

