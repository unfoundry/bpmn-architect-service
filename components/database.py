"""
==============================================================================
BPMN Architect Service - SQL Database & Audit Persistence Layer
==============================================================================
Provides high-speed SQL indexing for diagram metadata (supporting SQLite by
default and SQL Server via DATABASE_URL) alongside automatic retention-managed
audit logging.

Design Principles:
1. Dual-Persistence Resilience:
   Physical `.bpmn` and `.svg` files remain in STORAGE_PATH for zero-downtime
   static serving (`dataStaticServeUrl`). This SQL layer acts as the fast
   query/search index and governance audit store.
2. DBA-Friendly Schema Control:
   When `BUILD_SYS_TABLES=true`, tables are created idempotently on startup.
   Locked-down SQL Server environments can set `BUILD_SYS_TABLES=false` and
   apply DDL out-of-band.
3. Automatic Audit Retention:
   `AUDIT_LOGS_RETENTION` (e.g. `30d`) prunes expired audit rows on startup and
   periodically in the background.
==============================================================================
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Integer,
    String,
    Text,
    create_engine,
    delete,
    event,
    func,
    inspect,
    or_,
    select,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

import config


def normalize_folder_path(raw_path: Optional[str]) -> str:
    """
    Normalizes a virtual folder path into a clean POSIX-style path:
    - Always starts with '/'
    - No trailing '/' (except root '/')
    - Strips '..', backslashes, empty segments, and unsafe characters
    """
    if not raw_path or not str(raw_path).strip():
        return "/"
    cleaned = str(raw_path).strip().replace("\\", "/")
    parts = []
    for seg in cleaned.split("/"):
        seg = seg.strip()
        if not seg or seg in (".", ".."):
            continue
        seg = re.sub(r'[<>:"|?*\x00-\x1f]', "", seg)
        if seg:
            parts.append(seg)
    if not parts:
        return "/"
    normalized = "/" + "/".join(parts)
    return normalized[:500]


def is_hidden_folder(folder_path: Optional[str]) -> bool:
    """Returns True if any segment in the folder path starts with '!'."""
    norm = normalize_folder_path(folder_path)
    return any(seg.startswith("!") for seg in norm.split("/") if seg)


class Base(DeclarativeBase):
    """SQLAlchemy declarative base for BPMN Architect system tables."""


class DiagramRecord(Base):
    """Indexed metadata and governance state for each BPMN/DMN diagram."""

    __tablename__ = "diagrams"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    friendly_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    project_name: Mapped[str] = mapped_column(String(120), default="", nullable=False, index=True)
    project_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    author: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    last_edited_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    visibility: Mapped[str] = mapped_column(String(16), default="public", nullable=False, index=True)
    folder_path: Mapped[str] = mapped_column(String(500), default="/", nullable=False, index=True)
    is_final: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    finalized_by: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    finalized_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    latest_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    versions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    has_svg: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    diagram_type: Mapped[str] = mapped_column(String(16), default="bpmn", nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "friendly_name": self.friendly_name,
            "project_name": self.project_name,
            "project_description": self.project_description,
            "author": self.author,
            "last_edited_by": self.last_edited_by,
            "visibility": self.visibility,
            "folder_path": self.folder_path or "/",
            "is_final": self.is_final,
            "finalized_by": self.finalized_by,
            "finalized_at": self.finalized_at,
            "latest_version": self.latest_version,
            "versions": json.loads(self.versions_json or "[]"),
            "is_deleted": self.is_deleted,
            "has_svg": self.has_svg,
            "diagram_type": self.diagram_type,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class AuditLogRecord(Base):
    """Enterprise audit trail for governance, edits, locks, and admin actions."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    diagram_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    client_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
            "actor": self.actor,
            "action": self.action,
            "diagram_id": self.diagram_id,
            "details": self.details,
            "client_ip": self.client_ip,
        }


def _create_db_engine(database_url: str):
    """Creates a configured SQLAlchemy engine for SQLite or SQL Server."""
    is_sqlite = database_url.lower().startswith("sqlite")
    if is_sqlite:
        eng = create_engine(
            database_url,
            connect_args={"check_same_thread": False},
            future=True,
        )

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.close()

        return eng

    return create_engine(database_url, pool_pre_ping=True, future=True)


engine = _create_db_engine(config.DATABASE_URL)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class DatabaseManager:
    """Encapsulates SQL index operations, disk synchronization, and audit logging."""

    def __init__(self, session_factory=SessionLocal, db_engine=engine):
        self.session_factory = session_factory
        self.engine = db_engine

    def reconfigure(self, database_url: str):
        """Rebinds engine and session factory (primarily for isolated testing)."""
        self.engine = _create_db_engine(database_url)
        self.session_factory = sessionmaker(
            bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False
        )

    def init_tables(self):
        """Creates system tables when BUILD_SYS_TABLES is enabled and ensures schema columns."""
        if config.BUILD_SYS_TABLES:
            Base.metadata.create_all(bind=self.engine)
            # Lightweight migration for existing databases missing newer columns
            try:
                insp = inspect(self.engine)
                if "diagrams" in insp.get_table_names():
                    cols = {c["name"] for c in insp.get_columns("diagrams")}
                    with self.engine.begin() as conn:
                        if "folder_path" not in cols:
                            conn.execute(text("ALTER TABLE diagrams ADD COLUMN folder_path VARCHAR(500) NOT NULL DEFAULT '/'"))
                        if "latest_version" not in cols:
                            conn.execute(text("ALTER TABLE diagrams ADD COLUMN latest_version VARCHAR(32)"))
                        if "versions_json" not in cols:
                            conn.execute(text("ALTER TABLE diagrams ADD COLUMN versions_json TEXT NOT NULL DEFAULT '[]'"))
            except Exception as exc:
                print(f"[DB Migration Warning] Could not verify schema columns: {exc}")

    def sync_from_disk(self, storage_path: Path) -> int:
        """
        Reconciles existing `{id}.json` metadata files into the SQL `diagrams` table.
        Returns the number of records inserted or updated.
        """
        if not storage_path.exists():
            return 0

        synced = 0
        with self.session_factory() as session:
            for item in storage_path.iterdir():
                if not item.is_dir():
                    continue
                meta_file = item / "metadata.json"
                if not meta_file.exists():
                    continue
                try:
                    with open(meta_file, "r", encoding="utf-8") as f:
                        meta = json.load(f)
                    diagram_id = meta.get("id") or item.name
                    has_svg = (item / "diagram.svg").exists()
                    meta["has_svg"] = has_svg
                    self._upsert_diagram_in_session(session, meta)
                    synced += 1
                except Exception as exc:
                    print(f"[DB Sync Warning] Skipped {item.name}: {exc}")
            session.commit()
        return synced

    def _upsert_diagram_in_session(self, session: Session, meta: Dict[str, Any]) -> DiagramRecord:
        diagram_id = meta["id"]
        now_iso = datetime.now(timezone.utc).isoformat()
        record = session.get(DiagramRecord, diagram_id)
        if record is None:
            record = DiagramRecord(
                id=diagram_id,
                friendly_name=(meta.get("friendly_name") or diagram_id)[:120],
                project_name=(meta.get("project_name") or "")[:120],
                project_description=meta.get("project_description") or "",
                author=(meta.get("author") or "unknown")[:120],
                last_edited_by=meta.get("last_edited_by"),
                visibility=meta.get("visibility") or config.DEFAULT_DIAGRAM_VISIBILITY,
                folder_path=normalize_folder_path(meta.get("folder_path")),
                is_final=bool(meta.get("is_final", False)),
                finalized_by=meta.get("finalized_by"),
                finalized_at=meta.get("finalized_at"),
                latest_version=meta.get("latest_version"),
                versions_json=json.dumps(meta.get("versions") or []),
                is_deleted=bool(meta.get("is_deleted", False)),
                has_svg=bool(meta.get("has_svg", False)),
                diagram_type=meta.get("diagram_type") or "bpmn",
                created_at=meta.get("created_at") or now_iso,
                updated_at=meta.get("updated_at") or now_iso,
            )
            session.add(record)
        else:
            record.friendly_name = (meta.get("friendly_name") or record.friendly_name)[:120]
            record.project_name = (meta.get("project_name") if meta.get("project_name") is not None else record.project_name)[:120]
            if meta.get("project_description") is not None:
                record.project_description = meta["project_description"]
            if meta.get("author"):
                record.author = meta["author"][:120]
            if "last_edited_by" in meta:
                record.last_edited_by = meta["last_edited_by"]
            if "visibility" in meta and meta["visibility"] in ("public", "private"):
                record.visibility = meta["visibility"]
            if "folder_path" in meta and meta["folder_path"] is not None:
                record.folder_path = normalize_folder_path(meta["folder_path"])
            if "is_final" in meta:
                record.is_final = bool(meta["is_final"])
            if "finalized_by" in meta:
                record.finalized_by = meta["finalized_by"]
            if "finalized_at" in meta:
                record.finalized_at = meta["finalized_at"]
            if "latest_version" in meta:
                record.latest_version = meta["latest_version"]
            if "versions" in meta and isinstance(meta["versions"], list):
                record.versions_json = json.dumps(meta["versions"])
            if "is_deleted" in meta:
                record.is_deleted = bool(meta["is_deleted"])
            if "has_svg" in meta:
                record.has_svg = bool(meta["has_svg"])
            if "diagram_type" in meta and meta["diagram_type"]:
                record.diagram_type = meta["diagram_type"]
            if meta.get("updated_at"):
                record.updated_at = meta["updated_at"]
        return record

    def upsert_diagram(self, meta: Dict[str, Any]) -> Dict[str, Any]:
        """Inserts or updates a diagram row in SQL and returns its dict representation."""
        with self.session_factory() as session:
            record = self._upsert_diagram_in_session(session, meta)
            session.commit()
            return record.to_dict()

    def get_diagram(self, diagram_id: str) -> Optional[Dict[str, Any]]:
        """Fetches a single diagram row by ID."""
        with self.session_factory() as session:
            record = session.get(DiagramRecord, diagram_id)
            return record.to_dict() if record else None

    def query_diagrams(
        self,
        username: Optional[str] = None,
        is_admin: bool = False,
        include_deleted: bool = False,
        search_query: Optional[str] = None,
        visibility: Optional[str] = None,
        folder: Optional[str] = None,
        recursive: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Queries indexed diagrams enforcing visibility access control, optional
        virtual folder filtering (exact or recursive), and text search.
        """
        with self.session_factory() as session:
            stmt = select(DiagramRecord)

            if not include_deleted:
                stmt = stmt.where(DiagramRecord.is_deleted.is_(False))

            if not is_admin:
                if username:
                    stmt = stmt.where(
                        or_(
                            DiagramRecord.visibility == "public",
                            DiagramRecord.author == username,
                        )
                    )
                else:
                    stmt = stmt.where(DiagramRecord.visibility == "public")

            if visibility in ("public", "private"):
                stmt = stmt.where(DiagramRecord.visibility == visibility)

            if folder is not None and str(folder).strip() != "":
                norm_folder = normalize_folder_path(folder)
                if recursive:
                    if norm_folder != "/":
                        stmt = stmt.where(
                            or_(
                                DiagramRecord.folder_path == norm_folder,
                                DiagramRecord.folder_path.like(f"{norm_folder}/%"),
                            )
                        )
                else:
                    stmt = stmt.where(DiagramRecord.folder_path == norm_folder)

                # Unless the caller explicitly navigated to a hidden ('!') folder URL,
                # exclude diagrams inside hidden folders.
                if not is_hidden_folder(norm_folder):
                    stmt = stmt.where(
                        ~DiagramRecord.folder_path.like("/!%"),
                        ~DiagramRecord.folder_path.like("%/!%"),
                    )
            else:
                stmt = stmt.where(
                    ~DiagramRecord.folder_path.like("/!%"),
                    ~DiagramRecord.folder_path.like("%/!%"),
                )

            if search_query and search_query.strip():
                term = f"%{search_query.strip()}%"
                stmt = stmt.where(
                    or_(
                        DiagramRecord.id.ilike(term),
                        DiagramRecord.friendly_name.ilike(term),
                        DiagramRecord.project_name.ilike(term),
                        DiagramRecord.project_description.ilike(term),
                        DiagramRecord.author.ilike(term),
                        DiagramRecord.folder_path.ilike(term),
                    )
                )

            stmt = stmt.order_by(DiagramRecord.updated_at.desc())
            rows = session.scalars(stmt).all()
            return [r.to_dict() for r in rows]

    def list_folders(
        self,
        username: Optional[str] = None,
        is_admin: bool = False,
        include_deleted: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Returns distinct virtual folder paths visible to the current user
        along with the number of diagrams in each folder.
        """
        with self.session_factory() as session:
            stmt = select(DiagramRecord.folder_path, func.count(DiagramRecord.id))
            if not include_deleted:
                stmt = stmt.where(DiagramRecord.is_deleted.is_(False))
            if not is_admin:
                if username:
                    stmt = stmt.where(
                        or_(
                            DiagramRecord.visibility == "public",
                            DiagramRecord.author == username,
                        )
                    )
                else:
                    stmt = stmt.where(DiagramRecord.visibility == "public")
            stmt = stmt.group_by(DiagramRecord.folder_path).order_by(DiagramRecord.folder_path.asc())
            rows = session.execute(stmt).all()
            return [
                {"path": row[0] or "/", "count": int(row[1])}
                for row in rows
                if not is_hidden_folder(row[0])
            ]

    def rename_folder(
        self,
        old_path: str,
        new_path: str,
        storage_path: Path,
    ) -> int:
        """
        Bulk-renames a virtual folder path (and its nested subfolders) in SQL
        and updates the corresponding `{id}.json` files on disk.
        """
        norm_old = normalize_folder_path(old_path)
        norm_new = normalize_folder_path(new_path)
        if norm_old == "/" or norm_old == norm_new:
            return 0

        updated_count = 0
        with self.session_factory() as session:
            stmt = select(DiagramRecord).where(
                or_(
                    DiagramRecord.folder_path == norm_old,
                    DiagramRecord.folder_path.like(f"{norm_old}/%"),
                )
            )
            rows = session.scalars(stmt).all()
            for rec in rows:
                suffix = rec.folder_path[len(norm_old):]
                target_path = normalize_folder_path(
                    (norm_new.rstrip("/") + suffix) if norm_new != "/" else suffix
                )
                rec.folder_path = target_path
                updated_count += 1

                # Keep disk metadata JSON in sync
                meta_file = storage_path / rec.id / "metadata.json"
                if meta_file.exists():
                    try:
                        with open(meta_file, "r", encoding="utf-8") as f:
                            meta = json.load(f)
                        meta["folder_path"] = target_path
                        with open(meta_file, "w", encoding="utf-8") as f:
                            json.dump(meta, f, indent=2)
                    except Exception as exc:
                        print(f"[Folder Rename Warning] Failed to update {meta_file.name}: {exc}")

            session.commit()
        return updated_count

    def log_audit(
        self,
        actor: str,
        action: str,
        diagram_id: Optional[str] = None,
        details: str = "",
        client_ip: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Writes an audit event to `audit_logs` when ENABLE_AUDIT_LOG is true."""
        if not config.ENABLE_AUDIT_LOG:
            return None

        with self.session_factory() as session:
            entry = AuditLogRecord(
                timestamp=datetime.now(timezone.utc),
                actor=(actor or "unknown")[:120],
                action=action[:64],
                diagram_id=diagram_id[:64] if diagram_id else None,
                details=details or "",
                client_ip=client_ip[:64] if client_ip else None,
            )
            session.add(entry)
            session.commit()
            return entry.to_dict()

    def query_audit_logs(
        self,
        limit: int = 100,
        offset: int = 0,
        action: Optional[str] = None,
        diagram_id: Optional[str] = None,
        actor: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Returns recent audit log rows ordered newest first."""
        with self.session_factory() as session:
            stmt = select(AuditLogRecord)
            if action and action.strip():
                stmt = stmt.where(AuditLogRecord.action == action.strip())
            if diagram_id and diagram_id.strip():
                stmt = stmt.where(AuditLogRecord.diagram_id == diagram_id.strip())
            if actor and actor.strip():
                stmt = stmt.where(AuditLogRecord.actor.ilike(f"%{actor.strip()}%"))

            stmt = stmt.order_by(AuditLogRecord.timestamp.desc(), AuditLogRecord.id.desc())
            stmt = stmt.offset(max(0, offset)).limit(max(1, min(limit, 500)))
            rows = session.scalars(stmt).all()
            return [r.to_dict() for r in rows]

    def prune_audit_logs(self) -> int:
        """
        Deletes audit log records older than `AUDIT_LOGS_RETENTION`.
        Returns the number of pruned rows.
        """
        delta = config.AUDIT_LOGS_RETENTION_DELTA
        if delta is None:
            return 0

        cutoff = datetime.now(timezone.utc) - delta
        with self.session_factory() as session:
            result = session.execute(
                delete(AuditLogRecord).where(AuditLogRecord.timestamp < cutoff)
            )
            session.commit()
            return int(result.rowcount or 0)


# Global database manager singleton
db = DatabaseManager()

